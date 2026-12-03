# Automatic kernel fingerprint matching and on-demand ISF download.
#
# This module wires :mod:`volatility3.framework.symbols.fingerprint` into the
# Volatility 3 automagic pipeline.  It provides:
#
# * :class:`SymbolResolver` - local index (SQLite identifier cache plus symbol
#   directories), remote fingerprint catalog with offline caching, strict
#   banner validation and local installation of downloaded ISF files;
# * :func:`scan_linux_banners` / :func:`find_and_resolve` - banner discovery and
#   resolution helpers shared by the Linux stackers and symbol finders;
# * :class:`SymbolAutoMatcher` - an automagic that fulfils Linux
#   ``SymbolTableRequirement`` objects automatically, surfacing ranked
#   candidates and a hard error on mismatch.

import logging
import os
from typing import Any, Dict, List, Optional, Tuple

from volatility3.framework import constants, interfaces, layers
from volatility3.framework.automagic import symbol_cache
from volatility3.framework.configuration import requirements
from volatility3.framework.layers import scanners
from volatility3.framework.symbols import fingerprint

vollog = logging.getLogger(__name__)

LINUX_SYMBOL_CLASS = "volatility3.framework.symbols.linux.LinuxKernelIntermedSymbols"
_BANNER_READ_SIZE = 0x1000
_BANNER_SCAN_PATTERN = rb"Linux version [0-9]+\.[0-9]+\.[0-9]+"


class SymbolResolver:
    """Resolves kernel banners/fingerprints to validated ISF locations.

    The resolution order is intentionally offline-first:

    1. exact banner in the local SQLite identifier cache / local symbol dirs;
    2. exact banner in a remote fingerprint catalog (fetched on demand);
    3. ranked candidates with per-candidate ISF validation on failure.

    Any network failure degrades to the local index and previously cached
    downloads instead of aborting the analysis.  A result is only considered a
    match when the ISF's embedded ``linux_banner`` is byte-identical to the
    banner found in the memory image.
    """

    def __init__(
        self,
        cache_file: Optional[str] = None,
        symbol_dirs: Optional[List[str]] = None,
        catalog_url: Optional[str] = None,
        offline: Optional[bool] = None,
        progress_callback: constants.ProgressCallback = None,
        auto_install: bool = True,
    ) -> None:
        self._cache_file = cache_file or os.path.join(
            constants.CACHE_PATH, constants.IDENTIFIERS_FILENAME
        )
        self._symbol_dirs = list(symbol_dirs or [])
        if catalog_url is None:
            catalog_url = (
                os.environ.get("VOLATILITY3_FINGERPRINT_CATALOG_URL")
                or getattr(constants, "FINGERPRINT_CATALOG_URL", None)
                or constants.REMOTE_ISF_URL
            )
        self._catalog_url = catalog_url
        self._offline = constants.OFFLINE if offline is None else offline
        self._progress_callback = progress_callback
        self._auto_install = auto_install

        self._catalog = fingerprint.FingerprintCatalog()
        self._cache: Optional[symbol_cache.SqliteCache] = None
        self._local_seeded = False
        self._remote_loaded = False
        self._resolved: Dict[bytes, fingerprint.MatchResult] = {}
        self.degraded = False
        self.warnings: List[str] = []

    @property
    def catalog_url(self) -> Optional[str]:
        return self._catalog_url

    def _get_cache(self) -> symbol_cache.SqliteCache:
        if self._cache is None:
            cache_dir = os.path.dirname(os.path.abspath(self._cache_file))
            os.makedirs(cache_dir, exist_ok=True)
            self._cache = symbol_cache.SqliteCache(self._cache_file)
        return self._cache

    def close(self) -> None:
        if self._cache is not None:
            try:
                self._cache._database.close()
            except Exception:  # noqa: BLE001 - closing is best effort
                pass
            self._cache = None

    def _note_degraded(self, message: str) -> None:
        self.degraded = True
        if message not in self.warnings:
            self.warnings.append(message)
        vollog.warning(message)

    def seed_local_index(self) -> None:
        """Populates the catalog from the SQLite cache and local symbol dirs."""
        if self._local_seeded:
            return
        self._local_seeded = True

        try:
            cache = self._get_cache()
            mapping = cache.get_identifier_dictionary(operating_system="linux")
            count = self._catalog.add_identifier_mapping(
                mapping, source="identifier-cache"
            )
            vollog.debug(f"Fingerprint index seeded with {count} cached Linux banners")
        except Exception as exc:  # noqa: BLE001 - cache may be unavailable
            vollog.debug(f"Could not seed fingerprint index from SQLite cache: {exc}")

        for symbol_dir in self._local_symbol_directories():
            self._seed_directory(symbol_dir)

        self._load_cached_catalog()

    def _local_symbol_directories(self) -> List[str]:
        directories = list(self._symbol_dirs)
        cache_symbols = os.path.join(
            constants.CACHE_PATH, fingerprint.AUTO_SYMBOL_SUBDIR
        )
        if cache_symbols not in directories:
            directories.append(cache_symbols)
        return directories

    def _seed_directory(self, directory: str) -> None:
        if not directory or not os.path.isdir(directory):
            return
        for root, _dirs, files in os.walk(directory):
            for filename in files:
                if not filename.endswith(tuple(constants.ISF_EXTENSIONS)):
                    continue
                location = fingerprint.pathlib_as_uri(os.path.join(root, filename))
                try:
                    json_object, _raw = fingerprint.load_isf_json(location)
                    banner = fingerprint.extract_linux_banner(json_object)
                    if banner is None:
                        continue
                    fp = fingerprint.try_parse_linux_banner(banner)
                    self._catalog.add(
                        fingerprint.CatalogEntry(
                            location=location,
                            source="local-symbol-dir",
                            banner=banner,
                            release=fp.release if fp else None,
                            arch=fp.arch if fp else None,
                            fingerprint_id=fp.fingerprint_id if fp else None,
                        )
                    )
                except Exception as exc:  # noqa: BLE001 - individual ISF may be broken
                    vollog.log(
                        constants.LOGLEVEL_VVVV,
                        f"Skipping local ISF {location} during fingerprint indexing: {exc}",
                    )

    def _catalog_cache_path(self) -> str:
        return os.path.join(constants.CACHE_PATH, fingerprint.CATALOG_CACHE_FILENAME)

    def _load_cached_catalog(self) -> bool:
        path = self._catalog_cache_path()
        if not os.path.exists(path):
            return False
        try:
            import json

            with open(path, encoding="utf-8") as file_pointer:
                data = json.load(file_pointer)
            count = self._catalog.load_data(data, source="catalog-cache")
            if count:
                vollog.debug(
                    f"Loaded {count} fingerprint entries from cached catalog {path}"
                )
            return True
        except Exception as exc:  # noqa: BLE001 - stale cache is non-fatal
            vollog.debug(f"Could not load cached fingerprint catalog {path}: {exc}")
            return False

    def _persist_catalog_cache(self) -> None:
        try:
            import json

            path = self._catalog_cache_path()
            os.makedirs(os.path.dirname(path), exist_ok=True)
            temporary = path + ".tmp"
            with open(temporary, "w", encoding="utf-8") as file_pointer:
                json.dump(self._catalog.serialize_catalog(), file_pointer)
            os.replace(temporary, path)
        except Exception as exc:  # noqa: BLE001 - caching is best effort
            vollog.debug(f"Could not persist fingerprint catalog cache: {exc}")

    def load_remote_catalog(self) -> bool:
        """Fetches the configured fingerprint catalog on demand.

        Failures are recorded as degradation and the previously cached catalog
        (if any) is used instead.
        """
        if self._remote_loaded:
            return True
        self._remote_loaded = True

        if not self._catalog_url:
            return False
        if self._offline or constants.OFFLINE:
            self._note_degraded(
                f"Offline mode: not fetching fingerprint catalog {self._catalog_url}"
            )
            self._load_cached_catalog()
            return False

        try:
            count, _data = self._catalog.load_remote(self._catalog_url)
            self._persist_catalog_cache()
            vollog.info(
                f"Loaded {count} symbol fingerprint entries from {self._catalog_url}"
            )
            return True
        except Exception as exc:  # noqa: BLE001 - network failures must degrade
            self._note_degraded(
                f"Could not fetch fingerprint catalog {self._catalog_url}: {exc}"
            )
            self._load_cached_catalog()
            return False

    def _prioritized_exact(
        self, fp: fingerprint.KernelFingerprint
    ) -> List[fingerprint.CatalogEntry]:
        entries = self._catalog.exact_matches(fp)
        source_rank = {
            "local-symbol-dir": 0,
            "identifier-cache": 1,
            "catalog-cache": 2,
        }

        def rank(entry: fingerprint.CatalogEntry) -> Tuple[int, str]:
            base = source_rank.get(entry.source.split(":")[0], 3)
            return (base, entry.location)

        return sorted(entries, key=rank)

    def _remember_mapping(
        self, fp: fingerprint.KernelFingerprint, location: str
    ) -> None:
        """Persists the resolved banner->location mapping in the SQLite cache so
        that the legacy stacker/symbol-finder fast paths and later runs reuse it."""
        try:
            cache = self._get_cache()
            cache.add_identifier(location, "linux", fp.banner)
        except Exception as exc:  # noqa: BLE001 - cache write is best effort
            vollog.debug(f"Could not store identifier mapping for {fp.release}: {exc}")

    def _resolve_entry(
        self,
        fp: fingerprint.KernelFingerprint,
        entry: fingerprint.CatalogEntry,
    ) -> Tuple[fingerprint.ValidationResult, str]:
        """Validates an entry and installs a successful remote ISF locally.

        Returns the validation result and the location that should be used for
        the symbol table (a local ``file://`` URI for downloaded ISFs).
        """
        validation = fingerprint.validate_isf(entry.location, fp.banner)
        if not validation.ok:
            return validation, entry.location

        resolved_location = entry.location
        if self._auto_install and urllib_scheme(entry.location) in ("http", "https"):
            try:
                resolved_location = fingerprint.install_isf_to_cache(validation, fp)
                vollog.debug(
                    f"Installed matched ISF for {fp.release} at {resolved_location}"
                )
            except Exception as exc:  # noqa: BLE001 - keep the remote URL usable
                vollog.warning(
                    f"Could not cache matched ISF locally ({exc}); using {entry.location}"
                )
                resolved_location = entry.location
        return validation, resolved_location

    def resolve(
        self,
        banner: Any,
        validate_candidates: int = 3,
        progress_callback: constants.ProgressCallback = None,
    ) -> fingerprint.MatchResult:
        """Resolves a kernel banner to a validated ISF location.

        Args:
            banner: the exact banner bytes/string found in the image.
            validate_candidates: number of ranked fuzzy candidates to validate
                when no exact match validates.
            progress_callback: optional progress callback.

        Returns:
            A :class:`~volatility3.framework.symbols.fingerprint.MatchResult`.

        Raises:
            SymbolMatchNotFoundError: no catalog entries exist for the banner.
            SymbolMismatchError: candidates exist but strict validation failed.
        """
        fp = fingerprint.parse_linux_banner(banner)
        cached = self._resolved.get(fp.banner)
        if cached is not None:
            return cached

        self.seed_local_index()
        warnings = list(self.warnings)

        # Phase 1: exact entries already known locally (offline-friendly).
        match = self._try_exact(fp, warnings, progress_callback)
        if match is not None:
            self._resolved[fp.banner] = match
            return match

        # Phase 2: fetch the remote catalog on demand and retry exact matches.
        self.load_remote_catalog()
        warnings = list(self.warnings)
        match = self._try_exact(fp, warnings, progress_callback)
        if match is not None:
            self._resolved[fp.banner] = match
            return match

        # Phase 3: no exact validated match - build candidates and validate them.
        candidates = self._catalog.candidates(fp, limit=max(validate_candidates, 10))
        for candidate in candidates[: max(validate_candidates, 0)]:
            entry = fingerprint.CatalogEntry(
                location=candidate.location,
                source=candidate.source,
                banner=candidate.banner,
                release=candidate.release,
                arch=candidate.arch,
            )
            validation, resolved_location = self._resolve_entry(fp, entry)
            candidate.validation = validation
            if validation.ok:
                # A fuzzy catalog entry whose ISF carries the exact banner is a
                # valid match (catalog metadata was just imprecise).
                result = fingerprint.MatchResult(
                    matched=True,
                    fingerprint=fp,
                    location=resolved_location,
                    candidate=candidate,
                    candidates=candidates,
                    validation=validation,
                    degraded=self.degraded,
                    warnings=warnings,
                )
                self._remember_mapping(fp, resolved_location)
                self._resolved[fp.banner] = result
                return result

        if candidates:
            error: fingerprint.SymbolResolutionError = fingerprint.SymbolMismatchError(
                f"No symbol table matches kernel fingerprint {fp.release} "
                f"(banner sha256 {fp.fingerprint_id[:16]})",
                fingerprint=fp,
                candidates=candidates,
                degraded=self.degraded,
            )
        else:
            error = fingerprint.SymbolMatchNotFoundError(
                f"No symbol table catalog entry for kernel fingerprint {fp.release} "
                f"(banner sha256 {fp.fingerprint_id[:16]})",
                fingerprint=fp,
                candidates=candidates,
                degraded=self.degraded,
            )
        raise error

    def _try_exact(
        self,
        fp: fingerprint.KernelFingerprint,
        warnings: List[str],
        progress_callback: constants.ProgressCallback = None,
    ) -> Optional[fingerprint.MatchResult]:
        for entry in self._prioritized_exact(fp):
            validation, resolved_location = self._resolve_entry(fp, entry)
            if progress_callback is not None:
                progress_callback(
                    0, f"Validating symbol table for {fp.release}: {entry.location}"
                )
            if validation.ok:
                candidate = fingerprint.Candidate(
                    location=resolved_location,
                    source=entry.source,
                    score=1.0,
                    exact=True,
                    reasons=["exact kernel banner/fingerprint match"],
                    banner=fp.banner,
                    release=fp.release,
                    arch=fp.arch,
                    validation=validation,
                )
                result = fingerprint.MatchResult(
                    matched=True,
                    fingerprint=fp,
                    location=resolved_location,
                    candidate=candidate,
                    validation=validation,
                    degraded=self.degraded,
                    warnings=list(warnings),
                )
                self._remember_mapping(fp, resolved_location)
                vollog.info(
                    f"Matched kernel {fp.release} ({fp.arch}) to symbol table {resolved_location}"
                )
                return result
            vollog.debug(
                f"Exact fingerprint entry {entry.location} failed validation: "
                f"{validation.reason}"
            )
        return None


def urllib_scheme(location: str) -> str:
    import urllib.parse

    return urllib.parse.urlparse(location).scheme.lower()


def scan_linux_banners(
    context: interfaces.context.ContextInterface,
    layer_name: str,
    progress_callback: constants.ProgressCallback = None,
    max_banners: int = 16,
) -> List[Tuple[int, bytes]]:
    """Scans ``layer_name`` for Linux banner strings.

    Returns a deduplicated list of ``(offset, canonical_banner)`` tuples.  The
    scan uses the same conservative character filtering as the built-in
    ``banners`` plugin so fragmentary matches are discarded.
    """
    layer = context.layers[layer_name]
    scanner = scanners.RegExScanner(_BANNER_SCAN_PATTERN)
    found: List[Tuple[int, bytes]] = []
    seen = set()
    allowed = set(
        b" #()+,;/-.0123456789:@ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz~"
    )
    for match in layer.scan(
        context=context, scanner=scanner, progress_callback=progress_callback
    ):
        offset = match[0] if isinstance(match, (tuple, list)) else int(match)
        try:
            data = layer.read(offset, _BANNER_READ_SIZE)
        except Exception as exc:  # noqa: BLE001 - unreadable chunk is not fatal
            vollog.log(
                constants.LOGLEVEL_VVVV, f"Could not read banner at {offset:x}: {exc}"
            )
            continue
        nul_index = data.find(b"\x00")
        if nul_index > 0:
            data = data[:nul_index]
        data = data.strip()
        if len(data) < len("Linux version 0.0.0"):
            continue
        if any(char not in allowed for char in data):
            continue
        canonical = fingerprint.canonical_banner(data)
        if canonical in seen:
            continue
        seen.add(canonical)
        found.append((offset, canonical))
        if len(found) >= max_banners:
            break
    return found


def find_and_resolve(
    context: interfaces.context.ContextInterface,
    layer_name: str,
    resolver: SymbolResolver,
    progress_callback: constants.ProgressCallback = None,
) -> Optional[fingerprint.MatchResult]:
    """Scans a layer and resolves the first banner that validates.

    Returns ``None`` when no Linux banner is present.  If banners are present
    but none resolves, the last :class:`SymbolResolutionError` is propagated so
    callers can report the mismatch with candidates.
    """
    banners = scan_linux_banners(context, layer_name, progress_callback)
    last_error: Optional[fingerprint.SymbolResolutionError] = None
    for _offset, banner in banners:
        try:
            return resolver.resolve(banner, progress_callback=progress_callback)
        except fingerprint.SymbolResolutionError as exc:
            last_error = exc
            continue
    if last_error is not None:
        raise last_error
    return None


_shared_resolver: Optional[SymbolResolver] = None


def get_shared_resolver(**kwargs: Any) -> SymbolResolver:
    """Returns a process-wide shared :class:`SymbolResolver`.

    The stackers and automagic share one resolver so catalog/index state and
    in-process resolution cache are reused across pipeline stages.
    """
    global _shared_resolver
    if _shared_resolver is None or kwargs:
        _shared_resolver = SymbolResolver(**kwargs)
    return _shared_resolver


def reset_shared_resolver() -> None:
    """Discards the shared resolver (primarily for tests)."""
    global _shared_resolver
    if _shared_resolver is not None:
        _shared_resolver.close()
    _shared_resolver = None


def resolve_linux_banner_for_stacker(
    context: interfaces.context.ContextInterface,
    layer_name: str,
    progress_callback: constants.ProgressCallback = None,
    resolver: Optional[SymbolResolver] = None,
) -> Optional[Tuple[bytes, str, fingerprint.MatchResult]]:
    """Fingerprint fallback used by the Linux stackers.

    Returns ``(canonical_banner, validated_isf_location, match_result)`` or
    ``None`` when no Linux banner was found.  Resolution failures raise
    :class:`SymbolResolutionError` (caught/logged by the stacking machinery).
    """
    active_resolver = resolver or get_shared_resolver()
    result = find_and_resolve(
        context, layer_name, active_resolver, progress_callback=progress_callback
    )
    if result is None or not result.matched or result.location is None:
        return None
    return result.fingerprint.banner, result.location, result


class SymbolAutoMatcher(interfaces.automagic.AutomagicInterface):
    """Automatically matches Linux kernel banners to symbol tables.

    Runs immediately before the OS-specific ``SymbolFinder`` automagics
    (priority 40).  For every unsatisfied Linux ``SymbolTableRequirement`` with
    a sibling translation layer it scans the layer for kernel banners, resolves
    the matching ISF (local index first, then on-demand catalog download),
    strictly validates the banner and constructs the symbol table using the
    standard requirement mechanism - so every existing Linux plugin keeps
    working unchanged.

    When no matching symbol table exists the raised
    :class:`SymbolResolutionError` carries ranked candidates and validation
    details; the CLI surfaces this as a hard failure rather than applying a
    different kernel's symbols.
    """

    priority = 38
    exclusion_list: List[str] = []

    def __init__(
        self, context: interfaces.context.ContextInterface, config_path: str
    ) -> None:
        super().__init__(context, config_path)
        self._resolver: Optional[SymbolResolver] = None
        self.last_error: Optional[fingerprint.SymbolResolutionError] = None

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.VersionRequirement(
                name="regex_scanner",
                component=scanners.RegExScanner,
                version=(1, 0, 0),
            ),
        ]

    def _get_resolver(self) -> SymbolResolver:
        if self._resolver is None:
            self._resolver = get_shared_resolver()
        return self._resolver

    def __call__(
        self,
        context: interfaces.context.ContextInterface,
        config_path: str,
        requirement: interfaces.configuration.RequirementInterface,
        progress_callback: constants.ProgressCallback = None,
    ) -> None:
        self._requirements = self.find_requirements(
            context,
            config_path,
            requirement,
            (
                requirements.TranslationLayerRequirement,
                requirements.SymbolTableRequirement,
            ),
            shortcut=False,
        )

        for sub_path, symbol_requirement in self._requirements:
            parent_path = interfaces.configuration.parent_path(sub_path)
            if not isinstance(
                symbol_requirement, requirements.SymbolTableRequirement
            ) or not symbol_requirement.unsatisfied(context, parent_path):
                continue

            layer_name = self._sibling_layer_name(context, parent_path)
            try:
                if layer_name is not None:
                    scan_layer_name = self._physical_layer_name(context, layer_name)
                    result = find_and_resolve(
                        context,
                        scan_layer_name,
                        self._get_resolver(),
                        progress_callback,
                    )
                else:
                    result = self._resolve_from_single_location(
                        context, progress_callback
                    )
            except fingerprint.SymbolResolutionError as exc:
                self.last_error = exc
                vollog.error(
                    "Automatic symbol table matching failed for %s: %s",
                    parent_path,
                    exc,
                )
                raise

            if result is None or not result.matched or result.location is None:
                continue

            self._fulfill_requirement(
                context, parent_path, symbol_requirement, result, layer_name
            )

    def _sibling_layer_name(
        self, context: interfaces.context.ContextInterface, parent_path: str
    ) -> Optional[str]:
        for tl_sub_path, tl_requirement in self._requirements:
            if not isinstance(tl_requirement, requirements.TranslationLayerRequirement):
                continue
            if interfaces.configuration.parent_path(tl_sub_path) != parent_path:
                continue
            value = context.config.get(tl_sub_path, None)
            if isinstance(value, str) and value in context.layers:
                return value
        return None

    @staticmethod
    def _physical_layer_name(
        context: interfaces.context.ContextInterface, layer_name: str
    ) -> str:
        """Returns the physical backing layer for an Intel translation layer.

        Banner strings live in physical memory; scanning a paged Intel layer
        without a fully valid page table would miss them.
        """
        layer = context.layers.get(layer_name, None)
        if isinstance(layer, layers.intel.Intel):
            memory_layer = layer.config.get("memory_layer", None)
            if isinstance(memory_layer, str) and memory_layer in context.layers:
                return memory_layer
        return layer_name

    def _resolve_from_single_location(
        self,
        context: interfaces.context.ContextInterface,
        progress_callback: constants.ProgressCallback = None,
    ) -> Optional[fingerprint.MatchResult]:
        """Builds a temporary FileLayer from the LayerStacker single location.

        This lets the matcher produce the authoritative mismatch/candidate
        error even when the Linux stackers could not build an Intel layer (for
        example because the symbol table was unknown).
        """
        location = context.config.get("automagic.LayerStacker.single_location", None)
        if not location:
            return None
        from volatility3.framework.layers import physical

        layer_name = context.layers.free_layer_name("SymbolProbeFileLayer")
        layer_config_path = interfaces.configuration.path_join(
            "automagic", self.__class__.__name__, layer_name
        )
        context.config[
            interfaces.configuration.path_join(layer_config_path, "location")
        ] = location
        file_layer = physical.FileLayer(context, layer_config_path, layer_name)
        context.add_layer(file_layer)
        return find_and_resolve(
            context, layer_name, self._get_resolver(), progress_callback
        )

    def _fulfill_requirement(
        self,
        context: interfaces.context.ContextInterface,
        parent_path: str,
        requirement: requirements.SymbolTableRequirement,
        result: fingerprint.MatchResult,
        layer_name: Optional[str],
    ) -> None:
        path_join = interfaces.configuration.path_join
        context.config[path_join(parent_path, requirement.name, "class")] = (
            LINUX_SYMBOL_CLASS
        )
        context.config[path_join(parent_path, requirement.name, "isf_url")] = (
            result.location
        )
        symbol_mask = 0
        if layer_name is not None and layer_name in context.layers:
            symbol_mask = getattr(context.layers[layer_name], "address_mask", 0) or 0
        context.config[path_join(parent_path, requirement.name, "symbol_mask")] = (
            symbol_mask
        )

        old_table_names = set(context.symbol_space)
        requirement.construct(context, parent_path)
        new_table_names = set(context.symbol_space) - old_table_names
        if len(new_table_names) == 1:
            table_name = new_table_names.pop()
            vollog.info(
                "SymbolAutoMatcher fulfilled %s with %s (banner %s)",
                path_join(parent_path, requirement.name),
                result.location,
                result.fingerprint.release,
            )
            vollog.log(
                constants.LOGLEVEL_VV,
                f"Constructed symbol table {table_name} from {result.location}",
            )
        else:
            vollog.debug(
                "SymbolAutoMatcher set configuration for %s but no single new "
                "symbol table was added (new tables: %s)",
                path_join(parent_path, requirement.name),
                sorted(new_table_names),
            )
