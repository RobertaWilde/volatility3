# Kernel version fingerprinting, candidate ranking and strict ISF validation.
#
# This module is intentionally independent of the automagic layer so that the
# matching logic can be unit tested directly and reused by any caller.

import base64
import bz2
import dataclasses
import gzip
import hashlib
import json
import lzma
import logging
import os
import re
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from volatility3.framework import constants, exceptions
from volatility3.framework.layers import resources

vollog = logging.getLogger(__name__)

LINUX_BANNER_PREFIX = b"Linux version "

# Architecture tokens that can appear in a Linux banner (trailing uname machine
# field and/or the compiler triplet inside the second parenthesised group).
_ARCH_TOKENS: Tuple[str, ...] = (
    "loongarch64",
    "x86_64",
    "aarch64",
    "armv8l",
    "armv7l",
    "armv6l",
    "riscv64",
    "riscv32",
    "ppc64le",
    "ppc64",
    "s390x",
    "sparc64",
    "mips64",
    "i686",
    "i586",
    "i486",
    "i386",
    "s390",
    "sparc",
    "mips",
    "alpha",
    "ia64",
    "arm",
)
_ARCH_PATTERN = re.compile(
    rb"(?:^|[\s(])("
    + b"|".join(tok.encode() for tok in _ARCH_TOKENS)
    + rb")(?:[\s)]|$)"
)
_RELEASE_PATTERN = re.compile(r"^Linux version\s+(\S+)")
_VERSION_PREFIX_PATTERN = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?")
_BUILD_PATTERN = re.compile(r"#(\d+[^\s]*)")
_TOKEN_SPLIT_PATTERN = re.compile(r"[^a-z0-9]+")

CATALOG_FORMAT_VERSION = 2
CATALOG_CACHE_FILENAME = "fingerprint_catalog.json"
AUTO_SYMBOL_SUBDIR = "symbols"


def canonical_banner(banner: Union[bytes, str]) -> bytes:
    """Returns the canonical form of a kernel banner.

    Banners recovered from memory scans and from dwarf2json identifier lists
    may be NUL terminated and/or carry a trailing newline; the identifier cache
    normalises those away before matching.  The canonical banner is the exact
    printable banner text without trailing NUL/whitespace.
    """
    if isinstance(banner, str):
        banner = banner.encode("latin-1", "replace")
    return bytes(banner).rstrip(b"\x00 \t\r\n\v\f")


@dataclasses.dataclass(frozen=True)
class KernelFingerprint:
    """Structured fingerprint of a Linux kernel banner."""

    banner: bytes
    release: str
    version: Tuple[int, ...]
    arch: Optional[str]
    flavor: Optional[str]
    build: Optional[str]
    operating_system: str = "linux"

    @property
    def banner_text(self) -> str:
        return self.banner.decode("latin-1", "replace")

    @property
    def fingerprint_id(self) -> str:
        """Stable content identifier (sha256 of the canonical banner)."""
        return hashlib.sha256(self.banner).hexdigest()

    @property
    def catalog_key(self) -> str:
        """Base64 key compatible with the legacy banners.json identifier format."""
        return base64.b64encode(self.banner).decode("ascii")

    @property
    def release_key(self) -> str:
        return self.release.lower()

    def version_key(self) -> Tuple[int, ...]:
        return self.version


def parse_linux_banner(banner: Union[bytes, str]) -> KernelFingerprint:
    """Parses a ``Linux version ...`` banner into a :class:`KernelFingerprint`.

    Raises:
        ValueError: if the banner is not a recognisable Linux kernel banner.
    """
    canonical = canonical_banner(banner)
    try:
        text = canonical.decode("latin-1")
    except UnicodeDecodeError as exc:
        raise ValueError("Banner is not latin-1 decodable") from exc

    if not text.startswith("Linux version "):
        raise ValueError(f"Not a Linux kernel banner: {text[:80]!r}")

    release_match = _RELEASE_PATTERN.match(text)
    if not release_match:
        raise ValueError(f"Could not extract kernel release from banner: {text[:80]!r}")
    release = release_match.group(1)

    version_match = _VERSION_PREFIX_PATTERN.match(release)
    if version_match:
        version = tuple(int(group or 0) for group in version_match.groups())
        while len(version) < 3:
            version = version + (0,)
        suffix = release[version_match.end() :].lstrip("-_")
        flavor_parts = [part for part in re.split(r"[-_]", suffix) if part]
        flavor = flavor_parts[-1] if flavor_parts else None
    else:
        version = (0, 0, 0)
        flavor = None

    arch_match = _ARCH_PATTERN.search(canonical)
    arch = arch_match.group(1).decode("ascii") if arch_match else None

    build_match = _BUILD_PATTERN.search(text)
    build = build_match.group(1) if build_match else None

    return KernelFingerprint(
        banner=canonical,
        release=release,
        version=version,
        arch=arch,
        flavor=flavor,
        build=build,
    )


def try_parse_linux_banner(banner: Union[bytes, str]) -> Optional[KernelFingerprint]:
    """Like :func:`parse_linux_banner`, returning ``None`` on failure."""
    try:
        return parse_linux_banner(banner)
    except (ValueError, TypeError):
        return None


@dataclasses.dataclass
class CatalogEntry:
    """A single symbol-table offer in a fingerprint catalog."""

    location: str
    source: str
    banner: Optional[bytes] = None
    release: Optional[str] = None
    arch: Optional[str] = None
    fingerprint_id: Optional[str] = None
    sha256: Optional[str] = None

    def fingerprint(self) -> Optional[KernelFingerprint]:
        if self.banner is not None:
            return try_parse_linux_banner(self.banner)
        return None


@dataclasses.dataclass
class ValidationResult:
    """Result of checking that an ISF file actually belongs to a fingerprint."""

    ok: bool
    location: str
    expected_banner: bytes
    isf_banner: Optional[bytes] = None
    reason: Optional[str] = None
    symbol_count: int = 0
    missing_symbols: List[str] = dataclasses.field(default_factory=list)
    json_object: Optional[Dict[str, Any]] = None
    raw_bytes: Optional[bytes] = None

    def banner_matches(self) -> bool:
        return self.isf_banner is not None and canonical_banner(
            self.isf_banner
        ) == canonical_banner(self.expected_banner)


@dataclasses.dataclass
class Candidate:
    """A ranked symbol-table candidate presented when exact matching fails."""

    location: str
    source: str
    score: float
    exact: bool
    reasons: List[str] = dataclasses.field(default_factory=list)
    banner: Optional[bytes] = None
    release: Optional[str] = None
    arch: Optional[str] = None
    validation: Optional[ValidationResult] = None

    def label(self) -> str:
        release = self.release or "unknown-release"
        arch = self.arch or "unknown-arch"
        return f"{release} ({arch}) <- {self.location}"

    def report_line(self) -> str:
        status = "exact" if self.exact else f"score={self.score:.2f}"
        line = f"  - [{status}] {self.label()}"
        if self.reasons:
            line += f" ({'; '.join(self.reasons[:3])})"
        if self.validation is not None:
            if self.validation.ok:
                line += " [validated: banner matches]"
            else:
                line += f" [validation failed: {self.validation.reason}]"
        return line


@dataclasses.dataclass
class MatchResult:
    """Outcome of a fingerprint resolution attempt."""

    matched: bool
    fingerprint: KernelFingerprint
    location: Optional[str] = None
    candidate: Optional[Candidate] = None
    candidates: List[Candidate] = dataclasses.field(default_factory=list)
    validation: Optional[ValidationResult] = None
    degraded: bool = False
    warnings: List[str] = dataclasses.field(default_factory=list)


class SymbolResolutionError(exceptions.SymbolSpaceError):
    """Base class for fingerprint based symbol resolution failures.

    The error always carries the fingerprint that was sought and the ranked
    candidates that were considered, so callers (and the CLI) can explain the
    failure instead of silently applying a different kernel's symbols.
    """

    def __init__(
        self,
        message: str,
        fingerprint: Optional[KernelFingerprint] = None,
        candidates: Optional[Sequence[Candidate]] = None,
        degraded: bool = False,
    ) -> None:
        super().__init__(message)
        self.fingerprint = fingerprint
        self.candidates: List[Candidate] = list(candidates or [])
        self.degraded = degraded

    def candidate_report(self) -> str:
        lines: List[str] = []
        if self.fingerprint is not None:
            lines.append(
                f"Requested kernel fingerprint: {self.fingerprint.banner_text}"
            )
        if self.degraded:
            lines.append(
                "Network access was unavailable; matching used only local/cached "
                "symbol tables."
            )
        if self.candidates:
            lines.append("Available candidate symbol tables:")
            lines.extend(candidate.report_line() for candidate in self.candidates)
        else:
            lines.append(
                "No candidate symbol tables are available locally or remotely."
            )
        lines.append(
            "Refusing to use a symbol table whose kernel banner does not match the "
            "memory image; provide the exact matching ISF or a reachable fingerprint "
            "catalog."
        )
        return "\n".join(lines)

    def __str__(self) -> str:
        return super().__str__() + "\n" + self.candidate_report()


class SymbolMatchNotFoundError(SymbolResolutionError):
    """Raised when no symbol table can be matched for a fingerprint."""


class SymbolMismatchError(SymbolResolutionError):
    """Raised when candidates exist but none validates against the fingerprint."""


def _token_set(text: str) -> set:
    return {token for token in _TOKEN_SPLIT_PATTERN.split(text.lower()) if token}


def rank_candidates(
    fingerprint: KernelFingerprint,
    entries: Sequence[CatalogEntry],
    limit: int = 10,
) -> List[Candidate]:
    """Ranks catalog entries by similarity to ``fingerprint``.

    Ranking is used for diagnostics and candidate presentation only; a
    candidate is never accepted merely because it ranks highly.  Acceptance
    requires a strict ISF banner validation (see :func:`validate_isf`).
    """
    query_tokens = _token_set(fingerprint.banner_text)
    ranked: List[Candidate] = []

    for entry in entries:
        entry_fp = entry.fingerprint()
        reasons: List[str] = []
        score = 0.0
        exact = False

        if (
            entry.banner is not None
            and canonical_banner(entry.banner) == fingerprint.banner
        ):
            exact = True
            score = 1.0
            reasons.append("exact banner match")
        elif (
            entry.fingerprint_id and entry.fingerprint_id == fingerprint.fingerprint_id
        ):
            exact = True
            score = 1.0
            reasons.append("fingerprint id match")
        else:
            entry_release = (
                entry.release or (entry_fp.release if entry_fp else None) or ""
            ).lower()
            entry_arch = entry.arch or (entry_fp.arch if entry_fp else None)
            entry_version = entry_fp.version if entry_fp else (0, 0, 0)

            if entry_arch and fingerprint.arch:
                if entry_arch == fingerprint.arch:
                    score += 0.15
                    reasons.append(f"same architecture {fingerprint.arch}")
                else:
                    score *= 0.25
                    reasons.append(
                        f"architecture mismatch ({entry_arch} != {fingerprint.arch})"
                    )

            if entry_release and entry_release == fingerprint.release_key:
                score += 0.6
                reasons.append(f"same kernel release {fingerprint.release}")
            else:
                if entry_version and entry_version[0] == fingerprint.version[0]:
                    if entry_version[:2] == fingerprint.version[:2]:
                        score += 0.35
                        reasons.append(
                            f"same kernel version {'.'.join(str(v) for v in fingerprint.version[:2])}"
                        )
                    else:
                        score += 0.15
                        reasons.append(f"same major kernel {fingerprint.version[0]}")
                if (
                    entry_fp is not None
                    and fingerprint.flavor
                    and entry_fp.flavor == fingerprint.flavor
                ):
                    score += 0.1
                    reasons.append(f"same distribution flavor {fingerprint.flavor}")

            if entry_release:
                release_tokens = _token_set(entry_release)
                query_release_tokens = _token_set(fingerprint.release_key)
                if release_tokens and query_release_tokens:
                    overlap = len(release_tokens & query_release_tokens) / len(
                        release_tokens | query_release_tokens
                    )
                    score += 0.15 * overlap

            if entry.banner is not None:
                entry_tokens = _token_set(
                    canonical_banner(entry.banner).decode("latin-1", "replace")
                )
                if entry_tokens and query_tokens:
                    overlap = len(entry_tokens & query_tokens) / len(
                        entry_tokens | query_tokens
                    )
                    score += 0.2 * overlap
                    if overlap < 0.9:
                        reasons.append("banner build/date differs")

            score = min(score, 0.99)

        ranked.append(
            Candidate(
                location=entry.location,
                source=entry.source,
                score=round(score, 3),
                exact=exact,
                reasons=reasons,
                banner=entry.banner,
                release=entry.release or (entry_fp.release if entry_fp else None),
                arch=entry.arch or (entry_fp.arch if entry_fp else None),
            )
        )

    ranked.sort(key=lambda candidate: (candidate.exact, candidate.score), reverse=True)
    return ranked[:limit]


def parse_catalog_data(
    data: Dict[str, Any], base_url: Optional[str] = None, source: str = "remote-catalog"
) -> List[CatalogEntry]:
    """Parses a fingerprint catalog document.

    Supports two formats:

    * legacy identifier catalog (version ``1``)::

        {"version": 1, "linux": {"<base64 banner>": ["isf-url", ...]}}

    * fingerprint catalog (version ``2``)::

        {"version": 2, "linux": [
            {"banner": "Linux version ...", "release": "6.8.0-...",
             "arch": "x86_64", "isf": "https://.../kernel.json"}
        ]}

    Relative ISF URLs are resolved against ``base_url``.
    """
    entries: List[CatalogEntry] = []
    version = data.get("version", 0)

    def resolve(location: str) -> str:
        if base_url and not urllib.parse.urlparse(location).scheme:
            return urllib.parse.urljoin(base_url, location)
        return location

    if version == 1:
        for operating_system in constants.OS_CATEGORIES:
            category = data.get(operating_system)
            if not isinstance(category, dict):
                continue
            for encoded_banner, locations in category.items():
                try:
                    banner = canonical_banner(base64.b64decode(encoded_banner))
                except (ValueError, TypeError):
                    continue
                fp = (
                    try_parse_linux_banner(banner)
                    if operating_system == "linux"
                    else None
                )
                if isinstance(locations, str):
                    locations = [locations]
                for location in locations or []:
                    entries.append(
                        CatalogEntry(
                            location=resolve(str(location)),
                            source=f"{source}:v1:{operating_system}",
                            banner=banner,
                            release=fp.release if fp else None,
                            arch=fp.arch if fp else None,
                            fingerprint_id=fp.fingerprint_id if fp else None,
                        )
                    )
        for additional in data.get("additional", []) or []:
            try:
                sub_data = fetch_json_url(str(additional))
                entries.extend(
                    parse_catalog_data(
                        sub_data, base_url=str(additional), source=source
                    )
                )
            except Exception as exc:  # noqa: BLE001 - catalog additions are best effort
                vollog.debug(f"Unable to read additional catalog {additional}: {exc}")
        return entries

    if version == CATALOG_FORMAT_VERSION or "entries" in data:
        raw_entries: List[Dict[str, Any]] = []
        for operating_system in constants.OS_CATEGORIES:
            category = data.get(operating_system)
            if isinstance(category, list):
                raw_entries.extend(category)
        if isinstance(data.get("entries"), list):
            raw_entries.extend(data["entries"])

        for item in raw_entries:
            if not isinstance(item, dict):
                continue
            location = item.get("isf") or item.get("url") or item.get("location")
            if not location:
                continue
            banner_value = item.get("banner") or item.get("identifier")
            banner: Optional[bytes] = None
            if isinstance(banner_value, str):
                if (
                    item.get("banner_encoding") == "base64"
                    or item.get("encoding") == "base64"
                ):
                    try:
                        banner = canonical_banner(base64.b64decode(banner_value))
                    except (ValueError, TypeError):
                        banner = None
                else:
                    banner = canonical_banner(banner_value)
            fp = try_parse_linux_banner(banner) if banner is not None else None
            entries.append(
                CatalogEntry(
                    location=resolve(str(location)),
                    source=f"{source}:v2",
                    banner=banner,
                    release=item.get("release") or (fp.release if fp else None),
                    arch=item.get("arch") or (fp.arch if fp else None),
                    fingerprint_id=item.get("fingerprint")
                    or (fp.fingerprint_id if fp else None),
                    sha256=item.get("sha256"),
                )
            )
        return entries

    raise ValueError(f"Unsupported fingerprint catalog format version: {version!r}")


def fetch_json_url(url: str, timeout: Optional[float] = None) -> Dict[str, Any]:
    """Fetches and JSON-decodes ``url`` with an explicit timeout.

    Respects :data:`volatility3.framework.constants.OFFLINE` and raises
    :class:`exceptions.OfflineException` for http(s) URLs while offline.
    """
    parsed = urllib.parse.urlparse(url)
    if constants.OFFLINE and parsed.scheme in ("http", "https"):
        raise exceptions.OfflineException(url)
    request = urllib.request.Request(
        url, headers={"User-Agent": "Volatility3-SymbolAutoMatcher/2"}
    )
    with urllib.request.urlopen(  # noqa: S310 - URL comes from configured catalog
        request, timeout=timeout if timeout is not None else constants.DOWNLOAD_TIMEOUT
    ) as response:
        raw = response.read()
    return json.loads(raw.decode("utf-8"))


class FingerprintCatalog:
    """In-memory collection of :class:`CatalogEntry` objects."""

    def __init__(self) -> None:
        self.entries: List[CatalogEntry] = []
        self._seen: set = set()

    def add(self, entry: CatalogEntry) -> bool:
        key = (entry.location, entry.fingerprint_id or (entry.banner or b"").hex())
        if key in self._seen:
            return False
        self._seen.add(key)
        self.entries.append(entry)
        return True

    def add_identifier_mapping(
        self, mapping: Dict[bytes, str], source: str = "identifier-cache"
    ) -> int:
        count = 0
        for banner, location in mapping.items():
            if not banner or not location:
                continue
            canonical = canonical_banner(banner)
            fp = try_parse_linux_banner(canonical)
            if fp is None and not isinstance(banner, bytes):
                continue
            if self.add(
                CatalogEntry(
                    location=location,
                    source=source,
                    banner=canonical if fp is not None else bytes(banner),
                    release=fp.release if fp else None,
                    arch=fp.arch if fp else None,
                    fingerprint_id=fp.fingerprint_id if fp else None,
                )
            ):
                count += 1
        return count

    def load_remote(
        self, url: str, timeout: Optional[float] = None
    ) -> Tuple[int, Dict[str, Any]]:
        data = fetch_json_url(url, timeout=timeout)
        entries = parse_catalog_data(data, base_url=url, source=f"remote:{url}")
        count = 0
        for entry in entries:
            if self.add(entry):
                count += 1
        return count, data

    def load_data(
        self,
        data: Dict[str, Any],
        source: str = "catalog-cache",
        base_url: Optional[str] = None,
    ) -> int:
        count = 0
        for entry in parse_catalog_data(data, base_url=base_url, source=source):
            if self.add(entry):
                count += 1
        return count

    def exact_matches(self, fingerprint: KernelFingerprint) -> List[CatalogEntry]:
        result: List[CatalogEntry] = []
        for entry in self.entries:
            if entry.fingerprint_id == fingerprint.fingerprint_id:
                result.append(entry)
            elif (
                entry.banner is not None
                and canonical_banner(entry.banner) == fingerprint.banner
            ):
                result.append(entry)
        return result

    def candidates(
        self, fingerprint: KernelFingerprint, limit: int = 10
    ) -> List[Candidate]:
        return rank_candidates(fingerprint, self.entries, limit=limit)

    def serialize_catalog(self) -> Dict[str, Any]:
        """Serialises the indexed entries as a version-2 catalog document.

        Locations are emitted as-is (always absolute URIs for entries loaded
        through :func:`parse_catalog_data` with a ``base_url``), so a later
        offline load of the cached catalog remains directly usable.
        """
        items: List[Dict[str, Any]] = []
        for entry in self.entries:
            if entry.banner is None:
                continue
            item: Dict[str, Any] = {
                "banner": canonical_banner(entry.banner).decode("latin-1", "replace"),
                "isf": entry.location,
            }
            if entry.release:
                item["release"] = entry.release
            if entry.arch:
                item["arch"] = entry.arch
            if entry.fingerprint_id:
                item["fingerprint"] = entry.fingerprint_id
            if entry.sha256:
                item["sha256"] = entry.sha256
            items.append(item)
        return {"version": CATALOG_FORMAT_VERSION, "os": "linux", "linux": items}


def cache_data_filename(url: str) -> str:
    """Returns the ResourceAccessor download-cache filename for ``url``."""
    return os.path.join(
        constants.CACHE_PATH,
        "data_"
        + hashlib.sha512(bytes(url, "raw_unicode_escape")).hexdigest()
        + ".cache",
    )


def _decompress_bytes(data: bytes, url: str) -> bytes:
    lower_url = url.lower().split("?", 1)[0]
    try:
        if lower_url.endswith(".xz"):
            return lzma.decompress(data)
        if lower_url.endswith(".bz2"):
            return bz2.decompress(data)
        if lower_url.endswith((".gz", ".gzip")):
            return gzip.decompress(data)
    except (OSError, EOFError, lzma.LZMAError, bz2.BZ2Error, gzip.BadGzipFile) as exc:
        vollog.debug(f"Decompression failed for cached resource {url}: {exc}")
    return data


def load_isf_json(location: str) -> Tuple[Dict[str, Any], bytes]:
    """Loads an ISF document from ``location``.

    Remote resources are fetched through :class:`ResourceAccessor` (which also
    populates the shared download cache).  If the network fetch fails but a
    previously downloaded copy exists in the ResourceAccessor cache, that copy
    is used so matching can degrade to offline operation.

    Returns:
        A tuple of ``(json_object, raw_decompressed_bytes)``.
    """
    if not urllib.parse.urlparse(location).scheme:
        raise ValueError(f"ISF location is not a URI: {location!r}")
    try:
        with resources.ResourceAccessor().open(location) as file_pointer:
            raw = file_pointer.read()
        return json.loads(raw.decode("utf-8")), raw
    except Exception as exc:  # noqa: BLE001 - fall back to local download cache
        cached = cache_data_filename(location)
        if os.path.exists(cached):
            vollog.info(
                f"Fetching ISF {location} failed ({exc}); using cached download {cached}"
            )
            with open(cached, "rb") as file_pointer:
                raw = file_pointer.read()
            raw = _decompress_bytes(raw, location)
            return json.loads(raw.decode("utf-8")), raw
        raise


def extract_linux_banner(json_object: Dict[str, Any]) -> Optional[bytes]:
    """Extracts the embedded ``linux_banner`` constant from a Linux ISF."""
    constant_data = (
        json_object.get("symbols", {}).get("linux_banner", {}).get("constant_data")
    )
    if not constant_data:
        return None
    try:
        return canonical_banner(base64.b64decode(constant_data))
    except (ValueError, TypeError):
        return None


def validate_isf_object(
    json_object: Dict[str, Any],
    expected_banner: bytes,
    location: str,
    raw_bytes: Optional[bytes] = None,
    required_symbols: Sequence[str] = ("init_task",),
    page_table_symbols: Sequence[str] = (
        "init_top_pgt",
        "init_level4_pgt",
        "swapper_pg_dir",
    ),
) -> ValidationResult:
    """Strictly validates that an ISF belongs to the expected kernel banner."""
    expected_canonical = canonical_banner(expected_banner)
    isf_banner = extract_linux_banner(json_object)
    symbol_names = set(json_object.get("symbols", {}).keys())
    missing = [name for name in required_symbols if name not in symbol_names]
    has_page_table = any(name in symbol_names for name in page_table_symbols)

    result = ValidationResult(
        ok=False,
        location=location,
        expected_banner=expected_canonical,
        isf_banner=isf_banner,
        symbol_count=len(symbol_names),
        missing_symbols=missing,
        json_object=json_object,
        raw_bytes=raw_bytes,
    )

    if not json_object.get("metadata"):
        result.reason = "ISF has no metadata section"
        return result
    if isf_banner is None:
        result.reason = (
            "ISF does not contain a symbols.linux_banner.constant_data entry"
        )
        return result
    if canonical_banner(isf_banner) != expected_canonical:
        result.reason = (
            "banner mismatch: image reports "
            f"{expected_canonical.decode('latin-1', 'replace')[:160]!r}, "
            f"ISF reports {canonical_banner(isf_banner).decode('latin-1', 'replace')[:160]!r}"
        )
        return result
    if missing:
        result.reason = f"ISF is missing required kernel symbols: {', '.join(missing)}"
        return result
    if not has_page_table:
        result.reason = (
            "ISF contains none of the expected page-table symbols "
            f"({', '.join(page_table_symbols)})"
        )
        return result

    result.ok = True
    return result


def validate_isf(
    location: str,
    expected_banner: bytes,
    required_symbols: Sequence[str] = ("init_task",),
) -> ValidationResult:
    """Loads and validates the ISF at ``location`` against ``expected_banner``."""
    try:
        json_object, raw = load_isf_json(location)
    except Exception as exc:  # noqa: BLE001 - report as a failed validation
        return ValidationResult(
            ok=False,
            location=location,
            expected_banner=canonical_banner(expected_banner),
            reason=f"unable to load ISF: {exc}",
        )
    return validate_isf_object(
        json_object,
        expected_banner,
        location,
        raw_bytes=raw,
        required_symbols=required_symbols,
    )


def safe_symbol_filename(fingerprint: KernelFingerprint) -> str:
    release = (
        re.sub(r"[^A-Za-z0-9._-]+", "_", fingerprint.release).strip("_") or "kernel"
    )
    return f"auto-{fingerprint.fingerprint_id[:16]}-{release}.json"


def install_isf_to_cache(
    validation: ValidationResult,
    fingerprint: KernelFingerprint,
    cache_symbols_dir: Optional[str] = None,
) -> str:
    """Persists a downloaded ISF into the user symbol cache as a local file.

    The returned ``file://`` URI is used as the resolved location so that all
    downstream Volatility components (symbol table construction, the SQLite
    identifier cache, offline runs) work without further network access.
    """
    target_dir = cache_symbols_dir or os.path.join(
        constants.CACHE_PATH, AUTO_SYMBOL_SUBDIR
    )
    os.makedirs(target_dir, exist_ok=True)
    target_path = os.path.join(target_dir, safe_symbol_filename(fingerprint))
    if validation.raw_bytes is not None:
        payload = validation.raw_bytes
    elif validation.json_object is not None:
        payload = json.dumps(validation.json_object, sort_keys=True).encode("utf-8")
    else:
        raise ValueError("Validation result contains no ISF content to install")
    if not os.path.exists(target_path) or os.path.getsize(target_path) != len(payload):
        temporary_path = target_path + ".tmp"
        with open(temporary_path, "wb") as file_pointer:
            file_pointer.write(payload)
        os.replace(temporary_path, target_path)
    return pathlib_as_uri(target_path)


def pathlib_as_uri(path: str) -> str:
    import pathlib

    return pathlib.Path(os.path.abspath(path)).as_uri()
