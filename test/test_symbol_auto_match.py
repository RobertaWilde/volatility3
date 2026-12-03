"""Acceptance tests for automatic kernel symbol-table matching.

These tests build self-contained Linux memory-image fixtures (raw files that
contain realistic kernel banners), a local HTTP fingerprint catalog and
schema-valid minimal ISF files.  They verify the task acceptance criteria:

* three different kernel fingerprints are matched automatically and their ISF
  tables are constructed;
* a fingerprint with no exact match fails with ranked candidates and
  validation details instead of applying another kernel's symbols;
* catalog/download failures degrade to local/cached symbol tables;
* the whole flow works through ``vol.py`` with a normal plugin that declares
  the standard TranslationLayer/SymbolTable requirements.
"""

import base64
import functools
import http.server
import json
import os
import pathlib
import socket
import subprocess
import sys
import threading
import urllib.parse

import pytest

from volatility3.framework import constants, contexts, interfaces
from volatility3.framework.automagic import symbol_matcher
from volatility3.framework.layers import physical
from volatility3.framework.symbols import fingerprint
from volatility3.framework.symbols.linux import LinuxKernelIntermedSymbols
import volatility3.framework.symbols.linux.extensions.network  # noqa: F401

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]

REQUIRED_LINUX_TYPES = [
    "file",
    "list_head",
    "hlist_head",
    "mm_struct",
    "super_block",
    "task_struct",
    "vm_area_struct",
    "qstr",
    "dentry",
    "fs_struct",
    "files_struct",
    "kobject",
    "cred",
    "inode",
    "idr",
    "address_space",
    "page",
    "vfsmount",
    "net",
    "socket",
    "sock",
    "inet_sock",
    "unix_sock",
]

KERNELS = [
    {
        "slug": "linux-6.8.0-45-generic",
        "release": "6.8.0-45-generic",
        "banner": (
            "Linux version 6.8.0-45-generic (buildd@lcy02-amd64-01) "
            "(x86_64-linux-gnu-gcc-13 (Ubuntu 13.2.0-23ubuntu4) 13.2.0) "
            "#45-Ubuntu SMP PREEMPT_DYNAMIC Thu Aug  8 12:00:00 UTC 2024 "
            "x86_64 GNU/Linux"
        ),
        "pgt": "init_top_pgt",
        "pgt_addr": 0xFFFFFFFF81400000,
        "init_task_addr": 0xFFFFFFFF82E00000,
    },
    {
        "slug": "linux-6.1.0-21-amd64",
        "release": "6.1.0-21-amd64",
        "banner": (
            "Linux version 6.1.0-21-amd64 (debian-kernel@lists.debian.org) "
            "(x86_64-linux-gnu-gcc-12 (Debian 12.2.0-14) 12.2.0) "
            "#1 SMP PREEMPT_DYNAMIC Debian 6.1.90-1 (2024-07-11) x86_64 GNU/Linux"
        ),
        "pgt": "init_top_pgt",
        "pgt_addr": 0xFFFFFFFF81200000,
        "init_task_addr": 0xFFFFFFFF82C00000,
    },
    {
        "slug": "linux-5.15.0-91-generic",
        "release": "5.15.0-91-generic",
        "banner": (
            "Linux version 5.15.0-91-generic (buildd@lcy02-amd64-02) "
            "(gcc-11 (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0) "
            "#91-Ubuntu SMP Tue Jan 23 18:12:54 UTC 2024 x86_64 GNU/Linux"
        ),
        "pgt": "init_top_pgt",
        "pgt_addr": 0xFFFFFFFF81000000,
        "init_task_addr": 0xFFFFFFFF82A00000,
    },
]

MISMATCH_BANNER = (
    "Linux version 6.8.0-99-generic (buildd@build09) "
    "(x86_64-linux-gnu-gcc-13 (Ubuntu 13.2.0-23ubuntu4) 13.2.0) "
    "#99-Ubuntu SMP Mon Sep  2 10:00:00 UTC 2024 x86_64 GNU/Linux"
)

# A same-release-but-different-build catalog entry used to prove that release
# similarity alone is never accepted: the embedded ISF banner differs.
NEAR_WRONG_BANNER = (
    "Linux version 6.8.0-45-generic (buildd@build09) "
    "(x86_64-linux-gnu-gcc-13) #45-Ubuntu SMP PREEMPT "
    "Mon Sep  2 09:00:00 UTC 2024 x86_64 GNU/Linux"
)

ACCEPTANCE_PLUGIN_SOURCE = '''
from typing import List

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements


class SymbolAcceptance(interfaces.plugins.PluginInterface):
    """Minimal plugin that consumes the standard kernel symbol requirement."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.TranslationLayerRequirement(
                name="primary", description="Memory layer to analyse"
            ),
            requirements.SymbolTableRequirement(
                name="kernel", description="Kernel symbol table"
            ),
        ]

    def _generator(self):
        table_name = self.config["kernel"]
        table = self.context.symbol_space[table_name]
        yield 0, (
            table_name,
            table.producer.name,
            table.producer.version_string,
            hex(table.get_symbol("init_top_pgt").address),
        )

    def run(self):
        return renderers.TreeGrid(
            [
                ("Table", str),
                ("Producer", str),
                ("Version", str),
                ("InitTopPgt", str),
            ],
            self._generator(),
        )
'''


def pointer_type(name: str = "unsigned long") -> dict:
    return {"kind": "pointer", "subtype": {"kind": "base", "name": name}}


def build_isf(
    banner_text: str,
    pgt_name: str = "init_top_pgt",
    pgt_addr: int = 0xFFFFFFFF81400000,
    init_task_addr: int = 0xFFFFFFFF82E00000,
) -> dict:
    """Builds a schema-valid minimal Linux ISF whose linux_banner matches."""
    banner_bytes = banner_text.encode("latin-1")
    user_types = {
        name: {"kind": "struct", "size": 1, "fields": {}}
        for name in REQUIRED_LINUX_TYPES
    }
    user_types["list_head"] = {
        "kind": "struct",
        "size": 16,
        "fields": {
            "next": {"offset": 0, "type": pointer_type()},
            "prev": {"offset": 8, "type": pointer_type()},
        },
    }
    user_types["task_struct"] = {
        "kind": "struct",
        "size": 0x2000,
        "fields": {
            "comm": {
                "offset": 0,
                "type": {
                    "kind": "array",
                    "count": 16,
                    "subtype": {"kind": "base", "name": "char"},
                },
            },
            "pid": {"offset": 0x100, "type": {"kind": "base", "name": "int"}},
            "state": {
                "offset": 0x104,
                "type": {"kind": "base", "name": "unsigned int"},
            },
            "active_mm": {"offset": 0x110, "type": pointer_type()},
            "tasks": {"offset": 0x120, "type": {"kind": "struct", "name": "list_head"}},
            "files": {"offset": 0x180, "type": pointer_type()},
        },
    }
    return {
        "base_types": {
            "char": {"endian": "little", "kind": "char", "signed": True, "size": 1},
            "unsigned char": {
                "endian": "little",
                "kind": "int",
                "signed": False,
                "size": 1,
            },
            "int": {"endian": "little", "kind": "int", "signed": True, "size": 4},
            "unsigned int": {
                "endian": "little",
                "kind": "int",
                "signed": False,
                "size": 4,
            },
            "unsigned long": {
                "endian": "little",
                "kind": "int",
                "signed": False,
                "size": 8,
            },
            "pointer": {"endian": "little", "kind": "int", "signed": False, "size": 8},
        },
        "enums": {},
        "metadata": {
            "format": "6.1.0",
            "producer": {
                "name": "acceptance-fixture",
                "version": "1.0",
                "datetime": "2026-12-04T00:00:00",
            },
        },
        "symbols": {
            "linux_banner": {
                "address": 0xFFFFFFFF81000000,
                "constant_data": base64.b64encode(banner_bytes).decode("ascii"),
            },
            "init_task": {"address": init_task_addr},
            pgt_name: {"address": pgt_addr},
            "init_mm": {"address": 0xFFFFFFFF82D00000},
            "init_files": {"address": 0xFFFFFFFF82C00000},
        },
        "user_types": user_types,
    }


def write_image(
    path: pathlib.Path, banner_text: str, offset: int = 0x2000, size: int = 0x40000
) -> None:
    data = bytearray(size)
    payload = banner_text.encode("latin-1") + b"\x00"
    data[offset : offset + len(payload)] = payload
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(data))


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def _free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


@pytest.fixture(scope="module")
def catalog_server(tmp_path_factory):
    root = tmp_path_factory.mktemp("symbol-www")
    isf_dir = root / "isf"
    isf_dir.mkdir()
    catalog_entries = []
    for kernel in KERNELS:
        isf = build_isf(
            kernel["banner"],
            pgt_name=kernel["pgt"],
            pgt_addr=kernel["pgt_addr"],
            init_task_addr=kernel["init_task_addr"],
        )
        isf_path = isf_dir / f"{kernel['slug']}.json"
        isf_path.write_text(json.dumps(isf), encoding="utf-8")
        catalog_entries.append(
            {
                "banner": kernel["banner"],
                "release": kernel["release"],
                "arch": "x86_64",
                "isf": f"isf/{kernel['slug']}.json",
            }
        )
    wrong_isf = build_isf(NEAR_WRONG_BANNER)
    (isf_dir / "linux-6.8.0-45-generic-rebuild.json").write_text(
        json.dumps(wrong_isf), encoding="utf-8"
    )
    catalog_entries.append(
        {
            "banner": NEAR_WRONG_BANNER,
            "release": "6.8.0-45-generic",
            "arch": "x86_64",
            "isf": "isf/linux-6.8.0-45-generic-rebuild.json",
        }
    )
    catalog = {"version": 2, "os": "linux", "linux": catalog_entries}
    (root / "catalog.json").write_text(json.dumps(catalog), encoding="utf-8")

    handler = functools.partial(_QuietHandler, directory=str(root))
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{httpd.server_port}"
    try:
        yield base_url, root
    finally:
        httpd.shutdown()
        httpd.server_close()


@pytest.fixture
def plugin_dir(tmp_path):
    directory = tmp_path / "plugins"
    directory.mkdir()
    (directory / "symaccept.py").write_text(ACCEPTANCE_PLUGIN_SOURCE, encoding="utf-8")
    return directory


@pytest.fixture
def isolated_cache(tmp_path, monkeypatch):
    cache_home = tmp_path / "v3cache"
    cache_home.mkdir()
    monkeypatch.setattr(constants, "CACHE_PATH", str(cache_home))
    symbol_matcher.reset_shared_resolver()
    yield tmp_path, cache_home
    symbol_matcher.reset_shared_resolver()


def test_banner_fingerprint_parsing():
    for kernel in KERNELS:
        fp = fingerprint.parse_linux_banner(kernel["banner"].encode("latin-1"))
        assert fp.release == kernel["release"]
        assert fp.arch == "x86_64"
        assert fp.version[0] == int(kernel["release"].split(".")[0])
        assert fp.fingerprint_id and len(fp.fingerprint_id) == 64


def test_three_images_auto_match_and_construct(catalog_server, isolated_cache):
    base_url, _root = catalog_server
    tmp_path, cache_home = isolated_cache
    db_path = tmp_path / "db" / "identifier.cache"

    for kernel in KERNELS:
        image_path = tmp_path / "images" / f"{kernel['slug']}.raw"
        write_image(image_path, kernel["banner"])

        resolver = symbol_matcher.SymbolResolver(
            cache_file=str(db_path),
            catalog_url=f"{base_url}/catalog.json",
        )
        try:
            result = resolver.resolve(kernel["banner"].encode("latin-1"))
            assert result.matched, kernel["slug"]
            assert result.location is not None
            assert result.location.startswith("file://"), result.location
            installed = pathlib.Path(urllib.parse.urlparse(result.location).path)
            assert installed.exists()

            validation = fingerprint.validate_isf(
                result.location, kernel["banner"].encode("latin-1")
            )
            assert validation.ok, validation.reason

            ctx = contexts.Context()
            table = LinuxKernelIntermedSymbols(
                ctx,
                f"cfg.{kernel['slug']}",
                name=f"tab_{kernel['slug'][:12]}",
                isf_url=result.location,
            )
            assert "init_task" in table.symbols
            assert kernel["pgt"] in table.symbols
            assert table.producer.name == "acceptance-fixture"
        finally:
            resolver.close()


def test_mismatch_raises_with_ranked_candidates(catalog_server, isolated_cache):
    base_url, _root = catalog_server
    tmp_path, _cache_home = isolated_cache
    image_path = tmp_path / "images" / "mismatch.raw"
    write_image(image_path, MISMATCH_BANNER)

    ctx = contexts.Context()
    layer_name = "probe_file"
    config_path = f"automagic.SymbolAutoMatcher.{layer_name}"
    ctx.config[interfaces.configuration.path_join(config_path, "location")] = (
        image_path.as_uri()
    )
    file_layer = physical.FileLayer(ctx, config_path, layer_name)
    ctx.add_layer(file_layer)

    banners = symbol_matcher.scan_linux_banners(ctx, layer_name)
    assert any(b"6.8.0-99-generic" in banner for _offset, banner in banners)

    resolver = symbol_matcher.SymbolResolver(
        cache_file=str(tmp_path / "db" / "identifier.cache"),
        catalog_url=f"{base_url}/catalog.json",
    )
    try:
        with pytest.raises(fingerprint.SymbolMismatchError) as excinfo:
            symbol_matcher.find_and_resolve(ctx, layer_name, resolver)
    finally:
        resolver.close()

    error = excinfo.value
    assert error.fingerprint is not None
    assert error.fingerprint.release == "6.8.0-99-generic"
    assert len(error.candidates) >= 2
    report = error.candidate_report()
    assert "Requested kernel fingerprint" in report
    assert "6.8.0-45-generic" in report
    assert "validation failed" in report
    assert "Refusing to use a symbol table" in report
    # Candidates remain remote offers; no wrong table is ever returned as a match.
    assert all(
        not candidate.location.startswith("file://") for candidate in error.candidates
    )


def test_download_failure_degrades_to_local_symbols(tmp_path, monkeypatch):
    cache_home = tmp_path / "v3cache"
    cache_home.mkdir()
    monkeypatch.setattr(constants, "CACHE_PATH", str(cache_home))

    local_symbols = tmp_path / "local-symbols"
    local_symbols.mkdir()
    for kernel in KERNELS:
        isf = build_isf(
            kernel["banner"],
            pgt_name=kernel["pgt"],
            pgt_addr=kernel["pgt_addr"],
            init_task_addr=kernel["init_task_addr"],
        )
        (local_symbols / f"{kernel['slug']}.json").write_text(
            json.dumps(isf), encoding="utf-8"
        )

    dead_url = f"http://127.0.0.1:{_free_port()}/catalog.json"
    resolver = symbol_matcher.SymbolResolver(
        cache_file=str(tmp_path / "db" / "identifier.cache"),
        symbol_dirs=[str(local_symbols)],
        catalog_url=dead_url,
    )
    try:
        # The catalog endpoint is unreachable: the failure must be recorded as
        # degradation rather than aborting resolution.
        assert resolver.load_remote_catalog() is False
        assert resolver.degraded is True
        assert any("catalog" in warning for warning in resolver.warnings)
        for kernel in KERNELS:
            result = resolver.resolve(kernel["banner"].encode("latin-1"))
            assert result.matched, kernel["slug"]
            assert result.degraded is True
            assert result.location.startswith(local_symbols.as_uri())
    finally:
        resolver.close()


def test_offline_mode_reuses_downloaded_symbols(catalog_server, isolated_cache):
    base_url, _root = catalog_server
    tmp_path, cache_home = isolated_cache
    db_path = tmp_path / "db" / "identifier.cache"
    kernel = KERNELS[0]

    online_resolver = symbol_matcher.SymbolResolver(
        cache_file=str(db_path), catalog_url=f"{base_url}/catalog.json"
    )
    try:
        online_result = online_resolver.resolve(kernel["banner"].encode("latin-1"))
        assert online_result.matched
        installed = pathlib.Path(urllib.parse.urlparse(online_result.location).path)
        assert str(installed).startswith(str(cache_home))
    finally:
        online_resolver.close()

    offline_resolver = symbol_matcher.SymbolResolver(
        cache_file=str(db_path),
        catalog_url=f"{base_url}/catalog.json",
        offline=True,
    )
    try:
        assert offline_resolver.load_remote_catalog() is False
        assert offline_resolver.degraded is True
        result = offline_resolver.resolve(kernel["banner"].encode("latin-1"))
        assert result.matched
        assert result.location == online_result.location
    finally:
        offline_resolver.close()


def _run_vol(
    image: pathlib.Path,
    catalog_url: str,
    plugin_dir: pathlib.Path,
    cache_dir: pathlib.Path,
    plugin: str,
):
    cmd = [
        sys.executable,
        str(REPO_ROOT / "vol.py"),
        "--cache-path",
        str(cache_dir),
        "-u",
        catalog_url,
        "-p",
        str(plugin_dir),
        "-f",
        str(image),
        "-r",
        "json",
        plugin,
    ]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        timeout=180,
    )


def test_cli_three_images_auto_match(catalog_server, plugin_dir, tmp_path):
    base_url, _root = catalog_server
    cache_dir = tmp_path / "cli-cache"
    cache_dir.mkdir()

    for kernel in KERNELS:
        image_path = tmp_path / "images" / f"{kernel['slug']}.raw"
        write_image(image_path, kernel["banner"])
        completed = _run_vol(
            image_path,
            f"{base_url}/catalog.json",
            plugin_dir,
            cache_dir,
            "symaccept.SymbolAcceptance",
        )
        stdout = completed.stdout.decode("utf-8", "replace")
        stderr = completed.stderr.decode("utf-8", "replace")
        assert completed.returncode == 0, (
            f"{kernel['slug']} failed\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
        )
        assert "acceptance-fixture" in stdout, stdout
        # The kernel symbol table carries the Intel32e address mask (same value
        # the built-in LinuxSymbolFinder assigns from the stacked layer).
        masked_address = kernel["pgt_addr"] & 0xFFFFFFFFFFFF
        assert f"0x{masked_address:x}" in stdout, stdout


def test_cli_mismatch_must_error_with_candidates(catalog_server, plugin_dir, tmp_path):
    base_url, _root = catalog_server
    cache_dir = tmp_path / "cli-cache-mismatch"
    cache_dir.mkdir()
    image_path = tmp_path / "images" / "mismatch.raw"
    write_image(image_path, MISMATCH_BANNER)

    completed = _run_vol(
        image_path,
        f"{base_url}/catalog.json",
        plugin_dir,
        cache_dir,
        "symaccept.SymbolAcceptance",
    )
    stdout = completed.stdout.decode("utf-8", "replace")
    stderr = completed.stderr.decode("utf-8", "replace")
    combined = stdout + stderr

    assert completed.returncode != 0
    assert "6.8.0-45-generic" in combined
    assert (
        "Symbol table automatic matching failed" in combined
        or "Automatic symbol table matching failed" in combined
    )
    assert "candidate" in combined.lower()
    # The wrong-version table must never be produced as a result row.
    assert "InitTopPgt" not in stdout
