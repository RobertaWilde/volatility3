import os
import struct
import subprocess
import sys
import statistics
import threading
import time
import types
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import pytest

from volatility3.framework import contexts, interfaces
from volatility3.framework.layers.scanners import MultiStringScanner
from volatility3.plugins.linux import hidden_process_detector as hpd
from volatility3.plugins.linux import psscan


PTR_SIZE = 8
TASKS_OFFSET = 0x0080
PID_OFFSET = 0x0100
TGID_OFFSET = 0x0104
REAL_PARENT_OFFSET = 0x0108
COMM_OFFSET = 0x0120
FLAGS_OFFSET = 0x0130
MM_OFFSET = 0x0138
ACTIVE_MM_OFFSET = 0x0140
SCHED_CLASS_OFFSET = 0x0148
EXIT_STATE_OFFSET = 0x0150

IMAGE_SIZE = 0x100000
PARENT_BASE = 0x7000
INIT_TASK_BASE = 0x8000
NORMAL_BASE = 0x10000
KERNEL_THREAD_BASE = 0x20000
FORGED_BASE = 0x30000
UNLINKED_BASE = 0x40000

NORMAL_MM = 0x90000
FORGED_MM_A = 0x91000
FORGED_MM_B = 0x92000
UNLINKED_MM = 0x93000

ANCHOR_VALUE = 0x5151_0000_0000_0001
ANCHOR = struct.pack("<Q", ANCHOR_VALUE)

LAYOUT = hpd.TaskLayout(
    pointer_size=PTR_SIZE,
    endian="little",
    comm_length=16,
    pf_kthread=hpd.PF_KTHREAD,
    pid_max=hpd.PID_MAX_LIMIT,
    tasks=TASKS_OFFSET,
    pid=PID_OFFSET,
    tgid=TGID_OFFSET,
    real_parent=REAL_PARENT_OFFSET,
    comm=COMM_OFFSET,
    flags=FLAGS_OFFSET,
    mm=MM_OFFSET,
    active_mm=ACTIVE_MM_OFFSET,
    sched_class=SCHED_CLASS_OFFSET,
    exit_state=EXIT_STATE_OFFSET,
)


class SyntheticImage:
    def __init__(self, size: int = IMAGE_SIZE) -> None:
        self.data = bytearray(size)

    def write_bytes(self, offset: int, value: bytes) -> None:
        self.data[offset : offset + len(value)] = value

    def write_u32(self, offset: int, value: int) -> None:
        self.write_bytes(offset, struct.pack("<I", value & 0xFFFFFFFF))

    def write_u64(self, offset: int, value: int) -> None:
        self.write_bytes(offset, struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF))

    def write_comm(self, base: int, name: str) -> None:
        raw = name.encode("utf-8", errors="replace")[:15]
        self.write_bytes(base + COMM_OFFSET, raw + b"\x00" * (16 - len(raw)))

    def write_task(
        self,
        base: int,
        pid: int,
        name: str,
        *,
        flags: int = 0,
        mm: int = 0,
        active_mm: int = 0,
        exit_state: int = 0,
        sched_class: int = ANCHOR_VALUE,
        parent_base: int = PARENT_BASE,
    ) -> None:
        self.write_u32(base + PID_OFFSET, pid)
        self.write_u32(base + TGID_OFFSET, pid)
        self.write_u64(base + REAL_PARENT_OFFSET, parent_base)
        self.write_comm(base, name)
        self.write_u32(base + FLAGS_OFFSET, flags)
        self.write_u64(base + MM_OFFSET, mm)
        self.write_u64(base + ACTIVE_MM_OFFSET, active_mm)
        self.write_u64(base + SCHED_CLASS_OFFSET, sched_class)
        self.write_u32(base + EXIT_STATE_OFFSET, exit_state)

    def link_tasks(
        self, base: int, next_base: Optional[int], prev_base: Optional[int]
    ) -> None:
        node = base + TASKS_OFFSET
        next_node = (
            INIT_TASK_BASE + TASKS_OFFSET
            if next_base is None
            else next_base + TASKS_OFFSET
        )
        prev_node = (
            INIT_TASK_BASE + TASKS_OFFSET
            if prev_base is None
            else prev_base + TASKS_OFFSET
        )
        self.write_u64(node, next_node)
        self.write_u64(node + PTR_SIZE, prev_node)


def build_four_class_image() -> SyntheticImage:
    image = SyntheticImage()

    # A stable parent PID source for all synthetic task records.
    image.write_u32(PARENT_BASE + PID_OFFSET, 1)

    image.write_task(
        NORMAL_BASE,
        1001,
        "normald",
        mm=NORMAL_MM,
        active_mm=NORMAL_MM,
    )
    image.write_task(
        KERNEL_THREAD_BASE,
        2002,
        "kworker/0:1",
        flags=hpd.PF_KTHREAD,
        mm=0,
        active_mm=0,
    )
    # Readable and linked, but mm/active_mm disagree and exit_state is invalid.
    image.write_task(
        FORGED_BASE,
        3003,
        "systemd",
        mm=FORGED_MM_A,
        active_mm=FORGED_MM_B,
        exit_state=0x99,
    )
    # A structurally valid task whose list node was removed from the chain.
    image.write_task(
        UNLINKED_BASE,
        4004,
        "hidden-agent",
        mm=UNLINKED_MM,
        active_mm=UNLINKED_MM,
    )

    # init_task.tasks is a circular list: head -> normal -> forged -> kthread.
    image.link_tasks(INIT_TASK_BASE, NORMAL_BASE, KERNEL_THREAD_BASE)
    image.link_tasks(NORMAL_BASE, FORGED_BASE, INIT_TASK_BASE)
    image.link_tasks(FORGED_BASE, KERNEL_THREAD_BASE, NORMAL_BASE)
    image.link_tasks(KERNEL_THREAD_BASE, INIT_TASK_BASE, FORGED_BASE)

    # The unlinked task still contains its old linkage values, but no chain
    # neighbor points back to its node.
    image.link_tasks(UNLINKED_BASE, KERNEL_THREAD_BASE, NORMAL_BASE)
    return image


def detect_fixture(workers: int = 1, limits: Optional[hpd.ScanLimits] = None):
    image = build_four_class_image()
    reader = hpd.ByteArrayMemory(image.data)
    return hpd.HiddenProcessDetector.detect_image(
        reader,
        LAYOUT,
        [ANCHOR],
        root_task_address=INIT_TASK_BASE,
        limits=limits,
        workers=workers,
    )


def paired_medians(
    baseline_callback, component_callback, repeats: int = 11
) -> Tuple[float, float]:
    """Measure both implementations in alternating, paired rounds."""
    baseline_callback()
    component_callback()
    baseline_samples: List[float] = []
    component_samples: List[float] = []
    for index in range(repeats):
        if index % 2 == 0:
            started = time.perf_counter()
            baseline_callback()
            baseline_samples.append(time.perf_counter() - started)

            started = time.perf_counter()
            component_callback()
            component_samples.append(time.perf_counter() - started)
        else:
            started = time.perf_counter()
            component_callback()
            component_samples.append(time.perf_counter() - started)

            started = time.perf_counter()
            baseline_callback()
            baseline_samples.append(time.perf_counter() - started)
    return statistics.median(baseline_samples), statistics.median(component_samples)


def test_four_object_classes_are_classified_correctly() -> None:
    report = detect_fixture()

    assert report.status == hpd.IntegrityStatus.OK
    assert report.observable is True
    assert report.errors == []
    by_pid = {observation.pid: observation for observation in report.observations}

    assert set(by_pid) == {1001, 2002, 3003, 4004}

    normal = by_pid[1001]
    assert normal.address == NORMAL_BASE
    assert normal.category == hpd.DetectionCategory.NORMAL
    assert normal.linked is True
    assert normal.scanned is True
    assert normal.kernel_thread is False
    assert normal.reportable is True
    assert normal.confidence >= 0.95

    unlinked = by_pid[4004]
    assert unlinked.address == UNLINKED_BASE
    assert unlinked.category == hpd.DetectionCategory.UNLINKED
    assert unlinked.linked is False
    assert unlinked.scanned is True
    assert unlinked.reportable is True
    assert unlinked.confidence >= 0.9

    forged = by_pid[3003]
    assert forged.address == FORGED_BASE
    assert forged.category == hpd.DetectionCategory.FORGED
    assert forged.linked is True
    assert forged.scanned is True
    assert forged.reportable is True
    assert any("mm and active_mm" in reason for reason in forged.reasons)
    assert any("known state" in reason for reason in forged.reasons)

    kernel_thread = by_pid[2002]
    assert kernel_thread.address == KERNEL_THREAD_BASE
    assert kernel_thread.category == hpd.DetectionCategory.KERNEL_THREAD
    assert kernel_thread.linked is True
    assert kernel_thread.scanned is True
    assert kernel_thread.kernel_thread is True
    assert kernel_thread.reportable is True
    assert kernel_thread.name == "kworker/0:1"

    categories = {observation.category for observation in report.findings}
    assert categories == {
        hpd.DetectionCategory.NORMAL,
        hpd.DetectionCategory.UNLINKED,
        hpd.DetectionCategory.FORGED,
        hpd.DetectionCategory.KERNEL_THREAD,
    }


def test_identity_contradiction_classifies_spoofed_process_as_forged() -> None:
    record = hpd.TaskRecord(
        address=NORMAL_BASE,
        pid=1001,
        tgid=1001,
        ppid=1,
        comm="login",
        flags=0,
        mm=NORMAL_MM,
        active_mm=NORMAL_MM,
        sched_class=ANCHOR_VALUE,
        exit_state=0,
        kernel_thread_flag=False,
    )
    identity = hpd.IdentityEvidence(
        comm="login",
        exe_basename="/usr/sbin/systemd",
        cmdline_basename="/usr/sbin/systemd",
    )

    observation = hpd.classify_task(
        record, linked=True, scanned=True, identity=identity
    )

    assert observation.category == hpd.DetectionCategory.FORGED
    assert observation.reportable is True
    assert any(
        "comm" in reason and "differs" in reason for reason in observation.reasons
    )


def test_kernel_thread_impersonation_with_user_mm_is_forged() -> None:
    record = hpd.TaskRecord(
        address=FORGED_BASE,
        pid=3003,
        tgid=3003,
        comm="kthreadd",
        flags=hpd.PF_KTHREAD,
        mm=FORGED_MM_A,
        active_mm=FORGED_MM_A,
        sched_class=ANCHOR_VALUE,
        exit_state=0,
        kernel_thread_flag=True,
    )

    observation = hpd.classify_task(record, linked=True, scanned=True)

    assert observation.category == hpd.DetectionCategory.FORGED
    assert observation.kernel_thread is False
    assert any("PF_KTHREAD" in reason for reason in observation.reasons)


class RecordingReader:
    def __init__(self, reader: hpd.ByteArrayMemory) -> None:
        self._reader = reader
        self.read_lengths = []
        self.lock = threading.Lock()

    @property
    def minimum_address(self) -> int:
        return self._reader.minimum_address

    @property
    def maximum_address(self) -> int:
        return self._reader.maximum_address

    def read(self, offset: int, length: int) -> bytes:
        with self.lock:
            self.read_lengths.append(length)
        return self._reader.read(offset, length)


def test_scan_buffer_has_hard_cap_and_reads_are_bounds_checked() -> None:
    image = build_four_class_image()
    reader = RecordingReader(hpd.ByteArrayMemory(image.data))
    limits = hpd.ScanLimits(chunk_size=4096, max_buffer_bytes=1024, max_workers=4)

    result = hpd.BoundedAnchorScanner(limits).scan(
        reader, 0, len(image.data), [ANCHOR], workers=4
    )

    assert result.errors == []
    assert result.peak_buffer_bytes <= 1024
    assert max(reader.read_lengths) <= 1024
    assert len(result.matches) == 4

    with pytest.raises(hpd.MemoryReadError):
        hpd.ByteArrayMemory(image.data).read(IMAGE_SIZE - 4, 16)

    with pytest.raises(ValueError):
        hpd.ScanLimits(max_buffer_bytes=hpd.HARD_MAX_BUFFER_BYTES + 1)

    with pytest.raises(ValueError):
        hpd.ScanLimits(chunk_size=0)


def test_truncated_image_and_broken_reader_fail_closed_without_raising() -> None:
    image = build_four_class_image()
    truncated_length = NORMAL_BASE + SCHED_CLASS_OFFSET + len(ANCHOR)
    truncated = hpd.ByteArrayMemory(bytes(image.data[:truncated_length]))

    report = hpd.HiddenProcessDetector.detect_image(
        truncated,
        LAYOUT,
        [ANCHOR],
        root_task_address=INIT_TASK_BASE,
        limits=hpd.ScanLimits(chunk_size=4096, max_buffer_bytes=4096),
        workers=2,
    )

    assert report.status in {
        hpd.IntegrityStatus.DEGRADED,
        hpd.IntegrityStatus.UNVERIFIABLE,
    }
    assert report.errors
    assert all(observation.address >= 0 for observation in report.observations)


class ExplodingReader:
    minimum_address = 0
    maximum_address = 1023

    def read(self, offset: int, length: int) -> bytes:
        raise RuntimeError("tampered kernel-backed reader")


def test_unreadable_reader_is_isolated_per_window() -> None:
    result = hpd.BoundedAnchorScanner(
        hpd.ScanLimits(chunk_size=64, max_buffer_bytes=64)
    ).scan(ExplodingReader(), 0, 1024, [ANCHOR], workers=4)

    assert result.matches == []
    assert result.errors
    assert all("tampered kernel-backed reader" in error for error in result.errors)

    report = hpd.HiddenProcessDetector.detect_image(
        ExplodingReader(),
        LAYOUT,
        [ANCHOR],
        limits=hpd.ScanLimits(chunk_size=64, max_buffer_bytes=64),
        workers=4,
    )
    assert report.observations == []
    assert report.errors


def test_missing_symbols_make_report_unverifiable_not_crash() -> None:
    incomplete_layout = hpd.TaskLayout(pointer_size=8)
    report = hpd.HiddenProcessDetector.detect_image(
        hpd.ByteArrayMemory(b"\x00" * 64),
        incomplete_layout,
        [ANCHOR],
    )

    assert report.status == hpd.IntegrityStatus.UNVERIFIABLE
    assert report.observable is False
    assert report.observations == []
    assert any("sched_class" in error for error in report.errors)


def test_tampered_task_chain_cycle_is_contained() -> None:
    image = build_four_class_image()
    cycle_node = NORMAL_BASE + TASKS_OFFSET
    image.write_u64(cycle_node, cycle_node)
    reader = hpd.ByteArrayMemory(image.data)

    chain = hpd.traverse_task_chain(reader, LAYOUT, INIT_TASK_BASE, hpd.ScanLimits())

    assert chain.complete is False
    assert chain.errors

    report = hpd.HiddenProcessDetector.detect_image(
        reader,
        LAYOUT,
        [ANCHOR],
        root_task_address=INIT_TASK_BASE,
        limits=hpd.ScanLimits(),
    )
    assert report.status == hpd.IntegrityStatus.DEGRADED
    assert report.errors
    assert len(report.observations) == 4


def test_multithreaded_scan_is_deterministic_and_race_free() -> None:
    image = build_four_class_image()
    raw_reader = hpd.ByteArrayMemory(image.data)
    limits = hpd.ScanLimits(
        chunk_size=257,
        max_buffer_bytes=256,
        max_workers=8,
    )

    sequential = hpd.BoundedAnchorScanner(limits).scan(
        raw_reader, 0, len(image.data), [ANCHOR], workers=1
    )
    threaded = hpd.BoundedAnchorScanner(limits).scan(
        raw_reader, 0, len(image.data), [ANCHOR], workers=8
    )

    sequential_offsets = [match.offset for match in sequential.matches]
    threaded_offsets = [match.offset for match in threaded.matches]
    assert threaded_offsets == sequential_offsets
    assert len(threaded_offsets) == 4
    assert threaded.peak_buffer_bytes <= 256

    sequential_report = detect_fixture(workers=1)
    threaded_report = detect_fixture(workers=8)
    sequential_map = {
        observation.pid: (
            observation.category.value,
            observation.address,
            observation.linked,
            observation.scanned,
            observation.confidence,
        )
        for observation in sequential_report.observations
    }
    threaded_map = {
        observation.pid: (
            observation.category.value,
            observation.address,
            observation.linked,
            observation.scanned,
            observation.confidence,
        )
        for observation in threaded_report.observations
    }
    assert threaded_map == sequential_map

    def run_concurrent_detection(_: int) -> Dict[int, str]:
        report = detect_fixture(workers=4)
        return {
            observation.pid: observation.category.value
            for observation in report.observations
        }

    with ThreadPoolExecutor(max_workers=4) as executor:
        concurrent_maps = list(executor.map(run_concurrent_detection, range(8)))

    expected = {
        1001: "normal",
        2002: "kernel_thread",
        3003: "forged",
        4004: "unlinked",
    }
    assert all(result_map == expected for result_map in concurrent_maps)


def test_scan_overhead_is_within_1_2x_of_existing_multistring_scanner() -> None:
    size = 16 * 1024 * 1024
    data = bytearray(os.urandom(size))
    needle = struct.pack("<Q", 0xABCDEF0123456789)
    positions = list(range(4096, size - 64, 8192))
    for position in positions:
        data[position : position + len(needle)] = needle

    chunk_size = 0x1000000
    overlap = 0x1000
    limits = hpd.ScanLimits(
        chunk_size=chunk_size,
        max_buffer_bytes=chunk_size + overlap,
        max_workers=1,
    )

    def run_existing_style_scan() -> List[int]:
        scanner = MultiStringScanner([needle])
        scanner.chunk_size = chunk_size
        scanner.overlap = overlap
        offsets: List[int] = []
        position = 0
        while position < len(data):
            length = min(scanner.chunk_size + scanner.overlap, len(data) - position)
            chunk = bytes(data[position : position + length])
            for offset, _pattern in scanner(chunk, position):
                offsets.append(offset)
            advance = scanner.chunk_size if length > scanner.chunk_size else length
            position += advance
        return offsets

    def run_component_scan() -> List[int]:
        reader = hpd.ByteArrayMemory(data)
        result = hpd.BoundedAnchorScanner(limits).scan(
            reader, 0, len(data), [needle], workers=1
        )
        return [match.offset for match in result.matches]

    baseline_offsets = run_existing_style_scan()
    component_offsets = run_component_scan()
    assert component_offsets == baseline_offsets
    assert len(component_offsets) == len(positions)

    baseline_seconds, component_seconds = paired_medians(
        run_existing_style_scan, run_component_scan
    )
    ratio = component_seconds / baseline_seconds
    assert ratio <= 1.2, (
        f"component scan {component_seconds:.6f}s vs existing {baseline_seconds:.6f}s "
        f"ratio={ratio:.3f}"
    )


def test_scan_overhead_against_real_psscan_implementation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        hpd.symbols,
        "symbol_table_is_64bit",
        lambda context, symbol_table_name: True,
    )

    candidate_count = 512
    stride = 0x2000
    image_size = candidate_count * stride
    payload = bytearray(image_size)
    for index in range(candidate_count):
        base = index * stride
        struct.pack_into("<I", payload, base + PID_OFFSET, 10000 + index)
        struct.pack_into("<I", payload, base + TGID_OFFSET, 10000 + index)
        struct.pack_into("<I", payload, base + EXIT_STATE_OFFSET, 0)
        struct.pack_into("<Q", payload, base + SCHED_CLASS_OFFSET, ANCHOR_VALUE)

    test_context = contexts.Context()

    class BenchLayer(interfaces.layers.DataLayerInterface):
        def __init__(self) -> None:
            super().__init__(test_context, "benchmark.layer", "bench-memory")
            self._payload = payload

        @property
        def minimum_address(self) -> int:
            return 0

        @property
        def maximum_address(self) -> int:
            return len(self._payload) - 1

        def is_valid(self, offset: int, length: int = 1) -> bool:
            return 0 <= offset and offset + length <= len(self._payload)

        def read(self, offset: int, length: int, pad: bool = False) -> bytes:
            if offset < 0 or length < 0 or offset + length > len(self._payload):
                raise hpd.exceptions.InvalidAddressException(
                    self.name, offset, "outside benchmark buffer"
                )
            return bytes(self._payload[offset : offset + length])

        def write(self, offset: int, data: bytes) -> None:
            raise NotImplementedError

        def destroy(self) -> None:
            pass

    layer = BenchLayer()
    test_context.add_layer(layer)
    test_context.layers._layers["bench-kernel"] = types.SimpleNamespace(
        name="bench-kernel",
        dependencies=["bench-memory"],
        canonicalize=lambda address: address,
    )

    benchmark_vmlinux = types.SimpleNamespace(
        symbol_table_name="bench-linux!",
        layer_name="bench-kernel",
        offset=0,
        symbols=["fair_sched_class"],
        get_type=lambda name: types.SimpleNamespace(
            members={"sched_class": (SCHED_CLASS_OFFSET, None)}
        ),
        get_symbol=lambda name: types.SimpleNamespace(address=ANCHOR_VALUE),
    )

    class BenchTask:
        def __init__(self, address: int) -> None:
            self.vol = types.SimpleNamespace(offset=address)
            self.pid = struct.unpack_from("<I", payload, address + PID_OFFSET)[0]
            self.exit_state = struct.unpack_from(
                "<I", payload, address + EXIT_STATE_OFFSET
            )[0]

    def object_factory(
        object_type: str,
        offset: int,
        layer_name: str,
        native_layer_name: Optional[str] = None,
        **arguments: object,
    ) -> BenchTask:
        return BenchTask(offset)

    benchmark_context = types.SimpleNamespace(
        modules={"kernel": benchmark_vmlinux},
        layers=test_context.layers,
        object=object_factory,
        symbol_space=test_context.symbol_space,
    )

    def run_existing_psscan() -> int:
        tasks = list(
            psscan.PsScan.scan_tasks(benchmark_context, "kernel", "bench-kernel")
        )
        return len(tasks)

    performance_limits = hpd.ScanLimits(
        chunk_size=0x1000000,
        max_buffer_bytes=hpd.HARD_MAX_BUFFER_BYTES,
        max_workers=1,
    )

    def run_component_scan() -> int:
        result = hpd.BoundedAnchorScanner(performance_limits).scan(
            layer, 0, image_size, [ANCHOR], workers=1
        )
        return len(result.matches)

    assert run_existing_psscan() == candidate_count
    assert run_component_scan() == candidate_count

    baseline_seconds, component_seconds = paired_medians(
        run_existing_psscan, run_component_scan
    )
    ratio = component_seconds / baseline_seconds
    assert ratio <= 1.2, (
        f"bounded scanner {component_seconds:.6f}s vs real PsScan "
        f"{baseline_seconds:.6f}s ratio={ratio:.3f}"
    )


def test_detect_context_bridges_chain_scan_and_plugin_rows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        hpd.symbols,
        "symbol_table_is_64bit",
        lambda context, symbol_table_name: True,
    )
    monkeypatch.setattr(
        hpd.utility,
        "array_to_string",
        lambda array: array.split(b"\x00", 1)[0].decode("utf-8", "replace"),
    )

    image = build_four_class_image()
    reader = hpd.ByteArrayMemory(image.data)
    member_specs = (
        ("tasks", TASKS_OFFSET, 16),
        ("pid", PID_OFFSET, 4),
        ("tgid", TGID_OFFSET, 4),
        ("real_parent", REAL_PARENT_OFFSET, 8),
        ("comm", COMM_OFFSET, 16),
        ("flags", FLAGS_OFFSET, 4),
        ("mm", MM_OFFSET, 8),
        ("active_mm", ACTIVE_MM_OFFSET, 8),
        ("sched_class", SCHED_CLASS_OFFSET, 8),
        ("exit_state", EXIT_STATE_OFFSET, 4),
    )
    members = {
        name: (offset, types.SimpleNamespace(size=size))
        for name, offset, size in member_specs
    }
    kernel_module = types.SimpleNamespace(
        symbol_table_name="context-linux!",
        layer_name="kernel-layer",
        offset=0,
        symbols=["fair_sched_class"],
        get_type=lambda type_name: (
            types.SimpleNamespace(members=members)
            if type_name == "task_struct"
            else types.SimpleNamespace(size=8)
        ),
        get_symbol=lambda symbol_name: types.SimpleNamespace(address=ANCHOR_VALUE),
    )
    kernel_layer = types.SimpleNamespace(
        name="kernel-layer",
        dependencies=["memory-layer"],
        canonicalize=lambda address: address,
    )

    class FakePointer:
        def __init__(self, value: int) -> None:
            self._value = value

        def __int__(self) -> int:
            return self._value

        def is_readable(self) -> bool:
            return True

    class ContextTask:
        def __init__(self, address: int) -> None:
            self.vol = types.SimpleNamespace(offset=address)
            data = image.data
            self.pid = struct.unpack_from("<I", data, address + PID_OFFSET)[0]
            self.tgid = struct.unpack_from("<I", data, address + TGID_OFFSET)[0]
            self.flags = struct.unpack_from("<I", data, address + FLAGS_OFFSET)[0]
            self.exit_state = struct.unpack_from(
                "<I", data, address + EXIT_STATE_OFFSET
            )[0]
            self.sched_class = struct.unpack_from(
                "<Q", data, address + SCHED_CLASS_OFFSET
            )[0]
            mm_value = struct.unpack_from("<Q", data, address + MM_OFFSET)[0]
            active_value = struct.unpack_from("<Q", data, address + ACTIVE_MM_OFFSET)[0]
            self.mm = FakePointer(mm_value)
            self.active_mm = FakePointer(active_value)
            next_node = struct.unpack_from("<Q", data, address + TASKS_OFFSET)[0]
            prev_node = struct.unpack_from(
                "<Q", data, address + TASKS_OFFSET + PTR_SIZE
            )[0]
            self.tasks = types.SimpleNamespace(
                next=FakePointer(next_node), prev=FakePointer(prev_node)
            )
            self.comm = bytes(data[address + COMM_OFFSET : address + COMM_OFFSET + 16])

        def get_parent_pid(self) -> int:
            return 1

        @property
        def is_kernel_thread(self) -> bool:
            return bool(self.flags & hpd.PF_KTHREAD)

    chain_tasks = [
        ContextTask(NORMAL_BASE),
        ContextTask(FORGED_BASE),
        ContextTask(KERNEL_THREAD_BASE),
    ]
    monkeypatch.setattr(
        hpd.pslist.PsList,
        "list_tasks",
        lambda context, kernel_name, include_threads=False: iter(chain_tasks),
    )

    context = types.SimpleNamespace(
        modules={"kernel": kernel_module},
        layers={"kernel-layer": kernel_layer, "memory-layer": reader},
        object=lambda object_type, offset, layer_name, native_layer_name=None, **kwargs: (
            ContextTask(offset)
        ),
    )

    report = hpd.HiddenProcessDetection.detect_context(
        context, "kernel", workers=1, buffer_mb=4
    )
    assert report.status == hpd.IntegrityStatus.OK, report.errors
    by_pid = {observation.pid: observation for observation in report.observations}
    assert by_pid[1001].category == hpd.DetectionCategory.NORMAL
    assert by_pid[2002].category == hpd.DetectionCategory.KERNEL_THREAD
    assert by_pid[3003].category == hpd.DetectionCategory.FORGED
    assert by_pid[4004].category == hpd.DetectionCategory.UNLINKED

    class DummyPlugin(hpd.HiddenProcessDetection):
        def __init__(self) -> None:
            pass

    DummyPlugin.context = context
    DummyPlugin.config = {
        "kernel": "kernel",
        "workers": 1,
        "buffer-mb": 4,
        "check-spoofing": False,
        "pid": None,
    }

    rows = list(DummyPlugin()._generator())
    assert len(rows) == 4
    assert {row[1][5] for row in rows} == {
        "normal",
        "unlinked",
        "forged",
        "kernel_thread",
    }


def test_plugin_is_registered_with_forensic_cli_requirements() -> None:
    plugin_class = hpd.HiddenProcessDetection
    assert issubclass(plugin_class, interfaces.plugins.PluginInterface)
    assert plugin_class._version == (1, 0, 0)
    requirement_names = {
        requirement.name for requirement in plugin_class.get_requirements()
    }
    assert {
        "kernel",
        "pid",
        "workers",
        "buffer-mb",
        "check-spoofing",
    }.issubset(requirement_names)

    repository_root = Path(hpd.__file__).parents[4]
    process = subprocess.run(
        [
            sys.executable,
            str(repository_root / "vol.py"),
            "linux.hidden_process_detector.HiddenProcessDetection",
            "--help",
        ],
        cwd=str(repository_root),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert process.returncode == 0, process.stderr
    assert (
        "Detect normal, unlinked, forged, and kernel-thread task objects"
        in process.stdout
    )
