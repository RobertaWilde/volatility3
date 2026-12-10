# This file is Copyright 2026 Volatility Foundation and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0

"""Safe hidden-process detection for Linux memory images.

The module has two usable layers:

* A dependency-free, bounds-checked detection core that operates on a
  :class:`MemoryReader` and an explicit :class:`TaskLayout`.  This is suitable
  for forensic pipelines, synthetic fixtures, and unit tests.
* :class:`HiddenProcessDetection`, a Volatility plugin that bridges the core
  to a Volatility context and compares the ``init_task`` list with anchors
  recovered by bounded memory scanning.

The classifier deliberately separates structural facts from conclusions.  A
readable but structurally contradictory object is reported as ``forged``; an
object which cannot be read or whose geometry is incomplete makes the report
``unverifiable`` and sets ``observable`` to ``False`` instead of producing a
possibly fabricated process list.

Volatility CLI usage::

    vol.py -f memory.raw linux.hidden_process_detector.HiddenProcessDetection \
        --workers 4 --buffer-mb 16

A forensic pipeline can also call the context entry point directly::

    report = HiddenProcessDetection.detect_context(context, "kernel", workers=4)
    for observation in report.findings:
        ...
"""

import dataclasses
import enum
import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import PurePosixPath
import struct
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union

from volatility3.framework import constants, exceptions, interfaces, renderers, symbols
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux import pslist

vollog = logging.getLogger(__name__)


PLUGIN_VERSION = (1, 0, 0)

# Any caller-provided scan buffer is capped by this absolute safety bound.
HARD_MAX_BUFFER_BYTES = 32 * 1024 * 1024
DEFAULT_CHUNK_SIZE = 16 * 1024 * 1024
DEFAULT_MAX_BUFFER_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_WORKERS = 1

# include/linux/sched.h
PF_KTHREAD = 0x00200000

# include/linux/pid_namespace.h: PID_MAX_LIMIT is 4*1024*1024.
PID_MAX_LIMIT = 4 * 1024 * 1024

# Values accepted by linux.psscan.DescExitStateEnum.  Other values may be
# smear or tampering evidence and are not silently treated as running tasks.
KNOWN_EXIT_STATES = frozenset((0x00, 0x10, 0x20, 0x30))


class DetectionCategory(str, enum.Enum):
    NORMAL = "normal"
    UNLINKED = "unlinked"
    FORGED = "forged"
    KERNEL_THREAD = "kernel_thread"
    UNKNOWN = "unknown"


class IntegrityStatus(str, enum.Enum):
    OK = "ok"
    DEGRADED = "degraded"
    UNVERIFIABLE = "unverifiable"


class MemoryReadError(Exception):
    """Raised when a bounded memory source cannot satisfy a read."""

    def __init__(
        self,
        address: Optional[int] = None,
        size: Optional[int] = None,
        message: str = "memory read outside the bounded source",
    ) -> None:
        self.address = address
        self.size = size
        super().__init__(message)


@dataclasses.dataclass(frozen=True)
class ScanLimits:
    """Hard resource limits for one detection scan."""

    chunk_size: int = DEFAULT_CHUNK_SIZE
    max_buffer_bytes: int = DEFAULT_MAX_BUFFER_BYTES
    max_matches: int = 200_000
    max_candidates: int = 100_000
    max_chain_nodes: int = 100_000
    max_results: int = 100_000
    max_workers: int = 8

    def __post_init__(self) -> None:
        integer_fields = (
            "chunk_size",
            "max_buffer_bytes",
            "max_matches",
            "max_candidates",
            "max_chain_nodes",
            "max_results",
            "max_workers",
        )
        for field_name in integer_fields:
            value = getattr(self, field_name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{field_name} must be a positive integer")
        if self.max_buffer_bytes > HARD_MAX_BUFFER_BYTES:
            raise ValueError(
                f"max_buffer_bytes cannot exceed hard limit {HARD_MAX_BUFFER_BYTES}"
            )
        if self.chunk_size > HARD_MAX_BUFFER_BYTES:
            raise ValueError(
                f"chunk_size cannot exceed hard limit {HARD_MAX_BUFFER_BYTES}"
            )


class ByteArrayMemory:
    """Bounds-checked in-memory byte source used by tests and offline images."""

    def __init__(
        self, data: Union[bytes, bytearray, memoryview], base_address: int = 0
    ) -> None:
        if isinstance(data, memoryview):
            data = data.tobytes()
        elif isinstance(data, bytearray):
            data = bytes(data)
        elif not isinstance(data, bytes):
            raise TypeError("data must be bytes, bytearray, or memoryview")
        if isinstance(base_address, bool) or not isinstance(base_address, int):
            raise TypeError("base_address must be an integer")
        self._data = data
        self.base_address = base_address

    @property
    def size(self) -> int:
        return len(self._data)

    @property
    def minimum_address(self) -> int:
        return self.base_address

    @property
    def maximum_address(self) -> int:
        return self.base_address + len(self._data) - 1

    def read(self, offset: int, length: int) -> bytes:
        if isinstance(offset, bool) or not isinstance(offset, int):
            raise TypeError("offset must be an integer")
        if isinstance(length, bool) or not isinstance(length, int):
            raise TypeError("length must be an integer")
        if length < 0:
            raise MemoryReadError(offset, length, "read length is negative")
        start = offset - self.base_address
        end = start + length
        if start < 0 or end > len(self._data):
            raise MemoryReadError(
                offset,
                length,
                f"read [{offset:#x}, {offset + length:#x}) is outside "
                f"[{self.base_address:#x}, {self.base_address + len(self._data):#x})",
            )
        return self._data[start:end]


class ThreadSafeMemoryReader:
    """Serializes calls to a non-thread-safe reader while scanning in threads."""

    def __init__(self, reader: Any) -> None:
        self._reader = reader
        self._lock = threading.RLock()

    def read(self, offset: int, length: int) -> bytes:
        with self._lock:
            return self._reader.read(offset, length)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._reader, name)


def read_uint(reader: Any, address: int, width: int, endian: str = "little") -> int:
    raw = reader.read(address, width)
    if len(raw) != width:
        raise MemoryReadError(address, width, "short integer read")
    return int.from_bytes(raw, byteorder=endian, signed=False)


def read_c_string(reader: Any, address: int, max_length: int) -> Optional[str]:
    if max_length <= 0:
        return None
    raw = reader.read(address, max_length)
    if len(raw) != max_length:
        raise MemoryReadError(address, max_length, "short string read")
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


@dataclasses.dataclass(frozen=True)
class TaskLayout:
    """Offsets and widths needed to parse a Linux ``task_struct``."""

    pointer_size: int = 8
    endian: str = "little"
    comm_length: int = 16
    pf_kthread: int = PF_KTHREAD
    pid_max: int = PID_MAX_LIMIT
    tasks: Optional[int] = None
    pid: Optional[int] = None
    tgid: Optional[int] = None
    real_parent: Optional[int] = None
    comm: Optional[int] = None
    flags: Optional[int] = None
    mm: Optional[int] = None
    active_mm: Optional[int] = None
    sched_class: Optional[int] = None
    exit_state: Optional[int] = None

    def missing_required(self) -> List[str]:
        return [
            name
            for name in ("tasks", "pid", "comm", "sched_class")
            if getattr(self, name) is None
        ]

    @classmethod
    def from_kernel(cls, vmlinux: Any) -> "TaskLayout":
        """Build a layout from a Volatility kernel module/symbol table."""
        task_type = vmlinux.get_type("task_struct")
        members = task_type.members

        def member_offset(name: str) -> Optional[int]:
            try:
                member = members[name]
                return int(member[0])
            except (KeyError, IndexError, TypeError, ValueError, AttributeError):
                return None

        comm_length = 16
        try:
            comm_template = members["comm"][1]
            comm_length = max(1, int(comm_template.size))
        except (KeyError, IndexError, TypeError, ValueError, AttributeError):
            pass

        try:
            pointer_size = int(vmlinux.get_type("pointer").size)
        except (TypeError, ValueError, AttributeError, exceptions.SymbolError):
            pointer_size = 8

        return cls(
            pointer_size=pointer_size,
            comm_length=comm_length,
            tasks=member_offset("tasks"),
            pid=member_offset("pid"),
            tgid=member_offset("tgid"),
            real_parent=member_offset("real_parent"),
            comm=member_offset("comm"),
            flags=member_offset("flags"),
            mm=member_offset("mm"),
            active_mm=member_offset("active_mm"),
            sched_class=member_offset("sched_class"),
            exit_state=member_offset("exit_state"),
        )


@dataclasses.dataclass
class TaskRecord:
    address: int
    pid: Optional[int] = None
    tgid: Optional[int] = None
    ppid: Optional[int] = None
    comm: Optional[str] = None
    flags: Optional[int] = None
    mm: Optional[int] = None
    active_mm: Optional[int] = None
    sched_class: Optional[int] = None
    tasks_next: Optional[int] = None
    tasks_prev: Optional[int] = None
    exit_state: Optional[int] = None
    kernel_thread_flag: Optional[bool] = None
    issues: List[str] = dataclasses.field(default_factory=list)


@dataclasses.dataclass(frozen=True)
class IdentityEvidence:
    """Name-source evidence used to recognize process/comm spoofing."""

    comm: Optional[str] = None
    exe_basename: Optional[str] = None
    cmdline_basename: Optional[str] = None

    @staticmethod
    def normalize_basename(value: Optional[str]) -> Optional[str]:
        if not value:
            return None
        text = str(value)
        if text.endswith(" (deleted)"):
            text = text[: -len(" (deleted)")]
        return PurePosixPath(text).name or None

    def contradictions(self) -> List[str]:
        exe_name = self.normalize_basename(self.exe_basename)
        cmdline_name = self.normalize_basename(self.cmdline_basename)
        comm_name = self.comm or None
        reasons: List[str] = []
        if exe_name and cmdline_name and exe_name != cmdline_name:
            reasons.append(
                f"exe name {exe_name!r} differs from cmdline {cmdline_name!r}"
            )
        if exe_name and comm_name and exe_name[:15] != comm_name[:15]:
            reasons.append(
                f"exe name {exe_name[:15]!r} differs from comm {comm_name[:15]!r}"
            )
        return reasons


@dataclasses.dataclass(frozen=True)
class Evidence:
    code: str
    message: str
    address: Optional[int] = None


@dataclasses.dataclass
class ProcessObservation:
    address: int
    category: DetectionCategory
    confidence: float
    pid: Optional[int]
    tgid: Optional[int]
    ppid: Optional[int]
    name: str
    linked: bool
    scanned: bool
    kernel_thread: bool
    reportable: bool
    reasons: List[str] = dataclasses.field(default_factory=list)
    evidence: List[Evidence] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class DetectionReport:
    status: IntegrityStatus
    observations: List[ProcessObservation] = dataclasses.field(default_factory=list)
    errors: List[str] = dataclasses.field(default_factory=list)
    warnings: List[str] = dataclasses.field(default_factory=list)
    scanned_bytes: int = 0
    read_calls: int = 0
    peak_buffer_bytes: int = 0
    elapsed_seconds: float = 0.0
    workers: int = DEFAULT_MAX_WORKERS
    truncated: bool = False
    observable: bool = True
    limits: Optional[ScanLimits] = None
    anchors: List[bytes] = dataclasses.field(default_factory=list)

    @property
    def findings(self) -> List[ProcessObservation]:
        return [
            observation for observation in self.observations if observation.reportable
        ]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status.value,
            "observable": self.observable,
            "truncated": self.truncated,
            "scanned_bytes": self.scanned_bytes,
            "read_calls": self.read_calls,
            "peak_buffer_bytes": self.peak_buffer_bytes,
            "elapsed_seconds": self.elapsed_seconds,
            "workers": self.workers,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "observations": [
                {
                    "address": observation.address,
                    "category": observation.category.value,
                    "confidence": observation.confidence,
                    "pid": observation.pid,
                    "tgid": observation.tgid,
                    "ppid": observation.ppid,
                    "name": observation.name,
                    "linked": observation.linked,
                    "scanned": observation.scanned,
                    "kernel_thread": observation.kernel_thread,
                    "reportable": observation.reportable,
                    "reasons": list(observation.reasons),
                }
                for observation in self.observations
            ],
        }


@dataclasses.dataclass(frozen=True)
class ScanMatch:
    offset: int
    pattern: bytes


@dataclasses.dataclass
class AnchorScanResult:
    matches: List[ScanMatch] = dataclasses.field(default_factory=list)
    read_calls: int = 0
    bytes_read: int = 0
    peak_buffer_bytes: int = 0
    errors: List[str] = dataclasses.field(default_factory=list)
    truncated: bool = False


@dataclasses.dataclass
class _WindowOutput:
    matches: List[ScanMatch]
    requested_bytes: int
    actual_bytes: int
    error: Optional[str] = None


class BoundedAnchorScanner:
    """Scan for fixed anchor byte strings using only capped windows."""

    def __init__(self, limits: Optional[ScanLimits] = None) -> None:
        self.limits = limits or ScanLimits()

    def scan(
        self,
        reader: Any,
        start: int,
        end: int,
        patterns: Sequence[bytes],
        workers: int = DEFAULT_MAX_WORKERS,
    ) -> AnchorScanResult:
        result = AnchorScanResult()
        if isinstance(start, bool) or not isinstance(start, int):
            raise TypeError("start must be an integer")
        if isinstance(end, bool) or not isinstance(end, int):
            raise TypeError("end must be an integer")
        if end < start:
            raise ValueError("scan end must not be before start")

        unique_patterns = list(
            dict.fromkeys(bytes(pattern) for pattern in patterns if pattern)
        )
        if not unique_patterns:
            raise ValueError("at least one non-empty anchor pattern is required")

        limits = self.limits
        worker_count = max(1, min(int(workers), limits.max_workers))
        max_pattern_length = max(len(pattern) for pattern in unique_patterns)
        overlap = max(0, max_pattern_length - 1)
        if limits.max_buffer_bytes < max_pattern_length:
            result.errors.append(
                "scan buffer limit is smaller than an anchor pattern; refusing to scan"
            )
            return result

        # A window is read as one contiguous buffer.  The advance step leaves
        # room for the overlap so request length never exceeds the hard cap.
        step = max(1, min(limits.chunk_size, limits.max_buffer_bytes - overlap))
        windows: List[Tuple[int, int]] = []
        position = start
        while position < end:
            read_length = min(step + overlap, end - position)
            windows.append((position, read_length))
            position += step

        pattern_expression = (
            b"(?:" + b"|".join(re.escape(pattern) for pattern in unique_patterns) + b")"
        )
        matcher = re.compile(pattern_expression)
        scan_reader: Any = reader
        if worker_count > 1:
            scan_reader = ThreadSafeMemoryReader(reader)

        def scan_window(window: Tuple[int, int]) -> _WindowOutput:
            window_start, requested_length = window
            try:
                data = scan_reader.read(window_start, requested_length)
            except MemoryReadError as exc:
                return _WindowOutput([], requested_length, 0, str(exc))
            except (
                Exception
            ) as exc:  # Isolation point: one damaged window must not kill scanning.
                return _WindowOutput(
                    [], requested_length, 0, f"{type(exc).__name__}: {exc}"
                )
            if len(data) != requested_length:
                return _WindowOutput(
                    [],
                    requested_length,
                    len(data),
                    f"short read at {window_start:#x}: {len(data)} != {requested_length}",
                )
            matches = [
                ScanMatch(window_start + match.start(), match.group())
                for match in matcher.finditer(data)
            ]
            return _WindowOutput(matches, requested_length, len(data))

        if worker_count == 1:
            window_outputs = [scan_window(window) for window in windows]
        else:
            with ThreadPoolExecutor(
                max_workers=worker_count, thread_name_prefix="hidden-process-scan"
            ) as executor:
                window_outputs = list(executor.map(scan_window, windows))

        seen_offsets: Set[int] = set()
        for output in window_outputs:
            result.read_calls += 1
            result.bytes_read += output.actual_bytes
            result.peak_buffer_bytes = max(
                result.peak_buffer_bytes, output.actual_bytes, output.requested_bytes
            )
            if output.error:
                result.errors.append(output.error)
            for match in output.matches:
                if match.offset in seen_offsets:
                    continue
                seen_offsets.add(match.offset)
                result.matches.append(match)

        result.matches.sort(key=lambda match: match.offset)
        if len(result.matches) > limits.max_matches:
            result.matches = result.matches[: limits.max_matches]
            result.truncated = True
        return result


def parse_task_record(reader: Any, layout: TaskLayout, address: int) -> TaskRecord:
    """Parse only bounded scalar fields; every failure is recorded."""
    record = TaskRecord(address=address)
    span = _task_record_span(layout)
    prefix: Optional[bytes] = None
    if 0 < span <= _MAX_TASK_PREFIX_BYTES:
        try:
            candidate_prefix = reader.read(address, span)
            if len(candidate_prefix) == span:
                prefix = candidate_prefix
        except MemoryReadError:
            prefix = None

    def read_u32(field: str) -> Optional[int]:
        offset = getattr(layout, field)
        if offset is None:
            return None
        try:
            if prefix is not None and offset + 4 <= len(prefix):
                return int.from_bytes(
                    prefix[offset : offset + 4], layout.endian, signed=False
                )
            return read_uint(reader, address + offset, 4, layout.endian)
        except MemoryReadError as exc:
            record.issues.append(f"{field} unreadable: {exc}")
            return None

    def read_pointer(field: str) -> Optional[int]:
        offset = getattr(layout, field)
        if offset is None:
            return None
        try:
            if prefix is not None and offset + layout.pointer_size <= len(prefix):
                return int.from_bytes(
                    prefix[offset : offset + layout.pointer_size],
                    layout.endian,
                    signed=False,
                )
            return read_uint(
                reader, address + offset, layout.pointer_size, layout.endian
            )
        except MemoryReadError as exc:
            record.issues.append(f"{field} unreadable: {exc}")
            return None

    record.pid = read_u32("pid")
    record.tgid = read_u32("tgid")
    record.flags = read_u32("flags")
    record.exit_state = read_u32("exit_state")
    record.sched_class = read_pointer("sched_class")
    record.mm = read_pointer("mm")
    record.active_mm = read_pointer("active_mm")

    if layout.comm is not None:
        comm_from_prefix = False
        if prefix is not None and layout.comm + layout.comm_length <= len(prefix):
            raw_comm = prefix[layout.comm : layout.comm + layout.comm_length]
            record.comm = raw_comm.split(b"\x00", 1)[0].decode(
                "utf-8", errors="replace"
            )
            comm_from_prefix = True
        if not comm_from_prefix:
            try:
                record.comm = read_c_string(
                    reader, address + layout.comm, layout.comm_length
                )
            except MemoryReadError as exc:
                record.issues.append(f"comm unreadable: {exc}")

    if layout.tasks is not None:
        try:
            if prefix is not None and layout.tasks + 2 * layout.pointer_size <= len(
                prefix
            ):
                record.tasks_next = int.from_bytes(
                    prefix[layout.tasks : layout.tasks + layout.pointer_size],
                    layout.endian,
                )
                record.tasks_prev = int.from_bytes(
                    prefix[
                        layout.tasks + layout.pointer_size : layout.tasks
                        + 2 * layout.pointer_size
                    ],
                    layout.endian,
                )
            else:
                record.tasks_next = read_uint(
                    reader,
                    address + layout.tasks,
                    layout.pointer_size,
                    layout.endian,
                )
                record.tasks_prev = read_uint(
                    reader,
                    address + layout.tasks + layout.pointer_size,
                    layout.pointer_size,
                    layout.endian,
                )
        except MemoryReadError as exc:
            record.issues.append(f"tasks linkage unreadable: {exc}")

    if layout.real_parent is not None and layout.pid is not None:
        parent_address = read_pointer("real_parent")
        if parent_address is not None:
            try:
                record.ppid = read_uint(
                    reader, parent_address + layout.pid, 4, layout.endian
                )
            except MemoryReadError as exc:
                record.issues.append(f"parent pid unreadable: {exc}")

    if record.flags is not None:
        record.kernel_thread_flag = (record.flags & layout.pf_kthread) != 0
    return record


_MAX_TASK_PREFIX_BYTES = 1024 * 1024


def _task_record_span(layout: TaskLayout) -> int:
    """Return the contiguous prefix needed for direct task fields."""
    ends: List[int] = []
    for field_name, width in (
        ("pid", 4),
        ("tgid", 4),
        ("flags", 4),
        ("exit_state", 4),
        ("sched_class", layout.pointer_size),
        ("mm", layout.pointer_size),
        ("active_mm", layout.pointer_size),
        ("real_parent", layout.pointer_size),
    ):
        offset = getattr(layout, field_name)
        if offset is not None:
            ends.append(int(offset) + width)
    if layout.comm is not None:
        ends.append(int(layout.comm) + layout.comm_length)
    if layout.tasks is not None:
        ends.append(int(layout.tasks) + 2 * layout.pointer_size)
    return max(ends, default=0)


def classify_task(
    record: TaskRecord,
    *,
    linked: bool,
    scanned: bool,
    identity: Optional[IdentityEvidence] = None,
    chain_complete: bool = True,
    pf_kthread: int = PF_KTHREAD,
    pid_max: int = PID_MAX_LIMIT,
) -> ProcessObservation:
    """Classify one task from structural and cross-view evidence."""
    reasons: List[str] = []
    evidence: List[Evidence] = []
    name = record.comm or ""
    kernel_thread = bool(record.kernel_thread_flag)

    required_available = (
        record.pid is not None
        and record.comm is not None
        and record.sched_class is not None
    )
    if not required_available:
        missing = [
            field
            for field, value in (
                ("pid", record.pid),
                ("comm", record.comm),
                ("sched_class", record.sched_class),
            )
            if value is None
        ]
        reasons.append(f"required task fields unavailable: {', '.join(missing)}")
        return ProcessObservation(
            address=record.address,
            category=DetectionCategory.UNKNOWN,
            confidence=0.0,
            pid=record.pid,
            tgid=record.tgid,
            ppid=record.ppid,
            name=name,
            linked=linked,
            scanned=scanned,
            kernel_thread=False,
            reportable=False,
            reasons=reasons,
            evidence=evidence,
        )

    critical_issues: List[str] = []
    if not isinstance(record.pid, int) or not (0 < record.pid <= pid_max):
        critical_issues.append(f"PID {record.pid!r} is outside 1..{pid_max}")
    if record.tgid is not None and record.tgid <= 0:
        critical_issues.append(f"TGID {record.tgid!r} is not positive")
    if record.exit_state is not None and record.exit_state not in KNOWN_EXIT_STATES:
        critical_issues.append(
            f"exit_state {record.exit_state:#x} is not a known state"
        )
    if not name.strip():
        critical_issues.append("comm is empty")
    if (
        record.mm is not None
        and record.active_mm is not None
        and record.mm != 0
        and record.active_mm != 0
        and record.mm != record.active_mm
    ):
        critical_issues.append("mm and active_mm point to different address spaces")

    identity_issues = identity.contradictions() if identity is not None else []
    if identity_issues:
        critical_issues.extend(identity_issues)

    impersonating_kernel_thread = kernel_thread and record.mm not in (None, 0)
    if impersonating_kernel_thread:
        critical_issues.append("PF_KTHREAD is set but a user mm pointer is present")

    for issue in record.issues:
        evidence.append(
            Evidence(code="read_issue", message=issue, address=record.address)
        )

    if identity_issues:
        category = DetectionCategory.FORGED
        confidence = 0.95
        reasons.extend(identity_issues)
        reasons.append("name-source contradiction supports a forged process")
    elif impersonating_kernel_thread or critical_issues:
        category = DetectionCategory.FORGED
        confidence = 0.82
        reasons.extend(critical_issues)
        if not impersonating_kernel_thread:
            reasons.append("task structure fails independent kernel invariants")
        else:
            reasons.append("kernel-thread identity contradicts memory descriptor state")
    elif kernel_thread or (record.flags is None and record.mm == 0):
        category = DetectionCategory.KERNEL_THREAD
        confidence = 0.96 if kernel_thread else 0.72
        if kernel_thread:
            reasons.append("PF_KTHREAD flag is set")
        else:
            reasons.append("kernel flag is unavailable but mm is NULL")
        if record.mm == 0:
            reasons.append("mm is NULL as expected for a kernel thread")
        if linked:
            reasons.append("present in the init_task task list")
        if scanned:
            reasons.append("sched_class anchor was recovered by scan")
        confidence -= 0.05 * min(2, len(record.issues))
    elif linked and scanned:
        category = DetectionCategory.NORMAL
        confidence = 0.98
        reasons.append("reachable from init_task and independently recovered by scan")
        reasons.append(
            "PID, comm, scheduler anchor, and memory descriptors are consistent"
        )
        confidence -= 0.04 * min(3, len(record.issues))
    elif scanned and not linked:
        category = DetectionCategory.UNLINKED
        confidence = 0.92 if chain_complete else 0.62
        reasons.append("valid task recovered by scheduler-anchor scan")
        if chain_complete:
            reasons.append("not reachable through the intact init_task list")
        else:
            reasons.append(
                "chain traversal was incomplete; unlink conclusion is provisional"
            )
        confidence -= 0.05 * min(3, len(record.issues))
    elif linked and not scanned:
        category = DetectionCategory.NORMAL
        confidence = 0.72
        reasons.append(
            "reachable from init_task but scheduler anchor was not corroborated"
        )
        reasons.append(
            "scan limits, missing anchors, or memory smear may explain the miss"
        )
        confidence -= 0.05 * min(3, len(record.issues))
    else:
        category = DetectionCategory.UNKNOWN
        confidence = 0.2
        reasons.append("object lacks both chain and scan corroboration")

    confidence = max(0.0, min(1.0, round(confidence, 3)))
    reportable = category != DetectionCategory.UNKNOWN and confidence >= 0.5
    if not reportable:
        reasons.append("confidence is below the forensic reporting threshold")

    return ProcessObservation(
        address=record.address,
        category=category,
        confidence=confidence,
        pid=record.pid,
        tgid=record.tgid,
        ppid=record.ppid,
        name=name,
        linked=linked,
        scanned=scanned,
        kernel_thread=category == DetectionCategory.KERNEL_THREAD,
        reportable=reportable,
        reasons=reasons,
        evidence=evidence,
    )


@dataclasses.dataclass
class _ChainTraversal:
    records: Dict[int, TaskRecord] = dataclasses.field(default_factory=dict)
    linked_addresses: Set[int] = dataclasses.field(default_factory=set)
    errors: List[str] = dataclasses.field(default_factory=list)
    complete: bool = True
    truncated: bool = False


def traverse_task_chain(
    reader: Any,
    layout: TaskLayout,
    init_task_address: int,
    limits: ScanLimits,
) -> _ChainTraversal:
    """Traverse both directions of the circular ``task_struct.tasks`` list."""
    traversal = _ChainTraversal()
    if layout.tasks is None:
        traversal.complete = False
        traversal.errors.append("tasks offset is missing")
        return traversal

    head_node = init_task_address + layout.tasks
    try:
        head_next = read_uint(reader, head_node, layout.pointer_size, layout.endian)
        head_prev = read_uint(
            reader, head_node + layout.pointer_size, layout.pointer_size, layout.endian
        )
    except MemoryReadError as exc:
        traversal.complete = False
        traversal.errors.append(f"init_task list head unreadable: {exc}")
        return traversal

    directions = (
        ("forward", head_next, 0),
        ("backward", head_prev, layout.pointer_size),
    )
    for direction_name, first_node, link_offset in directions:
        current_node = first_node
        visited: Set[int] = set()
        while current_node != head_node:
            if current_node in visited:
                traversal.complete = False
                traversal.errors.append(
                    f"{direction_name} task chain cycle at node {current_node:#x}"
                )
                break
            if len(traversal.linked_addresses) >= limits.max_chain_nodes:
                traversal.truncated = True
                traversal.complete = False
                traversal.errors.append("task chain node hard limit reached")
                return traversal
            visited.add(current_node)
            task_address = current_node - layout.tasks
            traversal.linked_addresses.add(task_address)
            if task_address not in traversal.records:
                traversal.records[task_address] = parse_task_record(
                    reader, layout, task_address
                )
            try:
                current_node = read_uint(
                    reader,
                    current_node + link_offset,
                    layout.pointer_size,
                    layout.endian,
                )
            except MemoryReadError as exc:
                traversal.complete = False
                traversal.errors.append(
                    f"{direction_name} link at {current_node:#x} unreadable: {exc}"
                )
                break
            if current_node == 0:
                traversal.complete = False
                traversal.errors.append(f"{direction_name} task chain has a NULL link")
                break
    return traversal


class HiddenProcessDetector:
    """Stateless-looking entry point used by forensic pipelines and plugins."""

    @classmethod
    def detect_image(
        cls,
        reader: Any,
        layout: TaskLayout,
        anchors: Sequence[bytes],
        *,
        scan_start: Optional[int] = None,
        scan_end: Optional[int] = None,
        root_task_address: Optional[int] = None,
        limits: Optional[ScanLimits] = None,
        workers: int = DEFAULT_MAX_WORKERS,
        identity_provider: Optional[
            Callable[[TaskRecord], Optional[IdentityEvidence]]
        ] = None,
        include_chain: bool = True,
    ) -> DetectionReport:
        """Detect the four supported object classes in a bounded memory source.

        The method never lets a damaged candidate, reader, or chain propagate
        an exception to the caller.  Critical geometry failures produce an
        ``unverifiable`` report with ``observable=False``.
        """
        started = time.perf_counter()
        effective_limits = limits or ScanLimits()
        report = DetectionReport(
            status=IntegrityStatus.OK,
            workers=max(1, min(int(workers), effective_limits.max_workers)),
            limits=effective_limits,
            anchors=[bytes(anchor) for anchor in anchors if anchor],
        )

        try:
            missing = layout.missing_required()
            if missing:
                report.status = IntegrityStatus.UNVERIFIABLE
                report.observable = False
                report.errors.append(
                    "missing required task layout fields: " + ", ".join(missing)
                )
                report.elapsed_seconds = time.perf_counter() - started
                return report

            if scan_start is None:
                scan_start = int(
                    getattr(
                        reader, "minimum_address", getattr(reader, "base_address", 0)
                    )
                )
            if scan_end is None:
                maximum_address = getattr(reader, "maximum_address", None)
                if maximum_address is not None:
                    scan_end = int(maximum_address) + 1
                else:
                    reader_size = getattr(reader, "size", None)
                    if reader_size is None:
                        raise ValueError(
                            "provide scan_end or a reader with maximum_address/size"
                        )
                    scan_end = scan_start + int(reader_size)

            records: Dict[int, TaskRecord] = {}
            scan_addresses: Set[int] = set()
            scan_result: Optional[AnchorScanResult] = None
            if report.anchors:
                scanner = BoundedAnchorScanner(effective_limits)
                scan_result = scanner.scan(
                    reader,
                    scan_start,
                    scan_end,
                    report.anchors,
                    workers=report.workers,
                )
                report.errors.extend(scan_result.errors)
                report.scanned_bytes = scan_result.bytes_read
                report.read_calls = scan_result.read_calls
                report.peak_buffer_bytes = scan_result.peak_buffer_bytes
                report.truncated = scan_result.truncated
                if scan_result.truncated:
                    report.warnings.append(
                        "anchor match limit reached; results truncated"
                    )

                for match in scan_result.matches:
                    task_address = match.offset - int(layout.sched_class)
                    scan_addresses.add(task_address)
                    if task_address not in records:
                        records[task_address] = parse_task_record(
                            reader, layout, task_address
                        )
                    if len(scan_addresses) >= effective_limits.max_candidates:
                        report.truncated = True
                        report.warnings.append(
                            "candidate limit reached; results truncated"
                        )
                        break
            else:
                report.warnings.append(
                    "no scheduler anchors were available; scan-based unlink recovery skipped"
                )

            chain_addresses: Set[int] = set()
            chain_complete = True
            if include_chain and root_task_address is not None:
                chain = traverse_task_chain(
                    reader, layout, int(root_task_address), effective_limits
                )
                chain_addresses = chain.linked_addresses
                chain_complete = chain.complete
                report.errors.extend(chain.errors)
                if chain.truncated:
                    report.truncated = True
                for address, record in chain.records.items():
                    records.setdefault(address, record)
            elif include_chain and root_task_address is None:
                report.warnings.append(
                    "init_task address was not supplied; chain reconciliation skipped"
                )

            observations: List[ProcessObservation] = []
            for address in sorted(records):
                record = records[address]
                identity = None
                if identity_provider is not None:
                    try:
                        identity = identity_provider(record)
                    except Exception as exc:  # Isolation point for optional enrichment.
                        report.warnings.append(
                            f"identity enrichment failed at {address:#x}: "
                            f"{type(exc).__name__}: {exc}"
                        )
                observation = classify_task(
                    record,
                    linked=address in chain_addresses,
                    scanned=address in scan_addresses,
                    identity=identity,
                    chain_complete=chain_complete,
                    pf_kthread=layout.pf_kthread,
                    pid_max=layout.pid_max,
                )
                observations.append(observation)

            if len(observations) > effective_limits.max_results:
                observations = observations[: effective_limits.max_results]
                report.truncated = True
                report.warnings.append("result limit reached; observations truncated")

            report.observations = observations
            if (
                report.errors
                or report.truncated
                or any(
                    observation.category == DetectionCategory.UNKNOWN
                    for observation in observations
                )
            ):
                report.status = IntegrityStatus.DEGRADED
            elif report.warnings:
                report.status = IntegrityStatus.DEGRADED
            else:
                report.status = IntegrityStatus.OK

            report.elapsed_seconds = time.perf_counter() - started
            return report
        except (
            Exception
        ) as exc:  # Outer forensic boundary: fail closed and return a report.
            report.status = IntegrityStatus.UNVERIFIABLE
            report.observable = False
            report.errors.append(f"detector failed closed: {type(exc).__name__}: {exc}")
            report.elapsed_seconds = time.perf_counter() - started
            vollog.debug("Hidden process detection failed closed", exc_info=True)
            return report


class LayerMemoryReader:
    """Adapt a Volatility layer to the bounded reader contract."""

    def __init__(self, layer: Any) -> None:
        self._layer = layer

    @property
    def minimum_address(self) -> int:
        return int(self._layer.minimum_address)

    @property
    def maximum_address(self) -> int:
        return int(self._layer.maximum_address)

    def read(self, offset: int, length: int) -> bytes:
        try:
            return self._layer.read(offset, length)
        except exceptions.InvalidAddressException as exc:
            raise MemoryReadError(offset, length, str(exc)) from exc
        except exceptions.LayerException as exc:
            raise MemoryReadError(offset, length, str(exc)) from exc


def safe_record_from_task(task: Any) -> TaskRecord:
    """Extract scalar facts from a Volatility task without raising."""
    errors: List[str] = []
    address = int(getattr(task, "vol").offset)
    record = TaskRecord(address=address)

    def value(callable_value: Callable[[], Any], field_name: str) -> Optional[Any]:
        try:
            return callable_value()
        except Exception as exc:  # Per-object isolation against smear/missing members.
            errors.append(f"{field_name} unreadable: {type(exc).__name__}")
            return None

    pid = value(lambda: int(task.pid), "pid")
    record.pid = pid if isinstance(pid, int) else None
    tgid = value(lambda: int(task.tgid), "tgid")
    record.tgid = tgid if isinstance(tgid, int) else None
    ppid = value(lambda: int(task.get_parent_pid()), "ppid")
    record.ppid = ppid if isinstance(ppid, int) else None
    comm = value(lambda: utility.array_to_string(task.comm), "comm")
    record.comm = comm if isinstance(comm, str) else None
    flags = value(lambda: int(task.flags), "flags")
    record.flags = flags if isinstance(flags, int) else None
    exit_state = value(lambda: int(task.exit_state), "exit_state")
    record.exit_state = exit_state if isinstance(exit_state, int) else None
    sched_class = value(lambda: int(task.sched_class), "sched_class")
    record.sched_class = sched_class if isinstance(sched_class, int) else None

    for field_name in ("mm", "active_mm"):
        mm_object = value(lambda: getattr(task, field_name), field_name)
        mm_value: Optional[int] = None
        if mm_object is not None:
            readable = value(
                lambda: bool(mm_object.is_readable()), f"{field_name}_readable"
            )
            if readable:
                mm_int = value(lambda: int(mm_object), field_name)
                mm_value = mm_int if isinstance(mm_int, int) else None
        setattr(record, field_name, mm_value)

    next_node = value(lambda: int(task.tasks.next), "tasks_next")
    record.tasks_next = next_node if isinstance(next_node, int) else None
    prev_node = value(lambda: int(task.tasks.prev), "tasks_prev")
    record.tasks_prev = prev_node if isinstance(prev_node, int) else None
    kernel_flag = value(lambda: bool(task.is_kernel_thread), "kernel_thread")
    if isinstance(kernel_flag, bool):
        record.kernel_thread_flag = kernel_flag
    elif record.flags is not None:
        record.kernel_thread_flag = (record.flags & PF_KTHREAD) != 0
    record.issues.extend(errors)
    return record


class HiddenProcessDetection(interfaces.plugins.PluginInterface):
    """Detect normal, unlinked, forged, and kernel-thread task objects."""

    _required_framework_version = (2, 13, 0)
    _version = PLUGIN_VERSION

    @classmethod
    def get_requirements(cls) -> List[requirements.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Linux kernel",
                architectures=["Intel32", "Intel64"],
            ),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(4, 0, 0)
            ),
            requirements.ListRequirement(
                name="pid",
                description="Filter on specific process IDs",
                element_type=int,
                optional=True,
            ),
            requirements.IntRequirement(
                name="workers",
                description="Number of bounded scanner worker threads (1 is deterministic)",
                optional=True,
                default=DEFAULT_MAX_WORKERS,
            ),
            requirements.IntRequirement(
                name="buffer-mb",
                description="Hard per-scan buffer cap in MiB (maximum 32)",
                optional=True,
                default=16,
            ),
            requirements.BooleanRequirement(
                name="check-spoofing",
                description="Compare executable, cmdline, and comm names for forged identity",
                optional=True,
                default=False,
            ),
        ]

    @staticmethod
    def _build_sched_anchors(
        context: interfaces.context.ContextInterface,
        vmlinux: Any,
        kernel_layer: Any,
    ) -> List[bytes]:
        is_32bit = not symbols.symbol_table_is_64bit(
            context=context, symbol_table_name=vmlinux.symbol_table_name
        )
        pack_format = "I" if is_32bit else "Q"
        anchors: List[bytes] = []
        for symbol_name in vmlinux.symbols:
            if "_sched_class" not in symbol_name:
                continue
            symbol = vmlinux.get_symbol(symbol_name)
            address = kernel_layer.canonicalize(symbol.address + vmlinux.offset)
            anchors.append(struct.pack(pack_format, address))
        return anchors

    @classmethod
    def detect_context(
        cls,
        context: interfaces.context.ContextInterface,
        kernel_module_name: str,
        *,
        workers: int = DEFAULT_MAX_WORKERS,
        buffer_mb: int = 4,
        check_spoofing: bool = False,
        allowed_pids: Optional[Sequence[int]] = None,
    ) -> DetectionReport:
        """Run the component against a constructed Volatility context."""
        started = time.perf_counter()
        report = DetectionReport(
            status=IntegrityStatus.OK,
            workers=max(1, int(workers)),
        )
        try:
            if isinstance(buffer_mb, bool) or not isinstance(buffer_mb, int):
                raise ValueError("buffer_mb must be an integer")
            buffer_bytes = buffer_mb * 1024 * 1024
            limits = ScanLimits(
                chunk_size=min(DEFAULT_CHUNK_SIZE, buffer_bytes),
                max_buffer_bytes=buffer_bytes,
                max_workers=max(1, int(workers)),
            )
            report.limits = limits

            vmlinux = context.modules[kernel_module_name]
            kernel_layer = context.layers[vmlinux.layer_name]
            layout = TaskLayout.from_kernel(vmlinux)
            missing = layout.missing_required()
            if missing:
                report.status = IntegrityStatus.UNVERIFIABLE
                report.observable = False
                report.errors.append(
                    "kernel symbol table is missing required task_struct fields: "
                    + ", ".join(missing)
                )
                report.elapsed_seconds = time.perf_counter() - started
                return report

            anchors = cls._build_sched_anchors(context, vmlinux, kernel_layer)
            report.anchors = anchors
            if not anchors:
                report.warnings.append("no *_sched_class symbols found")

            chain_records: Dict[int, TaskRecord] = {}
            chain_tasks: Dict[int, Any] = {}
            chain_addresses: Set[int] = set()
            chain_complete = True
            try:
                task_iterator = pslist.PsList.list_tasks(
                    context, kernel_module_name, include_threads=False
                )
                for task in task_iterator:
                    address = int(task.vol.offset)
                    chain_addresses.add(address)
                    chain_tasks[address] = task
                    chain_records[address] = safe_record_from_task(task)
            except Exception as exc:
                chain_complete = False
                report.errors.append(
                    f"init_task chain enumeration stopped early: {type(exc).__name__}: {exc}"
                )

            scan_records: Dict[int, TaskRecord] = {}
            scan_tasks: Dict[int, Any] = {}
            scan_addresses: Set[int] = set()
            if len(kernel_layer.dependencies) != 1:
                report.warnings.append(
                    "kernel layer does not have exactly one dependency; "
                    "scheduler-anchor scan used the first dependency"
                )
            if kernel_layer.dependencies:
                memory_layer_name = kernel_layer.dependencies[0]
                memory_layer = context.layers[memory_layer_name]
                reader = LayerMemoryReader(memory_layer)
                scan_result = BoundedAnchorScanner(limits).scan(
                    reader,
                    int(memory_layer.minimum_address),
                    int(memory_layer.maximum_address) + 1,
                    anchors,
                    workers=limits.max_workers,
                )
                report.errors.extend(scan_result.errors)
                report.scanned_bytes = scan_result.bytes_read
                report.read_calls = scan_result.read_calls
                report.peak_buffer_bytes = scan_result.peak_buffer_bytes
                report.truncated = scan_result.truncated

                symbol_table = vmlinux.symbol_table_name + constants.BANG
                for match in scan_result.matches:
                    task_address = match.offset - int(layout.sched_class)
                    scan_addresses.add(task_address)
                    if task_address in scan_records:
                        continue
                    try:
                        task = context.object(
                            symbol_table + "task_struct",
                            offset=task_address,
                            layer_name=memory_layer_name,
                            native_layer_name=vmlinux.layer_name,
                        )
                    except Exception as exc:
                        report.warnings.append(
                            f"cannot construct task at {task_address:#x}: "
                            f"{type(exc).__name__}"
                        )
                        continue
                    scan_tasks[task_address] = task
                    scan_records[task_address] = safe_record_from_task(task)
            else:
                report.errors.append("kernel layer has no memory dependency to scan")

            identities: Dict[int, IdentityEvidence] = {}
            if check_spoofing:
                try:
                    from volatility3.plugins.linux.malware import process_spoofing

                    for address, task in {**chain_tasks, **scan_tasks}.items():
                        try:
                            exe_path = (
                                process_spoofing.ProcessSpoofing.get_executable_path(
                                    context, task
                                )
                            )
                            cmdline = (
                                process_spoofing.ProcessSpoofing.get_cmdline_basename(
                                    context, task
                                )
                            )
                            comm = process_spoofing.ProcessSpoofing.get_comm(task)
                            identities[address] = IdentityEvidence(
                                comm=comm,
                                exe_basename=(
                                    PurePosixPath(exe_path).name if exe_path else None
                                ),
                                cmdline_basename=cmdline,
                            )
                        except Exception as exc:
                            report.warnings.append(
                                f"name correlation failed at {address:#x}: "
                                f"{type(exc).__name__}"
                            )
                except ImportError as exc:
                    report.warnings.append(f"spoofing enrichment unavailable: {exc}")

            allowed = set(int(pid) for pid in (allowed_pids or []) if pid is not None)
            observations: List[ProcessObservation] = []
            all_addresses = sorted(chain_addresses | scan_addresses)
            for address in all_addresses:
                record = chain_records.get(address)
                scan_record = scan_records.get(address)
                if record is None and scan_record is not None:
                    record = scan_record
                elif record is not None and scan_record is not None:
                    record.issues.extend(
                        issue
                        for issue in scan_record.issues
                        if issue not in record.issues
                    )
                    if record.sched_class is None:
                        record.sched_class = scan_record.sched_class
                    if record.exit_state is None:
                        record.exit_state = scan_record.exit_state
                if record is None:
                    continue
                observation = classify_task(
                    record,
                    linked=address in chain_addresses,
                    scanned=address in scan_addresses,
                    identity=identities.get(address),
                    chain_complete=chain_complete,
                    pf_kthread=layout.pf_kthread,
                    pid_max=layout.pid_max,
                )
                if allowed and observation.pid not in allowed:
                    continue
                observations.append(observation)

            report.observations = observations
            if report.errors or report.truncated or not chain_complete:
                report.status = IntegrityStatus.DEGRADED
            elif report.warnings:
                report.status = IntegrityStatus.DEGRADED
            else:
                report.status = IntegrityStatus.OK
            report.elapsed_seconds = time.perf_counter() - started
            return report
        except Exception as exc:
            report.status = IntegrityStatus.UNVERIFIABLE
            report.observable = False
            report.errors.append(
                f"context detection failed closed: {type(exc).__name__}: {exc}"
            )
            report.elapsed_seconds = time.perf_counter() - started
            vollog.debug(
                "Volatility hidden process detection failed closed", exc_info=True
            )
            return report

    def _generator(self):
        allowed_pids = self.config.get("pid")
        report = self.detect_context(
            self.context,
            self.config["kernel"],
            workers=int(
                self.config.get("workers", DEFAULT_MAX_WORKERS) or DEFAULT_MAX_WORKERS
            ),
            buffer_mb=int(self.config.get("buffer-mb", 4) or 4),
            check_spoofing=bool(self.config.get("check-spoofing", False)),
            allowed_pids=allowed_pids,
        )

        if not report.observations:
            yield (
                0,
                (
                    format_hints.Hex(0),
                    -1,
                    -1,
                    -1,
                    "",
                    report.status.value,
                    0.0,
                    False,
                    False,
                    False,
                    "; ".join(report.errors + report.warnings)
                    or "no task objects observed",
                    report.status.value,
                ),
            )
            return

        for observation in report.observations:
            yield (
                0,
                (
                    format_hints.Hex(observation.address),
                    observation.pid
                    if observation.pid is not None
                    else renderers.NotAvailableValue(),
                    observation.tgid
                    if observation.tgid is not None
                    else renderers.NotAvailableValue(),
                    observation.ppid
                    if observation.ppid is not None
                    else renderers.NotAvailableValue(),
                    observation.name,
                    observation.category.value,
                    observation.confidence,
                    observation.linked,
                    observation.scanned,
                    observation.kernel_thread,
                    "; ".join(observation.reasons),
                    report.status.value,
                ),
            )

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("OFFSET", format_hints.Hex),
                ("PID", int),
                ("TGID", int),
                ("PPID", int),
                ("COMM", str),
                ("CATEGORY", str),
                ("CONFIDENCE", float),
                ("CHAIN_VISIBLE", bool),
                ("SCAN_VISIBLE", bool),
                ("KERNEL_THREAD", bool),
                ("EVIDENCE", str),
                ("INTEGRITY", str),
            ],
            self._generator(),
        )
