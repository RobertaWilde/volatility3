"""Core evidence records and report data structures."""

import dataclasses
import datetime
import hashlib
import json
from typing import Any, Dict, List, Mapping, Optional, Sequence

from . import timeutil

GENESIS_HASH = hashlib.sha256(b"volatility3-cross-system-evidence-chain-v1").hexdigest()


class ForensicsError(Exception):
    """Base class for forensic collection errors."""


class EvidenceConflictError(ForensicsError):
    """Raised when a stable evidence key is reused with different content."""


class SourceReadError(ForensicsError):
    """Raised when an evidence source cannot be read or parsed."""


def canonical_json(value: Any) -> bytes:
    """Serialize a value deterministically for checksums and hash chains."""

    def default(obj: Any) -> Any:
        if isinstance(obj, datetime.datetime):
            return timeutil.isoformat(obj)
        if isinstance(obj, (bytes, bytearray)):
            return bytes(obj).hex()
        if dataclasses.is_dataclass(obj):
            return dataclasses.asdict(obj)  # type: ignore[arg-type]
        if isinstance(obj, Mapping):
            return dict(obj)
        raise TypeError(f"Object is not JSON serializable: {type(obj).__name__}")

    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=default,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclasses.dataclass
class EvidenceEvent:
    """One immutable observation from one system or forensic tool."""

    source_id: str
    event_id: str
    occurred_at: datetime.datetime
    event_type: str = "evidence"
    subject: str = ""
    payload: Mapping[str, Any] = dataclasses.field(default_factory=dict)
    case_id: str = ""
    collected_at: Optional[datetime.datetime] = None
    sequence: Optional[int] = None
    correlation_id: Optional[str] = None
    raw_ref: Optional[str] = None
    source_type: str = "generic"
    schema_version: int = 1


@dataclasses.dataclass
class AppendResult:
    inserted: int
    duplicates: int
    chain_start_sequence: int
    chain_end_sequence: int
    head_hash: str


@dataclasses.dataclass
class WindowResult:
    segment_id: str
    case_id: str
    source_id: str
    start: datetime.datetime
    end: datetime.datetime
    observed: int
    inserted: int
    duplicates: int
    elapsed_ns: int
    status: str = "committed"


@dataclasses.dataclass
class ChainVerification:
    case_id: str
    valid: bool
    count: int
    head_hash: str
    errors: List[str] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class CoverageGap:
    source_id: str
    start: datetime.datetime
    end: datetime.datetime
    segment_id: str
    reason: str


@dataclasses.dataclass
class CoverageReport:
    case_id: str
    start: datetime.datetime
    end: datetime.datetime
    interval_seconds: float
    expected_windows: int
    committed_windows: int
    failed_windows: int
    missing_windows: int
    gaps: List[CoverageGap] = dataclasses.field(default_factory=list)

    @property
    def coverage_ratio(self) -> float:
        if self.expected_windows == 0:
            return 1.0
        return self.committed_windows / self.expected_windows

    @property
    def continuous_for_period(self) -> bool:
        return (
            self.expected_windows > 0
            and self.committed_windows == self.expected_windows
            and self.failed_windows == 0
            and self.missing_windows == 0
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "case_id": self.case_id,
            "start": timeutil.isoformat(self.start),
            "end": timeutil.isoformat(self.end),
            "interval_seconds": self.interval_seconds,
            "expected_windows": self.expected_windows,
            "committed_windows": self.committed_windows,
            "failed_windows": self.failed_windows,
            "missing_windows": self.missing_windows,
            "coverage_ratio": round(self.coverage_ratio, 6),
            "continuous_for_period": self.continuous_for_period,
            "gaps": [
                {
                    "source_id": gap.source_id,
                    "start": timeutil.isoformat(gap.start),
                    "end": timeutil.isoformat(gap.end),
                    "segment_id": gap.segment_id,
                    "reason": gap.reason,
                }
                for gap in self.gaps
            ],
        }


@dataclasses.dataclass
class TimelineEntry:
    evidence_id: str
    chain_sequence: int
    case_id: str
    source_id: str
    source_type: str
    event_id: str
    occurred_at: datetime.datetime
    event_type: str
    subject: str
    correlation_id: Optional[str]
    payload: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "chain_sequence": self.chain_sequence,
            "case_id": self.case_id,
            "source_id": self.source_id,
            "source_type": self.source_type,
            "event_id": self.event_id,
            "occurred_at": timeutil.isoformat(self.occurred_at),
            "event_type": self.event_type,
            "subject": self.subject,
            "correlation_id": self.correlation_id,
            "payload": self.payload,
        }


@dataclasses.dataclass
class CorrelationGroup:
    correlation_id: str
    start: datetime.datetime
    end: datetime.datetime
    source_ids: List[str]
    event_count: int
    cross_system: bool
    entries: List[TimelineEntry]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "correlation_id": self.correlation_id,
            "start": timeutil.isoformat(self.start),
            "end": timeutil.isoformat(self.end),
            "source_ids": self.source_ids,
            "event_count": self.event_count,
            "cross_system": self.cross_system,
            "entries": [entry.to_dict() for entry in self.entries],
        }


@dataclasses.dataclass
class TimelineReport:
    case_id: str
    start: Optional[datetime.datetime]
    end: Optional[datetime.datetime]
    entries: List[TimelineEntry]
    groups: List[CorrelationGroup]

    @property
    def cross_system_groups(self) -> List[CorrelationGroup]:
        return [group for group in self.groups if group.cross_system]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "case_id": self.case_id,
            "start": timeutil.isoformat(self.start) if self.start else None,
            "end": timeutil.isoformat(self.end) if self.end else None,
            "entry_count": len(self.entries),
            "correlation_group_count": len(self.groups),
            "cross_system_group_count": len(self.cross_system_groups),
            "entries": [entry.to_dict() for entry in self.entries],
            "groups": [group.to_dict() for group in self.groups],
        }


@dataclasses.dataclass
class CostSample:
    elapsed_ns: int
    cpu_ns: int
    records: int
    bytes_processed: int = 0


@dataclasses.dataclass
class BudgetDecision:
    ratio: float
    limit: float
    within_limit: bool
    metric: str
    baseline: CostSample
    enhanced: CostSample

    def to_dict(self) -> Dict[str, Any]:
        return {
            "metric": self.metric,
            "ratio": round(self.ratio, 6),
            "limit": self.limit,
            "within_limit": self.within_limit,
            "baseline": dataclasses.asdict(self.baseline),
            "enhanced": dataclasses.asdict(self.enhanced),
        }


def require_text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


def stable_evidence_id(case_id: str, source_id: str, event_id: str) -> str:
    material = f"{case_id}\x1f{source_id}\x1f{event_id}".encode()
    return sha256_hex(material)


def segment_identifier(
    case_id: str,
    source_id: str,
    start: datetime.datetime,
    end: datetime.datetime,
) -> str:
    material = (
        f"{case_id}\x1f{source_id}\x1f"
        f"{timeutil.epoch_microseconds(start)}\x1f"
        f"{timeutil.epoch_microseconds(end)}"
    ).encode()
    return "seg_" + sha256_hex(material)[:20]


def unique_sorted(values: Sequence[str]) -> List[str]:
    return sorted(set(values))
