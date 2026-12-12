"""Measure collection overhead against the normalization/checksum baseline."""

import datetime
import statistics
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import models, timeutil
from .store import EvidenceStore

DEFAULT_OVERHEAD_LIMIT = 1.3


def measure_call(
    callback: Any, *args: Any, **kwargs: Any
) -> Tuple[Any, models.CostSample]:
    started_ns = time.perf_counter_ns()
    cpu_started_ns = time.process_time_ns()
    result = callback(*args, **kwargs)
    elapsed_ns = time.perf_counter_ns() - started_ns
    cpu_ns = time.process_time_ns() - cpu_started_ns
    return result, models.CostSample(
        elapsed_ns=max(0, elapsed_ns),
        cpu_ns=max(0, cpu_ns),
        records=0,
    )


@dataclass
class OverheadBudget:
    limit: float = DEFAULT_OVERHEAD_LIMIT
    metric: str = "elapsed_ns"

    def ratio(self, enhanced: models.CostSample, baseline: models.CostSample) -> float:
        baseline_value = max(1, getattr(baseline, self.metric))
        enhanced_value = max(0, getattr(enhanced, self.metric))
        return enhanced_value / baseline_value

    def evaluate(
        self, enhanced: models.CostSample, baseline: models.CostSample
    ) -> models.BudgetDecision:
        ratio = self.ratio(enhanced, baseline)
        return models.BudgetDecision(
            ratio=ratio,
            limit=self.limit,
            within_limit=ratio <= self.limit,
            metric=self.metric,
            baseline=baseline,
            enhanced=enhanced,
        )


@dataclass
class BenchmarkResult:
    record_count: int
    repeats: int
    ratios: List[float] = field(default_factory=list)
    baseline_samples: List[models.CostSample] = field(default_factory=list)
    enhanced_samples: List[models.CostSample] = field(default_factory=list)
    decision: Optional[models.BudgetDecision] = None

    @property
    def median_ratio(self) -> float:
        return statistics.median(self.ratios) if self.ratios else float("inf")

    @property
    def within_limit(self) -> bool:
        return self.decision is not None and self.decision.within_limit

    def to_dict(self) -> Dict[str, Any]:
        return {
            "record_count": self.record_count,
            "repeats": self.repeats,
            "ratios": [round(ratio, 6) for ratio in self.ratios],
            "median_ratio": round(self.median_ratio, 6),
            "limit": self.decision.limit if self.decision else DEFAULT_OVERHEAD_LIMIT,
            "within_limit": self.within_limit,
            "decision": self.decision.to_dict() if self.decision else None,
        }


def make_raw_records(
    count: int,
    *,
    case_id: str = "benchmark-case",
    start: Optional[datetime.datetime] = None,
    payload_size: int = 64,
) -> List[Dict[str, Any]]:
    """Build deterministic cross-system-like JSON records."""
    if count < 0:
        raise ValueError("count must be non-negative")
    start_time = start or datetime.datetime(2026, 12, 5, tzinfo=timeutil.UTC)
    sources = ("web-prod-01", "auth-prod-01", "endpoint-win-01")
    records: List[Dict[str, Any]] = []
    for index in range(count):
        source_id = sources[index % len(sources)]
        occurred_at = start_time + datetime.timedelta(seconds=index * 37)
        records.append(
            {
                "case_id": case_id,
                "source_id": source_id,
                "source_type": "synthetic-cross-system",
                "event_id": f"evt-{index:08d}",
                "occurred_at": timeutil.isoformat(occurred_at),
                "event_type": ("login", "http_request", "process_start")[index % 3],
                "subject": f"event {index} from {source_id}",
                "sequence": index + 1,
                "correlation_id": f"incident-{index // 120:04d}",
                "payload": {
                    "index": index,
                    "host": source_id,
                    "user": f"user-{index % 25}",
                    "request_id": f"req-{index:08x}",
                    "detail": "x" * payload_size,
                    "tags": ["forensics", "synthetic", f"batch-{index // 1000}"],
                },
            }
        )
    return records


def normalize_raw_record(raw: Dict[str, Any]) -> models.EvidenceEvent:
    payload = raw.get("payload", {})
    return models.EvidenceEvent(
        case_id=str(raw["case_id"]),
        source_id=str(raw["source_id"]),
        event_id=str(raw["event_id"]),
        occurred_at=timeutil.parse_timestamp(raw["occurred_at"]),
        event_type=str(raw.get("event_type", "benchmark-record")),
        subject=str(raw.get("subject", "")),
        payload=payload if isinstance(payload, dict) else {"value": payload},
        sequence=raw.get("sequence") if isinstance(raw.get("sequence"), int) else None,
        correlation_id=raw.get("correlation_id")
        if raw.get("correlation_id") is not None
        else None,
        source_type=str(raw.get("source_type", "benchmark")),
    )


def run_baseline_pipeline(records: Sequence[Dict[str, Any]]) -> Tuple[int, int]:
    """Legacy acquisition path: parse, normalize and fingerprint records."""
    bytes_processed = 0
    checksum_count = 0
    for raw in records:
        event = normalize_raw_record(raw)
        models.sha256_hex(models.canonical_json(dict(event.payload)))
        bytes_processed += len(models.canonical_json(raw))
        checksum_count += 1
    return checksum_count, bytes_processed


def run_enhanced_pipeline(
    records: Sequence[Dict[str, Any]],
    store: EvidenceStore,
    segment_id: Optional[str] = None,
) -> Tuple[models.AppendResult, int]:
    """New path: same normalization plus atomic ledger and hash chain."""
    events = [normalize_raw_record(raw) for raw in records]
    bytes_processed = sum(len(models.canonical_json(raw)) for raw in records)
    case_id = str(records[0]["case_id"]) if records else "empty"
    append_result = store.append_events(case_id, events, segment_id)
    return append_result, bytes_processed


def benchmark_overhead(
    record_count: int = 10_000,
    repeats: int = 5,
    *,
    limit: float = DEFAULT_OVERHEAD_LIMIT,
    payload_size: int = 64,
) -> BenchmarkResult:
    """Compare median enhanced collection cost with the baseline pipeline.

    Each enhanced repeat uses a fresh in-memory ledger and a distinct case so
    idempotent replay does not make later repeats artificially cheaper.
    """
    if repeats < 1:
        raise ValueError("repeats must be at least 1")
    budget = OverheadBudget(limit=limit)
    result = BenchmarkResult(record_count=record_count, repeats=repeats)

    for repeat in range(repeats):
        baseline_records = make_raw_records(
            record_count,
            case_id=f"baseline-{repeat}",
            payload_size=payload_size,
        )
        (baseline_count, baseline_bytes), baseline_sample = measure_call(
            run_baseline_pipeline, baseline_records
        )
        baseline_sample.records = baseline_count
        baseline_sample.bytes_processed = baseline_bytes
        result.baseline_samples.append(baseline_sample)

        enhanced_records = make_raw_records(
            record_count,
            case_id=f"enhanced-{repeat}",
            payload_size=payload_size,
        )
        with EvidenceStore(":memory:") as store:
            (append_result, enhanced_bytes), enhanced_sample = measure_call(
                run_enhanced_pipeline, enhanced_records, store
            )
        enhanced_sample.records = append_result.inserted
        enhanced_sample.bytes_processed = enhanced_bytes
        result.enhanced_samples.append(enhanced_sample)
        result.ratios.append(budget.ratio(enhanced_sample, baseline_sample))

    median_baseline_elapsed = statistics.median(
        sample.elapsed_ns for sample in result.baseline_samples
    )
    median_enhanced_elapsed = statistics.median(
        sample.elapsed_ns for sample in result.enhanced_samples
    )
    median_baseline = models.CostSample(
        elapsed_ns=int(median_baseline_elapsed),
        cpu_ns=int(
            statistics.median(sample.cpu_ns for sample in result.baseline_samples)
        ),
        records=result.record_count,
        bytes_processed=result.baseline_samples[0].bytes_processed,
    )
    median_enhanced = models.CostSample(
        elapsed_ns=int(median_enhanced_elapsed),
        cpu_ns=int(
            statistics.median(sample.cpu_ns for sample in result.enhanced_samples)
        ),
        records=result.record_count,
        bytes_processed=result.enhanced_samples[0].bytes_processed,
    )
    result.decision = budget.evaluate(median_enhanced, median_baseline)
    result.decision.ratio = result.median_ratio
    result.decision.within_limit = result.median_ratio <= limit
    return result
