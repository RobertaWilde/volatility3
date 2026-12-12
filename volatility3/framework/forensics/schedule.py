"""Schedule fixed windows, reconcile coverage, and trigger catch-up."""

import dataclasses
import datetime
from typing import Any, Dict, List, Sequence

from . import models, timeutil
from .collector import CollectionOutcome, CollectionTask, Collector
from .sources import EvidenceSource
from .store import EvidenceStore


DEFAULT_INTERVAL = datetime.timedelta(hours=1)
DEFAULT_DAYS = 7


@dataclasses.dataclass
class CatchUpResult:
    planned_tasks: List[CollectionTask]
    outcomes: List[CollectionOutcome]
    coverage: models.CoverageReport

    @property
    def success(self) -> bool:
        return self.coverage.continuous_for_period and not Collector.failures(
            self.outcomes
        )


class CoveragePlanner:
    """Compute expected windows and compare them with committed segments."""

    def __init__(self, store: EvidenceStore) -> None:
        self.store = store

    def range_bounds(
        self,
        now: Any,
        days: int = DEFAULT_DAYS,
        interval: datetime.timedelta = DEFAULT_INTERVAL,
    ) -> tuple:
        end_time = timeutil.floor_to_interval(now, interval)
        start_time = timeutil.floor_to_interval(
            end_time - datetime.timedelta(days=days), interval
        )
        return start_time, end_time

    def build_tasks(
        self,
        case_id: str,
        sources: Sequence[EvidenceSource],
        now: Any,
        *,
        days: int = DEFAULT_DAYS,
        interval: datetime.timedelta = DEFAULT_INTERVAL,
    ) -> List[CollectionTask]:
        start_time, end_time = self.range_bounds(now, days, interval)
        tasks: List[CollectionTask] = []
        for source in sources:
            for window_start, window_end in timeutil.iter_windows(
                start_time, end_time, interval
            ):
                tasks.append(
                    CollectionTask(
                        source_id=source.source_id,
                        start=window_start,
                        end=window_end,
                        segment_id=models.segment_identifier(
                            case_id, source.source_id, window_start, window_end
                        ),
                    )
                )
        return tasks

    def pending_tasks(
        self,
        case_id: str,
        sources: Sequence[EvidenceSource],
        now: Any,
        *,
        days: int = DEFAULT_DAYS,
        interval: datetime.timedelta = DEFAULT_INTERVAL,
    ) -> List[CollectionTask]:
        pending: List[CollectionTask] = []
        for task in self.build_tasks(
            case_id, sources, now, days=days, interval=interval
        ):
            segment = self.store.get_segment(task.segment_id)
            if segment is None or segment.get("status") != "committed":
                pending.append(task)
        return pending

    def reconcile(
        self,
        case_id: str,
        sources: Sequence[EvidenceSource],
        now: Any,
        *,
        days: int = DEFAULT_DAYS,
        interval: datetime.timedelta = DEFAULT_INTERVAL,
    ) -> models.CoverageReport:
        start_time, end_time = self.range_bounds(now, days, interval)
        tasks = self.build_tasks(case_id, sources, now, days=days, interval=interval)
        segments = self.store.list_segments(
            case_id,
            start_us=timeutil.epoch_microseconds(start_time),
            end_us=timeutil.epoch_microseconds(end_time),
        )
        segments_by_id = {row["segment_id"]: row for row in segments}

        committed = 0
        failed = 0
        missing = 0
        gaps: List[models.CoverageGap] = []
        for task in tasks:
            segment = segments_by_id.get(task.segment_id)
            if segment is not None and segment.get("status") == "committed":
                committed += 1
                continue
            if segment is not None and segment.get("status") == "failed":
                failed += 1
                reason = "segment_failed: " + str(segment.get("error") or "unknown")
            elif segment is not None and segment.get("status") == "collecting":
                missing += 1
                reason = "segment_interrupted_before_commit"
            else:
                missing += 1
                reason = "window_never_collected"
            gaps.append(
                models.CoverageGap(
                    source_id=task.source_id,
                    start=task.start,
                    end=task.end,
                    segment_id=task.segment_id,
                    reason=reason,
                )
            )

        source_count = len(sources)
        window_count = len(list(timeutil.iter_windows(start_time, end_time, interval)))
        return models.CoverageReport(
            case_id=case_id,
            start=start_time,
            end=end_time,
            interval_seconds=interval.total_seconds(),
            expected_windows=window_count * source_count,
            committed_windows=committed,
            failed_windows=failed,
            missing_windows=missing,
            gaps=gaps,
        )


def run_catch_up(
    collector: Collector,
    case_id: str,
    sources: Sequence[EvidenceSource],
    now: Any,
    *,
    days: int = DEFAULT_DAYS,
    interval: datetime.timedelta = DEFAULT_INTERVAL,
) -> CatchUpResult:
    """Collect every missing or incomplete window in the coverage period."""
    planner = CoveragePlanner(collector.store)
    planned = planner.build_tasks(case_id, sources, now, days=days, interval=interval)
    pending = [
        task
        for task in planned
        if (segment := collector.store.get_segment(task.segment_id)) is None
        or segment.get("status") != "committed"
    ]
    outcomes = collector.collect_tasks(
        case_id, pending, {source.source_id: source for source in sources}
    )
    coverage = planner.reconcile(case_id, sources, now, days=days, interval=interval)
    return CatchUpResult(
        planned_tasks=planned,
        outcomes=outcomes,
        coverage=coverage,
    )


def current_tick_window(
    now: Any, interval: datetime.timedelta = DEFAULT_INTERVAL
) -> tuple:
    end_time = timeutil.parse_timestamp(now)
    return end_time - interval, end_time


def run_tick(
    collector: Collector,
    case_id: str,
    sources: Sequence[EvidenceSource],
    now: Any,
    *,
    interval: datetime.timedelta = DEFAULT_INTERVAL,
) -> List[CollectionOutcome]:
    """Collect the most recent interval for every configured source."""
    start_time, end_time = current_tick_window(now, interval)
    return collector.collect_sources(case_id, sources, start_time, end_time)


def summarize_outcomes(outcomes: Sequence[CollectionOutcome]) -> Dict[str, int]:
    results = Collector.successful_results(outcomes)
    return {
        "tasks": len(outcomes),
        "successful": len(results),
        "failed": len(Collector.failures(outcomes)),
        "observed": sum(result.observed for result in results),
        "inserted": sum(result.inserted for result in results),
        "duplicates": sum(result.duplicates for result in results),
        "elapsed_ns": sum(result.elapsed_ns for result in results),
    }
