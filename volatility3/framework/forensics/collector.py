"""Concurrent collection orchestration with restart-safe segments."""

import dataclasses
import datetime
import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, List, Mapping, Optional, Sequence

from . import models, timeutil
from .sources import EvidenceSource
from .store import EvidenceStore


@dataclasses.dataclass
class CollectionTask:
    source_id: str
    start: datetime.datetime
    end: datetime.datetime
    segment_id: str


@dataclasses.dataclass
class CollectionOutcome:
    task: CollectionTask
    result: Optional[models.WindowResult] = None
    error: Optional[BaseException] = None

    @property
    def ok(self) -> bool:
        return self.error is None and self.result is not None


class Collector:
    """Collect windows from sources and persist them through ``EvidenceStore``."""

    def __init__(
        self,
        store: EvidenceStore,
        *,
        max_workers: Optional[int] = None,
        batch_size: int = 500,
    ) -> None:
        self.store = store
        cpu_count = os.cpu_count() or 2
        self.max_workers = max_workers or min(8, max(2, cpu_count))
        self.batch_size = max(1, batch_size)

    def collect_window(
        self,
        case_id: str,
        source: EvidenceSource,
        start: Any,
        end: Any,
        segment_id: Optional[str] = None,
    ) -> models.WindowResult:
        """Collect one source/window.

        Committed batches are idempotent.  If the source or store fails after
        one or more batches, the segment is marked failed and a later retry
        replays the same deterministic segment without creating duplicates.
        """
        start_time = timeutil.parse_timestamp(start)
        end_time = timeutil.parse_timestamp(end)
        if end_time <= start_time:
            raise ValueError("collection window end must be after start")
        resolved_segment_id = segment_id or models.segment_identifier(
            case_id, source.source_id, start_time, end_time
        )
        self.store.start_segment(
            segment_id=resolved_segment_id,
            case_id=case_id,
            source_id=source.source_id,
            source_type=source.source_type,
            start=start_time,
            end=end_time,
        )

        started_ns = time.perf_counter_ns()
        observed = 0
        inserted = 0
        duplicates = 0
        pending: List[models.EvidenceEvent] = []
        last_event: Optional[models.EvidenceEvent] = None

        try:
            for event in source.iter_window(start_time, end_time):
                if event.case_id != case_id:
                    event.case_id = case_id
                observed += 1
                last_event = event
                pending.append(event)
                if len(pending) >= self.batch_size:
                    append_result = self.store.append_events(
                        case_id, pending, resolved_segment_id
                    )
                    inserted += append_result.inserted
                    duplicates += append_result.duplicates
                    pending.clear()

            if pending:
                append_result = self.store.append_events(
                    case_id, pending, resolved_segment_id
                )
                inserted += append_result.inserted
                duplicates += append_result.duplicates
                pending.clear()

            elapsed_ns = time.perf_counter_ns() - started_ns
            self.store.complete_segment(
                resolved_segment_id,
                observed=observed,
                inserted=inserted,
                duplicates=duplicates,
                watermark=end_time,
            )
            self.store.update_checkpoint(
                case_id,
                source.source_id,
                end_time,
                last_sequence=last_event.sequence if last_event else None,
                last_event_id=last_event.event_id if last_event else None,
            )
            return models.WindowResult(
                segment_id=resolved_segment_id,
                case_id=case_id,
                source_id=source.source_id,
                start=start_time,
                end=end_time,
                observed=observed,
                inserted=inserted,
                duplicates=duplicates,
                elapsed_ns=elapsed_ns,
                status="committed",
            )
        except Exception as exc:
            self.store.fail_segment(resolved_segment_id, f"{type(exc).__name__}: {exc}")
            raise

    def collect_tasks(
        self,
        case_id: str,
        tasks: Sequence[CollectionTask],
        sources: Mapping[str, EvidenceSource],
    ) -> List[CollectionOutcome]:
        """Run independent source/window tasks concurrently.

        The SQLite ledger and natural-key constraints serialize writes and
        deduplicate retries.  One failing task does not prevent other tasks
        from being collected.
        """
        outcomes: List[CollectionOutcome] = []
        if not tasks:
            return outcomes
        with ThreadPoolExecutor(
            max_workers=min(self.max_workers, len(tasks)),
            thread_name_prefix="evidence-collector",
        ) as executor:
            future_to_task = {}
            for task in tasks:
                source = sources.get(task.source_id)
                if source is None:
                    outcomes.append(
                        CollectionOutcome(
                            task=task,
                            error=models.ForensicsError(
                                f"unknown source {task.source_id!r}"
                            ),
                        )
                    )
                    continue
                future = executor.submit(
                    self.collect_window,
                    case_id,
                    source,
                    task.start,
                    task.end,
                    task.segment_id,
                )
                future_to_task[future] = task

            for future in as_completed(future_to_task):
                task = future_to_task[future]
                try:
                    result = future.result()
                except Exception as exc:  # isolation point for one collection task
                    outcomes.append(CollectionOutcome(task=task, error=exc))
                else:
                    outcomes.append(CollectionOutcome(task=task, result=result))

        outcomes.sort(
            key=lambda outcome: (
                outcome.task.start,
                outcome.task.source_id,
                outcome.task.segment_id,
            )
        )
        return outcomes

    def collect_sources(
        self,
        case_id: str,
        sources: Sequence[EvidenceSource],
        start: Any,
        end: Any,
    ) -> List[CollectionOutcome]:
        start_time = timeutil.parse_timestamp(start)
        end_time = timeutil.parse_timestamp(end)
        tasks = [
            CollectionTask(
                source_id=source.source_id,
                start=start_time,
                end=end_time,
                segment_id=models.segment_identifier(
                    case_id, source.source_id, start_time, end_time
                ),
            )
            for source in sources
        ]
        return self.collect_tasks(
            case_id, tasks, {source.source_id: source for source in sources}
        )

    @staticmethod
    def successful_results(
        outcomes: Sequence[CollectionOutcome],
    ) -> List[models.WindowResult]:
        return [
            outcome.result
            for outcome in outcomes
            if outcome.ok and outcome.result is not None
        ]

    @staticmethod
    def failures(outcomes: Sequence[CollectionOutcome]) -> List[CollectionOutcome]:
        return [outcome for outcome in outcomes if not outcome.ok]
