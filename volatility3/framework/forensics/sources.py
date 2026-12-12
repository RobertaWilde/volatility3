"""Evidence source adapters for logs, synthetic fixtures, and Volatility."""

import abc
import json
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Optional, Sequence

from . import models, timeutil


class EvidenceSource(abc.ABC):
    """A source that can return evidence events inside a time window."""

    source_id: str
    source_type: str

    @abc.abstractmethod
    def iter_window(
        self,
        start: Any,
        end: Any,
    ) -> Iterator[models.EvidenceEvent]:
        """Yield events with ``start <= occurred_at < end``."""


class StaticEvidenceSource(EvidenceSource):
    """In-memory source used by tests and small bundled fixtures."""

    def __init__(
        self,
        events: Iterable[models.EvidenceEvent],
        source_id: str = "static",
        source_type: str = "static",
    ) -> None:
        self.source_id = source_id
        self.source_type = source_type
        self._events = list(events)

    def iter_window(self, start: Any, end: Any) -> Iterator[models.EvidenceEvent]:
        start_time = timeutil.parse_timestamp(start)
        end_time = timeutil.parse_timestamp(end)
        for event in self._events:
            occurred_at = timeutil.parse_timestamp(event.occurred_at)
            if start_time <= occurred_at < end_time:
                yield event


class JsonlEvidenceSource(EvidenceSource):
    """Read JSON Lines records from one operating system or application log.

    Stable event IDs default to ``file-name:line-number``.  Callers can map a
    source-specific record ID, sequence and timestamp field through the
    constructor options.
    """

    def __init__(
        self,
        path: Any,
        source_id: Optional[str] = None,
        source_type: str = "jsonl-log",
        *,
        timestamp_field: str = "timestamp",
        event_id_field: str = "event_id",
        sequence_field: str = "sequence",
        subject_fields: Sequence[str] = (
            "subject",
            "message",
            "description",
            "name",
        ),
        event_type_fields: Sequence[str] = ("event_type", "type", "action", "event"),
        correlation_fields: Sequence[str] = (
            "correlation_id",
            "correlation",
            "trace_id",
            "request_id",
        ),
        raw_ref: Optional[str] = None,
    ) -> None:
        self.path = Path(path)
        self.source_id = source_id or self.path.stem
        self.source_type = source_type
        self.timestamp_field = timestamp_field
        self.event_id_field = event_id_field
        self.sequence_field = sequence_field
        self.subject_fields = tuple(subject_fields)
        self.event_type_fields = tuple(event_type_fields)
        self.correlation_fields = tuple(correlation_fields)
        self.raw_ref = raw_ref or str(self.path)

    @staticmethod
    def _first_mapping_value(record: Mapping[str, Any], fields: Sequence[str]) -> Any:
        for field in fields:
            value = record.get(field)
            if value not in (None, ""):
                return value
        return None

    def _event_from_record(
        self, record: Mapping[str, Any], line_number: int
    ) -> models.EvidenceEvent:
        timestamp_value = record.get(self.timestamp_field)
        if timestamp_value is None:
            raise models.SourceReadError(
                f"{self.path}:{line_number} is missing {self.timestamp_field!r}"
            )
        occurred_at = timeutil.parse_timestamp(timestamp_value)
        event_id = record.get(self.event_id_field) or record.get("id")
        if event_id in (None, ""):
            event_id = f"{self.path.name}:{line_number}"
        sequence = record.get(self.sequence_field)
        if sequence is None:
            sequence = line_number
        subject = self._first_mapping_value(record, self.subject_fields)
        event_type = self._first_mapping_value(record, self.event_type_fields)
        correlation_id = self._first_mapping_value(record, self.correlation_fields)
        return models.EvidenceEvent(
            source_id=self.source_id,
            event_id=str(event_id),
            occurred_at=occurred_at,
            event_type=str(event_type or "log-record"),
            subject=str(subject or ""),
            payload=dict(record),
            sequence=int(sequence) if isinstance(sequence, (int, float)) else None,
            correlation_id=str(correlation_id) if correlation_id is not None else None,
            raw_ref=self.raw_ref,
            source_type=self.source_type,
        )

    def iter_window(self, start: Any, end: Any) -> Iterator[models.EvidenceEvent]:
        start_time = timeutil.parse_timestamp(start)
        end_time = timeutil.parse_timestamp(end)
        try:
            handle = self.path.open("r", encoding="utf-8")
        except OSError as exc:
            raise models.SourceReadError(f"cannot open {self.path}: {exc}") from exc
        with handle:
            for line_number, line in enumerate(handle, start=1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise models.SourceReadError(
                        f"invalid JSON at {self.path}:{line_number}: {exc.msg}"
                    ) from exc
                if not isinstance(record, dict):
                    raise models.SourceReadError(
                        f"record at {self.path}:{line_number} must be a JSON object"
                    )
                event = self._event_from_record(record, line_number)
                if start_time <= event.occurred_at < end_time:
                    yield event


class TimelineSource(EvidenceSource):
    """Adapt Volatility ``TimeLinerInterface.generate_timeline()`` rows.

    Accepted rows are ``(description, timestamp_type, timestamp)`` tuples or
    mappings with ``description``, ``timestamp_type`` and ``timestamp`` keys.
    A callable returning an iterable is supported so generator-based plugins
    can be replayed during catch-up.
    """

    def __init__(
        self,
        rows: Any,
        source_id: str = "volatility-timeline",
        source_type: str = "volatility.timeline",
    ) -> None:
        self._rows = rows
        self.source_id = source_id
        self.source_type = source_type

    def _row_iterable(self) -> Iterable[Any]:
        if callable(self._rows):
            return self._rows()
        return self._rows

    @staticmethod
    def _row_parts(row: Any, index: int) -> tuple:
        if isinstance(row, Mapping):
            description = row.get("description") or row.get("item") or ""
            timestamp_type = row.get("timestamp_type") or row.get("type")
            timestamp = row.get("timestamp") or row.get("time")
            row_id = row.get("event_id") or row.get("id")
            return description, timestamp_type, timestamp, row_id
        if (
            isinstance(row, Sequence)
            and not isinstance(row, (str, bytes))
            and len(row) >= 3
        ):
            description, timestamp_type, timestamp = row[0], row[1], row[2]
            row_id = row[3] if len(row) > 3 else None
            return description, timestamp_type, timestamp, row_id
        raise models.SourceReadError(f"unsupported timeline row at index {index}")

    def iter_window(self, start: Any, end: Any) -> Iterator[models.EvidenceEvent]:
        start_time = timeutil.parse_timestamp(start)
        end_time = timeutil.parse_timestamp(end)
        for index, row in enumerate(self._row_iterable()):
            description, timestamp_type, timestamp, row_id = self._row_parts(row, index)
            occurred_at = timeutil.parse_timestamp(timestamp)
            if not (start_time <= occurred_at < end_time):
                continue
            type_name = getattr(timestamp_type, "name", None) or str(timestamp_type)
            type_value = getattr(timestamp_type, "value", timestamp_type)
            event_id = str(row_id or f"timeline:{index:08d}:{type_name.lower()}")
            yield models.EvidenceEvent(
                source_id=self.source_id,
                event_id=event_id,
                occurred_at=occurred_at,
                event_type=type_name,
                subject=str(description or ""),
                payload={
                    "timeline_type": type_name,
                    "timeline_type_value": type_value
                    if isinstance(type_value, int)
                    else str(type_value),
                    "row_index": index,
                },
                sequence=index + 1,
                raw_ref="volatility3.framework.plugins.timeliner",
                source_type=self.source_type,
            )


class FailureAfterEventsSource(EvidenceSource):
    """Test double that fails after yielding a fixed number of events."""

    def __init__(
        self,
        source: EvidenceSource,
        fail_after: int,
        error: Optional[Exception] = None,
    ) -> None:
        self._source = source
        self.fail_after = fail_after
        self.error = error or RuntimeError("simulated collection interruption")
        self.source_id = source.source_id
        self.source_type = source.source_type

    def iter_window(self, start: Any, end: Any) -> Iterator[models.EvidenceEvent]:
        yielded = 0
        for event in self._source.iter_window(start, end):
            if yielded >= self.fail_after:
                raise self.error
            yielded += 1
            yield event
