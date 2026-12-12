"""Source adapters and window filtering."""

import datetime
import enum

import pytest

from volatility3.framework.forensics import models, timeutil
from volatility3.framework.forensics.sources import (
    FailureAfterEventsSource,
    JsonlEvidenceSource,
    StaticEvidenceSource,
    TimelineSource,
)


class TimelineKind(enum.IntEnum):
    CREATED = 1
    MODIFIED = 2


def test_jsonl_source_maps_records_and_filters_window(tmp_path, write_jsonl):
    start = datetime.datetime(2026, 12, 5, tzinfo=timeutil.UTC)
    end = datetime.datetime(2026, 12, 6, tzinfo=timeutil.UTC)
    records = [
        {
            "event_id": "a",
            "timestamp": "2026-12-05T01:00:00Z",
            "type": "login",
            "message": "first",
            "sequence": 7,
            "trace_id": "corr-1",
            "host": "web",
        },
        {
            "event_id": "b",
            "timestamp": "2026-12-06T01:00:00Z",
            "type": "logout",
            "message": "outside",
        },
        {
            "timestamp": "2026-12-05T02:00:00+00:00",
            "message": "without-id",
        },
    ]
    path = write_jsonl("auth.jsonl", records)
    source = JsonlEvidenceSource(
        path,
        source_id="auth",
        timestamp_field="timestamp",
        event_type_fields=("type",),
        subject_fields=("message",),
        correlation_fields=("trace_id",),
    )

    events = list(source.iter_window(start, end))

    assert [event.event_id for event in events] == ["a", "auth.jsonl:3"]
    assert events[0].event_type == "login"
    assert events[0].subject == "first"
    assert events[0].sequence == 7
    assert events[0].correlation_id == "corr-1"
    assert events[0].payload["host"] == "web"
    assert events[1].event_id == "auth.jsonl:3"


def test_jsonl_source_rejects_missing_timestamp(tmp_path, write_jsonl):
    path = write_jsonl("bad.jsonl", [{"event_id": "x"}])
    source = JsonlEvidenceSource(path)
    with pytest.raises(models.SourceReadError):
        list(
            source.iter_window(
                datetime.datetime(2026, 12, 5, tzinfo=timeutil.UTC),
                datetime.datetime(2026, 12, 6, tzinfo=timeutil.UTC),
            )
        )


def test_static_source_uses_utc_window_boundaries(make_event):
    source = StaticEvidenceSource(
        [
            make_event(
                0, when=datetime.datetime(2026, 12, 5, 23, 59, tzinfo=timeutil.UTC)
            ),
            make_event(
                1, when=datetime.datetime(2026, 12, 6, 0, 0, tzinfo=timeutil.UTC)
            ),
        ],
        source_id="static",
    )
    events = list(
        source.iter_window(
            datetime.datetime(2026, 12, 5, tzinfo=timeutil.UTC),
            datetime.datetime(2026, 12, 6, tzinfo=timeutil.UTC),
        )
    )
    assert [event.event_id for event in events] == ["evt-000000"]


def test_timeline_source_accepts_volatility_style_rows():
    rows = [
        (
            "C:\\Windows\\system32\\config\\SAM",
            TimelineKind.MODIFIED,
            datetime.datetime(2026, 12, 5, 12, tzinfo=timeutil.UTC),
        ),
        (
            "/etc/passwd",
            TimelineKind.CREATED,
            datetime.datetime(2026, 12, 6, 12, tzinfo=timeutil.UTC),
        ),
    ]
    source = TimelineSource(lambda: rows)
    events = list(
        source.iter_window(
            datetime.datetime(2026, 12, 5, tzinfo=timeutil.UTC),
            datetime.datetime(2026, 12, 6, tzinfo=timeutil.UTC),
        )
    )
    assert len(events) == 1
    event = events[0]
    assert event.source_type == "volatility.timeline"
    assert event.event_type == "MODIFIED"
    assert "SAM" in event.subject
    assert event.payload["timeline_type_value"] == 2


def test_failure_source_stops_after_configured_events(make_event):
    source = FailureAfterEventsSource(
        StaticEvidenceSource([make_event(index) for index in range(5)]),
        fail_after=2,
    )
    with pytest.raises(RuntimeError, match="simulated"):
        list(
            source.iter_window(
                datetime.datetime(2026, 12, 5, tzinfo=timeutil.UTC),
                datetime.datetime(2026, 12, 10, tzinfo=timeutil.UTC),
            )
        )
