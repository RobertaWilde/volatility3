"""Interruption, restart and catch-up behavior."""

import datetime

import pytest

from volatility3.framework.forensics import schedule, timeutil
from volatility3.framework.forensics.collector import Collector
from volatility3.framework.forensics.sources import (
    FailureAfterEventsSource,
    StaticEvidenceSource,
)
from volatility3.framework.forensics.store import EvidenceStore

WINDOW_START = datetime.datetime(2026, 12, 5, tzinfo=timeutil.UTC)
WINDOW_END = datetime.datetime(2026, 12, 6, tzinfo=timeutil.UTC)


def test_interrupted_window_can_be_replayed_without_duplicates(tmp_path, make_event):
    database = tmp_path / "resume.db"
    events = [
        make_event(index, when=WINDOW_START + datetime.timedelta(minutes=index))
        for index in range(10)
    ]
    source = StaticEvidenceSource(events, source_id="auth")
    failing_source = FailureAfterEventsSource(source, fail_after=3)

    first_store = EvidenceStore(database)
    first_collector = Collector(first_store, batch_size=1)
    with pytest.raises(RuntimeError):
        first_collector.collect_window(
            "case-resume", failing_source, WINDOW_START, WINDOW_END
        )
    segment_id = schedule.models.segment_identifier(
        "case-resume", "auth", WINDOW_START, WINDOW_END
    )
    interrupted_segment = first_store.get_segment(segment_id)
    assert interrupted_segment["status"] == "failed"
    assert first_store.count_evidence("case-resume") == 3
    first_store.close()

    restarted_store = EvidenceStore(database)
    try:
        restarted_collector = Collector(restarted_store, batch_size=4)
        result = restarted_collector.collect_window(
            "case-resume", source, WINDOW_START, WINDOW_END
        )
        assert result.observed == 10
        assert result.inserted == 7
        assert result.duplicates == 3
        assert restarted_store.count_evidence("case-resume") == 10
        segment = restarted_store.get_segment(segment_id)
        assert segment["status"] == "committed"
        assert segment["inserted_count"] == 7
        assert segment["duplicate_count"] == 3
        checkpoint = restarted_store.get_checkpoint("case-resume", "auth")
        assert checkpoint is not None
        assert checkpoint["watermark_us"] == timeutil.epoch_microseconds(WINDOW_END)
        assert checkpoint["last_event_id"] == "evt-000009"
        assert checkpoint["last_sequence"] == 10
        verification = restarted_store.verify_chain("case-resume")
        assert verification.valid, verification.errors
    finally:
        restarted_store.close()


def test_collect_sources_isolates_failed_source(tmp_path, make_event):
    store = EvidenceStore(tmp_path / "isolated.db")
    good = StaticEvidenceSource(
        [
            make_event(
                0, source_id="good", when=WINDOW_START + datetime.timedelta(minutes=1)
            )
        ],
        source_id="good",
    )
    bad = FailureAfterEventsSource(
        StaticEvidenceSource(
            [
                make_event(
                    index,
                    source_id="bad",
                    when=WINDOW_START + datetime.timedelta(minutes=index),
                )
                for index in range(4)
            ],
            source_id="bad",
        ),
        fail_after=1,
    )
    collector = Collector(store, max_workers=2, batch_size=1)
    outcomes = collector.collect_sources(
        "case-isolated", [good, bad], WINDOW_START, WINDOW_END
    )

    by_source = {outcome.task.source_id: outcome for outcome in outcomes}
    assert by_source["good"].ok
    assert not by_source["bad"].ok
    assert store.count_evidence("case-isolated") == 2
    assert store.verify_chain("case-isolated").valid
    store.close()


def test_concurrent_sources_and_repeated_collection_have_no_competition(
    tmp_path, make_event
):
    store = EvidenceStore(tmp_path / "concurrent-sources.db")
    sources = [
        StaticEvidenceSource(
            [
                make_event(
                    offset,
                    source_id=f"system-{source_index}",
                    case_id="case-race",
                    event_id=f"s{source_index}-e{offset}",
                    correlation_id=None,
                    when=WINDOW_START + datetime.timedelta(minutes=offset),
                )
                for offset in range(50)
            ],
            source_id=f"system-{source_index}",
        )
        for source_index in range(6)
    ]
    collector = Collector(store, max_workers=6, batch_size=17)
    first = collector.collect_sources("case-race", sources, WINDOW_START, WINDOW_END)
    second = collector.collect_sources("case-race", sources, WINDOW_START, WINDOW_END)

    assert all(outcome.ok for outcome in first)
    assert all(outcome.ok for outcome in second)
    assert store.count_evidence("case-race") == 300
    assert store.verify_chain("case-race").valid
    duplicate_total = sum(
        outcome.result.duplicates for outcome in second if outcome.result
    )
    assert duplicate_total == 300
    store.close()
