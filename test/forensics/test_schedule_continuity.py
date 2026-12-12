"""Seven-day continuity, gap detection and scheduled catch-up."""

import datetime

from volatility3.framework.forensics import schedule, timeutil
from volatility3.framework.forensics.collector import Collector
from volatility3.framework.forensics.sources import StaticEvidenceSource
from volatility3.framework.forensics.store import EvidenceStore

WEEK_START = datetime.datetime(2026, 12, 5, 0, 0, tzinfo=timeutil.UTC)
HOUR = datetime.timedelta(hours=1)
SOURCE_IDS = ("web", "auth", "endpoint")


def _weekly_sources(make_event, *, complete: bool = True):
    sources = []
    for source_index, source_id in enumerate(SOURCE_IDS):
        events = []
        for hour in range(168):
            if not complete and hour >= 100:
                break
            events.append(
                make_event(
                    hour * 3 + source_index,
                    source_id=source_id,
                    case_id="week-case",
                    event_id=f"{source_id}-h{hour:03d}",
                    correlation_id=f"week-incident-{hour // 24}",
                    when=WEEK_START + datetime.timedelta(hours=hour, minutes=30),
                )
            )
        sources.append(StaticEvidenceSource(events, source_id=source_id))
    return sources


def test_hourly_ticks_for_seven_days_have_no_gap(tmp_path, make_event):
    store = EvidenceStore(tmp_path / "week.db")
    collector = Collector(store, max_workers=3, batch_size=32)
    sources = _weekly_sources(make_event)

    for hour in range(168):
        now = WEEK_START + datetime.timedelta(hours=hour + 1)
        outcomes = schedule.run_tick(
            collector, "week-case", sources, now, interval=HOUR
        )
        assert all(outcome.ok for outcome in outcomes)

    report = schedule.CoveragePlanner(store).reconcile(
        "week-case",
        sources,
        WEEK_START + datetime.timedelta(days=7),
        days=7,
        interval=HOUR,
    )

    assert report.expected_windows == 168 * 3
    assert report.committed_windows == 504
    assert report.failed_windows == 0
    assert report.missing_windows == 0
    assert report.coverage_ratio == 1.0
    assert report.continuous_for_period is True
    assert store.count_evidence("week-case") == 504
    assert store.verify_chain("week-case").valid
    store.close()


def test_missing_windows_are_detected_and_backfilled(tmp_path, make_event):
    store = EvidenceStore(tmp_path / "gap.db")
    collector = Collector(store, max_workers=3, batch_size=32)
    partial_sources = _weekly_sources(make_event, complete=False)

    for hour in range(100):
        now = WEEK_START + datetime.timedelta(hours=hour + 1)
        schedule.run_tick(collector, "gap-case", partial_sources, now, interval=HOUR)

    planner = schedule.CoveragePlanner(store)
    gap_report = planner.reconcile(
        "gap-case",
        partial_sources,
        WEEK_START + datetime.timedelta(days=7),
        days=7,
        interval=HOUR,
    )
    assert gap_report.committed_windows == 100 * 3
    assert gap_report.missing_windows == 68 * 3
    assert len(gap_report.gaps) == 204
    assert {gap.source_id for gap in gap_report.gaps} == set(SOURCE_IDS)

    complete_sources = _weekly_sources(make_event)
    result = schedule.run_catch_up(
        collector,
        "gap-case",
        complete_sources,
        WEEK_START + datetime.timedelta(days=7),
        days=7,
        interval=HOUR,
    )

    assert not schedule.Collector.failures(result.outcomes)
    assert result.coverage.continuous_for_period is True
    assert result.coverage.committed_windows == 504
    assert store.count_evidence("gap-case") == 504
    assert store.verify_chain("gap-case").valid
    store.close()
