"""Cross-system correlation, timeline ordering and bundle export."""

import datetime
import json

from volatility3.framework.forensics import timeline, timeutil
from volatility3.framework.forensics.collector import Collector
from volatility3.framework.forensics.sources import StaticEvidenceSource
from volatility3.framework.forensics.store import EvidenceStore


def test_timeline_merges_sources_and_groups_correlation(tmp_path, make_event):
    start = datetime.datetime(2026, 12, 5, tzinfo=timeutil.UTC)
    events = [
        make_event(
            0,
            source_id="auth",
            when=start + datetime.timedelta(minutes=10),
            event_type="login",
            subject="alice login",
            correlation_id="INC-1",
        ),
        make_event(
            1,
            source_id="web",
            when=start + datetime.timedelta(minutes=12),
            event_type="http_request",
            subject="POST /login",
            correlation_id="INC-1",
        ),
        make_event(
            2,
            source_id="endpoint",
            when=start + datetime.timedelta(minutes=15),
            event_type="process_start",
            subject="powershell",
            correlation_id="INC-1",
        ),
        make_event(
            3,
            source_id="auth",
            when=start + datetime.timedelta(minutes=40),
            event_type="logout",
            subject="alice logout",
            correlation_id=None,
        ),
    ]
    sources = [
        StaticEvidenceSource(
            [event for event in events if event.source_id == source_id],
            source_id=source_id,
        )
        for source_id in ("auth", "web", "endpoint")
    ]
    store = EvidenceStore(tmp_path / "timeline.db")
    collector = Collector(store, max_workers=3)
    outcomes = collector.collect_sources(
        "timeline-case", sources, start, start + datetime.timedelta(days=1)
    )
    assert all(outcome.ok for outcome in outcomes)

    report = timeline.build_timeline(store, "timeline-case")
    assert [entry.subject for entry in report.entries] == [
        "alice login",
        "POST /login",
        "powershell",
        "alice logout",
    ]
    assert len(report.groups) == 1
    group = report.groups[0]
    assert group.correlation_id == "INC-1"
    assert group.cross_system is True
    assert group.source_ids == ["auth", "endpoint", "web"]
    assert group.event_count == 3

    bundle = timeline.export_bundle(store, "timeline-case", tmp_path / "bundle")
    manifest = json.loads((tmp_path / "bundle" / "manifest.json").read_text())
    assert manifest["evidence_count"] == 4
    assert manifest["chain_valid"] is True
    assert {file_entry["path"] for file_entry in manifest["files"]} == {
        "evidence.jsonl",
        "timeline.json",
        "chain-verification.json",
        "coverage.json",
    }
    evidence_lines = (
        (tmp_path / "bundle" / "evidence.jsonl").read_text().strip().splitlines()
    )
    assert len(evidence_lines) == 4
    timeline_document = json.loads((tmp_path / "bundle" / "timeline.json").read_text())
    assert timeline_document["cross_system_group_count"] == 1
    chain_document = json.loads(
        (tmp_path / "bundle" / "chain-verification.json").read_text()
    )
    assert chain_document["valid"] is True
    store.close()
    assert bundle["manifest_path"].endswith("manifest.json")
