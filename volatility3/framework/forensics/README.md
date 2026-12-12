# Cross-system evidence collection

This package adds a restart-safe evidence ledger and timeline reconstruction
layer to Volatility 3. It is intentionally standard-library only and can ingest
JSONL logs from multiple operating systems or applications, in-memory fixtures,
and rows produced by `volatility3.framework.plugins.timeliner.Timeliner`.

## Requirements mapping

- Complete cross-system evidence and reconstructable timeline: every record is
  stored with its source, event time, correlation id, payload checksum and a
  per-case hash chain. `timeline.build_timeline` sorts records across sources
  and groups correlated events; `timeline.export_bundle` writes
  `evidence.jsonl`, `timeline.json`, `chain-verification.json`,
  `coverage.json` and a hashed `manifest.json`.
- Collection overhead no greater than 1.3 times the baseline: `budget.py`
  measures elapsed and CPU cost for the normalization/checksum baseline and the
  ledger pipeline. `OverheadBudget` applies the strict `1.3` ratio, and
  `test_representative_evidence_workload_respects_1_3_overhead` runs a real
  repeated calibration workload.
- Interrupted collection can be backfilled: each source/window has a
  deterministic segment id and status. Committed batches are idempotent through
  the natural key `(case_id, source_id, event_id)`; a failed segment is retried
  from the same window, and `schedule.run_catch_up` fills missing or
  incomplete windows.
- Concurrent collection without races: `Collector.collect_tasks` runs
  independent source/window tasks in a thread pool. SQLite write transactions
  use `BEGIN IMMEDIATE`, busy timeouts and unique constraints; in-process
  stores also serialize writes with a re-entrant lock.
- No gaps over one week: `CoveragePlanner` aligns hourly windows over a
  configurable seven-day period and compares expected windows with committed
  segments. `test_hourly_ticks_for_seven_days_have_no_gap` simulates 168 hourly
  ticks for three systems (504 windows), and
  `test_missing_windows_are_detected_and_backfilled` verifies detection and
  catch-up after 100 ticks.

## Python API

```python
import datetime

from volatility3.framework.forensics import schedule, timeutil, timeline
from volatility3.framework.forensics.collector import Collector
from volatility3.framework.forensics.sources import JsonlEvidenceSource
from volatility3.framework.forensics.store import EvidenceStore

now = datetime.datetime(2026, 12, 12, tzinfo=timeutil.UTC)
sources = [
    JsonlEvidenceSource("auth.jsonl", source_id="auth", timestamp_field="timestamp"),
    JsonlEvidenceSource("web.jsonl", source_id="web", timestamp_field="@timestamp"),
]

with EvidenceStore("evidence.db") as store:
    collector = Collector(store, max_workers=4)
    result = schedule.run_catch_up(
        collector,
        "incident-2026-12",
        sources,
        now,
        days=7,
        interval=datetime.timedelta(hours=1),
    )
    print(result.coverage.to_dict())
    report = timeline.build_timeline(store, "incident-2026-12")
    timeline.export_bundle(store, "incident-2026-12", "bundle")
```

Volatility timeline rows can be adapted without loading a memory image:

```python
from volatility3.framework.forensics.sources import TimelineSource

source = TimelineSource(
    lambda: timeliner_plugin.generate_timeline(), source_id="memory-timeline"
)
```

## Command line

Create a JSON configuration:

```json
{
  "case_id": "incident-2026-12",
  "state_dir": "./evidence-state",
  "output_dir": "./evidence-bundle",
  "interval_seconds": 3600,
  "coverage_days": 7,
  "max_workers": 4,
  "sources": [
    {
      "id": "auth",
      "type": "jsonl",
      "path": "auth.jsonl",
      "options": {"timestamp_field": "timestamp"}
    }
  ]
}
```

Run catch-up, verify the chain and export the timeline:

```bash
python -m volatility3.framework.forensics.cli collect \
  --config collection.json --now 2026-12-12T00:00:00Z --strict-continuity
python -m volatility3.framework.forensics.cli verify \
  --state-dir ./evidence-state --case-id incident-2026-12
python -m volatility3.framework.forensics.cli timeline \
  --state-dir ./evidence-state --case-id incident-2026-12
```

The optional overhead calibration command is:

```bash
python -m volatility3.framework.forensics.cli benchmark \
  --records 500 --repeats 5 --payload-size 65536 --limit 1.3
```

## Tests

```bash
pytest test/forensics --volatility=vol.py -q
ruff check volatility3/framework/forensics test/forensics
ruff format --check volatility3/framework/forensics test/forensics
PYTHONPATH=. python test/volatility3_code_analysis.py
```
