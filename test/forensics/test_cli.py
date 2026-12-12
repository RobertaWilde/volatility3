"""End-to-end CLI coverage for collection, verification and timeline export."""

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _write_source(path: Path, source_id: str) -> None:
    records = []
    for day in range(7):
        records.append(
            {
                "event_id": f"{source_id}-day-{day}",
                "timestamp": f"2026-12-{5 + day:02d}T12:00:00Z",
                "event_type": ("login", "http_request", "process_start")[day % 3],
                "subject": f"{source_id} daily event {day}",
                "sequence": day + 1,
                "correlation_id": "cli-incident",
                "source": source_id,
            }
        )
    path.write_text(
        "\n".join(json.dumps(record) for record in records) + "\n",
        encoding="utf-8",
    )


def _run_cli(*arguments: str, tmp_path: Path) -> subprocess.CompletedProcess:
    environment = os.environ.copy()
    environment["PYTHONPATH"] = (
        str(REPO_ROOT) + os.pathsep + environment.get("PYTHONPATH", "")
    )
    return subprocess.run(
        [sys.executable, "-m", "volatility3.framework.forensics.cli", *arguments],
        cwd=str(REPO_ROOT),
        env=environment,
        text=True,
        capture_output=True,
        timeout=90,
        check=False,
    )


def test_cli_collect_verify_and_timeline(tmp_path):
    for source_id in ("auth", "web", "endpoint"):
        _write_source(tmp_path / f"{source_id}.jsonl", source_id)

    config = {
        "case_id": "cli-case",
        "state_dir": str(tmp_path / "state"),
        "output_dir": str(tmp_path / "bundle"),
        "interval_seconds": 3600,
        "coverage_days": 7,
        "max_workers": 3,
        "sources": [
            {
                "id": source_id,
                "type": "jsonl",
                "path": f"{source_id}.jsonl",
                "options": {
                    "timestamp_field": "timestamp",
                    "event_type_fields": ["event_type"],
                    "subject_fields": ["subject"],
                    "correlation_fields": ["correlation_id"],
                },
            }
            for source_id in ("auth", "web", "endpoint")
        ],
    }
    config_path = tmp_path / "collection.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")

    collect = _run_cli(
        "collect",
        "--config",
        str(config_path),
        "--now",
        "2026-12-12T00:00:00Z",
        "--strict-continuity",
        tmp_path=tmp_path,
    )
    assert collect.returncode == 0, collect.stderr + collect.stdout
    summary = json.loads(collect.stdout)
    assert summary["chain"]["valid"] is True
    assert summary["chain"]["count"] == 21
    assert summary["coverage"]["continuous_for_period"] is True
    assert summary["coverage"]["committed_windows"] == 504
    assert Path(summary["bundle"]["manifest_path"]).exists()

    verify = _run_cli(
        "verify",
        "--state-dir",
        str(tmp_path / "state"),
        "--case-id",
        "cli-case",
        tmp_path=tmp_path,
    )
    assert verify.returncode == 0, verify.stderr + verify.stdout
    verification = json.loads(verify.stdout)
    assert verification["chain"]["valid"] is True
    assert verification["sources"] == ["auth", "endpoint", "web"]

    timeline = _run_cli(
        "timeline",
        "--state-dir",
        str(tmp_path / "state"),
        "--case-id",
        "cli-case",
        "--output",
        str(tmp_path / "timeline-bundle"),
        tmp_path=tmp_path,
    )
    assert timeline.returncode == 0, timeline.stderr + timeline.stdout
    timeline_summary = json.loads(timeline.stdout)
    assert timeline_summary["entry_count"] == 21
    assert timeline_summary["cross_system_groups"] == 1
    assert (tmp_path / "timeline-bundle" / "timeline.json").exists()
