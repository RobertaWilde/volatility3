"""Merge persisted evidence into a reconstructed cross-system timeline."""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import models, timeutil
from .store import EvidenceStore


def build_timeline(
    store: EvidenceStore,
    case_id: str,
    *,
    start: Any = None,
    end: Any = None,
    source_ids: Optional[Sequence[str]] = None,
) -> models.TimelineReport:
    store.ensure_query_indexes()
    rows = store.query_evidence(
        case_id,
        start=start,
        end=end,
        source_ids=source_ids,
        order_by_time=True,
    )
    entries: List[models.TimelineEntry] = []
    groups_by_id: Dict[str, List[models.TimelineEntry]] = {}

    for row in rows:
        payload = json.loads(row["payload_json"])
        occurred_at = timeutil.from_epoch_microseconds(int(row["occurred_at_us"]))
        entry = models.TimelineEntry(
            evidence_id=str(row["evidence_id"]),
            chain_sequence=int(row["chain_sequence"]),
            case_id=str(row["case_id"]),
            source_id=str(row["source_id"]),
            source_type=str(row["source_type"]),
            event_id=str(row["event_id"]),
            occurred_at=occurred_at,
            event_type=str(row["event_type"]),
            subject=str(row["subject"]),
            correlation_id=row["correlation_id"]
            if row["correlation_id"] is not None
            else None,
            payload=payload if isinstance(payload, dict) else {"value": payload},
        )
        entries.append(entry)
        if entry.correlation_id:
            groups_by_id.setdefault(entry.correlation_id, []).append(entry)

    groups: List[models.CorrelationGroup] = []
    for correlation_id, group_entries in groups_by_id.items():
        source_ids_in_group = models.unique_sorted(
            [entry.source_id for entry in group_entries]
        )
        ordered = sorted(group_entries, key=lambda entry: entry.occurred_at)
        groups.append(
            models.CorrelationGroup(
                correlation_id=correlation_id,
                start=ordered[0].occurred_at,
                end=ordered[-1].occurred_at,
                source_ids=source_ids_in_group,
                event_count=len(ordered),
                cross_system=len(source_ids_in_group) >= 2,
                entries=ordered,
            )
        )
    groups.sort(key=lambda group: (group.start, group.correlation_id))

    start_time = timeutil.parse_timestamp(start) if start is not None else None
    end_time = timeutil.parse_timestamp(end) if end is not None else None
    return models.TimelineReport(
        case_id=case_id,
        start=start_time,
        end=end_time,
        entries=entries,
        groups=groups,
    )


def render_timeline_text(
    report: models.TimelineReport, limit: Optional[int] = None
) -> str:
    entries = report.entries if limit is None else report.entries[:limit]
    lines = [
        f"case={report.case_id} entries={len(report.entries)} "
        f"cross_system_groups={len(report.cross_system_groups)}"
    ]
    for entry in entries:
        correlation = (
            f" correlation={entry.correlation_id}" if entry.correlation_id else ""
        )
        lines.append(
            f"{timeutil.isoformat(entry.occurred_at)} "
            f"[{entry.source_id}:{entry.source_type}] "
            f"{entry.event_type} {entry.subject}{correlation} "
            f"evidence={entry.evidence_id[:12]}"
        )
    return "\n".join(lines)


def _write_json(path: Path, value: Any) -> None:
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )


def export_bundle(
    store: EvidenceStore,
    case_id: str,
    output_dir: Any,
    *,
    coverage: Optional[models.CoverageReport] = None,
) -> Dict[str, Any]:
    """Write a reviewable evidence bundle with hashed manifest."""
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    rows = store.query_evidence(case_id, order_by_time=False)

    evidence_path = output_path / "evidence.jsonl"
    with evidence_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            record = dict(row)
            record["payload"] = json.loads(record.pop("payload_json"))
            record["occurred_at"] = timeutil.isoformat(
                timeutil.from_epoch_microseconds(int(record["occurred_at_us"]))
            )
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")

    timeline = build_timeline(store, case_id)
    timeline_path = output_path / "timeline.json"
    _write_json(timeline_path, timeline.to_dict())

    chain = store.verify_chain(case_id)
    chain_path = output_path / "chain-verification.json"
    _write_json(
        chain_path,
        {
            "case_id": chain.case_id,
            "valid": chain.valid,
            "count": chain.count,
            "head_hash": chain.head_hash,
            "errors": chain.errors,
        },
    )

    coverage_path = output_path / "coverage.json"
    if coverage is not None:
        _write_json(coverage_path, coverage.to_dict())
    else:
        coverage_path.write_text("{}\n", encoding="utf-8")

    file_entries = []
    for path in sorted(output_path.iterdir()):
        if not path.is_file() or path.name == "manifest.json":
            continue
        data = path.read_bytes()
        file_entries.append(
            {
                "path": path.name,
                "bytes": len(data),
                "sha256": models.sha256_hex(data),
            }
        )
    manifest = {
        "case_id": case_id,
        "format": "volatility3-cross-system-evidence-bundle-v1",
        "evidence_count": len(rows),
        "chain_valid": chain.valid,
        "files": file_entries,
    }
    _write_json(output_path / "manifest.json", manifest)
    return {
        "output_dir": str(output_path),
        "evidence_path": str(evidence_path),
        "timeline_path": str(timeline_path),
        "chain_path": str(chain_path),
        "coverage_path": str(coverage_path),
        "manifest_path": str(output_path / "manifest.json"),
        "manifest": manifest,
    }
