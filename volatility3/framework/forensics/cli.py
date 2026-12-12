"""Command line interface for cross-system evidence collection."""

import argparse
import datetime
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import budget, models, schedule, timeutil, timeline
from .collector import Collector
from .config import build_sources, load_config
from .store import EvidenceStore


def _json_print(value: Dict[str, Any]) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=False))


def _database_path(state_dir: str, db: Optional[str] = None) -> Path:
    if db:
        return Path(db)
    return Path(state_dir) / "evidence.db"


def _chain_dict(verification: models.ChainVerification) -> Dict[str, Any]:
    return {
        "valid": verification.valid,
        "count": verification.count,
        "head_hash": verification.head_hash,
        "errors": verification.errors,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m volatility3.framework.forensics.cli",
        description="Collect cross-system evidence and reconstruct timelines.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    collect_parser = subparsers.add_parser("collect", help="Run collection from config")
    collect_parser.add_argument(
        "--config", required=True, help="JSON collection config"
    )
    collect_parser.add_argument(
        "--now", help="Override current UTC time (ISO-8601) for deterministic runs"
    )
    collect_parser.add_argument(
        "--mode",
        choices=("catch-up", "tick"),
        default="catch-up",
        help="catch-up fills the configured week; tick collects one interval",
    )
    collect_parser.add_argument(
        "--strict-continuity",
        action="store_true",
        help="Exit non-zero when chain verification or coverage is incomplete",
    )

    verify_parser = subparsers.add_parser("verify", help="Verify hash chain")
    verify_parser.add_argument("--state-dir", required=True)
    verify_parser.add_argument("--db", help="Override evidence database path")
    verify_parser.add_argument("--case-id", required=True)

    timeline_parser = subparsers.add_parser(
        "timeline", help="Build and export timeline bundle"
    )
    timeline_parser.add_argument("--state-dir", required=True)
    timeline_parser.add_argument("--db", help="Override evidence database path")
    timeline_parser.add_argument("--case-id", required=True)
    timeline_parser.add_argument("--output", help="Bundle output directory")

    benchmark_parser = subparsers.add_parser(
        "benchmark", help="Measure overhead against the baseline pipeline"
    )
    benchmark_parser.add_argument("--records", type=int, default=10_000)
    benchmark_parser.add_argument("--repeats", type=int, default=5)
    benchmark_parser.add_argument("--limit", type=float, default=1.3)
    benchmark_parser.add_argument(
        "--payload-size",
        type=int,
        default=64,
        help="Padding bytes per synthetic record for workload calibration",
    )

    return parser


def _command_collect(args: argparse.Namespace) -> int:
    config, base_dir = load_config(args.config)
    database_path = _database_path(config.state_dir)
    output_dir = Path(config.output_dir or (Path(config.state_dir) / "bundle"))
    sources = build_sources(config, base_dir)
    now = (
        timeutil.parse_timestamp(args.now)
        if args.now
        else datetime.datetime.now(timeutil.UTC)
    )
    interval = datetime.timedelta(seconds=config.interval_seconds)

    with EvidenceStore(database_path) as store:
        collector = Collector(store, max_workers=config.max_workers)
        coverage: Optional[models.CoverageReport] = None
        outcomes: Sequence[schedule.CollectionOutcome] = []
        if args.mode == "catch-up":
            result = schedule.run_catch_up(
                collector,
                config.case_id,
                sources,
                now,
                days=config.coverage_days,
                interval=interval,
            )
            coverage = result.coverage
            outcomes = result.outcomes
        else:
            outcomes = schedule.run_tick(
                collector, config.case_id, sources, now, interval=interval
            )
            planner = schedule.CoveragePlanner(store)
            coverage = planner.reconcile(
                config.case_id,
                sources,
                now,
                days=config.coverage_days,
                interval=interval,
            )

        chain = store.verify_chain(config.case_id)
        bundle = timeline.export_bundle(
            store, config.case_id, output_dir, coverage=coverage
        )

    summary = {
        "command": "collect",
        "case_id": config.case_id,
        "database": str(database_path),
        "mode": args.mode,
        "now": timeutil.isoformat(now),
        "sources": [source.source_id for source in sources],
        "outcomes": schedule.summarize_outcomes(list(outcomes)),
        "chain": _chain_dict(chain),
        "coverage": coverage.to_dict() if coverage is not None else None,
        "bundle": {
            "output_dir": bundle["output_dir"],
            "manifest_path": bundle["manifest_path"],
        },
    }
    _json_print(summary)

    if not chain.valid:
        return 1
    if args.strict_continuity and (
        (coverage is not None and not coverage.continuous_for_period)
        or schedule.Collector.failures(list(outcomes))
    ):
        return 2
    return 0


def _command_verify(args: argparse.Namespace) -> int:
    database_path = _database_path(args.state_dir, args.db)
    with EvidenceStore(database_path) as store:
        verification = store.verify_chain(args.case_id)
        source_ids = store.list_source_ids(args.case_id)
    _json_print(
        {
            "command": "verify",
            "database": str(database_path),
            "sources": source_ids,
            "chain": _chain_dict(verification),
        }
    )
    return 0 if verification.valid else 1


def _command_timeline(args: argparse.Namespace) -> int:
    database_path = _database_path(args.state_dir, args.db)
    output_dir = args.output or str(Path(args.state_dir) / "bundle")
    with EvidenceStore(database_path) as store:
        report = timeline.build_timeline(store, args.case_id)
        bundle = timeline.export_bundle(store, args.case_id, output_dir)
    _json_print(
        {
            "command": "timeline",
            "database": str(database_path),
            "output_dir": output_dir,
            "entry_count": len(report.entries),
            "cross_system_groups": len(report.cross_system_groups),
            "manifest_path": bundle["manifest_path"],
        }
    )
    return 0


def _command_benchmark(args: argparse.Namespace) -> int:
    result = budget.benchmark_overhead(
        record_count=args.records,
        repeats=args.repeats,
        limit=args.limit,
        payload_size=args.payload_size,
    )
    _json_print(result.to_dict())
    return 0 if result.within_limit else 2


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "collect": _command_collect,
        "verify": _command_verify,
        "timeline": _command_timeline,
        "benchmark": _command_benchmark,
    }
    try:
        return handlers[args.command](args)
    except (OSError, ValueError, models.ForensicsError, json.JSONDecodeError) as exc:
        _json_print({"error": f"{type(exc).__name__}: {exc}"})
        return 1


if __name__ == "__main__":
    sys.exit(main())
