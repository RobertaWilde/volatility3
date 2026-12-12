"""JSON configuration loading for standalone evidence collection."""

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import budget
from .sources import EvidenceSource, JsonlEvidenceSource, StaticEvidenceSource


@dataclass
class SourceConfig:
    id: str
    type: str = "jsonl"
    path: Optional[str] = None
    source_type: Optional[str] = None
    options: Dict[str, Any] = field(default_factory=dict)
    records: Optional[List[Dict[str, Any]]] = None


@dataclass
class CollectionConfig:
    case_id: str
    state_dir: str
    sources: List[SourceConfig]
    interval_seconds: int = 3600
    coverage_days: int = 7
    max_workers: int = 4
    max_overhead_ratio: float = 1.3
    output_dir: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CollectionConfig":
        case_id = data.get("case_id")
        state_dir = data.get("state_dir")
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError("configuration requires a non-empty case_id")
        if not isinstance(state_dir, str) or not state_dir.strip():
            raise ValueError("configuration requires a non-empty state_dir")
        raw_sources = data.get("sources")
        if not isinstance(raw_sources, list) or not raw_sources:
            raise ValueError("configuration requires at least one source")
        sources: List[SourceConfig] = []
        for index, raw_source in enumerate(raw_sources):
            if not isinstance(raw_source, dict):
                raise ValueError(f"sources[{index}] must be an object")
            source_id = raw_source.get("id") or raw_source.get("source_id")
            if not isinstance(source_id, str) or not source_id.strip():
                raise ValueError(f"sources[{index}] requires an id")
            sources.append(
                SourceConfig(
                    id=source_id,
                    type=str(raw_source.get("type", "jsonl")),
                    path=raw_source.get("path"),
                    source_type=raw_source.get("source_type"),
                    options=dict(raw_source.get("options", {})),
                    records=raw_source.get("records"),
                )
            )
        interval_seconds = int(data.get("interval_seconds", 3600))
        coverage_days = int(data.get("coverage_days", 7))
        max_workers = int(data.get("max_workers", 4))
        max_ratio = float(data.get("max_overhead_ratio", 1.3))
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be positive")
        if coverage_days <= 0:
            raise ValueError("coverage_days must be positive")
        if max_workers <= 0:
            raise ValueError("max_workers must be positive")
        if max_ratio < 1.0:
            raise ValueError("max_overhead_ratio must be at least 1.0")
        return cls(
            case_id=case_id,
            state_dir=state_dir,
            sources=sources,
            interval_seconds=interval_seconds,
            coverage_days=coverage_days,
            max_workers=max_workers,
            max_overhead_ratio=max_ratio,
            output_dir=data.get("output_dir"),
        )


def load_config(path: Any) -> tuple:
    config_path = Path(path).resolve()
    data = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("collection configuration must be a JSON object")
    return CollectionConfig.from_dict(data), config_path.parent


def _resolve_path(value: str, base_dir: Path) -> Path:
    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = base_dir / candidate
    return candidate.resolve()


def build_sources(
    config: CollectionConfig, base_dir: Optional[Path] = None
) -> List[EvidenceSource]:
    base = base_dir or Path.cwd()
    sources: List[EvidenceSource] = []
    for source_config in config.sources:
        source_type = source_config.source_type or f"{source_config.type}-source"
        if source_config.type == "jsonl":
            if not source_config.path:
                raise ValueError(f"source {source_config.id!r} requires path")
            path = _resolve_path(source_config.path, base)
            options = dict(source_config.options)
            options.setdefault("source_id", source_config.id)
            options.setdefault("source_type", source_type)
            sources.append(JsonlEvidenceSource(path, **options))
        elif source_config.type in ("records", "inline"):
            records = source_config.records or []
            events = [budget.normalize_raw_record(record) for record in records]
            for event in events:
                event.source_id = source_config.id
                event.source_type = source_type
            sources.append(
                StaticEvidenceSource(
                    events,
                    source_id=source_config.id,
                    source_type=source_type,
                )
            )
        else:
            raise ValueError(
                f"source {source_config.id!r} uses unsupported type "
                f"{source_config.type!r}"
            )
    return sources
