"""Shared fixtures for forensic collection tests."""

import datetime
import json
from pathlib import Path
from typing import Any, Dict, Iterable, Optional

import pytest

from volatility3.framework.forensics import models, timeutil
from volatility3.framework.forensics.store import EvidenceStore


@pytest.fixture
def utc_start() -> datetime.datetime:
    return datetime.datetime(2026, 12, 5, 0, 0, tzinfo=timeutil.UTC)


@pytest.fixture
def make_event(utc_start):
    def _make(
        index: int = 0,
        *,
        source_id: str = "web-prod-01",
        case_id: str = "case-82220",
        when: Optional[datetime.datetime] = None,
        event_id: Optional[str] = None,
        correlation_id: Optional[str] = "incident-001",
        event_type: str = "http_request",
        subject: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
        sequence: Optional[int] = None,
    ) -> models.EvidenceEvent:
        occurred_at = when or (utc_start + datetime.timedelta(minutes=index))
        return models.EvidenceEvent(
            case_id=case_id,
            source_id=source_id,
            event_id=event_id or f"evt-{index:06d}",
            occurred_at=occurred_at,
            event_type=event_type,
            subject=subject or f"event {index} from {source_id}",
            payload=payload
            or {"index": index, "host": source_id, "detail": f"payload-{index}"},
            sequence=sequence if sequence is not None else index + 1,
            correlation_id=correlation_id,
            source_type="test-system",
            raw_ref=f"fixture://{source_id}/{index}",
        )

    return _make


@pytest.fixture
def evidence_store(tmp_path: Path):
    store = EvidenceStore(tmp_path / "evidence.db")
    try:
        yield store
    finally:
        store.close()


@pytest.fixture
def write_jsonl(tmp_path: Path):
    def _write(
        name: str,
        records: Iterable[Dict[str, Any]],
    ) -> Path:
        path = tmp_path / name
        with path.open("w", encoding="utf-8") as handle:
            for record in records:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        return path

    return _write
