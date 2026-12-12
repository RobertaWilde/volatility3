"""Evidence ledger identity, hash chain and concurrent writes."""

import datetime
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from volatility3.framework.forensics import models
from volatility3.framework.forensics.store import EvidenceStore


def test_append_orders_chain_by_event_time_and_verifies(evidence_store, make_event):
    events = [
        make_event(
            3,
            when=datetime.datetime(2026, 12, 5, 3, tzinfo=datetime.timezone.utc),
        ),
        make_event(
            1,
            when=datetime.datetime(2026, 12, 5, 1, tzinfo=datetime.timezone.utc),
        ),
        make_event(
            2,
            when=datetime.datetime(2026, 12, 5, 2, tzinfo=datetime.timezone.utc),
        ),
    ]

    result = evidence_store.append_events("case-82220", events)

    assert result.inserted == 3
    assert result.duplicates == 0
    assert result.chain_start_sequence == 1
    assert result.chain_end_sequence == 3
    verification = evidence_store.verify_chain("case-82220")
    assert verification.valid
    assert verification.count == 3
    rows = evidence_store.query_evidence("case-82220", order_by_time=False)
    assert [row["chain_sequence"] for row in rows] == [1, 2, 3]
    assert [row["event_id"] for row in rows] == [
        "evt-000001",
        "evt-000002",
        "evt-000003",
    ]


def test_replay_is_idempotent_and_does_not_extend_chain(evidence_store, make_event):
    events = [make_event(0), make_event(1)]
    first = evidence_store.append_events("case-82220", events)
    second = evidence_store.append_events("case-82220", events)

    assert first.inserted == 2
    assert second.inserted == 0
    assert second.duplicates == 2
    assert evidence_store.count_evidence("case-82220") == 2
    verification = evidence_store.verify_chain("case-82220")
    assert verification.valid
    assert verification.head_hash == first.head_hash


def test_same_identity_with_different_payload_is_conflict(evidence_store, make_event):
    first = make_event(0, payload={"value": "original"})
    conflicting = make_event(0, payload={"value": "changed"})
    evidence_store.append_events("case-82220", [first])

    with pytest.raises(models.EvidenceConflictError):
        evidence_store.append_events("case-82220", [conflicting])

    assert evidence_store.verify_chain("case-82220").valid
    assert evidence_store.count_evidence("case-82220") == 1


def test_tampered_record_is_detected(evidence_store, make_event):
    evidence_store.append_events("case-82220", [make_event(0), make_event(1)])
    with evidence_store._lock:
        evidence_store._conn.execute(
            "UPDATE evidence SET subject = 'tampered' WHERE event_id = ?",
            ("evt-000000",),
        )
        evidence_store._conn.commit()

    verification = evidence_store.verify_chain("case-82220")
    assert not verification.valid
    assert any("record hash mismatch" in error for error in verification.errors)


def test_threads_can_append_concurrently_without_duplicates(tmp_path, make_event):
    database = tmp_path / "concurrent.db"
    store = EvidenceStore(database)
    try:

        def append_worker(worker_id: int) -> int:
            events = [
                make_event(
                    worker_id * 100 + offset,
                    source_id=f"source-{worker_id}",
                    case_id="concurrent-case",
                    event_id=f"w{worker_id}-e{offset}",
                    correlation_id=None,
                )
                for offset in range(100)
            ]
            result = store.append_events("concurrent-case", events)
            return result.inserted

        with ThreadPoolExecutor(max_workers=8) as executor:
            inserted = list(executor.map(append_worker, range(8)))

        assert inserted == [100] * 8
        assert store.count_evidence("concurrent-case") == 800
        verification = store.verify_chain("concurrent-case")
        assert verification.valid, verification.errors
    finally:
        store.close()


def test_separate_store_connections_can_write_same_database(tmp_path, make_event):
    database = tmp_path / "multi-connection.db"
    first = EvidenceStore(database)
    second = EvidenceStore(database)
    try:
        first.append_events("multi-case", [make_event(0, case_id="multi-case")])
        second.append_events("multi-case", [make_event(1, case_id="multi-case")])
        first.append_events(
            "multi-case",
            [make_event(0, case_id="multi-case")],
        )
        assert first.count_evidence("multi-case") == 2
        assert second.verify_chain("multi-case").valid
    finally:
        first.close()
        second.close()


def test_sqlite_unique_constraints_protect_identity(tmp_path):
    store = EvidenceStore(tmp_path / "unique.db")
    try:
        store._conn.execute(
            "INSERT INTO chain_state(case_id, next_sequence, tail_hash, updated_at) "
            "VALUES ('c', 1, 'genesis', 'now')"
        )
        store._conn.execute(
            "INSERT INTO evidence(evidence_id, case_id, source_id, source_type, "
            "event_id, occurred_at_us, occurred_at_text, collected_at_text, "
            "event_type, subject, payload_json, payload_sha256, chain_sequence, "
            "prev_hash, record_hash, created_at) VALUES "
            "('id1','c','s','t','e',1,'t','t','type','sub','{}','hash',1,"
            "'gen','rh1','now')"
        )
        store._conn.commit()
        with pytest.raises(sqlite3.IntegrityError):
            store._conn.execute(
                "INSERT INTO evidence(evidence_id, case_id, source_id, source_type, "
                "event_id, occurred_at_us, occurred_at_text, collected_at_text, "
                "event_type, subject, payload_json, payload_sha256, chain_sequence, "
                "prev_hash, record_hash, created_at) VALUES "
                "('id2','c','s','t','e',2,'t','t','type','sub','{}','hash2',2,"
                "'rh1','rh2','now')"
            )
    finally:
        store.close()
