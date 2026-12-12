"""SQLite-backed evidence ledger with idempotent writes and hash chain."""

import json
import datetime
import sqlite3
import threading
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from . import models, timeutil

SCHEMA_VERSION = 1


def _utc_iso(value: datetime.datetime) -> str:
    return timeutil.ensure_utc(value).isoformat().replace("+00:00", "Z")


def chain_material_text(
    *,
    case_id: str,
    source_id: str,
    source_type: str,
    event_id: str,
    occurred_at_us: int,
    sequence: Optional[int],
    event_type: str,
    subject: str,
    correlation_id: Optional[str],
    raw_ref: Optional[str],
    payload_sha256: str,
    segment_id: Optional[str],
) -> str:
    """Build the compact scalar preimage bound into one hash-chain record."""
    return "\x1f".join(
        (
            case_id,
            source_id,
            source_type,
            event_id,
            str(int(occurred_at_us)),
            "" if sequence is None else str(int(sequence)),
            event_type,
            subject,
            correlation_id or "",
            raw_ref or "",
            payload_sha256,
            segment_id or "",
        )
    )


class EvidenceStore:
    """Thread-safe evidence store.

    A single store instance serializes writes with an in-process lock.  Multiple
    store instances or processes can open the same SQLite file: ``BEGIN
    IMMEDIATE`` and the natural unique constraint make concurrent collectors
    safe and idempotent.
    """

    def __init__(
        self,
        path: Any,
        clock: Optional[Callable[[], datetime.datetime]] = None,
    ) -> None:
        self.path_text = str(path)
        self.path = Path(self.path_text)
        if self.path_text != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._clock = clock or (lambda: datetime.datetime.now(timeutil.UTC))
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self.path_text,
            check_same_thread=False,
            timeout=30.0,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.isolation_level = None
        self._conn.execute("PRAGMA busy_timeout = 30000")
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA synchronous = NORMAL")
        if self.path_text != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL")
        self._initialize_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "EvidenceStore":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()

    def now(self) -> datetime.datetime:
        value = self._clock()
        return timeutil.ensure_utc(value)

    def _initialize_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS schema_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS chain_state (
                    case_id TEXT PRIMARY KEY,
                    next_sequence INTEGER NOT NULL,
                    tail_hash TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS evidence (
                    evidence_id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    occurred_at_us INTEGER NOT NULL,
                    occurred_at_text TEXT NOT NULL,
                    collected_at_text TEXT NOT NULL,
                    sequence INTEGER,
                    event_type TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    correlation_id TEXT,
                    raw_ref TEXT,
                    payload_json TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    chain_sequence INTEGER NOT NULL UNIQUE,
                    prev_hash TEXT NOT NULL,
                    record_hash TEXT NOT NULL UNIQUE,
                    segment_id TEXT,
                    created_at TEXT NOT NULL,
                    UNIQUE(case_id, source_id, event_id)
                );
                CREATE TABLE IF NOT EXISTS segments (
                    segment_id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    start_us INTEGER NOT NULL,
                    end_us INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    event_count INTEGER NOT NULL DEFAULT 0,
                    inserted_count INTEGER NOT NULL DEFAULT 0,
                    duplicate_count INTEGER NOT NULL DEFAULT 0,
                    watermark_us INTEGER,
                    error TEXT,
                    started_at TEXT NOT NULL,
                    finished_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_segments_case_source_time
                    ON segments(case_id, source_id, start_us);
                CREATE INDEX IF NOT EXISTS idx_segments_status
                    ON segments(case_id, status);
                CREATE TABLE IF NOT EXISTS checkpoints (
                    case_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    watermark_us INTEGER NOT NULL,
                    last_sequence INTEGER,
                    last_event_id TEXT,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(case_id, source_id)
                );
                """
            )
            self._conn.execute(
                "INSERT OR IGNORE INTO schema_meta(key, value) VALUES (?, ?)",
                ("schema_version", str(SCHEMA_VERSION)),
            )
            self._conn.commit()

    def ensure_query_indexes(self) -> None:
        """Create read-side indexes after bulk ingestion.

        Collection writes only need the primary and uniqueness indexes that
        enforce identity and hash-chain ordering.  Timeline and coverage reads
        create the secondary indexes when an analysis/export starts.
        """
        with self._lock:
            self._conn.executescript(
                """
                CREATE INDEX IF NOT EXISTS idx_evidence_case_time
                    ON evidence(case_id, occurred_at_us);
                CREATE INDEX IF NOT EXISTS idx_evidence_source_time
                    ON evidence(case_id, source_id, occurred_at_us);
                CREATE INDEX IF NOT EXISTS idx_evidence_correlation
                    ON evidence(case_id, correlation_id);
                CREATE INDEX IF NOT EXISTS idx_segments_case_source_time
                    ON segments(case_id, source_id, start_us);
                CREATE INDEX IF NOT EXISTS idx_segments_status
                    ON segments(case_id, status);
                """
            )
            self._conn.commit()

    def _write_transaction(self, callback: Callable[[sqlite3.Connection], Any]) -> Any:
        with self._lock:
            connection = self._conn
            connection.execute("BEGIN IMMEDIATE")
            try:
                result = callback(connection)
                connection.execute("COMMIT")
                return result
            except Exception:
                connection.execute("ROLLBACK")
                raise

    def _rows(self, sql: str, parameters: Sequence[Any] = ()) -> List[Dict[str, Any]]:
        with self._lock:
            cursor = self._conn.execute(sql, tuple(parameters))
            return [dict(row) for row in cursor.fetchall()]

    def append_events(
        self,
        case_id: str,
        events: Sequence[models.EvidenceEvent],
        segment_id: Optional[str] = None,
    ) -> models.AppendResult:
        """Append events atomically, deduplicating stable evidence keys."""
        models.require_text(case_id, "case_id")
        if not events:
            state = self.get_chain_state(case_id)
            return models.AppendResult(
                inserted=0,
                duplicates=0,
                chain_start_sequence=0,
                chain_end_sequence=state["next_sequence"] - 1,
                head_hash=state["tail_hash"],
            )

        normalized: List[Dict[str, Any]] = []
        for event in events:
            if event.case_id and event.case_id != case_id:
                raise models.ForensicsError(
                    f"event case {event.case_id!r} does not match {case_id!r}"
                )
            occurred_at = timeutil.ensure_utc(event.occurred_at)
            collected_at = event.collected_at or self.now()
            payload_bytes = models.canonical_json(event.payload)
            normalized.append(
                {
                    "event": event,
                    "occurred_at": occurred_at,
                    "occurred_us": int(occurred_at.timestamp() * 1_000_000),
                    "occurred_text": _utc_iso(occurred_at),
                    "collected_at": _utc_iso(collected_at),
                    "payload_json": payload_bytes.decode("utf-8"),
                    "payload_sha256": models.sha256_hex(payload_bytes),
                }
            )

        ordered: List[Dict[str, Any]] = sorted(
            normalized,
            key=lambda item: (
                item["occurred_us"],
                item["event"].source_id,
                item["event"].event_id,
            ),
        )
        now_text = _utc_iso(self.now())

        def write(connection: sqlite3.Connection) -> models.AppendResult:
            state_row = connection.execute(
                "SELECT next_sequence, tail_hash FROM chain_state WHERE case_id = ?",
                (case_id,),
            ).fetchone()
            if state_row is None:
                next_sequence = 1
                previous_hash = models.GENESIS_HASH
                connection.execute(
                    "INSERT INTO chain_state(case_id, next_sequence, tail_hash, "
                    "updated_at) VALUES (?, ?, ?, ?)",
                    (case_id, next_sequence, previous_hash, now_text),
                )
            else:
                next_sequence = int(state_row["next_sequence"])
                previous_hash = str(state_row["tail_hash"])

            duplicates = 0
            first_sequence = next_sequence
            existing_by_source: Dict[str, Dict[str, str]] = {}
            source_groups: Dict[str, List[Dict[str, Any]]] = {}
            for item in ordered:
                source_groups.setdefault(item["event"].source_id, []).append(item)

            for source_id, group in source_groups.items():
                event_ids = [item["event"].event_id for item in group]
                placeholders = ", ".join("?" for _ in event_ids)
                existing_rows = connection.execute(
                    f"SELECT event_id, payload_sha256 FROM evidence "
                    f"WHERE case_id = ? AND source_id = ? "
                    f"AND event_id IN ({placeholders})",
                    [case_id, source_id, *event_ids],
                ).fetchall()
                existing_by_source[source_id] = {
                    row["event_id"]: str(row["payload_sha256"]) for row in existing_rows
                }

            insert_sql = """
                INSERT INTO evidence (
                    evidence_id, case_id, source_id, source_type, event_id,
                    occurred_at_us, occurred_at_text, collected_at_text,
                    sequence, event_type, subject, correlation_id, raw_ref,
                    payload_json, payload_sha256, chain_sequence, prev_hash,
                    record_hash, segment_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """
            rows_to_insert: List[tuple] = []
            seen_in_batch: Dict[tuple, str] = {}

            for item in ordered:
                event = item["event"]
                batch_key = (event.source_id, event.event_id)
                batch_payload_hash = item["payload_sha256"]
                if batch_key in seen_in_batch:
                    duplicates += 1
                    if seen_in_batch[batch_key] != batch_payload_hash:
                        raise models.EvidenceConflictError(
                            "Conflicting duplicate evidence in one batch for "
                            f"{case_id}/{event.source_id}/{event.event_id}"
                        )
                    continue

                existing_payload_hash = existing_by_source.get(event.source_id, {}).get(
                    event.event_id
                )
                if existing_payload_hash is not None:
                    duplicates += 1
                    if existing_payload_hash != batch_payload_hash:
                        raise models.EvidenceConflictError(
                            "Conflicting evidence content for "
                            f"{case_id}/{event.source_id}/{event.event_id}"
                        )
                    seen_in_batch[batch_key] = batch_payload_hash
                    continue

                seen_in_batch[batch_key] = batch_payload_hash
                evidence_id = models.stable_evidence_id(
                    case_id, event.source_id, event.event_id
                )
                material_text = chain_material_text(
                    case_id=case_id,
                    source_id=event.source_id,
                    source_type=event.source_type,
                    event_id=event.event_id,
                    occurred_at_us=item["occurred_us"],
                    sequence=event.sequence,
                    event_type=event.event_type,
                    subject=event.subject,
                    correlation_id=event.correlation_id,
                    raw_ref=event.raw_ref,
                    payload_sha256=item["payload_sha256"],
                    segment_id=segment_id,
                )
                record_hash = models.sha256_hex(
                    previous_hash.encode() + material_text.encode()
                )
                rows_to_insert.append(
                    (
                        evidence_id,
                        case_id,
                        event.source_id,
                        event.source_type,
                        event.event_id,
                        item["occurred_us"],
                        item["occurred_text"],
                        item["collected_at"],
                        event.sequence,
                        event.event_type,
                        event.subject,
                        event.correlation_id,
                        event.raw_ref,
                        item["payload_json"],
                        item["payload_sha256"],
                        next_sequence,
                        previous_hash,
                        record_hash,
                        segment_id,
                        now_text,
                    )
                )
                previous_hash = record_hash
                next_sequence += 1

            if rows_to_insert:
                connection.executemany(insert_sql, rows_to_insert)
            inserted = len(rows_to_insert)

            connection.execute(
                "UPDATE chain_state SET next_sequence = ?, tail_hash = ?, "
                "updated_at = ? WHERE case_id = ?",
                (next_sequence, previous_hash, now_text, case_id),
            )
            return models.AppendResult(
                inserted=inserted,
                duplicates=duplicates,
                chain_start_sequence=first_sequence if inserted else 0,
                chain_end_sequence=next_sequence - 1
                if inserted
                else first_sequence - 1,
                head_hash=previous_hash,
            )

        return self._write_transaction(write)

    def get_chain_state(self, case_id: str) -> Dict[str, Any]:
        rows = self._rows(
            "SELECT next_sequence, tail_hash, updated_at FROM chain_state "
            "WHERE case_id = ?",
            (case_id,),
        )
        if not rows:
            return {
                "case_id": case_id,
                "next_sequence": 1,
                "tail_hash": models.GENESIS_HASH,
                "updated_at": None,
            }
        return rows[0]

    def start_segment(
        self,
        *,
        segment_id: str,
        case_id: str,
        source_id: str,
        source_type: str,
        start: datetime.datetime,
        end: datetime.datetime,
    ) -> None:
        now_text = timeutil.isoformat(self.now())

        def write(connection: sqlite3.Connection) -> None:
            connection.execute(
                """
                INSERT INTO segments (
                    segment_id, case_id, source_id, source_type, start_us, end_us,
                    status, started_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'collecting', ?)
                ON CONFLICT(segment_id) DO UPDATE SET
                    status = 'collecting',
                    source_type = excluded.source_type,
                    start_us = excluded.start_us,
                    end_us = excluded.end_us,
                    error = NULL
                """,
                (
                    segment_id,
                    case_id,
                    source_id,
                    source_type,
                    timeutil.epoch_microseconds(start),
                    timeutil.epoch_microseconds(end),
                    now_text,
                ),
            )

        self._write_transaction(write)

    def complete_segment(
        self,
        segment_id: str,
        *,
        observed: int,
        inserted: int,
        duplicates: int,
        watermark: Optional[datetime.datetime] = None,
    ) -> None:
        finished_at = timeutil.isoformat(self.now())
        watermark_us = (
            timeutil.epoch_microseconds(watermark) if watermark is not None else None
        )

        def write(connection: sqlite3.Connection) -> None:
            connection.execute(
                """
                UPDATE segments SET
                    status = 'committed',
                    event_count = ?,
                    inserted_count = ?,
                    duplicate_count = ?,
                    watermark_us = COALESCE(?, watermark_us),
                    error = NULL,
                    finished_at = ?
                WHERE segment_id = ?
                """,
                (
                    observed,
                    inserted,
                    duplicates,
                    watermark_us,
                    finished_at,
                    segment_id,
                ),
            )

        self._write_transaction(write)

    def fail_segment(self, segment_id: str, error: str) -> None:
        def write(connection: sqlite3.Connection) -> None:
            connection.execute(
                "UPDATE segments SET status = 'failed', error = ?, "
                "finished_at = ? WHERE segment_id = ?",
                (error[:2000], timeutil.isoformat(self.now()), segment_id),
            )

        self._write_transaction(write)

    def get_segment(self, segment_id: str) -> Optional[Dict[str, Any]]:
        rows = self._rows("SELECT * FROM segments WHERE segment_id = ?", (segment_id,))
        return rows[0] if rows else None

    def list_segments(
        self,
        case_id: str,
        source_id: Optional[str] = None,
        status: Optional[str] = None,
        start_us: Optional[int] = None,
        end_us: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        sql = "SELECT * FROM segments WHERE case_id = ?"
        parameters: List[Any] = [case_id]
        if source_id is not None:
            sql += " AND source_id = ?"
            parameters.append(source_id)
        if status is not None:
            sql += " AND status = ?"
            parameters.append(status)
        if start_us is not None:
            sql += " AND start_us >= ?"
            parameters.append(start_us)
        if end_us is not None:
            sql += " AND end_us <= ?"
            parameters.append(end_us)
        sql += " ORDER BY start_us, source_id"
        return self._rows(sql, parameters)

    def update_checkpoint(
        self,
        case_id: str,
        source_id: str,
        watermark: datetime.datetime,
        *,
        last_sequence: Optional[int] = None,
        last_event_id: Optional[str] = None,
    ) -> None:
        def write(connection: sqlite3.Connection) -> None:
            connection.execute(
                """
                INSERT INTO checkpoints (
                    case_id, source_id, watermark_us, last_sequence,
                    last_event_id, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(case_id, source_id) DO UPDATE SET
                    watermark_us = excluded.watermark_us,
                    last_sequence = excluded.last_sequence,
                    last_event_id = excluded.last_event_id,
                    updated_at = excluded.updated_at
                """,
                (
                    case_id,
                    source_id,
                    timeutil.epoch_microseconds(watermark),
                    last_sequence,
                    last_event_id,
                    timeutil.isoformat(self.now()),
                ),
            )

        self._write_transaction(write)

    def get_checkpoint(self, case_id: str, source_id: str) -> Optional[Dict[str, Any]]:
        rows = self._rows(
            "SELECT * FROM checkpoints WHERE case_id = ? AND source_id = ?",
            (case_id, source_id),
        )
        return rows[0] if rows else None

    def query_evidence(
        self,
        case_id: str,
        *,
        start: Optional[datetime.datetime] = None,
        end: Optional[datetime.datetime] = None,
        source_ids: Optional[Sequence[str]] = None,
        correlation_id: Optional[str] = None,
        order_by_time: bool = True,
    ) -> List[Dict[str, Any]]:
        sql = "SELECT * FROM evidence WHERE case_id = ?"
        parameters: List[Any] = [case_id]
        if start is not None:
            sql += " AND occurred_at_us >= ?"
            parameters.append(timeutil.epoch_microseconds(start))
        if end is not None:
            sql += " AND occurred_at_us < ?"
            parameters.append(timeutil.epoch_microseconds(end))
        if source_ids:
            placeholders = ", ".join("?" for _ in source_ids)
            sql += f" AND source_id IN ({placeholders})"
            parameters.extend(source_ids)
        if correlation_id is not None:
            sql += " AND correlation_id = ?"
            parameters.append(correlation_id)
        if order_by_time:
            sql += " ORDER BY occurred_at_us, source_id, event_id"
        else:
            sql += " ORDER BY chain_sequence"
        return self._rows(sql, parameters)

    def count_evidence(self, case_id: str) -> int:
        rows = self._rows(
            "SELECT COUNT(*) AS count FROM evidence WHERE case_id = ?", (case_id,)
        )
        return int(rows[0]["count"]) if rows else 0

    def list_source_ids(self, case_id: str) -> List[str]:
        rows = self._rows(
            "SELECT DISTINCT source_id FROM evidence WHERE case_id = ? "
            "ORDER BY source_id",
            (case_id,),
        )
        return [str(row["source_id"]) for row in rows]

    def verify_chain(self, case_id: str) -> models.ChainVerification:
        rows = self.query_evidence(case_id, order_by_time=False)
        errors: List[str] = []
        expected_previous = models.GENESIS_HASH
        expected_sequence = 1
        head_hash = models.GENESIS_HASH

        for row in rows:
            sequence = int(row["chain_sequence"])
            if sequence != expected_sequence:
                errors.append(
                    f"chain sequence gap at {sequence}: expected {expected_sequence}"
                )
            if row["prev_hash"] != expected_previous:
                errors.append(f"previous hash mismatch at chain sequence {sequence}")
            material_text = chain_material_text(
                case_id=str(row["case_id"]),
                source_id=str(row["source_id"]),
                source_type=str(row["source_type"]),
                event_id=str(row["event_id"]),
                occurred_at_us=int(row["occurred_at_us"]),
                sequence=row["sequence"],
                event_type=str(row["event_type"]),
                subject=str(row["subject"]),
                correlation_id=row["correlation_id"],
                raw_ref=row["raw_ref"],
                payload_sha256=str(row["payload_sha256"]),
                segment_id=row["segment_id"],
            )
            expected_hash = models.sha256_hex(
                expected_previous.encode() + material_text.encode()
            )
            if row["record_hash"] != expected_hash:
                errors.append(f"record hash mismatch at chain sequence {sequence}")
            try:
                payload = json.loads(row["payload_json"])
                actual_payload_hash = models.sha256_hex(models.canonical_json(payload))
                if actual_payload_hash != row["payload_sha256"]:
                    errors.append(
                        f"payload checksum mismatch at chain sequence {sequence}"
                    )
            except ValueError as exc:
                errors.append(
                    f"invalid payload JSON at chain sequence {sequence}: {exc}"
                )
            expected_previous = str(row["record_hash"])
            head_hash = expected_previous
            expected_sequence += 1

        state = self.get_chain_state(case_id)
        if rows and state["tail_hash"] != head_hash:
            errors.append("chain_state tail hash does not match evidence head")
        if state["next_sequence"] != expected_sequence:
            errors.append("chain_state next_sequence does not match evidence count")

        return models.ChainVerification(
            case_id=case_id,
            valid=not errors,
            count=len(rows),
            head_hash=head_hash,
            errors=errors,
        )
