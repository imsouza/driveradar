"""SQLite WAL Persistent Evidence & Verdict State Ledger (BerryBrain Invariants 1, 3, 4).

Eliminates RSS FIFO sliding-window amnesia: once an external regression report or
official defect advisory is admitted for (vendor, version), its content-addressed
provenance remains in the ledger across days and container restarts.
"""

from __future__ import annotations

import contextlib
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any


class SqliteEvidenceLedgerRepository:
    def __init__(self, db_path: str | Path = "cache/evidence_ledger.sqlite3") -> None:
        self.db_path = Path(db_path)
        self._lock = threading.RLock()
        self._initialized = False

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _ensure_schema(self, conn: sqlite3.Connection) -> None:
        if self._initialized:
            return
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS evidence_claims (
                claim_hash TEXT PRIMARY KEY,
                vendor TEXT NOT NULL,
                version TEXT NOT NULL,
                source_id TEXT NOT NULL,
                publisher TEXT NOT NULL,
                tier TEXT NOT NULL,
                url TEXT NOT NULL,
                title TEXT NOT NULL,
                excerpt TEXT NOT NULL,
                defect_category TEXT NOT NULL,
                polarity TEXT NOT NULL,
                severity_weight REAL NOT NULL,
                published_at TEXT,
                status TEXT NOT NULL DEFAULT 'admitted',
                quarantine_reason TEXT,
                first_seen_at INTEGER NOT NULL,
                last_seen_at INTEGER NOT NULL,
                seen_count INTEGER NOT NULL DEFAULT 1
            );
            CREATE INDEX IF NOT EXISTS idx_claims_vendor_ver
                ON evidence_claims(vendor, version, status);

            CREATE TABLE IF NOT EXISTS verdict_states (
                vendor TEXT NOT NULL,
                version TEXT NOT NULL,
                state_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (vendor, version)
            );
            """
        )
        self._initialized = True

    def record_claims(self, vendor: str, version: str, claims: list[dict[str, Any]], now_ts: int) -> None:
        if not claims or not version:
            return
        with self._lock, contextlib.closing(self._connect()) as conn, conn:
            self._ensure_schema(conn)
            for item in claims:
                c_hash = str(item.get("claim_hash") or "").strip()
                if not c_hash:
                    continue
                conn.execute(
                    """
                    INSERT INTO evidence_claims (
                        claim_hash, vendor, version, source_id, publisher, tier, url,
                        title, excerpt, defect_category, polarity, severity_weight,
                        published_at, status, quarantine_reason, first_seen_at, last_seen_at, seen_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                    ON CONFLICT(claim_hash) DO UPDATE SET
                        last_seen_at = excluded.last_seen_at,
                        seen_count = evidence_claims.seen_count + 1,
                        title = excluded.title,
                        excerpt = excluded.excerpt,
                        severity_weight = MAX(evidence_claims.severity_weight, excluded.severity_weight)
                    """,
                    (
                        c_hash,
                        vendor,
                        version,
                        str(item.get("source_id") or ""),
                        str(item.get("publisher") or ""),
                        str(item.get("tier") or "specialist"),
                        str(item.get("url") or ""),
                        str(item.get("title") or "")[:260],
                        str(item.get("excerpt") or "")[:360],
                        str(item.get("defect_category") or "none"),
                        str(item.get("polarity") or "ambient_context"),
                        float(item.get("severity_weight") or 0.0),
                        item.get("published_at"),
                        str(item.get("status") or "admitted"),
                        item.get("quarantine_reason"),
                        int(now_ts),
                        int(now_ts),
                    ),
                )

    def get_claims(self, vendor: str, version: str, *, status: str | None = "admitted") -> list[dict[str, Any]]:
        if not version:
            return []
        with self._lock, contextlib.closing(self._connect()) as conn, conn:
            self._ensure_schema(conn)
            if status is None:
                rows = conn.execute(
                    "SELECT * FROM evidence_claims WHERE vendor = ? AND version = ? ORDER BY first_seen_at ASC",
                    (vendor, version),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM evidence_claims WHERE vendor = ? AND version = ? AND status = ? ORDER BY first_seen_at ASC",
                    (vendor, version, status),
                ).fetchall()
            return [dict(r) for r in rows]

    def count_quarantined(self, vendor: str, version: str) -> int:
        if not version:
            return 0
        with self._lock, contextlib.closing(self._connect()) as conn, conn:
            self._ensure_schema(conn)
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM evidence_claims WHERE vendor = ? AND version = ? AND status = 'quarantined'",
                (vendor, version),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def get_verdict_state(self, vendor: str, version: str) -> dict[str, Any] | None:
        if not version:
            return None
        with self._lock, contextlib.closing(self._connect()) as conn, conn:
            self._ensure_schema(conn)
            row = conn.execute(
                "SELECT state_json FROM verdict_states WHERE vendor = ? AND version = ?",
                (vendor, version),
            ).fetchone()
            if not row:
                return None
            try:
                parsed = json.loads(row["state_json"])
                return parsed if isinstance(parsed, dict) else None
            except json.JSONDecodeError:
                return None

    def save_verdict_state(self, vendor: str, version: str, state: dict[str, Any], now_ts: int) -> None:
        if not version:
            return
        payload = json.dumps(state, ensure_ascii=False, sort_keys=True)
        with self._lock, contextlib.closing(self._connect()) as conn, conn:
            self._ensure_schema(conn)
            conn.execute(
                """
                INSERT INTO verdict_states (vendor, version, state_json, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(vendor, version) DO UPDATE SET
                    state_json = excluded.state_json,
                    updated_at = excluded.updated_at
                """,
                (vendor, version, payload, int(now_ts)),
            )
