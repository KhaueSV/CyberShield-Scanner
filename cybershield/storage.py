"""Persist complete check runs as atomic SQLite records."""

import json
import sqlite3
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from .audit import Check
from .config import Service


@dataclass(frozen=True)
class Run:
    id: int
    service_id: str
    service_name: str
    url: str
    created_at: str
    review_count: int
    checks: tuple[Check, ...]

    @classmethod
    def from_row(cls, row):
        values = dict(row)
        checks = tuple(Check(**check) for check in json.loads(values.pop("checks_json")))
        return cls(**values, checks=checks)


class Store:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self.connect()) as db, db:
            db.execute("PRAGMA journal_mode = WAL")
            db.execute("""
                CREATE TABLE IF NOT EXISTS runs (
                    id INTEGER PRIMARY KEY,
                    service_id TEXT NOT NULL,
                    service_name TEXT NOT NULL,
                    url TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    review_count INTEGER NOT NULL CHECK (review_count >= 0),
                    checks_json TEXT NOT NULL
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS runs_service_url_id ON runs (service_id, url, id)")

    def connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        return db

    def save(self, service: Service, checks: list[Check]) -> int:
        review_count = sum(check.status in {"review", "error"} for check in checks)
        created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        payload = json.dumps([asdict(check) for check in checks], ensure_ascii=False)
        with closing(self.connect()) as db, db:
            cursor = db.execute("""
                INSERT INTO runs (service_id, service_name, url, created_at, review_count, checks_json)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (service.id, service.name, service.url, created_at, review_count, payload))
            return cursor.lastrowid

    def get(self, run_id: int):
        if not 1 <= run_id <= 9223372036854775807:
            return None
        with closing(self.connect()) as db:
            row = db.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
            return Run.from_row(row) if row is not None else None

    def dashboard(self):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN")
            total = db.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
            rows = db.execute("SELECT * FROM runs ORDER BY id DESC LIMIT 20").fetchall()
            return total, [Run.from_row(row) for row in rows]

    def previous(self, run: Run):
        with closing(self.connect()) as db:
            row = db.execute("""
                SELECT * FROM runs
                WHERE service_id = ? AND url = ? AND id < ?
                ORDER BY id DESC LIMIT 1
            """, (run.service_id, run.url, run.id)).fetchone()
            return Run.from_row(row) if row is not None else None
