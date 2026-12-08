"""
Persists analyses in SQLite so they can be reopened by ID.

Design: one row per analysis, the full result stored as a JSON document, plus a
few columns (filename, date, summary) for the list view. That keeps the schema
trivial. For very large captures, transactions would move to their own table so
filters and pagination could run in SQL instead of in Python (see README).
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections import OrderedDict

from .models import AnalysisResult


class Store:
    def __init__(self, path: str, cache_size: int = 8):
        # One connection shared by the server's worker threads, guarded by a lock.
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.Lock()
        self._cache: OrderedDict[str, AnalysisResult] = OrderedDict()  # small LRU of parsed results
        self._cache_size = cache_size
        with self._lock:
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS analyses ("
                " id TEXT PRIMARY KEY, filename TEXT NOT NULL, created_at TEXT NOT NULL,"
                " summary TEXT NOT NULL, result TEXT NOT NULL)"
            )
            self._db.commit()

    def save(self, result: AnalysisResult) -> None:
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO analyses (id, filename, created_at, summary, result) VALUES (?, ?, ?, ?, ?)",
                (result.id, result.filename, result.created_at, result.summary.model_dump_json(),
                 result.model_dump_json()),
            )
            self._db.commit()
        self._remember(result)

    def list(self, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT id, filename, created_at, summary FROM analyses ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [{"id": r[0], "filename": r[1], "created_at": r[2], "summary": json.loads(r[3])} for r in rows]

    def get(self, analysis_id: str) -> AnalysisResult | None:
        if analysis_id in self._cache:
            self._cache.move_to_end(analysis_id)
            return self._cache[analysis_id]
        with self._lock:
            row = self._db.execute("SELECT result FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
        if row is None:
            return None
        result = AnalysisResult.model_validate_json(row[0])
        self._remember(result)
        return result

    def _remember(self, result: AnalysisResult) -> None:
        self._cache[result.id] = result
        self._cache.move_to_end(result.id)
        while len(self._cache) > self._cache_size:
            self._cache.popitem(last=False)  # evict the least recently used
