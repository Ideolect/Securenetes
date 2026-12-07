"""Storage for the control plane. SQLite for development; the SQL is plain enough to move to Postgres."""
from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS installations (
    id INTEGER PRIMARY KEY,                 -- GitHub installation id
    account TEXT NOT NULL, tenant_id TEXT REFERENCES tenants(id),
    created_at INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS deliveries (id TEXT PRIMARY KEY, received_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS repos (
    id INTEGER PRIMARY KEY AUTOINCREMENT, installation_id INTEGER NOT NULL, full_name TEXT NOT NULL,
    UNIQUE (installation_id, full_name));
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, repo_id INTEGER NOT NULL REFERENCES repos(id),
    sha TEXT NOT NULL, pr INTEGER, event TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued',
    created_at INTEGER NOT NULL, UNIQUE (repo_id, sha, event));
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT, repo_id INTEGER NOT NULL REFERENCES repos(id), sha TEXT NOT NULL,
    total INTEGER NOT NULL, critical_high INTEGER NOT NULL, fixable INTEGER NOT NULL,
    body TEXT NOT NULL, created_at INTEGER NOT NULL);
"""


class DB:
    def __init__(self, path: str = ":memory:"):
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(SCHEMA)

    @contextmanager
    def tx(self):
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                yield self.conn
                self.conn.execute("COMMIT")
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise

    def one(self, sql, *args):
        with self._lock:
            r = self.conn.execute(sql, args).fetchone()
        return dict(r) if r else None

    def all(self, sql, *args):
        with self._lock:
            return [dict(r) for r in self.conn.execute(sql, args).fetchall()]
