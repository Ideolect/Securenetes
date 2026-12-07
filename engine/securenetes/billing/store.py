"""SQLite storage for tenants, orders, payments and licences.

Money rules enforced by the schema, not only by code:
  - a provider payment id can be recorded once (no double activation on
    webhook retries or replays),
  - an order moves created -> paid once (the UPDATE ... WHERE status='created'
    in service.py is the lock).
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    tenant_type TEXT NOT NULL DEFAULT '',
    api_key_hash TEXT NOT NULL UNIQUE,
    plan TEXT NOT NULL DEFAULT 'free',
    status TEXT NOT NULL DEFAULT 'active',          -- active | revoked
    period_end INTEGER NOT NULL DEFAULT 0,
    custom_limits TEXT,                              -- JSON, enterprise deals
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS orders (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    plan TEXT NOT NULL,
    cycle TEXT NOT NULL,
    amount INTEGER NOT NULL,                         -- paise, fixed from plans.py at creation
    currency TEXT NOT NULL,
    provider TEXT NOT NULL,
    provider_order_id TEXT UNIQUE,
    status TEXT NOT NULL DEFAULT 'created',          -- created | paid
    created_at INTEGER NOT NULL,
    paid_at INTEGER
);
CREATE TABLE IF NOT EXISTS payments (
    provider TEXT NOT NULL,
    payment_id TEXT NOT NULL,
    order_id TEXT NOT NULL REFERENCES orders(id),
    tenant_id TEXT NOT NULL,
    amount INTEGER NOT NULL,
    currency TEXT NOT NULL,
    status TEXT NOT NULL,                            -- captured | refunded
    source TEXT NOT NULL,                            -- checkout | webhook | manual
    recorded_by TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    PRIMARY KEY (provider, payment_id)
);
CREATE TABLE IF NOT EXISTS webhook_events (
    provider TEXT NOT NULL,
    event_id TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (provider, event_id)
);
CREATE TABLE IF NOT EXISTS licenses (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    plan TEXT NOT NULL,
    token TEXT NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    at INTEGER NOT NULL,
    tenant_id TEXT,
    action TEXT NOT NULL,
    detail TEXT NOT NULL
);
"""


class Store:
    def __init__(self, path: str | Path):
        self.path = str(path)
        c = sqlite3.connect(self.path)
        try:
            c.executescript(SCHEMA)
            c.execute("PRAGMA journal_mode = WAL")
        finally:
            c.close()

    @contextmanager
    def tx(self):
        """One connection per transaction; BEGIN IMMEDIATE serialises writers."""
        c = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys = ON")
        try:
            c.execute("BEGIN IMMEDIATE")
            yield c
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise
        finally:
            c.close()

    def one(self, sql: str, *args) -> dict | None:
        with self.tx() as c:
            row = c.execute(sql, args).fetchone()
        return dict(row) if row else None

    def all(self, sql: str, *args) -> list[dict]:
        with self.tx() as c:
            return [dict(r) for r in c.execute(sql, args).fetchall()]
