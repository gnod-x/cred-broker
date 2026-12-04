"""Versioned scoped SQLite schema checks and ordered migrations.

Read-only callers (startup preflight, backup-check, doctor, ready) call
inspect_scoped_schema() / validate_scoped_schema() without writing to SQLite.
Control.__init__ calls ensure_scoped_schema() inside a single BEGIN IMMEDIATE
transaction so migration never relies on sqlite3.Connection.executescript().
"""

from __future__ import annotations

import sqlite3
import time


SCOPED_SCHEMA_VERSION = 2

SCOPED_BASE_COLUMNS = {
    "scoped_connections": {"id", "label", "provider", "nonce", "ciphertext", "created_at"},
    "scoped_grants": {"id", "client", "connection_id", "resources", "tools", "token_hash",
                      "created_at", "expires_at", "revoked_at"},
    "scoped_audit": {"ts", "client", "action", "connection_id", "resource", "outcome"},
}

SCOPED_CURRENT_COLUMNS = {
    "scoped_connections": SCOPED_BASE_COLUMNS["scoped_connections"] | {
        "health_checked_at", "health_ok", "health_status", "credential_version",
    },
    "scoped_grants": set(SCOPED_BASE_COLUMNS["scoped_grants"]),
    "scoped_audit": set(SCOPED_BASE_COLUMNS["scoped_audit"]),
    "scoped_schema_meta": {"id", "version", "updated_at"},
}

SCOPED_META_COLUMNS = SCOPED_CURRENT_COLUMNS["scoped_schema_meta"]


class StorageValidationError(ValueError):
    """A sanitized storage validation failure."""


class UnsupportedSchemaVersionError(StorageValidationError):
    """The database was written by a newer incompatible schema version."""


def _table_columns(db: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in db.execute(f"PRAGMA table_info({table})")}


def _read_meta_version(db: sqlite3.Connection) -> int:
    columns = _table_columns(db, "scoped_schema_meta")
    if not SCOPED_META_COLUMNS <= columns:
        raise StorageValidationError("数据库架构版本表不完整。")
    rows = db.execute("SELECT id, version, updated_at FROM scoped_schema_meta").fetchall()
    if len(rows) != 1:
        raise StorageValidationError("数据库架构版本记录异常。")
    row = rows[0]
    row_id, version, updated_at = row[0], row[1], row[2]
    if row_id != 1 or type(version) is not int or version < 1 or type(updated_at) is not int:
        raise StorageValidationError("数据库架构版本值无效。")
    return version


def validate_scoped_schema(db: sqlite3.Connection) -> int | None:
    """Validate scoped tables and version metadata read-only.

    Returns None when no scoped tables exist yet (legacy-only database),
    0 when pre-versioned v0.3.x scoped tables exist without scoped_schema_meta,
    or the recorded integer schema version when scoped_schema_meta exists.
    Raises UnsupportedSchemaVersionError for future versions and
    StorageValidationError for partial/corrupt scoped schemas.
    """
    tables = {row[0] for row in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'scoped_%'")}
    if not tables:
        return None
    version = 0
    if "scoped_schema_meta" in tables:
        version = _read_meta_version(db)
        if version > SCOPED_SCHEMA_VERSION:
            raise UnsupportedSchemaVersionError(
                "数据库架构版本高于当前程序支持版本，请升级程序后再启动。"
            )
    required_columns = (
        SCOPED_CURRENT_COLUMNS if version == SCOPED_SCHEMA_VERSION else SCOPED_BASE_COLUMNS
    )
    for table, expected in required_columns.items():
        if table not in tables or not expected <= _table_columns(db, table):
            raise StorageValidationError("数据库业务表或必需列不完整。请使用完整备份。")
    return version


def inspect_scoped_schema(db: sqlite3.Connection) -> tuple[str, int | None]:
    """Return (migrations_state, schema_version) for readiness checks."""
    tables = {row[0] for row in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'scoped_%'")}
    if "scoped_schema_meta" not in tables:
        return "incomplete", None
    try:
        version = _read_meta_version(db)
    except StorageValidationError:
        return "incomplete", None
    if version > SCOPED_SCHEMA_VERSION:
        return "unsupported", version
    if version < SCOPED_SCHEMA_VERSION:
        return "incomplete", version
    for table, expected in SCOPED_CURRENT_COLUMNS.items():
        if table not in tables or not expected <= _table_columns(db, table):
            return "incomplete", version
    return "current", version


def _ensure_indexes(db: sqlite3.Connection) -> None:
    db.execute(
        "CREATE INDEX IF NOT EXISTS scoped_connections_created_idx "
        "ON scoped_connections(created_at, id)"
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS scoped_grants_connection_idx "
        "ON scoped_grants(connection_id, revoked_at, expires_at)"
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS scoped_grants_created_idx "
        "ON scoped_grants(created_at DESC, id DESC)"
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS scoped_audit_ts_idx "
        "ON scoped_audit(ts DESC)"
    )


def ensure_scoped_schema(db: sqlite3.Connection) -> int:
    """Create or migrate scoped tables to SCOPED_SCHEMA_VERSION atomically.

    Must run inside a write-capable SQLite connection. Refuses future schema
    versions or corrupt metadata before performing any DDL or DML writes.
    """
    db.execute("BEGIN IMMEDIATE")
    tables = {row[0] for row in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'scoped_%'")}

    existing_version: int | None = None
    if "scoped_schema_meta" in tables:
        existing_version = _read_meta_version(db)
        if existing_version > SCOPED_SCHEMA_VERSION:
            raise UnsupportedSchemaVersionError(
                "数据库架构版本高于当前程序支持版本，请升级程序后再启动。"
            )
        for table, expected in SCOPED_BASE_COLUMNS.items():
            if table not in tables or not expected <= _table_columns(db, table):
                raise StorageValidationError("数据库业务表或必需列不完整。")
    elif tables:
        # Pre-versioned v0.3.x database: reject partial scoped tables rather than silently repairing.
        for table, expected in SCOPED_BASE_COLUMNS.items():
            if table not in tables or not expected <= _table_columns(db, table):
                raise StorageValidationError("数据库业务表或必需列不完整。")
        existing_version = 0

    if existing_version == SCOPED_SCHEMA_VERSION:
        all_current = all(
            table in tables and expected <= _table_columns(db, table)
            for table, expected in SCOPED_CURRENT_COLUMNS.items()
        )
        if not all_current:
            raise StorageValidationError("数据库业务表或必需列不完整。")
        _ensure_indexes(db)
        return SCOPED_SCHEMA_VERSION

    db.execute("""
        CREATE TABLE IF NOT EXISTS scoped_connections (
            id TEXT PRIMARY KEY,
            label TEXT NOT NULL,
            provider TEXT NOT NULL,
            nonce BLOB NOT NULL,
            ciphertext BLOB NOT NULL,
            created_at INTEGER NOT NULL,
            health_checked_at INTEGER,
            health_ok INTEGER,
            health_status TEXT,
            credential_version INTEGER NOT NULL DEFAULT 1
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS scoped_grants (
            id TEXT PRIMARY KEY,
            client TEXT NOT NULL,
            connection_id TEXT NOT NULL,
            resources TEXT NOT NULL,
            tools TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            revoked_at INTEGER
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS scoped_audit (
            ts INTEGER NOT NULL,
            client TEXT NOT NULL,
            action TEXT NOT NULL,
            connection_id TEXT NOT NULL,
            resource TEXT,
            outcome TEXT NOT NULL
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS scoped_schema_meta (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            version INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        )
    """)

    # Ordered column migrations from pre-versioned v0.3.x or v1 to v2.
    columns = _table_columns(db, "scoped_connections")
    if "health_checked_at" not in columns:
        db.execute("ALTER TABLE scoped_connections ADD COLUMN health_checked_at INTEGER")
    if "health_ok" not in columns:
        db.execute("ALTER TABLE scoped_connections ADD COLUMN health_ok INTEGER")
    if "health_status" not in columns:
        db.execute("ALTER TABLE scoped_connections ADD COLUMN health_status TEXT")
        db.execute(
            "UPDATE scoped_connections SET health_status = "
            "CASE WHEN health_ok = 1 THEN 'ok' WHEN health_ok = 0 THEN 'failed' ELSE NULL END "
            "WHERE health_status IS NULL"
        )
    if "credential_version" not in columns:
        db.execute("ALTER TABLE scoped_connections ADD COLUMN credential_version INTEGER NOT NULL DEFAULT 1")

    _ensure_indexes(db)

    now = int(time.time())
    db.execute(
        "INSERT INTO scoped_schema_meta (id, version, updated_at) VALUES (1, ?, ?) "
        "ON CONFLICT(id) DO UPDATE SET version=excluded.version, updated_at=excluded.updated_at",
        (SCOPED_SCHEMA_VERSION, now),
    )
    return SCOPED_SCHEMA_VERSION
