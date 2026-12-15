"""Ordered, transactional SQLite schema migrations."""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from pathlib import Path
from uuid import uuid4

from adb_debloat_wizard.storage.database import (
    CURRENT_SCHEMA_VERSION,
    SchemaVersionError,
    backup_database,
    transaction,
)

SCHEMA_V1_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE devices (
        device_id TEXT PRIMARY KEY NOT NULL,
        serial_hmac BLOB NOT NULL UNIQUE CHECK(length(serial_hmac) = 32),
        alias TEXT,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE audits (
        audit_id TEXT PRIMARY KEY NOT NULL,
        device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
        captured_at TEXT NOT NULL,
        recorded_at TEXT NOT NULL,
        source TEXT NOT NULL CHECK(source IN ('live','import')),
        import_digest TEXT,
        wizard_version TEXT NOT NULL,
        android_version TEXT,
        build_fingerprint TEXT,
        provider TEXT,
        model TEXT,
        prompt_template_hash TEXT,
        CHECK((source = 'import') = (import_digest IS NOT NULL)),
        UNIQUE(device_id, import_digest)
    )
    """,
    """
    CREATE INDEX audits_by_device_time
        ON audits(device_id, captured_at DESC, audit_id DESC)
    """,
    """
    CREATE TABLE profiles (
        audit_id TEXT NOT NULL REFERENCES audits(audit_id) ON DELETE CASCADE,
        profile_id INTEGER NOT NULL CHECK(profile_id >= 0),
        coverage TEXT NOT NULL CHECK(coverage IN ('complete','partial','unknown')),
        PRIMARY KEY(audit_id, profile_id)
    )
    """,
    """
    CREATE TABLE packages (
        audit_id TEXT NOT NULL,
        profile_id INTEGER NOT NULL,
        package TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('enabled','disabled','uninstalled','unknown')),
        enabled_override TEXT,
        version_code INTEGER,
        version_name TEXT,
        PRIMARY KEY(audit_id, profile_id, package),
        FOREIGN KEY(audit_id, profile_id)
            REFERENCES profiles(audit_id, profile_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE findings (
        audit_id TEXT NOT NULL,
        profile_id INTEGER NOT NULL,
        package TEXT NOT NULL,
        category TEXT NOT NULL CHECK(category IN
            ('safe_to_disable','move_to_shelter','manual_review')),
        risk TEXT NOT NULL,
        reason TEXT,
        PRIMARY KEY(audit_id, profile_id, package, category),
        FOREIGN KEY(audit_id, profile_id, package)
            REFERENCES packages(audit_id, profile_id, package) ON DELETE CASCADE
    )
    """,
)

SCHEMA_V2_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE recovery_index (
        journal_id TEXT PRIMARY KEY NOT NULL,
        device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
        audit_id TEXT REFERENCES audits(audit_id) ON DELETE SET NULL,
        source_path TEXT NOT NULL,
        source_digest TEXT NOT NULL,
        last_observed_status TEXT NOT NULL CHECK(last_observed_status IN
            ('pending','completed','rolled_back','failed','conflict','uncertain','empty')),
        entry_count INTEGER NOT NULL CHECK(entry_count >= 0),
        source_missing INTEGER NOT NULL DEFAULT 0 CHECK(source_missing IN (0, 1)),
        sync_time TEXT NOT NULL
    )
    """,
    """
    CREATE INDEX recovery_index_by_device
        ON recovery_index(device_id, sync_time DESC, journal_id DESC)
    """,
)

MIGRATIONS: tuple[tuple[int, tuple[str, ...]], ...] = (
    (1, SCHEMA_V1_STATEMENTS),
    (2, SCHEMA_V2_STATEMENTS),
)


def get_schema_version(conn: sqlite3.Connection) -> int:
    """Return PRAGMA user_version for an open SQLite connection."""
    row = conn.execute("PRAGMA user_version").fetchone()
    return int(row[0]) if row is not None else 0


def _apply_pending_migrations(
    conn: sqlite3.Connection,
    migrations: Sequence[tuple[int, Sequence[str]]],
    current: int,
    target_version: int,
) -> int:
    for version, statements in migrations:
        if version <= current or version > target_version:
            continue
        for stmt in statements:
            conn.execute(stmt)
        conn.execute(f"PRAGMA user_version = {int(version)}")
        current = version
    return current


def ensure_schema(
    conn: sqlite3.Connection,
    *,
    db_path: Path | None = None,
    migrations: Sequence[tuple[int, Sequence[str]]] = MIGRATIONS,
    target_version: int = CURRENT_SCHEMA_VERSION,
) -> int:
    """Verify schema version and apply ordered migrations inside one transaction."""
    pre_version = get_schema_version(conn)
    if pre_version > target_version:
        raise SchemaVersionError(
            f"Database schema version {pre_version} is newer than supported v{target_version}."
        )
    if pre_version == target_version:
        return pre_version

    if 0 < pre_version < target_version and db_path is not None and db_path.exists():
        bak_path = db_path.with_name(f"{db_path.name}.pre_v{target_version}_{uuid4().hex[:8]}.bak")
        backup_database(db_path, bak_path, expected_max_version=target_version)

    with transaction(conn):
        locked_version = get_schema_version(conn)
        if locked_version > target_version:
            raise SchemaVersionError(
                f"Database schema version {locked_version} is newer than supported v{target_version}."
            )
        if locked_version == target_version:
            return locked_version
        return _apply_pending_migrations(conn, migrations, locked_version, target_version)
