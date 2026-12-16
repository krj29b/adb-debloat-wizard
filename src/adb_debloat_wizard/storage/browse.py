"""Shared read-only history access for interactive and command-line views."""

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

from adb_debloat_wizard.storage.database import (
    CURRENT_SCHEMA_VERSION,
    SchemaVersionError,
    StorageError,
    connect_read_only,
    resolve_db_path,
    resolve_key_path,
)
from adb_debloat_wizard.storage.identity import load_installation_key_readonly
from adb_debloat_wizard.storage.migrations import get_schema_version


def missing_key_hint(db_override: Path | None) -> Path | None:
    db_path = resolve_db_path(db_override)
    key_path = resolve_key_path(data_dir=db_path.parent if db_override is not None else None)
    try:
        key = load_installation_key_readonly(key_path)
    except (StorageError, OSError, UnicodeError):
        return key_path
    return key_path if key is None else None


@contextmanager
def browse_history(db_override: Path | None) -> Iterator[sqlite3.Connection]:
    """Close the connection even when schema checks or subsequent queries fail."""
    with closing(connect_read_only(resolve_db_path(db_override))) as conn:
        version = get_schema_version(conn)
        if version > CURRENT_SCHEMA_VERSION:
            raise SchemaVersionError(
                f"Database schema version {version} is newer than supported v{CURRENT_SCHEMA_VERSION}."
            )
        yield conn
