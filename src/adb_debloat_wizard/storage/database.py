"""SQLite connection management, OS path resolution, permissions, health checks, and backups."""

from __future__ import annotations

import getpass
import os
import shutil
import sqlite3
import subprocess
import sys
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from uuid import uuid4

DEFAULT_BUSY_TIMEOUT_MS = 5000
CURRENT_SCHEMA_VERSION = 2
DB_FILENAME = "history.sqlite3"
KEY_FILENAME = "installation.key"
DATA_DIR_ENV = "ADB_DEBLOAT_WIZARD_DATA_DIR"
KEY_PATH_ENV = "ADB_DEBLOAT_WIZARD_KEY_PATH"
APP_DIR_NAME = "adb-debloat-wizard"


class StorageError(Exception):
    """Base error for local SQLite history storage operations."""


class SchemaVersionError(StorageError):
    """Raised when a database uses a newer unsupported schema version."""


class DatabaseCorruptError(StorageError):
    """Raised when SQLite reports corruption or non-database contents."""


class DatabaseLockedError(StorageError):
    """Raised when SQLite remains locked past the configured busy timeout."""


class BackupExistsError(StorageError):
    """Raised when a backup destination path already exists."""


class MissingIdentityKeyError(StorageError):
    """Raised when an existing database has no matching installation key."""


class RecordNotFoundError(StorageError):
    """Raised when a requested device or audit record cannot be found."""


class AmbiguousIdError(StorageError):
    """Raised when an ID prefix matches multiple records."""


_V1_EXPECTED_TABLES: dict[str, frozenset[str]] = {
    "devices": frozenset({"device_id", "serial_hmac", "alias", "created_at"}),
    "audits": frozenset(
        {
            "audit_id",
            "device_id",
            "captured_at",
            "recorded_at",
            "source",
            "import_digest",
            "wizard_version",
            "android_version",
            "build_fingerprint",
            "provider",
            "model",
            "prompt_template_hash",
        }
    ),
    "profiles": frozenset({"audit_id", "profile_id", "coverage"}),
    "packages": frozenset(
        {
            "audit_id",
            "profile_id",
            "package",
            "state",
            "enabled_override",
            "version_code",
            "version_name",
        }
    ),
    "findings": frozenset({"audit_id", "profile_id", "package", "category", "risk", "reason"}),
}

_V2_EXPECTED_TABLES: dict[str, frozenset[str]] = {
    **_V1_EXPECTED_TABLES,
    "recovery_index": frozenset(
        {
            "journal_id",
            "device_id",
            "audit_id",
            "source_path",
            "source_digest",
            "last_observed_status",
            "entry_count",
            "source_missing",
            "sync_time",
        }
    ),
}

EXPECTED_SCHEMA_BY_VERSION: dict[int, dict[str, frozenset[str]]] = {
    1: _V1_EXPECTED_TABLES,
    2: _V2_EXPECTED_TABLES,
}

type SchemaHealthStatus = Literal["valid", "uninitialized", "unrelated", "invalid_schema"]


@dataclass(frozen=True, slots=True)
class DatabaseCheckReport:
    """Result of checking a SQLite history database without mutating it."""

    db_path: Path
    schema_version: int
    journal_mode: str
    integrity_ok: bool
    integrity_messages: tuple[str, ...]
    foreign_key_violations: int
    device_count: int
    audit_count: int
    key_present: bool
    schema_status: SchemaHealthStatus = "valid"
    schema_errors: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return (
            self.integrity_ok
            and self.foreign_key_violations == 0
            and self.schema_status == "valid"
            and not self.schema_errors
        )


def _windows_local_appdata() -> Path:
    raw = os.environ.get("LOCALAPPDATA", "").strip()
    if raw:
        return Path(raw)
    return Path.home() / "AppData" / "Local"


def _posix_xdg_dir(env_name: str, fallback_rel: tuple[str, ...]) -> Path:
    raw = os.environ.get(env_name, "").strip()
    if raw:
        candidate = Path(raw)
        if candidate.is_absolute():
            return candidate
    return Path.home().joinpath(*fallback_rel)


def resolve_data_dir(data_dir: Path | None = None) -> Path:
    """Resolve the per-user private data directory for SQLite history."""
    if data_dir is not None:
        return data_dir
    env_dir = os.environ.get(DATA_DIR_ENV, "").strip()
    if env_dir:
        return Path(env_dir)
    if sys.platform == "win32":
        return _windows_local_appdata() / APP_DIR_NAME
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_DIR_NAME
    return _posix_xdg_dir("XDG_DATA_HOME", (".local", "share")) / APP_DIR_NAME


def resolve_db_path(db_path: Path | None = None, *, data_dir: Path | None = None) -> Path:
    """Resolve the SQLite history database path."""
    if db_path is not None:
        return db_path
    return resolve_data_dir(data_dir) / DB_FILENAME


def resolve_key_path(key_path: Path | None = None, *, data_dir: Path | None = None) -> Path:
    """Resolve the installation key path separately from the SQLite database."""
    if key_path is not None:
        return key_path
    env_key = os.environ.get(KEY_PATH_ENV, "").strip()
    if env_key:
        return Path(env_key)
    env_data_dir = os.environ.get(DATA_DIR_ENV, "").strip()
    if data_dir is not None or env_data_dir:
        return resolve_data_dir(data_dir) / "keys" / KEY_FILENAME
    if sys.platform == "win32":
        return _windows_local_appdata() / APP_DIR_NAME / "keys" / KEY_FILENAME
    if sys.platform == "darwin":
        return (
            Path.home() / "Library" / "Application Support" / APP_DIR_NAME / "keys" / KEY_FILENAME
        )
    return _posix_xdg_dir("XDG_CONFIG_HOME", (".config",)) / APP_DIR_NAME / KEY_FILENAME


def _apply_windows_private_acl(path: Path, *, is_dir: bool) -> None:
    if sys.platform != "win32":
        return
    try:
        user = getpass.getuser()
    except OSError:
        return
    if not user:
        return
    grant = f"{user}:(OI)(CI)F" if is_dir else f"{user}:F"
    try:
        subprocess.run(
            [
                "icacls",
                str(path),
                "/inheritance:r",
                "/remove",
                "*S-1-5-18",
                "/remove",
                "*S-1-5-32-544",
                "/remove",
                "*S-1-3-4",
                "/grant:r",
                grant,
            ],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return


def _harden_new_dir(path: Path) -> None:
    if sys.platform == "win32":
        _apply_windows_private_acl(path, is_dir=True)
        return
    try:
        path.chmod(0o700)
    except OSError:
        return


def ensure_private_dir(path: Path) -> None:
    """Create missing directories privately without altering existing directory permissions."""
    if path.exists():
        if not path.is_dir():
            raise NotADirectoryError(f"Expected directory path, found non-directory: {path}")
        return

    missing: list[Path] = []
    cursor = path
    while not cursor.exists():
        missing.append(cursor)
        parent = cursor.parent
        if parent == cursor:
            break
        cursor = parent
    if cursor.exists() and not cursor.is_dir():
        raise NotADirectoryError(f"Expected directory path, found non-directory: {cursor}")

    for directory in reversed(missing):
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            if not directory.is_dir():
                raise NotADirectoryError(
                    f"Expected directory path, found non-directory: {directory}"
                ) from None
            continue
        _harden_new_dir(directory)


def create_private_file(path: Path) -> bool:
    """Create a new empty file exclusively with owner-only permissions."""
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        return False
    os.close(fd)
    restrict_file_permissions(path)
    return True


def restrict_file_permissions(path: Path) -> None:
    """Restrict an existing file to the current user where supported."""
    if not path.exists():
        return
    if sys.platform == "win32":
        _apply_windows_private_acl(path, is_dir=False)
        return
    try:
        path.chmod(0o600)
    except OSError:
        return


def restrict_db_sidecars(db_path: Path) -> None:
    """Apply restrictive permissions to the database file and any active sidecars."""
    for suffix in ("", "-wal", "-shm", "-journal"):
        candidate = db_path.with_name(f"{db_path.name}{suffix}")
        if candidate.exists():
            restrict_file_permissions(candidate)


def _translate_sqlite_error(exc: sqlite3.Error) -> StorageError:
    msg = str(exc).lower()
    if "locked" in msg or "busy" in msg:
        return DatabaseLockedError(str(exc))
    if "not a database" in msg or "malformed" in msg or "corrupt" in msg:
        return DatabaseCorruptError(str(exc))
    return StorageError(str(exc))


def _enable_foreign_keys(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA foreign_keys = ON")
    row = conn.execute("PRAGMA foreign_keys").fetchone()
    if row is None or int(row[0]) != 1:
        raise StorageError("SQLite failed to enable foreign_keys enforcement.")


def _configure_wal_or_fallback(conn: sqlite3.Connection) -> str:
    try:
        row = conn.execute("PRAGMA journal_mode = WAL").fetchone()
        mode = str(row[0]).lower() if row is not None else ""
    except sqlite3.Error:
        mode = ""
    if mode != "wal":
        row = conn.execute("PRAGMA journal_mode = DELETE").fetchone()
        mode = str(row[0]).lower() if row is not None else "delete"
    conn.execute("PRAGMA synchronous = FULL")
    return mode


def _read_user_version(conn: sqlite3.Connection) -> int:
    try:
        row = conn.execute("PRAGMA user_version").fetchone()
    except sqlite3.Error as exc:
        raise _translate_sqlite_error(exc) from exc
    return int(row[0]) if row is not None else 0


def _preflight_existing_db_readonly(
    db_path: Path,
    *,
    busy_timeout_ms: int,
    expected_max_version: int,
) -> int:
    with closing(connect_read_only(db_path, busy_timeout_ms=busy_timeout_ms)) as conn:
        version = _read_user_version(conn)
        if version > expected_max_version:
            raise SchemaVersionError(
                f"Database schema version {version} is newer than supported v{expected_max_version}."
            )
        return version


def _configure_open_rw_connection(
    conn: sqlite3.Connection,
    db_path: Path,
    *,
    busy_timeout_ms: int,
    expected_max_version: int | None,
) -> str:
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
    _enable_foreign_keys(conn)
    if expected_max_version is not None:
        version = _read_user_version(conn)
        if version > expected_max_version:
            raise SchemaVersionError(
                f"Database schema version {version} is newer than supported v{expected_max_version}."
            )
    mode = _configure_wal_or_fallback(conn)
    restrict_db_sidecars(db_path)
    return mode


def _open_existing_read_write(
    db_path: Path,
    *,
    busy_timeout_ms: int,
    expected_max_version: int,
) -> tuple[sqlite3.Connection, str]:
    _preflight_existing_db_readonly(
        db_path,
        busy_timeout_ms=busy_timeout_ms,
        expected_max_version=expected_max_version,
    )
    uri = f"{db_path.resolve().as_uri()}?mode=rw"
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(
            uri,
            uri=True,
            timeout=busy_timeout_ms / 1000.0,
            isolation_level=None,
        )
        mode = _configure_open_rw_connection(
            conn,
            db_path,
            busy_timeout_ms=busy_timeout_ms,
            expected_max_version=expected_max_version,
        )
    except sqlite3.Error as exc:
        if conn is not None:
            conn.close()
        raise _translate_sqlite_error(exc) from exc
    except Exception:
        if conn is not None:
            conn.close()
        raise
    return conn, mode


def _init_new_read_write(
    db_path: Path,
    *,
    busy_timeout_ms: int,
    expected_max_version: int,
) -> tuple[sqlite3.Connection, str]:
    ensure_private_dir(db_path.parent)
    if not create_private_file(db_path):
        return _open_existing_read_write(
            db_path,
            busy_timeout_ms=busy_timeout_ms,
            expected_max_version=expected_max_version,
        )
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(
            db_path,
            timeout=busy_timeout_ms / 1000.0,
            isolation_level=None,
        )
        mode = _configure_open_rw_connection(
            conn,
            db_path,
            busy_timeout_ms=busy_timeout_ms,
            expected_max_version=None,
        )
    except sqlite3.Error as exc:
        if conn is not None:
            conn.close()
        raise _translate_sqlite_error(exc) from exc
    except Exception:
        if conn is not None:
            conn.close()
        raise
    return conn, mode


def connect_read_write(
    db_path: Path,
    *,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    expected_max_version: int = CURRENT_SCHEMA_VERSION,
) -> tuple[sqlite3.Connection, str]:
    """Open an existing database after read-only preflight or initialize a new private database."""
    if db_path.exists():
        return _open_existing_read_write(
            db_path,
            busy_timeout_ms=busy_timeout_ms,
            expected_max_version=expected_max_version,
        )
    return _init_new_read_write(
        db_path,
        busy_timeout_ms=busy_timeout_ms,
        expected_max_version=expected_max_version,
    )


def connect_read_only(
    db_path: Path, *, busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS
) -> sqlite3.Connection:
    """Open an existing database in read-only mode without creating files or directories."""
    if not db_path.exists():
        raise FileNotFoundError(db_path)
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(
            uri,
            uri=True,
            timeout=busy_timeout_ms / 1000.0,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
        _enable_foreign_keys(conn)
    except sqlite3.Error as exc:
        if conn is not None:
            conn.close()
        raise _translate_sqlite_error(exc) from exc
    except Exception:
        if conn is not None:
            conn.close()
        raise
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[None]:
    """Execute an explicit BEGIN IMMEDIATE transaction with deterministic rollback."""
    try:
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.Error as exc:
        raise _translate_sqlite_error(exc) from exc
    try:
        yield
    except sqlite3.Error as exc:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise _translate_sqlite_error(exc) from exc
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    try:
        conn.execute("COMMIT")
    except sqlite3.Error as exc:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise _translate_sqlite_error(exc) from exc


def _existing_tables(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    return {str(row[0]) for row in rows}


def _missing_columns_for_table(
    conn: sqlite3.Connection, table: str, required_cols: frozenset[str]
) -> list[str]:
    rows = conn.execute(f'PRAGMA table_info("{table}")').fetchall()
    present_cols = {str(row[1]) for row in rows}
    return sorted(required_cols - present_cols)


def _check_expected_tables_and_columns(
    conn: sqlite3.Connection,
    schema_version: int,
    user_tables: set[str],
    expected: dict[str, frozenset[str]],
) -> tuple[SchemaHealthStatus, tuple[str, ...]]:
    errors: list[str] = []
    for table, required_cols in expected.items():
        if table not in user_tables:
            errors.append(f"Missing required table '{table}' for schema v{schema_version}.")
            continue
        missing_cols = _missing_columns_for_table(conn, table, required_cols)
        if missing_cols:
            errors.append(f"Table '{table}' missing required columns: {missing_cols}.")
    if errors:
        return "invalid_schema", tuple(errors)
    return "valid", ()


def _validate_schema_structure(
    conn: sqlite3.Connection,
    schema_version: int,
    tables: set[str],
) -> tuple[SchemaHealthStatus, tuple[str, ...]]:
    user_tables = {name for name in tables if not name.startswith("sqlite_")}
    if schema_version == 0:
        if not user_tables:
            return "uninitialized", (
                "Database schema is uninitialized (user_version=0, no tables).",
            )
        return "unrelated", (
            f"Unrelated SQLite database (user_version=0, unexpected tables: {sorted(user_tables)}).",
        )

    expected = EXPECTED_SCHEMA_BY_VERSION.get(schema_version)
    if expected is None:
        return "invalid_schema", (f"Unsupported schema version: {schema_version}.",)

    if not any(name in user_tables for name in expected):
        return "unrelated", (
            f"Unrelated SQLite database (no application tables for schema v{schema_version}).",
        )
    return _check_expected_tables_and_columns(conn, schema_version, user_tables, expected)


def check_database(
    db_path: Path,
    *,
    key_path: Path | None = None,
    expected_max_version: int = CURRENT_SCHEMA_VERSION,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
) -> DatabaseCheckReport:
    """Run read-only integrity, schema-structure, and foreign-key checks on a database."""
    resolved_key = resolve_key_path(key_path)
    with closing(connect_read_only(db_path, busy_timeout_ms=busy_timeout_ms)) as conn:
        try:
            ver_row = conn.execute("PRAGMA user_version").fetchone()
            schema_version = int(ver_row[0]) if ver_row is not None else 0
            if schema_version > expected_max_version:
                raise SchemaVersionError(
                    f"Database schema version {schema_version} is newer than supported v{expected_max_version}."
                )
            jm_row = conn.execute("PRAGMA journal_mode").fetchone()
            journal_mode = str(jm_row[0]).lower() if jm_row is not None else "unknown"
            ic_rows = conn.execute("PRAGMA integrity_check").fetchall()
            messages = tuple(str(row[0]) for row in ic_rows)
            integrity_ok = messages == ("ok",)
            fk_rows = conn.execute("PRAGMA foreign_key_check").fetchall()
            tables = _existing_tables(conn)
            schema_status, schema_errors = _validate_schema_structure(conn, schema_version, tables)
            device_count = (
                int(conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0])
                if "devices" in tables
                else 0
            )
            audit_count = (
                int(conn.execute("SELECT COUNT(*) FROM audits").fetchone()[0])
                if "audits" in tables
                else 0
            )
        except sqlite3.Error as exc:
            raise _translate_sqlite_error(exc) from exc

    return DatabaseCheckReport(
        db_path=db_path,
        schema_version=schema_version,
        journal_mode=journal_mode,
        integrity_ok=integrity_ok,
        integrity_messages=messages,
        foreign_key_violations=len(fk_rows),
        device_count=device_count,
        audit_count=audit_count,
        key_present=resolved_key.exists(),
        schema_status=schema_status,
        schema_errors=schema_errors,
    )


def _perform_sqlite_backup(source_db: Path, tmp_dest: Path, busy_timeout_ms: int) -> None:
    try:
        with (
            closing(connect_read_only(source_db, busy_timeout_ms=busy_timeout_ms)) as src,
            closing(
                sqlite3.connect(tmp_dest, timeout=busy_timeout_ms / 1000.0, isolation_level=None)
            ) as dst,
        ):
            src.backup(dst)
    except sqlite3.Error as exc:
        raise _translate_sqlite_error(exc) from exc


def _copy_backup_exclusively(tmp_dest: Path, dest_path: Path) -> None:
    try:
        fd = os.open(dest_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise BackupExistsError(f"Backup destination already exists: {dest_path}") from None

    try:
        with tmp_dest.open("rb") as src_fh, os.fdopen(fd, "wb") as dst_fh:
            shutil.copyfileobj(src_fh, dst_fh)
            dst_fh.flush()
            os.fsync(dst_fh.fileno())
    except BaseException:
        dest_path.unlink(missing_ok=True)
        raise

    restrict_file_permissions(dest_path)
    tmp_dest.unlink(missing_ok=True)


def _place_backup_without_overwrite(tmp_dest: Path, dest_path: Path) -> None:
    if dest_path.exists():
        raise BackupExistsError(f"Backup destination already exists: {dest_path}")
    try:
        os.link(tmp_dest, dest_path)
    except FileExistsError:
        raise BackupExistsError(f"Backup destination already exists: {dest_path}") from None
    except OSError:
        _copy_backup_exclusively(tmp_dest, dest_path)
    else:
        tmp_dest.unlink(missing_ok=True)


def _cleanup_temp_backup_files(tmp_dest: Path) -> None:
    for suffix in ("", "-wal", "-shm", "-journal"):
        tmp_dest.with_name(f"{tmp_dest.name}{suffix}").unlink(missing_ok=True)


def backup_database(
    source_db: Path,
    dest_path: Path,
    *,
    key_path: Path | None = None,
    expected_max_version: int = CURRENT_SCHEMA_VERSION,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
) -> DatabaseCheckReport:
    """Back up a SQLite database using the online backup API and verify integrity before finalizing."""
    if not source_db.exists():
        raise FileNotFoundError(source_db)
    if dest_path.exists():
        raise BackupExistsError(f"Backup destination already exists: {dest_path}")

    _preflight_existing_db_readonly(
        source_db,
        busy_timeout_ms=busy_timeout_ms,
        expected_max_version=expected_max_version,
    )
    ensure_private_dir(dest_path.parent)
    tmp_dest = dest_path.with_name(f".{dest_path.name}.{uuid4().hex[:8]}.tmp")
    if not create_private_file(tmp_dest):
        raise StorageError(f"Temporary backup path collision: {tmp_dest}")
    try:
        _perform_sqlite_backup(source_db, tmp_dest, busy_timeout_ms)
        restrict_db_sidecars(tmp_dest)
        report = check_database(
            tmp_dest,
            key_path=key_path,
            expected_max_version=expected_max_version,
            busy_timeout_ms=busy_timeout_ms,
        )
        if not report.ok:
            raise DatabaseCorruptError(
                f"Backup verification failed: integrity={report.integrity_messages}, "
                f"fk_violations={report.foreign_key_violations}, "
                f"schema_status={report.schema_status}, schema_errors={report.schema_errors}"
            )
        _place_backup_without_overwrite(tmp_dest, dest_path)
        restrict_file_permissions(dest_path)
    finally:
        _cleanup_temp_backup_files(tmp_dest)

    return DatabaseCheckReport(
        db_path=dest_path,
        schema_version=report.schema_version,
        journal_mode=report.journal_mode,
        integrity_ok=report.integrity_ok,
        integrity_messages=report.integrity_messages,
        foreign_key_violations=report.foreign_key_violations,
        device_count=report.device_count,
        audit_count=report.audit_count,
        key_present=report.key_present,
        schema_status=report.schema_status,
        schema_errors=report.schema_errors,
    )
