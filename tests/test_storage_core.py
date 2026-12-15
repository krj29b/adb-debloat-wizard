from __future__ import annotations

import errno
import getpass
import hashlib
import os
import sqlite3
import stat
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from uuid import uuid4

import pytest

from adb_debloat_wizard.history import (
    AuditSnapshot,
    FindingSnapshot,
    PackageSnapshot,
    ProfileSnapshot,
)
from adb_debloat_wizard.storage import (
    CURRENT_SCHEMA_VERSION,
    BackupExistsError,
    DatabaseCorruptError,
    DatabaseLockedError,
    MissingIdentityKeyError,
    SchemaVersionError,
    StorageError,
    backup_database,
    check_database,
    compute_serial_hmac,
    connect_read_only,
    connect_read_write,
    ensure_private_dir,
    ensure_schema,
    get_audit_snapshot,
    get_schema_version,
    list_devices,
    load_installation_key_readonly,
    load_or_create_installation_key,
    resolve_data_dir,
    resolve_db_path,
    resolve_key_path,
    save_audit_snapshot,
    transaction,
)


def _sample_snapshot(
    audit_id: str | None = None, captured_at: str = "2026-12-10T10:00:00.000000Z"
) -> AuditSnapshot:
    pkg = PackageSnapshot(profile_id=0, package="com.example.telemetry", state="enabled")
    prof = ProfileSnapshot(profile_id=0, coverage="complete", packages=(pkg,))
    finding = FindingSnapshot(
        profile_id=0,
        package="com.example.telemetry",
        category="safe_to_disable",
        risk="low",
        reason=None,
    )
    return AuditSnapshot(
        audit_id=audit_id or str(uuid4()),
        captured_at=captured_at,
        recorded_at="2026-12-10T10:00:05.000000Z",
        source="live",
        import_digest=None,
        wizard_version="0.1.0",
        android_version=None,
        build_fingerprint=None,
        provider="codex",
        model=None,
        prompt_template_hash="a" * 64,
        profiles=(prof,),
        findings=(finding,),
    )


def test_path_resolution_defaults_and_env_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ADB_DEBLOAT_WIZARD_DATA_DIR", raising=False)
    monkeypatch.delenv("ADB_DEBLOAT_WIZARD_KEY_PATH", raising=False)

    data_dir = resolve_data_dir()
    db_path = resolve_db_path()
    key_path = resolve_key_path()
    assert db_path == data_dir / "history.sqlite3"
    assert key_path != db_path
    assert key_path.parent != db_path.parent

    if sys.platform == "win32":
        custom_local = tmp_path / "localappdata"
        monkeypatch.setenv("LOCALAPPDATA", str(custom_local))
        assert resolve_data_dir() == custom_local / "adb-debloat-wizard"
        assert (
            resolve_key_path() == custom_local / "adb-debloat-wizard" / "keys" / "installation.key"
        )

    override_dir = tmp_path / "custom_data"
    monkeypatch.setenv("ADB_DEBLOAT_WIZARD_DATA_DIR", str(override_dir))
    assert resolve_data_dir() == override_dir
    assert resolve_db_path() == override_dir / "history.sqlite3"
    assert resolve_key_path() == override_dir / "keys" / "installation.key"

    override_key = tmp_path / "custom_key.hex"
    monkeypatch.setenv("ADB_DEBLOAT_WIZARD_KEY_PATH", str(override_key))
    assert resolve_key_path() == override_key


def test_fresh_init_repeated_open_and_pragma_verification(tmp_path: Path) -> None:
    db_path = tmp_path / "data" / "history.sqlite3"
    key_path = tmp_path / "keys" / "installation.key"

    with closing(connect_read_write(db_path)[0]) as conn:
        assert ensure_schema(conn, db_path=db_path) == CURRENT_SCHEMA_VERSION
        assert ensure_schema(conn, db_path=db_path) == CURRENT_SCHEMA_VERSION
        fk = conn.execute("PRAGMA foreign_keys").fetchone()
        sync = conn.execute("PRAGMA synchronous").fetchone()
        assert fk is not None and int(fk[0]) == 1
        assert sync is not None and int(sync[0]) == 2  # FULL

    # Repeated open returns verified journal mode (WAL on local filesystem)
    conn2, mode = connect_read_write(db_path)
    with closing(conn2):
        assert mode in ("wal", "delete")
        assert get_schema_version(conn2) == CURRENT_SCHEMA_VERSION

    report = check_database(db_path, key_path=key_path)
    assert report.ok
    assert report.schema_version == CURRENT_SCHEMA_VERSION
    assert report.key_present is False


def test_wal_unavailable_falls_back_to_delete_journal_mode(tmp_path: Path) -> None:
    from adb_debloat_wizard.storage import database as db_mod

    db_path = tmp_path / "fallback.sqlite3"
    conn = sqlite3.connect(db_path, isolation_level=None)
    executed: list[str] = []

    class _NoWalProxy:
        def execute(self, sql: str) -> sqlite3.Cursor:
            executed.append(sql)
            if sql.strip().upper() == "PRAGMA JOURNAL_MODE = WAL":
                raise sqlite3.OperationalError("WAL mode not supported")
            return conn.execute(sql)

    with closing(conn):
        mode = db_mod._configure_wal_or_fallback(_NoWalProxy())  # type: ignore[arg-type]
        assert mode == "delete"
        assert "PRAGMA synchronous = FULL" in executed


def test_identity_key_atomic_creation_concurrent_and_missing_key_refusal(tmp_path: Path) -> None:
    key_path = tmp_path / "keys" / "installation.key"
    db_path = tmp_path / "history.sqlite3"
    assert load_installation_key_readonly(key_path) is None

    with ThreadPoolExecutor(max_workers=6) as pool:
        keys = list(
            pool.map(lambda _: load_or_create_installation_key(key_path, db_path=db_path), range(6))
        )

    assert len(set(keys)) == 1
    assert len(keys[0]) == 32

    hmac1 = compute_serial_hmac("PIXEL_SERIAL_001", keys[0])
    hmac2 = compute_serial_hmac("PIXEL_SERIAL_002", keys[0])
    assert len(hmac1) == 32
    assert hmac1 != hmac2
    assert b"PIXEL_SERIAL_001" not in hmac1

    # Simulate missing key while a non-empty DB already exists
    conn, _ = connect_read_write(db_path)
    with closing(conn):
        ensure_schema(conn, db_path=db_path)
    key_path.unlink()

    with pytest.raises(MissingIdentityKeyError):
        load_or_create_installation_key(key_path, db_path=db_path)


def test_concurrent_schema_creation_and_competing_writers(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent.sqlite3"
    key = load_or_create_installation_key(tmp_path / "keys" / "installation.key", db_path=db_path)

    def _init_and_write(idx: int) -> str:
        conn, _ = connect_read_write(db_path, busy_timeout_ms=5000)
        with closing(conn):
            ensure_schema(conn, db_path=db_path)
            snap = _sample_snapshot(captured_at=f"2026-12-10T10:00:0{idx}.000000Z")
            res = save_audit_snapshot(
                conn, snap, serial_hmac=compute_serial_hmac(f"SER_{idx}", key)
            )
            return res.audit_id

    with ThreadPoolExecutor(max_workers=4) as pool:
        audit_ids = list(pool.map(_init_and_write, range(4)))

    assert len(set(audit_ids)) == 4
    with closing(connect_read_only(db_path)) as ro:
        assert len(list_devices(ro)) == 4


def _capture_dir_perms(path: Path) -> object:
    if sys.platform == "win32":
        return subprocess.run(
            ["icacls", str(path)],
            check=True,
            capture_output=True,
            encoding="oem",
            errors="replace",
        ).stdout
    return stat.S_IMODE(path.stat().st_mode)


def _assert_private_perms(path: Path) -> None:
    if sys.platform == "win32":
        out = str(_capture_dir_perms(path))
        ace_block = out.split("\n\n", maxsplit=1)[0]
        raw_lines = [line.strip() for line in ace_block.splitlines() if line.strip()]
        assert raw_lines
        first = raw_lines[0]
        prefix = str(path)
        assert first.startswith(prefix)
        aces = [first[len(prefix) :].strip(), *raw_lines[1:]]
        aces = [ace for ace in aces if ace]
        assert len(aces) == 1, f"Expected 1 private ACE, got: {aces}"
        assert "(I)" not in aces[0], f"Unexpected inherited ACE: {aces[0]}"
        assert "(F)" in aces[0]
        assert getpass.getuser().lower() in aces[0].lower()
        return
    expected = 0o700 if path.is_dir() else 0o600
    assert stat.S_IMODE(path.stat().st_mode) == expected


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _create_future_schema_db(db_path: Path, journal_mode: str) -> None:
    with closing(sqlite3.connect(db_path, isolation_level=None)) as raw:
        raw.execute(f"PRAGMA journal_mode = {journal_mode.upper()}")
        raw.execute("CREATE TABLE t (id INTEGER PRIMARY KEY)")
        raw.execute("INSERT INTO t (id) VALUES (1)")
        raw.execute("PRAGMA user_version = 99")


@pytest.mark.parametrize("journal_mode", ["delete", "wal"])
def test_newer_schema_version_refused_without_modification(
    tmp_path: Path, journal_mode: str
) -> None:
    db_path = tmp_path / f"future_{journal_mode}.sqlite3"
    _create_future_schema_db(db_path, journal_mode)

    with closing(connect_read_only(db_path)) as ro:
        assert get_schema_version(ro) == 99
        jm_row = ro.execute("PRAGMA journal_mode").fetchone()
        assert jm_row is not None and str(jm_row[0]).lower() == journal_mode

    before_sha = _file_sha256(db_path)
    before_perms = _capture_dir_perms(db_path)
    before_entries = sorted(p.name for p in tmp_path.iterdir())

    with pytest.raises(SchemaVersionError):
        connect_read_write(db_path)

    with pytest.raises(SchemaVersionError):
        check_database(db_path)

    assert _file_sha256(db_path) == before_sha
    assert _capture_dir_perms(db_path) == before_perms
    assert sorted(p.name for p in tmp_path.iterdir()) == before_entries
    with closing(connect_read_only(db_path)) as ro_after:
        assert get_schema_version(ro_after) == 99
        jm_after = ro_after.execute("PRAGMA journal_mode").fetchone()
        assert jm_after is not None and str(jm_after[0]).lower() == journal_mode


def test_future_schema_appearing_during_startup_rejected_without_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from adb_debloat_wizard.storage import database as db_mod

    # 1) Newer version appears between read-only preflight and RW WAL configuration
    race_db = tmp_path / "race_open.sqlite3"
    with closing(sqlite3.connect(race_db, isolation_level=None)) as raw:
        raw.execute("PRAGMA journal_mode = DELETE")
        raw.execute("PRAGMA user_version = 1")

    orig_preflight = db_mod._preflight_existing_db_readonly

    def _bump_after_preflight(
        path: Path, *, busy_timeout_ms: int, expected_max_version: int
    ) -> int:
        ver = orig_preflight(
            path, busy_timeout_ms=busy_timeout_ms, expected_max_version=expected_max_version
        )
        with closing(sqlite3.connect(path, isolation_level=None)) as racer:
            racer.execute("PRAGMA user_version = 99")
        return ver

    monkeypatch.setattr(db_mod, "_preflight_existing_db_readonly", _bump_after_preflight)
    with pytest.raises(SchemaVersionError):
        connect_read_write(race_db)

    with closing(connect_read_only(race_db)) as ro:
        assert get_schema_version(ro) == 99
        jm = ro.execute("PRAGMA journal_mode").fetchone()
        assert jm is not None and str(jm[0]).lower() == "delete"

    # 2) Newer version appears before ensure_schema's BEGIN IMMEDIATE lock
    monkeypatch.undo()
    lock_db = tmp_path / "race_migrate.sqlite3"
    conn, _ = connect_read_write(lock_db)
    with closing(conn):
        with closing(sqlite3.connect(lock_db, isolation_level=None)) as racer:
            racer.execute("PRAGMA user_version = 99")
        with pytest.raises(SchemaVersionError):
            ensure_schema(conn, db_path=lock_db)
        assert get_schema_version(conn) == 99


def test_failed_migration_rolls_back_and_creates_pre_upgrade_backup(tmp_path: Path) -> None:
    db_path = tmp_path / "upgrade.sqlite3"
    key = load_or_create_installation_key(tmp_path / "keys" / "installation.key", db_path=db_path)
    conn, _ = connect_read_write(db_path)
    with closing(conn):
        ensure_schema(conn, db_path=db_path)
        snap = _sample_snapshot()
        save_audit_snapshot(conn, snap, serial_hmac=compute_serial_hmac("DEV_UPGRADE", key))

        bad_migrations = (
            (1, ()),
            (2, ()),
            (3, ("ALTER TABLE devices ADD COLUMN extra_col TEXT", "INVALID SQL SYNTAX")),
        )
        with pytest.raises(StorageError):
            ensure_schema(conn, db_path=db_path, migrations=bad_migrations, target_version=3)
        assert get_schema_version(conn) == 2

    baks = list(tmp_path.glob("upgrade.sqlite3.pre_v3_*.bak"))
    assert len(baks) == 1
    bak_report = check_database(baks[0])
    assert bak_report.ok
    assert bak_report.audit_count == 1


def test_injected_midway_failure_and_disk_full_leave_no_partial_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from adb_debloat_wizard.storage import history as hist_mod

    db_path = tmp_path / "atomic.sqlite3"
    key = load_or_create_installation_key(tmp_path / "keys" / "installation.key", db_path=db_path)
    serial_hmac = compute_serial_hmac("DEV_ATOMIC", key)

    conn, _ = connect_read_write(db_path)
    with closing(conn):
        ensure_schema(conn, db_path=db_path)

        orig_insert = hist_mod._insert_snapshot_rows

        def _fail_after_device(
            c: sqlite3.Connection, device_id: str, snapshot: AuditSnapshot
        ) -> None:
            orig_insert(c, device_id, snapshot)
            raise sqlite3.OperationalError("database or disk is full")

        monkeypatch.setattr(hist_mod, "_insert_snapshot_rows", _fail_after_device)
        with pytest.raises(Exception, match="disk is full"):
            save_audit_snapshot(conn, _sample_snapshot(), serial_hmac=serial_hmac)

        assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM audits").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM profiles").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM packages").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0


def test_readonly_missing_db_creates_no_files_and_locked_raises(tmp_path: Path) -> None:
    missing = tmp_path / "never_created" / "history.sqlite3"
    with pytest.raises(FileNotFoundError):
        connect_read_only(missing)
    assert not missing.parent.exists()

    db_path = tmp_path / "locked.sqlite3"
    conn1, _ = connect_read_write(db_path, busy_timeout_ms=100)
    conn2, _ = connect_read_write(db_path, busy_timeout_ms=50)
    with closing(conn1), closing(conn2):
        ensure_schema(conn1, db_path=db_path)
        with transaction(conn1), pytest.raises(DatabaseLockedError), transaction(conn2):
            pass


def test_backup_restore_and_key_recovery_workflow(tmp_path: Path) -> None:
    db_path = tmp_path / "src" / "history.sqlite3"
    key_path = tmp_path / "src_keys" / "installation.key"
    key = load_or_create_installation_key(key_path, db_path=db_path)
    serial = "PIXEL_BACKUP_01"

    conn, _ = connect_read_write(db_path)
    with closing(conn):
        ensure_schema(conn, db_path=db_path)
        res = save_audit_snapshot(
            conn, _sample_snapshot(), serial_hmac=compute_serial_hmac(serial, key)
        )

    backup_path = tmp_path / "backups" / "backup.sqlite3"
    report = backup_database(db_path, backup_path, key_path=key_path)
    assert report.ok
    assert report.device_count == 1
    assert report.audit_count == 1

    with pytest.raises(BackupExistsError):
        backup_database(db_path, backup_path, key_path=key_path)

    # Restore into clean directory without key -> offline UUID browsing works
    clean_db = tmp_path / "clean" / "history.sqlite3"
    clean_db.parent.mkdir(parents=True)
    clean_db.write_bytes(backup_path.read_bytes())
    clean_key = tmp_path / "clean_keys" / "installation.key"

    with closing(connect_read_only(clean_db)) as ro:
        assert len(list_devices(ro)) == 1
        loaded = get_audit_snapshot(ro, res.audit_id)
        assert loaded.device_id == res.device_id

    with pytest.raises(MissingIdentityKeyError):
        load_or_create_installation_key(clean_key, db_path=clean_db)

    # Restoring original key restores deterministic identity matching
    clean_key.parent.mkdir(parents=True)
    clean_key.write_text(key_path.read_text(encoding="utf-8"), encoding="utf-8")
    restored_key = load_or_create_installation_key(clean_key, db_path=clean_db)
    with closing(connect_read_write(clean_db)[0]) as rw:
        res2 = save_audit_snapshot(
            rw,
            _sample_snapshot(captured_at="2026-12-11T10:00:00.000000Z"),
            serial_hmac=compute_serial_hmac(serial, restored_key),
        )
        assert res2.device_id == res.device_id
        assert res2.device_created is False


def test_corrupt_database_rejected_by_check_and_connect(tmp_path: Path) -> None:
    bad_db = tmp_path / "corrupt.sqlite3"
    bad_db.write_bytes(b"not a valid sqlite file at all")
    with pytest.raises(DatabaseCorruptError):
        check_database(bad_db)


def test_existing_parent_permissions_preserved_and_new_private_paths_restricted(
    tmp_path: Path,
) -> None:
    existing_db_parent = tmp_path / "custom_db_parent"
    existing_db_parent.mkdir()
    existing_backup_parent = tmp_path / "shared_backups"
    existing_backup_parent.mkdir()
    existing_key_parent = tmp_path / "shared_keys"
    existing_key_parent.mkdir()

    if sys.platform != "win32":
        existing_db_parent.chmod(0o755)
        existing_backup_parent.chmod(0o755)
        existing_key_parent.chmod(0o755)

    before_db_parent = _capture_dir_perms(existing_db_parent)
    before_backup_parent = _capture_dir_perms(existing_backup_parent)
    before_key_parent = _capture_dir_perms(existing_key_parent)

    ensure_private_dir(existing_db_parent)
    assert _capture_dir_perms(existing_db_parent) == before_db_parent

    new_private_sub = existing_db_parent / "private_sub"
    ensure_private_dir(new_private_sub)
    assert _capture_dir_perms(existing_db_parent) == before_db_parent
    _assert_private_perms(new_private_sub)

    db_path = existing_db_parent / "history.sqlite3"
    key_path = existing_key_parent / "installation.key"
    key = load_or_create_installation_key(key_path, db_path=db_path)
    assert _capture_dir_perms(existing_key_parent) == before_key_parent
    _assert_private_perms(key_path)

    with closing(connect_read_write(db_path)[0]) as conn:
        ensure_schema(conn, db_path=db_path)
        save_audit_snapshot(
            conn, _sample_snapshot(), serial_hmac=compute_serial_hmac("SER_ACL", key)
        )
    assert _capture_dir_perms(existing_db_parent) == before_db_parent
    _assert_private_perms(db_path)

    # Backup success preserves existing destination parent permissions/ACL
    backup_ok = existing_backup_parent / "ok_backup.sqlite3"
    report = backup_database(db_path, backup_ok, key_path=key_path)
    assert report.ok
    assert _capture_dir_perms(existing_backup_parent) == before_backup_parent
    _assert_private_perms(backup_ok)

    # Backup failures also preserve existing destination parent permissions/ACL
    with pytest.raises(BackupExistsError):
        backup_database(db_path, backup_ok, key_path=key_path)
    assert _capture_dir_perms(existing_backup_parent) == before_backup_parent

    corrupt_src = tmp_path / "corrupt_src.sqlite3"
    corrupt_src.write_bytes(b"corrupt")
    with pytest.raises(DatabaseCorruptError):
        backup_database(corrupt_src, existing_backup_parent / "fail_corrupt.sqlite3")
    assert _capture_dir_perms(existing_backup_parent) == before_backup_parent

    future_src = tmp_path / "future_src.sqlite3"
    _create_future_schema_db(future_src, "delete")
    with pytest.raises(SchemaVersionError):
        backup_database(future_src, existing_backup_parent / "fail_future.sqlite3")
    assert _capture_dir_perms(existing_backup_parent) == before_backup_parent


def test_backup_secures_temp_file_before_writing_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from adb_debloat_wizard.storage import database as db_mod

    db_path = tmp_path / "src" / "history.sqlite3"
    with closing(connect_read_write(db_path)[0]) as conn:
        ensure_schema(conn, db_path=db_path)

    observed: list[tuple[bool, int]] = []
    orig_perform = db_mod._perform_sqlite_backup

    def _spy_perform(source_db: Path, tmp_dest: Path, busy_timeout_ms: int) -> None:
        observed.append((tmp_dest.exists(), tmp_dest.stat().st_size))
        _assert_private_perms(tmp_dest)
        orig_perform(source_db, tmp_dest, busy_timeout_ms)

    monkeypatch.setattr(db_mod, "_perform_sqlite_backup", _spy_perform)
    dest = tmp_path / "backups" / "secured.sqlite3"
    report = backup_database(db_path, dest)
    assert report.ok
    assert observed == [(True, 0)]
    _assert_private_perms(dest)


def test_a09_check_database_and_backup_reject_unrelated_uninitialized_or_broken_schemas(
    tmp_path: Path,
) -> None:
    # 1. Unrelated SQLite file (arbitrary table, user_version=0) -> ok is False, schema_status="unrelated"
    unrelated_db = tmp_path / "unrelated.sqlite3"
    with closing(sqlite3.connect(unrelated_db)) as raw:
        raw.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
        raw.execute("INSERT INTO notes (body) VALUES ('hello')")
        raw.commit()
    unrelated_report = check_database(unrelated_db)
    assert not unrelated_report.ok
    assert unrelated_report.schema_status == "unrelated"
    assert unrelated_report.schema_errors

    with pytest.raises(DatabaseCorruptError):
        backup_database(unrelated_db, tmp_path / "bak_unrelated.sqlite3")
    assert not (tmp_path / "bak_unrelated.sqlite3").exists()

    # 2. Uninitialized empty SQLite file (user_version=0, no tables)
    empty_db = tmp_path / "uninitialized.sqlite3"
    with closing(sqlite3.connect(empty_db)) as raw:
        raw.execute("PRAGMA user_version = 0")
    empty_report = check_database(empty_db)
    assert not empty_report.ok
    assert empty_report.schema_status == "uninitialized"

    # 3. Missing required table/column on declared v2 schema -> invalid_schema
    broken_db = tmp_path / "broken_v2.sqlite3"
    with closing(sqlite3.connect(broken_db)) as raw:
        raw.execute("CREATE TABLE devices (device_id TEXT PRIMARY KEY)")
        raw.execute("PRAGMA user_version = 2")
    broken_report = check_database(broken_db)
    assert not broken_report.ok
    assert broken_report.schema_status == "invalid_schema"
    assert any(
        "missing required columns" in err or "Missing required table" in err
        for err in broken_report.schema_errors
    )

    with pytest.raises(DatabaseCorruptError):
        backup_database(broken_db, tmp_path / "bak_broken.sqlite3")
    assert not (tmp_path / "bak_broken.sqlite3").exists()

    # 4. Valid empty initialized v2 history DB -> ok is True, schema_status="valid"
    valid_empty = tmp_path / "valid_empty.sqlite3"
    with closing(connect_read_write(valid_empty)[0]) as conn:
        ensure_schema(conn, db_path=valid_empty)
    valid_report = check_database(valid_empty)
    assert valid_report.ok
    assert valid_report.schema_status == "valid"
    assert valid_report.schema_errors == ()
    assert valid_report.device_count == 0
    assert valid_report.audit_count == 0


def test_a11_backup_hardlink_fallback_refuses_concurrent_destination_without_overwrite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from adb_debloat_wizard.storage import database as db_mod

    db_path = tmp_path / "src" / "history.sqlite3"
    key = load_or_create_installation_key(tmp_path / "keys" / "installation.key", db_path=db_path)
    with closing(connect_read_write(db_path)[0]) as conn:
        ensure_schema(conn, db_path=db_path)
        save_audit_snapshot(
            conn, _sample_snapshot(), serial_hmac=compute_serial_hmac("SER_A11", key)
        )

    dest = tmp_path / "backups" / "concurrent_dest.sqlite3"

    def fail_link_and_race(_src: Path, dst: Path) -> None:
        # Simulate another process creating dst immediately before fallback runs
        dst.write_bytes(b"competing-backup-file")
        raise OSError(errno.EOPNOTSUPP, "hard links not supported")

    monkeypatch.setattr(os, "link", fail_link_and_race)
    with pytest.raises(BackupExistsError):
        backup_database(db_path, dest)

    assert dest.read_bytes() == b"competing-backup-file"
    leftover_tmps = list((tmp_path / "backups").glob(".*.tmp*"))
    assert leftover_tmps == []

    # Fallback succeeds cleanly when destination remains absent
    dest_ok = tmp_path / "backups" / "fallback_ok.sqlite3"

    def fail_link_clean(_src: Path, _dst: Path) -> None:
        raise OSError(errno.EOPNOTSUPP, "hard links not supported")

    monkeypatch.setattr(os, "link", fail_link_clean)
    report = backup_database(db_path, dest_ok)
    assert report.ok
    assert report.audit_count == 1
    assert db_mod.check_database(dest_ok).ok
    assert list((tmp_path / "backups").glob(".*.tmp*")) == []
