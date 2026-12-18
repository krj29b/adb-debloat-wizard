from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import tomllib
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from importlib.metadata import version as dist_version
from pathlib import Path

import pytest

from adb_debloat_wizard import (
    PACKAGE_NAME,
    RECOVERY_SCHEMA_VERSION,
    __version__,
    adb,
    diff,
    history,
    i18n,
    models,
    recovery,
)
from adb_debloat_wizard.storage import (
    CURRENT_SCHEMA_VERSION,
    MIGRATIONS,
    DatabaseCorruptError,
    DatabaseLockedError,
    SchemaVersionError,
    StorageError,
    backup_database,
    check_database,
    compute_serial_hmac,
    connect_read_only,
    connect_read_write,
    ensure_schema,
    get_audit_snapshot,
    get_latest_two_audits,
    get_schema_version,
    list_audits,
    list_devices,
    load_installation_key_readonly,
    load_or_create_installation_key,
    resolve_db_path,
    resolve_key_path,
    save_audit_snapshot,
    transaction,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"

BASELINE_APP_VERSION = "0.2.0"
V1_FIXTURE_APP_VERSION = "0.1.0"
BASELINE_SQLITE_SCHEMA_VERSION = 2
BASELINE_RECOVERY_SCHEMA_VERSION = 2


def _make_dump_for_snapshot(tmp_path: Path) -> Path:
    dump_dir = tmp_path / "dump"
    dump_dir.mkdir(parents=True, exist_ok=True)
    (dump_dir / "users_ids.txt").write_text("0\n", encoding="utf-8")
    (dump_dir / "packages_u0_enabled.txt").write_text("package:com.example.app\n", encoding="utf-8")
    (dump_dir / "running_services.txt").write_text("", encoding="utf-8")
    (dump_dir / "dump_meta.json").write_text(
        json.dumps(
            {
                "device_serial": "COMPAT-SER-00",
                "created_at": "2026-12-12T10:00:00+00:00",
            }
        ),
        encoding="utf-8",
    )
    return dump_dir


def _load_sql_fixture(db_path: Path, sql_file: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path, isolation_level=None)) as conn:
        conn.executescript(sql_file.read_text(encoding="utf-8"))


def test_version_and_schema_baseline_independence(tmp_path: Path) -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project_version = pyproject["project"]["version"]
    assert project_version == BASELINE_APP_VERSION
    assert __version__ == project_version
    assert dist_version(PACKAGE_NAME) == project_version

    exe = Path(sys.executable).with_name(
        "adb-debloat-wizard.exe" if sys.platform == "win32" else "adb-debloat-wizard"
    )
    proc = subprocess.run(
        [str(exe), "--version"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert proc.stdout.strip() == f"{PACKAGE_NAME} {project_version}"

    dump_dir = _make_dump_for_snapshot(tmp_path)
    report = models.AuditReport.model_validate(
        {"safe_to_disable": [], "move_to_shelter": [], "manual_review": []},
        context={"audit_dir": dump_dir},
    )
    snap = history.build_audit_snapshot(dump_dir, report, audit_id="compat-snap-1")
    assert snap.wizard_version == project_version

    assert CURRENT_SCHEMA_VERSION == BASELINE_SQLITE_SCHEMA_VERSION
    assert RECOVERY_SCHEMA_VERSION == BASELINE_RECOVERY_SCHEMA_VERSION


def test_fresh_concurrent_init_isolation_and_backup_restore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ADB_DEBLOAT_WIZARD_DATA_DIR", str(tmp_path / "isolated_data"))
    db_path = resolve_db_path()
    key_path = resolve_key_path()

    def _init_worker(idx: int) -> int:
        key = load_or_create_installation_key(key_path, db_path=db_path)
        conn, _ = connect_read_write(db_path)
        with closing(conn):
            ver = ensure_schema(conn, db_path=db_path)
            fk_row = conn.execute("PRAGMA foreign_keys").fetchone()
            assert fk_row is not None and int(fk_row[0]) == 1
            snap = history.AuditSnapshot(
                audit_id=f"compat-worker-{idx}",
                captured_at=f"2026-12-10T10:00:0{idx}.000000Z",
                recorded_at=f"2026-12-10T10:00:1{idx}.000000Z",
                source="live",
                import_digest=None,
                wizard_version=__version__,
                android_version="15",
                build_fingerprint="compat/test",
                provider="codex",
                model=None,
                prompt_template_hash=None,
                profiles=(
                    history.ProfileSnapshot(
                        0,
                        "complete",
                        (history.PackageSnapshot(0, "com.example.pkg", "enabled"),),
                    ),
                ),
                findings=(),
            )
            save_audit_snapshot(conn, snap, serial_hmac=compute_serial_hmac(f"SER-{idx % 2}", key))
            return ver

    with ThreadPoolExecutor(max_workers=4) as pool:
        versions = list(pool.map(_init_worker, range(4)))
    assert all(v == CURRENT_SCHEMA_VERSION for v in versions)

    # Reopen and verify integrity + 2-device isolation
    conn, _ = connect_read_write(db_path)
    with closing(conn):
        assert ensure_schema(conn, db_path=db_path) == CURRENT_SCHEMA_VERSION
        devices = list_devices(conn)
        assert len(devices) == 2
        assert devices[0].device_id != devices[1].device_id

    check = check_database(db_path, key_path=key_path)
    assert check.ok
    assert check.device_count == 2
    assert check.audit_count == 4

    backup_path = tmp_path / "backups" / "compat_backup.sqlite3"
    backup_report = backup_database(db_path, backup_path, key_path=key_path)
    assert backup_report.ok
    assert backup_report.audit_count == 4

    restored_db = tmp_path / "restored" / "history.sqlite3"
    restored_db.parent.mkdir(parents=True)
    restored_db.write_bytes(backup_path.read_bytes())
    restored_check = check_database(restored_db, key_path=key_path)
    assert restored_check.ok
    assert restored_check.device_count == 2
    assert restored_check.audit_count == 4


def test_v1_fixture_compatibility_upgrade_and_failed_migration_recovery(tmp_path: Path) -> None:
    db_path = tmp_path / "v1" / "history.sqlite3"
    key_path = tmp_path / "v1" / "keys" / "installation.key"
    _load_sql_fixture(db_path, FIXTURES_DIR / "storage_schema_v1.sql")

    report = check_database(db_path, key_path=key_path)
    assert report.ok
    assert report.schema_version == 1
    assert report.device_count == 1
    assert report.audit_count == 2
    assert not report.key_present

    with closing(connect_read_only(db_path)) as ro_conn:
        devs = list_devices(ro_conn)
        assert len(devs) == 1
        audits = list_audits(ro_conn, device_id=devs[0].device_id)
        assert len(audits) == 2
        before, after = get_latest_two_audits(ro_conn, devs[0].device_id)
        diff_res = diff.diff_snapshots(before, after)
        assert any(chg.package == "com.example.telemetry" for chg in diff_res.state_changes)
        assert any(chg.package == "com.example.keep" for chg in diff_res.version_changes)

    # Real in-place v1 -> v2 upgrade preserves counts, device matching, and diff
    upgrade_db = tmp_path / "upgrade" / "history.sqlite3"
    _load_sql_fixture(upgrade_db, FIXTURES_DIR / "storage_schema_v1.sql")
    conn, _ = connect_read_write(upgrade_db)
    with closing(conn):
        assert ensure_schema(conn, db_path=upgrade_db) == 2
        assert len(list_devices(conn)) == 1
        assert len(list_audits(conn)) == 2
        snap = get_audit_snapshot(conn, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2")
        assert snap.snapshot.wizard_version == V1_FIXTURE_APP_VERSION
        tables = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        assert "recovery_index" in tables
    assert list(upgrade_db.parent.glob("history.sqlite3.pre_v2_*.bak"))

    # Failed v1 -> v3 migration leaves original DB usable at version 1
    fail_db = tmp_path / "fail_mig" / "history.sqlite3"
    _load_sql_fixture(fail_db, FIXTURES_DIR / "storage_schema_v1.sql")
    broken_migrations = (
        *MIGRATIONS,
        (
            3,
            (
                "ALTER TABLE devices ADD COLUMN temp_col TEXT;",
                "INVALID SQL STATEMENT SHOULD ROLL BACK;",
            ),
        ),
    )
    fail_conn, _ = connect_read_write(fail_db)
    with closing(fail_conn):
        with pytest.raises(StorageError):
            ensure_schema(
                fail_conn, db_path=fail_db, migrations=broken_migrations, target_version=3
            )
        assert get_schema_version(fail_conn) == 1
        assert len(list_audits(fail_conn)) == 2
    assert list(fail_db.parent.glob("history.sqlite3.pre_v3_*.bak"))


def _mock_list_packages(args: list[str], pkg_disabled: dict[str, bool]) -> str:
    if "-e" in args:
        pkgs = [f"package:{p}" for p, is_dis in pkg_disabled.items() if not is_dis]
    elif "-d" in args:
        pkgs = [f"package:{p}" for p, is_dis in pkg_disabled.items() if is_dis]
    else:
        pkgs = [f"package:{p}" for p in pkg_disabled]
    return "\n".join(pkgs) + ("\n" if pkgs else "")


def _mock_adb_response(
    args: list[str],
    pkg_disabled: dict[str, bool],
    appop_mode: dict[str, str],
    setting_val: dict[str, str],
) -> adb.AdbCommandResult:
    if args == ["devices"]:
        return adb.AdbCommandResult(
            0, "List of devices attached\nCOMPAT-SER-01\tdevice\nCOMPAT-SER-02\tdevice\n", ""
        )
    if args[:3] == ["shell", "dumpsys", "package"]:
        pkg = args[-1]
        code = 3 if pkg_disabled.get(pkg, False) else 0
        return adb.AdbCommandResult(
            0, f"Package [{pkg}] (1234):\n  User 0: installed=true enabled={code}\n", ""
        )
    if args[:4] == ["shell", "pm", "list", "packages"]:
        return adb.AdbCommandResult(0, _mock_list_packages(args, pkg_disabled), "")
    if args[:3] in (["shell", "pm", "default-state"], ["shell", "pm", "enable"]):
        pkg = args[-1]
        pkg_disabled[pkg] = False
        return adb.AdbCommandResult(0, f"Package {pkg} new state: enabled\n", "")
    if args[:4] == ["shell", "cmd", "appops", "get"]:
        return adb.AdbCommandResult(0, f"RUN_IN_BACKGROUND: {appop_mode['val']}\n", "")
    if args[:4] == ["shell", "cmd", "appops", "set"]:
        appop_mode["val"] = args[-1]
        return adb.AdbCommandResult(0, "", "")
    if args[:3] == ["shell", "settings", "get"]:
        return adb.AdbCommandResult(0, f"{setting_val['val']}\n", "")
    if args[:3] == ["shell", "settings", "put"]:
        setting_val["val"] = args[5]
        return adb.AdbCommandResult(0, "", "")
    return adb.AdbCommandResult(0, "", "")


def _run_mocked_fixture_rollback(
    monkeypatch: pytest.MonkeyPatch,
    case_dir: Path,
    fixture_name: str,
) -> tuple[list[list[str]], recovery.RollbackSummary, Path]:
    fixture_path = FIXTURES_DIR / fixture_name
    rb_path = case_dir / fixture_name
    rb_path.write_text(fixture_path.read_text(encoding="utf-8"), encoding="utf-8")

    pkg_disabled = {"com.example.legacybloat": True, "com.example.v2bloat": True}
    appop_mode = {"val": "ignore"}
    setting_val = {"val": "0"}
    calls: list[list[str]] = []

    def fake_run_adb_result(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        del serial, timeout
        calls.append(list(args))
        return _mock_adb_response(args, pkg_disabled, appop_mode, setting_val)

    monkeypatch.setattr(adb, "run_adb_result", fake_run_adb_result)
    record = recovery.load_recovery_record(rb_path)
    summary = recovery.execute_rollback_record("adb", record, rb_path)
    return calls, summary, rb_path


def test_error_db_states_and_rollback_independence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    data_dir = tmp_path / "data"
    monkeypatch.setenv("ADB_DEBLOAT_WIZARD_DATA_DIR", str(data_dir))
    monkeypatch.delenv("ADB_DEBLOAT_WIZARD_KEY_PATH", raising=False)
    db_path = resolve_db_path()
    key_path = resolve_key_path()

    # Missing key + missing DB
    assert load_installation_key_readonly(key_path) is None
    with pytest.raises(FileNotFoundError):
        connect_read_only(db_path)

    # Busy / locked DB raises DatabaseLockedError
    lock_conn, _ = connect_read_write(db_path, busy_timeout_ms=50)
    with closing(lock_conn):
        ensure_schema(lock_conn, db_path=db_path)
        contend_conn, _ = connect_read_write(db_path, busy_timeout_ms=50)
        with (
            closing(contend_conn),
            transaction(lock_conn),
            pytest.raises(DatabaseLockedError),
            transaction(contend_conn),
        ):
            pass

    # Corrupt DB rejected
    db_path.write_bytes(b"not-a-sqlite-db")
    with pytest.raises(DatabaseCorruptError):
        check_database(db_path, key_path=key_path)

    # Future schema DB rejected without mutation
    db_path.unlink()
    with closing(sqlite3.connect(db_path, isolation_level=None)) as fut:
        fut.execute("PRAGMA user_version = 99")
    with pytest.raises(SchemaVersionError):
        connect_read_write(db_path)

    # Standalone JSON rollback for v1 and v2 fixtures follows identical mocked ADB paths
    def _write_future_db() -> None:
        db_path.unlink(missing_ok=True)
        with closing(sqlite3.connect(db_path, isolation_level=None)) as fut_conn:
            fut_conn.execute("PRAGMA user_version = 99")

    v1_runs: list[list[list[str]]] = []
    v2_runs: list[list[list[str]]] = []
    for label, setup_fn in (
        ("missing_db", lambda: db_path.unlink(missing_ok=True)),
        ("corrupt_db", lambda: db_path.write_bytes(b"corrupt")),
        ("future_db", _write_future_db),
    ):
        setup_fn()
        case_dir = tmp_path / label
        case_dir.mkdir()
        calls_v1, sum_v1, rb_v1 = _run_mocked_fixture_rollback(
            monkeypatch, case_dir, "recovery_legacy_v1.json"
        )
        assert rb_v1.with_name("recovery_legacy_v1.json.v1.bak").is_file()
        assert sum_v1.restored == 1
        assert sum_v1.skipped_uncertain == 1
        v1_runs.append(calls_v1)

        calls_v2, sum_v2, _ = _run_mocked_fixture_rollback(
            monkeypatch, case_dir, "recovery_schema_v2.json"
        )
        assert sum_v2.restored == 3
        assert sum_v2.failed == 0
        v2_runs.append(calls_v2)

    assert all(run == v1_runs[0] for run in v1_runs[1:])
    assert all(run == v2_runs[0] for run in v2_runs[1:])
