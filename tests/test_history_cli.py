from __future__ import annotations

import sqlite3
import sys
from contextlib import closing
from pathlib import Path

import pytest
import questionary

from adb_debloat_wizard import adb, cli, i18n, models
from adb_debloat_wizard.history import (
    AuditSnapshot,
    FindingSnapshot,
    PackageSnapshot,
    ProfileSnapshot,
)
from adb_debloat_wizard.storage import (
    compute_serial_hmac,
    connect_read_only,
    connect_read_write,
    ensure_schema,
    list_audits,
    list_devices,
    load_or_create_installation_key,
    resolve_db_path,
    resolve_key_path,
    save_audit_snapshot,
    transaction,
)


def _write_config(path: Path) -> Path:
    path.write_text(
        """
language: en
active_agent: codex
agents:
  codex:
    command: ["codex", "-"]
    input_mode: stdin
    output_mode: stdout
""".strip()
        + "\n",
        encoding="utf-8",
    )
    return path


def _setup_fake_dump_env(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    serial: str = "SER_CLI_01",
    report_pkg: str = "com.example.bloat",
) -> Path:
    monkeypatch.chdir(tmp_path)
    data_dir = tmp_path / "app_data"
    monkeypatch.setenv("ADB_DEBLOAT_WIZARD_DATA_DIR", str(data_dir))
    monkeypatch.delenv("ADB_DEBLOAT_WIZARD_KEY_PATH", raising=False)

    monkeypatch.setattr(cli, "find_adb", lambda: "adb")
    monkeypatch.setattr(cli, "wait_for_adb_device", lambda _adb: serial)

    def _fake_dump(_adb: str, _serial: str, out_dir: Path) -> Path:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "users_ids.txt").write_text("0\n", encoding="utf-8")
        (out_dir / "packages_u0_enabled.txt").write_text(
            f"package:{report_pkg}\n", encoding="utf-8"
        )
        (out_dir / "packages_u0_disabled.txt").write_text("", encoding="utf-8")
        (out_dir / "packages_u0_all_uninstalled.txt").write_text("", encoding="utf-8")
        (out_dir / "running_services.txt").write_text("", encoding="utf-8")
        meta = models.DumpMetadata(
            device_serial=serial,
            created_at="2026-12-10T10:00:00+00:00",
            package_fingerprints={},
        )
        (out_dir / "dump_meta.json").write_text(meta.model_dump_json(), encoding="utf-8")
        return out_dir

    monkeypatch.setattr(cli, "dump_android_state", _fake_dump)
    monkeypatch.setattr(cli, "_confirm_provider_transmission", lambda *_a, **_k: True)
    report = models.AuditReport(
        safe_to_disable=[
            models.SafePackageFinding(
                package=report_pkg,
                profile="u0",
                reason="Preinstalled bloat stub",
                risk="low",
            )
        ],
        move_to_shelter=[],
        manual_review=[],
    )
    monkeypatch.setattr(cli, "run_agent_with_retry", lambda **_k: report)
    monkeypatch.setattr(cli, "select_packages_to_disable", lambda *_a, **_k: [])
    monkeypatch.setattr(cli, "select_packages_to_restrict", lambda *_a, **_k: [])
    monkeypatch.setattr(cli, "execute_disable", lambda *_a, **_k: [])
    monkeypatch.setattr(cli, "execute_restrict", lambda *_a, **_k: [])
    return data_dir


def _run_cli(monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    monkeypatch.setattr(sys, "argv", ["adb-debloat-wizard", *argv])
    cli.main()


def test_audit_history_opt_out_default_and_explicit_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    i18n.set_language("en")
    data_dir = _setup_fake_dump_env(monkeypatch, tmp_path)
    cfg_path = _write_config(tmp_path / "config.yml")

    # 1) Default (no --history) creates NO DB or key files
    _run_cli(monkeypatch, ["audit", "--config", str(cfg_path)])
    assert not resolve_db_path().exists()
    assert not resolve_key_path().exists()
    assert not data_dir.exists()

    # 2) --dry-run without --history creates NO DB or key files
    _run_cli(monkeypatch, ["audit", "--config", str(cfg_path), "--dry-run"])
    assert not resolve_db_path().exists()
    assert not resolve_key_path().exists()

    # 3) --dry-run --history explicitly saves snapshot
    _run_cli(monkeypatch, ["audit", "--config", str(cfg_path), "--dry-run", "--history"])
    assert resolve_db_path().exists()
    assert resolve_key_path().exists()
    out = capsys.readouterr().out
    assert "Saved history snapshot" in out

    # 4) --no-history creates no additional audit
    _run_cli(monkeypatch, ["audit", "--config", str(cfg_path), "--no-history"])
    with closing(connect_read_only(resolve_db_path())) as ro:
        assert len(list_audits(ro)) == 1

    # 5) --skip-dump with --history does not auto-save and prints notice
    dump_dir = tmp_path / "existing_dump"
    dump_dir.mkdir()
    (dump_dir / "users_ids.txt").write_text("0\n", encoding="utf-8")
    (dump_dir / "packages_u0_enabled.txt").write_text(
        "package:com.example.bloat\n", encoding="utf-8"
    )
    _run_cli(
        monkeypatch,
        ["audit", "--config", str(cfg_path), "--skip-dump", str(dump_dir), "--history"],
    )
    assert "not automatically saved" in capsys.readouterr().out
    with closing(connect_read_only(resolve_db_path())) as ro:
        assert len(list_audits(ro)) == 1


def test_audit_history_failure_keeps_reports_and_continues(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    i18n.set_language("en")
    _setup_fake_dump_env(monkeypatch, tmp_path)
    cfg_path = _write_config(tmp_path / "config.yml")

    # Save once to initialize DB + key, then delete key so next save raises MissingIdentityKeyError
    _run_cli(monkeypatch, ["audit", "--config", str(cfg_path), "--history"])
    resolve_key_path().unlink()
    capsys.readouterr()

    _run_cli(monkeypatch, ["audit", "--config", str(cfg_path), "--history"])
    out = " ".join(capsys.readouterr().out.split())
    assert "Exported JSON/Markdown reports were kept" in out
    audit_dirs = sorted((tmp_path / "audits").glob("audit_*"))
    assert audit_dirs
    assert (audit_dirs[-1] / "audit_result.json").exists()
    assert (audit_dirs[-1] / "audit_result.md").exists()


def _seed_two_devices_with_audits(db_path: Path, key_path: Path) -> tuple[str, str, str, str, str]:
    key = load_or_create_installation_key(key_path, db_path=db_path)
    conn, _ = connect_read_write(db_path)
    with closing(conn):
        ensure_schema(conn, db_path=db_path)
        s1 = AuditSnapshot(
            audit_id="11111111-1111-1111-1111-111111111111",
            captured_at="2025-12-01T10:00:00.000000Z",
            recorded_at="2025-12-01T10:00:01.000000Z",
            source="live",
            import_digest=None,
            wizard_version="0.1.0",
            android_version=None,
            build_fingerprint=None,
            provider="codex",
            model=None,
            prompt_template_hash=None,
            profiles=(
                ProfileSnapshot(
                    0,
                    "complete",
                    (
                        PackageSnapshot(0, "com.example.a", "enabled"),
                        PackageSnapshot(0, "com.example.old", "enabled"),
                    ),
                ),
            ),
            findings=(FindingSnapshot(0, "com.example.old", "safe_to_disable", "low"),),
        )
        s2 = AuditSnapshot(
            audit_id="22222222-2222-2222-2222-222222222222",
            captured_at="2026-06-01T10:00:00.000000Z",
            recorded_at="2026-06-01T10:00:01.000000Z",
            source="live",
            import_digest=None,
            wizard_version="0.1.0",
            android_version=None,
            build_fingerprint=None,
            provider="openai",
            model="gpt-4.1-mini",
            prompt_template_hash=None,
            profiles=(
                ProfileSnapshot(
                    0,
                    "complete",
                    (
                        PackageSnapshot(0, "com.example.a", "disabled"),
                        PackageSnapshot(0, "com.example.new", "enabled"),
                    ),
                ),
            ),
            findings=(),
        )
        s_other = AuditSnapshot(
            audit_id="33333333-3333-3333-3333-333333333333",
            captured_at="2026-06-02T10:00:00.000000Z",
            recorded_at="2026-06-02T10:00:01.000000Z",
            source="live",
            import_digest=None,
            wizard_version="0.1.0",
            android_version=None,
            build_fingerprint=None,
            provider="codex",
            model=None,
            prompt_template_hash=None,
            profiles=(
                ProfileSnapshot(0, "complete", (PackageSnapshot(0, "com.other.pkg", "enabled"),)),
            ),
            findings=(),
        )
        r1 = save_audit_snapshot(conn, s1, serial_hmac=compute_serial_hmac("SER_DEV1", key))
        save_audit_snapshot(conn, s2, serial_hmac=compute_serial_hmac("SER_DEV1", key))
        r3 = save_audit_snapshot(conn, s_other, serial_hmac=compute_serial_hmac("SER_DEV2", key))
    return r1.device_id, r3.device_id, s1.audit_id, s2.audit_id, s_other.audit_id


def test_offline_history_commands_diff_backup_and_prune(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    i18n.set_language("en")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ADB_DEBLOAT_WIZARD_DATA_DIR", str(tmp_path / "data"))
    # Ensure adb is NOT required
    monkeypatch.setattr(
        adb, "find_adb", lambda: (_ for _ in ()).throw(AssertionError("adb called"))
    )

    # Empty browse creates NO database or key
    _run_cli(monkeypatch, ["devices"])
    _run_cli(monkeypatch, ["history"])
    assert not resolve_db_path().exists()
    assert not resolve_key_path().exists()
    capsys.readouterr()

    db_path = resolve_db_path()
    key_path = resolve_key_path()
    dev1, dev2, a1, a2, a3 = _seed_two_devices_with_audits(db_path, key_path)

    # Create a recovery JSON file that must survive device deletion untouched
    rec_dir = tmp_path / "audits" / "recovery"
    rec_dir.mkdir(parents=True)
    rec_file = rec_dir / "rollback_20261210_100000_tx1.json"
    rec_payload = '{"schema_version": 2}'
    rec_file.write_text(rec_payload, encoding="utf-8")

    monkeypatch.setattr(i18n.console, "_width", 200)
    _run_cli(monkeypatch, ["devices"])
    dev_out = capsys.readouterr().out
    assert dev1 in dev_out and dev2 in dev_out

    _run_cli(monkeypatch, ["history", "--device", dev1[:12], "--limit", "10"])
    hist_out = capsys.readouterr().out
    assert a1 in hist_out and a2 in hist_out

    # Missing key still allows offline UUID browsing and displays missing-key warning
    saved_key_text = key_path.read_text(encoding="utf-8")
    key_path.unlink()
    _run_cli(monkeypatch, ["devices"])
    missing_key_out = " ".join(capsys.readouterr().out.split())
    assert dev1 in missing_key_out
    assert "Installation key missing" in missing_key_out
    key_path.write_text(saved_key_text, encoding="utf-8")

    # Insufficient history for diff (--last on device with 1 audit) exits nonzero
    with pytest.raises(SystemExit) as exc_insuff:
        _run_cli(monkeypatch, ["diff", "--device", dev2, "--last"])
    assert exc_insuff.value.code != 0
    capsys.readouterr()

    # Unknown audit ID exits nonzero
    with pytest.raises(SystemExit) as exc_missing_show:
        _run_cli(monkeypatch, ["show", "nonexistent-audit"])
    assert exc_missing_show.value.code != 0
    capsys.readouterr()

    _run_cli(monkeypatch, ["show", a1[:12]])
    show_out = capsys.readouterr().out
    assert "com.example.old" in show_out

    _run_cli(monkeypatch, ["diff", "--device", dev1, "--last"])
    diff_out = capsys.readouterr().out
    assert "com.example.new" in diff_out
    assert "com.example.old" in diff_out
    assert "enabled -> disabled" in diff_out

    _run_cli(monkeypatch, ["diff", a1, a2])
    assert "com.example.new" in capsys.readouterr().out

    # Cross-device diff fails nonzero
    with pytest.raises(SystemExit) as exc_cross:
        _run_cli(monkeypatch, ["diff", a1, a3])
    assert exc_cross.value.code != 0
    capsys.readouterr()

    _run_cli(monkeypatch, ["db", "check"])
    assert "Integrity: ok" in capsys.readouterr().out

    bak_path = tmp_path / "backups" / "hist_bak.sqlite3"
    _run_cli(monkeypatch, ["db", "backup", str(bak_path)])
    assert "Verified backup saved" in capsys.readouterr().out
    with pytest.raises(SystemExit) as exc_exists:
        _run_cli(monkeypatch, ["db", "backup", str(bak_path)])
    assert exc_exists.value.code != 0
    capsys.readouterr()

    # Prune dry-run leaves everything intact
    _run_cli(monkeypatch, ["db", "prune", "--device", dev1, "--before", "2026-01-01", "--dry-run"])
    assert "PRUNE DRY-RUN" in capsys.readouterr().out
    with closing(connect_read_only(db_path)) as ro:
        assert len(list_audits(ro)) == 3

    # Confirmed delete of dev2 preserves dev1 and recovery JSON
    monkeypatch.setattr(
        questionary,
        "confirm",
        lambda *_a, **_k: type("_Ask", (), {"ask": lambda _s: True})(),
    )
    _run_cli(monkeypatch, ["db", "prune", "--device", dev2, "--delete-device"])
    assert "Pruned history" in capsys.readouterr().out
    with closing(connect_read_only(db_path)) as ro:
        remaining_devs = list_devices(ro)
        assert [d.device_id for d in remaining_devs] == [dev1]
    assert rec_file.read_text(encoding="utf-8") == rec_payload

    # db check on missing and corrupt DB exits nonzero
    corrupt_db = tmp_path / "bad.sqlite3"
    corrupt_db.write_bytes(b"corrupt")
    with pytest.raises(SystemExit) as exc_corrupt:
        _run_cli(monkeypatch, ["db", "check", "--db", str(corrupt_db)])
    assert exc_corrupt.value.code != 0
    with pytest.raises(SystemExit) as exc_missing_db:
        _run_cli(monkeypatch, ["db", "check", "--db", str(tmp_path / "absent.sqlite3")])
    assert exc_missing_db.value.code != 0


def test_rollback_isolated_from_missing_locked_corrupt_and_future_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ADB_DEBLOAT_WIZARD_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(
        questionary,
        "confirm",
        lambda *_a, **_k: type("_Ask", (), {"ask": lambda _s: True})(),
    )
    monkeypatch.setattr(cli, "find_adb", lambda: "adb")

    observed_runs: list[list[list[str]]] = []

    def _run_one_rollback(case_dir: Path) -> None:
        calls: list[list[str]] = []
        setting_val = {"val": "0"}

        def fake_run_adb_result(
            _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
        ) -> adb.AdbCommandResult:
            calls.append(list(args))
            if args == ["devices"]:
                return adb.AdbCommandResult(0, "List of devices attached\nDEV_ISO\tdevice\n", "")
            if args[:3] == ["shell", "settings", "get"]:
                return adb.AdbCommandResult(0, f"{setting_val['val']}\n", "")
            if args[:3] == ["shell", "settings", "put"]:
                setting_val["val"] = args[5]
                return adb.AdbCommandResult(0, "", "")
            return adb.AdbCommandResult(0, "", "")

        monkeypatch.setattr(adb, "run_adb_result", fake_run_adb_result)
        rec = models.RollbackRecord(
            created_at="2026-12-13T10:00:00+00:00",
            device_serial="DEV_ISO",
            entries=[
                models.SettingRollbackEntry(
                    namespace="global",
                    key="wifi_scan_always_enabled",
                    previous_present=True,
                    previous_value="1",
                    intended_value="0",
                )
            ],
        )
        rb_path = case_dir / "rollback.json"
        rb_path.write_text(rec.model_dump_json(indent=2), encoding="utf-8")
        cli.run_rollback(rb_path, dry_run=False)
        observed_runs.append(calls)

    db_path = resolve_db_path()

    # Case (a): missing DB
    case_a = tmp_path / "case_a"
    case_a.mkdir()
    _run_one_rollback(case_a)

    # Case (b): locked DB
    case_b = tmp_path / "case_b"
    case_b.mkdir()
    lock_conn, _ = connect_read_write(db_path)
    with closing(lock_conn):
        ensure_schema(lock_conn, db_path=db_path)
        with transaction(lock_conn):
            _run_one_rollback(case_b)

    # Case (c): corrupt DB
    case_c = tmp_path / "case_c"
    case_c.mkdir()
    db_path.write_bytes(b"corrupt-bytes-12345")
    _run_one_rollback(case_c)

    # Case (d): future schema version
    case_d = tmp_path / "case_d"
    case_d.mkdir()
    db_path.unlink()
    with closing(sqlite3.connect(db_path, isolation_level=None)) as fut:
        fut.execute("PRAGMA user_version = 999")
    _run_one_rollback(case_d)

    assert len(observed_runs) == 4
    assert all(run == observed_runs[0] for run in observed_runs[1:])
