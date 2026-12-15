from __future__ import annotations

import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

import pytest
import questionary

from adb_debloat_wizard import adb, cli, i18n, models, recovery
from adb_debloat_wizard.history import (
    AuditSnapshot,
    FindingSnapshot,
    IncompatibleFindingError,
    PackageSnapshot,
    ProfileSnapshot,
)
from adb_debloat_wizard.storage import (
    PruneSelectionChangedError,
    compute_serial_hmac,
    connect_read_only,
    connect_read_write,
    ensure_schema,
    execute_prune,
    list_audits,
    list_devices,
    load_or_create_installation_key,
    preview_prune,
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
    monkeypatch.delenv("ADB_DEBLOAT_WIZARD_KEY_PATH", raising=False)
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


def _insert_extra_audit(
    db_path: Path,
    key_path: Path,
    *,
    serial: str,
    audit_id: str,
    captured_at: str,
) -> None:
    key = load_or_create_installation_key(key_path, db_path=db_path)
    snap = AuditSnapshot(
        audit_id=audit_id,
        captured_at=captured_at,
        recorded_at=captured_at,
        source="live",
        import_digest=None,
        wizard_version="0.1.0",
        android_version=None,
        build_fingerprint=None,
        provider="codex",
        model=None,
        prompt_template_hash=None,
        profiles=(ProfileSnapshot(0, "complete", (PackageSnapshot(0, "com.ex.p", "enabled"),)),),
        findings=(),
    )
    conn, _ = connect_read_write(db_path)
    with closing(conn):
        ensure_schema(conn, db_path=db_path)
        save_audit_snapshot(conn, snap, serial_hmac=compute_serial_hmac(serial, key))


def test_prune_rejects_concurrent_insert_and_same_count_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    i18n.set_language("en")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ADB_DEBLOAT_WIZARD_DATA_DIR", str(tmp_path / "data"))
    db_path = resolve_db_path()
    key_path = resolve_key_path()
    dev1, dev2, a1, _a2, _a3 = _seed_two_devices_with_audits(db_path, key_path)

    rec_dir = tmp_path / "audits" / "recovery"
    rec_dir.mkdir(parents=True)
    rec_file = rec_dir / "rollback_20261210_100000_tx1.json"
    rec_file.write_text('{"schema_version": 2}', encoding="utf-8")

    # 1) Direct storage check: whole-device delete fails on concurrent insert with zero deletions
    with closing(connect_read_write(db_path)[0]) as rw:
        initial_preview = preview_prune(rw, device_id=dev2, delete_device=True)
        assert initial_preview.audit_count == 1
        _insert_extra_audit(
            db_path,
            key_path,
            serial="SER_DEV2",
            audit_id="44444444-4444-4444-4444-444444444444",
            captured_at="2026-06-03T10:00:00.000000Z",
        )
        with pytest.raises(PruneSelectionChangedError) as exc_changed:
            execute_prune(rw, device_id=dev2, delete_device=True, expected_preview=initial_preview)
        assert exc_changed.value.current_preview.audit_count == 2
        assert len(list_audits(rw, device_id=dev2)) == 2

    # 2) CLI --before prune: insertion during first confirm aborts, shows updated preview,
    #    and rejecting the second confirm leaves all rows untouched.
    answers = iter([True, False])
    prompt_num = {"count": 0}

    def _confirm_with_insert(*_a: object, **_k: object) -> object:
        def _ask() -> bool:
            prompt_num["count"] += 1
            if prompt_num["count"] == 1:
                _insert_extra_audit(
                    db_path,
                    key_path,
                    serial="SER_DEV1",
                    audit_id="55555555-5555-5555-5555-555555555555",
                    captured_at="2025-12-05T10:00:00.000000Z",
                )
            return next(answers)

        return type("_Ask", (), {"ask": staticmethod(_ask)})()

    monkeypatch.setattr(questionary, "confirm", _confirm_with_insert)
    capsys.readouterr()
    _run_cli(monkeypatch, ["db", "prune", "--device", dev1, "--before", "2026-01-01"])
    out = " ".join(capsys.readouterr().out.split())
    assert "Prune selection changed during confirmation" in out
    assert "Prune cancelled" in out
    with closing(connect_read_only(db_path)) as ro:
        assert len(list_audits(ro, device_id=dev1)) == 3

    # 3) Same-count replacement: delete a1 and insert replacement matching --before during confirm
    answers2 = iter([True, False])
    prompt_num["count"] = 0

    def _confirm_with_replace(*_a: object, **_k: object) -> object:
        def _ask() -> bool:
            prompt_num["count"] += 1
            if prompt_num["count"] == 1:
                with closing(connect_read_write(db_path)[0]) as rw_rep, transaction(rw_rep):
                    rw_rep.execute("DELETE FROM audits WHERE audit_id = ?", (a1,))
                _insert_extra_audit(
                    db_path,
                    key_path,
                    serial="SER_DEV1",
                    audit_id="66666666-6666-6666-6666-666666666666",
                    captured_at="2025-12-06T10:00:00.000000Z",
                )
            return next(answers2)

        return type("_Ask", (), {"ask": staticmethod(_ask)})()

    monkeypatch.setattr(questionary, "confirm", _confirm_with_replace)
    _run_cli(monkeypatch, ["db", "prune", "--device", dev1, "--before", "2026-01-01"])
    out2 = " ".join(capsys.readouterr().out.split())
    assert "Prune selection changed during confirmation" in out2
    with closing(connect_read_only(db_path)) as ro:
        remaining_ids = {item.audit_id for item in list_audits(ro, device_id=dev1)}
        assert "55555555-5555-5555-5555-555555555555" in remaining_ids
        assert "66666666-6666-6666-6666-666666666666" in remaining_ids

    # 4) Unchanged selection deletes only approved rows and leaves recovery JSON untouched
    monkeypatch.setattr(
        questionary,
        "confirm",
        lambda *_a, **_k: type("_Ask", (), {"ask": lambda _s: True})(),
    )
    _run_cli(monkeypatch, ["db", "prune", "--device", dev1, "--before", "2026-01-01"])
    assert "Pruned history" in capsys.readouterr().out
    with closing(connect_read_only(db_path)) as ro:
        assert len(list_audits(ro, device_id=dev1)) == 1
        assert len(list_audits(ro, device_id=dev2)) == 2
    assert rec_file.read_text(encoding="utf-8") == '{"schema_version": 2}'


def test_audit_history_preparation_failures_keep_reports_and_skip_when_disabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    i18n.set_language("en")
    _setup_fake_dump_env(monkeypatch, tmp_path)
    cfg_path = _write_config(tmp_path / "config.yml")

    # 1) History disabled: zero history preparation functions may execute
    for fn_name in (
        "resolve_db_path",
        "resolve_key_path",
        "compute_prompt_template_hash",
        "build_audit_snapshot",
        "connect_read_write",
        "save_audit_snapshot",
    ):
        monkeypatch.setattr(
            cli,
            fn_name,
            lambda *_a, _n=fn_name, **_k: (_ for _ in ()).throw(
                AssertionError(f"{_n} must not run when history is disabled")
            ),
        )
    _run_cli(monkeypatch, ["audit", "--config", str(cfg_path)])
    _run_cli(monkeypatch, ["audit", "--config", str(cfg_path), "--no-history"])
    capsys.readouterr()
    monkeypatch.undo()

    # 2) Prompt read failure inside preparation keeps reports, runs AI/actions once, no DB created
    _setup_fake_dump_env(monkeypatch, tmp_path)
    agent_calls = {"n": 0}
    disable_calls = {"n": 0}
    orig_agent = cli.run_agent_with_retry
    orig_disable = cli.execute_disable

    def _count_agent(**kwargs: object) -> models.AuditReport:
        agent_calls["n"] += 1
        return orig_agent(**kwargs)  # type: ignore[arg-type]

    def _count_disable(*args: object, **kwargs: object) -> list[object]:
        disable_calls["n"] += 1
        return orig_disable(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(cli, "run_agent_with_retry", _count_agent)
    monkeypatch.setattr(cli, "execute_disable", _count_disable)
    monkeypatch.setattr(
        cli,
        "compute_prompt_template_hash",
        lambda *_a, **_k: (_ for _ in ()).throw(OSError("prompt unreadable")),
    )
    _run_cli(monkeypatch, ["audit", "--config", str(cfg_path), "--history"])
    out_prompt = " ".join(capsys.readouterr().out.split())
    assert "Failed to save history snapshot" in out_prompt
    assert out_prompt.count("Failed to save history snapshot") == 1
    assert agent_calls["n"] == 1
    assert disable_calls["n"] == 1
    assert not resolve_db_path().exists()
    audit_dirs = sorted((tmp_path / "audits").glob("audit_*"))
    assert (audit_dirs[-1] / "audit_result.json").exists()
    assert (audit_dirs[-1] / "audit_result.md").exists()

    # 3) Snapshot validation failure against an existing DB leaves row count unchanged
    monkeypatch.undo()
    _setup_fake_dump_env(monkeypatch, tmp_path)
    _run_cli(monkeypatch, ["audit", "--config", str(cfg_path), "--history"])
    capsys.readouterr()

    monkeypatch.setattr(
        cli,
        "build_audit_snapshot",
        lambda *_a, **_k: (_ for _ in ()).throw(IncompatibleFindingError("bad finding")),
    )
    _run_cli(monkeypatch, ["audit", "--config", str(cfg_path), "--history"])
    out_snap = " ".join(capsys.readouterr().out.split())
    assert "Failed to save history snapshot" in out_snap
    with closing(connect_read_only(resolve_db_path())) as ro:
        assert len(list_audits(ro)) == 1

    # 4) Device operation failures remain independent and are NOT swallowed
    monkeypatch.setattr(
        cli,
        "execute_disable",
        lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("device write failure")),
    )
    with pytest.raises(RuntimeError, match="device write failure"):
        _run_cli(monkeypatch, ["audit", "--config", str(cfg_path), "--history"])


def test_import_legacy_audit_idempotent_and_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("ADB_DEBLOAT_WIZARD_DATA_DIR", str(tmp_path / "data"))
    dump_dir = tmp_path / "legacy_dump"
    dump_dir.mkdir(parents=True)
    (dump_dir / "users_ids.txt").write_text("0\n", encoding="utf-8")
    (dump_dir / "packages_u0_enabled.txt").write_text(
        "package:com.example.bloat\n", encoding="utf-8"
    )
    (dump_dir / "running_services.txt").write_text("", encoding="utf-8")
    (dump_dir / "dump_meta.json").write_text(
        json.dumps(
            {
                "created_at": "2026-06-01T12:00:00Z",
                "device_serial": "LEGACY-SERIAL-1",
                "package_fingerprints": {"u0": "abc"},
            }
        ),
        encoding="utf-8",
    )
    report_path = tmp_path / "audit_result.json"
    report_path.write_text(
        json.dumps(
            {
                "safe_to_disable": [
                    {
                        "package": "com.example.bloat",
                        "profile": "u0",
                        "reason": "Legacy report reason",
                        "risk": "low",
                    }
                ],
                "move_to_shelter": [],
                "manual_review": [],
            }
        ),
        encoding="utf-8",
    )

    _run_cli(monkeypatch, ["import", str(dump_dir), str(report_path)])
    out1 = capsys.readouterr().out
    assert "Imported audit snapshot:" in out1

    # Reimporting the exact same report is idempotent
    _run_cli(monkeypatch, ["import", str(dump_dir), str(report_path)])
    out2 = capsys.readouterr().out
    assert "Already imported:" in out2

    with closing(connect_read_only(resolve_db_path())) as ro:
        devs = list_devices(ro)
        audits = list_audits(ro)
        assert len(devs) == 1
        assert len(audits) == 1
        assert audits[0].source == "import"

    # Missing timezone in --captured-at fails cleanly
    with pytest.raises(SystemExit) as exc_tz:
        _run_cli(
            monkeypatch,
            [
                "import",
                str(dump_dir),
                str(report_path),
                "--captured-at",
                "2026-06-01T12:00:00",
            ],
        )
    assert exc_tz.value.code == 1
    capsys.readouterr()

    # Missing device association without dump_meta.json fails cleanly
    (dump_dir / "dump_meta.json").unlink()
    with pytest.raises(SystemExit) as exc_dev:
        _run_cli(
            monkeypatch,
            [
                "import",
                str(dump_dir),
                str(report_path),
                "--captured-at",
                "2026-06-01T12:00:00Z",
            ],
        )
    assert exc_dev.value.code == 1
    capsys.readouterr()


def test_db_sync_recovery_and_recovery_index_missing_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("ADB_DEBLOAT_WIZARD_DATA_DIR", str(tmp_path / "data"))
    rec_dir = tmp_path / "audits" / "recovery"
    rec_dir.mkdir(parents=True)

    # 1) Standalone v2 hardening journal (no audit)
    v2_path = rec_dir / "rollback_20261214_100000_tx111.json"
    v2_path.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "created_at": "2026-12-14T10:00:00+00:00",
                "device_serial": "SER-IDX-1",
                "entries": [
                    {
                        "action": "setting_put",
                        "namespace": "global",
                        "key": "wifi_scan_always_enabled",
                        "previous_present": True,
                        "previous_value": "1",
                        "intended_value": "0",
                        "status": "completed",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    # 2) Legacy v1 journal (read-only sync must NOT create .v1.bak)
    v1_path = rec_dir / "rollback_20261213_090000_legacy.json"
    v1_path.write_text(
        json.dumps(
            {
                "created_at": "2026-12-13T09:00:00+00:00",
                "device_serial": "SER-IDX-1",
                "entries": [
                    {
                        "action": "disable_user",
                        "profile": "u0",
                        "package": "com.example.old",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    _run_cli(monkeypatch, ["db", "sync-recovery", "--recovery-dir", str(rec_dir)])
    sync_out = capsys.readouterr().out
    assert "indexed=2" in sync_out
    assert "missing_flagged=0" in sync_out
    assert not recovery.legacy_v1_backup_path(v1_path).exists()

    _run_cli(monkeypatch, ["db", "recovery-index"])
    idx_out = capsys.readouterr().out
    assert "tx111" in idx_out
    assert "completed" in idx_out

    # Delete v1 file -> resync flags missing source
    v1_path.unlink()
    _run_cli(monkeypatch, ["db", "sync-recovery", "--recovery-dir", str(rec_dir)])
    resync_out = capsys.readouterr().out
    assert "missing_flagged=1" in resync_out

    _run_cli(monkeypatch, ["db", "recovery-index"])
    idx_out2 = capsys.readouterr().out
    assert "MISSING SOURCE" in idx_out2
