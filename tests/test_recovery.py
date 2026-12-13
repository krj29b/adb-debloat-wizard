from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import questionary
from pydantic import ValidationError

from adb_debloat_wizard import adb, cli, i18n, models, recovery


def _write_v2_record(
    path: Path,
    serial: str,
    entries: list[models.RollbackEntry],
) -> Path:
    rec = models.RollbackRecord(
        created_at="2026-12-13T10:00:00+00:00",
        device_serial=serial,
        entries=entries,
    )
    path.write_text(rec.model_dump_json(indent=2), encoding="utf-8")
    return path


def test_b01_rollback_blocks_wrong_device_and_targets_only_recorded_serial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    rb_file = _write_v2_record(
        tmp_path / "rollback_a.json",
        "DEVICE_A",
        [models.DisableUserRollbackEntry(package="com.example.bloat", profile="u0")],
    )

    writes: list[tuple[str | None, list[str]]] = []
    connected = ["DEVICE_B"]
    pkg_enabled = {"DEVICE_A": False, "DEVICE_B": True}

    def fake_run_adb_result(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        assert timeout > 0
        if args == ["devices"]:
            body = "\n".join(f"{s}\tdevice" for s in connected)
            return adb.AdbCommandResult(0, f"List of devices attached\n{body}\n", "")
        if args[:4] == ["shell", "pm", "list", "packages"]:
            assert serial is not None
            flag = args[4]
            enabled = pkg_enabled[serial]
            if (flag == "-e" and enabled) or (flag == "-d" and not enabled):
                return adb.AdbCommandResult(0, "package:com.example.bloat\n", "")
            return adb.AdbCommandResult(0, "", "")
        writes.append((serial, args))
        if serial == "DEVICE_A" and args[:3] == ["shell", "pm", "enable"]:
            pkg_enabled["DEVICE_A"] = True
        return adb.AdbCommandResult(0, "Package com.example.bloat new state: enabled\n", "")

    monkeypatch.setattr(adb, "run_adb_result", fake_run_adb_result)
    monkeypatch.setattr(cli, "find_adb", lambda: "adb")
    monkeypatch.setattr(
        questionary, "confirm", lambda *_a, **_k: type("_Ask", (), {"ask": lambda _s: True})()
    )

    # Only B connected -> exit with zero writes
    with pytest.raises(SystemExit):
        cli.run_rollback(rb_file, dry_run=False)
    assert writes == []

    # Both A and B connected -> only A receives restore
    connected = ["DEVICE_B", "DEVICE_A"]
    cli.run_rollback(rb_file, dry_run=False)
    assert len(writes) == 1
    assert writes[0][0] == "DEVICE_A"
    assert writes[0][1] == ["shell", "pm", "enable", "--user", "0", "com.example.bloat"]


def test_b02_discriminated_union_and_legacy_migration_reject_incomplete_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    # Put incomplete appops entry AFTER a valid disable_user entry -> reject entire file, zero writes
    bad_file = tmp_path / "rollback_bad.json"
    bad_file.write_text(
        json.dumps(
            {
                "created_at": "2026-12-13T10:00:00+00:00",
                "device_serial": "DEVICE_A",
                "entries": [
                    {"action": "disable_user", "package": "com.example.ok", "profile": "u0"},
                    {"action": "appops_set", "package": "com.example.bad", "profile": "u0"},
                ],
            }
        ),
        encoding="utf-8",
    )

    called: list[list[str]] = []
    monkeypatch.setattr(
        adb,
        "run_adb_result",
        lambda _a, args, **_k: called.append(args) or adb.AdbCommandResult(0, "", ""),
    )
    with pytest.raises(SystemExit):
        cli.run_rollback(bad_file, dry_run=False)
    assert called == []

    # Unknown action rejected
    unknown_action = tmp_path / "rollback_unknown.json"
    unknown_action.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "created_at": "2026-12-13T10:00:00+00:00",
                "device_serial": "DEVICE_A",
                "entries": [{"action": "wipe_data", "package": "com.example.x", "profile": "u0"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        recovery.load_recovery_record(unknown_action)

    # Extra fields rejected
    extra_field = tmp_path / "rollback_extra.json"
    extra_field.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "created_at": "2026-12-13T10:00:00+00:00",
                "device_serial": "DEVICE_A",
                "entries": [
                    {
                        "action": "disable_user",
                        "package": "com.example.x",
                        "profile": "u0",
                        "unexpected": 1,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        recovery.load_recovery_record(extra_field)

    # Valid legacy v1 file migrates cleanly for all 5 actions
    legacy_ok = tmp_path / "rollback_legacy.json"
    legacy_ok.write_text(
        json.dumps(
            {
                "created_at": "2026-12-13T10:00:00+00:00",
                "device_serial": "DEVICE_A",
                "entries": [
                    {"package": "com.example.a", "profile": "u0"},
                    {"action": "uninstall_user", "package": "com.example.b", "profile": "u0"},
                    {
                        "action": "appops_set",
                        "package": "com.example.c",
                        "profile": "u0",
                        "op": "READ_CLIPBOARD",
                        "previous_value": "allow",
                    },
                    {
                        "action": "standby_bucket",
                        "package": "com.example.c",
                        "profile": "u0",
                        "previous_value": "rare",
                    },
                    {
                        "action": "setting_put",
                        "namespace": "global",
                        "key": "wifi_scan_always_enabled",
                        "previous_value": "1",
                    },
                    {
                        "action": "setting_put",
                        "namespace": "global",
                        "key": "private_dns_specifier",
                        "previous_value": "null",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    migrated = recovery.load_recovery_record(legacy_ok)
    assert len(migrated.entries) == 6
    assert isinstance(migrated.entries[0], models.DisableUserRollbackEntry)
    assert isinstance(migrated.entries[4], models.SettingRollbackEntry)
    assert migrated.entries[4].previous_present is True
    assert migrated.entries[4].previous_value == "1"
    assert isinstance(migrated.entries[5], models.SettingRollbackEntry)
    assert migrated.entries[5].previous_present is False
    assert migrated.entries[5].previous_value is None


def test_b03_strict_readers_distinguish_value_absent_empty_string_and_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    responses: dict[str, adb.AdbCommandResult] = {
        "shell settings get global perm_err": adb.AdbCommandResult(
            1, "", "SecurityException: Permission denial"
        ),
        "shell settings get global empty_eof": adb.AdbCommandResult(0, "", ""),
        "shell settings get global absent_key": adb.AdbCommandResult(0, "null\n", ""),
        "shell settings get global empty_str_key": adb.AdbCommandResult(0, "\n", ""),
        "shell settings list global": adb.AdbCommandResult(0, "empty_str_key=\nother=1\n", ""),
        "shell settings get global real_val": adb.AdbCommandResult(0, "hostname\n", ""),
        "shell cmd appops get --user 0 com.app OP_A": adb.AdbCommandResult(
            1, "", "SecurityException"
        ),
        "shell cmd appops get --user 0 com.app OP_WEIRD": adb.AdbCommandResult(
            0, "OP_WEIRD: ask_always\n", ""
        ),
        "shell am get-standby-bucket --user 0 com.app": adb.AdbCommandResult(0, "99\n", ""),
    }

    def fake_run_adb_result(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        assert serial == "emu"
        assert timeout > 0
        return responses.get(" ".join(args), adb.AdbCommandResult(0, "", ""))

    monkeypatch.setattr(adb, "run_adb_result", fake_run_adb_result)

    assert adb.read_setting_state("adb", "emu", "global", "perm_err").status == "unknown"
    assert adb.read_setting_state("adb", "emu", "global", "empty_eof").status == "unknown"
    assert adb.read_setting_state("adb", "emu", "global", "absent_key") == adb.ReadState(
        status="absent", value=None
    )
    empty_state = adb.read_setting_state("adb", "emu", "global", "empty_str_key")
    assert empty_state == adb.ReadState(status="value", value="")
    assert adb.read_setting_state("adb", "emu", "global", "real_val") == adb.ReadState(
        status="value", value="hostname"
    )
    assert adb.read_appop_mode("adb", "emu", "0", "com.app", "OP_A").status == "unknown"
    assert adb.read_appop_mode("adb", "emu", "0", "com.app", "OP_WEIRD").status == "unknown"
    assert adb.read_standby_bucket("adb", "emu", "0", "com.app").status == "unknown"

    # Present empty string restores via `settings put ... ""`, absent restores via `settings delete`
    empty_entry = models.SettingRollbackEntry(
        namespace="global",
        key="empty_str_key",
        previous_present=True,
        previous_value="",
    )
    assert adb.build_rollback_adb_args(empty_entry) == [
        "shell",
        "settings",
        "put",
        "global",
        "empty_str_key",
        "",
    ]


def test_b03_hardening_skips_unknown_settings_with_zero_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    writes: list[list[str]] = []

    def fake_run_adb_result(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        if args == ["devices"]:
            return adb.AdbCommandResult(0, "List of devices attached\nDEV1\tdevice\n", "")
        if args[:3] == ["shell", "settings", "get"]:
            return adb.AdbCommandResult(1, "", "Permission denial")
        writes.append(args)
        return adb.AdbCommandResult(0, "", "")

    monkeypatch.setattr(adb, "run_adb_result", fake_run_adb_result)
    monkeypatch.setattr(
        questionary, "confirm", lambda *_a, **_k: type("_A", (), {"ask": lambda _s: True})()
    )

    recorded = cli.execute_hardening(
        "adb", "DEV1", adb.HARDENING_OPTIONS[:1], tmp_path, dry_run=False
    )
    assert recorded == []
    assert writes == []


def test_b04_prewrite_persistence_and_interruption_reconciliation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    state: dict[str, Any] = {
        "op1": "allow",
        "op2": "allow",
        "bucket": "active",
    }
    write_count = 0

    def fake_run_adb_result(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        nonlocal write_count
        if args == ["devices"]:
            return adb.AdbCommandResult(0, "List of devices attached\nDEV1\tdevice\n", "")
        if args[:4] == ["shell", "cmd", "appops", "get"]:
            op = args[-1]
            mode = state["op1"] if op == "RUN_IN_BACKGROUND" else state["op2"]
            return adb.AdbCommandResult(0, f"{op}: {mode}\n", "")
        if args[:4] == ["shell", "cmd", "appops", "set"]:
            write_count += 1
            op, mode = args[-2], args[-1]
            if op == "RUN_IN_BACKGROUND":
                state["op1"] = mode
            else:
                # Simulate abrupt interruption right before 2nd change applies on device!
                raise KeyboardInterrupt("Simulated user interrupt")
            return adb.AdbCommandResult(0, "", "")
        if args[:3] == ["shell", "am", "get-standby-bucket"]:
            return adb.AdbCommandResult(0, f"{state['bucket']}\n", "")
        return adb.AdbCommandResult(0, "", "")

    monkeypatch.setattr(adb, "run_adb_result", fake_run_adb_result)

    journal = recovery.RecoveryJournal(tmp_path, "DEV1")
    journal.execute_entry(
        "adb",
        models.AppOpsRollbackEntry(
            package="com.example.chat",
            profile="u0",
            op="RUN_IN_BACKGROUND",
            previous_mode="allow",
            intended_mode="ignore",
        ),
        [
            "shell",
            "cmd",
            "appops",
            "set",
            "--user",
            "0",
            "com.example.chat",
            "RUN_IN_BACKGROUND",
            "ignore",
        ],
        timeout=10.0,
    )
    with pytest.raises(KeyboardInterrupt):
        journal.execute_entry(
            "adb",
            models.AppOpsRollbackEntry(
                package="com.example.chat",
                profile="u0",
                op="READ_CLIPBOARD",
                previous_mode="allow",
                intended_mode="ignore",
            ),
            [
                "shell",
                "cmd",
                "appops",
                "set",
                "--user",
                "0",
                "com.example.chat",
                "READ_CLIPBOARD",
                "ignore",
            ],
            timeout=10.0,
        )

    assert journal.path is not None
    loaded = recovery.load_recovery_record(journal.path)
    assert len(loaded.entries) == 2
    assert loaded.entries[0].status == "completed"
    assert loaded.entries[1].status == "pending"

    # Reconcile on restart: op1 stays completed, op2 reconciles to failed (never applied)
    summary = recovery.execute_rollback_record("adb", loaded, journal.path)
    assert summary.restored == 1
    assert summary.skipped_unapplied == 1
    assert state["op1"] == "allow"
    assert state["op2"] == "allow"


def test_b04_disk_persistence_failure_stops_before_adb_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    writes: list[list[str]] = []
    monkeypatch.setattr(
        adb,
        "run_adb_result",
        lambda _a, args, **_k: writes.append(args) or adb.AdbCommandResult(0, "", ""),
    )
    monkeypatch.setattr(
        recovery,
        "save_record_atomic",
        lambda *_a, **_k: (_ for _ in ()).throw(OSError("Disk full")),
    )

    journal = recovery.RecoveryJournal(tmp_path, "DEV1")
    with pytest.raises(OSError, match="Disk full"):
        journal.execute_entry(
            "adb",
            models.DisableUserRollbackEntry(package="com.example.bloat", profile="u0"),
            ["shell", "pm", "disable-user", "--user", "0", "com.example.bloat"],
            timeout=30.0,
        )
    assert writes == []


def test_b08_unique_transaction_ids_under_frozen_clock(tmp_path: Path) -> None:
    frozen = datetime(2026, 12, 13, 10, 0, 0, tzinfo=UTC)
    p1, r1 = recovery.create_transaction_file(tmp_path, "DEV1", now=frozen)
    p2, r2 = recovery.create_transaction_file(tmp_path, "DEV1", now=frozen)
    assert p1 != p2
    assert r1.transaction_id != r2.transaction_id
    assert p1.is_file()
    assert p2.is_file()


def test_b10_hung_read_and_write_timeout_reconcile_without_duplicate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = {"enabled": True}
    write_attempts = 0

    def fake_subprocess_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        nonlocal write_attempts
        args = cmd[3:] if len(cmd) > 3 and cmd[1] == "-s" else cmd[1:]
        if args[:3] == ["shell", "settings", "get"]:
            raise subprocess.TimeoutExpired(cmd, timeout=10.0)
        if args[:3] == ["shell", "pm", "disable-user"]:
            write_attempts += 1
            # Device actually applied the change right before timeout triggered!
            state["enabled"] = False
            raise subprocess.TimeoutExpired(cmd, timeout=30.0)
        if args[:4] == ["shell", "pm", "list", "packages"]:
            flag = args[4]
            if (flag == "-e" and state["enabled"]) or (flag == "-d" and not state["enabled"]):
                return subprocess.CompletedProcess(cmd, 0, "package:com.example.bloat\n", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_subprocess_run)

    # Hung read returns unknown cleanly
    assert adb.read_setting_state("adb", "DEV1", "global", "x").status == "unknown"

    # Timed-out write reconciles against live state -> marked completed, no duplicate write
    journal = recovery.RecoveryJournal(tmp_path, "DEV1")
    entry = journal.execute_entry(
        "adb",
        models.DisableUserRollbackEntry(package="com.example.bloat", profile="u0"),
        ["shell", "pm", "disable-user", "--user", "0", "com.example.bloat"],
        timeout=30.0,
    )
    assert entry.status == "completed"
    assert write_attempts == 1


def test_recovery_discovery_scoped_to_dedicated_directory(tmp_path: Path) -> None:
    recovery_dir = tmp_path / "audits" / "recovery"
    recovery_dir.mkdir(parents=True)
    nested = recovery_dir / "nested"
    nested.mkdir()
    sibling = tmp_path / "other"
    sibling.mkdir()

    target = recovery_dir / "rollback_20261213_090000_aaa.json"
    target.write_text("{}", encoding="utf-8")

    # Newer unrelated files outside recovery_dir (in sibling, parent, and nested subdir)
    newer_sibling = sibling / "rollback_20261213_120000_bbb.json"
    newer_nested = nested / "rollback_20261213_120000_ccc.json"
    newer_parent = tmp_path / "rollback_20261213_120000_ddd.json"
    for p in (newer_sibling, newer_nested, newer_parent):
        p.write_text("{}", encoding="utf-8")

    assert recovery.discover_latest_recovery_file(recovery_dir) == target
