from __future__ import annotations

import errno
import json
import os
import random
import subprocess
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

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


def test_r01_legacy_setting_preservation_double_reload_and_invalid_replacement_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    legacy_path = tmp_path / "rollback_20261213_100000_leg.json"
    original_payload = json.dumps(
        {
            "created_at": "2026-12-13T10:00:00+00:00",
            "device_serial": "DEVICE_A",
            "entries": [
                {"action": "disable_user", "package": "com.example.ok", "profile": "u0"},
                {
                    "action": "setting_put",
                    "namespace": "global",
                    "key": "wifi_scan_always_enabled",
                    "previous_value": "1",
                },
            ],
        },
        indent=2,
    )
    legacy_path.write_text(original_payload, encoding="utf-8")

    def fake_run_adb_result(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        if args == ["devices"]:
            return adb.AdbCommandResult(0, "List of devices attached\nDEVICE_A\tdevice\n", "")
        if args[:3] == ["shell", "settings", "get"]:
            return adb.AdbCommandResult(1, "", "error: device offline")
        if args[:4] == ["shell", "pm", "list", "packages"]:
            return adb.AdbCommandResult(
                0, "package:com.example.ok\n" if args[4] == "-d" else "", ""
            )
        if args[:3] == ["shell", "pm", "enable"]:
            return adb.AdbCommandResult(1, "", "device disconnected")
        return adb.AdbCommandResult(0, "", "")

    monkeypatch.setattr(adb, "run_adb_result", fake_run_adb_result)

    record = recovery.load_recovery_record(legacy_path)
    summary = recovery.execute_rollback_record("adb", record, legacy_path)
    assert summary.skipped_uncertain == 1
    assert summary.failed == 1
    assert summary.is_complete is False

    # Original legacy file preserved in .v1.bak and ignored by recovery discovery
    backup = recovery.legacy_v1_backup_path(legacy_path)
    assert backup.read_text(encoding="utf-8") == original_payload
    assert recovery.discover_latest_recovery_file(tmp_path) == legacy_path

    # Reload twice and verify both entries remain readable without fabricating intended_value
    reloaded1 = recovery.load_recovery_record(legacy_path)
    reloaded2 = recovery.load_recovery_record(legacy_path)
    assert len(reloaded1.entries) == 2
    assert len(reloaded2.entries) == 2
    assert isinstance(reloaded2.entries[0], models.DisableUserRollbackEntry)
    setting_entry = reloaded2.entries[1]
    assert isinstance(setting_entry, models.SettingRollbackEntry)
    assert setting_entry.status == "uncertain"
    assert setting_entry.intended_value is None
    assert setting_entry.intended_value_unavailable is True

    # Invalid replacement must be rejected before touching the last valid file on disk
    last_valid_bytes = legacy_path.read_bytes()
    bad_record = models.RollbackRecord(
        created_at="2026-12-13T10:00:00+00:00",
        device_serial="DEVICE_A",
        entries=[
            models.SettingRollbackEntry(
                namespace="global",
                key="wifi_scan_always_enabled",
                previous_present=True,
                previous_value="1",
                intended_value="0",
                status="completed",
            )
        ],
    )
    bad_setting = bad_record.entries[0]
    assert isinstance(bad_setting, models.SettingRollbackEntry)
    bad_setting.status = "uncertain"
    bad_setting.intended_value = None
    with pytest.raises(ValidationError, match="intended_value is required"):
        recovery.save_record_atomic(legacy_path, bad_record)
    assert legacy_path.read_bytes() == last_valid_bytes


@pytest.mark.parametrize(
    "status",
    ["pending", "completed", "failed", "uncertain", "conflict", "rolled_back"],
)
def test_r01_all_entry_statuses_roundtrip_serialize_and_reload(
    tmp_path: Path, status: models.EntryStatus
) -> None:
    target = tmp_path / f"rollback_{status}.json"
    record = models.RollbackRecord(
        created_at="2026-12-13T10:00:00+00:00",
        device_serial="DEVICE_A",
        entries=[
            models.SettingRollbackEntry(
                namespace="global",
                key="wifi_scan_always_enabled",
                previous_present=True,
                previous_value="1",
                intended_value="0",
                status=status,
                error="note" if status in ("failed", "uncertain", "conflict") else None,
            )
        ],
    )
    recovery.save_record_atomic(target, record)
    reloaded = recovery.load_recovery_record(target)
    assert reloaded.entries[0].status == status


def test_r02_rollback_preserves_user_edits_and_is_idempotent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    live_val: str | None = "2"  # Changed from A="1" -> B="0", then user set C="2"
    writes: list[list[str]] = []

    def fake_run_adb_result(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        if args == ["devices"]:
            return adb.AdbCommandResult(0, "List of devices attached\nDEV1\tdevice\n", "")
        if args[:3] == ["shell", "settings", "get"]:
            if live_val is None:
                return adb.AdbCommandResult(1, "", "SecurityException")
            return adb.AdbCommandResult(0, f"{live_val}\n", "")
        if args[:3] == ["shell", "settings", "put"]:
            writes.append(args)
            live_val_update = args[-1]
            nonlocal_update(live_val_update)
            return adb.AdbCommandResult(0, "", "")
        return adb.AdbCommandResult(0, "", "")

    def nonlocal_update(val: str) -> None:
        nonlocal live_val
        live_val = val

    monkeypatch.setattr(adb, "run_adb_result", fake_run_adb_result)

    def make_record_file(
        name: str, *, unavailable: bool = False
    ) -> tuple[Path, models.RollbackRecord]:
        p = tmp_path / name
        rec = models.RollbackRecord(
            created_at="2026-12-13T10:00:00+00:00",
            device_serial="DEV1",
            entries=[
                models.SettingRollbackEntry(
                    namespace="global",
                    key="wifi_scan_always_enabled",
                    previous_present=True,
                    previous_value="1",
                    intended_value=None if unavailable else "0",
                    intended_value_unavailable=unavailable,
                    status="completed",
                )
            ],
        )
        recovery.save_record_atomic(p, rec)
        return p, rec

    # 1. Live == C ("2") -> conflict, zero writes, user value C preserved
    p_conflict, rec_conflict = make_record_file("rb_conflict.json")
    sum_conflict = recovery.execute_rollback_record("adb", rec_conflict, p_conflict)
    assert writes == []
    assert live_val == "2"
    assert sum_conflict.skipped_conflict == 1
    assert sum_conflict.is_complete is False
    assert rec_conflict.entries[0].status == "conflict"

    # 2. Live == A ("1") -> idempotent no-op, marked rolled_back with zero writes
    live_val = "1"
    p_noop, rec_noop = make_record_file("rb_noop.json")
    sum_noop = recovery.execute_rollback_record("adb", rec_noop, p_noop)
    assert writes == []
    assert sum_noop.restored == 1
    assert sum_noop.is_complete is True
    assert rec_noop.entries[0].status == "rolled_back"

    # 3. Live == B ("0") -> normal restoration back to A ("1")
    live_val = "0"
    p_restore, rec_restore = make_record_file("rb_restore.json")
    sum_restore = recovery.execute_rollback_record("adb", rec_restore, p_restore)
    assert len(writes) == 1
    assert live_val == "1"
    assert sum_restore.restored == 1
    assert sum_restore.is_complete is True
    assert rec_restore.entries[0].status == "rolled_back"

    # 4. Unreadable or insufficient history -> uncertain, zero writes
    writes.clear()
    live_val = None
    p_unk, rec_unk = make_record_file("rb_unk.json")
    sum_unk = recovery.execute_rollback_record("adb", rec_unk, p_unk)
    assert writes == []
    assert sum_unk.skipped_uncertain == 1
    assert rec_unk.entries[0].status == "uncertain"

    live_val = "2"
    p_hist, rec_hist = make_record_file("rb_hist.json", unavailable=True)
    sum_hist = recovery.execute_rollback_record("adb", rec_hist, p_hist)
    assert writes == []
    assert sum_hist.skipped_uncertain == 1
    assert rec_hist.entries[0].status == "uncertain"


def test_r03_unexpected_post_write_state_stays_uncertain_and_reconciles_later(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    live_val = "2"  # Unexpected third state after write returns 0

    def fake_run_adb_result(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        if args == ["devices"]:
            return adb.AdbCommandResult(0, "List of devices attached\nDEV1\tdevice\n", "")
        if args[:3] == ["shell", "settings", "get"]:
            return adb.AdbCommandResult(0, f"{live_val}\n", "")
        return adb.AdbCommandResult(0, "", "")

    monkeypatch.setattr(adb, "run_adb_result", fake_run_adb_result)

    journal = recovery.RecoveryJournal(tmp_path, "DEV1")
    entry = journal.execute_entry(
        "adb",
        models.SettingRollbackEntry(
            namespace="global",
            key="wifi_scan_always_enabled",
            previous_present=True,
            previous_value="1",
            intended_value="0",
        ),
        ["shell", "settings", "put", "global", "wifi_scan_always_enabled", "0"],
        timeout=10.0,
    )
    assert entry.status == "uncertain"
    assert journal.path is not None

    # Survives reload as uncertain (not failed)
    reloaded = recovery.load_recovery_record(journal.path)
    assert reloaded.entries[0].status == "uncertain"

    # Reconcile when live matches original A ("1") -> failed
    live_val = "1"
    rec_orig = recovery.reconcile_record("adb", "DEV1", reloaded, journal.path)
    assert rec_orig.entries[0].status == "failed"

    # Separate case: third state on write, then later live matches intended B ("0") -> completed -> rollback restores A
    journal2 = recovery.RecoveryJournal(tmp_path / "j2", "DEV1")
    live_val = "2"
    entry2 = journal2.execute_entry(
        "adb",
        models.SettingRollbackEntry(
            namespace="global",
            key="ble_scan_always_enabled",
            previous_present=True,
            previous_value="1",
            intended_value="0",
        ),
        ["shell", "settings", "put", "global", "ble_scan_always_enabled", "0"],
        timeout=10.0,
    )
    assert entry2.status == "uncertain"
    assert journal2.path is not None

    live_val = "0"
    reloaded2 = recovery.load_recovery_record(journal2.path)
    rec_intended = recovery.reconcile_record("adb", "DEV1", reloaded2, journal2.path)
    assert rec_intended.entries[0].status == "completed"


def test_r04_dumpsys_override_parsing_and_restore_commands(monkeypatch: pytest.MonkeyPatch) -> None:
    dumpsys_sample = (
        "Packages:\n"
        "  Package [com.example.app] (abc123):\n"
        "    User 0: ceDataInode=1 installed=true hidden=false stopped=false enabled=0\n"
        "    User 10: ceDataInode=2 installed=true hidden=false stopped=false enabled=1\n"
        "    User 11: ceDataInode=0 installed=false hidden=false stopped=false enabled=0\n"
        "Hidden system packages:\n"
        "  Package [com.example.app] (def456):\n"
        "    User 0: ceDataInode=0 installed=true enabled=3\n"
    )

    def fake_run_adb_result(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        if args == ["shell", "dumpsys", "package", "com.example.app"]:
            return adb.AdbCommandResult(0, dumpsys_sample, "")
        return adb.AdbCommandResult(1, "", "Permission denial")

    monkeypatch.setattr(adb, "run_adb_result", fake_run_adb_result)

    assert adb.read_package_enabled_override(
        "adb", "DEV1", "0", "com.example.app"
    ) == adb.ReadState(status="value", value="default")
    assert adb.read_package_enabled_override(
        "adb", "DEV1", "10", "com.example.app"
    ) == adb.ReadState(status="value", value="enabled")
    assert adb.read_package_enabled_override(
        "adb", "DEV1", "11", "com.example.app"
    ) == adb.ReadState(status="absent", value=None)
    assert (
        adb.read_package_enabled_override("adb", "DEV1", "0", "com.example.unsupported").status
        == "unknown"
    )

    default_disable = models.DisableUserRollbackEntry(
        package="com.example.app",
        profile="u0",
        previous_enabled_override="default",
    )
    assert adb.build_rollback_adb_commands(default_disable) == [
        ["shell", "pm", "default-state", "--user", "0", "com.example.app"]
    ]

    explicit_disable = models.DisableUserRollbackEntry(
        package="com.example.app",
        profile="u10",
        previous_enabled_override="enabled",
    )
    assert adb.build_rollback_adb_commands(explicit_disable) == [
        ["shell", "pm", "enable", "--user", "10", "com.example.app"]
    ]

    default_uninstall = models.UninstallUserRollbackEntry(
        package="com.example.app",
        profile="u0",
        previous_state="enabled",
        previous_enabled_override="default",
    )
    assert adb.build_rollback_adb_commands(default_uninstall) == [
        ["shell", "pm", "install-existing", "--user", "0", "com.example.app"],
        ["shell", "pm", "default-state", "--user", "0", "com.example.app"],
    ]

    explicit_uninstall = models.UninstallUserRollbackEntry(
        package="com.example.app",
        profile="u10",
        previous_state="enabled",
        previous_enabled_override="enabled",
    )
    assert adb.build_rollback_adb_commands(explicit_uninstall) == [
        ["shell", "pm", "install-existing", "--user", "10", "com.example.app"],
        ["shell", "pm", "enable", "--user", "10", "com.example.app"],
    ]


def _make_a301_fake_adb(
    state: dict[str, Any],
    commands: list[list[str]],
) -> Callable[..., adb.AdbCommandResult]:
    def fake_run_adb_result(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        if args == ["devices"]:
            return adb.AdbCommandResult(0, "List of devices attached\nDEV1\tdevice\n", "")
        if not state["connected"]:
            return adb.AdbCommandResult(1, "", "error: device offline")
        if args[:4] == ["shell", "pm", "list", "packages"]:
            return _a301_list_packages(args, state)
        if args[:3] == ["shell", "dumpsys", "package"]:
            return _a301_dumpsys(args[3], state)
        return _a301_write_command(args, state, commands)

    return fake_run_adb_result


def _a301_list_packages(args: list[str], state: dict[str, Any]) -> adb.AdbCommandResult:
    flag, pkg = args[4], args[7]
    if state.get("fail_list"):
        return adb.AdbCommandResult(1, "", "error: device offline")
    pkg_st = state["pkg_state"]
    if (flag == "-e" and pkg_st == "enabled") or (flag == "-d" and pkg_st == "disabled"):
        return adb.AdbCommandResult(0, f"package:{pkg}\n", "")
    if flag == "-u" and pkg_st == "uninstalled":
        return adb.AdbCommandResult(0, f"package:{pkg}\n", "")
    return adb.AdbCommandResult(0, "", "")


def _a301_dumpsys(pkg: str, state: dict[str, Any]) -> adb.AdbCommandResult:
    if state["pkg_state"] == "uninstalled":
        return adb.AdbCommandResult(0, f"Package [{pkg}] (1):\n  User 0: installed=false\n", "")
    code = {"default": "0", "enabled": "1", "disabled": "3"}.get(state["override"], "0")
    return adb.AdbCommandResult(
        0, f"Package [{pkg}] (1):\n  User 0: installed=true enabled={code}\n", ""
    )


def _a301_write_command(
    args: list[str], state: dict[str, Any], commands: list[list[str]]
) -> adb.AdbCommandResult:
    commands.append(args)
    if state.get("raise_on") == args[2]:
        raise KeyboardInterrupt("Simulated interrupt")
    if state.get("disconnect_on") == args[2]:
        if state.get("apply_before_disconnect"):
            _apply_a301_mutation(args[2], state)
        state["connected"] = False
        return adb.AdbCommandResult(1, "", "error: device offline")
    _apply_a301_mutation(args[2], state)
    return adb.AdbCommandResult(0, "Success\n", "")


def _apply_a301_mutation(op: str, state: dict[str, Any]) -> None:
    if op == "install-existing":
        state["pkg_state"] = "enabled"
        state["override"] = "default"
    elif op == "enable":
        state["pkg_state"] = "enabled"
        state["override"] = "enabled"
    elif op == "disable-user":
        state["pkg_state"] = "disabled"
        state["override"] = "disabled"


def test_a301_interrupted_multistep_restore_resumes_only_outstanding_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    rb_file = _write_v2_record(
        tmp_path / "rollback_a301.json",
        "DEV1",
        [
            models.UninstallUserRollbackEntry(
                package="com.example.sys",
                profile="u0",
                previous_state="enabled",
                previous_enabled_override="enabled",
                status="completed",
            )
        ],
    )
    state: dict[str, Any] = {
        "connected": True,
        "pkg_state": "uninstalled",
        "override": "default",
        "disconnect_on": "enable",
    }
    commands: list[list[str]] = []
    monkeypatch.setattr(adb, "run_adb_result", _make_a301_fake_adb(state, commands))

    # 1. Step 0 succeeds, step 1 disconnects -> uncertain with checkpoint(total=2, completed=1)
    loaded = recovery.load_recovery_record(rb_file)
    sum1 = recovery.execute_rollback_record("adb", loaded, rb_file)
    assert sum1.failed == 1
    assert sum1.exit_code == recovery.EXIT_ROLLBACK_INCOMPLETE
    assert state["pkg_state"] == "enabled"
    assert state["override"] == "default"

    reloaded = recovery.load_recovery_record(rb_file)
    entry = reloaded.entries[0]
    assert entry.status == "uncertain"
    assert entry.restore_checkpoint == models.RestoreCheckpoint(
        total_steps=2, completed_steps=1, in_progress_step=1
    )

    # 2. Reconnect and retry -> runs ONLY `pm enable` (zero `install-existing`)
    commands.clear()
    state["connected"] = True
    state["disconnect_on"] = None
    sum2 = recovery.execute_rollback_record("adb", reloaded, rb_file)
    assert sum2.restored == 1
    assert sum2.is_complete is True
    assert sum2.exit_code == recovery.EXIT_OK
    assert commands == [["shell", "pm", "enable", "--user", "0", "com.example.sys"]]
    assert state["override"] == "enabled"

    reloaded2 = recovery.load_recovery_record(rb_file)
    assert reloaded2.entries[0].status == "rolled_back"
    assert reloaded2.entries[0].restore_checkpoint is None

    # 3. Repeat successful rollback twice -> zero writes, exit 0 both times
    for _ in range(2):
        commands.clear()
        again = recovery.execute_rollback_record(
            "adb", recovery.load_recovery_record(rb_file), rb_file
        )
        assert commands == []
        assert again.skipped_unapplied == 1
        assert again.is_complete is True
        assert again.exit_code == recovery.EXIT_OK


def test_a301_interrupt_before_and_after_each_checkpoint_reloads_and_resumes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")

    # (a) Interrupt during step 0 before device mutates -> reloads & runs both steps on retry
    rb_a = _write_v2_record(
        tmp_path / "rb_a.json",
        "DEV1",
        [
            models.UninstallUserRollbackEntry(
                package="com.example.a",
                profile="u0",
                previous_state="enabled",
                previous_enabled_override="enabled",
            )
        ],
    )
    state_a: dict[str, Any] = {
        "connected": True,
        "pkg_state": "uninstalled",
        "override": "default",
        "raise_on": "install-existing",
    }
    cmds_a: list[list[str]] = []
    monkeypatch.setattr(adb, "run_adb_result", _make_a301_fake_adb(state_a, cmds_a))
    with pytest.raises(KeyboardInterrupt):
        recovery.execute_rollback_record("adb", recovery.load_recovery_record(rb_a), rb_a)
    rec_a = recovery.load_recovery_record(rb_a)
    assert rec_a.entries[0].restore_checkpoint == models.RestoreCheckpoint(
        total_steps=2, completed_steps=0, in_progress_step=0
    )
    cmds_a.clear()
    state_a["raise_on"] = None
    assert recovery.execute_rollback_record("adb", rec_a, rb_a).restored == 1
    assert [c[2] for c in cmds_a] == ["install-existing", "enable"]

    # (b) Step 0 mutated device right before post-check failed -> retry verifies step 0 & runs ONLY step 1
    rb_b = _write_v2_record(
        tmp_path / "rb_b.json",
        "DEV1",
        [
            models.UninstallUserRollbackEntry(
                package="com.example.b",
                profile="u0",
                previous_state="enabled",
                previous_enabled_override="enabled",
            )
        ],
    )
    state_b: dict[str, Any] = {
        "connected": True,
        "pkg_state": "uninstalled",
        "override": "default",
        "disconnect_on": "install-existing",
        "apply_before_disconnect": True,
    }
    cmds_b: list[list[str]] = []
    monkeypatch.setattr(adb, "run_adb_result", _make_a301_fake_adb(state_b, cmds_b))
    sum_b1 = recovery.execute_rollback_record("adb", recovery.load_recovery_record(rb_b), rb_b)
    assert sum_b1.failed == 1
    rec_b = recovery.load_recovery_record(rb_b)
    assert rec_b.entries[0].restore_checkpoint == models.RestoreCheckpoint(
        total_steps=2, completed_steps=0, in_progress_step=0
    )
    cmds_b.clear()
    state_b["connected"] = True
    state_b["disconnect_on"] = None
    assert recovery.execute_rollback_record("adb", rec_b, rb_b).restored == 1
    assert [c[2] for c in cmds_b] == ["enable"]

    # (c) Verified step-0 checkpoint on previous_state="disabled" -> retry runs ONLY `disable-user`
    rb_c = _write_v2_record(
        tmp_path / "rb_c.json",
        "DEV1",
        [
            models.UninstallUserRollbackEntry(
                package="com.example.c",
                profile="u0",
                previous_state="disabled",
                previous_enabled_override="unknown",
                status="uncertain",
                restore_checkpoint=models.RestoreCheckpoint(
                    total_steps=2, completed_steps=1, in_progress_step=None
                ),
            )
        ],
    )
    state_c: dict[str, Any] = {"connected": True, "pkg_state": "enabled", "override": "default"}
    cmds_c: list[list[str]] = []
    monkeypatch.setattr(adb, "run_adb_result", _make_a301_fake_adb(state_c, cmds_c))
    sum_c = recovery.execute_rollback_record("adb", recovery.load_recovery_record(rb_c), rb_c)
    assert sum_c.restored == 1
    assert [c[2] for c in cmds_c] == ["disable-user"]
    assert state_c["pkg_state"] == "disabled"


def test_a301_unrelated_user_change_or_ambiguous_history_issues_zero_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    # Checkpoint validation rejects inconsistent bounds/statuses
    with pytest.raises(ValidationError, match="completed_steps"):
        models.RestoreCheckpoint(total_steps=2, completed_steps=3)
    with pytest.raises(ValidationError, match="in_progress_step"):
        models.RestoreCheckpoint(total_steps=2, completed_steps=1, in_progress_step=0)
    with pytest.raises(ValidationError, match="restore_checkpoint"):
        models.UninstallUserRollbackEntry(
            package="com.example.x",
            profile="u0",
            status="rolled_back",
            restore_checkpoint=models.RestoreCheckpoint(total_steps=2, completed_steps=1),
        )

    commands: list[list[str]] = []
    state: dict[str, Any] = {"connected": True, "pkg_state": "enabled", "override": "default"}
    monkeypatch.setattr(adb, "run_adb_result", _make_a301_fake_adb(state, commands))

    # 1. No checkpoint + intermediate state -> conflict, zero writes
    rb_no_cp = _write_v2_record(
        tmp_path / "rb_no_cp.json",
        "DEV1",
        [
            models.UninstallUserRollbackEntry(
                package="com.example.x",
                profile="u0",
                previous_state="enabled",
                previous_enabled_override="enabled",
            )
        ],
    )
    s1 = recovery.execute_rollback_record("adb", recovery.load_recovery_record(rb_no_cp), rb_no_cp)
    assert commands == []
    assert s1.skipped_conflict == 1
    assert s1.exit_code == recovery.EXIT_ROLLBACK_INCOMPLETE

    # 2. Checkpointed 1/2 + device changed to disabled during gap -> conflict, zero writes
    state["pkg_state"] = "disabled"
    rb_drift = _write_v2_record(
        tmp_path / "rb_drift.json",
        "DEV1",
        [
            models.UninstallUserRollbackEntry(
                package="com.example.x",
                profile="u0",
                previous_state="enabled",
                previous_enabled_override="enabled",
                status="uncertain",
                restore_checkpoint=models.RestoreCheckpoint(total_steps=2, completed_steps=1),
            )
        ],
    )
    s2 = recovery.execute_rollback_record("adb", recovery.load_recovery_record(rb_drift), rb_drift)
    assert commands == []
    assert s2.skipped_conflict == 1
    assert recovery.load_recovery_record(rb_drift).entries[0].status == "conflict"

    # 3. Ambiguous checkpoint total_steps mismatch -> uncertain, zero writes
    state["pkg_state"] = "enabled"
    rb_amb = _write_v2_record(
        tmp_path / "rb_amb.json",
        "DEV1",
        [
            models.UninstallUserRollbackEntry(
                package="com.example.x",
                profile="u0",
                previous_state="enabled",
                previous_enabled_override="enabled",
                status="uncertain",
                restore_checkpoint=models.RestoreCheckpoint(total_steps=3, completed_steps=1),
            )
        ],
    )
    s3 = recovery.execute_rollback_record("adb", recovery.load_recovery_record(rb_amb), rb_amb)
    assert commands == []
    assert s3.skipped_uncertain == 1
    assert s3.exit_code == recovery.EXIT_ROLLBACK_INCOMPLETE


def test_a303_offline_rollback_preview_distinguishes_all_entry_states_without_adb(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    i18n.set_language("en")
    monkeypatch.setattr(
        adb,
        "run_adb_result",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("ADB must not be called")),
    )
    monkeypatch.setattr(
        cli,
        "find_adb",
        lambda: (_ for _ in ()).throw(AssertionError("find_adb must not be called")),
    )

    mixed_path = _write_v2_record(
        tmp_path / "rollback_mixed.json",
        "DEV1",
        [
            models.DisableUserRollbackEntry(
                package="com.example.completed", profile="u0", status="completed"
            ),
            models.DisableUserRollbackEntry(
                package="com.example.pending", profile="u0", status="pending"
            ),
            models.UninstallUserRollbackEntry(
                package="com.example.checkpointed",
                profile="u0",
                previous_state="enabled",
                previous_enabled_override="enabled",
                status="uncertain",
                error="Restore step 1/2 verified",
                restore_checkpoint=models.RestoreCheckpoint(total_steps=2, completed_steps=1),
            ),
            models.DisableUserRollbackEntry(
                package="com.example.uncertain",
                profile="u0",
                status="uncertain",
                error="device offline",
            ),
            models.DisableUserRollbackEntry(
                package="com.example.conflict",
                profile="u0",
                status="conflict",
                error="user changed",
            ),
            models.DisableUserRollbackEntry(
                package="com.example.failed", profile="u0", status="failed"
            ),
            models.DisableUserRollbackEntry(
                package="com.example.done", profile="u0", status="rolled_back"
            ),
            models.SettingRollbackEntry(
                namespace="global",
                key="wifi_scan_always_enabled",
                previous_present=True,
                previous_value="1",
                intended_value=None,
                intended_value_unavailable=True,
                status="completed",
            ),
        ],
    )
    before_bytes = mixed_path.read_bytes()
    cli.run_rollback(mixed_path, dry_run=True)
    out = capsys.readouterr().out
    assert mixed_path.read_bytes() == before_bytes
    assert not recovery.legacy_v1_backup_path(mixed_path).exists()

    assert "OFFLINE PREVIEW" in out
    assert "CANDIDATE" in out
    assert "adb -s DEV1 shell pm enable --user 0 com.example.completed" in out
    assert "NO WRITE (failed)" in out
    assert "NO WRITE (rolled_back)" in out
    assert "CANNOT AUTO-RESTORE" in out
    assert "wifi_scan_always_enabled" in out
    assert "settings put global wifi_scan_always_enabled" not in out
    assert "NEEDS RECONCILIATION" in out
    assert "CHECKPOINTED (1/2)" in out
    assert "NEEDS LIVE CHECK / REVIEW" in out
    assert "CONFLICT — MANUAL REVIEW" in out
    assert "pm install-existing --user 0 com.example.checkpointed" not in out
    assert "pm enable --user 0 com.example.pending" not in out

    # Legacy v1 file with missing intended setting value also previews safely without touching disk
    legacy_path = tmp_path / "rollback_legacy_v1.json"
    legacy_path.write_text(
        json.dumps(
            {
                "created_at": "2026-12-13T10:00:00+00:00",
                "device_serial": "DEV1",
                "entries": [
                    {
                        "action": "setting_put",
                        "namespace": "global",
                        "key": "ble_scan_always_enabled",
                        "previous_value": "1",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    legacy_bytes = legacy_path.read_bytes()
    cli.run_rollback(legacy_path, dry_run=True)
    legacy_out = capsys.readouterr().out
    assert legacy_path.read_bytes() == legacy_bytes
    assert not recovery.legacy_v1_backup_path(legacy_path).exists()
    assert "CANNOT AUTO-RESTORE" in legacy_out
    assert "settings put global ble_scan_always_enabled" not in legacy_out


def test_read_package_enabled_override_ignores_app_error_intent_action(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dumpsys_out = (
        "Activity Resolver Table:\n"
        "  Non-Data Actions:\n"
        "      android.intent.action.APP_ERROR:\n"
        "        380e713 com.google.android.feedback/.FeedbackActivity\n"
        "Packages:\n"
        "  Package [com.google.android.feedback] (8abb77f):\n"
        "    User 0: ceDataInode=123335 installed=true hidden=false enabled=0\n"
    )
    monkeypatch.setattr(
        adb,
        "run_adb_result",
        lambda *_a, **_kw: adb.AdbCommandResult(returncode=0, stdout=dumpsys_out, stderr=""),
    )
    res = adb.read_package_enabled_override("adb", "DEV1", "0", "com.google.android.feedback")
    assert res.status == "value"
    assert res.value == "default"
    assert adb._looks_like_adb_error("android.intent.action.APP_ERROR:") is False
    assert adb._looks_like_adb_error("adb: error: device offline") is True
    assert adb._looks_like_adb_error("Error: Unknown service") is True


def test_recovery_concurrent_attempts_preserve_valid_journal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _write_v2_record(
        tmp_path / "rollback_concurrent.json",
        "DEV1",
        [
            models.SettingRollbackEntry(
                namespace="global",
                key="wifi_scan_always_enabled",
                previous_present=True,
                previous_value="1",
                intended_value="0",
                status="completed",
            )
        ],
    )
    lock = threading.Lock()
    state = {"value": "0"}

    def _fake_adb(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        if args == ["devices"]:
            return adb.AdbCommandResult(
                returncode=0, stdout="List of devices attached\nDEV1\tdevice\n", stderr=""
            )
        if args[:3] == ["shell", "settings", "get"]:
            with lock:
                return adb.AdbCommandResult(returncode=0, stdout=f"{state['value']}\n", stderr="")
        if args[:3] == ["shell", "settings", "put"]:
            with lock:
                state["value"] = args[5]
            return adb.AdbCommandResult(returncode=0, stdout="", stderr="")
        return adb.AdbCommandResult(returncode=1, stdout="", stderr="unexpected")

    monkeypatch.setattr(adb, "run_adb_result", _fake_adb)

    def _run_once() -> recovery.RollbackSummary | None:
        rec = recovery.load_recovery_record(path)
        try:
            return recovery.execute_rollback_record("adb", rec, path)
        except (PermissionError, recovery.RecoveryConcurrencyError):
            # Concurrent access is rejected via exclusive lock, stale-revision check, or WinError 5.
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_run_once)
        f2 = pool.submit(_run_once)
        results = [r for r in (f1.result(), f2.result()) if r is not None]

    assert results
    assert all(r.is_complete for r in results)
    reloaded = recovery.load_recovery_record(path)
    final_summary = recovery.execute_rollback_record("adb", reloaded, path)
    assert final_summary.is_complete
    assert state["value"] == "1"
    assert recovery.load_recovery_record(path).entries[0].status == "rolled_back"


def test_recovery_storage_exhaustion_preserves_original_journal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _write_v2_record(
        tmp_path / "rollback_enospc.json",
        "DEV1",
        [
            models.SettingRollbackEntry(
                namespace="global",
                key="wifi_scan_always_enabled",
                previous_present=True,
                previous_value="1",
                intended_value="0",
                status="completed",
            )
        ],
    )
    original_bytes = path.read_bytes()

    def _fake_adb(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        if args == ["devices"]:
            return adb.AdbCommandResult(
                returncode=0, stdout="List of devices attached\nDEV1\tdevice\n", stderr=""
            )
        if args[:3] == ["shell", "settings", "get"]:
            return adb.AdbCommandResult(returncode=0, stdout="0\n", stderr="")
        if args[:3] == ["shell", "settings", "put"]:
            return adb.AdbCommandResult(returncode=0, stdout="", stderr="")
        return adb.AdbCommandResult(returncode=1, stdout="", stderr="unexpected")

    monkeypatch.setattr(adb, "run_adb_result", _fake_adb)
    monkeypatch.setattr(
        os,
        "replace",
        lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno.ENOSPC, "No space left on device")),
    )

    rec = recovery.load_recovery_record(path)
    with pytest.raises(OSError, match="No space left on device"):
        recovery.execute_rollback_record("adb", rec, path)

    assert path.read_bytes() == original_bytes
    assert recovery.load_recovery_record(path).entries[0].status == "completed"


def test_recovery_randomized_journal_transitions_never_corrupt_or_regress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rng = random.Random(20261215)
    statuses: tuple[
        Literal["completed", "pending", "uncertain", "rolled_back", "failed", "conflict"], ...
    ] = (
        "completed",
        "pending",
        "uncertain",
        "rolled_back",
        "failed",
        "conflict",
    )
    live_modes = ("previous", "intended", "third", "unknown")

    for idx in range(30):
        init_status = rng.choice(statuses)
        live_mode = rng.choice(live_modes)
        write_ok = rng.choice((True, False))
        path = _write_v2_record(
            tmp_path / f"rollback_rand_{idx}.json",
            "DEV1",
            [
                models.SettingRollbackEntry(
                    namespace="global",
                    key="wifi_scan_always_enabled",
                    previous_present=True,
                    previous_value="1",
                    intended_value="0",
                    status=init_status,
                )
            ],
        )
        live_val = {"previous": "1", "intended": "0", "third": "2", "unknown": ""}[live_mode]
        writes: list[str] = []

        def _fake_adb(
            _adb: str,
            args: list[str],
            serial: str | None = None,
            timeout: float = 10.0,
            *,
            _live_mode: str = live_mode,
            _live_val: str = live_val,
            _write_ok: bool = write_ok,
            _writes: list[str] = writes,
        ) -> adb.AdbCommandResult:
            if args == ["devices"]:
                return adb.AdbCommandResult(
                    returncode=0, stdout="List of devices attached\nDEV1\tdevice\n", stderr=""
                )
            if args[:3] == ["shell", "settings", "get"]:
                if _live_mode == "unknown":
                    return adb.AdbCommandResult(returncode=1, stdout="", stderr="Error: failed")
                return adb.AdbCommandResult(returncode=0, stdout=f"{_live_val}\n", stderr="")
            if args[:3] == ["shell", "settings", "put"]:
                _writes.append(args[5])
                return adb.AdbCommandResult(
                    returncode=0 if _write_ok else 1, stdout="", stderr="" if _write_ok else "fail"
                )
            return adb.AdbCommandResult(returncode=1, stdout="", stderr="unexpected")

        monkeypatch.setattr(adb, "run_adb_result", _fake_adb)
        rec = recovery.load_recovery_record(path)
        summary = recovery.execute_rollback_record("adb", rec, path)
        reloaded = recovery.load_recovery_record(path)
        final_status = reloaded.entries[0].status

        assert final_status in statuses
        if init_status in ("rolled_back", "failed"):
            assert writes == []
            assert final_status == init_status
        if live_mode == "third" and init_status in ("completed", "conflict", "uncertain"):
            assert writes == []
        if final_status in ("conflict", "uncertain"):
            assert not summary.is_complete


def test_a02_stale_rollback_rejected_without_discarding_newer_entries_and_cli_reconfirms(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    i18n.set_language("en")
    entry1 = models.SettingRollbackEntry(
        namespace="global",
        key="wifi_scan_always_enabled",
        previous_present=True,
        previous_value="1",
        intended_value="0",
        status="completed",
    )
    entry2 = models.SettingRollbackEntry(
        namespace="global",
        key="ble_scan_always_enabled",
        previous_present=True,
        previous_value="1",
        intended_value="0",
        status="completed",
    )
    rb_path = _write_v2_record(tmp_path / "rollback_20261215_010000_tx1.json", "DEV1", [entry1])

    # Reader 1 loads the 1-entry journal before Writer 2 appends entry2
    stale_record = recovery.load_recovery_record(rb_path)

    writer2_record = recovery.load_recovery_record(rb_path)
    writer2_record.entries.append(entry2)
    recovery.save_record_atomic(rb_path, writer2_record)

    # Device already has entry1 reverted (1) and entry2 still applied (0)
    settings_state = {"wifi_scan_always_enabled": "1", "ble_scan_always_enabled": "0"}
    writes: list[list[str]] = []

    def fake_adb(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        if args == ["devices"]:
            return adb.AdbCommandResult(0, "List of devices attached\nDEV1\tdevice\n", "")
        if args[:3] == ["shell", "settings", "get"]:
            return adb.AdbCommandResult(0, f"{settings_state[args[4]]}\n", "")
        if args[:3] == ["shell", "settings", "put"]:
            writes.append(args)
            settings_state[args[4]] = args[5]
            return adb.AdbCommandResult(0, "", "")
        return adb.AdbCommandResult(0, "", "")

    monkeypatch.setattr(adb, "run_adb_result", fake_adb)

    # Stale rollback fails closed before touching ADB or overwriting entry2
    with pytest.raises(recovery.StaleRecoveryRecordError) as stale_exc:
        recovery.execute_rollback_record("adb", stale_record, rb_path)
    assert stale_exc.value.current_record is not None
    assert stale_exc.value.current_digest == recovery.compute_recovery_file_digest(rb_path)
    assert len(stale_exc.value.current_record.entries) == 2
    assert writes == []
    assert len(recovery.load_recovery_record(rb_path).entries) == 2

    # Exclusive journal lock rejects concurrent lock holder
    with (
        recovery.recovery_journal_lock(rb_path),
        pytest.raises(recovery.RecoveryLockError),
    ):
        recovery.execute_rollback_record("adb", writer2_record, rb_path)

    # CLI run_rollback re-prompts when journal changed between confirmation and execution
    monkeypatch.setattr(cli, "find_adb", lambda: "adb")
    rb_cli = _write_v2_record(tmp_path / "rollback_20261215_010001_tx2.json", "DEV1", [entry1])
    confirm_counts: list[str] = []
    confirm_answers = iter([True, True])

    def fake_confirm(prompt: str, default: bool = False) -> object:
        confirm_counts.append(prompt)
        if len(confirm_counts) == 1:
            latest = recovery.load_recovery_record(rb_cli)
            latest.entries.append(entry2.model_copy(update={"entry_id": "e2"}))
            recovery.save_record_atomic(rb_cli, latest)
        return type("_Ask", (), {"ask": lambda _s: next(confirm_answers)})()

    monkeypatch.setattr(questionary, "confirm", fake_confirm)
    settings_state = {"wifi_scan_always_enabled": "1", "ble_scan_always_enabled": "0"}
    cli.run_rollback(rb_cli, dry_run=False)
    out = capsys.readouterr().out
    assert len(confirm_counts) == 2
    assert "changed" in out.lower()
    final_rec = recovery.load_recovery_record(rb_cli)
    assert len(final_rec.entries) == 2
    assert all(e.status == "rolled_back" for e in final_rec.entries)
    assert settings_state["ble_scan_always_enabled"] == "1"
