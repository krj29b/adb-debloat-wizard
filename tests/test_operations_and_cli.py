from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
import questionary

from adb_debloat_wizard import adb, cli, i18n, models, operations, presentation, recovery


def _always_confirm(monkeypatch: pytest.MonkeyPatch, value: bool = True) -> None:
    monkeypatch.setattr(
        questionary,
        "confirm",
        lambda *_a, **_k: type("_Ask", (), {"ask": lambda _s: value})(),
    )


def _forbid_prompts(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(*_a: object, **_k: object) -> object:
        raise AssertionError("Prompt was unexpectedly invoked in operations workflow")

    monkeypatch.setattr(questionary, "confirm", _boom)
    monkeypatch.setattr(questionary, "checkbox", _boom)
    monkeypatch.setattr(questionary, "select", _boom)


def _make_r04_fake_adb(
    overrides: dict[str, str],
    unsupported_pkg: str,
    unsupported_state: dict[str, bool],
) -> Callable[..., adb.AdbCommandResult]:
    def fake_run_adb_result(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        if args == ["devices"]:
            return adb.AdbCommandResult(0, "List of devices attached\nDEV_A\tdevice\n", "")
        if args[:3] == ["shell", "dumpsys", "package"]:
            pkg = args[3]
            if pkg == unsupported_pkg:
                return adb.AdbCommandResult(1, "", "Permission denial")
            return adb.AdbCommandResult(
                0,
                (
                    f"Package [{pkg}] (123):\n"
                    f"  User 0: installed=true enabled={overrides['0']}\n"
                    f"  User 10: installed=true enabled={overrides['10']}\n"
                ),
                "",
            )
        if args[:4] == ["shell", "pm", "list", "packages"]:
            flag, uid, pkg = args[4], args[6], args[7]
            is_en = (
                unsupported_state["enabled"]
                if pkg == unsupported_pkg
                else overrides[uid] in ("0", "1")
            )
            if (flag == "-e" and is_en) or (flag == "-d" and not is_en):
                return adb.AdbCommandResult(0, f"package:{pkg}\n", "")
            return adb.AdbCommandResult(0, "", "")
        return _handle_r04_write(args, overrides, unsupported_pkg, unsupported_state)

    return fake_run_adb_result


def _handle_r04_write(
    args: list[str],
    overrides: dict[str, str],
    unsupported_pkg: str,
    unsupported_state: dict[str, bool],
) -> adb.AdbCommandResult:
    if args[:3] == ["shell", "pm", "disable-user"]:
        uid, pkg = args[4], args[5]
        if pkg == unsupported_pkg:
            unsupported_state["enabled"] = False
        else:
            overrides[uid] = "3"
        return adb.AdbCommandResult(0, "disabled\n", "")
    if args[:3] == ["shell", "pm", "default-state"]:
        overrides[args[4]] = "0"
        return adb.AdbCommandResult(0, "default-state\n", "")
    if args[:3] == ["shell", "pm", "enable"]:
        uid, pkg = args[4], args[5]
        if pkg == unsupported_pkg:
            unsupported_state["enabled"] = True
        else:
            overrides[uid] = "1"
        return adb.AdbCommandResult(0, "enabled\n", "")
    return adb.AdbCommandResult(0, "", "")


def test_r04_end_to_end_profile_override_capture_and_restoration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    i18n.set_language("en")
    _forbid_prompts(monkeypatch)

    overrides: dict[str, str] = {"0": "0", "10": "1"}
    unsupported_pkg = "com.example.unsupported"
    supported_pkg = "com.example.bloat"
    unsupported_state = {"enabled": True}

    monkeypatch.setattr(
        adb,
        "run_adb_result",
        _make_r04_fake_adb(overrides, unsupported_pkg, unsupported_state),
    )

    items = [
        models.SafePackageFinding(
            package=supported_pkg, profile="u0", reason="Default enabled", risk="low"
        ),
        models.SafePackageFinding(
            package=supported_pkg, profile="u10", reason="Explicitly enabled", risk="low"
        ),
        models.SafePackageFinding(
            package=unsupported_pkg, profile="u0", reason="Unsupported dumpsys", risk="low"
        ),
    ]
    res = operations.apply_disable_packages("adb", "DEV_A", items, tmp_path / "rec")
    assert res.recovery_path is not None
    assert [r.previous_enabled_override for r in res.results] == ["default", "enabled", "unknown"]
    assert overrides == {"0": "3", "10": "3"}
    assert unsupported_state["enabled"] is False

    presentation.print_disable_results(res)
    out = capsys.readouterr().out
    assert "effective availability only" in out

    record = recovery.load_recovery_record(res.recovery_path)
    summary = recovery.execute_rollback_record("adb", record, res.recovery_path)
    assert summary.is_complete is True
    assert summary.restored == 3
    assert overrides == {"0": "0", "10": "1"}
    assert unsupported_state["enabled"] is True
    assert any("effective availability only" in o.detail for o in summary.outcomes)


def _make_r05_fake_adb(
    connected: list[str],
    settings_state: dict[str, str],
    fail_key: dict[str, str | None],
) -> Callable[..., adb.AdbCommandResult]:
    def fake_run_adb_result(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        if args == ["devices"]:
            body = "\n".join(f"{s}\tdevice" for s in connected)
            return adb.AdbCommandResult(0, f"List of devices attached\n{body}\n", "")
        if args[:3] == ["shell", "settings", "get"]:
            key = args[4]
            if key == "unreadable":
                return adb.AdbCommandResult(1, "", "SecurityException")
            return adb.AdbCommandResult(0, f"{settings_state[key]}\n", "")
        if args[:3] == ["shell", "settings", "put"]:
            key, val = args[4], args[5]
            if key == fail_key["key"]:
                return adb.AdbCommandResult(1, "", "write failed")
            settings_state[key] = val
            return adb.AdbCommandResult(0, "", "")
        return adb.AdbCommandResult(0, "", "")

    return fake_run_adb_result


def _write_setting_rollback(tmp_path: Path, name: str, key: str) -> Path:
    p = tmp_path / name
    rec = models.RollbackRecord(
        created_at="2026-12-13T10:00:00+00:00",
        device_serial="DEV1",
        entries=[
            models.SettingRollbackEntry(
                namespace="global",
                key=key,
                previous_present=True,
                previous_value="1",
                intended_value="0",
            )
        ],
    )
    recovery.save_record_atomic(p, rec)
    return p


def test_r05_cli_rollback_exit_codes_and_localized_summaries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    i18n.set_language("en")
    _always_confirm(monkeypatch, True)
    monkeypatch.setattr(cli, "find_adb", lambda: "adb")

    connected = ["DEV1"]
    settings_state: dict[str, str] = {"wifi": "0", "ble": "0", "crash": "2"}
    fail_key: dict[str, str | None] = {"key": None}
    monkeypatch.setattr(
        adb, "run_adb_result", _make_r05_fake_adb(connected, settings_state, fail_key)
    )

    # (a) Full success -> exits cleanly (0) + (f) repeated rollback -> exits cleanly (0)
    full_ok = _write_setting_rollback(tmp_path, "rb_ok.json", "wifi")
    cli.run_rollback(full_ok, dry_run=False)
    assert "restored=1" in capsys.readouterr().out
    cli.run_rollback(full_ok, dry_run=False)
    assert "skipped_unapplied=1" in capsys.readouterr().out

    # (b) Partial failure -> exit code 2
    fail_key["key"] = "ble"
    partial_fail = _write_setting_rollback(tmp_path, "rb_fail.json", "ble")
    with pytest.raises(SystemExit) as exc_fail:
        cli.run_rollback(partial_fail, dry_run=False)
    assert exc_fail.value.code == recovery.EXIT_ROLLBACK_INCOMPLETE
    assert "failed=1" in capsys.readouterr().out
    fail_key["key"] = None

    # (c) Uncertain entry -> exit code 2
    uncertain_file = _write_setting_rollback(tmp_path, "rb_uncertain.json", "unreadable")
    with pytest.raises(SystemExit) as exc_unc:
        cli.run_rollback(uncertain_file, dry_run=False)
    assert exc_unc.value.code == recovery.EXIT_ROLLBACK_INCOMPLETE
    assert "uncertain=1" in capsys.readouterr().out

    # (d) Conflicting entry -> exit code 2 (also check Polish localization)
    i18n.set_language("pl")
    conflict_file = _write_setting_rollback(tmp_path, "rb_conflict.json", "crash")
    with pytest.raises(SystemExit) as exc_conf:
        cli.run_rollback(conflict_file, dry_run=False)
    assert exc_conf.value.code == recovery.EXIT_ROLLBACK_INCOMPLETE
    assert "konflikty=1" in capsys.readouterr().out

    # (e) Device mismatch -> exit code 1
    connected[:] = ["OTHER_DEV"]
    with pytest.raises(SystemExit) as exc_dev:
        cli.run_rollback(full_ok, dry_run=False)
    assert exc_dev.value.code == recovery.EXIT_ERROR


def _make_r06_fake_adb(
    pkg_state: dict[str, str],
    appops_state: dict[str, str],
    bucket_state: dict[str, str],
    settings_state: dict[str, str],
) -> Callable[..., adb.AdbCommandResult]:
    def fake_run_adb_result(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        if args == ["devices"]:
            return adb.AdbCommandResult(0, "List of devices attached\nDEV1\tdevice\n", "")
        if args[:4] == ["shell", "pm", "list", "packages"]:
            return _r06_list_packages(args, pkg_state)
        if args[:3] == ["shell", "pm", "disable-user"]:
            return adb.AdbCommandResult(1, "", "Failure [not allowed]")
        if args[:4] == ["shell", "pm", "uninstall", "-k"]:
            pkg_state[args[6]] = "uninstalled"
            return adb.AdbCommandResult(0, "Success\n", "")
        return _r06_restrict_or_setting(args, appops_state, bucket_state, settings_state)

    return fake_run_adb_result


def _r06_list_packages(args: list[str], pkg_state: dict[str, str]) -> adb.AdbCommandResult:
    flag, pkg = args[4], args[7]
    if flag == "-s":
        return adb.AdbCommandResult(0, f"package:{pkg}\n", "")
    st = pkg_state.get(pkg, "absent")
    if (flag == "-e" and st == "enabled") or (flag == "-u" and st == "uninstalled"):
        return adb.AdbCommandResult(0, f"package:{pkg}\n", "")
    return adb.AdbCommandResult(0, "", "")


def _r06_restrict_or_setting(
    args: list[str],
    appops_state: dict[str, str],
    bucket_state: dict[str, str],
    settings_state: dict[str, str],
) -> adb.AdbCommandResult:
    if args[:4] == ["shell", "cmd", "appops", "get"]:
        op = args[-1]
        return adb.AdbCommandResult(0, f"{op}: {appops_state[op]}\n", "")
    if args[:4] == ["shell", "cmd", "appops", "set"]:
        appops_state[args[-2]] = args[-1]
        return adb.AdbCommandResult(0, "", "")
    if args[:3] == ["shell", "am", "get-standby-bucket"]:
        return adb.AdbCommandResult(0, f"{bucket_state[args[-1]]}\n", "")
    if args[:3] == ["shell", "am", "set-standby-bucket"]:
        bucket_state[args[-2]] = args[-1]
        return adb.AdbCommandResult(0, "", "")
    if args[:3] == ["shell", "settings", "get"]:
        return adb.AdbCommandResult(0, f"{settings_state[args[-1]]}\n", "")
    if args[:3] == ["shell", "settings", "put"]:
        settings_state[args[4]] = args[5]
        return adb.AdbCommandResult(0, "", "")
    return adb.AdbCommandResult(0, "", "")


def test_r06_operations_workflows_execute_without_terminal_prompts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _forbid_prompts(monkeypatch)
    pkg_state: dict[str, str] = {"com.example.sys": "enabled", "com.example.chat": "enabled"}
    appops_state: dict[str, str] = dict.fromkeys(adb.APPOPS_RESTRICT_OPS, "allow")
    bucket_state = {"com.example.chat": "active"}
    settings_state = {"wifi_scan_always_enabled": "1"}

    monkeypatch.setattr(
        adb,
        "run_adb_result",
        _make_r06_fake_adb(pkg_state, appops_state, bucket_state, settings_state),
    )

    # 1. Disable fails -> filter reversible system package -> uninstall fallback succeeds
    sys_item = models.SafePackageFinding(
        package="com.example.sys", profile="u0", reason="System bloat", risk="low"
    )
    dis_res = operations.apply_disable_packages("adb", "DEV1", [sys_item], tmp_path / "rec1")
    assert len(dis_res.failed_items) == 1
    reversible, skipped = operations.filter_reversible_uninstalls(
        "adb", "DEV1", dis_res.failed_items
    )
    assert len(reversible) == 1
    assert skipped == []
    uninst_res = operations.apply_uninstall_fallback("adb", "DEV1", reversible, dis_res.journal)
    assert uninst_res.results[0].status == "uninstalled"

    # 2. Restrict packages workflow
    chat_item = models.PackageFinding(
        package="com.example.chat", profile="u0", reason="Background app", risk="medium"
    )
    rest_res = operations.apply_restrict_packages("adb", "DEV1", [chat_item], tmp_path / "rec2")
    assert len(rest_res.entries) == len(adb.APPOPS_RESTRICT_OPS) + 1
    assert all(e.status == "completed" for e in rest_res.entries)

    # 3. Hardening options workflow
    hard_res = operations.apply_hardening_options(
        "adb", "DEV1", adb.HARDENING_OPTIONS[:1], tmp_path / "rec3"
    )
    assert len(hard_res.entries) == 1
    assert hard_res.entries[0].status == "completed"
    assert settings_state["wifi_scan_always_enabled"] == "0"
