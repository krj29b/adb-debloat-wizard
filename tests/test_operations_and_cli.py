from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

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


def _make_a302_fake_adb(
    devices: list[str],
    packages: dict[str, dict[str, Any]],
    writes: list[list[str]],
    on_uninstall: Callable[[str], None] | None = None,
) -> Callable[..., adb.AdbCommandResult]:
    def fake_run_adb_result(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        if args == ["devices"]:
            body = "\n".join(f"{s}\tdevice" for s in devices)
            return adb.AdbCommandResult(0, f"List of devices attached\n{body}\n", "")
        if args[:4] == ["shell", "pm", "list", "packages"]:
            return _a302_list_packages(args, packages)
        if args[:3] == ["shell", "dumpsys", "package"]:
            return _a302_dumpsys(args[3], packages)
        if args[:4] == ["shell", "pm", "uninstall", "-k"]:
            pkg = args[6]
            writes.append(args)
            packages[pkg]["state"] = "uninstalled"
            if on_uninstall is not None:
                on_uninstall(pkg)
            return adb.AdbCommandResult(0, "Success\n", "")
        return adb.AdbCommandResult(0, "", "")

    return fake_run_adb_result


def _a302_list_packages(
    args: list[str], packages: dict[str, dict[str, Any]]
) -> adb.AdbCommandResult:
    flag, pkg = args[4], args[7]
    info = packages.get(pkg, {})
    if flag == "-s":
        return (
            adb.AdbCommandResult(0, f"package:{pkg}\n", "")
            if info.get("system")
            else adb.AdbCommandResult(0, "", "")
        )
    if info.get("state_unknown"):
        return adb.AdbCommandResult(1, "", "error: unreadable")
    st = info.get("state", "absent")
    if (
        (flag == "-e" and st == "enabled")
        or (flag == "-d" and st == "disabled")
        or (flag == "-u" and st == "uninstalled")
    ):
        return adb.AdbCommandResult(0, f"package:{pkg}\n", "")
    return adb.AdbCommandResult(0, "", "")


def _a302_dumpsys(pkg: str, packages: dict[str, dict[str, Any]]) -> adb.AdbCommandResult:
    info = packages.get(pkg, {})
    if info.get("override_unknown"):
        return adb.AdbCommandResult(1, "", "Permission denial")
    ov = info.get("override", "default")
    code = {"default": "0", "enabled": "1", "disabled": "3"}.get(ov, "0")
    installed = "false" if info.get("state") == "absent" else "true"
    return adb.AdbCommandResult(
        0, f"Package [{pkg}] (1):\n  User 0: installed={installed} enabled={code}\n", ""
    )


def test_a302_uninstall_fallback_rechecks_live_state_and_skips_stale_snapshots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    _forbid_prompts(monkeypatch)
    item = models.SafePackageFinding(
        package="com.example.sys", profile="u0", reason="System bloat", risk="low"
    )
    crit_item = models.SafePackageFinding(
        package="com.android.systemui", profile="u0", reason="Critical", risk="low"
    )

    devices = ["DEV1"]
    packages: dict[str, dict[str, Any]] = {
        item.package: {"system": True, "state": "enabled", "override": "default"},
        crit_item.package: {"system": True, "state": "enabled", "override": "default"},
    }
    writes: list[list[str]] = []
    monkeypatch.setattr(adb, "run_adb_result", _make_a302_fake_adb(devices, packages, writes))

    # 1. Disabled during confirmation -> zero writes
    journal = recovery.RecoveryJournal(tmp_path / "j1", "DEV1")
    packages[item.package]["state"] = "disabled"
    res_dis = operations.apply_uninstall_fallback("adb", "DEV1", [(item, "default")], journal)
    assert writes == []
    assert res_dis.results[0].status == "skipped_state"
    assert "disabled" in res_dis.results[0].detail

    # 2. Missing / absent -> zero writes
    packages[item.package]["state"] = "absent"
    res_abs = operations.apply_uninstall_fallback("adb", "DEV1", [(item, "default")], journal)
    assert writes == []
    assert res_abs.results[0].status == "skipped_state"

    # 3. Newly ineligible (non-system or critical) -> zero writes
    packages[item.package] = {"system": False, "state": "enabled", "override": "default"}
    res_nonsys = operations.apply_uninstall_fallback("adb", "DEV1", [(item, "default")], journal)
    res_crit = operations.apply_uninstall_fallback("adb", "DEV1", [(crit_item, "default")], journal)
    assert writes == []
    assert res_nonsys.results[0].status == "irreversible"
    assert res_crit.results[0].status == "irreversible"

    # 4. Changed override -> zero writes
    packages[item.package] = {"system": True, "state": "enabled", "override": "enabled"}
    res_ov = operations.apply_uninstall_fallback("adb", "DEV1", [(item, "default")], journal)
    assert writes == []
    assert res_ov.results[0].status == "skipped_state"
    assert "override changed" in res_ov.results[0].detail

    # 5. Unreadable state or unreadable override -> zero writes
    packages[item.package] = {
        "system": True,
        "state": "enabled",
        "override": "default",
        "state_unknown": True,
    }
    res_unk_st = operations.apply_uninstall_fallback("adb", "DEV1", [(item, "default")], journal)
    packages[item.package] = {
        "system": True,
        "state": "enabled",
        "override": "default",
        "override_unknown": True,
    }
    res_unk_ov = operations.apply_uninstall_fallback("adb", "DEV1", [(item, "default")], journal)
    assert writes == []
    assert res_unk_st.results[0].status == "skipped_state"
    assert res_unk_ov.results[0].status == "skipped_state"

    # 6. Disconnected device -> zero writes
    packages[item.package] = {"system": True, "state": "enabled", "override": "default"}
    devices[:] = []
    res_disc = operations.apply_uninstall_fallback("adb", "DEV1", [(item, "default")], journal)
    assert writes == []
    assert res_disc.results[0].status == "skipped_state"

    # 7. Unchanged eligible package -> proceeds once with freshly verified state
    devices[:] = ["DEV1"]
    res_ok = operations.apply_uninstall_fallback("adb", "DEV1", [(item, "default")], journal)
    assert len(writes) == 1
    assert res_ok.results[0].status == "uninstalled"
    assert res_ok.results[0].previous_enabled_override == "default"
    assert isinstance(res_ok.results[0].entry, models.UninstallUserRollbackEntry)
    assert res_ok.results[0].entry.previous_state == "enabled"
    assert res_ok.results[0].entry.previous_enabled_override == "default"


def test_a302_uninstall_fallback_batch_rechecks_each_item_independently(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    i18n.set_language("en")
    _forbid_prompts(monkeypatch)
    item1 = models.SafePackageFinding(
        package="com.example.first", profile="u0", reason="First", risk="low"
    )
    item2 = models.SafePackageFinding(
        package="com.example.second", profile="u0", reason="Second", risk="low"
    )

    devices = ["DEV1"]
    packages: dict[str, dict[str, Any]] = {
        item1.package: {"system": True, "state": "enabled", "override": "default"},
        item2.package: {"system": True, "state": "enabled", "override": "enabled"},
    }
    writes: list[list[str]] = []

    def mutate_second_after_first(pkg: str) -> None:
        if pkg == item1.package:
            packages[item2.package]["state"] = "disabled"

    monkeypatch.setattr(
        adb,
        "run_adb_result",
        _make_a302_fake_adb(devices, packages, writes, on_uninstall=mutate_second_after_first),
    )

    journal = recovery.RecoveryJournal(tmp_path / "batch", "DEV1")
    res = operations.apply_uninstall_fallback(
        "adb",
        "DEV1",
        [(item1, "default"), (item2, "enabled")],
        journal,
    )
    assert [r.status for r in res.results] == ["uninstalled", "skipped_state"]
    assert len(writes) == 1
    assert writes[0][-1] == item1.package

    presentation.print_uninstall_results(res.results)
    out = capsys.readouterr().out
    assert "SKIPPED fallback" in out
    assert "com.example.second" in out


def test_a05_critical_packages_excluded_from_restriction_plan_and_operations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    i18n.set_language("en")
    _forbid_prompts(monkeypatch)

    audit_dir = tmp_path / "dump"
    audit_dir.mkdir(parents=True)
    (audit_dir / "users_ids.txt").write_text("0\n", encoding="utf-8")
    (audit_dir / "packages_u0_enabled.txt").write_text(
        "package:com.android.systemui\npackage:com.example.social\n",
        encoding="utf-8",
    )
    (audit_dir / "packages_u0_disabled.txt").write_text("", encoding="utf-8")
    (audit_dir / "packages_u0_all_uninstalled.txt").write_text(
        "package:com.android.systemui\npackage:com.example.social\n",
        encoding="utf-8",
    )

    critical_item = models.PackageFinding(
        package="com.android.systemui",
        profile="u0",
        reason="Should never be restricted",
        risk="high",
    )
    social_item = models.PackageFinding(
        package="com.example.social",
        profile="u0",
        reason="Background tracker",
        risk="medium",
    )
    report = models.AuditReport(
        safe_to_disable=[],
        move_to_shelter=[critical_item, social_item],
        manual_review=[],
    )

    from adb_debloat_wizard import planner

    plan = planner.build_action_plan(report, audit_dir)
    assert [i.package for i in plan.eligible_restrict] == ["com.example.social"]
    assert [(i.package, reason) for i, reason in plan.skipped_restrict] == [
        ("com.android.systemui", "critical_package")
    ]

    # Direct operation calls must also refuse critical packages with zero ADB writes
    writes: list[list[str]] = []

    def fake_run_adb_result(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        if args == ["devices"]:
            return adb.AdbCommandResult(0, "List of devices attached\nDEV1\tdevice\n", "")
        writes.append(args)
        return adb.AdbCommandResult(0, "", "")

    monkeypatch.setattr(adb, "run_adb_result", fake_run_adb_result)

    restrict_res = operations.apply_restrict_packages(
        "adb", "DEV1", [critical_item], tmp_path / "rec_restrict"
    )
    assert writes == []
    assert restrict_res.recovery_path is None
    assert [(r.item.package, r.status, r.detail) for r in restrict_res.results] == [
        ("com.android.systemui", "skipped_policy", "critical_package")
    ]
    presentation.print_restrict_results(restrict_res)
    assert "critical_package" in capsys.readouterr().out

    disable_res = operations.apply_disable_packages(
        "adb",
        "DEV1",
        [
            models.SafePackageFinding(
                package="com.android.systemui",
                profile="u0",
                reason="Critical component",
                risk="low",
            )
        ],
        tmp_path / "rec_disable",
    )
    assert writes == []
    assert disable_res.recovery_path is None
    assert [(r.item.package, r.status, r.detail) for r in disable_res.results] == [
        ("com.android.systemui", "skipped_policy", "critical_package")
    ]
    presentation.print_disable_results(disable_res)
    assert "critical_package" in capsys.readouterr().out


def test_a04_private_dns_preflight_blocks_partial_unknown_and_reports_step2_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    i18n.set_language("en")
    _forbid_prompts(monkeypatch)
    private_dns_opt = next(opt for opt in adb.HARDENING_OPTIONS if opt.id == "private_dns_quad9")

    # 1. Preflight with readable mode and unreadable specifier -> zero writes, no recovery file
    writes: list[list[str]] = []
    settings_state: dict[str, str | None] = {
        "private_dns_mode": "opportunistic",
        "private_dns_specifier": None,  # unreadable
    }
    fail_put: set[str] = set()

    def fake_adb(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        if args == ["devices"]:
            return adb.AdbCommandResult(0, "List of devices attached\nDEV1\tdevice\n", "")
        if args[:3] == ["shell", "settings", "get"]:
            key = args[4]
            val = settings_state[key]
            if val is None:
                return adb.AdbCommandResult(1, "", "SecurityException: unreadable")
            return adb.AdbCommandResult(0, f"{val}\n", "")
        if args[:3] == ["shell", "settings", "put"]:
            key, new_val = args[4], args[5]
            writes.append(args)
            if key in fail_put:
                return adb.AdbCommandResult(1, "", "write failed")
            settings_state[key] = new_val
            return adb.AdbCommandResult(0, "", "")
        if args[:3] == ["shell", "settings", "delete"]:
            writes.append(args)
            settings_state[args[4]] = "null"
            return adb.AdbCommandResult(0, "", "")
        return adb.AdbCommandResult(0, "", "")

    monkeypatch.setattr(adb, "run_adb_result", fake_adb)

    res_preflight = operations.apply_hardening_options(
        "adb", "DEV1", [private_dns_opt], tmp_path / "rec_preflight"
    )
    assert writes == []
    assert res_preflight.recovery_path is None
    assert [r.status for r in res_preflight.results] == ["skipped_unknown", "skipped_unknown"]
    assert "private_dns_specifier" in res_preflight.results[0].detail

    # 2. Second-step failure: mode succeeds, specifier fails -> grouped durable recovery + warning
    settings_state["private_dns_mode"] = "opportunistic"
    settings_state["private_dns_specifier"] = "null"
    fail_put.add("private_dns_specifier")

    res_partial = operations.apply_hardening_options(
        "adb", "DEV1", [private_dns_opt], tmp_path / "rec_partial"
    )
    assert res_partial.recovery_path is not None
    assert res_partial.partial_options == ["private_dns_quad9"]
    assert [r.status for r in res_partial.results] == ["set", "failed"]
    presentation.print_hardening_results(res_partial)
    out = capsys.readouterr().out
    assert "private_dns_quad9" in out

    rec = recovery.load_recovery_record(res_partial.recovery_path)
    assert len(rec.entries) == 2
    assert isinstance(rec.entries[0], models.SettingRollbackEntry)
    assert isinstance(rec.entries[1], models.SettingRollbackEntry)
    assert rec.entries[0].group_id is not None
    assert rec.entries[0].group_id == rec.entries[1].group_id
    assert rec.entries[0].status == "completed"
    assert rec.entries[1].status == "failed"

    # Rollback cleanly restores private_dns_mode to opportunistic
    summary = recovery.execute_rollback_record("adb", rec, res_partial.recovery_path)
    assert summary.is_complete is True
    assert settings_state["private_dns_mode"] == "opportunistic"


def test_background_location_appop_and_captive_portal_hardening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _forbid_prompts(monkeypatch)
    assert "ACCESS_BACKGROUND_LOCATION" in adb.APPOPS_RESTRICT_OPS

    captive_opt = next(
        opt for opt in adb.HARDENING_OPTIONS if opt.id == "captive_portal_grapheneos"
    )
    assert all(key != "captive_portal_mode" for _ns, key, _val in captive_opt.settings)

    writes: list[list[str]] = []

    def fake_run_adb_result(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        cmd = " ".join(args)
        if cmd == "devices":
            return adb.AdbCommandResult(0, "List of devices attached\nDEV1\tdevice\n", "")
        if cmd == "shell settings get global captive_portal_http_url":
            return adb.AdbCommandResult(0, "null\n", "")
        if cmd == "shell settings list global":
            return adb.AdbCommandResult(0, "wifi_on=1\n", "")
        if cmd == "shell settings get global captive_portal_https_url":
            return adb.AdbCommandResult(1, "", "SecurityException: denied")
        if cmd.startswith("shell settings put "):
            writes.append(args)
            return adb.AdbCommandResult(0, "", "")
        return adb.AdbCommandResult(0, "", "")

    monkeypatch.setattr(adb, "run_adb_result", fake_run_adb_result)
    res = operations.apply_hardening_options("adb", "DEV1", [captive_opt], tmp_path / "rec_cap")
    assert writes == []
    assert res.recovery_path is None
    assert [r.status for r in res.results] == ["skipped_unknown", "skipped_unknown"]


def test_doctor_command_readonly_and_exit_codes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import shutil
    import sys

    from adb_debloat_wizard import storage
    from adb_debloat_wizard.commands import doctor
    from adb_debloat_wizard.storage import database, identity

    i18n.set_language("en")
    monkeypatch.setenv("ADB_DEBLOAT_WIZARD_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("ADB_DEBLOAT_WIZARD_KEY_PATH", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    missing_db = tmp_path / "data" / "missing_history.sqlite3"
    missing_rec = tmp_path / "missing_recovery"
    monkeypatch.setattr(shutil, "which", lambda _bin: None)

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "adb-debloat-wizard",
            "doctor",
            "--db",
            str(missing_db),
            "--recovery-dir",
            str(missing_rec),
        ],
    )
    cli.main()
    out = capsys.readouterr().out
    assert "ADB Debloat Wizard Diagnostics" in out
    assert not missing_db.exists()
    assert not database.resolve_key_path().exists()

    # API key secret value must never be echoed in doctor output
    secret = "sk-secret-doctor-canary-value"
    monkeypatch.setenv("OPENAI_API_KEY", secret)
    cfg_path = tmp_path / "cfg.yml"
    cfg_path.write_text(
        "language: en\nactive_agent: openai\nagents:\n"
        "  openai:\n    kind: openai_compat\n    model: gpt-4.1-mini\n    api_key_env: OPENAI_API_KEY\n",
        encoding="utf-8",
    )
    checks = doctor.run_doctor_checks(
        config_path=cfg_path,
        agent_override=None,
        db_override=missing_db,
        recovery_dir=missing_rec,
        which_fn=lambda name: f"/usr/bin/{name}",
    )
    assert all(chk.status == "ok" for chk in checks)
    assert all(secret not in chk.detail for chk in checks)

    # Healthy initialized DB + valid recovery journal -> exit 0
    healthy_db = tmp_path / "healthy.sqlite3"
    key = identity.load_or_create_installation_key(tmp_path / "healthy.key", db_path=healthy_db)
    assert key
    conn, _ = database.connect_read_write(healthy_db)
    try:
        storage.ensure_schema(conn, db_path=healthy_db)
    finally:
        conn.close()
    rec_dir = tmp_path / "rec_dir"
    rec_dir.mkdir()
    rec_file = rec_dir / "rollback_20261215_010101_abcdef123456.json"
    rec_file.write_text(
        models.RollbackRecord(
            device_serial="DEV1",
            created_at="2026-12-15T01:01:01+00:00",
            entries=[],
        ).model_dump_json(),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "adb-debloat-wizard",
            "doctor",
            "--config",
            str(cfg_path),
            "--db",
            str(healthy_db),
            "--recovery-dir",
            str(rec_dir),
        ],
    )
    cli.main()
    capsys.readouterr()

    # Missing explicit config or corrupt DB -> exit 1
    monkeypatch.setattr(
        sys,
        "argv",
        ["adb-debloat-wizard", "doctor", "--config", str(tmp_path / "nope.yml")],
    )
    with pytest.raises(SystemExit) as exc_cfg:
        cli.main()
    assert exc_cfg.value.code == 1
    capsys.readouterr()

    corrupt_db = tmp_path / "corrupt.sqlite3"
    corrupt_db.write_bytes(b"not a sqlite file")
    monkeypatch.setattr(
        sys,
        "argv",
        ["adb-debloat-wizard", "doctor", "--db", str(corrupt_db)],
    )
    with pytest.raises(SystemExit) as exc_db:
        cli.main()
    assert exc_db.value.code == 1
