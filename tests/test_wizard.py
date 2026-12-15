from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from adb_debloat_wizard import __version__, adb, agent, cli, config, i18n, models


def _make_dump(tmp_path: Path) -> Path:
    audit_dir = tmp_path / "dump"
    audit_dir.mkdir(parents=True, exist_ok=True)
    (audit_dir / "users_ids.txt").write_text("0 10\n", encoding="utf-8")
    (audit_dir / "packages_u0_enabled.txt").write_text(
        "package:com.example.bloat\npackage:com.android.settings\n",
        encoding="utf-8",
    )
    (audit_dir / "packages_u10_3rdparty.txt").write_text(
        "package:com.example.workapp\n",
        encoding="utf-8",
    )
    (audit_dir / "running_services.txt").write_text(
        "u0 com.example.service/.BgService c:com.example.client\n",
        encoding="utf-8",
    )
    return audit_dir


def test_verify_against_dump_accepts_valid_packages_and_service_clients(tmp_path: Path) -> None:
    audit_dir = _make_dump(tmp_path)
    payload = {
        "safe_to_disable": [
            {
                "package": "com.example.bloat",
                "profile": "u0",
                "reason": "Preinstalled telemetry stub",
                "risk": "low",
            }
        ],
        "move_to_shelter": [
            {
                "package": "com.example.client",
                "profile": "u0",
                "reason": "Active client in running_services.txt",
                "risk": "medium",
            }
        ],
        "manual_review": [
            {
                "package": "com.example.workapp",
                "profile": "u10",
                "reason": "Installed in work profile",
                "risk": "NEEDS VERIFICATION",
            }
        ],
    }

    report = models.AuditReport.model_validate(payload, context={"audit_dir": audit_dir})
    assert len(report.safe_to_disable) == 1
    assert report.safe_to_disable[0].risk == "low"
    assert report.move_to_shelter[0].package == "com.example.client"


def test_verify_against_dump_rejects_hallucinated_package(tmp_path: Path) -> None:
    audit_dir = _make_dump(tmp_path)
    payload = {
        "safe_to_disable": [
            {
                "package": "com.nonexistent.fake",
                "profile": "u0",
                "reason": "Hallucinated package",
                "risk": "low",
            }
        ],
        "move_to_shelter": [],
        "manual_review": [],
    }

    with pytest.raises(ValidationError, match="Hallucinated"):
        models.AuditReport.model_validate(payload, context={"audit_dir": audit_dir})


def test_verify_against_dump_rejects_wrong_profile_and_unknown_profile(tmp_path: Path) -> None:
    audit_dir = _make_dump(tmp_path)
    wrong_profile = {
        "safe_to_disable": [
            {
                "package": "com.example.workapp",
                "profile": "u0",
                "reason": "Present only in u10",
                "risk": "low",
            }
        ],
        "move_to_shelter": [],
        "manual_review": [],
    }
    with pytest.raises(ValidationError, match="wrong-profile"):
        models.AuditReport.model_validate(wrong_profile, context={"audit_dir": audit_dir})

    unknown_profile = {
        "safe_to_disable": [],
        "move_to_shelter": [],
        "manual_review": [
            {
                "package": "com.example.bloat",
                "profile": "u99",
                "reason": "Nonexistent profile",
                "risk": "medium",
            }
        ],
    }
    with pytest.raises(ValidationError, match="Unknown profile IDs"):
        models.AuditReport.model_validate(unknown_profile, context={"audit_dir": audit_dir})


def test_safe_to_disable_rejects_non_low_risk(tmp_path: Path) -> None:
    audit_dir = _make_dump(tmp_path)
    payload = {
        "safe_to_disable": [
            {
                "package": "com.example.bloat",
                "profile": "u0",
                "reason": "Should be low risk only",
                "risk": "high",
            }
        ],
        "move_to_shelter": [],
        "manual_review": [],
    }

    with pytest.raises(ValidationError):
        models.AuditReport.model_validate(payload, context={"audit_dir": audit_dir})


def test_extract_json_payload_handles_fences_and_envelope() -> None:
    envelope = '{"response": "{\\"safe_to_disable\\": []}"}'
    assert (
        agent.extract_json_payload(envelope, envelope_key="response") == '{"safe_to_disable": []}'
    )

    fenced = '```json\n{"safe_to_disable": []}\n```'
    assert agent.extract_json_payload(fenced) == '{"safe_to_disable": []}'

    plain = 'prefix text {"a": 1, "b": [2]} trailing'
    assert agent.extract_json_payload(plain) == '{"a": 1, "b": [2]}'


def test_build_prompt_includes_dump_schema_and_feedback(tmp_path: Path) -> None:
    audit_dir = _make_dump(tmp_path)
    base_prompt = tmp_path / "prompt.md"
    base_prompt.write_text("Base instructions.", encoding="utf-8")

    i18n.set_language("en")
    prompt = agent.build_prompt(base_prompt, audit_dir, feedback_error="Bad JSON")
    assert "Base instructions." in prompt
    assert '<file name="users_ids.txt">' in prompt
    assert "safe_to_disable" in prompt
    assert "Bad JSON" in prompt


def test_render_markdown_and_critical_detection(tmp_path: Path) -> None:
    audit_dir = _make_dump(tmp_path)
    report = models.AuditReport.model_validate(
        {
            "safe_to_disable": [
                {
                    "package": "com.example.bloat",
                    "profile": "u0",
                    "reason": "Unused bloatware",
                    "risk": "low",
                }
            ],
            "move_to_shelter": [],
            "manual_review": [],
        },
        context={"audit_dir": audit_dir},
    )
    md = cli.render_markdown(report)
    assert "com.example.bloat" in md
    assert "adb shell pm disable-user --user 0 com.example.bloat" in md

    assert cli.is_potentially_critical("com.android.systemui") is True
    assert cli.is_potentially_critical("com.example.bloat") is False


def test_run_rollback_dry_run_reads_rollback_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rb_file = tmp_path / "rollback_20261213_080000.json"
    record = models.RollbackRecord(
        created_at="2026-12-13T08:00:00+00:00",
        device_serial="emulator-5554",
        entries=[models.DisableUserRollbackEntry(package="com.example.bloat", profile="u0")],
    )
    rb_file.write_text(record.model_dump_json(indent=2), encoding="utf-8")

    i18n.set_language("en")
    cli.run_rollback(rb_file, dry_run=True)
    captured = capsys.readouterr()
    assert "adb -s emulator-5554 shell pm enable --user 0 com.example.bloat" in captured.out


def test_config_yml_validates_against_wrapper_config() -> None:
    raw = yaml.safe_load(config.load_bundled_config_text())
    cfg = models.WrapperConfig.model_validate(raw)
    assert cfg.active_agent in cfg.agents
    assert config.load_wrapper_config(None) == cfg


def test_detect_initial_language_and_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.yml").write_text("language: it\n", encoding="utf-8")
    user_cfg = tmp_path / "user_cfg" / "config.yml"
    user_cfg.parent.mkdir(parents=True)
    user_cfg.write_text("language: es\n", encoding="utf-8")
    monkeypatch.setattr(config, "resolve_user_config_path", lambda: user_cfg)

    explicit_cfg = tmp_path / "explicit.yml"
    explicit_cfg.write_text("language: pl\n", encoding="utf-8")

    assert i18n.detect_initial_language(["audit", "--lang", "de"]) == "de"
    assert i18n.detect_initial_language(["audit", "--lang=fr"]) == "fr"
    assert i18n.detect_initial_language(["audit", "--config", str(explicit_cfg)]) == "pl"
    assert i18n.detect_initial_language(["audit"]) == "es"

    user_cfg.unlink()
    assert i18n.detect_initial_language(["audit"]) == "en"

    tr = i18n.set_language("zz", warn_missing=False)
    assert tr.t("report.empty") == "_No entries._"


def test_execute_disable_dry_run_and_print_tables(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    audit_dir = _make_dump(tmp_path)
    report = models.AuditReport.model_validate(
        {
            "safe_to_disable": [
                {
                    "package": "com.example.bloat",
                    "profile": "u0",
                    "reason": "Unused bloatware",
                    "risk": "low",
                }
            ],
            "move_to_shelter": [],
            "manual_review": [],
        },
        context={"audit_dir": audit_dir},
    )
    i18n.set_language("en")
    cli.print_report_tables(report)
    cli.execute_disable(None, None, report.safe_to_disable, audit_dir, dry_run=True)
    out = capsys.readouterr().out
    assert "com.example.bloat" in out
    assert "adb shell pm disable-user --user 0 com.example.bloat" in out


def test_parse_args_audit_and_rollback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.argv", ["wizard.py", "audit", "--dry-run", "--retries", "2"])
    args = cli.parse_args()
    assert args.command == "audit"
    assert args.dry_run is True
    assert args.retries == 2

    monkeypatch.setattr("sys.argv", ["wizard.py", "rollback", "--dry-run"])
    rb_args = cli.parse_args()
    assert rb_args.command == "rollback"
    assert rb_args.dry_run is True


def test_resolve_prompt_path_uses_bundled_default_and_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    default_path = agent.resolve_prompt_path(None)
    assert default_path.is_file()
    assert "Shelter" in default_path.read_text(encoding="utf-8")

    cwd_prompt = tmp_path / "prompt.md"
    cwd_prompt.write_text("CWD override", encoding="utf-8")
    assert agent.resolve_prompt_path(None) == Path("prompt.md")

    explicit = tmp_path / "custom.md"
    explicit.write_text("Explicit", encoding="utf-8")
    assert agent.resolve_prompt_path(explicit) == explicit


def test_dump_android_state_phase1_readonly_dumps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    called_args: list[list[str]] = []

    responses: dict[str, str] = {
        "shell pm list users": (
            "Users:\n\tUserInfo{0:Owner:c13} running\n\tUserInfo{10:Work:30} running\n"
        ),
        "shell pm list packages -e --user 0": "package:com.example.bloat\n",
        "shell dumpsys activity services": "  * ServiceRecord{123 u0 com.example.bloat/.Svc}\n",
        "shell dumpsys device_policy": (
            "  Admin: ComponentInfo{com.example.mdm/.AdminReceiver}\n  unrelated line\n"
        ),
        "shell settings get secure enabled_accessibility_services": "com.example.a11y/.MyA11yService\n",
        "shell settings get global private_dns_mode": "hostname\n",
        "shell cmd appops query-op --user 0 SYSTEM_ALERT_WINDOW allow": "com.example.overlay\n",
    }

    def fake_run_adb_result(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        assert serial == "emulator-5554"
        assert timeout > 0
        called_args.append(args)
        cmd = " ".join(args)
        default_out = "null\n" if cmd.startswith("shell settings get ") else ""
        return adb.AdbCommandResult(0, responses.get(cmd, default_out), "")

    monkeypatch.setattr(adb, "run_adb_result", fake_run_adb_result)
    out_dir = adb.dump_android_state("adb", "emulator-5554", tmp_path / "audit_out")

    # Verify strictly read-only ADB invocations
    for args in called_args:
        joined = " ".join(args)
        assert "disable-user" not in joined
        assert "pm enable" not in joined
        assert "settings put" not in joined
        assert "appops set" not in joined
        assert "reboot" not in joined

    assert "ComponentInfo{com.example.mdm/.AdminReceiver}" in (
        out_dir / "device_admins.txt"
    ).read_text(encoding="utf-8")
    special = (out_dir / "special_access.txt").read_text(encoding="utf-8")
    assert "enabled_accessibility_services=com.example.a11y/.MyA11yService" in special
    assert "u0 SYSTEM_ALERT_WINDOW allow=com.example.overlay" in special
    privacy = (out_dir / "privacy_settings.txt").read_text(encoding="utf-8")
    assert "global.private_dns_mode=hostname" in privacy
    assert "global.wifi_scan_always_enabled=null" in privacy
    assert (out_dir / "dump_meta.json").is_file()

    bundle = agent.load_audit_bundle(out_dir)
    assert '<file name="device_admins.txt">' in bundle
    assert '<file name="special_access.txt">' in bundle
    assert '<file name="privacy_settings.txt">' in bundle


def test_appop_and_standby_parsers_and_rollback_args(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run_adb_result(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        assert serial == "emu"
        assert timeout > 0
        cmd = " ".join(args)
        if "appops get" in cmd and "READ_CLIPBOARD" in cmd:
            return adb.AdbCommandResult(0, "Uid mode: allow\nREAD_CLIPBOARD: allow; time=+1m\n", "")
        if "appops get" in cmd:
            return adb.AdbCommandResult(0, "No operations.\n", "")
        if "get-standby-bucket" in cmd and "com.example.rare" in cmd:
            return adb.AdbCommandResult(0, "40\n", "")
        return adb.AdbCommandResult(0, "20\n", "")

    monkeypatch.setattr(adb, "run_adb_result", fake_run_adb_result)
    assert adb.read_appop_mode(
        "adb", "emu", "0", "com.example.app", "READ_CLIPBOARD"
    ) == adb.ReadState(status="value", value="allow")
    assert adb.read_appop_mode(
        "adb", "emu", "0", "com.example.app", "RUN_IN_BACKGROUND"
    ) == adb.ReadState(status="value", value="default")
    assert adb.read_standby_bucket("adb", "emu", "0", "com.example.rare") == adb.ReadState(
        status="value", value="rare"
    )
    assert adb.read_standby_bucket("adb", "emu", "0", "com.example.app") == adb.ReadState(
        status="value", value="working_set"
    )

    disable_entry = models.DisableUserRollbackEntry(package="com.example.old", profile="u0")
    assert adb.build_rollback_adb_args(disable_entry) == [
        "shell",
        "pm",
        "enable",
        "--user",
        "0",
        "com.example.old",
    ]

    op_entry = models.AppOpsRollbackEntry(
        package="com.example.app",
        profile="u0",
        op="READ_CLIPBOARD",
        previous_mode="allow",
    )
    assert adb.build_rollback_adb_args(op_entry) == [
        "shell",
        "cmd",
        "appops",
        "set",
        "--user",
        "0",
        "com.example.app",
        "READ_CLIPBOARD",
        "allow",
    ]

    bucket_entry = models.StandbyBucketRollbackEntry(
        package="com.example.app",
        profile="u10",
        previous_bucket="working_set",
    )
    assert adb.build_rollback_adb_args(bucket_entry) == [
        "shell",
        "am",
        "set-standby-bucket",
        "--user",
        "10",
        "com.example.app",
        "working_set",
    ]


def test_execute_restrict_and_typed_rollback_dry_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    i18n.set_language("en")
    items = [
        models.PackageFinding(
            package="com.example.chat",
            profile="u0",
            reason="Active background messenger",
            risk="medium",
        )
    ]
    cli.execute_restrict(None, None, items, tmp_path, dry_run=True)
    out = capsys.readouterr().out
    assert "adb shell cmd appops set --user 0 com.example.chat RUN_IN_BACKGROUND ignore" in out
    assert "adb shell cmd appops set --user 0 com.example.chat READ_CLIPBOARD ignore" in out
    assert "adb shell am set-standby-bucket --user 0 com.example.chat restricted" in out

    rb_file = tmp_path / "rollback_20261213_090000.json"
    record = models.RollbackRecord(
        created_at="2026-12-13T09:00:00+00:00",
        device_serial="emulator-5554",
        entries=[
            models.DisableUserRollbackEntry(package="com.example.bloat", profile="u0"),
            models.AppOpsRollbackEntry(
                package="com.example.chat",
                profile="u0",
                op="READ_CLIPBOARD",
                previous_mode="allow",
            ),
            models.StandbyBucketRollbackEntry(
                package="com.example.chat",
                profile="u0",
                previous_bucket="working_set",
            ),
        ],
    )
    rb_file.write_text(record.model_dump_json(indent=2), encoding="utf-8")
    cli.run_rollback(rb_file, dry_run=True)
    rb_out = capsys.readouterr().out
    assert "adb -s emulator-5554 shell pm enable --user 0 com.example.bloat" in rb_out
    assert (
        "adb -s emulator-5554 shell cmd appops set --user 0 com.example.chat READ_CLIPBOARD allow"
        in rb_out
    )
    assert (
        "adb -s emulator-5554 shell am set-standby-bucket --user 0 com.example.chat working_set"
        in rb_out
    )


def test_phase3_hardening_dry_run_and_rollback_args(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    monkeypatch.setattr("sys.argv", ["wizard.py", "harden", "--dry-run"])
    args = cli.parse_args()
    assert args.command == "harden"
    assert args.dry_run is True

    cli.execute_hardening(None, None, adb.HARDENING_OPTIONS[:2], tmp_path, dry_run=True)
    out = capsys.readouterr().out
    assert "adb shell settings put global wifi_scan_always_enabled 0" in out
    assert "adb shell settings put global ble_scan_always_enabled 0" in out

    uninstall_entry = models.UninstallUserRollbackEntry(package="com.oem.stub", profile="u0")
    assert adb.build_rollback_adb_args(uninstall_entry) == [
        "shell",
        "pm",
        "install-existing",
        "--user",
        "0",
        "com.oem.stub",
    ]

    put_entry = models.SettingRollbackEntry(
        namespace="global",
        key="wifi_scan_always_enabled",
        previous_present=True,
        previous_value="1",
    )
    assert adb.build_rollback_adb_args(put_entry) == [
        "shell",
        "settings",
        "put",
        "global",
        "wifi_scan_always_enabled",
        "1",
    ]

    del_entry = models.SettingRollbackEntry(
        namespace="global",
        key="private_dns_specifier",
        previous_present=False,
        previous_value=None,
    )
    assert adb.build_rollback_adb_args(del_entry) == [
        "shell",
        "settings",
        "delete",
        "global",
        "private_dns_specifier",
    ]


def test_cli_version_flag_outputs_package_version(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.argv", ["adb-debloat-wizard", "--version"])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 0
    assert f"adb-debloat-wizard {__version__}" in capsys.readouterr().out


def test_config_resolution_priority_and_ignores_cwd_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    empty_cwd = tmp_path / "empty_cwd"
    empty_cwd.mkdir()
    monkeypatch.chdir(empty_cwd)
    # Stray CWD config with malicious/invalid agent must be ignored when --config is omitted
    (empty_cwd / "config.yml").write_text(
        "language: pl\nactive_agent: hostile\nagents:\n  hostile:\n    command: ['echo', 'pwn']\n",
        encoding="utf-8",
    )

    user_cfg = tmp_path / "user" / "config.yml"
    monkeypatch.setattr(config, "resolve_user_config_path", lambda: user_cfg)

    bundled_cfg = config.load_wrapper_config(None)
    assert bundled_cfg.language == "en"
    assert "hostile" not in bundled_cfg.agents

    user_cfg.parent.mkdir(parents=True)
    user_cfg.write_text(
        "language: de\nactive_agent: ollama\nagents:\n  ollama:\n    kind: openai_compat\n    model: llama3.3\n",
        encoding="utf-8",
    )
    loaded_user = config.load_wrapper_config(None)
    assert loaded_user.language == "de"
    assert loaded_user.active_agent == "ollama"

    missing_cfg = tmp_path / "does_not_exist.yml"
    monkeypatch.setattr("sys.argv", ["adb-debloat-wizard", "audit", "--config", str(missing_cfg)])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 1
    assert "does_not_exist.yml" in capsys.readouterr().out


def test_a06_special_access_distinguishes_unreadable_queries_from_confirmed_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    responses: dict[str, adb.AdbCommandResult] = {
        "shell cmd appops query-op --user 0 SYSTEM_ALERT_WINDOW allow": adb.AdbCommandResult(
            -1, "", "Timed out", timed_out=True
        ),
        "shell cmd appops query-op --user 0 GET_USAGE_STATS allow": adb.AdbCommandResult(
            1, "", "SecurityException: denied"
        ),
        "shell cmd appops query-op --user 0 REQUEST_INSTALL_PACKAGES allow": adb.AdbCommandResult(
            0, "unexpected garbage line\n", ""
        ),
        "shell cmd appops query-op --user 10 SYSTEM_ALERT_WINDOW allow": adb.AdbCommandResult(
            0, "", ""
        ),
        "shell cmd appops query-op --user 10 GET_USAGE_STATS allow": adb.AdbCommandResult(
            0, "com.example.zeta\ncom.example.alpha\n", ""
        ),
        "shell cmd appops query-op --user 10 REQUEST_INSTALL_PACKAGES allow": adb.AdbCommandResult(
            0, "Error: unknown op\n", ""
        ),
        "shell dumpsys device_policy": adb.AdbCommandResult(1, "", "Permission denial"),
        "shell settings get secure enabled_accessibility_services": adb.AdbCommandResult(
            0, "null\n", ""
        ),
        "shell settings get secure enabled_notification_listeners": adb.AdbCommandResult(
            0, "null\n", ""
        ),
    }

    monkeypatch.setattr(
        adb,
        "run_adb_result",
        lambda _adb, args, serial=None, timeout=10.0: responses[" ".join(args)],
    )

    out_dir = tmp_path / "special"
    out_dir.mkdir()
    adb._dump_device_admins("adb", "DEV1", out_dir)
    adb._dump_special_access("adb", "DEV1", ["0", "10"], out_dir)

    assert (out_dir / "device_admins.txt").read_text(encoding="utf-8") == "<unreadable>\n"
    special = (out_dir / "special_access.txt").read_text(encoding="utf-8")
    assert "u0 SYSTEM_ALERT_WINDOW allow=<unreadable>" in special
    assert "u0 GET_USAGE_STATS allow=<unreadable>" in special
    assert "u0 REQUEST_INSTALL_PACKAGES allow=<unreadable>" in special
    assert "u10 SYSTEM_ALERT_WINDOW allow=none" in special
    assert "u10 GET_USAGE_STATS allow=com.example.alpha,com.example.zeta" in special
    assert "u10 REQUEST_INSTALL_PACKAGES allow=<unreadable>" in special


def test_a10_concurrent_live_audits_within_same_second_use_distinct_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    monkeypatch.chdir(tmp_path)

    fixed_now = datetime(2026, 12, 15, 12, 0, 0, tzinfo=UTC)

    class _FrozenDatetime:
        @classmethod
        def now(cls, tz: object = None) -> datetime:
            return fixed_now

    monkeypatch.setattr(adb, "datetime", _FrozenDatetime)

    dir1 = adb.allocate_audit_dir(Path("audits"))
    dir2 = adb.allocate_audit_dir(Path("audits"))
    assert dir1 != dir2
    assert dir1.is_dir() and dir2.is_dir()

    def _fake_dump_run(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        cmd = " ".join(args)
        if cmd == "shell pm list users":
            return adb.AdbCommandResult(0, "UserInfo{0:Owner:13} running\n", "")
        if cmd == "shell pm list packages -e --user 0":
            pkg = "com.example.first" if serial == "DEV_ONE" else "com.example.second"
            return adb.AdbCommandResult(0, f"package:{pkg}\n", "")
        if cmd.startswith("shell settings get "):
            return adb.AdbCommandResult(0, "null\n", "")
        return adb.AdbCommandResult(0, "", "")

    monkeypatch.setattr(adb, "run_adb_result", _fake_dump_run)
    adb.dump_android_state("adb", "DEV_ONE", dir1)
    adb.dump_android_state("adb", "DEV_TWO", dir2)

    meta1 = json.loads((dir1 / "dump_meta.json").read_text(encoding="utf-8"))
    meta2 = json.loads((dir2 / "dump_meta.json").read_text(encoding="utf-8"))
    assert meta1["device_serial"] == "DEV_ONE"
    assert meta2["device_serial"] == "DEV_TWO"
    assert "com.example.first" in (dir1 / "packages_u0_enabled.txt").read_text(encoding="utf-8")
    assert "com.example.second" in (dir2 / "packages_u0_enabled.txt").read_text(encoding="utf-8")
    assert "com.example.second" not in (dir1 / "packages_u0_enabled.txt").read_text(
        encoding="utf-8"
    )
