from __future__ import annotations

import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import questionary
from pydantic import ValidationError

from adb_debloat_wizard import adb, agent, cli, i18n, models, planner


def _make_multi_profile_dump(tmp_path: Path, serial: str = "DEV_A") -> Path:
    audit_dir = tmp_path / "dump"
    audit_dir.mkdir(parents=True, exist_ok=True)
    (audit_dir / "users_ids.txt").write_text("0 10 11\n", encoding="utf-8")
    (audit_dir / "packages_u0_enabled.txt").write_text(
        "package:com.example.bloat\npackage:com.android.systemui\n",
        encoding="utf-8",
    )
    (audit_dir / "packages_u0_disabled.txt").write_text("", encoding="utf-8")
    (audit_dir / "packages_u0_all_uninstalled.txt").write_text(
        "package:com.example.bloat\npackage:com.android.systemui\n",
        encoding="utf-8",
    )
    (audit_dir / "packages_u10_enabled.txt").write_text("", encoding="utf-8")
    (audit_dir / "packages_u10_disabled.txt").write_text(
        "package:com.example.bloat\n", encoding="utf-8"
    )
    (audit_dir / "packages_u10_all_uninstalled.txt").write_text(
        "package:com.example.bloat\n", encoding="utf-8"
    )
    (audit_dir / "packages_u11_enabled.txt").write_text("", encoding="utf-8")
    (audit_dir / "packages_u11_disabled.txt").write_text("", encoding="utf-8")
    (audit_dir / "packages_u11_all_uninstalled.txt").write_text(
        "package:com.example.bloat\n", encoding="utf-8"
    )
    (audit_dir / "running_services.txt").write_text("", encoding="utf-8")
    (audit_dir / "privacy_settings.txt").write_text(
        "global.private_dns_specifier=my.private.dns.example\nglobal.wifi_scan_always_enabled=1\n",
        encoding="utf-8",
    )
    fp0 = adb.compute_profile_package_fingerprint(
        ["package:com.example.bloat", "package:com.android.systemui"],
        [],
        ["package:com.example.bloat", "package:com.android.systemui"],
    )
    meta = models.DumpMetadata(
        device_serial=serial,
        created_at=datetime.now(UTC).isoformat(),
        package_fingerprints={"u0": fp0},
    )
    (audit_dir / "dump_meta.json").write_text(meta.model_dump_json(indent=2), encoding="utf-8")
    return audit_dir


def test_b05_defaults_select_nothing_and_rejects_conflicts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    audit_dir = _make_multi_profile_dump(tmp_path)

    # Conflicting classification for same (profile, package) rejected by AuditReport validation
    with pytest.raises(ValidationError, match="Duplicate or conflicting"):
        models.AuditReport.model_validate(
            {
                "safe_to_disable": [
                    {
                        "package": "com.example.bloat",
                        "profile": "u0",
                        "reason": "Telemetry stub",
                        "risk": "low",
                    }
                ],
                "move_to_shelter": [
                    {
                        "package": "com.example.bloat",
                        "profile": "u0",
                        "reason": "Conflicting section",
                        "risk": "medium",
                    }
                ],
                "manual_review": [],
            },
            context={"audit_dir": audit_dir},
        )

    # Even if constructed directly, planner detects conflicts and excludes critical packages
    report = models.AuditReport.model_construct(
        safe_to_disable=[
            models.SafePackageFinding(
                package="com.example.bloat",
                profile="u0",
                reason="Safe telemetry app",
                risk="low",
            ),
            models.SafePackageFinding(
                package="com.android.systemui",
                profile="u0",
                reason="Critical component",
                risk="low",
            ),
        ],
        move_to_shelter=[],
        manual_review=[],
    )
    plan = planner.build_action_plan(report, audit_dir)
    assert [i.package for i in plan.eligible_disable] == ["com.example.bloat"]
    assert [(i.package, r) for i, r in plan.skipped_ineligible] == [
        ("com.android.systemui", "critical_package")
    ]

    # Accepting all defaults in checkbox / confirm yields zero writes
    seen_checked: list[bool] = []

    class _FakeCheckbox:
        def __init__(self, choices: list[questionary.Choice]) -> None:
            for c in choices:
                seen_checked.append(bool(c.checked))

        def ask(self) -> list[Any]:
            return []

    monkeypatch.setattr(questionary, "checkbox", lambda *_a, **kw: _FakeCheckbox(kw["choices"]))
    selected = cli.select_packages_to_disable(
        report, eligible_items=plan.eligible_disable, skipped_items=plan.skipped_ineligible
    )
    assert seen_checked == [False]
    assert selected == []


def test_b06_multi_profile_states_only_eligible_enabled_profile_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    audit_dir = _make_multi_profile_dump(tmp_path)
    report = models.AuditReport.model_validate(
        {
            "safe_to_disable": [
                {
                    "package": "com.example.bloat",
                    "profile": "u0",
                    "reason": "Enabled in u0",
                    "risk": "low",
                },
                {
                    "package": "com.example.bloat",
                    "profile": "u10",
                    "reason": "Already disabled in u10",
                    "risk": "low",
                },
                {
                    "package": "com.example.bloat",
                    "profile": "u11",
                    "reason": "Already uninstalled in u11",
                    "risk": "low",
                },
            ],
            "move_to_shelter": [],
            "manual_review": [],
        },
        context={"audit_dir": audit_dir},
    )

    plan = planner.build_action_plan(report, audit_dir)
    assert [i.profile for i in plan.eligible_disable] == ["u0"]
    assert [(i.profile, r) for i, r in plan.skipped_ineligible] == [
        ("u10", "already_disabled"),
        ("u11", "already_uninstalled"),
    ]

    # Simulate execution when u0 is enabled and u10 is disabled
    live = {"u0": "enabled", "u10": "disabled"}
    writes: list[list[str]] = []

    def fake_run_adb_result(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        if args == ["devices"]:
            return adb.AdbCommandResult(0, "List of devices attached\nDEV_A\tdevice\n", "")
        if args[:4] == ["shell", "pm", "list", "packages"]:
            flag = args[4]
            uid = f"u{args[6]}"
            st = live[uid]
            if (flag == "-e" and st == "enabled") or (flag == "-d" and st == "disabled"):
                return adb.AdbCommandResult(0, "package:com.example.bloat\n", "")
            return adb.AdbCommandResult(0, "", "")
        if args[:3] == ["shell", "pm", "disable-user"]:
            writes.append(args)
            live[f"u{args[4]}"] = "disabled"
        if args[:3] == ["shell", "pm", "enable"]:
            writes.append(args)
            live[f"u{args[4]}"] = "enabled"
        return adb.AdbCommandResult(0, "", "")

    monkeypatch.setattr(adb, "run_adb_result", fake_run_adb_result)
    answers = iter([True, False])  # confirm disable=True, confirm reboot=False
    monkeypatch.setattr(
        questionary,
        "confirm",
        lambda *_a, **_k: type("_A", (), {"ask": lambda _s: next(answers)})(),
    )

    rb_path = cli.execute_disable(
        "adb",
        "DEV_A",
        plan.eligible_disable,
        audit_dir,
        dry_run=False,
        recovery_dir=tmp_path / "rec",
    )
    assert rb_path is not None
    assert writes == [["shell", "pm", "disable-user", "--user", "0", "com.example.bloat"]]
    assert live == {"u0": "disabled", "u10": "disabled"}

    # Rollback restores u0 without touching u10
    monkeypatch.setattr(cli, "find_adb", lambda: "adb")
    monkeypatch.setattr(
        questionary, "confirm", lambda *_a, **_k: type("_A", (), {"ask": lambda _s: True})()
    )
    cli.run_rollback(rb_path, dry_run=False)
    assert live == {"u0": "enabled", "u10": "disabled"}


def test_b07_imported_dump_defaults_readonly_and_blocks_wrong_or_stale_device(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_dir = _make_multi_profile_dump(tmp_path, serial="DEV_A")
    connected = ["DEV_B"]
    live_fp = "package:com.example.bloat\npackage:com.android.systemui\n"

    def fake_run_adb_result(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        if args == ["devices"]:
            body = "\n".join(f"{s}\tdevice" for s in connected)
            return adb.AdbCommandResult(0, f"List of devices attached\n{body}\n", "")
        if args[:5] == ["shell", "pm", "list", "packages", "-e"]:
            return adb.AdbCommandResult(0, live_fp, "")
        if args[:5] == ["shell", "pm", "list", "packages", "-u"]:
            return adb.AdbCommandResult(0, live_fp, "")
        return adb.AdbCommandResult(0, "", "")

    monkeypatch.setattr(adb, "run_adb_result", fake_run_adb_result)

    # Default (allow_writes=False) -> read-only
    res_default = planner.verify_imported_dump_for_writes(audit_dir, "adb", allow_writes=False)
    assert res_default.allowed is False
    assert res_default.reason == "imported_readonly"

    # A's dump with B connected -> blocked
    res_wrong = planner.verify_imported_dump_for_writes(audit_dir, "adb", allow_writes=True)
    assert res_wrong.allowed is False
    assert res_wrong.reason == "device_mismatch"

    # A connected, but live package state drifted -> stale_dump
    connected = ["DEV_A"]
    live_fp = "package:com.example.different\n"
    res_drifted = planner.verify_imported_dump_for_writes(audit_dir, "adb", allow_writes=True)
    assert res_drifted.allowed is False
    assert res_drifted.reason == "stale_dump"

    # A connected, live packages match, but timestamp expired -> stale_dump
    live_fp = "package:com.example.bloat\npackage:com.android.systemui\n"
    old_meta = models.DumpMetadata.model_validate_json(
        (audit_dir / "dump_meta.json").read_text(encoding="utf-8")
    ).model_copy(update={"created_at": (datetime.now(UTC) - timedelta(hours=48)).isoformat()})
    (audit_dir / "dump_meta.json").write_text(old_meta.model_dump_json(indent=2), encoding="utf-8")
    res_expired = planner.verify_imported_dump_for_writes(audit_dir, "adb", allow_writes=True)
    assert res_expired.allowed is False
    assert res_expired.reason == "stale_dump"


def test_b09_translator_loads_packaged_locales_outside_repo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    en = i18n.Translator("en")
    pl = i18n.Translator("pl")
    es = i18n.Translator("es")
    fb = i18n.Translator("zz")
    assert en.t("cli.audit_help") != "cli.audit_help"
    assert pl.t("cli.audit_help") != "cli.audit_help"
    assert pl.t("cli.audit_help") != en.t("cli.audit_help")
    assert es.t("cli.audit_help") != "cli.audit_help"
    assert es.t("cli.audit_help") != en.t("cli.audit_help")
    assert fb.missing_locale is True
    assert fb.t("cli.audit_help") == en.t("cli.audit_help")


def test_agent_env_filtering_strips_unrelated_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_dir = _make_multi_profile_dump(tmp_path)
    helper = tmp_path / "fake_agent.py"
    helper.write_text(
        "import json\n"
        "import os\n"
        "import sys\n"
        "from pathlib import Path\n"
        "env_dump = Path(sys.argv[1])\n"
        "env_dump.write_text(json.dumps(dict(os.environ)), encoding='utf-8')\n"
        "print(json.dumps({'safe_to_disable': [], 'move_to_shelter': [], 'manual_review': []}))\n",
        encoding="utf-8",
    )
    env_dump = tmp_path / "child_env.json"

    monkeypatch.setenv("UNRELATED_TEST_SECRET", "super-secret-value")
    monkeypatch.setenv("ALLOWED_PROVIDER_TOKEN", "provider-tok-123")

    cfg = models.CliAgentConfig(
        command=[sys.executable, str(helper), str(env_dump)],
        input_mode="stdin",
        output_mode="stdout",
        pass_env=["ALLOWED_PROVIDER_TOKEN"],
        env={"EXPLICIT_AGENT_VAR": "1"},
    )
    report = agent.run_agent_once(cfg, "prompt", audit_dir)
    assert report.safe_to_disable == []

    child_env = json.loads(env_dump.read_text(encoding="utf-8"))
    assert "UNRELATED_TEST_SECRET" not in child_env
    assert child_env["ALLOWED_PROVIDER_TOKEN"] == "provider-tok-123"
    assert child_env["EXPLICIT_AGENT_VAR"] == "1"


def test_provider_preview_decline_and_persistent_redaction_across_retries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    audit_dir = _make_multi_profile_dump(tmp_path)

    # 1. Declining preview sends nothing
    sent_prompts: list[str] = []
    monkeypatch.setattr(
        agent,
        "run_agent_once",
        lambda _cfg, prompt, _dir: (
            sent_prompts.append(prompt)
            or models.AuditReport(safe_to_disable=[], move_to_shelter=[], manual_review=[])
        ),
    )
    monkeypatch.setattr(
        questionary, "confirm", lambda *_a, **_k: type("_A", (), {"ask": lambda _s: False})()
    )
    cfg = models.ApiAgentConfig(kind="openai_compat", model="gpt-4.1-mini", api_key_env=None)
    assert (
        cli._confirm_provider_transmission(
            "openai", cfg, audit_dir, exclude_categories=[], redact_fields=["private_dns_specifier"]
        )
        is False
    )
    assert sent_prompts == []
    monkeypatch.undo()

    # 2. Redacted value stays out of initial attempt AND retry feedback
    seen_prompts: list[str] = []
    attempts = {"n": 0}

    def fake_api(_cfg: models.ApiAgentConfig, prompt: str) -> str:
        seen_prompts.append(prompt)
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise ValueError("Invalid value near my.private.dns.example")
        return json.dumps({"safe_to_disable": [], "move_to_shelter": [], "manual_review": []})

    monkeypatch.setattr(agent, "call_llm_api", fake_api)
    report = agent.run_agent_with_retry(
        "openai",
        cfg,
        base_prompt=None,
        audit_dir=audit_dir,
        retries=1,
        exclude_categories=["device_admins"],
        redact_fields=["private_dns_specifier"],
    )
    assert report.safe_to_disable == []
    assert len(seen_prompts) == 2
    for prompt in seen_prompts:
        assert "my.private.dns.example" not in prompt
        assert "global.private_dns_specifier=[REDACTED]" in prompt
