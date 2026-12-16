"""Exercise the audit stages without interactive prompts, a device or network access."""

import json
import sys
from pathlib import Path

import pytest

from adb_debloat_wizard import adb, agent, cli
from adb_debloat_wizard.audit_workflow import (
    AuditOptions,
    HistoryPolicy,
    Source,
    prepare_audit,
    run_approved_audit,
)
from adb_debloat_wizard.models import ApiAgentConfig, DlpConfig
from adb_debloat_wizard.progress import AuditCancelled, AuditControl, Progress


def test_freeze_source_provider_prompt_and_filters_across_retries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    packages = tmp_path / "packages_u0_enabled.txt"
    packages.write_text("package:com.example.news\n", encoding="utf-8")
    (tmp_path / "privacy_settings.txt").write_text(
        "global.private_dns_specifier=private-canary\n", encoding="utf-8"
    )
    (tmp_path / "device_admins.txt").write_text("excluded-canary\n", encoding="utf-8")
    template = tmp_path / "custom.md"
    template.write_text("approved template\n", encoding="utf-8")
    cfg = ApiAgentConfig(kind="openai_compat", model="approved")
    options = AuditOptions(
        "fake",
        cfg,
        DlpConfig(),
        template,
        excluded=("device_admins",),
        redacted=("private_dns_specifier",),
    )
    events: list[Progress] = []
    control = AuditControl(events.append)
    request = prepare_audit(Source(tmp_path), options, control)
    cfg.model = "changed"
    packages.write_text("package:com.example.changed\n", encoding="utf-8")
    template.write_text("unapproved template", encoding="utf-8")
    sent: list[str] = []

    def provider(config: ApiAgentConfig, prompt: str) -> str:
        assert config.model == "approved"
        sent.append(prompt)
        if len(sent) == 1:
            raise ValueError("Invalid data near private-canary")
        return json.dumps(
            {
                "safe_to_disable": [
                    {
                        "package": "com.example.news",
                        "profile": "u0",
                        "reason": "optional",
                        "risk": "low",
                    }
                ],
                "move_to_shelter": [],
                "manual_review": [],
            }
        )

    monkeypatch.setattr(agent, "call_llm_api", provider)
    db = tmp_path / "unused.db"
    result = run_approved_audit(request, control, history=HistoryPolicy(enabled=True, db=db))
    assert not db.exists()
    assert [item.package for item in result.plan.eligible_disable] == ["com.example.news"]
    assert len(sent) == 2
    assert sent[0] == request.first_prompt
    assert sent[1].startswith(sent[0])
    for prompt in sent:
        assert prompt.startswith("approved template")
        assert "com.example.changed" not in prompt
        assert "global.private_dns_specifier=[REDACTED]" in prompt
        assert "canary" not in prompt
    assert "canary" not in repr(events)
    assert [event.stage for event in events] == [
        "preparing",
        "analysis",
        "attempt",
        "validation_error",
        "attempt",
        "validated",
        "exporting",
        "planning",
    ]


def test_device_discovery_and_capture_can_stop_without_picker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        adb,
        "list_adb_devices",
        lambda _: [("offline", "offline"), ("first", "device"), ("second", "device")],
    )
    assert adb.wait_for_ready_devices("fake") == ["first", "second"]
    assert adb.wait_for_ready_devices("fake", "second") == ["second"]
    calls: list[list[str]] = []

    def read(_adb: str, args: list[str], *, serial: str, timeout: int) -> str:
        assert serial == "second" and timeout == adb.ADB_TIMEOUT_PACKAGE
        calls.append(args)
        return "UserInfo{0:Owner:13}"

    def cancel(event: Progress) -> None:
        if event.stage == "profile":
            control.cancelled.set()

    control = AuditControl(cancel)
    monkeypatch.setattr(adb, "run_adb", read)
    with pytest.raises(AuditCancelled):
        adb.dump_android_state("fake", "second", tmp_path, control=control)
    assert calls == [["shell", "pm", "list", "users"]]
    assert capsys.readouterr().out == ""


def test_cli_uses_prompt_reviewed_at_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "packages_u0_enabled.txt").write_text(
        "package:com.example.news\n", encoding="utf-8"
    )
    template = tmp_path / "custom.md"
    template.write_text("reviewed", encoding="utf-8")
    config = tmp_path / "config.yml"
    config.write_text(
        "active_agent: fake\nagents:\n  fake: {kind: openai_compat, model: test}\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "wizard.py",
            "audit",
            "--skip-dump",
            str(tmp_path),
            "--config",
            str(config),
            "--prompt",
            str(template),
            "--dry-run",
        ],
    )
    sent: list[str] = []

    def approve(*_args: object, **_kwargs: object) -> bool:
        template.write_text("replacement", encoding="utf-8")
        return True

    def fake(_cfg: ApiAgentConfig, prompt: str) -> str:
        sent.append(prompt)
        return '{"safe_to_disable": [], "move_to_shelter": [], "manual_review": []}'

    monkeypatch.setattr(cli, "_confirm_provider_transmission", approve)
    monkeypatch.setattr(agent, "call_llm_api", fake)
    monkeypatch.setattr(cli, "find_adb", lambda: pytest.fail("Unexpected ADB discovery"))
    cli.main()
    assert len(sent) == 1 and sent[0].startswith("reviewed")
    assert (tmp_path / "audit_result.json").exists()
