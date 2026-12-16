"""Headless consent, cancellation and import tests with a synthetic audit."""

import asyncio
import sys
from dataclasses import replace
from pathlib import Path
from threading import Event
from uuid import uuid4

import pytest
import questionary
from textual.widgets import Static

from adb_debloat_wizard import agent, cli, i18n
from adb_debloat_wizard.audit_workflow import AuditOptions, Source
from adb_debloat_wizard.llm_api import TransientProviderError
from adb_debloat_wizard.models import ApiAgentConfig, DlpConfig
from adb_debloat_wizard.progress import Progress
from adb_debloat_wizard.tui.app import Dashboard
from adb_debloat_wizard.tui.audit import AuditScreen


@pytest.fixture
def dashboard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Dashboard:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        questionary, "confirm", lambda *_a, **_k: pytest.fail("Unexpected CLI prompt")
    )
    monkeypatch.setattr(i18n, "TR", i18n.get_translator())
    i18n.set_language("en")
    source = tmp_path / "input"
    source.mkdir()
    (source / "packages_u0_enabled.txt").write_text(
        "package:com.example.original\n", encoding="utf-8"
    )
    (source / "audit_result.json").write_text("keep", encoding="utf-8")
    options = AuditOptions(
        "[red]test",
        ApiAgentConfig(
            kind="openai_compat",
            model="dummy",
            base_url="https://user:canary@example.org/v1?key=canary",
        ),
        DlpConfig(),
    )
    return Dashboard(None, tmp_path / "unused.db", audit=(source, options))


async def ready(app: Dashboard) -> AuditScreen:
    await app.workers.wait_for_complete()
    screen = app.screen
    assert isinstance(screen, AuditScreen)
    assert app.focused is screen.cancel_button
    assert not screen.send_button.disabled
    return screen


def test_decline_by_default_and_ignore_stale_progress(
    dashboard: Dashboard, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[str] = []
    monkeypatch.setattr(agent, "call_llm_api", lambda _, prompt: sent.append(prompt))

    async def exercise() -> None:
        async with dashboard.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            screen = await ready(dashboard)
            review = str(screen.query_one("#disclosure", Static).content)
            assert "[red]test" in review and "https://example.org/v1" in review
            assert "canary" not in review and "com.example.original" not in review
            status = screen.query_one("#progress", Static)
            question = status.content
            screen.receive(uuid4(), screen.source, Progress("exporting"))
            screen.receive(screen.operation, Source(tmp_path), Progress("exporting"))
            assert status.content == question
            await pilot.press("enter")
            await dashboard.workers.wait_for_complete()
            assert dashboard.screen is dashboard.home

    asyncio.run(exercise())
    assert not sent
    assert not (tmp_path / "audits").exists()
    assert not (tmp_path / "unused.db").exists()


def test_reconfirm_edits_then_export_frozen_import(
    dashboard: Dashboard, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[str] = []

    def fake(_cfg: ApiAgentConfig, prompt: str) -> str:
        sent.append(prompt)
        return '{"safe_to_disable": [], "move_to_shelter": [], "manual_review": []}'

    monkeypatch.setattr(agent, "call_llm_api", fake)

    async def exercise() -> None:
        async with dashboard.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            screen = await ready(dashboard)
            screen.options = replace(screen.options, retries=2)
            await pilot.press("tab", "enter")
            await pilot.pause(screen.send_button.active_effect_duration)
            await ready(dashboard)
            assert not sent
            assert "3 attempts" in str(screen.query_one("#disclosure", Static).content)
            (screen.source.directory / "packages_u0_enabled.txt").write_text(
                "package:com.example.changed\n", encoding="utf-8"
            )
            await pilot.press("tab", "enter")
            await dashboard.workers.wait_for_complete()
            assert screen.result is not None
            output = screen.result.output.absolute()
            assert output.parent == tmp_path / "audits"
            assert (output / "audit_result.json").is_file()
            assert (output / "audit_result.md").is_file()
            await pilot.press("escape")
            assert dashboard.screen is dashboard.home

    asyncio.run(exercise())
    assert (
        len(sent) == 1
        and "com.example.original" in sent[0]
        and "com.example.changed" not in sent[0]
    )
    assert (tmp_path / "input" / "audit_result.json").read_text(encoding="utf-8") == "keep"
    assert not (tmp_path / "unused.db").exists()


def test_cancel_inflight_request_stops_retries(
    dashboard: Dashboard, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    entered, release = Event(), Event()
    calls: list[str] = []

    def slow(_cfg: ApiAgentConfig, prompt: str) -> str:
        calls.append(prompt)
        entered.set()
        release.wait(timeout=10)
        raise TransientProviderError("private-canary")

    monkeypatch.setattr(agent, "call_llm_api", slow)

    async def exercise() -> None:
        async with dashboard.run_test() as pilot:
            await pilot.pause()
            screen = await ready(dashboard)
            try:
                await pilot.press("tab", "enter")
                assert await asyncio.to_thread(entered.wait, 3)
                await pilot.press("escape")
                assert screen.busy and screen.control.cancelled.is_set()
                assert screen.send_button.disabled
            finally:
                release.set()
            await dashboard.workers.wait_for_complete()
            assert screen.query_one("#progress", Static).content == i18n.t("audit.stopped")
            assert not screen.busy

    asyncio.run(exercise())
    assert len(calls) == 1
    assert not (tmp_path / "audits").exists()


def test_tui_dispatch_with_filters(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    received: list[tuple[Path, AuditOptions]] = []
    config = tmp_path / "config.yml"
    config.write_text(
        "active_agent: fake\nagents:\n  fake: {kind: openai_compat, model: test}\n",
        encoding="utf-8",
    )
    args = [
        "wizard.py",
        "tui",
        "--config",
        str(config),
        "--skip-dump",
        str(tmp_path),
        "--model",
        "chosen",
        "--redact",
        "private_dns_specifier",
        "--exclude-category",
        "device_admins",
    ]
    monkeypatch.setattr(sys, "argv", args)
    monkeypatch.setattr(
        "adb_debloat_wizard.tui.run_dashboard", lambda _p, _db, *, audit: received.append(audit)
    )
    cli.main()
    ((directory, options),) = received
    assert directory == tmp_path
    assert isinstance(options.agent, ApiAgentConfig) and options.agent.model == "chosen"
    assert options.redacted == ("private_dns_specifier",)
    assert options.excluded == ("device_admins",)
    assert not options.allow_writes
    args.append("--allow-writes")
    cli.main()
    assert received[-1][1].allow_writes
    args.append("--harden")
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 2
