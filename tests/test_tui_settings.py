"""Headless Textual tests for in-session settings, themes, locales, and consent invalidation."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from textual.widgets import Button, Input, Select, Static

from adb_debloat_wizard import i18n
from adb_debloat_wizard.audit_workflow import AuditOptions, select_provider
from adb_debloat_wizard.config import load_bundled_config_text, load_wrapper_config
from adb_debloat_wizard.models import DlpConfig
from adb_debloat_wizard.tui.app import Dashboard
from adb_debloat_wizard.tui.audit import AuditScreen
from adb_debloat_wizard.tui.dlp_settings import dashboard_dlp_status, dlp_failure
from adb_debloat_wizard.tui.settings import (
    DEFAULT_THEME,
    SUPPORTED_LANGUAGES,
    SessionSettings,
    SettingsScreen,
    format_environment_summary,
    inspect_environment,
)


def _write_synthetic_dump(dump_dir: Path) -> None:
    dump_dir.mkdir(parents=True, exist_ok=True)
    (dump_dir / "users.txt").write_text("UserInfo{0:Owner:c13} running\n", encoding="utf-8")
    (dump_dir / "packages_u0_enabled.txt").write_text(
        "package:com.example.bloat\n", encoding="utf-8"
    )
    (dump_dir / "packages_u0_disabled.txt").write_text("", encoding="utf-8")
    (dump_dir / "packages_u0_all.txt").write_text("package:com.example.bloat\n", encoding="utf-8")


def test_environment_hides_secrets_and_reads_without_side_effects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = tmp_path / "data"
    monkeypatch.setenv("ADB_DEBLOAT_WIZARD_DATA_DIR", str(data))
    monkeypatch.setenv("OPENAI_API_KEY", "sk-canary-secret-9999")
    monkeypatch.setattr(i18n, "TR", i18n.Translator("en"))

    config = tmp_path / "config.yml"
    config.write_text(
        load_bundled_config_text()
        + "\nagents:\n"
        + "  api_one:\n"
        + "    kind: openai_compat\n"
        + "    model: gpt-5-mini\n"
        + "    api_key_env: OPENAI_API_KEY\n"
        + "  cli_one:\n"
        + "    kind: cli\n"
        + "    command: ['codex', 'exec']\n"
        + "    input_mode: stdin\n"
        + "    env:\n"
        + "      PRIVATE_TOKEN: 'cli-secret-token-777'\n"
        + "active_agent: api_one\n",
        encoding="utf-8",
    )
    before_config = config.read_bytes()

    session = SessionSettings(language="en", theme=DEFAULT_THEME)
    env = inspect_environment(config, None, session)
    summary = format_environment_summary(env)

    assert env.config_ok is True
    assert env.active_provider == "api_one"
    assert str(config) in summary
    assert str(data / "history.sqlite3") in summary
    assert "OPENAI_API_KEY" in summary
    assert "sk-canary-secret-9999" not in summary
    assert "cli-secret-token-777" not in summary
    assert not data.exists()
    assert config.read_bytes() == before_config


def test_settings_keyboard_mouse_themes_locales_and_focus(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = tmp_path / "data"
    monkeypatch.setenv("ADB_DEBLOAT_WIZARD_DATA_DIR", str(data))
    monkeypatch.setattr(i18n, "TR", i18n.Translator("en"))

    config = tmp_path / "config.yml"
    config.write_text(load_bundled_config_text(), encoding="utf-8")
    before_config = config.read_bytes()

    async def exercise() -> None:
        app = Dashboard(config, None)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            assert app.theme == "wizard-dark"

            # Open Settings via keyboard and cancel with Escape
            await pilot.press("s")
            await pilot.pause()
            assert isinstance(app.screen, SettingsScreen)
            await pilot.press("escape")
            await pilot.pause()
            assert app.screen is app.home
            assert app.theme == "wizard-dark"

            # Open Settings, change language, theme, and history, then apply via mouse click
            await pilot.press("s")
            await pilot.pause()
            screen = app.screen
            assert isinstance(screen, SettingsScreen)
            screen.query_one("#setting-language", Select).value = "de"
            screen.query_one("#setting-theme", Select).value = "wizard-light"
            screen.query_one("#setting-history", Select).value = "enabled"
            await pilot.click("#apply")
            await pilot.pause()
            await app.workers.wait_for_complete()

            assert app.screen is app.home
            assert i18n.get_translator().lang == "de"
            assert app.theme == "wizard-light"
            assert app.query_one("#title", Static).content == i18n.t("cli.description")
            assert app.query_one("#preference", Static).content == i18n.t("tui.enabled")

            # Resize to 120x40 and verify all 6 locales + high-contrast theme render cleanly
            await pilot.resize_terminal(120, 40)
            for lang_code, _ in SUPPORTED_LANGUAGES:
                await pilot.press("s")
                await pilot.pause()
                assert isinstance(app.screen, SettingsScreen)
                app.screen.query_one("#setting-language", Select).value = lang_code
                app.screen.query_one("#setting-theme", Select).value = "wizard-high-contrast"
                await pilot.click("#apply")
                await pilot.pause()
                await app.workers.wait_for_complete()
                assert i18n.get_translator().lang == lang_code
                assert app.theme == "wizard-high-contrast"
                assert app.query_one("#mode", Static).content == i18n.t("tui.read_only")

            await pilot.press("q")

    asyncio.run(exercise())
    assert config.read_bytes() == before_config
    assert not data.exists()


def test_provider_change_invalidates_consent_and_requires_fresh_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(i18n, "TR", i18n.Translator("en"))
    dump_dir = tmp_path / "dump"
    _write_synthetic_dump(dump_dir)

    config = tmp_path / "config.yml"
    config.write_text(
        "language: en\n"
        "active_agent: provider_a\n"
        "agents:\n"
        "  provider_a:\n"
        "    kind: openai_compat\n"
        "    model: model-alpha\n"
        "    api_key_env: OPENAI_API_KEY\n"
        "  provider_b:\n"
        "    kind: anthropic\n"
        "    model: model-beta\n"
        "    api_key_env: ANTHROPIC_API_KEY\n",
        encoding="utf-8",
    )

    provider_calls: list[str] = []

    def fake_run_approved(*args: object, **kwargs: object) -> object:
        provider_calls.append("called")
        raise AssertionError("Provider must not be called without explicit approval")

    monkeypatch.setattr("adb_debloat_wizard.tui.audit.run_approved_audit", fake_run_approved)

    cfg = load_wrapper_config(config)
    agent_name, agent_cfg = select_provider(cfg, "provider_a", None)
    options = AuditOptions(agent_name=agent_name, agent=agent_cfg, dlp=DlpConfig())

    async def exercise() -> None:
        app = Dashboard(config, None, audit=(dump_dir, options))
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()

            audit_screen = app.screen
            assert isinstance(audit_screen, AuditScreen)
            assert audit_screen.prepared is not None
            assert not audit_screen.query_one("#send", Button).disabled
            assert "provider_a" in str(audit_screen.query_one("#disclosure", Static).content)

            # Open Settings from AuditScreen and switch provider to provider_b
            await pilot.click("#settings")
            await pilot.pause()
            settings_screen = app.screen
            assert isinstance(settings_screen, SettingsScreen)
            settings_screen.query_one("#setting-provider", Select).value = "provider_b"
            await pilot.click("#apply")
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()

            # Provider must NOT have been called; preview must be freshly prepared for provider_b
            assert provider_calls == []
            assert isinstance(app.screen, AuditScreen)
            assert app.screen.options.agent_name == "provider_b"
            assert app.screen.prepared is not None
            assert app.screen.prepared.options.agent_name == "provider_b"
            assert "provider_b" in str(app.screen.query_one("#disclosure", Static).content)
            assert not app.screen.query_one("#send", Button).disabled

            # Escape cancels without calling provider
            await pilot.press("escape")
            await pilot.pause()
            await pilot.press("q")

    asyncio.run(exercise())
    assert provider_calls == []


def test_settings_with_missing_config_disables_provider_gracefully(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(i18n, "TR", i18n.Translator("en"))
    missing_cfg = tmp_path / "does-not-exist.yml"

    async def exercise() -> None:
        app = Dashboard(missing_cfg, None)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.press("s")
            await pilot.pause()
            assert isinstance(app.screen, SettingsScreen)
            assert app.screen.query_one("#setting-provider", Select).disabled is True
            summary = str(app.screen.query_one("#effective-summary", Static).content)
            assert i18n.t("settings.config_unavailable") in summary
            await pilot.press("escape")
            await pilot.pause()
            assert app.screen is app.home
            await pilot.press("q")

    asyncio.run(exercise())


def test_dlp_missing_executable_retry_and_consent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(i18n, "TR", i18n.Translator("en"))
    dump = tmp_path / "dump"
    _write_synthetic_dump(dump)
    config = tmp_path / "config.yml"
    config.write_text(load_bundled_config_text(), encoding="utf-8")
    cfg = load_wrapper_config(config)
    missing = str(tmp_path / "missing-agent-dlp")
    required = DlpConfig(mode="sanitize-required", executable=missing, timeout_seconds=27)
    options = AuditOptions(*select_provider(cfg, "codex", None), dlp=required)
    calls: list[str] = []
    monkeypatch.setattr(
        "adb_debloat_wizard.tui.audit.run_approved_audit", lambda *a, **kw: calls.append("sent")
    )

    async def exercise() -> None:
        app = Dashboard(config, None, audit=(dump, options))
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            audit = app.screen
            assert isinstance(audit, AuditScreen)
            assert audit.prepared is None and not audit.send_button.display
            assert audit.query_one("#progress", Static).content == i18n.t("dlp.missing_executable")
            await pilot.press("s")
            assert app.screen.query_one("#setting-dlp-mode", Select).value == required.mode
            assert app.screen.query_one("#setting-dlp-executable", Input).value == missing
            assert app.focused is app.screen.query_one("#setting-dlp-mode", Select)
            await pilot.press("enter", "up", "enter")
            assert app.screen.query_one("#setting-dlp-mode", Select).value == "off"
            await pilot.click("#apply")
            await pilot.pause()
            await app.workers.wait_for_complete()
            assert audit.send_button.display and not audit.send_button.disabled
            assert audit.cancel_button.has_focus
            assert audit.prepared is not None
            assert audit.prepared.options.dlp == required.model_copy(update={"mode": "off"})
            assert audit.query_one("#dlp-status", Static).content == i18n.t("dlp.off")

            await pilot.press("s")
            app.screen.query_one("#setting-dlp-mode", Select).value = required.mode
            await pilot.click("#apply")
            await pilot.pause()
            await app.workers.wait_for_complete()
            assert audit.prepared is None and audit.send_button.disabled
            assert audit.options.dlp == required
            await pilot.press("escape")
            await app.workers.wait_for_complete()
            assert required.mode in str(app.home.query_one("#dlp-status", Static).content)
            assert calls == []

    asyncio.run(exercise())


def test_dashboard_proxy_settings_are_local_and_redacted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(i18n, "TR", i18n.Translator("en"))
    config = tmp_path / "config.yml"
    config.write_text(load_bundled_config_text(), encoding="utf-8")
    before = config.read_bytes()
    dlp = DlpConfig(mode="proxy-required", proxy_url="http://user:canary@localhost:8080")

    async def exercise() -> None:
        app = Dashboard(config, None, dlp=dlp)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            status = app.home.query_one("#dlp-status", Static)
            assert "canary" not in str(status.content)
            await pilot.press("s")
            screen = app.screen
            assert "canary" not in str(screen.query_one("#effective-summary", Static).content)
            url = screen.query_one("#setting-dlp-proxy-url", Input)
            assert url.value == ""
            url.value = "http://example.org:8080"
            await pilot.click("#apply")
            assert app.screen is screen
            url.value = "http://127.0.0.1:8081"
            screen.query_one("#setting-dlp-expected", Select).value = "combined"
            screen.query_one("#setting-dlp-ca", Input).value = str(tmp_path / "ca.pem")
            await pilot.pause(0.35)
            await pilot.click("#apply")
            await pilot.pause()
            await app.workers.wait_for_complete()
            assert app.screen is app.home
            assert "http://127.0.0.1:8081" in str(status.content)
            assert "combined" in str(status.content)
            assert app.session.dlp and app.session.dlp.ca_bundle == str(tmp_path / "ca.pem")
            await pilot.press("s")
            app.screen.query_one("#setting-dlp-mode", Select).value = "off"
            await pilot.press("escape")
            assert app.session.dlp.mode == "proxy-required"
            assert config.read_bytes() == before

    asyncio.run(exercise())


def test_dlp_status_does_not_execute_or_echo_diagnostics(tmp_path: Path) -> None:
    cfg = DlpConfig(mode="sanitize-required", executable=str(Path(__file__).absolute()))
    assert i18n.t("dlp.pending") in dashboard_dlp_status(cfg)
    cfg.policy_file = str(tmp_path / "absent")
    assert i18n.t("dlp.missing_policy") in dashboard_dlp_status(cfg)
    assert dlp_failure("proxy_mode_mismatch") == i18n.t("dlp.mismatch")
    assert dlp_failure("proxy_unverified") == i18n.t("dlp.unverified")
    assert dlp_failure("unsupported_provider") == i18n.t("dlp.unsupported")
    assert dlp_failure("canary-secret") == i18n.t("audit.dlp_failed")
