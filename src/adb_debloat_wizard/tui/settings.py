"""In-session TUI settings, themes, and secret-free environment inspection."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import ValidationError
from textual import events
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.theme import Theme
from textual.widgets import Button, Select, Static

from adb_debloat_wizard.config import ConfigNotFoundError, load_config_text, load_wrapper_config
from adb_debloat_wizard.i18n import t
from adb_debloat_wizard.models import ApiAgentConfig, CliAgentConfig, DlpConfig, WrapperConfig
from adb_debloat_wizard.recovery import DEFAULT_RECOVERY_DIR
from adb_debloat_wizard.storage import resolve_db_path, resolve_key_path
from adb_debloat_wizard.tui.dlp_settings import DlpFields, dlp_status

SUPPORTED_LANGUAGES: tuple[tuple[str, str], ...] = (
    ("en", "English (en)"),
    ("de", "Deutsch (de)"),
    ("es", "Español (es)"),
    ("fr", "Français (fr)"),
    ("it", "Italiano (it)"),
    ("pl", "Polski (pl)"),
)

DEFAULT_THEME = "wizard-dark"

THEMES: tuple[Theme, ...] = (
    Theme(
        name="wizard-dark",
        primary="#294459",
        secondary="#b6cadd",
        accent="#78ebcc",
        warning="#ffce8a",
        foreground="#e0e9f2",
        background="#101923",
        surface="#162739",
        panel="#193247",
        dark=True,
    ),
    Theme(
        name="wizard-light",
        primary="#8aa8c2",
        secondary="#334e68",
        accent="#0b6b59",
        warning="#8a4b08",
        foreground="#102130",
        background="#f4f7fa",
        surface="#e6eef5",
        panel="#d6e4f0",
        dark=False,
    ),
    Theme(
        name="wizard-high-contrast",
        primary="#ffffff",
        secondary="#e6e6e6",
        accent="#00ffaa",
        warning="#ffdd00",
        foreground="#ffffff",
        background="#000000",
        surface="#0d0d0d",
        panel="#1a1a1a",
        dark=True,
    ),
)

THEME_LABEL_KEYS: tuple[tuple[str, str], ...] = (
    ("wizard-dark", "settings.theme_dark"),
    ("wizard-light", "settings.theme_light"),
    ("wizard-high-contrast", "settings.theme_high_contrast"),
)


@dataclass(frozen=True, slots=True)
class SessionSettings:
    language: str
    theme: str = DEFAULT_THEME
    provider: str | None = None
    history_enabled: bool | None = None
    dlp: DlpConfig | None = None


@dataclass(frozen=True, slots=True)
class EffectiveEnvironment:
    config_source: str
    config_ok: bool
    available_providers: tuple[str, ...]
    active_provider: str | None
    provider_summary: str
    dlp: DlpConfig | None
    history_enabled: bool
    db_path: Path
    key_path: Path
    key_present: bool | None
    recovery_dir: Path


def _describe_provider_redacted(cfg: WrapperConfig, agent_name: str) -> str:
    agent = cfg.agents.get(agent_name)
    if isinstance(agent, CliAgentConfig):
        return f"{agent_name} (cli, {agent.command[0]})"
    if isinstance(agent, ApiAgentConfig):
        if agent.api_key_env is None:
            key_state = t("settings.key_not_required")
        elif os.environ.get(agent.api_key_env, "").strip():
            key_state = t("settings.env_set", env_var=agent.api_key_env)
        else:
            key_state = t("settings.env_missing", env_var=agent.api_key_env)
        return f"{agent_name} ({agent.kind}, {agent.model}, {key_state})"
    return t("tui.unavailable")


def inspect_environment(
    config_path: Path | None,
    db_override: Path | None,
    session: SessionSettings,
) -> EffectiveEnvironment:
    """Inspect effective config and storage paths read-only without exposing secrets."""
    db_path = resolve_db_path(db_override).absolute()
    key_path = resolve_key_path().absolute()
    recovery_dir = DEFAULT_RECOVERY_DIR.resolve()
    try:
        key_present = key_path.is_file()
    except OSError:
        key_present = None

    try:
        _, source = load_config_text(config_path)
        cfg = load_wrapper_config(config_path)
    except (ConfigNotFoundError, OSError, ValueError, ValidationError, yaml.YAMLError):
        fallback_source = str(config_path) if config_path is not None else t("tui.config_error")
        return EffectiveEnvironment(
            config_source=f"{fallback_source} ({t('tui.config_error')})",
            config_ok=False,
            available_providers=(),
            active_provider=session.provider,
            provider_summary=t("settings.config_unavailable"),
            dlp=session.dlp,
            history_enabled=bool(session.history_enabled),
            db_path=db_path,
            key_path=key_path,
            key_present=key_present,
            recovery_dir=recovery_dir,
        )

    providers = tuple(cfg.agents.keys())
    active = session.provider if session.provider in cfg.agents else cfg.active_agent
    history = cfg.history.enabled if session.history_enabled is None else session.history_enabled
    return EffectiveEnvironment(
        config_source=source,
        config_ok=True,
        available_providers=providers,
        active_provider=active,
        provider_summary=_describe_provider_redacted(cfg, active),
        dlp=session.dlp or cfg.dlp,
        history_enabled=history,
        db_path=db_path,
        key_path=key_path,
        key_present=key_present,
        recovery_dir=recovery_dir,
    )


def format_environment_summary(env: EffectiveEnvironment) -> str:
    key_status = t("db.key_present") if env.key_present else t("db.key_missing")
    if env.key_present is None:
        key_status = t("tui.key_warning")
    history_status = t("tui.enabled") if env.history_enabled else t("tui.disabled")
    return "\n".join(
        (
            f"{t('settings.config_source')}  {env.config_source}",
            f"{t('settings.provider_detail')}  {env.provider_summary}",
            dlp_status(env.dlp),
            f"{t('settings.history')}  {history_status}",
            f"{t('settings.history_db')}  {env.db_path}",
            f"{t('settings.identity_key')}  {env.key_path} ({key_status})",
            f"{t('settings.recovery_dir')}  {env.recovery_dir}",
        )
    )


def _language_value(code: str) -> str:
    known = {lang for lang, _ in SUPPORTED_LANGUAGES}
    return code if code in known else "en"


def _theme_value(name: str) -> str:
    known = {theme for theme, _ in THEME_LABEL_KEYS}
    return name if name in known else DEFAULT_THEME


class SettingsScreen(Screen[SessionSettings | None]):
    def __init__(
        self,
        config_path: Path | None,
        db_override: Path | None,
        session: SessionSettings,
    ) -> None:
        super().__init__()
        self.config_path = config_path
        self.db_override = db_override
        self.session = session
        self.env = inspect_environment(config_path, db_override, session)

        self.language_select: Select[str] = Select(
            [(label, code) for code, label in SUPPORTED_LANGUAGES],
            value=_language_value(session.language),
            allow_blank=False,
            id="setting-language",
        )
        self.theme_select: Select[str] = Select(
            [(t(key), name) for name, key in THEME_LABEL_KEYS],
            value=_theme_value(session.theme),
            allow_blank=False,
            id="setting-theme",
        )
        provider_options = [(name, name) for name in self.env.available_providers]
        provider_value = (
            self.env.active_provider
            if self.env.active_provider in self.env.available_providers
            else Select.NULL
        )
        self.provider_select: Select[str] = Select(
            provider_options,
            value=provider_value,
            allow_blank=not provider_options,
            prompt=t("settings.config_unavailable"),
            disabled=not provider_options,
            id="setting-provider",
        )
        self.history_select: Select[str] = Select(
            [(t("tui.enabled"), "enabled"), (t("tui.disabled"), "disabled")],
            value="enabled" if self.env.history_enabled else "disabled",
            allow_blank=False,
            id="setting-history",
        )
        self.dlp_fields = DlpFields(self.env.dlp)
        self.cancel_button = Button(t("audit.cancel"), id="cancel")
        self.apply_button = Button(t("settings.apply"), id="apply", variant="primary")

    def compose(self) -> ComposeResult:
        yield Static(t("settings.title"), classes="heading")
        yield Static(t("settings.session_note"), id="session-note", markup=False)
        with VerticalScroll(id="settings-body"):
            with Horizontal(id="appearance"):
                with Vertical():
                    yield Static(t("settings.language"), classes="field-label")
                    yield self.language_select
                with Vertical():
                    yield Static(t("settings.theme"), classes="field-label")
                    yield self.theme_select
            yield Static(t("settings.provider"), classes="field-label")
            yield self.provider_select
            yield self.dlp_fields
            yield Static(t("settings.history"), classes="field-label")
            yield self.history_select
            yield Static(t("settings.effective_heading"), classes="heading")
            yield Static(
                format_environment_summary(self.env),
                id="effective-summary",
                markup=False,
            )
        with Horizontal(id="controls"):
            yield self.cancel_button
            yield self.apply_button
        yield Static(
            f"Tab {t('settings.next_field')}   ↵ {t('settings.apply')}   Esc {t('audit.cancel')}",
            classes="keys",
        )

    def on_mount(self) -> None:  # unref: ignore[unused-method]
        if self.env.dlp and self.env.dlp.mode != "off":
            self.dlp_fields.mode.focus()
        else:
            self.language_select.focus()

    def _collect_settings(self) -> SessionSettings:
        lang = str(self.language_select.value)
        theme = str(self.theme_select.value)
        provider_val = self.provider_select.value
        provider = (
            str(provider_val)
            if isinstance(provider_val, str) and provider_val in self.env.available_providers
            else self.session.provider
        )
        history_enabled = str(self.history_select.value) == "enabled"
        return SessionSettings(
            language=lang,
            theme=theme,
            provider=provider,
            history_enabled=history_enabled,
            dlp=self.dlp_fields.collect(),
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:  # unref: ignore[unused-method]
        if event.button is self.cancel_button:
            self.dismiss(None)
        elif event.button is self.apply_button:
            try:
                updated = self._collect_settings()
            except ValidationError:
                self.notify(t("audit.dlp_failed"), severity="error")
            except ValueError as exc:
                self.notify(str(exc), severity="error")
            else:
                self.dismiss(updated)

    def on_key(self, event: events.Key) -> None:  # unref: ignore[unused-method]
        if event.key == "escape":
            event.stop()
            self.dismiss(None)
