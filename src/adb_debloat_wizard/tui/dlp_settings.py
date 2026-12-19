"""Session DLP controls and offline status. Only audits run Agent DLP."""

from pathlib import Path

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import Checkbox, Input, Select, Static

from adb_debloat_wizard.dlp import (
    DlpError,
    resolve_dlp_executable,
    resolve_dlp_policy_file,
    validate_proxy_url,
)
from adb_debloat_wizard.i18n import t
from adb_debloat_wizard.models import DlpConfig


def safe_proxy_url(url: str) -> str:
    """Never echo a misconfigured proxy URL containing credentials or a query."""
    try:
        host, port = validate_proxy_url(url)
    except DlpError:
        return ""
    scheme = url.strip().split(":", 1)[0].lower()
    address = f"[{host}]" if ":" in host else host
    return f"{scheme}://{address}:{port}"


def dlp_status(cfg: DlpConfig | None) -> str:
    if cfg is None:
        return t("dlp.unavailable")
    if cfg.mode == "off":
        return t("dlp.off")
    status = t("dlp.on", mode=cfg.mode)
    if cfg.mode == "proxy-required":
        address = safe_proxy_url(cfg.proxy_url) or t("dlp.invalid_url")
        status += f"  ·  {address}  ·  {cfg.proxy_expected_mode}"
    return status


def dlp_failure(reason: str) -> str:
    """Use known reasons only. Exception text may include untrusted configuration."""
    if reason == "missing_executable":
        return t("dlp.missing_executable")
    if reason in ("untrusted_executable", "exec_failed"):
        return t("dlp.executable")
    if reason == "missing_policy":
        return t("dlp.missing_policy")
    if reason == "invalid_proxy_url":
        return t("dlp.invalid_url")
    if reason == "invalid_ca_bundle":
        return t("dlp.invalid_ca")
    if reason in ("unsupported_provider", "unsupported_route"):
        return t("dlp.unsupported")
    if reason == "proxy_mode_mismatch":
        return t("dlp.mismatch")
    if reason.startswith("proxy_"):
        return t("dlp.unverified")
    return t("audit.dlp_failed")


def dashboard_dlp_status(cfg: DlpConfig | None) -> str:
    status = dlp_status(cfg)
    if cfg is None or cfg.mode == "off":
        return status
    try:
        resolve_dlp_executable(cfg.executable)
        if cfg.mode == "sanitize-required" or cfg.proxy_local_sanitize:
            resolve_dlp_policy_file(cfg.policy_file)
    except DlpError as exc:
        return f"{status}\n{dlp_failure(exc.reason)}"
    except (OSError, ValueError):
        return f"{status}\n{t('audit.dlp_failed')}"
    if cfg.mode == "proxy-required" and not _has_ca_file(cfg.ca_bundle):
        return f"{status}\n{t('dlp.invalid_ca')}"
    return f"{status}  ·  {t('dlp.pending')}"


def _has_ca_file(bundle: str | None) -> bool:
    path = Path((bundle or "").strip())
    try:
        return path.is_absolute() and path.is_file()
    except (OSError, ValueError):
        return False


class DlpFields(Vertical):
    def __init__(self, config: DlpConfig | None) -> None:
        super().__init__(id="dlp-fields", disabled=config is None)
        self.original = config
        cfg = config or DlpConfig()
        self.mode = Select(
            [
                (t("dlp.off"), "off"),
                ("sanitize-required", "sanitize-required"),
                ("proxy-required", "proxy-required"),
            ],
            value=cfg.mode,
            allow_blank=False,
            id="setting-dlp-mode",
        )
        self.executable = Input(cfg.executable, id="setting-dlp-executable")
        self.policy = Input(cfg.policy_file or "", id="setting-dlp-policy")
        self.url = Input(safe_proxy_url(cfg.proxy_url), id="setting-dlp-proxy-url")
        self.ca = Input(cfg.ca_bundle or "", id="setting-dlp-ca")
        self.expected = Select(
            [(mode, mode) for mode in ("dlp-only", "combined")],
            value=cfg.proxy_expected_mode,
            allow_blank=False,
            id="setting-dlp-expected",
        )
        self.sanitize = Checkbox(
            t("dlp.local_sanitize"), value=cfg.proxy_local_sanitize, id="setting-dlp-sanitize"
        )

    def compose(self) -> ComposeResult:
        yield Static(t("settings.dlp_mode"), classes="field-label")
        yield self.mode
        with Vertical(id="dlp-local"):
            yield Static(t("dlp.executable"), classes="field-label")
            yield self.executable
            yield Static(t("dlp.policy"), classes="field-label")
            yield self.policy
        with Vertical(id="dlp-proxy"):
            yield Static(t("dlp.url"), classes="field-label")
            yield self.url
            yield Static(t("dlp.ca"), classes="field-label")
            yield self.ca
            yield Static(t("dlp.expected"), classes="field-label")
            yield self.expected
            yield self.sanitize

    def on_mount(self) -> None:  # unref: ignore[unused-method]
        self._show_fields()

    def on_select_changed(self, event: Select.Changed) -> None:  # unref: ignore[unused-method]
        if event.select is self.mode:
            self._show_fields()

    def _show_fields(self) -> None:
        self.query_one("#dlp-local").display = self.mode.value != "off"
        self.query_one("#dlp-proxy").display = self.mode.value == "proxy-required"

    def collect(self) -> DlpConfig | None:
        cfg = self.original
        if cfg is None:
            return None
        values = cfg.model_dump()
        values["mode"] = self.mode.value
        if self.mode.value != "off":
            if not self.executable.value.strip():
                self.executable.focus()
                raise ValueError(t("dlp.executable"))
            values.update(
                executable=self.executable.value.strip(),
                policy_file=self.policy.value.strip() or None,
            )
        if self.mode.value == "proxy-required":
            if not safe_proxy_url(self.url.value):
                self.url.focus()
                raise ValueError(t("dlp.invalid_url"))
            values.update(
                proxy_url=self.url.value.strip(),
                ca_bundle=self.ca.value.strip() or None,
                proxy_expected_mode=self.expected.value,
                proxy_local_sanitize=self.sanitize.value,
            )
        return DlpConfig.model_validate(values)
