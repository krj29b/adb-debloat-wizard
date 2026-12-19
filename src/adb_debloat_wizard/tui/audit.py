"""Review a frozen capture and explicitly approve one analysis from Textual."""

import asyncio
from dataclasses import replace
from pathlib import Path
from uuid import UUID, uuid4

import yaml
from pydantic import ValidationError
from textual import events, work
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, Static

from adb_debloat_wizard.audit_workflow import (
    AuditOptions,
    AuditResult,
    HistoryPolicy,
    PreparedAudit,
    Source,
    prepare_audit,
    run_approved_audit,
    select_provider,
)
from adb_debloat_wizard.config import ConfigNotFoundError, load_wrapper_config
from adb_debloat_wizard.dlp import DlpError
from adb_debloat_wizard.history import compute_prompt_template_hash
from adb_debloat_wizard.i18n import get_translator, set_language, t
from adb_debloat_wizard.models import DumpMetadata
from adb_debloat_wizard.presentation import provider_preview
from adb_debloat_wizard.progress import AuditCancelled, AuditControl, Progress
from adb_debloat_wizard.tui.dlp_settings import dlp_failure, dlp_status
from adb_debloat_wizard.tui.packages import PackageReview, source_label
from adb_debloat_wizard.tui.settings import DEFAULT_THEME, SessionSettings, SettingsScreen


def _profile_summary(request: PreparedAudit) -> str:
    capture = request.capture
    coverage = capture.dump_meta.profile_coverage if capture.dump_meta else {}
    profiles = capture.known_profiles | capture.packages_by_profile.keys()
    labels = [
        f"{profile} ({t('tui.uncertain')})"
        if coverage.get(profile) in ("partial", "unknown")
        else profile
        for profile in sorted(profiles)
    ]
    return f"{t('history.col_profiles')}  {', '.join(labels) or t('tui.unavailable')}"


def review_text(request: PreparedAudit, history: HistoryPolicy) -> str:
    panels = provider_preview(request.provider, request.bundle.preview, request.dlp_preview)
    digest = compute_prompt_template_hash(request.options.prompt, template_text=request.template)
    return "\n".join(
        (
            source_label(request.source),
            _profile_summary(request),
            t("live.save") if history.enabled else t("live.no_save"),
            *(panel.plain for panel in panels),
            t("audit.scope", digest=digest, attempts=request.options.retries + 1),
        )
    )


def _status(event: Progress, agent: str) -> str:
    if event.stage == "attempt":
        return t("step34.running", agent=agent, attempt=event.attempt, total=event.total)
    if event.stage == "provider_error":
        return t("audit.provider_failed")
    if event.stage == "validation_error":
        return t("errors.failed_report")
    if event.stage in ("exporting", "planning", "validated"):
        return t("audit.saving")
    return t("audit.preparing")


class AuditScreen(Screen[None]):
    def __init__(
        self, source: Source, options: AuditOptions, history: HistoryPolicy | None = None
    ) -> None:
        super().__init__()
        self.source = source
        self.options = options
        self.history = history if source.serial and history else HistoryPolicy()
        self.packages_button = Button(t("review.open"), id="packages", variant="primary")
        self.packages_button.display = False
        self.prepared: PreparedAudit | None = None
        self.result: AuditResult | None = None
        self.write_meta: DumpMetadata | None = None
        self.operation = uuid4()
        self.control = AuditControl()
        self.busy = True
        self.quit_requested = False
        self.dlp_failed = False
        self.settings_button = Button(t("settings.title"), id="settings", disabled=True)
        self.cancel_button = Button(t("audit.cancel"), id="cancel")
        self.send_button = Button(t("audit.send"), id="send", variant="primary", disabled=True)

    def compose(self) -> ComposeResult:
        yield Static(
            t("live.title") if self.source.serial else t("audit.title"),
            classes="heading",
            id="audit-heading",
        )
        yield Static(dlp_status(self.options.dlp), markup=False, id="dlp-status")
        with VerticalScroll(id="review"):
            yield Static(id="disclosure", markup=False)
        yield Static(t("audit.preparing"), id="progress", markup=False)
        with Horizontal(id="controls"):
            yield self.settings_button
            yield self.cancel_button
            yield self.send_button
            yield self.packages_button
        self.call_later(self.begin)

    def begin(self, approved: PreparedAudit | None = None) -> None:
        self.busy = True
        self.dlp_failed = False
        if approved is None:
            self.prepared = None
            self.query_one("#disclosure", Static).update("")
            self.query_one("#progress", Static).update(t("audit.preparing"))
            self.send_button.display = True
            self.cancel_button.label = t("audit.cancel")
        self.send_button.disabled = True
        self.settings_button.disabled = True
        self.cancel_button.focus()
        self.operation = uuid4()
        token = self.operation
        source = self.source

        def notify(event: Progress) -> None:
            self.app.call_from_thread(self.receive, token, source, event)

        self.control = AuditControl(notify)
        self.process(token, source, approved, self.control)

    def is_active_request(self, token: UUID, source: Source) -> bool:
        return self.is_current and token == self.operation and source == self.source

    def receive(self, token: UUID, source: Source, event: Progress) -> None:
        if self.is_active_request(token, source) and not self.control.cancelled.is_set():
            self.query_one("#progress", Static).update(_status(event, self.options.agent_name))

    @work(exclusive=True)
    async def process(
        self, token: UUID, source: Source, approved: PreparedAudit | None, control: AuditControl
    ) -> None:
        try:
            if approved is None:
                request = await asyncio.to_thread(prepare_audit, source, self.options, control)
                if self.is_active_request(token, source):
                    control.checkpoint()
                    self.offer(request)
            else:
                result = await asyncio.to_thread(
                    run_approved_audit,
                    approved,
                    control,
                    separate_output=source.serial is None,
                    history=self.history,
                )
                if self.is_active_request(token, source):
                    if approved.options.allow_writes:
                        self.write_meta = approved.capture.dump_meta
                    self.show_result(result)
        except Exception as exc:
            # Textual would otherwise render worker tracebacks with sensitive locals.
            if self.is_active_request(token, source):
                self.show_error(exc, preparing=approved is None)
        finally:
            if token == self.operation:
                self.busy = False
                if self.quit_requested:
                    self.app.exit()

    def show_result(self, result: AuditResult) -> None:
        self.result = result
        message = t("audit.done", directory=result.output.absolute())
        if result.history.saved:
            message += "\n" + t("live.saved")
        elif result.history.missing_key or result.history.error is not None:
            message += "\n" + t("live.warning")
        self.finish(message)
        self.packages_button.display = True
        self.packages_button.focus()

    def show_error(self, exc: Exception, *, preparing: bool) -> None:
        if self.control.cancelled.is_set() or isinstance(exc, AuditCancelled):
            self.finish(t("audit.stopped"))
        elif isinstance(exc, DlpError):
            self.dlp_failed = True
            self.query_one("#disclosure", Static).update(t("dlp.retry"))
            self.finish(dlp_failure(exc.reason))
        else:
            self.finish(t("audit.prepare_failed") if preparing else t("audit.failed"))

    def offer(self, request: PreparedAudit) -> None:
        self.query_one("#disclosure", Static).update(review_text(request, self.history))
        self.query_one("#progress", Static).update(
            t("step34.confirm_send", agent=request.provider.name)
        )
        self.prepared = request
        self.send_button.disabled = False
        self.settings_button.disabled = False
        self.cancel_button.focus()

    def finish(self, message: str) -> None:
        self.prepared = None
        self.query_one("#progress", Static).update(message)
        self.send_button.display = False
        self.settings_button.disabled = False
        self.cancel_button.label = t("tui.back")
        self.cancel_button.disabled = False
        self.cancel_button.focus()

    def stop(self, *, quit_app: bool = False) -> None:
        self.quit_requested |= quit_app
        self.control.cancelled.set()
        self.cancel_button.disabled = True
        self.query_one("#progress", Static).update(t("audit.stopping"))

    def back(self) -> None:
        if self.busy:
            self.stop()
        else:
            self.prepared = None
            self.dismiss()

    def review_closed(self, attempted: bool | None) -> None:
        if attempted:
            self.write_meta = None
            self.query_one("#progress", Static).update(t("changes.review_again"))

    def _open_settings(self) -> None:
        if self.busy:
            return
        config_path: Path | None = getattr(self.app, "config_path", None)
        db_override: Path | None = getattr(self.app, "db_override", None)
        session = getattr(
            self.app,
            "session",
            SessionSettings(
                language=get_translator().lang,
                theme=getattr(self.app, "theme", DEFAULT_THEME),
                provider=self.options.agent_name,
                history_enabled=self.history.enabled if self.source.serial else None,
            ),
        )
        current = replace(session, provider=self.options.agent_name, dlp=self.options.dlp)
        self.app.push_screen(
            SettingsScreen(config_path, db_override, current),
            self._settings_closed,
        )

    def _refresh_labels(self) -> None:
        self.query_one("#dlp-status", Static).update(dlp_status(self.options.dlp))
        self.query_one("#audit-heading", Static).update(
            t("live.title") if self.source.serial else t("audit.title")
        )
        self.settings_button.label = t("settings.title")
        self.send_button.label = t("audit.send")
        self.packages_button.label = t("review.open")
        self.cancel_button.label = (
            t("tui.back") if not self.send_button.display else t("audit.cancel")
        )

    def _settings_closed(self, updated: SessionSettings | None) -> None:
        if updated is None:
            self.cancel_button.focus()
            return
        previous = self.options
        try:
            self.options = self._updated_options(updated)
        except (ConfigNotFoundError, OSError, ValueError, ValidationError, yaml.YAMLError):
            self.query_one("#disclosure", Static).update("")
            self.finish(t("audit.prepare_failed"))
            return
        apply_fn = getattr(self.app, "apply_session_settings", None)
        if callable(apply_fn):
            apply_fn(updated)
        else:
            set_language(updated.language, warn_missing=False)
            self.app.theme = updated.theme
        self._refresh_labels()
        if self.source.serial and updated.history_enabled is not None:
            self.history = replace(self.history, enabled=updated.history_enabled)
        if self.result is None and (self.options != previous or self.dlp_failed):
            self.begin()
            return
        if self.prepared is not None:
            self.query_one("#disclosure", Static).update(review_text(self.prepared, self.history))
            self.query_one("#progress", Static).update(
                t("step34.confirm_send", agent=self.prepared.provider.name)
            )
        self.cancel_button.focus()

    def _updated_options(self, updated: SessionSettings) -> AuditOptions:
        options = replace(self.options, dlp=updated.dlp or self.options.dlp)
        if not updated.provider or updated.provider == options.agent_name:
            return options
        config_path: Path | None = getattr(self.app, "config_path", None)
        cfg = load_wrapper_config(config_path)
        name, agent_cfg = select_provider(cfg, updated.provider, None)
        return replace(options, agent_name=name, agent=agent_cfg)

    def on_button_pressed(self, event: Button.Pressed) -> None:  # unref: ignore[unused-method]
        if event.button is self.settings_button:
            self._open_settings()
        elif event.button is self.cancel_button:
            self.back()
        elif event.button is self.packages_button and self.result is not None:
            self.app.push_screen(
                PackageReview(self.source, self.result, self.write_meta), self.review_closed
            )
        elif event.button is self.send_button and self.prepared is not None and not self.busy:
            request, self.prepared = self.prepared, None
            if self.source != request.source or self.options != request.options:
                self.begin()
            else:
                self.begin(request)

    def on_key(self, event: events.Key) -> None:  # unref: ignore[unused-method]
        if event.key == "escape":
            event.stop()
            self.back()
        elif event.key == "s" and not self.busy:
            event.stop()
            self._open_settings()

    def on_unmount(self) -> None:  # unref: ignore[unused-method]
        self.control.cancelled.set()
