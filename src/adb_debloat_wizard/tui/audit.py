"""Review a frozen import and explicitly approve one analysis from Textual."""

import asyncio
from uuid import UUID, uuid4

from textual import events, work
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, Static

from adb_debloat_wizard.audit_workflow import (
    AuditOptions,
    AuditResult,
    PreparedAudit,
    Source,
    prepare_audit,
    run_approved_audit,
)
from adb_debloat_wizard.dlp import DlpError
from adb_debloat_wizard.history import compute_prompt_template_hash
from adb_debloat_wizard.i18n import t
from adb_debloat_wizard.presentation import provider_preview
from adb_debloat_wizard.progress import AuditCancelled, AuditControl, Progress


def review_text(request: PreparedAudit) -> str:
    panels = provider_preview(request.provider, request.bundle.preview, request.dlp_preview)
    digest = compute_prompt_template_hash(request.options.prompt, template_text=request.template)
    return "\n".join(
        (
            str(request.source.directory),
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
    def __init__(self, source: Source, options: AuditOptions) -> None:
        super().__init__()
        self.source = source
        self.options = options
        self.prepared: PreparedAudit | None = None
        self.result: AuditResult | None = None
        self.operation = uuid4()
        self.control = AuditControl()
        self.busy = True
        self.quit_requested = False
        self.cancel_button = Button(t("audit.cancel"), id="cancel")
        self.send_button = Button(t("audit.send"), id="send", variant="primary", disabled=True)

    def compose(self) -> ComposeResult:
        yield Static(t("audit.title"), classes="heading")
        with VerticalScroll(id="review"):
            yield Static(id="disclosure", markup=False)
        yield Static(t("audit.preparing"), id="progress", markup=False)
        with Horizontal(id="controls"):
            yield self.cancel_button
            yield self.send_button
        self.call_later(self.begin)

    def begin(self, approved: PreparedAudit | None = None) -> None:
        self.busy = True
        self.send_button.disabled = True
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
                    run_approved_audit, approved, control, separate_output=True
                )
                if self.is_active_request(token, source):
                    self.result = result
                    self.finish(t("audit.done", directory=result.output.absolute()))
        except Exception as exc:
            # Textual would otherwise render worker tracebacks with sensitive locals.
            if self.is_active_request(token, source):
                self.show_error(exc, preparing=approved is None)
        finally:
            if token == self.operation:
                self.busy = False
                if self.quit_requested:
                    self.app.exit()

    def show_error(self, exc: Exception, *, preparing: bool) -> None:
        if self.control.cancelled.is_set() or isinstance(exc, AuditCancelled):
            self.finish(t("audit.stopped"))
        elif isinstance(exc, DlpError):
            self.finish(t("audit.dlp_failed"))
        else:
            self.finish(t("audit.prepare_failed") if preparing else t("audit.failed"))

    def offer(self, request: PreparedAudit) -> None:
        self.query_one("#disclosure", Static).update(review_text(request))
        self.query_one("#progress", Static).update(
            t("step34.confirm_send", agent=request.provider.name)
        )
        self.prepared = request
        self.send_button.disabled = False
        self.cancel_button.focus()

    def finish(self, message: str) -> None:
        self.prepared = None
        self.query_one("#progress", Static).update(message)
        self.send_button.display = False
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

    def on_button_pressed(self, event: Button.Pressed) -> None:  # unref: ignore[unused-method]
        if event.button is self.cancel_button:
            self.back()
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

    def on_unmount(self) -> None:  # unref: ignore[unused-method]
        self.control.cancelled.set()
