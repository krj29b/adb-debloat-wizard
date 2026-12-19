"""Explicit ADB selection for a read-only live audit."""

import asyncio
import shutil
from uuid import UUID, uuid4

from rich.text import Text
from textual import events, work
from textual.app import ComposeResult
from textual.screen import Screen
from textual.widgets import DataTable, Static

from adb_debloat_wizard import adb
from adb_debloat_wizard.audit_workflow import AuditOptions, HistoryPolicy, Source, capture_device
from adb_debloat_wizard.i18n import t
from adb_debloat_wizard.progress import AuditCancelled, AuditControl, Progress
from adb_debloat_wizard.tui.actions import Hardening
from adb_debloat_wizard.tui.audit import AuditScreen
from adb_debloat_wizard.tui.dlp_settings import dlp_status


def _discover() -> tuple[str | None, list[tuple[str, str]]]:
    binary = shutil.which("adb")
    return binary, adb.list_adb_devices(binary) if binary else []


def _capture(binary: str, serial: str, control: AuditControl) -> Source:
    control.checkpoint()
    adb.require_adb_device(binary, serial)
    return capture_device(binary, serial, control=control, dump=adb.dump_android_state)


class DevicePicker(Screen[None]):
    def __init__(self, options: AuditOptions | None, history: HistoryPolicy) -> None:
        super().__init__()
        self.options = options
        self.history = history
        self.binary: str | None = None
        self.devices: list[tuple[str, str]] = []
        self.table = DataTable[Text](cursor_type="row", zebra_stripes=True, id="records")
        self.status = Static(markup=False, id="warning")
        self.busy = False
        self.quit_requested = False
        self.control = AuditControl()
        self.operation = uuid4()

    def compose(self) -> ComposeResult:
        yield Static(t("live.choose") if self.options else t("cli.harden_help"), classes="heading")
        yield Static(t("review.dry") if self.options else t("changes.mode"), classes="heading")
        if self.options:
            yield Static(dlp_status(self.options.dlp), markup=False, id="dlp-status")
        yield self.status
        yield self.table
        yield Static(
            f"↵ {(t('live.capture') if self.options else t('tui.open'))}   R {t('tui.refresh')}   Esc {t('tui.back')}",
            classes="keys",
        )
        self.call_later(self.prepare)

    def prepare(self) -> None:
        self.table.add_columns(t("live.target"), t("tui.state"))
        self.start()

    def start(self, serial: str | None = None) -> None:
        if self.busy:
            return
        self.busy = True
        self.operation = token = uuid4()
        self.table.disabled = True
        self.status.update(
            t("step1.waiting") if serial is None else t("live.reading", serial=serial)
        )

        def notify(event: Progress) -> None:
            self.app.call_from_thread(self.progress, token, serial, event)

        self.control = AuditControl(notify)
        self.run_operation(token, serial, self.control)

    def progress(self, token: UUID, serial: str | None, event: Progress) -> None:
        if self.active(token) and not self.control.cancelled.is_set() and event.stage == "profile":
            self.status.update(f"{t('live.reading', serial=serial)}  ·  {event.profiles[0]}")

    def active(self, token: UUID) -> bool:
        return self.is_current and token == self.operation

    @work(exclusive=True)
    async def run_operation(self, token: UUID, serial: str | None, control: AuditControl) -> None:
        try:
            if serial is None:
                binary, devices = await asyncio.to_thread(_discover)
                control.checkpoint()
                if self.active(token):
                    self.show_devices(binary, devices)
            else:
                assert self.binary is not None and self.options is not None
                source = await asyncio.to_thread(_capture, self.binary, serial, control)
                control.checkpoint()
                if self.active(token) and source.serial == serial:
                    audit = AuditScreen(source, self.options, self.history)
                    await self.app.push_screen(audit, lambda _: self.audit_returned(audit))
        except (AuditCancelled, RuntimeError, OSError, ValueError):
            if self.active(token):
                self.status.update(
                    t("live.stopped") if control.cancelled.is_set() else t("live.failed")
                )
        finally:
            if self.operation == token:
                self.finish()

    def finish(self) -> None:
        self.busy = False
        self.table.disabled = False
        if self.quit_requested:
            self.app.exit()
        elif self.is_current:
            self.table.focus()

    def audit_returned(self, audit: AuditScreen) -> None:
        self.options = audit.options
        self.history = audit.history
        self.query_one("#dlp-status", Static).update(dlp_status(self.options.dlp))
        self.start()

    def returned(self, _: None) -> None:
        self.start()

    def show_devices(self, binary: str | None, devices: list[tuple[str, str]]) -> None:
        self.binary = binary
        self.devices = devices
        self.table.clear()
        for i, (serial, state) in enumerate(devices):
            self.table.add_row(Text(serial), Text(state), key=f"{self.operation}:{i}")
        if not binary:
            self.status.update(Text.from_markup(t("errors.adb_not_found")).plain)
        elif not devices:
            self.status.update(t("step1.no_device"))
        elif any(state == "unauthorized" for _, state in devices):
            self.status.update(Text.from_markup(t("step1.unauthorized")).plain)
        else:
            self.status.update("")

    def on_data_table_row_selected(  # unref: ignore[unused-method]
        self, event: DataTable.RowSelected
    ) -> None:
        event.stop()
        if self.busy or not self.is_current or event.cursor_row >= len(self.devices):
            return
        serial, state = self.devices[event.cursor_row]
        if event.row_key.value != f"{self.operation}:{event.cursor_row}":
            return
        if state == "device" and sum(target == serial for target, _ in self.devices) == 1:
            if self.options is None:
                self.app.push_screen(Hardening(serial), self.returned)
            else:
                self.start(serial)
        else:
            self.status.update(t("live.failed"))

    def stop(self, *, quit_app: bool = False) -> None:
        self.quit_requested |= quit_app
        self.control.cancelled.set()
        self.status.update(t("audit.stopping"))

    def on_key(self, event: events.Key) -> None:  # unref: ignore[unused-method]
        if event.key == "escape":
            event.stop()
            if self.busy:
                self.stop()
            else:
                self.dismiss()
        elif event.key == "r":
            event.stop()
            self.start()

    def on_unmount(self) -> None:  # unref: ignore[unused-method]
        self.control.cancelled.set()
