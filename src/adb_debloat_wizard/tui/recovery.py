"""Browse local rollback files and execute a single explicitly confirmed restore."""

import asyncio
import shutil
from pathlib import Path

from rich.text import Text
from textual import events, work
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, DataTable, Static

from adb_debloat_wizard import recovery
from adb_debloat_wizard.adb import DeviceTargetError
from adb_debloat_wizard.i18n import t
from adb_debloat_wizard.models import RollbackRecord
from adb_debloat_wizard.presentation import (
    format_rollback_outcome,
    rollback_message,
    rollback_preview,
    rollback_summary,
)


class JournalBrowser(Screen[None]):
    def __init__(self) -> None:
        super().__init__()
        self.files: dict[str, Path] = {}
        self.table = DataTable[Text](cursor_type="row", zebra_stripes=True, id="records")
        self.notice = Static(markup=False, id="warning")

    def compose(self) -> ComposeResult:
        yield Static(t("restore.title"), classes="heading")
        yield Static(str(recovery.DEFAULT_RECOVERY_DIR.absolute()), markup=False)
        yield self.notice
        yield self.table
        yield Static(
            f"↵ {t('tui.open')}    R {t('tui.refresh')}    Esc {t('tui.back')}", classes="keys"
        )
        self.call_later(self.prepare)

    def prepare(self) -> None:
        self.table.add_column(t("restore.title"))
        self.reload()

    @work(exclusive=True)
    async def reload(self) -> None:
        self.files.clear()
        self.table.clear()
        self.notice.update(t("restore.loading"))
        try:
            files = await asyncio.to_thread(recovery.discover_recovery_files)
        except OSError:
            self.notice.update(t("restore.invalid"))
            return
        if not self.is_current:
            return
        self.notice.update("" if files else rollback_message("errors.no_rollback_file"))
        for path in files:
            self.files[str(path)] = path
            self.table.add_row(Text(path.name), key=str(path))
        self.table.focus()

    def returned(self, _: None) -> None:
        self.reload()

    def on_data_table_row_selected(  # unref: ignore[unused-method]
        self, event: DataTable.RowSelected
    ) -> None:
        event.stop()
        path = self.files.get(event.row_key.value or "")
        if self.is_current and path:
            self.app.push_screen(RollbackScreen(path), self.returned)

    def on_key(self, event: events.Key) -> None:  # unref: ignore[unused-method]
        if event.key == "escape":
            event.stop()
            self.dismiss()
        elif event.key == "r":
            event.stop()
            self.reload()


def _read(path: Path) -> tuple[RollbackRecord, str]:
    record = recovery.load_recovery_record(path)
    return record, rollback_preview(record)


def _execute(path: Path, record: RollbackRecord) -> tuple[str, str]:
    binary = shutil.which("adb")
    if not binary:
        return rollback_message("errors.adb_not_found"), ""
    try:
        # Keep the digest of the exact reviewed record. The engine rechecks it under lock.
        summary = recovery.execute_rollback_record(binary, record, path)
    except recovery.StaleRecoveryRecordError:
        return t("restore.stale"), ""
    except recovery.RecoveryLockError:
        return t("restore.locked"), ""
    except DeviceTargetError:
        return t("restore.target_error", serial=record.device_serial), ""
    status = rollback_summary(summary)
    if not summary.is_complete:
        status += "\n" + rollback_message("rollback.incomplete_exit", code=summary.exit_code)
    details = "\n".join(
        format_rollback_outcome(item, rollback_message) for item in summary.outcomes
    )
    return status, details


class RollbackScreen(Screen[None]):
    def __init__(self, path: Path) -> None:
        super().__init__()
        self.path = path.absolute()
        self.record: RollbackRecord | None = None
        self.running = False
        self.quit_requested = False
        self.cancel = Button(t("audit.cancel"), id="cancel")
        self.restore = Button(t("restore.apply"), id="restore", variant="error", disabled=True)
        self.status = Static(t("restore.loading"), markup=False, id="progress")
        self.body = Static(markup=False, id="entries")

    def compose(self) -> ComposeResult:
        yield Static(t("restore.title"), classes="heading")
        yield Static(str(self.path), markup=False, id="summary")
        with VerticalScroll(id="review"):
            yield self.body
        yield self.status
        with Horizontal(id="controls"):
            yield self.cancel
            yield self.restore
        self.call_later(self.load_preview)

    @work
    async def load_preview(self) -> None:
        self.cancel.focus()
        try:
            record, preview = await asyncio.to_thread(_read, self.path)
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            self.finish(t("restore.invalid"), "")
            return
        if not self.is_current:
            return
        self.query_one("#summary", Static).update(
            rollback_message(
                "rollback.panel",
                path=self.path,
                serial=record.device_serial,
                tx_id=record.transaction_id,
                date=record.created_at,
                count=len(record.entries),
                actions=", ".join(
                    f"{key}={value}"
                    for key, value in recovery.summarize_record_actions(record).items()
                )
                or "—",
            )
        )
        if not record.entries:
            self.finish(t("restore.empty"), preview)
            return
        self.body.update(preview)
        self.status.update(
            t("rollback.confirm", count=len(record.entries), serial=record.device_serial)
        )
        self.record = record
        self.restore.disabled = False
        self.cancel.focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:  # unref: ignore[unused-method]
        if self.running or not self.is_current:
            return
        if event.button is self.cancel:
            self.dismiss()
        elif event.button is self.restore and self.record is not None:
            record, self.record = self.record, None
            self.running = True
            self.restore.disabled = True
            self.cancel.disabled = True
            self.status.update(t("restore.running", serial=record.device_serial))
            self.execute(record)

    @work
    async def execute(self, record: RollbackRecord) -> None:
        try:
            status, details = await asyncio.to_thread(_execute, self.path, record)
        except Exception:
            # Do not expose worker locals or claim zero writes after a partial failure.
            status, details = t("restore.failed"), ""
        self.finish(status, details)
        if self.quit_requested:
            self.app.exit()

    def finish(self, status: str, details: str) -> None:
        self.running = False
        self.record = None
        self.status.update(status)
        self.body.update(details)
        self.query_one("#review", VerticalScroll).scroll_home(animate=False)
        self.restore.display = False
        self.cancel.label = t("tui.back")
        self.cancel.disabled = False
        self.cancel.focus()

    def defer_quit(self) -> None:
        self.quit_requested = True
        self.status.update(t("restore.quitting"))

    def on_key(self, event: events.Key) -> None:  # unref: ignore[unused-method]
        if event.key == "escape":
            event.stop()
            if not self.running:
                self.dismiss()
