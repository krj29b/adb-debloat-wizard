"""Offline overview of recently saved audits."""

import asyncio
from pathlib import Path

from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import DataTable, Footer, Static

from adb_debloat_wizard.audit_workflow import AuditOptions, HistoryPolicy, Source
from adb_debloat_wizard.i18n import t
from adb_debloat_wizard.storage import resolve_db_path
from adb_debloat_wizard.tui.actions import Confirmation
from adb_debloat_wizard.tui.audit import AuditScreen
from adb_debloat_wizard.tui.browser import Browser
from adb_debloat_wizard.tui.dashboard import RecentAudits, history_preference, recent_audits
from adb_debloat_wizard.tui.devices import DevicePicker
from adb_debloat_wizard.tui.history_view import Location
from adb_debloat_wizard.tui.recovery import JournalBrowser, RollbackScreen

_HEIGHT_BREAKPOINTS = [(0, "compact"), (30, "tall")]


class Dashboard(App[None]):
    CSS_PATH = "app.tcss"
    VERTICAL_BREAKPOINTS = _HEIGHT_BREAKPOINTS
    ENABLE_COMMAND_PALETTE = False

    def __init__(
        self,
        config: Path | None,
        db: Path | None,
        *,
        audit: tuple[Path, AuditOptions] | None = None,
        recovery: Path | bool = False,
        harden: bool = False,
        live: tuple[AuditOptions, HistoryPolicy] | None = None,
    ) -> None:
        super().__init__()
        self.pending_audit = audit
        self.pending_live = live
        self.recovery = recovery
        self.harden = harden
        self.config_path = config
        self.db_override = db
        self.audits = RecentAudits("")
        self.bind("d", "devices", description=t("tui.devices"))
        self.bind("b", "recovery", description=t("restore.title"))
        self.bind("r", "reload", description=t("tui.refresh"))
        self.bind("q", "quit", description=t("tui.quit"))

    def compose(self) -> ComposeResult:
        with Horizontal(id="banner"):
            yield Static(t("cli.description"), id="title")
            yield Static(t("tui.read_only"), id="mode")
        with Vertical(id="overview"):
            yield Static(t("doctor.check_history_db"), classes="heading")
            yield Static(str(resolve_db_path(self.db_override).absolute()), markup=False, id="path")
            yield Static(id="preference")
        with Vertical(id="history"):
            yield Static(t("tui.recent"), classes="heading", id="recent")
            yield Static(id="notice", markup=False)
            yield Static(id="hint", markup=False)
            yield DataTable[Text](id="audits", cursor_type="row", zebra_stripes=True)
            yield Static(id="details", markup=False)
        yield Footer()
        self.call_later(self.prepare_history)

    def prepare_history(self) -> None:
        self.home = self.screen
        table = self.home.query_one(DataTable)
        table.add_columns(
            t("history.col_captured_at"),
            t("history.col_device_id"),
            t("history.col_audit_id"),
            t("history.col_packages"),
            t("history.col_findings"),
        )
        self.watch(
            table, "cursor_coordinate", lambda: self.show_details(table.cursor_row), init=False
        )
        if self.harden:
            self.push_screen(DevicePicker(None, HistoryPolicy()), self.after_audit)
        elif self.recovery:
            self.open_recovery(self.recovery)
        elif self.pending_live is not None:
            options, policy = self.pending_live
            self.pending_live = None
            self.push_screen(DevicePicker(options, policy), self.after_audit)
        elif self.pending_audit is None:
            self.action_reload()
        else:
            directory, options = self.pending_audit
            self.pending_audit = None
            self.push_screen(AuditScreen(Source(directory.absolute()), options), self.after_audit)

    def action_recovery(self) -> None:  # unref: ignore[unused-method]
        if self.screen is self.home:
            self.open_recovery(True)

    def open_recovery(self, route: Path | bool) -> None:
        screen = RollbackScreen(route) if isinstance(route, Path) else JournalBrowser()
        self.push_screen(screen, self.after_audit)

    def after_audit(self, _: None) -> None:
        self.action_reload()

    async def action_quit(self) -> None:
        if isinstance(self.screen, Confirmation) and self.screen.running:
            self.screen.stop(quit_app=True)
        elif isinstance(self.screen, RollbackScreen) and self.screen.running:
            self.screen.defer_quit()
        elif isinstance(self.screen, (AuditScreen, DevicePicker)) and self.screen.busy:
            self.screen.stop(quit_app=True)
        else:
            await super().action_quit()

    def action_devices(self) -> None:  # unref: ignore[unused-method]
        if self.screen is self.home:
            self.push_screen(Browser(self.db_override, Location("devices")))

    def on_data_table_row_selected(  # unref: ignore[unused-method]
        self, event: DataTable.RowSelected
    ) -> None:
        if self.screen is self.home:
            for row in self.audits.rows:
                if row.audit_id == event.row_key.value:
                    self.push_screen(
                        Browser(self.db_override, Location("snapshot", row.device_id, row.audit_id))
                    )
                    return

    @work(exclusive=True)
    async def action_reload(self) -> None:
        if self.screen is not self.home:
            return
        notice = self.home.query_one("#notice", Static)
        notice.update(t("tui.loading"))
        notice.display = True
        preference = await asyncio.to_thread(history_preference, self.config_path)
        audits = await asyncio.to_thread(recent_audits, self.db_override)
        self.home.query_one("#preference", Static).update(preference)
        self.show_audits(audits)

    def show_audits(self, audits: RecentAudits) -> None:
        self.home.query_one("#recent", Static).update(
            t("tui.recent") + (f"   ↵ {t('tui.open')}" if audits.rows else "")
        )
        table = self.home.query_one(DataTable)
        previous_row = table.cursor_row
        previous = self.audits.rows
        selected = previous[previous_row].audit_id if previous_row < len(previous) else None
        self.audits = audits
        table.clear()
        notice = self.home.query_one("#notice", Static)
        notice.update(audits.message)
        notice.display = bool(audits.message)
        hint = self.home.query_one("#hint", Static)
        hint.update(t("tui.save_hint"))
        hint.display = audits.show_save_hint
        table.display = bool(audits.rows)
        self.home.query_one("#details", Static).display = bool(audits.rows)
        if not audits.rows:
            return

        target = 0
        for index, row in enumerate(audits.rows):
            if row.audit_id == selected:
                target = index
            table.add_row(
                Text(row.captured_at.replace("T", " ", 1)[:19]),
                Text((row.device_alias or row.device_id)[:12]),
                Text(row.audit_id[:8]),
                Text(str(row.package_count)),
                Text(str(row.finding_count)),
                key=row.audit_id,
            )
        table.move_cursor(row=target)
        if self.screen is self.home:
            table.focus()
        self.show_details(target)

    def show_details(self, index: int) -> None:
        if index < len(self.audits.rows):
            row = self.audits.rows[index]
            self.home.query_one("#details", Static).update(
                f"{t('history.col_audit_id')}  {row.audit_id}\n"
                f"{t('history.col_device_id')}  {row.device_id}"
            )
