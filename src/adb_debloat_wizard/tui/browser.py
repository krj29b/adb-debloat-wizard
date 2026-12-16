"""Textual history screens. Each screen keeps its table and filters on Back."""

import asyncio
from pathlib import Path

from rich.text import Text
from textual import events, work
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.screen import Screen
from textual.widgets import DataTable, Input, Static

from adb_debloat_wizard.i18n import t
from adb_debloat_wizard.tui.history_view import Location, Page, Row, read_page

_DETAIL_BINDINGS = [("escape", "dismiss")]


class Detail(Screen[None]):
    BINDINGS = _DETAIL_BINDINGS

    def __init__(self, detail: str) -> None:
        super().__init__()
        self.detail = detail

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="full-detail"):
            yield Static(self.detail, markup=False)
        yield Static(f"Esc  {t('tui.back')}", classes="keys")


_WIDTH_BREAKPOINTS = [(0, "narrow"), (110, "wide")]

# Preserve both sides of comparisons at 80 columns. The detail view keeps full values.
_CELL_LIMITS = {
    "devices": (21, 14, 12, 21),
    "audits": (20, 10, 11, 10, 10),
    "choose": (20, 10, 11, 10, 10),
    "snapshot": (7, 26, 11, 10, 9),
    "diff": (7, 16, 19, 10, 10),
}


class Browser(Screen[None]):
    HORIZONTAL_BREAKPOINTS = _WIDTH_BREAKPOINTS

    def __init__(self, db: Path | None, location: Location) -> None:
        super().__init__()
        self.db = db
        self.location = location
        self.page: Page | None = None
        self.visible_rows: list[Row] = []
        self.order: int | None = None
        self.reverse = False
        self.table = DataTable[Text](cursor_type="row", zebra_stripes=True, id="records")
        self.search = Input(placeholder=t("tui.search"), id="search", compact=True)

    def compose(self) -> ComposeResult:
        yield Static(t("tui.loading"), markup=False, id="summary")
        yield Static(markup=False, id="warning")
        yield self.search
        yield Static(id="count", markup=False)
        with Horizontal(id="results"):
            yield self.table
            with VerticalScroll(id="preview"):
                yield Static(id="description", markup=False)
        keys = [
            f"Esc {t('tui.back')}",
            f"↵ {t('tui.open')}",
            f"/ {t('tui.search')}",
            f"S/V {t('tui.sort')}",
        ]
        if self.location.kind in ("audits", "snapshot"):
            keys.append(f"C {t('tui.compare')}")
        keys.append(f"R {t('tui.refresh')}")
        yield Static("  ".join(keys), classes="keys")
        self.call_later(self.prepare)

    def prepare(self) -> None:
        self.search.display = False
        self.query_one("#results").display = False
        self.watch(self.table, "cursor_coordinate", self.describe, init=False)
        self.watch(self.search, "value", self.populate, init=False)
        self.reload()

    @work(exclusive=True)
    async def reload(self) -> None:
        if self.page is None:
            self.query_one("#warning", Static).update("")
        page, warning = await asyncio.to_thread(read_page, self.db, self.location)
        if not self.is_current:
            return
        self.page = page
        self.query_one("#warning", Static).update(warning)
        self.query_one("#summary", Static).update(
            page.heading if page else t("history.audits_title")
        )
        self.search.display = bool(page and page.rows)
        self.populate()
        if self.visible_rows:
            self.table.focus()

    def selected(self) -> Row | None:
        index = self.table.cursor_row
        return self.visible_rows[index] if index < len(self.visible_rows) else None

    def populate(self) -> None:
        selected = self.selected()
        self.table.clear(columns=True)
        self.visible_rows = []
        page = self.page
        if page:
            query = self.search.value.strip().casefold()
            self.visible_rows = [
                row
                for row in page.rows
                if not query
                or query in row.detail.casefold()
                or any(query in str(cell).casefold() for cell in row.cells)
            ]
            self._fill_table(page, selected)
        self._show_count(page)
        self.query_one("#results").display = bool(self.visible_rows)
        self.describe()

    def _show_count(self, page: Page | None) -> None:
        count = self.query_one("#count", Static)
        if self.visible_rows and page:
            count.update(f"{len(self.visible_rows)} / {len(page.rows)}")
        elif page:
            count.update(t("tui.no_matches") if page.rows else page.empty)
        else:
            count.update("")

    def _fill_table(self, page: Page, selected: Row | None) -> None:
        order = self.order
        if order is not None:
            self.visible_rows.sort(key=lambda row: row.cells[order], reverse=self.reverse)
        arrow = " ↓" if self.reverse else " ↑"
        for index, title in enumerate(page.columns):
            label = self.cell(index, title)
            if index == order:
                label.append(arrow)
            self.table.add_column(label)
        target = 0
        for index, row in enumerate(self.visible_rows):
            if selected and selected.key == row.key:
                target = index
            self.table.add_row(
                *(self.cell(i, value) for i, value in enumerate(row.cells)), key=row.key
            )
        if self.visible_rows:
            self.table.move_cursor(row=target)

    def cell(self, column: int, value: str | int) -> Text:
        text = Text(str(value), no_wrap=True)
        text.truncate(_CELL_LIMITS[self.location.kind][column], overflow="ellipsis")
        return text

    def describe(self) -> None:
        row = self.selected()
        self.query_one("#description", Static).update(row.detail if row else "")
        self.query_one("#preview").scroll_home(animate=False)

    def sort_by(self, column: int) -> None:
        self.reverse = column == self.order and not self.reverse
        self.order = column
        self.populate()

    def on_data_table_header_selected(  # unref: ignore[unused-method]
        self, event: DataTable.HeaderSelected
    ) -> None:
        self.sort_by(event.column_index)

    def on_input_submitted(self, event: Input.Submitted) -> None:  # unref: ignore[unused-method]
        if self.visible_rows:
            self.table.focus()

    def back(self) -> None:
        if self.search.display and self.search.has_focus:
            self.search.value = ""
            self.table.focus()
        else:
            self.dismiss()

    def on_key(self, event: events.Key) -> None:  # unref: ignore[unused-method]
        if event.key == "escape":
            self.back()
        elif event.key == "slash":
            self.search.focus()
        elif event.key == "s" and self.page:
            col = 0 if self.order is None else (self.order + 1) % len(self.page.columns)
            self.sort_by(col)
        elif event.key == "v" and self.order is not None:
            self.sort_by(self.order)
        elif event.key == "c":
            self.compare()
        elif event.key == "r":
            self.reload()
        else:
            return
        event.stop()
        event.prevent_default()

    def compare(self) -> None:
        loc = self.location
        if loc.kind == "snapshot" and self.page:
            before = loc.audit
        elif loc.kind == "audits" and (row := self.selected()):
            before = row.key
        else:
            return
        self.app.push_screen(Browser(self.db, Location("choose", loc.device, before=before)))

    def on_data_table_row_selected(  # unref: ignore[unused-method]
        self, event: DataTable.RowSelected
    ) -> None:
        event.stop()
        row = self.selected()
        if not row or event.row_key.value != row.key:
            return
        loc = self.location
        if loc.kind == "devices":
            target = Location("audits", row.key)
        elif loc.kind == "audits":
            target = Location("snapshot", loc.device, row.key)
        elif loc.kind == "choose":
            target = Location("diff", loc.device, row.key, loc.before)
        else:
            self.app.push_screen(Detail(row.detail))
            return
        self.app.push_screen(Browser(self.db, target))
