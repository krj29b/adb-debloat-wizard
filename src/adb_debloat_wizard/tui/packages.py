"""Preview a validated audit plan. This module has no device operation paths."""

from collections import Counter
from dataclasses import dataclass
from typing import Literal

from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.coordinate import Coordinate
from textual.screen import Screen
from textual.widgets import DataTable, Static

from adb_debloat_wizard.audit_workflow import AuditResult, Source
from adb_debloat_wizard.device_changes import Changes
from adb_debloat_wizard.i18n import t
from adb_debloat_wizard.models import DumpMetadata, PackageFinding, SafePackageFinding
from adb_debloat_wizard.tui.actions import Confirmation
from adb_debloat_wizard.tui.browser import Detail

type Action = Literal["disable", "restrict", "manual"]
type Choice = tuple[str, str, Action]
_RISKS = ("low", "medium", "high", "NEEDS VERIFICATION")


def source_label(source: Source) -> str:
    if source.serial is not None:
        return t("live.source", serial=source.serial)
    return t("review.import", directory=source.directory)


def _risk_label(risk: str) -> str:
    return (t("review.low"), t("review.medium"), t("review.high"), t("review.verify"))[
        _RISKS.index(risk)
    ]


def _skip_label(reason: str) -> str:
    return {
        "critical_package": t("review.critical"),
        "already_disabled": t("review.disabled"),
        "already_uninstalled": t("review.uninstalled"),
        "absent_in_profile": t("review.absent"),
        "conflict": t("review.conflict"),
        "manual": t("review.manual"),
    }.get(reason, t("review.unknown"))


@dataclass(frozen=True, slots=True)
class Finding:
    item: PackageFinding | SafePackageFinding
    action: Action
    skipped: str | None = None

    @property
    def key(self) -> Choice:
        return self.item.profile, self.item.package, self.action

    @property
    def action_label(self) -> str:
        return {
            "disable": t("review.disable"),
            "restrict": t("review.restrict"),
            "manual": t("review.manual"),
        }[self.action]

    @property
    def risk_label(self) -> str:
        return _risk_label(self.item.risk)

    def detail(self) -> str:
        decision = (
            t("review.eligible")
            if self.skipped is None
            else f"{t('review.skipped')} · {_skip_label(self.skipped)}"
        )
        return (
            f"{self.item.profile}  ·  {self.item.package}\n"
            f"{self.action_label}  ·  {t('report.col_risk')} {self.risk_label}  ·  {decision}\n\n"
            f"{t('report.col_reason')}\n{self.item.reason}"
        )

    def sort_key(self, column: int) -> tuple[str, str, str]:
        value = (
            self.item.package,
            self.item.profile,
            self.action,
            str(_RISKS.index(self.item.risk)),
        )[column]
        return value, self.item.package, self.item.profile


def findings(result: AuditResult) -> list[Finding]:
    plan = result.plan
    return [
        *(Finding(item, "disable") for item in plan.eligible_disable),
        *(Finding(item, "restrict") for item in plan.eligible_restrict),
        *(Finding(item, "disable", why) for item, why in plan.skipped_ineligible),
        *(Finding(item, "restrict", why) for item, why in plan.skipped_restrict),
        *(Finding(item, "manual", "manual") for item in result.report.manual_review),
    ]


def _cell(value: str, width: int) -> Text:
    text = Text(value, no_wrap=True)
    text.truncate(width, overflow="ellipsis")
    return text


class PackageReview(Screen[bool]):
    def __init__(
        self, source: Source, result: AuditResult, meta: DumpMetadata | None = None
    ) -> None:
        super().__init__()
        self.source = source
        self.meta = meta
        self.plan = result.plan
        self.mode = t("changes.mode") if meta else t("review.dry")
        if meta and source.serial is None:
            self.mode += f"  {meta.device_serial}"
        self.rows = findings(result)
        self.visible_rows: list[Finding] = []
        self.choices: set[Choice] = set()
        self.profiles = sorted({row.item.profile for row in self.rows})
        self.risks = [risk for risk in _RISKS if any(row.item.risk == risk for row in self.rows)]
        self.filters = [0, 0, 0]
        self.order = 0
        self.reverse = False
        self.grouped = False
        self.previous: Choice | None = None
        self.table = DataTable[Text](cursor_type="row", zebra_stripes=True, id="records")

    def compose(self) -> ComposeResult:
        yield Static(f"{self.mode}  ·  {source_label(self.source)}", id="summary", markup=False)
        yield Static(id="filters", markup=False)
        yield Static(id="count", markup=False)
        yield self.table
        yield Static(id="finding", markup=False)
        yield Static(id="hints", classes="keys", markup=False)
        self.call_later(self.prepare)

    def prepare(self) -> None:
        self.watch(self.table, "cursor_coordinate", self.describe, init=False)
        self.populate()
        self.table.focus()

    def current(self) -> Finding | None:
        index = self.table.cursor_row
        return self.visible_rows[index] if index < len(self.visible_rows) else None

    def matches(self, row: Finding) -> bool:
        profile, risk, eligibility = self.filters
        return (
            (not profile or row.item.profile == self.profiles[profile - 1])
            and (not risk or row.item.risk == self.risks[risk - 1])
            and (not eligibility or (row.skipped is None) == (eligibility == 1))
        )

    def populate(self, restore: Choice | None = None) -> None:
        self.table.clear(columns=True)
        if self.grouped:
            self.visible_rows = sorted(
                (r for r in self.rows if r.key in self.choices),
                key=lambda r: (r.action, r.item.profile, r.item.package),
            )
        else:
            self.visible_rows = sorted(
                (r for r in self.rows if self.matches(r)),
                key=lambda r: r.sort_key(self.order),
                reverse=self.reverse,
            )
        self.fill_table()
        target = next((i for i, row in enumerate(self.visible_rows) if row.key == restore), 0)
        if self.visible_rows:
            self.table.move_cursor(row=target)
        self.labels()
        self.describe()

    def fill_table(self) -> None:
        titles = [
            t("report.col_package"),
            t("report.col_profile"),
            t("review.action"),
            t("report.col_risk"),
        ]
        widths = [27, 9, 13, 10]
        if not self.grouped:
            titles[self.order] += " ↓" if self.reverse else " ↑"
        self.table.add_column(Text("✓"))
        columns = (2, 1, 0, 3) if self.grouped else (0, 1, 2, 3)
        for i in columns:
            self.table.add_column(_cell(titles[i], widths[i]))
        self.fill_rows(columns, widths)

    def fill_rows(self, columns: tuple[int, ...], widths: list[int]) -> None:
        groups = (
            Counter((row.action, row.item.profile) for row in self.visible_rows)
            if self.grouped
            else Counter()
        )
        previous = None
        for row in self.visible_rows:
            group = (row.action, row.item.profile)
            group_start = self.grouped and group != previous
            previous = group
            marker = "—" if row.skipped else ("☑" if row.key in self.choices else "☐")
            values = (row.item.package, row.item.profile, row.action_label, row.risk_label)
            cells = [_cell(values[i], widths[i]) for i in columns]
            if group_start:
                cells[0].append(f" ({groups[group]})")
                cells[0].stylize("bold cyan")
                cells[1].stylize("bold cyan")
            self.table.add_row(Text(marker), *cells)

    def labels(self) -> None:
        profile, risk, eligibility = self.filters
        all_rows = t("review.all")
        risk_name = _risk_label(self.risks[risk - 1]) if risk else all_rows
        state = (all_rows, t("review.eligible"), t("review.skipped"))[eligibility]
        filters = (
            f"P {t('report.col_profile')} · {self.profiles[profile - 1] if profile else all_rows}    "
            f"R {t('report.col_risk')} · {risk_name}    E {t('review.status')} · {state}"
        )
        self.query_one("#filters", Static).update(t("review.grouped") if self.grouped else filters)
        keys = [f"Esc {t('tui.back')}", f"↵ {t('tui.open')}"]
        if self.grouped:
            if self.meta and self.choices:
                keys.append(f"A {t('changes.review')}")
            keys.append(f"{t('review.space')} {t('review.remove')}")
        else:
            keys.extend(
                (
                    f"{t('review.space')} {t('review.toggle')}",
                    f"S/V {t('tui.sort')}",
                    f"C {t('review.selected')}",
                )
            )
        self.query_one("#hints", Static).update("   ".join(keys))
        self.query_one("#count", Static).update(
            f"{len(self.visible_rows)} / {len(self.rows)}    {t('review.selected')} {len(self.choices)}"
        )

    def describe(self) -> None:
        row = self.current()
        if row:
            message = row.detail()
        elif self.grouped:
            message = t("review.empty")
        elif self.rows:
            message = t("review.no_matches")
        else:
            message = t("history.no_findings")
        self.query_one("#finding", Static).update(message)

    def toggle(self) -> None:
        row = self.current()
        if row is None or row.skipped is not None:
            return
        self.choices.symmetric_difference_update({row.key})
        if self.grouped:
            self.populate()
        else:
            self.table.update_cell_at(
                Coordinate(self.table.cursor_row, 0),
                Text("☑" if row.key in self.choices else "☐"),
            )
            self.labels()

    def review(self) -> None:
        if not self.grouped:
            row = self.current()
            self.previous = row.key if row else None
        self.grouped = not self.grouped
        self.populate(None if self.grouped else self.previous)

    def change_view(self, key: str) -> None:
        row = self.current()
        if key in ("p", "r", "e"):
            index = ("p", "r", "e").index(key)
            limit = (len(self.profiles), len(self.risks), 2)[index] + 1
            self.filters[index] = (self.filters[index] + 1) % limit
        elif key == "s":
            self.order = (self.order + 1) % 4
            self.reverse = False
        elif key == "v":
            self.reverse = not self.reverse
        self.populate(row.key if row else None)

    def confirm(self) -> None:
        if not self.grouped or not self.choices or not self.meta:
            return
        selected = Changes(
            serial=self.source.serial or self.meta.device_serial,
            source=self.source,
            meta=self.meta,
            disable=tuple(
                p
                for p in self.plan.eligible_disable
                if (p.profile, p.package, "disable") in self.choices
            ),
            restrict=tuple(
                p
                for p in self.plan.eligible_restrict
                if (p.profile, p.package, "restrict") in self.choices
            ),
        )
        if len(selected.disable) + len(selected.restrict) == len(self.choices):
            self.app.push_screen(Confirmation(selected), self.returned)

    def returned(self, attempted: bool | None) -> None:
        if attempted:
            self.dismiss(True)

    def on_key(self, event: events.Key) -> None:  # unref: ignore[unused-method]
        if event.key == "a":
            self.confirm()
        elif event.key == "space":
            self.toggle()
        elif event.key == "escape" and not self.grouped:
            self.dismiss()
        elif event.key in ("c", "escape"):
            self.review()
        elif not self.grouped and event.key in ("p", "r", "e", "s", "v"):
            self.change_view(event.key)
        else:
            return
        event.stop()
        event.prevent_default()

    def on_data_table_row_selected(  # unref: ignore[unused-method]
        self, event: DataTable.RowSelected
    ) -> None:
        event.stop()
        if row := self.current():
            self.app.push_screen(
                Detail(f"{self.mode}\n{source_label(self.source)}\n\n{row.detail()}")
            )
