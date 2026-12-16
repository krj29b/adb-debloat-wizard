"""Read one consistent history view per worker, with no live device dependencies."""

import sqlite3
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from adb_debloat_wizard import PACKAGE_NAME
from adb_debloat_wizard.diff import DiffDeviceMismatchError, SnapshotDiff, diff_snapshots
from adb_debloat_wizard.history import AuditSnapshot, StoredAuditSnapshot
from adb_debloat_wizard.i18n import t
from adb_debloat_wizard.storage import (
    RecordNotFoundError,
    get_audit_snapshot,
    list_audits,
    list_devices,
)
from adb_debloat_wizard.storage.browse import browse_history, missing_key_hint
from adb_debloat_wizard.tui.dashboard import READ_ERRORS, read_error


@dataclass(frozen=True)
class Location:
    kind: Literal["devices", "audits", "snapshot", "choose", "diff"]
    device: str = ""
    audit: str = ""
    before: str = ""


@dataclass(frozen=True)
class Row:
    key: str
    cells: tuple[str | int, ...]
    detail: str


@dataclass(frozen=True)
class Page:
    heading: str
    columns: tuple[str, ...]
    rows: tuple[Row, ...]
    empty: str


def _devices(conn: sqlite3.Connection) -> Page:
    rows = tuple(
        Row(
            item.device_id,
            (item.alias or "—", item.device_id[:12], item.audit_count, item.last_audit_at or "—"),
            f"{item.alias or '—'}\n{item.device_id}\n\n"
            f"{t('history.col_first_audit')}  {item.first_audit_at or '—'}\n"
            f"{t('history.col_last_audit')}  {item.last_audit_at or '—'}",
        )
        for item in list_devices(conn)
    )
    return Page(
        t("history.devices_title"),
        (
            t("history.col_alias"),
            t("history.col_device_id"),
            t("history.col_audits"),
            t("history.col_last_audit"),
        ),
        rows,
        t("history.no_devices"),
    )


def _audits(conn: sqlite3.Connection, location: Location) -> Page:
    items = list_audits(conn, device_id=location.device, limit=None)
    heading = f"{t('history.audits_title')}  ·  {location.device}"
    empty = t("history.no_audits")
    if location.before:
        first = next((item for item in items if item.audit_id == location.before), None)
        if first is None:
            raise RecordNotFoundError(location.before)
        heading = f"{t('tui.choose')}\n{t('tui.before')}  {first.captured_at}  ·  {first.audit_id}"
        empty = t("tui.need_pair")
    rows = tuple(
        Row(
            item.audit_id,
            (
                item.captured_at,
                item.audit_id[:8],
                item.package_count,
                item.finding_count,
                item.source,
            ),
            f"{item.audit_id}\n{item.captured_at}\n\n"
            f"{t('history.col_device_id')}  {item.device_id}\n"
            f"{t('history.col_provider')}  {item.provider or '—'} / {item.model or '—'}\n"
            f"{t('history.col_profiles')}  {item.profile_count}",
        )
        for item in items
        if item.audit_id != location.before
    )
    return Page(
        heading,
        (
            t("history.col_captured_at"),
            t("history.col_audit_id"),
            t("history.col_packages"),
            t("history.col_findings"),
            t("history.col_source"),
        ),
        rows,
        empty,
    )


def _coverage(snap: AuditSnapshot) -> str:
    return "  ·  ".join(f"u{p.profile_id} {p.coverage} ({len(p.packages)})" for p in snap.profiles)


def _snapshot(stored: StoredAuditSnapshot) -> Page:
    snap = stored.snapshot
    heading = (
        f"{t('history.col_audit_id')}  {snap.audit_id}  ·  {snap.source}\n"
        f"{t('db.col_device')}  {stored.device_id}  ·  {stored.device_alias or '—'}\n"
        f"{t('history.col_captured_at')}  {snap.captured_at}  ·  {t('tui.recorded')}  {snap.recorded_at}\n"
        f"{t('history.col_provider')}  {snap.provider or '—'} / {snap.model or '—'}  ·  {PACKAGE_NAME} {snap.wizard_version}\n"
        f"{t('history.col_coverage')}  {_coverage(snap)}"
    )
    return Page(
        heading,
        (
            t("report.col_profile"),
            t("report.col_package"),
            t("tui.state"),
            t("tui.version"),
            t("history.col_findings"),
        ),
        _package_rows(snap),
        t("tui.empty_snapshot"),
    )


def _package_rows(snap: AuditSnapshot) -> tuple[Row, ...]:
    findings: dict[tuple[int, str], list[str]] = defaultdict(list)
    for finding in snap.findings:
        reason = finding.reason if finding.reason is not None else t("tui.reason_omitted")
        findings[finding.profile_id, finding.package].append(
            f"{finding.category} · {finding.risk}\n{reason}"
        )
    packages = {(p.profile_id, p.package): p for profile in snap.profiles for p in profile.packages}
    rows = []
    for key in sorted(packages.keys() | findings.keys()):
        pid, name = key
        package = packages.get(key)
        state = package.state if package else "—"
        version = _version(package.version_code, package.version_name) if package else "—"
        reasons = findings.get(key, [])
        detail = f"{name}\nu{pid}  ·  {state}  ·  {version}\n\n"
        detail += "\n\n".join(reasons) or f"{t('history.col_findings')}  0"
        rows.append(Row(f"{pid}/{name}", (pid, name, state, version, len(reasons)), detail))
    return tuple(rows)


def _version(code: int | None, name: str | None) -> str:
    return " · ".join(str(value) for value in (code, name) if value is not None) or "—"


def _recommendations(items: tuple[tuple[str, str], ...]) -> str:
    return ", ".join(f"{category} ({risk})" for category, risk in items) or "—"


def _changes(diff: SnapshotDiff) -> tuple[Row, ...]:
    rows: list[Row] = []

    def add(pid: int, package: str, kind: str, old: str | None, new: str | None) -> None:
        old = old or "—"
        new = new or "—"
        detail = (
            f"u{pid}  ·  {kind}\n{package}\n\n{t('tui.before')}\n{old}\n\n{t('tui.after')}\n{new}"
        )
        rows.append(Row(f"{pid}/{package}/{kind}", (pid, kind, package, old, new), detail))

    for profile in diff.profile_changes:
        label = f"{t('history.col_packages')}  {profile.package_count}"
        kind = t("tui.added") if profile.kind == "added" else t("tui.unavailable")
        add(
            profile.profile_id,
            label,
            kind,
            profile.before_coverage,
            profile.after_coverage,
        )
    kinds = {
        "added": t("tui.added"),
        "removed": t("tui.removed"),
        "unknown_coverage": t("tui.uncertain"),
    }
    for package in diff.package_changes:
        add(
            package.profile_id,
            package.package,
            kinds[package.kind],
            package.before_state,
            package.after_state,
        )
    for state in diff.state_changes:
        add(state.profile_id, state.package, t("tui.state"), state.before_state, state.after_state)
    for version in diff.version_changes:
        add(
            version.profile_id,
            version.package,
            t("tui.version") + (" ↑" if version.direction == "upgrade" else " ↓"),
            _version(version.before_code, version.before_name),
            _version(version.after_code, version.after_name),
        )
    for rec in diff.recommendation_changes:
        add(
            rec.profile_id,
            rec.package,
            t("history.col_findings"),
            _recommendations(rec.before_findings),
            _recommendations(rec.after_findings),
        )
    return tuple(rows)


def _comparison(before: StoredAuditSnapshot, after: StoredAuditSnapshot) -> Page:
    diff = diff_snapshots(before, after)
    heading = (
        f"{t('db.col_device')}  {diff.device_id}  ·  {diff.device_alias or '—'}\n"
        f"{t('tui.before')}  {diff.before_captured_at}  ·  {diff.before_audit_id}\n"
        f"{t('tui.after')}  {diff.after_captured_at}  ·  {diff.after_audit_id}\n"
        f"{t('history.col_provider')}  {diff.before_provider or '—'} / {diff.before_model or '—'}"
        f"  →  {diff.after_provider or '—'} / {diff.after_model or '—'}\n"
        f"{t('history.col_coverage')}  {_coverage(before.snapshot)}  →  {_coverage(after.snapshot)}"
    )
    return Page(
        heading,
        (
            t("report.col_profile"),
            t("history.col_category"),
            t("report.col_package"),
            t("tui.before"),
            t("tui.after"),
        ),
        _changes(diff),
        t("diff.no_changes"),
    )


def _load(conn: sqlite3.Connection, location: Location) -> Page:
    if location.kind == "devices":
        return _devices(conn)
    if location.kind in ("audits", "choose"):
        return _audits(conn, location)
    current = get_audit_snapshot(conn, location.audit)
    if current.device_id != location.device:
        raise DiffDeviceMismatchError(location.device)
    if location.kind == "snapshot":
        return _snapshot(current)
    return _comparison(get_audit_snapshot(conn, location.before), current)


def read_page(db: Path | None, location: Location) -> tuple[Page | None, str]:
    """Keep both snapshots and all their child rows in one read transaction."""
    try:
        with browse_history(db) as conn:
            conn.execute("BEGIN")
            page = _load(conn, location)
    except READ_ERRORS as exc:
        return None, read_error(exc)
    return page, t("tui.key_warning") if missing_key_hint(db) else ""
