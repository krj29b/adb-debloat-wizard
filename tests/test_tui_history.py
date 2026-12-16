"""Offline acceptance checks for the history browser."""

import asyncio
import sqlite3
import threading
from contextlib import closing
from pathlib import Path
from uuid import uuid4

import pytest
from textual.pilot import Pilot

from adb_debloat_wizard.diff import diff_snapshots
from adb_debloat_wizard.history import (
    AuditSnapshot,
    FindingSnapshot,
    PackageSnapshot,
    ProfileSnapshot,
)
from adb_debloat_wizard.i18n import t
from adb_debloat_wizard.storage import (
    ensure_schema,
    get_audit_snapshot,
    list_audits,
    save_audit_snapshot,
)
from adb_debloat_wizard.storage.browse import browse_history
from adb_debloat_wizard.tui import browser
from adb_debloat_wizard.tui.app import Dashboard
from adb_debloat_wizard.tui.browser import Browser, Detail
from adb_debloat_wizard.tui.history_view import Location, Page, read_page


def _snapshot(day: int) -> AuditSnapshot:
    date = f"2026-01-{day:02d}T12:00:00Z"
    first = day == 1
    packages = (
        PackageSnapshot(
            0, "com.example.shared", "enabled" if first else "disabled", version_code=day
        ),
        PackageSnapshot(0, "com.example.old" if first else "com.example.new", "enabled"),
    )
    work = (PackageSnapshot(10, "com.example.shared", "enabled"),) if first else ()
    return AuditSnapshot(
        audit_id=str(uuid4()),
        captured_at=date,
        recorded_at=date,
        source="live",
        import_digest=None,
        wizard_version="test",
        android_version=None,
        build_fingerprint=None,
        provider="local",
        model="model",
        prompt_template_hash=None,
        profiles=(
            ProfileSnapshot(0, "complete", packages),
            ProfileSnapshot(10, "complete" if first else "partial", work),
            ProfileSnapshot(20 if first else 30, "complete", ()),
        ),
        findings=(
            FindingSnapshot(
                0,
                "com.example.shared",
                "manual_review" if first else "safe_to_disable",
                "low",
                None if first else "[red]literal[/red]",
            ),
        ),
    )


@pytest.fixture
def history(tmp_path: Path) -> tuple[Path, str, str, str, str]:
    db = tmp_path / "test.sqlite3"
    with closing(sqlite3.connect(db, isolation_level=None)) as conn:
        conn.row_factory = sqlite3.Row
        ensure_schema(conn, db_path=db)
        a = save_audit_snapshot(conn, _snapshot(1), serial_hmac=b"a" * 32, alias="[red]Alpha")
        b = save_audit_snapshot(conn, _snapshot(2), device_id=a.device_id)
        other = save_audit_snapshot(conn, _snapshot(1), serial_hmac=b"b" * 32, alias="Beta")
    return db, a.device_id, a.audit_id, b.audit_id, other.audit_id


def test_read_only_snapshot_and_diff(history: tuple[Path, str, str, str, str]) -> None:
    db, device, before, after, other = history
    original = db.read_bytes()
    with browse_history(db) as conn:
        left = get_audit_snapshot(conn, before)
        right = get_audit_snapshot(conn, after)
        expected = diff_snapshots(left, right)
        other_device = get_audit_snapshot(conn, other).device_id
        with pytest.raises(ValueError):
            list_audits(conn, limit=0)

    page, warning = read_page(db, Location("snapshot", device, before))
    assert page and warning == t("tui.key_warning")
    assert "[red]Alpha" in page.heading
    assert len(page.rows) == sum(len(p.packages) for p in left.snapshot.profiles)
    details = {row.key: row.detail for row in page.rows}
    assert t("tui.reason_omitted") in details["0/com.example.shared"]
    assert f"{t('history.col_findings')}  0" in details["10/com.example.shared"]

    page, _ = read_page(db, Location("diff", device, after, before))
    assert page and page.heading.index(before) < page.heading.index(after)
    assert len(page.rows) == sum(
        map(
            len,
            (
                expected.profile_changes,
                expected.package_changes,
                expected.state_changes,
                expected.version_changes,
                expected.recommendation_changes,
            ),
        )
    )
    assert (10, t("tui.uncertain"), "com.example.shared", "enabled", "—") in [
        r.cells for r in page.rows
    ]
    assert (0, t("tui.state"), "com.example.shared", "enabled", "disabled") in [
        r.cells for r in page.rows
    ]
    assert any(
        "manual_review" in row.detail and "safe_to_disable" in row.detail for row in page.rows
    )
    assert any(row.cells[-2:] == ("1", "2") for row in page.rows)
    assert read_page(db, Location("diff", device, after, other)) == (None, t("tui.mismatch"))
    assert read_page(db, Location("snapshot", device, str(uuid4()))) == (None, t("tui.stale"))
    page, _ = read_page(db, Location("choose", device, before=other))
    assert page is None
    page, _ = read_page(db, Location("choose", other_device, before=other))
    assert page and not page.rows and page.empty == t("tui.need_pair")
    assert db.read_bytes() == original
    assert not (db.parent / "keys").exists()


def test_missing_empty_and_replaced_history(tmp_path: Path) -> None:
    db = tmp_path / "offline.db"
    location = Location("devices")
    assert read_page(db, location) == (None, t("tui.missing"))
    assert not db.exists()
    with closing(sqlite3.connect(db)) as conn:
        ensure_schema(conn, db_path=db)
    empty, _ = read_page(db, location)
    assert empty and empty.empty == t("history.no_devices") and not empty.rows
    db.write_bytes(b"bad database")
    assert read_page(db, location) == (None, t("tui.unreadable"))


async def _go(pilot: Pilot[None], *keys: str) -> Browser:
    await pilot.press(*keys)
    await pilot.pause()
    await pilot.app.workers.wait_for_complete()
    await pilot.pause()
    screen = pilot.app.screen
    assert isinstance(screen, Browser)
    return screen


def test_keyboard_comparison_and_back(history: tuple[Path, str, str, str, str]) -> None:
    db, device, before, after, _ = history

    async def run() -> None:
        app = Dashboard(None, db)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            devices = await _go(pilot, "d")
            assert devices.table.row_count == 2
            await pilot.press("slash", "z", "z", "z")
            assert devices.table.row_count == 0
            await pilot.press("escape")
            assert devices.table.row_count == 2
            await pilot.press("slash", "a", "l", "p", "h", "a", "enter")
            assert devices.table.row_count == 1 and devices.table.has_focus
            audits = await _go(pilot, "enter")
            assert audits.location == Location("audits", device)
            assert audits.table.row_count == 2
            snapshot = await _go(pilot, "down", "enter")
            assert snapshot.location.audit == before
            assert not snapshot.query_one("#preview").display
            await pilot.press("slash", "s", "h", "a", "r", "e", "d", "enter")
            assert snapshot.table.row_count == 2
            await pilot.press("enter")
            assert isinstance(app.screen, Detail)
            assert t("tui.reason_omitted") in app.screen.detail
            assert await _go(pilot, "escape") is snapshot
            await pilot.resize_terminal(120, 40)
            await pilot.pause()
            assert snapshot.query_one("#preview").display
            picker = await _go(pilot, "c")
            assert picker.location.before == before
            assert [r.key for r in picker.visible_rows] == [after]
            comparison = await _go(pilot, "enter")
            assert comparison.location == Location("diff", device, after, before)
            assert comparison.table.row_count == 8
            await pilot.press("down")
            selected = comparison.selected()
            assert await _go(pilot, "r") is comparison
            assert selected is not None and comparison.selected() == selected
            await pilot.press("escape", "escape")
            assert app.screen is snapshot and snapshot.search.value == "shared"
            assert await _go(pilot, "escape") is audits
            assert audits.table.cursor_row == 1
            assert await _go(pilot, "escape") is devices
            assert devices.search.value == "alpha"
            await pilot.press("escape")
            recent = await _go(pilot, "enter")
            assert recent.location.audit == after
            assert any("[red]literal[/red]" in row.detail for row in recent.visible_rows)

    asyncio.run(run())


def test_back_discards_late_database_result(
    history: tuple[Path, str, str, str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    db, *_ = history
    started = threading.Event()
    release = threading.Event()

    def delayed(path: Path, location: Location) -> tuple[Page | None, str]:
        started.set()
        release.wait(timeout=5)
        return read_page(path, location)

    monkeypatch.setattr(browser, "read_page", delayed)

    async def run() -> None:
        app = Dashboard(None, db)
        async with app.run_test() as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            original = app.audits
            await pilot.press("d")
            try:
                assert await asyncio.to_thread(started.wait, 3)
                await pilot.press("escape")
            finally:
                release.set()
            await pilot.pause()
            assert app.screen is app.home and app.audits is original

    asyncio.run(run())


def test_complete_history_sort_and_large_inventory(
    history: tuple[Path, str, str, str, str],
) -> None:
    db, device, _, _, _ = history
    with closing(sqlite3.connect(db, isolation_level=None)) as conn:
        conn.row_factory = sqlite3.Row
        for day in range(3, 25):
            save_audit_snapshot(conn, _snapshot(day), device_id=device)
        newest = conn.execute(
            "SELECT audit_id FROM audits ORDER BY captured_at DESC LIMIT 1"
        ).fetchone()[0]
        conn.executemany(
            "INSERT INTO packages(audit_id, profile_id, package, state) VALUES (?,0,?,'enabled')",
            [(newest, f"com.large.{index}") for index in range(1000)],
        )

    async def run() -> None:
        app = Dashboard(None, db)
        async with app.run_test() as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            devices = await _go(pilot, "d")
            assert devices.table.has_focus
            audits = await _go(pilot, "enter")
            assert audits.table.row_count == 24
            first = audits.selected()
            await pilot.press("s")
            assert audits.table.cursor_row == 23 and audits.selected() == first
            await pilot.pause()
            offset = audits.table.scroll_y
            assert offset > 0
            snapshot = await _go(pilot, "enter")
            assert snapshot.table.row_count == 1002
            await pilot.press("slash", "9", "9", "9", "enter")
            assert snapshot.table.row_count == 1
            assert await _go(pilot, "escape") is audits
            assert audits.selected() == first and audits.table.scroll_y == offset
            await pilot.press("v")
            assert audits.table.cursor_row == 0

    asyncio.run(run())
