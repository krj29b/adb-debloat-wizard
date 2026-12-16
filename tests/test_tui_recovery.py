"""Headless recovery tests. Every device call uses a fake target."""

import asyncio
import json
import sys
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest

from adb_debloat_wizard import adb, cli, i18n, models, recovery
from adb_debloat_wizard.tui import recovery as ui
from adb_debloat_wizard.tui.app import Dashboard


@pytest.fixture
def journal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(i18n, "TR", i18n.get_translator())
    i18n.set_language("en")
    monkeypatch.setattr(ui, "shutil", SimpleNamespace(which=lambda _: "fake"))
    monkeypatch.setattr(
        adb, "run_adb_result", lambda *_a, **_k: pytest.fail("Unexpected device call")
    )
    path = tmp_path / "audits" / "recovery" / "rollback_sample.json"
    path.parent.mkdir(parents=True)
    record = models.RollbackRecord(
        created_at="2026-12-13T10:00:00+00:00",
        device_serial="DEV1",
        entries=[
            models.SettingRollbackEntry(
                namespace="global",
                key="wifi_scan_always_enabled",
                previous_present=True,
                previous_value="1",
                intended_value="0",
                status="completed",
            )
        ],
    )
    path.write_text(record.model_dump_json(), encoding="utf-8")
    return path


async def _preview(app: Dashboard) -> ui.RollbackScreen:
    await app.workers.wait_for_complete()
    screen = app.screen
    assert isinstance(screen, ui.RollbackScreen)
    assert app.focused is screen.cancel
    assert "DEV1" in str(screen.status.content)
    assert "wifi_scan_always_enabled" in str(screen.body.content)
    return screen


def test_browser_and_default_cancel(journal: Path, tmp_path: Path) -> None:
    nested = journal.parent / "nested"
    nested.mkdir()
    (nested / journal.name).write_bytes(journal.read_bytes())
    (journal.parent / "other.json").write_bytes(journal.read_bytes())
    before = journal.read_bytes()
    db = tmp_path / "missing.db"
    app = Dashboard(None, db)

    async def exercise() -> None:
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("b")
            await app.workers.wait_for_complete()
            browser = app.screen
            assert isinstance(browser, ui.JournalBrowser)
            assert [p.absolute() for p in browser.files.values()] == [journal]
            await pilot.press("enter")
            await pilot.pause()
            await _preview(app)
            await pilot.press("enter")
            assert app.screen is browser

    asyncio.run(exercise())
    assert journal.read_bytes() == before and not db.exists()


@pytest.mark.parametrize("case", ["invalid", "stale", "wrong", "legacy"])
def test_offline_preview_guards(journal: Path, case: str, monkeypatch: pytest.MonkeyPatch) -> None:
    data = json.loads(journal.read_text(encoding="utf-8"))
    if case == "invalid":
        data["entries"].append({"action": "invalid"})
    if case == "legacy":
        data = {
            "created_at": data["created_at"],
            "device_serial": "DEV1",
            "entries": [
                {
                    "action": "setting_put",
                    "namespace": "global",
                    "key": "wifi_scan_always_enabled",
                    "previous_value": "1",
                }
            ],
        }
    journal.write_text(json.dumps(data), encoding="utf-8")
    db = journal.parent / "broken.db"
    db.write_bytes(b"corrupt")
    app = Dashboard(Path("missing.yml"), db, recovery=journal)

    async def exercise() -> None:
        async with app.run_test() as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            screen = app.screen
            assert isinstance(screen, ui.RollbackScreen)
            if case == "invalid":
                assert screen.record is None and not screen.restore.display
                assert screen.status.content == i18n.t("restore.invalid")
                return
            await _preview(app)
            if case == "legacy":
                assert "CANNOT AUTO-RESTORE" in str(screen.body.content)
                assert not journal.with_suffix(".json.v1.bak").exists()
                return
            if case == "wrong":
                monkeypatch.setattr(adb, "list_adb_devices", lambda _: [("OTHER", "device")])
            else:
                journal.write_bytes(journal.read_bytes() + b"\n")
            before = journal.read_bytes()
            await pilot.press("tab", "enter")
            await app.workers.wait_for_complete()
            expected = (
                i18n.t("restore.stale")
                if case == "stale"
                else i18n.t("restore.target_error", serial="DEV1")
            )
            assert screen.status.content == expected
            assert not screen.restore.display and journal.read_bytes() == before

    asyncio.run(exercise())
    assert db.read_bytes() == b"corrupt"


@pytest.mark.parametrize(
    ("initial", "writes", "status"),
    [("0", 1, "rolled_back"), ("1", 0, "rolled_back"), ("2", 0, "conflict"), ("", 0, "uncertain")],
)
def test_restore_results(
    journal: Path, monkeypatch: pytest.MonkeyPatch, initial: str, writes: int, status: str
) -> None:
    changes: list[str] = []

    def fake(
        binary: str, args: list[str], serial: str | None = None, timeout: float = 0
    ) -> adb.AdbCommandResult:
        assert binary == "fake" and timeout > 0
        if args == ["devices"]:
            return adb.AdbCommandResult(0, "List of devices attached\nDEV1\tdevice\n", "")
        assert serial == "DEV1"
        if args[:3] == ["shell", "settings", "get"]:
            return adb.AdbCommandResult(0, changes[-1] if changes else initial, "")
        assert args == ["shell", "settings", "put", "global", "wifi_scan_always_enabled", "1"]
        changes.append(args[-1])
        return adb.AdbCommandResult(0, "", "")

    monkeypatch.setattr(adb, "run_adb_result", fake)
    app = Dashboard(None, None, recovery=journal)

    async def exercise() -> None:
        async with app.run_test() as pilot:
            await pilot.pause()
            screen = await _preview(app)
            await pilot.press("tab", "enter")
            await app.workers.wait_for_complete()
            assert not screen.restore.display and not screen.running
            assert "wifi_scan_always_enabled" in str(screen.body.content)
            assert ("exit code 2" in str(screen.status.content)) == (status != "rolled_back")

    asyncio.run(exercise())
    assert len(changes) == writes
    assert recovery.load_recovery_record(journal).entries[0].status == status


def test_defer_quit_and_reject_repeat(journal: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    entered, release = Event(), Event()
    calls: list[Path] = []

    def slow(path: Path, _record: models.RollbackRecord) -> tuple[str, str]:
        calls.append(path)
        entered.set()
        release.wait(timeout=10)
        return "ok", ""

    monkeypatch.setattr(ui, "_execute", slow)
    app = Dashboard(None, None, recovery=journal)

    async def exercise() -> None:
        async with app.run_test() as pilot:
            await pilot.pause()
            screen = await _preview(app)
            try:
                await pilot.press("tab", "enter")
                assert await asyncio.to_thread(entered.wait, 3)
                await pilot.press("enter", "escape", "q")
                assert app.screen is screen and screen.running and screen.quit_requested
            finally:
                release.set()
            await app.workers.wait_for_complete()

    asyncio.run(exercise())
    assert calls == [journal]


def test_recovery_dispatch_ignores_provider_config(
    journal: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    routes: list[Path | bool] = []
    monkeypatch.setattr(
        "adb_debloat_wizard.tui.run_dashboard",
        lambda _cfg, _db, *, recovery: routes.append(recovery),
    )
    for extra in ([], [str(journal)]):
        monkeypatch.setattr(
            sys, "argv", ["wizard.py", "tui", "--config", "missing.yml", "--recovery", *extra]
        )
        cli.main()
    assert routes == [True, journal]
