"""Confirmed actions use only synthetic captures, an isolated journal and simulated ADB."""

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest

from adb_debloat_wizard import adb, agent, device_changes, i18n, models, planner, recovery
from adb_debloat_wizard.audit_workflow import AuditOptions, Source
from adb_debloat_wizard.device_changes import Changes, ChangeSession, ScopeChanged
from adb_debloat_wizard.tui import devices
from adb_debloat_wizard.tui.actions import Confirmation, Hardening
from adb_debloat_wizard.tui.app import Dashboard
from adb_debloat_wizard.tui.audit import AuditScreen
from adb_debloat_wizard.tui.packages import PackageReview
from adb_debloat_wizard.tui.recovery import RollbackScreen

PKG = "com.example.weather"


class FakeDevice:
    def __init__(self) -> None:
        self.serial = "DEV1"
        self.package = "-e"
        self.settings: dict[str, str] = {}
        self.writes: list[list[str]] = []
        self.entered = Event()
        self.release = Event()
        self.release.set()
        self.appops: dict[str, str] = {}
        self.bucket = "10"

    def run(
        self, binary: str, args: list[str], serial: str | None = None, timeout: float = 0
    ) -> adb.AdbCommandResult:
        assert binary == "fake" and timeout > 0
        if args == ["devices"]:
            return adb.AdbCommandResult(0, f"List of devices attached\n{self.serial}\tdevice\n", "")
        assert serial == self.serial
        return adb.AdbCommandResult(0, self.command(args), "")

    def command(self, args: list[str]) -> str:
        cmd = " ".join(args)
        if cmd.startswith("shell pm list packages "):
            return f"package:{PKG}\n" if args[4] in (self.package, "-s") else ""
        if cmd.startswith("shell dumpsys package "):
            return f"Package [{PKG}]\n  User 0: installed=true enabled=0\n"
        if cmd.startswith("shell settings get "):
            return self.settings.get(args[-1], "1")
        if cmd.startswith("shell cmd appops get "):
            return f"{args[-1]}: {self.appops.get(args[-1], 'allow')}\n"
        if cmd.startswith("shell am get-standby-bucket "):
            return self.bucket
        return self.write(args, cmd)

    def write(self, args: list[str], cmd: str) -> str:
        self.writes.append(args)
        if cmd.startswith("shell settings put "):
            self.entered.set()
            assert self.release.wait(timeout=10)
            self.settings[args[-2]] = args[-1]
        elif cmd.startswith("shell pm uninstall "):
            self.package = "-u"
        elif cmd.startswith("shell cmd appops set "):
            self.appops[args[-2]] = args[-1]
        elif cmd.startswith("shell am set-standby-bucket "):
            self.bucket = args[-1]
        elif not (cmd.startswith("shell pm disable-user ") or args == ["reboot"]):
            pytest.fail(cmd)
        return ""


@pytest.fixture
def phone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeDevice:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(i18n, "TR", i18n.get_translator())
    i18n.set_language("en")
    fake = FakeDevice()
    monkeypatch.setattr(adb, "run_adb_result", fake.run)
    for module in (devices, device_changes):
        monkeypatch.setattr(module, "shutil", SimpleNamespace(which=lambda _: "fake"))
    return fake


def _capture(path: Path, *, age: int = 0) -> models.DumpMetadata:
    for suffix in ("enabled", "disabled", "all_uninstalled"):
        (path / f"packages_u0_{suffix}.txt").write_text(
            f"package:{PKG}\n" if suffix == "enabled" else "", encoding="utf-8"
        )
    fingerprint = planner.compute_local_profile_fingerprint(path, "u0")
    assert fingerprint
    meta = models.DumpMetadata(
        device_serial="DEV1",
        created_at=(datetime.now(UTC) - timedelta(hours=age)).isoformat(),
        package_fingerprints={"u0": fingerprint},
    )
    (path / "dump_meta.json").write_text(meta.model_dump_json(), encoding="utf-8")
    return meta


@pytest.mark.parametrize("reason", ["expired", "metadata", "files", "device", "state"])
def test_changed_import_aborts_before_writes(
    phone: FakeDevice, tmp_path: Path, reason: str
) -> None:
    meta = _capture(tmp_path, age=25 if reason == "expired" else 0)
    item = models.SafePackageFinding(profile="u0", package=PKG, reason="Optional app")
    session = ChangeSession(Changes("DEV1", Source(tmp_path), meta, (item,)))
    if reason == "metadata":
        _capture(tmp_path, age=1)
    if reason == "files":
        (tmp_path / "packages_u0_enabled.txt").write_text("", encoding="utf-8")
    if reason == "device":
        phone.serial = "OTHER"
    if reason == "state":
        phone.package = "-d"
    with pytest.raises((ScopeChanged, adb.DeviceTargetError)):
        session.run("apply")
    assert not phone.writes and session.path is None


def test_restrictions_use_verified_target_and_single_journal(
    phone: FakeDevice, tmp_path: Path
) -> None:
    meta = _capture(tmp_path)
    item = models.PackageFinding(profile="u0", package=PKG, risk="medium", reason="Optional app")
    session = ChangeSession(Changes("DEV1", Source(tmp_path, "DEV1"), meta, restrict=(item,)))
    session.run("apply")
    assert session.path
    entries = recovery.load_recovery_record(session.path).entries
    assert len(entries) == len(adb.APPOPS_RESTRICT_OPS) + 1 == len(phone.writes)
    assert all(entry.status == "completed" for entry in entries)
    with pytest.raises(ScopeChanged):
        session.run("apply")
    assert len(entries) == len(phone.writes)


def test_failed_persistence_and_unknown_state_do_not_write(
    phone: FakeDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    changes = Changes("DEV1", settings=(adb.HARDENING_OPTIONS[0],))
    phone.settings["wifi_scan_always_enabled"] = ""
    skipped = ChangeSession(changes)
    skipped.run("apply")
    assert skipped.path is None and not phone.writes
    phone.settings.clear()

    def fail(*_args: object, **_kwargs: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(recovery, "save_record_atomic", fail)
    with pytest.raises(OSError):
        ChangeSession(changes).run("apply")
    assert not phone.writes


@pytest.mark.parametrize("quit_app", [False, True])
def test_stop_during_write_waits_for_reconciliation(
    phone: FakeDevice, tmp_path: Path, quit_app: bool
) -> None:
    phone.release.clear()
    app = Dashboard(None, tmp_path / "unused.db", harden=True)

    async def exercise() -> None:
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.press("enter")
            options = app.screen
            assert isinstance(options, Hardening) and not options.options.selected
            await pilot.press("space", "down", "space", "c")
            screen = app.screen
            assert isinstance(screen, Confirmation) and app.focused is screen.cancel
            assert len(screen.session.changes.settings) == 2
            try:
                await pilot.press("tab", "enter")
                assert await asyncio.to_thread(phone.entered.wait, 3)
                path = screen.session.path
                assert path and recovery.load_recovery_record(path).entries[0].status == "pending"
                await pilot.press("q" if quit_app else "escape")
                assert screen.running and screen.submit.disabled and app.screen is screen
                assert screen.quit_requested == quit_app
                with pytest.raises(ScopeChanged):
                    ChangeSession(screen.session.changes).run("apply")
            finally:
                phone.release.set()
            await app.workers.wait_for_complete()
            assert len(phone.writes) == 1
            assert [e.status for e in recovery.load_recovery_record(path).entries] == ["completed"]
            if not quit_app:
                await pilot.press("b")
                assert isinstance(app.screen, RollbackScreen)

    asyncio.run(exercise())


def test_independent_package_confirmations(
    phone: FakeDevice, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _capture(tmp_path)
    payload = json.dumps(
        {
            "safe_to_disable": [
                {"package": PKG, "profile": "u0", "risk": "low", "reason": "Optional app"}
            ],
            "move_to_shelter": [],
            "manual_review": [],
        }
    )
    monkeypatch.setattr(agent, "call_llm_api", lambda *_: payload)
    options = AuditOptions(
        "fake",
        models.ApiAgentConfig(kind="openai_compat", model="fake"),
        models.DlpConfig(),
        allow_writes=True,
    )
    app = Dashboard(None, tmp_path / "unused.db", audit=(tmp_path, options))

    async def exercise() -> None:
        async with app.run_test() as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.press("tab", "enter")
            await app.workers.wait_for_complete()
            await pilot.press("enter", "space", "c", "a")
            assert isinstance(app.screen, Confirmation) and app.focused is app.screen.cancel
            await pilot.press("enter")
            assert isinstance(app.screen, PackageReview) and not phone.writes
            await pilot.press("a")
            screen = app.screen
            assert isinstance(screen, Confirmation)
            for index, step in enumerate(("apply", "fallback", "reboot")):
                assert screen.step == step and app.focused is screen.cancel
                assert len(phone.writes) == index
                await pilot.pause(screen.submit.active_effect_duration)
                await pilot.press("tab", "enter")
                await app.workers.wait_for_complete()
            assert len(phone.writes) == 3 and phone.writes[-1] == ["reboot"]
            assert screen.session.path
            assert [
                e.status for e in recovery.load_recovery_record(screen.session.path).entries
            ] == ["failed", "completed"]
            await pilot.press("escape")
            assert isinstance(app.screen, AuditScreen) and app.screen.write_meta is None

    asyncio.run(exercise())
