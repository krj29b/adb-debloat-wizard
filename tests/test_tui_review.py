"""Drive the preview-only audit flow with a strict read-only ADB double."""

import asyncio
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from textual.widgets import Static

from adb_debloat_wizard import adb, agent, audit_workflow, cli, i18n
from adb_debloat_wizard.audit_workflow import AuditOptions, HistoryPolicy
from adb_debloat_wizard.models import ApiAgentConfig, DlpConfig
from adb_debloat_wizard.progress import Progress
from adb_debloat_wizard.tui import devices
from adb_debloat_wizard.tui.app import Dashboard
from adb_debloat_wizard.tui.audit import AuditScreen
from adb_debloat_wizard.tui.browser import Detail
from adb_debloat_wizard.tui.devices import DevicePicker
from adb_debloat_wizard.tui.packages import PackageReview

_PACKAGES = "package:com.example.news\npackage:com.example.weather\npackage:com.android.settings\n"


def _report(*, conflict: bool = False) -> str:
    def finding(pkg: str, profile: str = "u0", risk: str = "low") -> dict[str, str]:
        return {
            "package": pkg,
            "profile": profile,
            "risk": risk,
            "reason": "[red] literal explanation",
        }

    return json.dumps(
        {
            "safe_to_disable": [
                finding("com.example.news"),
                finding("com.example.news", "u10"),
                finding("com.android.settings"),
            ],
            "move_to_shelter": [finding("com.example.weather", risk="medium")],
            "manual_review": [finding("com.example.weather", "u0" if conflict else "u10", "high")],
        }
    )


@pytest.fixture
def options(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AuditOptions:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ADB_DEBLOAT_WIZARD_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("ADB_DEBLOAT_WIZARD_KEY_PATH", raising=False)
    monkeypatch.setattr(i18n, "TR", i18n.get_translator())
    i18n.set_language("en")
    monkeypatch.setattr(agent, "call_llm_api", lambda *_a, **_k: _report())
    monkeypatch.setattr(adb, "run_adb_result", lambda *_a, **_k: pytest.fail("Unexpected ADB call"))
    return AuditOptions(
        "fake", ApiAgentConfig(kind="openai_compat", model="fake"), DlpConfig(), retries=0
    )


@pytest.fixture
def captures(options: AuditOptions, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    serials: list[str] = []

    def read(
        binary: str, args: list[str], serial: str | None = None, timeout: int = 0
    ) -> adb.AdbCommandResult:
        assert binary == "fake-adb" and timeout > 0
        cmd = " ".join(args)
        if cmd == "devices":
            return adb.AdbCommandResult(
                0, "List of devices attached\nalpha device\nbeta device\n", ""
            )
        assert serial in ("alpha", "beta")
        serials.append(serial)
        if cmd == "shell pm list users":
            data = "UserInfo{0:Owner:13}\nUserInfo{10:Work:30}"
        elif cmd.startswith("shell pm list packages "):
            data = _PACKAGES if "-e" in args else ""
        elif cmd.startswith(
            (
                "shell getprop ",
                "shell dumpsys ",
                "shell cmd appops query-op ",
                "shell settings get ",
            )
        ):
            data = ""
        else:
            pytest.fail(f"Unexpected device command {cmd}")
        return adb.AdbCommandResult(0, data, "")

    monkeypatch.setattr(devices, "shutil", SimpleNamespace(which=lambda _: "fake-adb"))
    monkeypatch.setattr(adb, "run_adb_result", read)
    return serials


def _import(tmp_path: Path, options: AuditOptions) -> Dashboard:
    source = tmp_path / "import"
    source.mkdir()
    for profile in ("u0", "u10"):
        (source / f"packages_{profile}_enabled.txt").write_text(_PACKAGES, encoding="utf-8")
    return Dashboard(None, tmp_path / "unused.db", audit=(source, options))


async def _ready(app: Dashboard) -> AuditScreen:
    # Capture mounts the consent screen, which starts a second worker after layout.
    await app.workers.wait_for_complete()
    screen = app.screen
    assert isinstance(screen, AuditScreen)
    async with asyncio.timeout(5):
        while screen.busy or app.focused is None:
            await asyncio.sleep(0.01)
    assert app.focused is screen.cancel_button and screen.prepared is not None
    assert "u0, u10" in str(screen.query_one("#disclosure", Static).content)
    return screen


def test_import_filters_sort_details_and_hidden_choices(
    tmp_path: Path, options: AuditOptions
) -> None:
    app = _import(tmp_path, options)

    async def exercise() -> None:
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await _ready(app)
            await pilot.press("tab", "enter")
            await app.workers.wait_for_complete()
            await pilot.press("enter")
            screen = app.screen
            assert isinstance(screen, PackageReview)
            assert not screen.choices
            assert "critical" in str(screen.query_one("#finding", Static).content)
            await pilot.press("space", "enter")
            assert isinstance(app.screen, Detail)
            assert "[red] literal explanation" in app.screen.detail
            assert not screen.choices
            await pilot.press("escape", "down", "space", "down", "space", "down", "space")
            personal = ("u0", "com.example.news", "disable")
            work = ("u10", "com.example.news", "disable")
            restrict = ("u0", "com.example.weather", "restrict")
            assert screen.choices == {personal, work, restrict}
            await pilot.press("p", "r", "e")
            assert [r.key for r in screen.visible_rows] == [personal]
            await pilot.press("c")
            assert [r.key for r in screen.visible_rows] == [personal, work, restrict]
            await pilot.press("down", "space", "escape")
            assert screen.choices == {personal, restrict}
            assert [r.key for r in screen.visible_rows] == [personal]
            await pilot.press("e", "space")
            assert (
                len(screen.visible_rows) == 1
                and screen.visible_rows[0].skipped == "critical_package"
            )
            assert screen.choices == {personal, restrict}
            await pilot.press("p", "p", "r", "r", "r", "e", "s", "v")
            assert len(screen.visible_rows) == 5
            assert screen.visible_rows[0].item.profile == "u10"

    asyncio.run(exercise())
    assert not (tmp_path / "unused.db").exists()


def test_conflicting_report_never_reaches_review(
    tmp_path: Path, options: AuditOptions, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _import(tmp_path, options)
    monkeypatch.setattr(agent, "call_llm_api", lambda *_: _report(conflict=True))

    async def exercise() -> None:
        async with app.run_test() as pilot:
            await pilot.pause()
            audit = await _ready(app)
            await pilot.press("tab", "enter")
            await app.workers.wait_for_complete()
            assert audit.result is None and not audit.packages_button.display
            assert audit.query_one("#progress", Static).content == i18n.t("audit.failed")

    asyncio.run(exercise())
    assert not (tmp_path / "audits").exists()


def test_live_switch_discards_choices_and_requires_fresh_consent(
    tmp_path: Path, options: AuditOptions, captures: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    monkeypatch.setattr(agent, "call_llm_api", lambda _, prompt: calls.append(prompt) or _report())
    app = Dashboard(None, tmp_path / "unused.db", live=(options, HistoryPolicy()))

    async def exercise() -> None:
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            picker = app.screen
            assert isinstance(picker, DevicePicker)
            assert not calls and not captures
            before = picker.status.content
            picker.progress(uuid4(), "stale", Progress("profile", profiles=("u99",)))
            assert picker.status.content == before
            await pilot.press("down", "enter")
            await pilot.pause()
            first = await _ready(app)
            assert first.source.serial == "beta" and set(captures) == {"beta"}
            assert not calls
            await pilot.press("tab", "enter")
            await app.workers.wait_for_complete()
            assert first.result and first.result.output == first.source.directory
            assert (first.result.output / "audit_result.json").exists()
            await pilot.press("enter", "down", "space")
            review = app.screen
            assert isinstance(review, PackageReview) and len(review.choices) == 1
            await pilot.press("escape", "escape")
            await app.workers.wait_for_complete()
            await pilot.press("home", "enter")
            await pilot.pause()
            second = await _ready(app)
            assert (
                second.source.serial == "alpha"
                and second.source.directory != first.source.directory
            )
            assert len(calls) == 1 and set(captures) == {"alpha", "beta"}
            await pilot.press("tab", "enter")
            await app.workers.wait_for_complete()
            await pilot.press("enter")
            assert isinstance(app.screen, PackageReview) and not app.screen.choices

    asyncio.run(exercise())
    assert not (tmp_path / "unused.db").exists()


def test_disconnected_device_cannot_be_substituted(
    tmp_path: Path, options: AuditOptions, captures: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    app = Dashboard(None, tmp_path / "unused.db", live=(options, HistoryPolicy()))

    async def exercise() -> None:
        async with app.run_test() as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            picker = app.screen
            assert isinstance(picker, DevicePicker)
            monkeypatch.setattr(adb, "list_adb_devices", lambda _: [("beta", "device")])
            await pilot.press("enter")
            await app.workers.wait_for_complete()
            assert app.screen is picker and picker.status.content == i18n.t("live.failed")
            await pilot.press("r")
            await app.workers.wait_for_complete()
            assert picker.devices == [("beta", "device")]

    asyncio.run(exercise())
    assert not captures and not (tmp_path / "audits").exists()


@pytest.mark.parametrize("failure", [True, False])
def test_explicit_live_history_outcome(
    tmp_path: Path,
    options: AuditOptions,
    captures: list[str],
    monkeypatch: pytest.MonkeyPatch,
    failure: bool,
) -> None:
    db = tmp_path / "history.sqlite3"
    app = Dashboard(None, db, live=(options, HistoryPolicy(enabled=True, db=db)))
    if failure:

        def fail(*_args: object, **_kwargs: object) -> bytes:
            raise OSError("private-canary")

        monkeypatch.setattr(audit_workflow, "load_or_create_installation_key", fail)

    async def exercise() -> None:
        async with app.run_test() as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.press("enter")
            await pilot.pause()
            audit = await _ready(app)
            assert i18n.t("live.save") in str(audit.query_one("#disclosure", Static).content)
            await pilot.press("tab", "enter")
            await app.workers.wait_for_complete()
            assert audit.result and (audit.result.output / "audit_result.md").exists()
            message = str(audit.query_one("#progress", Static).content)
            assert "private-canary" not in message
            assert (i18n.t("live.warning") if failure else i18n.t("live.saved")) in message
            assert audit.packages_button.display

    asyncio.run(exercise())
    assert captures and db.exists() is not failure


def test_live_flags_require_explicit_history_and_single_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "config.yml"
    config.write_text(
        "active_agent: fake\nagents:\n  fake: {kind: openai_compat, model: test}\nhistory: {enabled: true, include_reasons: true}\n",
        encoding="utf-8",
    )
    policies: list[HistoryPolicy] = []
    monkeypatch.setattr(
        "adb_debloat_wizard.tui.run_dashboard", lambda _c, _d, *, live: policies.append(live[1])
    )
    args = ["wizard.py", "tui", "--live", "--config", str(config), "--db", "local.db"]
    for flags in ([], ["--history"], ["--no-history"]):
        monkeypatch.setattr(sys, "argv", args + flags)
        cli.main()
    assert [policy.enabled for policy in policies] == [False, True, False]
    assert policies[1] == HistoryPolicy(True, True, Path("local.db"))
    monkeypatch.setattr(sys, "argv", [*args, "--skip-dump", str(tmp_path)])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 2
