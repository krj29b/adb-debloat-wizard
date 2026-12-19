"""Offline dashboard tests with temporary SQLite history and a headless terminal."""

import asyncio
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from uuid import uuid4

import pytest
from textual.widgets import DataTable, Static

from adb_debloat_wizard import cli, i18n
from adb_debloat_wizard.config import load_bundled_config_text
from adb_debloat_wizard.history import AuditSnapshot
from adb_debloat_wizard.models import DlpConfig
from adb_debloat_wizard.storage import (
    CURRENT_SCHEMA_VERSION,
    DatabaseLockedError,
    ensure_schema,
    save_audit_snapshot,
)
from adb_debloat_wizard.tui import dashboard
from adb_debloat_wizard.tui.app import Dashboard


def test_cli_dispatch_and_language(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = tmp_path / "custom.yml"
    config.write_text("language: de\n", encoding="utf-8")
    db = tmp_path / "audit.db"
    monkeypatch.setattr(
        sys, "argv", ["wizard.py", "--lang", "pl", "tui", "--config", str(config), "--db", str(db)]
    )
    calls = []
    monkeypatch.setattr(
        "adb_debloat_wizard.tui.run_dashboard",
        lambda path, db: calls.append((path, db, i18n.t("tui.quit"))),
    )
    monkeypatch.setattr(i18n, "TR", i18n.get_translator())
    cli.main()
    assert calls == [(config, db, "Wyjdź")]


def test_offline_dashboard_honors_dlp_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "custom.yml"
    config.write_text(
        load_bundled_config_text() + "\ndlp: {mode: sanitize-required, timeout_seconds: 45}\n",
        encoding="utf-8",
    )
    args = ["wizard.py", "tui", "--config", str(config), "--dlp-mode", "proxy-required"]
    monkeypatch.setattr(sys, "argv", [*args, "--dlp-proxy-url", "http://localhost:9000"])
    calls: list[DlpConfig] = []
    monkeypatch.setattr(
        "adb_debloat_wizard.tui.run_dashboard", lambda path, db, *, dlp: calls.append(dlp)
    )
    monkeypatch.setattr(i18n, "TR", i18n.get_translator())
    cli.main()
    assert calls == [
        DlpConfig(mode="proxy-required", proxy_url="http://localhost:9000", timeout_seconds=45)
    ]


def test_redirected_output_and_help_avoid_textual() -> None:
    code = """
import sys
from adb_debloat_wizard.cli import main
try:
    main()
finally:
    assert "textual" not in sys.modules
"""
    for args, success in [(["--version"], True), (["tui", "--help"], True), (["tui"], False)]:
        result = subprocess.run(
            [sys.executable, "-c", code, "--lang", "en", *args],
            capture_output=True,
            check=False,
            stdin=subprocess.DEVNULL,
            timeout=20,
        )
        assert (result.returncode == 0) == success
        assert b"Traceback" not in result.stderr
        if not success:
            assert b"interactive terminal" in result.stderr


def test_database_states(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "test.db"
    assert dashboard.recent_audits(db).message == i18n.t("tui.missing")
    assert not db.exists()
    with closing(sqlite3.connect(db)) as conn:
        ensure_schema(conn, db_path=db)
        assert dashboard.recent_audits(db).message == i18n.t("history.no_audits")
        conn.execute(f"PRAGMA user_version = {CURRENT_SCHEMA_VERSION + 1}")
    before = db.read_bytes()
    assert dashboard.recent_audits(db).message == i18n.t("tui.newer")
    assert db.read_bytes() == before
    db.write_bytes(b"corrupt")
    assert dashboard.recent_audits(db).message == i18n.t("tui.unreadable")

    def locked(_db: Path) -> None:
        raise DatabaseLockedError

    monkeypatch.setattr(dashboard, "browse_history", locked)
    assert dashboard.recent_audits(db).message == i18n.t("tui.locked")


def test_offline_startup_and_refresh(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = tmp_path / "data"
    monkeypatch.setenv("ADB_DEBLOAT_WIZARD_DATA_DIR", str(data))
    config = tmp_path / "config.yml"
    config.write_text(load_bundled_config_text(), encoding="utf-8")

    async def exercise() -> None:
        app = Dashboard(config, None)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            assert str(data / "history.sqlite3") in str(app.query_one("#path", Static).content)
            assert app.query_one("#preference", Static).content == i18n.t("tui.disabled")
            assert app.query_one("#hint", Static).display
            assert not app.query_one(DataTable).display
            config.write_text(
                load_bundled_config_text() + "\nhistory: {enabled: true}\n", encoding="utf-8"
            )
            await pilot.press("r")
            await app.workers.wait_for_complete()
            assert app.query_one("#preference", Static).content == i18n.t("tui.enabled")
            await pilot.press("q")

    asyncio.run(exercise())
    assert not data.exists()


def test_recent_audits_navigation_and_read_only_refresh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = tmp_path / "[red]audit.db"
    monkeypatch.setenv("ADB_DEBLOAT_WIZARD_DATA_DIR", str(tmp_path / "unused"))
    ids = [str(uuid4()) for _ in range(22)]
    with closing(sqlite3.connect(db, isolation_level=None)) as conn:
        conn.row_factory = sqlite3.Row
        ensure_schema(conn, db_path=db)
        for day, audit_id in enumerate(ids, 1):
            stamp = f"2026-01-{day:02d}T12:00:00Z"
            snapshot = AuditSnapshot(
                audit_id=audit_id,
                captured_at=stamp,
                recorded_at=stamp,
                source="live",
                import_digest=None,
                wizard_version="test",
                android_version=None,
                build_fingerprint=None,
                provider=None,
                model=None,
                prompt_template_hash=None,
                profiles=(),
                findings=(),
            )
            save_audit_snapshot(conn, snapshot, serial_hmac=b"x" * 32, alias="[red]phone")
    before = db.read_bytes()

    async def exercise() -> None:
        app = Dashboard(tmp_path / "missing-config.yml", db)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert app.query_one("#preference", Static).content == i18n.t("tui.config_error")
            assert app.query_one("#notice", Static).content == i18n.t("tui.key_warning")
            table = app.query_one(DataTable)
            assert table.has_focus and table.row_count == 20
            assert str(table.get_row_at(0)[1]) == "[red]phone"
            assert ids[-1] in str(app.query_one("#details", Static).content)
            await pilot.press("down", "r")
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert ids[-2] in str(app.query_one("#details", Static).content)
            await pilot.press("q")

    asyncio.run(exercise())
    assert db.read_bytes() == before
    assert not (tmp_path / "keys").exists()
    assert not (tmp_path / "unused").exists()
