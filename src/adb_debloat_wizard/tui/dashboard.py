"""Load a single read-only view without depending on Textual."""

import sqlite3
from dataclasses import dataclass
from pathlib import Path

import yaml

from adb_debloat_wizard.config import load_wrapper_config
from adb_debloat_wizard.diff import DiffDeviceMismatchError
from adb_debloat_wizard.history import AuditSummary
from adb_debloat_wizard.i18n import t
from adb_debloat_wizard.models import DlpConfig
from adb_debloat_wizard.storage import (
    DatabaseLockedError,
    RecordNotFoundError,
    SchemaVersionError,
    StorageError,
    list_audits,
)
from adb_debloat_wizard.storage.browse import browse_history, missing_key_hint


@dataclass(frozen=True)
class RecentAudits:
    message: str
    rows: tuple[AuditSummary, ...] = ()
    show_save_hint: bool = False


def dashboard_preferences(
    config: Path | None, history: bool | None, dlp: DlpConfig | None
) -> tuple[str, DlpConfig | None]:
    try:
        cfg = load_wrapper_config(config)
    except (OSError, ValueError, yaml.YAMLError):
        return t("tui.config_error"), dlp
    enabled = cfg.history.enabled if history is None else history
    return (t("tui.enabled") if enabled else t("tui.disabled")), dlp or cfg.dlp


READ_ERRORS = (StorageError, sqlite3.Error, OSError, ValueError)


def read_error(exc: Exception) -> str:
    if isinstance(exc, FileNotFoundError):
        return t("tui.missing")
    if isinstance(exc, SchemaVersionError):
        return t("tui.newer")
    if isinstance(exc, RecordNotFoundError):
        return t("tui.stale")
    if isinstance(exc, DiffDeviceMismatchError):
        return t("tui.mismatch")
    if isinstance(exc, DatabaseLockedError) or getattr(exc, "sqlite_errorcode", None) in (
        sqlite3.SQLITE_BUSY,
        sqlite3.SQLITE_LOCKED,
    ):
        return t("tui.locked")
    return t("tui.unreadable")


def recent_audits(db: Path | None) -> RecentAudits:
    try:
        with browse_history(db) as conn:
            rows = tuple(list_audits(conn, limit=20))
    except READ_ERRORS as exc:
        return RecentAudits(read_error(exc), show_save_hint=isinstance(exc, FileNotFoundError))

    if not rows:
        return RecentAudits(t("history.no_audits"), show_save_hint=True)
    return RecentAudits(t("tui.key_warning") if missing_key_hint(db) else "", rows)
