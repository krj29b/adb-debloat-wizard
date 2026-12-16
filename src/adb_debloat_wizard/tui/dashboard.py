"""Load a single read-only view without depending on Textual."""

import sqlite3
from dataclasses import dataclass
from pathlib import Path

import yaml

from adb_debloat_wizard.config import load_wrapper_config
from adb_debloat_wizard.history import AuditSummary
from adb_debloat_wizard.i18n import t
from adb_debloat_wizard.storage import (
    DatabaseLockedError,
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


def history_preference(config: Path | None) -> str:
    try:
        enabled = load_wrapper_config(config).history.enabled
    except (OSError, ValueError, yaml.YAMLError):
        return t("tui.config_error")
    return t("tui.enabled") if enabled else t("tui.disabled")


def recent_audits(db: Path | None) -> RecentAudits:
    try:
        with browse_history(db) as conn:
            rows = tuple(list_audits(conn, limit=20))
    except FileNotFoundError:
        return RecentAudits(t("tui.missing"), show_save_hint=True)
    except SchemaVersionError:
        return RecentAudits(t("tui.newer"))
    except DatabaseLockedError:
        return RecentAudits(t("tui.locked"))
    except sqlite3.Error as exc:
        if getattr(exc, "sqlite_errorcode", None) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            return RecentAudits(t("tui.locked"))
        return RecentAudits(t("tui.unreadable"))
    except (StorageError, OSError, ValueError):
        return RecentAudits(t("tui.unreadable"))

    if not rows:
        return RecentAudits(t("history.no_audits"), show_save_hint=True)
    return RecentAudits(t("tui.key_warning") if missing_key_hint(db) else "", rows)
