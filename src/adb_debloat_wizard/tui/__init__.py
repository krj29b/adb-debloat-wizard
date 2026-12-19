"""Load the interactive dashboard only for an explicit terminal session."""

import sys
from pathlib import Path

from adb_debloat_wizard.audit_workflow import AuditOptions, HistoryPolicy
from adb_debloat_wizard.i18n import t
from adb_debloat_wizard.models import DlpConfig
from adb_debloat_wizard.recovery import EXIT_ERROR


def run_dashboard(
    config: Path | None,
    db: Path | None,
    *,
    audit: tuple[Path, AuditOptions] | None = None,
    recovery: Path | bool = False,
    harden: bool = False,
    live: tuple[AuditOptions, HistoryPolicy] | None = None,
    dlp: DlpConfig | None = None,
) -> None:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print(t("tui.terminal_required"), file=sys.stderr)
        raise SystemExit(EXIT_ERROR)

    from adb_debloat_wizard.tui.app import Dashboard

    Dashboard(config, db, audit=audit, live=live, recovery=recovery, harden=harden, dlp=dlp).run()
