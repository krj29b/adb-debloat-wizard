"""Argparse command definitions for adb-debloat-wizard."""

from __future__ import annotations

import argparse
from pathlib import Path

from adb_debloat_wizard import PACKAGE_NAME, __version__
from adb_debloat_wizard.capture import AUDIT_CATEGORIES
from adb_debloat_wizard.i18n import t
from adb_debloat_wizard.recovery import DEFAULT_RECOVERY_DIR


def _add_analysis_options(p_audit: argparse.ArgumentParser) -> None:
    p_audit.add_argument("--prompt", type=Path, default=None, help=t("cli.prompt_help"))
    p_audit.add_argument("--agent", type=str, default=None, help=t("cli.agent_help"))
    p_audit.add_argument("--model", type=str, default=None, help=t("cli.model_help"))
    p_audit.add_argument(
        "--exclude-category",
        action="append",
        choices=[cat for cat, _ in AUDIT_CATEGORIES],
        default=None,
        help=t("cli.exclude_category_help"),
    )
    p_audit.add_argument(
        "--redact",
        action="append",
        default=None,
        help=t("cli.redact_help"),
    )
    p_audit.add_argument(
        "--dlp-mode",
        choices=["off", "sanitize-required", "proxy-required"],
        default=None,
        help=t("cli.dlp_mode_help"),
    )
    p_audit.add_argument("--dlp-policy", type=Path, default=None, help=t("cli.dlp_policy_help"))
    p_audit.add_argument(
        "--dlp-executable", type=str, default=None, help=t("cli.dlp_executable_help")
    )
    p_audit.add_argument(
        "--dlp-proxy-url", type=str, default=None, help=t("cli.dlp_proxy_url_help")
    )
    p_audit.add_argument(
        "--dlp-ca-bundle", type=Path, default=None, help=t("cli.dlp_ca_bundle_help")
    )
    p_audit.add_argument(
        "--dlp-proxy-no-local-sanitize",
        action="store_true",
        help=t("cli.dlp_proxy_no_local_sanitize_help"),
    )
    p_audit.add_argument("--retries", type=int, default=1, help=t("cli.retries_help"))


def _add_audit_parser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p_audit = sub.add_parser("audit", help=t("cli.audit_help"))
    p_audit.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_audit.add_argument("--config", type=Path, default=None, help=t("cli.config_help"))
    p_audit.add_argument("--skip-dump", type=Path, help=t("cli.skip_dump_help"))
    _add_analysis_options(p_audit)
    p_audit.add_argument("--allow-writes", action="store_true", help=t("cli.allow_writes_help"))
    p_audit.add_argument("--dry-run", action="store_true", help=t("cli.dry_run_audit_help"))
    p_audit.add_argument("--db", type=Path, default=None, help=t("cli.db_help"))
    _add_history_flags(p_audit)


def _add_history_flags(parser: argparse.ArgumentParser) -> None:
    hist_grp = parser.add_mutually_exclusive_group()
    hist_grp.add_argument(
        "--history",
        dest="history",
        action="store_true",
        default=None,
        help=t("cli.history_flag_help"),
    )
    hist_grp.add_argument(
        "--no-history", dest="history", action="store_false", help=t("cli.no_history_flag_help")
    )


def _add_history_parsers(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p_dev = sub.add_parser("devices", help=t("cli.devices_help"))
    p_dev.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_dev.add_argument("--db", type=Path, default=None, help=t("cli.db_help"))

    p_hist = sub.add_parser("history", help=t("cli.history_help"))
    p_hist.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_hist.add_argument("--db", type=Path, default=None, help=t("cli.db_help"))
    p_hist.add_argument("--device", type=str, default=None, help=t("cli.device_id_help"))
    p_hist.add_argument("--limit", type=int, default=20, help=t("cli.limit_help"))

    p_show = sub.add_parser("show", help=t("cli.show_help"))
    p_show.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_show.add_argument("--db", type=Path, default=None, help=t("cli.db_help"))
    p_show.add_argument("audit_id", type=str, help=t("cli.audit_id_help"))

    p_diff = sub.add_parser("diff", help=t("cli.diff_help"))
    p_diff.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_diff.add_argument("--db", type=Path, default=None, help=t("cli.db_help"))
    p_diff.add_argument("--device", type=str, default=None, help=t("cli.device_id_help"))
    p_diff.add_argument("--last", action="store_true", help=t("cli.diff_last_help"))
    p_diff.add_argument("audit_ids", nargs="*", help=t("cli.diff_audits_help"))

    p_imp = sub.add_parser("import", help=t("cli.import_help"))
    p_imp.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_imp.add_argument("--db", type=Path, default=None, help=t("cli.db_help"))
    p_imp.add_argument("audit_dir", type=Path, help=t("cli.import_audit_dir_help"))
    p_imp.add_argument("report_json", type=Path, help=t("cli.import_report_help"))
    imp_dev = p_imp.add_mutually_exclusive_group()
    imp_dev.add_argument("--device", type=str, default=None, help=t("cli.device_id_help"))
    imp_dev.add_argument("--serial", type=str, default=None, help=t("cli.import_serial_help"))
    p_imp.add_argument(
        "--captured-at", type=str, default=None, help=t("cli.import_captured_at_help")
    )


def _add_db_parser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p_db = sub.add_parser("db", help=t("cli.db_cmd_help"))
    p_db.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    db_sub = p_db.add_subparsers(dest="db_command", required=True)

    p_chk = db_sub.add_parser("check", help=t("cli.db_check_help"))
    p_chk.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_chk.add_argument("--db", type=Path, default=None, help=t("cli.db_help"))

    p_bak = db_sub.add_parser("backup", help=t("cli.db_backup_help"))
    p_bak.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_bak.add_argument("--db", type=Path, default=None, help=t("cli.db_help"))
    p_bak.add_argument("output_path", type=Path, help=t("cli.db_backup_out_help"))

    p_prune = db_sub.add_parser("prune", help=t("cli.db_prune_help"))
    p_prune.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_prune.add_argument("--db", type=Path, default=None, help=t("cli.db_help"))
    p_prune.add_argument("--device", type=str, default=None, help=t("cli.device_id_help"))
    p_prune.add_argument("--before", type=str, default=None, help=t("cli.db_prune_before_help"))
    p_prune.add_argument(
        "--delete-device", action="store_true", help=t("cli.db_prune_delete_device_help")
    )
    p_prune.add_argument("--dry-run", action="store_true", help=t("cli.db_prune_dry_run_help"))

    p_sync = db_sub.add_parser("sync-recovery", help=t("cli.db_sync_recovery_help"))
    p_sync.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_sync.add_argument("--db", type=Path, default=None, help=t("cli.db_help"))
    p_sync.add_argument(
        "--recovery-dir",
        type=Path,
        default=DEFAULT_RECOVERY_DIR,
        help=t("cli.db_recovery_dir_help"),
    )

    p_ridx = db_sub.add_parser("recovery-index", help=t("cli.db_recovery_index_help"))
    p_ridx.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_ridx.add_argument("--db", type=Path, default=None, help=t("cli.db_help"))
    p_ridx.add_argument("--device", type=str, default=None, help=t("cli.device_id_help"))
    p_ridx.add_argument("--limit", type=int, default=50, help=t("cli.limit_help"))


def _add_doctor_parser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p_doc = sub.add_parser("doctor", help=t("cli.doctor_help"))
    p_doc.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_doc.add_argument("--config", type=Path, default=None, help=t("cli.config_help"))
    p_doc.add_argument("--agent", type=str, default=None, help=t("cli.agent_help"))
    p_doc.add_argument("--db", type=Path, default=None, help=t("cli.db_help"))
    p_doc.add_argument(
        "--recovery-dir",
        type=Path,
        default=DEFAULT_RECOVERY_DIR,
        help=t("cli.doctor_recovery_dir_help"),
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=t("cli.description"))
    parser.add_argument(
        "--version",
        action="version",
        version=f"{PACKAGE_NAME} {__version__}",
        help=t("cli.version_help"),
    )
    parser.add_argument("--lang", type=str, default=None, help=t("cli.lang_help"))
    sub = parser.add_subparsers(dest="command", required=True)

    _add_audit_parser(sub)

    p_harden = sub.add_parser("harden", help=t("cli.harden_help"))
    p_harden.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_harden.add_argument("--dry-run", action="store_true", help=t("cli.dry_run_harden_help"))

    p_rb = sub.add_parser("rollback", help=t("cli.rollback_help"))
    p_rb.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_rb.add_argument("file", type=Path, nargs="?", default=None, help=t("cli.rollback_file_help"))
    p_rb.add_argument("--dry-run", action="store_true", help=t("cli.dry_run_rollback_help"))

    _add_history_parsers(sub)
    _add_db_parser(sub)
    _add_doctor_parser(sub)
    tui = sub.add_parser("tui", help=t("cli.tui_help"))
    tui.add_argument("--lang", default=argparse.SUPPRESS, help=t("cli.lang_help"))
    tui.add_argument("--config", type=Path, help=t("cli.config_help"))
    source = tui.add_mutually_exclusive_group()
    source.add_argument(
        "--recovery", nargs="?", const=True, type=Path, metavar="FILE", help=t("restore.help")
    )
    source.add_argument("--harden", action="store_true", help=t("cli.harden_help"))
    tui.add_argument("--allow-writes", action="store_true", help=t("changes.help"))
    source.add_argument("--live", action="store_true", help=t("live.help"))
    source.add_argument("--skip-dump", type=Path, help=t("cli.skip_dump_help"))
    _add_analysis_options(tui)
    _add_history_flags(tui)
    tui.add_argument("--db", type=Path, help=t("cli.db_help"))

    args = parser.parse_args()
    if args.command == "tui" and args.allow_writes and not (args.live or args.skip_dump):
        tui.error(t("changes.help"))
    return args
