"""Interactive CLI entrypoint and compatibility facade."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from adb_debloat_wizard.adb import (
    HardeningOption,
    dump_android_state,
    find_adb,
    wait_for_adb_device,
)
from adb_debloat_wizard.agent import FrozenAuditBundle, run_agent_with_retry
from adb_debloat_wizard.audit_workflow import HistoryPolicy
from adb_debloat_wizard.commands import (
    actions as _actions,
    audit as _audit,
    doctor as _doctor,
    history as _history,
)
from adb_debloat_wizard.commands.actions import (
    select_hardening_options,
    select_packages_to_disable,
    select_packages_to_restrict,
)
from adb_debloat_wizard.commands.parser import parse_args
from adb_debloat_wizard.dlp import DlpPreviewSummary
from adb_debloat_wizard.history import build_audit_snapshot, compute_prompt_template_hash
from adb_debloat_wizard.i18n import detect_initial_language, set_language
from adb_debloat_wizard.models import (
    ApiAgentConfig,
    PackageFinding,
    RollbackEntry,
    SafePackageFinding,
)
from adb_debloat_wizard.policy import is_potentially_critical
from adb_debloat_wizard.presentation import print_report_tables, render_markdown
from adb_debloat_wizard.recovery import DEFAULT_RECOVERY_DIR
from adb_debloat_wizard.storage import (
    connect_read_write,
    resolve_db_path,
    resolve_key_path,
    save_audit_snapshot,
)

__all__ = [
    "_confirm_provider_transmission",
    "execute_disable",
    "execute_hardening",
    "execute_restrict",
    "is_potentially_critical",
    "main",
    "parse_args",
    "print_report_tables",
    "render_markdown",
    "run_rollback",
    "select_hardening_options",
    "select_packages_to_disable",
    "select_packages_to_restrict",
]


def _confirm_provider_transmission(
    agent_name: str,
    agent_cfg: ApiAgentConfig | object,
    audit_dir: Path,
    exclude_categories: Sequence[str],
    redact_fields: Sequence[str],
    *,
    frozen_bundle: FrozenAuditBundle | None = None,
    dlp_preview: DlpPreviewSummary | None = None,
) -> bool:
    return _audit.confirm_provider_transmission(
        agent_name,
        agent_cfg,
        audit_dir,
        exclude_categories,
        redact_fields,
        frozen_bundle=frozen_bundle,
        dlp_preview=dlp_preview,
    )


def execute_disable(
    adb: str | None,
    serial: str | None,
    items: Sequence[SafePackageFinding],
    out_dir: Path,
    dry_run: bool,
    recovery_dir: Path | None = None,
) -> Path | None:
    return _actions.execute_disable(
        adb,
        serial,
        items,
        out_dir,
        dry_run,
        recovery_dir=recovery_dir,
        find_adb_fn=find_adb,
        wait_for_device_fn=wait_for_adb_device,
    )


def execute_restrict(
    adb: str | None,
    serial: str | None,
    items: Sequence[PackageFinding],
    out_dir: Path,
    dry_run: bool,
    recovery_dir: Path | None = None,
) -> list[RollbackEntry]:
    return _actions.execute_restrict(
        adb,
        serial,
        items,
        out_dir,
        dry_run,
        recovery_dir=recovery_dir,
        find_adb_fn=find_adb,
        wait_for_device_fn=wait_for_adb_device,
    )


def execute_hardening(
    adb: str | None,
    serial: str | None,
    options: Sequence[HardeningOption],
    out_dir: Path,
    dry_run: bool,
    recovery_dir: Path | None = None,
) -> list[RollbackEntry]:
    return _actions.execute_hardening(
        adb,
        serial,
        options,
        out_dir,
        dry_run,
        recovery_dir=recovery_dir,
        find_adb_fn=find_adb,
        wait_for_device_fn=wait_for_adb_device,
    )


def run_rollback(
    rollback_path: Path | None,
    dry_run: bool,
    recovery_dir: Path = DEFAULT_RECOVERY_DIR,
) -> None:
    _actions.run_rollback(
        rollback_path,
        dry_run,
        recovery_dir=recovery_dir,
        find_adb_fn=find_adb,
    )


def _build_audit_deps() -> _audit.AuditDeps:
    return _audit.AuditDeps(
        find_adb=find_adb,
        wait_for_adb_device=wait_for_adb_device,
        dump_android_state=dump_android_state,
        confirm_provider_transmission=_confirm_provider_transmission,
        run_agent_with_retry=run_agent_with_retry,
        select_packages_to_disable=select_packages_to_disable,
        select_packages_to_restrict=select_packages_to_restrict,
        execute_disable=execute_disable,
        execute_restrict=execute_restrict,
        compute_prompt_template_hash=compute_prompt_template_hash,
        build_audit_snapshot=build_audit_snapshot,
        resolve_db_path=resolve_db_path,
        resolve_key_path=resolve_key_path,
        connect_read_write=connect_read_write,
        save_audit_snapshot=save_audit_snapshot,
    )


def _launch_dashboard(args: argparse.Namespace) -> None:
    from adb_debloat_wizard.tui import run_dashboard

    if args.harden:
        run_dashboard(args.config, args.db, harden=True)
        return
    if args.recovery is not None:
        run_dashboard(args.config, args.db, recovery=args.recovery)
        return
    if not args.live and args.skip_dump is None:
        if overrides := _audit.dlp_overrides(args):
            dlp = _audit.load_audit_config(args.config).dlp.model_copy(update=overrides)
            run_dashboard(args.config, args.db, dlp=dlp)
        else:
            run_dashboard(args.config, args.db)
        return
    cfg = _audit.load_audit_config(args.config)
    options = replace(_audit.audit_options(cfg, args), allow_writes=args.allow_writes)
    if args.live:
        # The TUI is always a dry run. Only explicit opt-in can save a live snapshot.
        policy = HistoryPolicy(args.history is True, cfg.history.include_reasons, args.db)
        run_dashboard(args.config, args.db, live=(options, policy))
    else:
        run_dashboard(args.config, args.db, audit=(args.skip_dump, options))


def main() -> None:
    set_language(detect_initial_language(sys.argv[1:]), warn_missing=False)
    args = parse_args()
    if getattr(args, "lang", None):
        set_language(args.lang)

    if args.command == "tui":
        _launch_dashboard(args)
        return
    if args.command == "rollback":
        run_rollback(args.file, dry_run=args.dry_run)
        return
    if args.command == "harden":
        _actions.run_harden_command(
            args.dry_run,
            find_adb_fn=find_adb,
            wait_for_device_fn=wait_for_adb_device,
        )
        return
    if args.command == "audit":
        _audit.run_audit_command(args, _build_audit_deps())
        return
    if args.command == "doctor":
        _doctor.run_doctor_command(args)
        return

    history_handlers = {
        "devices": _history.run_devices_command,
        "history": _history.run_history_command,
        "show": _history.run_show_command,
        "diff": _history.run_diff_command,
        "import": _history.run_import_command,
        "db": _history.run_db_command,
    }
    history_handlers[args.command](args)
