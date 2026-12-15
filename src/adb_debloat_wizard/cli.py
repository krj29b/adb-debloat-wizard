"""Interactive CLI entrypoint, prompt orchestration, and command routing."""

from __future__ import annotations

import argparse
import sqlite3
import sys
from collections.abc import Collection, Sequence
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import questionary
import yaml
from pydantic import ValidationError
from rich.panel import Panel

from adb_debloat_wizard import PACKAGE_NAME, __version__
from adb_debloat_wizard.adb import (
    HARDENING_OPTIONS,
    DeviceTargetError,
    HardeningOption,
    allocate_audit_dir,
    dump_android_state,
    find_adb,
    require_adb_device,
    wait_for_adb_device,
)
from adb_debloat_wizard.agent import (
    AUDIT_CATEGORIES,
    FrozenAuditBundle,
    describe_provider,
    freeze_audit_bundle,
    run_agent_with_retry,
)
from adb_debloat_wizard.config import ConfigNotFoundError, load_wrapper_config
from adb_debloat_wizard.diff import DiffDeviceMismatchError, diff_snapshots
from adb_debloat_wizard.history import (
    AuditSnapshot,
    build_audit_snapshot,
    compute_prompt_template_hash,
    parse_prune_cutoff,
)
from adb_debloat_wizard.i18n import console, detect_initial_language, set_language, t
from adb_debloat_wizard.models import (
    ApiAgentConfig,
    AuditReport,
    DumpMetadata,
    PackageFinding,
    RollbackEntry,
    RollbackRecord,
    SafePackageFinding,
    WrapperConfig,
)
from adb_debloat_wizard.operations import (
    DisableWorkflowResult,
    apply_disable_packages,
    apply_hardening_options,
    apply_restrict_packages,
    apply_uninstall_fallback,
    filter_reversible_uninstalls,
    reboot_device,
)
from adb_debloat_wizard.planner import (
    build_action_plan,
    check_package_policy_block,
    is_potentially_critical,
    verify_imported_dump_for_writes,
)
from adb_debloat_wizard.presentation import (
    print_audit_detail,
    print_db_check,
    print_devices_table,
    print_diff_summary,
    print_disable_results,
    print_hardening_results,
    print_history_table,
    print_planned_disable,
    print_planned_hardening,
    print_planned_restrict,
    print_provider_preview,
    print_prune_preview,
    print_recovery_index_table,
    print_report_tables,
    print_restrict_results,
    print_rollback_dry_run,
    print_rollback_outcomes,
    print_rollback_panel,
    print_uninstall_results,
    render_markdown,
)
from adb_debloat_wizard.recovery import (
    DEFAULT_RECOVERY_DIR,
    EXIT_ERROR,
    EXIT_OK,
    RecoveryLockError,
    RollbackSummary,
    StaleRecoveryRecordError,
    discover_latest_recovery_file,
    execute_rollback_record,
    load_recovery_record,
)
from adb_debloat_wizard.storage import (
    CURRENT_SCHEMA_VERSION,
    BackupExistsError,
    MissingIdentityKeyError,
    PrunePreview,
    PruneResult,
    PruneSelectionChangedError,
    SaveSnapshotResult,
    SchemaVersionError,
    StorageError,
    backup_database,
    check_database,
    compute_serial_hmac,
    connect_read_only,
    connect_read_write,
    ensure_schema,
    execute_prune,
    get_audit_snapshot,
    get_latest_two_audits,
    list_audits,
    list_devices,
    list_recovery_index,
    load_installation_key_readonly,
    load_or_create_installation_key,
    preview_prune,
    resolve_db_path,
    resolve_device_id,
    resolve_key_path,
    save_audit_snapshot,
    sync_recovery_index,
)

__all__ = ["is_potentially_critical", "main", "parse_args", "render_markdown"]


def select_packages_to_disable(
    report: AuditReport,
    eligible_items: Sequence[SafePackageFinding] | None = None,
    skipped_items: Sequence[tuple[SafePackageFinding, str]] = (),
) -> list[SafePackageFinding]:
    console.print(Panel.fit(t("step5.panel")))
    print_report_tables(report)

    for item, reason in skipped_items:
        console.print(
            t(
                "step5.skipped_ineligible",
                profile=item.profile,
                package=item.package,
                reason=reason,
            )
        )

    candidates = list(report.safe_to_disable if eligible_items is None else eligible_items)
    if not candidates:
        console.print(t("step5.no_safe"))
        return []

    choices = []
    for item in candidates:
        warn = t("step5.critical_warning") if is_potentially_critical(item.package) else ""
        choices.append(
            questionary.Choice(
                title=f"[{item.profile}] {item.package} — {item.reason}{warn}",
                value=item,
                checked=False,
            )
        )

    selected: list[SafePackageFinding] | None = questionary.checkbox(
        t("step5.select_prompt"),
        choices=choices,
    ).ask()

    return selected or []


def _resolve_target_serial(adb_bin: str, serial: str | None) -> str:
    if serial:
        return require_adb_device(adb_bin, serial)
    return wait_for_adb_device(adb_bin)


def _handle_uninstall_fallback(
    adb_bin: str,
    active_serial: str,
    disable_res: DisableWorkflowResult,
) -> None:
    if not disable_res.failed_items:
        return
    reversible, skipped_results = filter_reversible_uninstalls(
        adb_bin, active_serial, disable_res.failed_items
    )
    print_uninstall_results(skipped_results)
    if (
        reversible
        and questionary.confirm(
            t("step6.confirm_uninstall_fallback", count=len(reversible)), default=False
        ).ask()
    ):
        uninstall_res = apply_uninstall_fallback(
            adb_bin, active_serial, reversible, disable_res.journal
        )
        print_uninstall_results(uninstall_res.results)


def execute_disable(
    adb: str | None,
    serial: str | None,
    items: Sequence[SafePackageFinding],
    out_dir: Path,
    dry_run: bool,
    recovery_dir: Path | None = None,
) -> Path | None:
    console.print(Panel.fit(t("step6.panel")))

    if not items:
        console.print(t("step6.none_selected"))
        return None

    if dry_run:
        console.print(t("step6.dry_run"))
        print_planned_disable(items)
        return None

    adb_bin = adb or find_adb()
    active_serial = _resolve_target_serial(adb_bin, serial)
    console.print(t("step6.target_device", serial=active_serial))
    print_planned_disable(items)

    if not questionary.confirm(
        t("step6.confirm_disable", count=len(items), serial=active_serial),
        default=False,
    ).ask():
        console.print(t("step6.cancelled"))
        return None

    disable_res = apply_disable_packages(adb_bin, active_serial, items, recovery_dir or out_dir)
    print_disable_results(disable_res)
    _handle_uninstall_fallback(adb_bin, active_serial, disable_res)

    if disable_res.recovery_path is not None:
        console.print(t("step6.rollback_saved", path=disable_res.recovery_path))
        if questionary.confirm(t("step6.confirm_reboot"), default=False).ask():
            reboot_device(adb_bin, active_serial)
            console.print(t("step6.reboot_sent"))
    return disable_res.recovery_path


def select_packages_to_restrict(
    report: AuditReport,
    eligible_items: Sequence[PackageFinding] | None = None,
    skipped_items: Sequence[tuple[PackageFinding, str]] = (),
) -> list[PackageFinding]:
    raw_candidates = list(report.move_to_shelter if eligible_items is None else eligible_items)
    candidates: list[PackageFinding] = []
    extra_skipped: list[tuple[PackageFinding, str]] = list(skipped_items)
    for item in raw_candidates:
        block_reason = check_package_policy_block(item.package)
        if block_reason is not None:
            extra_skipped.append((item, block_reason))
            continue
        candidates.append(item)

    if not candidates and not extra_skipped:
        return []
    console.print(Panel.fit(t("restrict.panel")))
    for item, reason in extra_skipped:
        console.print(
            t(
                "restrict.skipped_ineligible",
                profile=item.profile,
                package=item.package,
                reason=reason,
            )
        )
    if not candidates:
        return []
    choices = [
        questionary.Choice(
            title=f"[{item.profile}] {item.package} — {item.reason}",
            value=item,
            checked=False,
        )
        for item in candidates
    ]
    selected: list[PackageFinding] | None = questionary.checkbox(
        t("restrict.select_prompt"),
        choices=choices,
    ).ask()
    return selected or []


def execute_restrict(
    adb: str | None,
    serial: str | None,
    items: Sequence[PackageFinding],
    out_dir: Path,
    dry_run: bool,
    recovery_dir: Path | None = None,
) -> list[RollbackEntry]:
    if not items:
        return []

    if dry_run:
        console.print(t("restrict.dry_run"))
        print_planned_restrict(items)
        return []

    adb_bin = adb or find_adb()
    active_serial = _resolve_target_serial(adb_bin, serial)
    console.print(t("step6.target_device", serial=active_serial))
    print_planned_restrict(items)

    if not questionary.confirm(
        t("restrict.confirm", count=len(items), serial=active_serial), default=False
    ).ask():
        console.print(t("restrict.cancelled"))
        return []

    result = apply_restrict_packages(adb_bin, active_serial, items, recovery_dir or out_dir)
    print_restrict_results(result)
    if result.recovery_path is not None:
        console.print(t("step6.rollback_saved", path=result.recovery_path))
    return result.entries


def _confirm_and_execute_rollback(
    rollback_path: Path, record: RollbackRecord
) -> RollbackSummary | None:
    adb = find_adb()
    current = record
    while True:
        if not questionary.confirm(
            t("rollback.confirm", count=len(current.entries), serial=current.device_serial),
            default=False,
        ).ask():
            console.print(t("rollback.cancelled"))
            return None

        try:
            return execute_rollback_record(adb, current, rollback_path)
        except StaleRecoveryRecordError as stale:
            console.print(t("rollback.journal_changed"))
            if stale.current_record is None:
                sys.exit(EXIT_ERROR)
            current = stale.current_record
            print_rollback_panel(rollback_path, current)
        except RecoveryLockError as exc:
            console.print(t("rollback.locked", path=rollback_path, error=exc))
            sys.exit(EXIT_ERROR)
        except DeviceTargetError as exc:
            console.print(f"[bold red]{exc}[/bold red]")
            sys.exit(EXIT_ERROR)


def run_rollback(
    rollback_path: Path | None,
    dry_run: bool,
    recovery_dir: Path = DEFAULT_RECOVERY_DIR,
) -> None:
    if rollback_path is None:
        rollback_path = discover_latest_recovery_file(recovery_dir)
        if rollback_path is None:
            console.print(t("errors.no_rollback_file"))
            sys.exit(EXIT_ERROR)

    try:
        record = load_recovery_record(rollback_path)
    except (OSError, ValueError, ValidationError) as exc:
        console.print(t("errors.invalid_rollback_file", path=rollback_path, error=exc))
        sys.exit(EXIT_ERROR)

    print_rollback_panel(rollback_path, record)

    if dry_run:
        print_rollback_dry_run(record)
        return

    summary = _confirm_and_execute_rollback(rollback_path, record)
    if summary is None:
        return

    print_rollback_outcomes(summary)
    if summary.exit_code != EXIT_OK:
        sys.exit(summary.exit_code)


def select_hardening_options() -> list[HardeningOption]:
    console.print(Panel.fit(t("harden.panel")))
    choices = [
        questionary.Choice(title=t(opt.label_key), value=opt, checked=False)
        for opt in HARDENING_OPTIONS
    ]
    selected: list[HardeningOption] | None = questionary.checkbox(
        t("harden.select_prompt"),
        choices=choices,
    ).ask()
    return selected or []


def execute_hardening(
    adb: str | None,
    serial: str | None,
    options: Sequence[HardeningOption],
    out_dir: Path,
    dry_run: bool,
    recovery_dir: Path | None = None,
) -> list[RollbackEntry]:
    if not options:
        return []

    if dry_run:
        console.print(t("harden.dry_run"))
        print_planned_hardening(options)
        return []

    adb_bin = adb or find_adb()
    active_serial = _resolve_target_serial(adb_bin, serial)
    console.print(t("step6.target_device", serial=active_serial))
    print_planned_hardening(options)

    if not questionary.confirm(
        t("harden.confirm", count=len(options), serial=active_serial), default=False
    ).ask():
        console.print(t("harden.cancelled"))
        return []

    result = apply_hardening_options(adb_bin, active_serial, options, recovery_dir or out_dir)
    print_hardening_results(result)
    if result.recovery_path is not None:
        console.print(t("step6.rollback_saved", path=result.recovery_path))
    return result.entries


def _add_audit_parser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p_audit = sub.add_parser("audit", help=t("cli.audit_help"))
    p_audit.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_audit.add_argument("--config", type=Path, default=None, help=t("cli.config_help"))
    p_audit.add_argument("--prompt", type=Path, default=None, help=t("cli.prompt_help"))
    p_audit.add_argument("--agent", type=str, default=None, help=t("cli.agent_help"))
    p_audit.add_argument("--model", type=str, default=None, help=t("cli.model_help"))
    p_audit.add_argument("--skip-dump", type=Path, default=None, help=t("cli.skip_dump_help"))
    p_audit.add_argument("--allow-writes", action="store_true", help=t("cli.allow_writes_help"))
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
    p_audit.add_argument("--retries", type=int, default=1, help=t("cli.retries_help"))
    p_audit.add_argument("--dry-run", action="store_true", help=t("cli.dry_run_audit_help"))
    p_audit.add_argument("--db", type=Path, default=None, help=t("cli.db_help"))
    hist_grp = p_audit.add_mutually_exclusive_group()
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

    return parser.parse_args()


def _run_harden_command(dry_run: bool) -> None:
    options = select_hardening_options()
    ts = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    execute_hardening(
        None,
        None,
        options,
        Path("audits") / f"harden_{ts}_{uuid4().hex[:8]}",
        dry_run=dry_run,
        recovery_dir=DEFAULT_RECOVERY_DIR,
    )


def _confirm_provider_transmission(
    agent_name: str,
    agent_cfg: ApiAgentConfig | object,
    audit_dir: Path,
    exclude_categories: Sequence[str],
    redact_fields: Sequence[str],
    *,
    frozen_bundle: FrozenAuditBundle | None = None,
) -> bool:
    provider = describe_provider(agent_name, agent_cfg)  # type: ignore[arg-type]
    bundle = frozen_bundle or freeze_audit_bundle(
        audit_dir,
        exclude_categories=exclude_categories,
        redact_fields=redact_fields,
    )
    print_provider_preview(provider, bundle.preview)
    if not questionary.confirm(t("step34.confirm_send", agent=agent_name), default=False).ask():
        console.print(t("step34.send_cancelled"))
        return False
    return True


def _resolve_audit_write_mode(
    args: argparse.Namespace,
    audit_dir: Path,
    serial: str | None,
    required_profiles: Collection[str] | None = None,
) -> tuple[bool, str | None]:
    if args.dry_run:
        return True, serial
    if not args.skip_dump:
        return False, serial
    if not args.allow_writes:
        console.print(t("step2.imported_readonly"))
        return True, None
    adb_bin = find_adb()
    guard = verify_imported_dump_for_writes(
        audit_dir,
        adb_bin,
        allow_writes=True,
        required_profiles=required_profiles,
    )
    if not guard.allowed:
        console.print(t("step2.write_blocked", reason=guard.reason or "unknown"))
        return True, None
    return False, guard.serial


def _prepare_audit_source(args: argparse.Namespace) -> tuple[Path, str | None, str | None]:
    if args.skip_dump:
        console.print(t("step2.skipped", audit_dir=args.skip_dump))
        return args.skip_dump, None, None
    adb = find_adb()
    serial = wait_for_adb_device(adb)
    audit_dir = allocate_audit_dir(Path("audits"))
    dump_android_state(adb, serial, audit_dir)
    return audit_dir, adb, serial


def _write_audit_artifacts(audit_dir: Path, report: AuditReport) -> None:
    json_out = audit_dir / "audit_result.json"
    md_out = audit_dir / "audit_result.md"
    json_out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    md_out.write_text(render_markdown(report), encoding="utf-8")
    console.print(t("step34.report_saved", json_out=json_out, md_out=md_out))


def _resolve_agent_config(
    cfg: WrapperConfig, args: argparse.Namespace
) -> tuple[str, ApiAgentConfig | object]:
    agent_name = args.agent or cfg.active_agent
    if agent_name not in cfg.agents:
        console.print(t("errors.unknown_agent", agent=agent_name, available=", ".join(cfg.agents)))
        sys.exit(EXIT_ERROR)
    agent_cfg = cfg.agents[agent_name]
    if args.model and isinstance(agent_cfg, ApiAgentConfig):
        agent_cfg = agent_cfg.model_copy(update={"model": args.model})
    return agent_name, agent_cfg


def _resolve_history_preference(args: argparse.Namespace, cfg: WrapperConfig) -> bool:
    history_flag = getattr(args, "history", None)
    if args.skip_dump is not None:
        if history_flag is True:
            console.print(t("history.skip_dump_not_saved"))
        return False
    if history_flag is not None:
        return bool(history_flag)
    if args.dry_run:
        return False
    return cfg.history.enabled


def _persist_audit_history(
    *,
    audit_id: str,
    audit_dir: Path,
    report: AuditReport,
    serial: str,
    agent_name: str,
    agent_cfg: ApiAgentConfig | object,
    prompt_path: Path | None,
    include_reasons: bool,
    db_override: Path | None,
) -> None:
    key_path: Path | None = None
    try:
        db_path = resolve_db_path(db_override)
        key_path = resolve_key_path(data_dir=db_path.parent if db_override is not None else None)
        provider_summary = describe_provider(agent_name, agent_cfg)  # type: ignore[arg-type]
        prompt_hash = compute_prompt_template_hash(prompt_path)
        snapshot = build_audit_snapshot(
            audit_dir,
            report,
            audit_id=audit_id,
            source="live",
            provider=provider_summary.name,
            model=provider_summary.model,
            prompt_template_hash=prompt_hash,
            include_reasons=include_reasons,
        )
        key = load_or_create_installation_key(key_path, db_path=db_path)
        serial_hmac = compute_serial_hmac(serial, key)
        conn, _ = connect_read_write(db_path)
        try:
            ensure_schema(conn, db_path=db_path)
            result = save_audit_snapshot(conn, snapshot, serial_hmac=serial_hmac)
        finally:
            conn.close()
        console.print(
            t("history.audit_saved", audit_id=result.audit_id, device_id=result.device_id)
        )
    except MissingIdentityKeyError:
        console.print(t("history.save_failed_missing_key", key_path=key_path))
    except (StorageError, sqlite3.Error, OSError, ValueError, RuntimeError) as exc:
        console.print(t("history.save_failed", error=exc))


def _load_audit_config(config_path: Path | None) -> WrapperConfig:
    try:
        return load_wrapper_config(config_path)
    except ConfigNotFoundError:
        console.print(t("errors.config_not_found", path=config_path), soft_wrap=True)
        sys.exit(EXIT_ERROR)
    except (OSError, yaml.YAMLError, ValidationError, ValueError) as exc:
        console.print(t("errors.invalid_config", error=exc), soft_wrap=True)
        sys.exit(EXIT_ERROR)


def _execute_audit_actions(
    args: argparse.Namespace,
    report: AuditReport,
    audit_dir: Path,
    adb: str | None,
    serial: str | None,
) -> None:
    plan = build_action_plan(report, audit_dir)
    if plan.conflicts:
        console.print(t("step5.conflicts_found", conflicts=", ".join(plan.conflicts)))

    required_profiles = {i.profile for i in (*plan.eligible_disable, *plan.eligible_restrict)}
    effective_dry_run, verified_serial = _resolve_audit_write_mode(
        args, audit_dir, serial, required_profiles=required_profiles
    )
    write_adb = adb or (find_adb() if not effective_dry_run else None)

    selected = select_packages_to_disable(
        report,
        eligible_items=plan.eligible_disable,
        skipped_items=plan.skipped_ineligible,
    )
    execute_disable(
        write_adb,
        verified_serial,
        selected,
        audit_dir,
        dry_run=effective_dry_run,
        recovery_dir=DEFAULT_RECOVERY_DIR,
    )

    restricted = select_packages_to_restrict(
        report,
        eligible_items=plan.eligible_restrict,
        skipped_items=plan.skipped_restrict,
    )
    execute_restrict(
        write_adb,
        verified_serial,
        restricted,
        audit_dir,
        dry_run=effective_dry_run,
        recovery_dir=DEFAULT_RECOVERY_DIR,
    )


def _run_audit_command(args: argparse.Namespace) -> None:
    cfg = _load_audit_config(args.config)
    set_language(args.lang or cfg.language)

    save_history = _resolve_history_preference(args, cfg)

    agent_name, agent_cfg = _resolve_agent_config(cfg, args)
    audit_dir, adb, serial = _prepare_audit_source(args)

    exclude_cats = args.exclude_category or []
    redact_fields = args.redact or []
    frozen_bundle = freeze_audit_bundle(
        audit_dir,
        exclude_categories=exclude_cats,
        redact_fields=redact_fields,
    )
    if not _confirm_provider_transmission(
        agent_name,
        agent_cfg,
        audit_dir,
        exclude_cats,
        redact_fields,
        frozen_bundle=frozen_bundle,
    ):
        return

    report = run_agent_with_retry(
        agent_name=agent_name,
        agent_cfg=agent_cfg,  # type: ignore[arg-type]
        base_prompt=args.prompt,
        audit_dir=audit_dir,
        retries=args.retries,
        exclude_categories=exclude_cats,
        redact_fields=redact_fields,
        frozen_bundle=frozen_bundle,
    )
    _write_audit_artifacts(audit_dir, report)
    if save_history and serial is not None:
        _persist_audit_history(
            audit_id=str(uuid4()),
            audit_dir=audit_dir,
            report=report,
            serial=serial,
            agent_name=agent_name,
            agent_cfg=agent_cfg,
            prompt_path=args.prompt,
            include_reasons=cfg.history.include_reasons,
            db_override=getattr(args, "db", None),
        )

    _execute_audit_actions(args, report, audit_dir, adb, serial)


def _missing_key_hint(db_override: Path | None) -> Path | None:
    db_path = resolve_db_path(db_override)
    key_path = resolve_key_path(data_dir=db_path.parent if db_override is not None else None)
    try:
        key = load_installation_key_readonly(key_path)
    except StorageError:
        return key_path
    return key_path if key is None else None


def _open_readonly_checked(db_override: Path | None) -> sqlite3.Connection:
    db_path = resolve_db_path(db_override)
    conn = connect_read_only(db_path)
    try:
        row = conn.execute("PRAGMA user_version").fetchone()
        version = int(row[0]) if row is not None else 0
        if version > CURRENT_SCHEMA_VERSION:
            raise SchemaVersionError(
                f"Database schema version {version} is newer than supported v{CURRENT_SCHEMA_VERSION}."
            )
    except Exception:
        conn.close()
        raise
    return conn


def _run_devices_command(args: argparse.Namespace) -> None:
    db_path = resolve_db_path(args.db)
    if not db_path.exists():
        print_devices_table([])
        return
    try:
        with closing(_open_readonly_checked(args.db)) as conn:
            devices = list_devices(conn)
    except (StorageError, sqlite3.Error, OSError) as exc:
        console.print(t("history.db_error", error=exc))
        sys.exit(EXIT_ERROR)
    print_devices_table(devices, missing_key_path=_missing_key_hint(args.db))


def _run_history_command(args: argparse.Namespace) -> None:
    db_path = resolve_db_path(args.db)
    if not db_path.exists():
        print_history_table([])
        return
    try:
        with closing(_open_readonly_checked(args.db)) as conn:
            audits = list_audits(conn, device_id=args.device, limit=args.limit)
    except (StorageError, sqlite3.Error, OSError, ValueError) as exc:
        console.print(t("history.db_error", error=exc))
        sys.exit(EXIT_ERROR)
    print_history_table(audits, missing_key_path=_missing_key_hint(args.db))


def _run_show_command(args: argparse.Namespace) -> None:
    db_path = resolve_db_path(args.db)
    if not db_path.exists():
        console.print(t("history.db_not_found", path=db_path))
        sys.exit(EXIT_ERROR)
    try:
        with closing(_open_readonly_checked(args.db)) as conn:
            stored = get_audit_snapshot(conn, args.audit_id)
    except (StorageError, sqlite3.Error, OSError) as exc:
        console.print(t("history.db_error", error=exc))
        sys.exit(EXIT_ERROR)
    print_audit_detail(stored, missing_key_path=_missing_key_hint(args.db))


def _validate_diff_args(args: argparse.Namespace) -> bool:
    if args.last:
        return args.device is not None and not args.audit_ids
    return args.device is None and len(args.audit_ids) == 2


def _run_diff_command(args: argparse.Namespace) -> None:
    db_path = resolve_db_path(args.db)
    if not db_path.exists():
        console.print(t("history.db_not_found", path=db_path))
        sys.exit(EXIT_ERROR)
    if not _validate_diff_args(args):
        console.print(t("diff.invalid_args"))
        sys.exit(EXIT_ERROR)
    try:
        with closing(_open_readonly_checked(args.db)) as conn:
            if args.last:
                assert args.device is not None
                before, after = get_latest_two_audits(conn, args.device)
            else:
                before = get_audit_snapshot(conn, args.audit_ids[0])
                after = get_audit_snapshot(conn, args.audit_ids[1])
        diff = diff_snapshots(before, after)
    except (StorageError, DiffDeviceMismatchError, sqlite3.Error, OSError) as exc:
        console.print(t("history.db_error", error=exc))
        sys.exit(EXIT_ERROR)
    print_diff_summary(diff)


def _run_db_check(args: argparse.Namespace) -> None:
    db_path = resolve_db_path(args.db)
    if not db_path.exists():
        console.print(t("history.db_not_found", path=db_path))
        sys.exit(EXIT_ERROR)
    key_path = resolve_key_path(data_dir=db_path.parent if args.db is not None else None)
    try:
        report = check_database(db_path, key_path=key_path)
    except (StorageError, sqlite3.Error, OSError) as exc:
        console.print(t("history.db_error", error=exc))
        sys.exit(EXIT_ERROR)
    print_db_check(report)
    if not report.ok:
        sys.exit(EXIT_ERROR)


def _run_db_backup(args: argparse.Namespace) -> None:
    db_path = resolve_db_path(args.db)
    if not db_path.exists():
        console.print(t("history.db_not_found", path=db_path))
        sys.exit(EXIT_ERROR)
    key_path = resolve_key_path(data_dir=db_path.parent if args.db is not None else None)
    try:
        report = backup_database(db_path, args.output_path, key_path=key_path)
    except BackupExistsError:
        console.print(t("db.backup_exists", path=args.output_path))
        sys.exit(EXIT_ERROR)
    except (StorageError, sqlite3.Error, OSError) as exc:
        console.print(t("history.db_error", error=exc))
        sys.exit(EXIT_ERROR)
    console.print(
        t(
            "db.backup_saved",
            path=report.db_path,
            devices=report.device_count,
            audits=report.audit_count,
        )
    )


def _preview_prune_readonly(args: argparse.Namespace, cutoff: str | None) -> PrunePreview:
    with closing(_open_readonly_checked(args.db)) as ro_conn:
        return preview_prune(
            ro_conn,
            device_id=args.device,
            before=cutoff,
            delete_device=args.delete_device,
        )


def _execute_confirmed_prune(
    db_path: Path,
    args: argparse.Namespace,
    cutoff: str | None,
    expected_preview: PrunePreview,
) -> PruneResult:
    conn, _ = connect_read_write(db_path)
    try:
        ensure_schema(conn, db_path=db_path)
        return execute_prune(
            conn,
            device_id=args.device,
            before=cutoff,
            delete_device=args.delete_device,
            expected_preview=expected_preview,
        )
    finally:
        conn.close()


def _prune_has_targets(preview: PrunePreview, *, delete_device: bool) -> bool:
    return preview.audit_count > 0 or bool(delete_device and preview.device_ids)


def _run_db_prune(args: argparse.Namespace) -> None:
    db_path = resolve_db_path(args.db)
    if not db_path.exists():
        console.print(t("history.db_not_found", path=db_path))
        sys.exit(EXIT_ERROR)
    try:
        cutoff = parse_prune_cutoff(args.before) if args.before is not None else None
        preview = _preview_prune_readonly(args, cutoff)
    except (StorageError, sqlite3.Error, OSError, ValueError) as exc:
        console.print(t("history.db_error", error=exc))
        sys.exit(EXIT_ERROR)

    while True:
        print_prune_preview(preview, cutoff=cutoff, dry_run=args.dry_run)
        if args.dry_run or not _prune_has_targets(preview, delete_device=args.delete_device):
            return
        if not questionary.confirm(t("db.prune_confirm"), default=False).ask():
            console.print(t("db.prune_cancelled"))
            return
        try:
            result = _execute_confirmed_prune(db_path, args, cutoff, preview)
            break
        except PruneSelectionChangedError as changed:
            console.print(t("db.prune_selection_changed"))
            preview = changed.current_preview
        except (StorageError, sqlite3.Error, OSError, ValueError) as exc:
            console.print(t("history.db_error", error=exc))
            sys.exit(EXIT_ERROR)

    console.print(t("db.prune_done", devices=result.deleted_devices, audits=result.deleted_audits))
    console.print(t("db.prune_survivors_notice"))


def _resolve_import_serial(audit_dir: Path, serial_arg: str | None) -> str | None:
    if serial_arg:
        return serial_arg
    meta_path = audit_dir / "dump_meta.json"
    if meta_path.is_file():
        meta = DumpMetadata.model_validate_json(meta_path.read_text(encoding="utf-8"))
        return meta.device_serial
    return None


def _load_validated_import_snapshot(args: argparse.Namespace) -> AuditSnapshot:
    if not args.audit_dir.is_dir() or not args.report_json.is_file():
        console.print(t("history.import_missing_files"))
        sys.exit(EXIT_ERROR)
    try:
        report = AuditReport.model_validate_json(
            args.report_json.read_text(encoding="utf-8"),
            context={"audit_dir": args.audit_dir},
        )
        return build_audit_snapshot(
            args.audit_dir,
            report,
            source="import",
            captured_at=args.captured_at,
        )
    except (OSError, ValueError) as exc:
        console.print(t("history.import_invalid", error=exc))
        sys.exit(EXIT_ERROR)


def _save_imported_snapshot(
    args: argparse.Namespace, snapshot: AuditSnapshot
) -> SaveSnapshotResult:
    db_path = resolve_db_path(args.db)
    key_path = resolve_key_path(data_dir=db_path.parent if args.db is not None else None)
    serial = _resolve_import_serial(args.audit_dir, args.serial) if not args.device else None
    if not args.device and not serial:
        console.print(t("history.import_missing_device"))
        sys.exit(EXIT_ERROR)
    if not args.device:
        assert serial is not None
        key = load_or_create_installation_key(key_path, db_path=db_path)
        serial_hmac: bytes | None = compute_serial_hmac(serial, key)
    else:
        serial_hmac = None
    conn, _ = connect_read_write(db_path)
    with closing(conn):
        ensure_schema(conn, db_path=db_path)
        if args.device:
            return save_audit_snapshot(
                conn, snapshot, device_id=resolve_device_id(conn, args.device)
            )
        return save_audit_snapshot(conn, snapshot, serial_hmac=serial_hmac)


def _run_import_command(args: argparse.Namespace) -> None:
    snapshot = _load_validated_import_snapshot(args)
    try:
        result = _save_imported_snapshot(args, snapshot)
    except (StorageError, sqlite3.Error, OSError, ValueError) as exc:
        console.print(t("history.db_error", error=exc))
        sys.exit(EXIT_ERROR)

    msg_key = "history.import_duplicate" if result.already_imported else "history.import_saved"
    console.print(t(msg_key, audit_id=result.audit_id, device_id=result.device_id))


def _run_db_sync_recovery(args: argparse.Namespace) -> None:
    db_path = resolve_db_path(args.db)
    key_path = resolve_key_path(data_dir=db_path.parent if args.db is not None else None)
    try:
        key = load_or_create_installation_key(key_path, db_path=db_path)
        conn, _ = connect_read_write(db_path)
        with closing(conn):
            ensure_schema(conn, db_path=db_path)
            res = sync_recovery_index(conn, args.recovery_dir, key=key)
    except (StorageError, sqlite3.Error, OSError) as exc:
        console.print(t("history.db_error", error=exc))
        sys.exit(EXIT_ERROR)
    console.print(
        t(
            "db.recovery_synced",
            indexed=res.indexed,
            missing=res.missing_flagged,
            skipped=res.skipped_invalid,
        )
    )


def _run_db_recovery_index(args: argparse.Namespace) -> None:
    db_path = resolve_db_path(args.db)
    if not db_path.exists():
        console.print(t("history.db_not_found", path=db_path))
        sys.exit(EXIT_ERROR)
    try:
        with closing(_open_readonly_checked(args.db)) as conn:
            entries = list_recovery_index(conn, device_id=args.device, limit=args.limit)
    except (StorageError, sqlite3.Error, OSError) as exc:
        console.print(t("history.db_error", error=exc))
        sys.exit(EXIT_ERROR)
    print_recovery_index_table(entries)


def _run_db_command(args: argparse.Namespace) -> None:
    handlers = {
        "check": _run_db_check,
        "backup": _run_db_backup,
        "prune": _run_db_prune,
        "sync-recovery": _run_db_sync_recovery,
        "recovery-index": _run_db_recovery_index,
    }
    handlers[args.db_command](args)


def main() -> None:
    set_language(detect_initial_language(sys.argv[1:]), warn_missing=False)
    args = parse_args()
    if getattr(args, "lang", None):
        set_language(args.lang)

    if args.command == "rollback":
        run_rollback(args.file, dry_run=args.dry_run)
        return
    if args.command == "harden":
        _run_harden_command(dry_run=args.dry_run)
        return
    if args.command == "audit":
        _run_audit_command(args)
        return

    history_handlers = {
        "devices": _run_devices_command,
        "history": _run_history_command,
        "show": _run_show_command,
        "diff": _run_diff_command,
        "import": _run_import_command,
        "db": _run_db_command,
    }
    history_handlers[args.command](args)
