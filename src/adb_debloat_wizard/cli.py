"""Interactive CLI entrypoint, prompt orchestration, and command routing."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

import questionary
import yaml
from pydantic import ValidationError
from rich.panel import Panel

from adb_debloat_wizard.adb import (
    HARDENING_OPTIONS,
    DeviceTargetError,
    HardeningOption,
    dump_android_state,
    find_adb,
    require_adb_device,
    wait_for_adb_device,
)
from adb_debloat_wizard.agent import (
    AUDIT_CATEGORIES,
    describe_audit_bundle,
    describe_provider,
    run_agent_with_retry,
)
from adb_debloat_wizard.i18n import console, detect_initial_language, set_language, t
from adb_debloat_wizard.models import (
    ApiAgentConfig,
    AuditReport,
    PackageFinding,
    RollbackEntry,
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
    is_potentially_critical,
    verify_imported_dump_for_writes,
)
from adb_debloat_wizard.presentation import (
    print_disable_results,
    print_hardening_results,
    print_planned_disable,
    print_planned_hardening,
    print_planned_restrict,
    print_provider_preview,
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
    discover_latest_recovery_file,
    execute_rollback_record,
    load_recovery_record,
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
) -> list[PackageFinding]:
    candidates = list(report.move_to_shelter if eligible_items is None else eligible_items)
    if not candidates:
        return []
    console.print(Panel.fit(t("restrict.panel")))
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

    if not questionary.confirm(
        t("rollback.confirm", count=len(record.entries), serial=record.device_serial),
        default=False,
    ).ask():
        console.print(t("rollback.cancelled"))
        return

    adb = find_adb()
    try:
        summary = execute_rollback_record(adb, record, rollback_path)
    except DeviceTargetError as exc:
        console.print(f"[bold red]{exc}[/bold red]")
        sys.exit(EXIT_ERROR)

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


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=t("cli.description"))
    parser.add_argument("--lang", type=str, default=None, help=t("cli.lang_help"))
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help=t("cli.audit_help"))
    p_audit.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_audit.add_argument(
        "--config", type=Path, default=Path("config.yml"), help=t("cli.config_help")
    )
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

    p_harden = sub.add_parser("harden", help=t("cli.harden_help"))
    p_harden.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_harden.add_argument("--dry-run", action="store_true", help=t("cli.dry_run_harden_help"))

    p_rb = sub.add_parser("rollback", help=t("cli.rollback_help"))
    p_rb.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_rb.add_argument("file", type=Path, nargs="?", default=None, help=t("cli.rollback_file_help"))
    p_rb.add_argument("--dry-run", action="store_true", help=t("cli.dry_run_rollback_help"))

    return parser.parse_args()


def _run_harden_command(dry_run: bool) -> None:
    options = select_hardening_options()
    ts = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    execute_hardening(
        None,
        None,
        options,
        Path("audits") / f"harden_{ts}",
        dry_run=dry_run,
        recovery_dir=DEFAULT_RECOVERY_DIR,
    )


def _confirm_provider_transmission(
    agent_name: str,
    agent_cfg: ApiAgentConfig | object,
    audit_dir: Path,
    exclude_categories: Sequence[str],
    redact_fields: Sequence[str],
) -> bool:
    provider = describe_provider(agent_name, agent_cfg)  # type: ignore[arg-type]
    preview = describe_audit_bundle(
        audit_dir,
        exclude_categories=exclude_categories,
        redact_fields=redact_fields,
    )
    print_provider_preview(provider, preview)
    if not questionary.confirm(t("step34.confirm_send", agent=agent_name), default=False).ask():
        console.print(t("step34.send_cancelled"))
        return False
    return True


def _resolve_audit_write_mode(
    args: argparse.Namespace, audit_dir: Path, serial: str | None
) -> tuple[bool, str | None]:
    if args.dry_run:
        return True, serial
    if not args.skip_dump:
        return False, serial
    if not args.allow_writes:
        console.print(t("step2.imported_readonly"))
        return True, None
    adb_bin = find_adb()
    guard = verify_imported_dump_for_writes(audit_dir, adb_bin, allow_writes=True)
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
    ts = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    audit_dir = Path("audits") / f"audit_{ts}"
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


def _run_audit_command(args: argparse.Namespace) -> None:
    cfg = WrapperConfig.model_validate(yaml.safe_load(args.config.read_text(encoding="utf-8")))
    set_language(args.lang or cfg.language)

    agent_name, agent_cfg = _resolve_agent_config(cfg, args)
    audit_dir, adb, serial = _prepare_audit_source(args)

    exclude_cats = args.exclude_category or []
    redact_fields = args.redact or []
    if not _confirm_provider_transmission(
        agent_name, agent_cfg, audit_dir, exclude_cats, redact_fields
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
    )
    _write_audit_artifacts(audit_dir, report)

    plan = build_action_plan(report, audit_dir)
    if plan.conflicts:
        console.print(t("step5.conflicts_found", conflicts=", ".join(plan.conflicts)))

    effective_dry_run, verified_serial = _resolve_audit_write_mode(args, audit_dir, serial)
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

    restricted = select_packages_to_restrict(report, eligible_items=plan.eligible_restrict)
    execute_restrict(
        write_adb,
        verified_serial,
        restricted,
        audit_dir,
        dry_run=effective_dry_run,
        recovery_dir=DEFAULT_RECOVERY_DIR,
    )


def main() -> None:
    set_language(detect_initial_language(sys.argv[1:]), warn_missing=False)
    args = parse_args()

    if args.command == "rollback":
        if args.lang:
            set_language(args.lang)
        run_rollback(args.file, dry_run=args.dry_run)
        return

    if args.command == "harden":
        if args.lang:
            set_language(args.lang)
        _run_harden_command(dry_run=args.dry_run)
        return

    _run_audit_command(args)
