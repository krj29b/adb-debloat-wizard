"""Interactive CLI entrypoint, report rendering, safe execution, and rollback."""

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
from rich.table import Table

from adb_debloat_wizard.adb import (
    ADB_TIMEOUT_PACKAGE,
    ADB_TIMEOUT_QUICK,
    APPOPS_RESTRICT_OPS,
    HARDENING_OPTIONS,
    DeviceTargetError,
    HardeningOption,
    build_rollback_adb_commands,
    dump_android_state,
    find_adb,
    is_system_package,
    read_appop_mode,
    read_package_state,
    read_setting_state,
    read_standby_bucket,
    require_adb_device,
    run_adb,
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
    AppOpsRollbackEntry,
    AuditReport,
    DisableUserRollbackEntry,
    PackageFinding,
    RollbackEntry,
    RollbackRecord,
    SafePackageFinding,
    SettingRollbackEntry,
    StandbyBucketRollbackEntry,
    UninstallUserRollbackEntry,
    WrapperConfig,
)
from adb_debloat_wizard.planner import (
    build_action_plan,
    is_potentially_critical,
    verify_imported_dump_for_writes,
)
from adb_debloat_wizard.recovery import (
    DEFAULT_RECOVERY_DIR,
    RecoveryJournal,
    RollbackSummary,
    discover_latest_recovery_file,
    execute_rollback_record,
    load_recovery_record,
    summarize_record_actions,
)

__all__ = ["is_potentially_critical", "main", "parse_args"]


def render_markdown(report: AuditReport) -> str:
    def table(items: Sequence[PackageFinding | SafePackageFinding]) -> str:
        if not items:
            return t("report.empty")
        rows = [
            f"| {t('report.col_package')} | {t('report.col_profile')} | {t('report.col_reason')} | {t('report.col_risk')} |",
            "|---|---|---|---|",
        ]
        rows += [f"| `{i.package}` | `{i.profile}` | {i.reason} | {i.risk} |" for i in items]
        return "\n".join(rows)

    adb_cmds = "\n".join(
        f"adb shell pm disable-user --user {i.profile.removeprefix('u')} {i.package}"
        for i in report.safe_to_disable
    )

    return (
        f"## {t('report.section1')}\n\n{table(report.safe_to_disable)}\n\n"
        f"## {t('report.section2')}\n\n{table(report.move_to_shelter)}\n\n"
        f"## {t('report.section3')}\n\n{table(report.manual_review)}\n\n"
        f"## {t('report.adb_commands')}\n\n```bash\n{adb_cmds}\n```\n"
    )


def print_report_tables(report: AuditReport) -> None:
    sections = [
        (t("report.section1"), report.safe_to_disable, "green"),
        (t("report.section2"), report.move_to_shelter, "yellow"),
        (t("report.section3"), report.manual_review, "red"),
    ]
    for title, items, color in sections:
        tbl = Table(title=title, border_style=color, show_lines=False)
        tbl.add_column(t("report.col_package"), style="bold")
        tbl.add_column(t("report.col_profile"), style="cyan")
        tbl.add_column(t("report.col_reason"))
        tbl.add_column(t("report.col_risk"))
        for item in items:
            tbl.add_row(item.package, item.profile, item.reason, item.risk)
        console.print(tbl)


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


def _filter_reversible_uninstalls(
    adb_bin: str, active_serial: str, failed_items: Sequence[SafePackageFinding]
) -> list[SafePackageFinding]:
    reversible: list[SafePackageFinding] = []
    for item in failed_items:
        uid = item.profile.removeprefix("u")
        sys_check = is_system_package(adb_bin, active_serial, uid, item.package)
        if sys_check.status == "value" and sys_check.value is True:
            reversible.append(item)
        else:
            console.print(
                t("step6.uninstall_irreversible", profile=item.profile, package=item.package)
            )
    return reversible


def _uninstall_fallback(
    adb_bin: str,
    active_serial: str,
    failed_items: Sequence[SafePackageFinding],
    journal: RecoveryJournal,
) -> None:
    reversible = _filter_reversible_uninstalls(adb_bin, active_serial, failed_items)
    if not reversible:
        return
    if not questionary.confirm(
        t("step6.confirm_uninstall_fallback", count=len(reversible)), default=False
    ).ask():
        return

    for item in reversible:
        uid = item.profile.removeprefix("u")
        entry = journal.execute_entry(
            adb_bin,
            UninstallUserRollbackEntry(
                package=item.package,
                profile=item.profile,
                previous_state="enabled",
            ),
            ["shell", "pm", "uninstall", "-k", "--user", uid, item.package],
            timeout=ADB_TIMEOUT_PACKAGE,
        )
        if entry.status == "completed":
            console.print(
                t(
                    "step6.uninstall_ok",
                    profile=item.profile,
                    package=item.package,
                    output="uninstalled",
                )
            )
        else:
            console.print(
                t(
                    "step6.error",
                    profile=item.profile,
                    package=item.package,
                    error=entry.error or entry.status,
                )
            )


def _resolve_target_serial(adb_bin: str, serial: str | None) -> str:
    if serial:
        return require_adb_device(adb_bin, serial)
    return wait_for_adb_device(adb_bin)


def _print_planned_disable(items: Sequence[SafePackageFinding]) -> None:
    for item in items:
        uid = item.profile.removeprefix("u")
        console.print(
            f"  adb shell pm disable-user --user {uid} {item.package}",
            soft_wrap=True,
        )


def _disable_single_package(
    adb_bin: str,
    active_serial: str,
    item: SafePackageFinding,
    journal: RecoveryJournal,
) -> SafePackageFinding | None:
    uid = item.profile.removeprefix("u")
    live_state = read_package_state(adb_bin, active_serial, uid, item.package)
    if live_state.status != "value" or live_state.value != "enabled":
        console.print(
            t(
                "step6.skipped_state",
                profile=item.profile,
                package=item.package,
                state=live_state.value or live_state.status,
            )
        )
        return None

    entry = journal.execute_entry(
        adb_bin,
        DisableUserRollbackEntry(package=item.package, profile=item.profile),
        ["shell", "pm", "disable-user", "--user", uid, item.package],
        timeout=ADB_TIMEOUT_PACKAGE,
    )
    if entry.status == "completed":
        console.print(t("step6.ok", profile=item.profile, package=item.package, output="disabled"))
        return None

    console.print(
        t(
            "step6.error",
            profile=item.profile,
            package=item.package,
            error=entry.error or entry.status,
        )
    )
    return item if entry.status == "failed" else None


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
        _print_planned_disable(items)
        return None

    adb_bin = adb or find_adb()
    active_serial = _resolve_target_serial(adb_bin, serial)
    console.print(t("step6.target_device", serial=active_serial))
    _print_planned_disable(items)

    if not questionary.confirm(
        t("step6.confirm_disable", count=len(items), serial=active_serial),
        default=False,
    ).ask():
        console.print(t("step6.cancelled"))
        return None

    journal = RecoveryJournal(recovery_dir or out_dir, active_serial)
    failed_items = [
        failed
        for item in items
        if (failed := _disable_single_package(adb_bin, active_serial, item, journal)) is not None
    ]

    _uninstall_fallback(adb_bin, active_serial, failed_items, journal)

    if journal.path is not None:
        console.print(t("step6.rollback_saved", path=journal.path))
        if questionary.confirm(t("step6.confirm_reboot"), default=False).ask():
            run_adb(adb_bin, ["reboot"], serial=active_serial, timeout=ADB_TIMEOUT_QUICK)
            console.print(t("step6.reboot_sent"))
    return journal.path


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


def _apply_appop_restrict(
    adb_bin: str,
    active_serial: str,
    item: PackageFinding,
    op: str,
    journal: RecoveryJournal,
) -> RollbackEntry | None:
    uid = item.profile.removeprefix("u")
    prev_state = read_appop_mode(adb_bin, active_serial, uid, item.package, op)
    if prev_state.status != "value" or prev_state.value is None:
        console.print(
            t(
                "restrict.skipped_unknown",
                profile=item.profile,
                package=item.package,
                action=op,
                error=prev_state.error or "unknown",
            )
        )
        return None

    entry = journal.execute_entry(
        adb_bin,
        AppOpsRollbackEntry(
            package=item.package,
            profile=item.profile,
            op=op,
            previous_mode=prev_state.value,
            intended_mode="ignore",
        ),
        ["shell", "cmd", "appops", "set", "--user", uid, item.package, op, "ignore"],
        timeout=ADB_TIMEOUT_QUICK,
    )
    if entry.status == "completed":
        console.print(t("restrict.ok", profile=item.profile, package=item.package, action=op))
    else:
        console.print(
            t(
                "restrict.error",
                profile=item.profile,
                package=item.package,
                error=entry.error or entry.status,
            )
        )
    return entry


def _apply_standby_restrict(
    adb_bin: str,
    active_serial: str,
    item: PackageFinding,
    journal: RecoveryJournal,
) -> RollbackEntry | None:
    uid = item.profile.removeprefix("u")
    bucket_state = read_standby_bucket(adb_bin, active_serial, uid, item.package)
    if bucket_state.status != "value" or bucket_state.value is None:
        console.print(
            t(
                "restrict.skipped_unknown",
                profile=item.profile,
                package=item.package,
                action="standby_bucket",
                error=bucket_state.error or "unknown",
            )
        )
        return None

    bucket_entry = journal.execute_entry(
        adb_bin,
        StandbyBucketRollbackEntry(
            package=item.package,
            profile=item.profile,
            previous_bucket=bucket_state.value,
            intended_bucket="restricted",
        ),
        ["shell", "am", "set-standby-bucket", "--user", uid, item.package, "restricted"],
        timeout=ADB_TIMEOUT_QUICK,
    )
    if bucket_entry.status == "completed":
        console.print(
            t(
                "restrict.ok",
                profile=item.profile,
                package=item.package,
                action="standby=restricted",
            )
        )
    else:
        console.print(
            t(
                "restrict.error",
                profile=item.profile,
                package=item.package,
                error=bucket_entry.error or bucket_entry.status,
            )
        )
    return bucket_entry


def _apply_restrict_item(
    adb_bin: str,
    active_serial: str,
    item: PackageFinding,
    journal: RecoveryJournal,
) -> list[RollbackEntry]:
    uid = item.profile.removeprefix("u")
    live_state = read_package_state(adb_bin, active_serial, uid, item.package)
    if live_state.status != "value" or live_state.value != "enabled":
        console.print(
            t(
                "step6.skipped_state",
                profile=item.profile,
                package=item.package,
                state=live_state.value or live_state.status,
            )
        )
        return []

    recorded: list[RollbackEntry] = []
    for op in APPOPS_RESTRICT_OPS:
        if (
            op_entry := _apply_appop_restrict(adb_bin, active_serial, item, op, journal)
        ) is not None:
            recorded.append(op_entry)
    if (bucket_entry := _apply_standby_restrict(adb_bin, active_serial, item, journal)) is not None:
        recorded.append(bucket_entry)
    return recorded


def _print_planned_restrict(items: Sequence[PackageFinding]) -> None:
    for item in items:
        uid = item.profile.removeprefix("u")
        for op in APPOPS_RESTRICT_OPS:
            console.print(
                f"  adb shell cmd appops set --user {uid} {item.package} {op} ignore",
                soft_wrap=True,
            )
        console.print(
            f"  adb shell am set-standby-bucket --user {uid} {item.package} restricted",
            soft_wrap=True,
        )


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
        _print_planned_restrict(items)
        return []

    adb_bin = adb or find_adb()
    active_serial = _resolve_target_serial(adb_bin, serial)
    console.print(t("step6.target_device", serial=active_serial))
    _print_planned_restrict(items)

    if not questionary.confirm(
        t("restrict.confirm", count=len(items), serial=active_serial), default=False
    ).ask():
        console.print(t("restrict.cancelled"))
        return []

    journal = RecoveryJournal(recovery_dir or out_dir, active_serial)
    recorded: list[RollbackEntry] = []
    for item in items:
        recorded.extend(_apply_restrict_item(adb_bin, active_serial, item, journal))

    if journal.path is not None:
        console.print(t("step6.rollback_saved", path=journal.path))
    return recorded


def _entry_label(entry: RollbackEntry) -> tuple[str, str]:
    if isinstance(entry, SettingRollbackEntry):
        return entry.namespace, entry.key
    return entry.profile, entry.package


def _print_rollback_dry_run(record: RollbackRecord) -> None:
    for entry in reversed(record.entries):
        if entry.status in ("failed", "rolled_back"):
            continue
        for cmd in build_rollback_adb_commands(entry):
            console.print(f"  adb -s {record.device_serial} {' '.join(cmd)}", soft_wrap=True)


def _print_rollback_outcomes(summary: RollbackSummary) -> None:
    for outcome in summary.outcomes:
        profile_or_ns, pkg_or_key = _entry_label(outcome.entry)
        if outcome.outcome == "restored":
            console.print(
                t(
                    "rollback.restored",
                    profile=profile_or_ns,
                    package=pkg_or_key,
                    output=outcome.detail,
                )
            )
        elif outcome.outcome == "skipped_unapplied":
            console.print(
                t(
                    "rollback.skipped_unapplied",
                    profile=profile_or_ns,
                    package=pkg_or_key,
                    status=outcome.detail,
                )
            )
        elif outcome.outcome == "skipped_uncertain":
            console.print(
                t(
                    "rollback.skipped_uncertain",
                    profile=profile_or_ns,
                    package=pkg_or_key,
                    detail=outcome.detail,
                )
            )
        else:
            console.print(
                t(
                    "rollback.error",
                    profile=profile_or_ns,
                    package=pkg_or_key,
                    error=outcome.detail,
                )
            )


def run_rollback(
    rollback_path: Path | None,
    dry_run: bool,
    recovery_dir: Path = DEFAULT_RECOVERY_DIR,
) -> None:
    if rollback_path is None:
        rollback_path = discover_latest_recovery_file(recovery_dir)
        if rollback_path is None:
            console.print(t("errors.no_rollback_file"))
            sys.exit(1)

    try:
        record = load_recovery_record(rollback_path)
    except (OSError, ValueError, ValidationError) as exc:
        console.print(t("errors.invalid_rollback_file", path=rollback_path, error=exc))
        sys.exit(1)

    action_counts = summarize_record_actions(record)
    action_summary = ", ".join(f"{k}={v}" for k, v in sorted(action_counts.items())) or "none"
    console.print(
        Panel.fit(
            t(
                "rollback.panel",
                path=rollback_path,
                serial=record.device_serial,
                tx_id=record.transaction_id,
                date=record.created_at,
                count=len(record.entries),
                actions=action_summary,
            )
        )
    )

    if dry_run:
        _print_rollback_dry_run(record)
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
        sys.exit(1)

    _print_rollback_outcomes(summary)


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


def _apply_hardening_option(
    adb_bin: str,
    option: HardeningOption,
    journal: RecoveryJournal,
) -> list[RollbackEntry]:
    entries: list[RollbackEntry] = []
    for namespace, key, value in option.settings:
        prev = read_setting_state(adb_bin, journal.device_serial, namespace, key)
        if prev.status == "unknown":
            console.print(
                t(
                    "harden.skipped_unknown",
                    namespace=namespace,
                    key=key,
                    error=prev.error or "unknown",
                )
            )
            continue

        prev_present = prev.status == "value"
        prev_value = prev.value if prev_present else None
        entry = journal.execute_entry(
            adb_bin,
            SettingRollbackEntry(
                namespace=namespace,
                key=key,
                previous_present=prev_present,
                previous_value=prev_value,
                intended_value=value,
            ),
            ["shell", "settings", "put", namespace, key, value],
            timeout=ADB_TIMEOUT_QUICK,
        )
        entries.append(entry)
        if entry.status == "completed":
            console.print(t("harden.ok", namespace=namespace, key=key, value=value))
        else:
            console.print(
                t(
                    "harden.error",
                    namespace=namespace,
                    key=key,
                    error=entry.error or entry.status,
                )
            )
    return entries


def _print_planned_hardening(options: Sequence[HardeningOption]) -> None:
    for opt in options:
        for namespace, key, value in opt.settings:
            console.print(f"  adb shell settings put {namespace} {key} {value}", soft_wrap=True)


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
        _print_planned_hardening(options)
        return []

    adb_bin = adb or find_adb()
    active_serial = _resolve_target_serial(adb_bin, serial)
    console.print(t("step6.target_device", serial=active_serial))
    _print_planned_hardening(options)

    if not questionary.confirm(
        t("harden.confirm", count=len(options), serial=active_serial), default=False
    ).ask():
        console.print(t("harden.cancelled"))
        return []

    journal = RecoveryJournal(recovery_dir or out_dir, active_serial)
    recorded: list[RollbackEntry] = []
    for opt in options:
        recorded.extend(_apply_hardening_option(adb_bin, opt, journal))

    if journal.path is not None:
        console.print(t("step6.rollback_saved", path=journal.path))
    return recorded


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
    console.print(
        Panel.fit(
            t(
                "step34.preview_panel",
                agent=provider.name,
                kind=provider.kind,
                destination=provider.destination,
                model=provider.model or "configured",
                categories=", ".join(preview.categories) or "none",
                files=len(preview.files),
                bytes=preview.total_bytes,
                excluded=", ".join(preview.excluded_categories) or "none",
                redacted=", ".join(preview.redacted_fields) or "none",
            )
        )
    )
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
        sys.exit(1)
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
