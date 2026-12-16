"""Interactive device action prompts and execution handlers (disable, restrict, harden, rollback)."""

from __future__ import annotations

import sys
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import questionary
from pydantic import ValidationError
from rich.panel import Panel

from adb_debloat_wizard.adb import (
    HARDENING_OPTIONS,
    DeviceTargetError,
    HardeningOption,
    find_adb,
    require_adb_device,
    wait_for_adb_device,
)
from adb_debloat_wizard.i18n import console, t
from adb_debloat_wizard.models import (
    AuditReport,
    PackageFinding,
    RollbackEntry,
    RollbackRecord,
    SafePackageFinding,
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
from adb_debloat_wizard.policy import check_package_policy_block, is_potentially_critical
from adb_debloat_wizard.presentation import (
    print_disable_results,
    print_hardening_results,
    print_planned_disable,
    print_planned_hardening,
    print_planned_restrict,
    print_report_tables,
    print_restrict_results,
    print_rollback_dry_run,
    print_rollback_outcomes,
    print_rollback_panel,
    print_uninstall_results,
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


def _resolve_target_serial(
    adb_bin: str,
    serial: str | None,
    *,
    wait_for_device_fn: Callable[[str], str] = wait_for_adb_device,
) -> str:
    if serial:
        return require_adb_device(adb_bin, serial)
    return wait_for_device_fn(adb_bin)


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
    *,
    find_adb_fn: Callable[[], str] = find_adb,
    wait_for_device_fn: Callable[[str], str] = wait_for_adb_device,
) -> Path | None:
    console.print(Panel.fit(t("step6.panel")))

    if not items:
        console.print(t("step6.none_selected"))
        return None

    if dry_run:
        console.print(t("step6.dry_run"))
        print_planned_disable(items)
        return None

    adb_bin = adb or find_adb_fn()
    active_serial = _resolve_target_serial(adb_bin, serial, wait_for_device_fn=wait_for_device_fn)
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
    *,
    find_adb_fn: Callable[[], str] = find_adb,
    wait_for_device_fn: Callable[[str], str] = wait_for_adb_device,
) -> list[RollbackEntry]:
    if not items:
        return []

    if dry_run:
        console.print(t("restrict.dry_run"))
        print_planned_restrict(items)
        return []

    adb_bin = adb or find_adb_fn()
    active_serial = _resolve_target_serial(adb_bin, serial, wait_for_device_fn=wait_for_device_fn)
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
    rollback_path: Path,
    record: RollbackRecord,
    *,
    find_adb_fn: Callable[[], str] = find_adb,
) -> RollbackSummary | None:
    adb = find_adb_fn()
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
    *,
    find_adb_fn: Callable[[], str] = find_adb,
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

    summary = _confirm_and_execute_rollback(rollback_path, record, find_adb_fn=find_adb_fn)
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
    *,
    find_adb_fn: Callable[[], str] = find_adb,
    wait_for_device_fn: Callable[[str], str] = wait_for_adb_device,
) -> list[RollbackEntry]:
    if not options:
        return []

    if dry_run:
        console.print(t("harden.dry_run"))
        print_planned_hardening(options)
        return []

    adb_bin = adb or find_adb_fn()
    active_serial = _resolve_target_serial(adb_bin, serial, wait_for_device_fn=wait_for_device_fn)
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


def run_harden_command(
    dry_run: bool,
    *,
    find_adb_fn: Callable[[], str] = find_adb,
    wait_for_device_fn: Callable[[str], str] = wait_for_adb_device,
) -> None:
    options = select_hardening_options()
    ts = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    execute_hardening(
        None,
        None,
        options,
        Path("audits") / f"harden_{ts}_{uuid4().hex[:8]}",
        dry_run=dry_run,
        recovery_dir=DEFAULT_RECOVERY_DIR,
        find_adb_fn=find_adb_fn,
        wait_for_device_fn=wait_for_device_fn,
    )
