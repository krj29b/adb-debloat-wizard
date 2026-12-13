"""Rich terminal and Markdown presentation helpers."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from rich.panel import Panel
from rich.table import Table

from adb_debloat_wizard.adb import APPOPS_RESTRICT_OPS, HardeningOption, build_rollback_adb_commands
from adb_debloat_wizard.agent import BundlePreview, ProviderSummary
from adb_debloat_wizard.i18n import console, t
from adb_debloat_wizard.models import (
    AuditReport,
    PackageFinding,
    RollbackEntry,
    RollbackRecord,
    SafePackageFinding,
    SettingRollbackEntry,
)
from adb_debloat_wizard.operations import (
    DisableWorkflowResult,
    HardeningWorkflowResult,
    RestrictWorkflowResult,
    UninstallItemResult,
)
from adb_debloat_wizard.recovery import RollbackOutcome, RollbackSummary, summarize_record_actions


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


def print_provider_preview(provider: ProviderSummary, preview: BundlePreview) -> None:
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


def print_planned_disable(items: Sequence[SafePackageFinding]) -> None:
    for item in items:
        uid = item.profile.removeprefix("u")
        console.print(
            f"  adb shell pm disable-user --user {uid} {item.package}",
            soft_wrap=True,
        )


def print_planned_restrict(items: Sequence[PackageFinding]) -> None:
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


def print_planned_hardening(options: Sequence[HardeningOption]) -> None:
    for opt in options:
        for namespace, key, value in opt.settings:
            console.print(f"  adb shell settings put {namespace} {key} {value}", soft_wrap=True)


def print_disable_results(result: DisableWorkflowResult) -> None:
    for res in result.results:
        if res.status == "skipped_state":
            console.print(
                t(
                    "step6.skipped_state",
                    profile=res.item.profile,
                    package=res.item.package,
                    state=res.detail,
                )
            )
        elif res.status == "disabled":
            console.print(
                t(
                    "step6.ok",
                    profile=res.item.profile,
                    package=res.item.package,
                    output=res.detail,
                )
            )
            if res.previous_enabled_override == "unknown":
                console.print(
                    t(
                        "step6.override_unknown_notice",
                        profile=res.item.profile,
                        package=res.item.package,
                    )
                )
        else:
            console.print(
                t(
                    "step6.error",
                    profile=res.item.profile,
                    package=res.item.package,
                    error=res.detail,
                )
            )


def print_uninstall_results(results: Sequence[UninstallItemResult]) -> None:
    for res in results:
        if res.status == "irreversible":
            console.print(
                t(
                    "step6.uninstall_irreversible",
                    profile=res.item.profile,
                    package=res.item.package,
                )
            )
        elif res.status == "skipped_state":
            console.print(
                t(
                    "step6.uninstall_skipped",
                    profile=res.item.profile,
                    package=res.item.package,
                    reason=res.detail,
                )
            )
        elif res.status == "uninstalled":
            console.print(
                t(
                    "step6.uninstall_ok",
                    profile=res.item.profile,
                    package=res.item.package,
                    output=res.detail,
                )
            )
            if res.previous_enabled_override == "unknown":
                console.print(
                    t(
                        "step6.override_unknown_notice",
                        profile=res.item.profile,
                        package=res.item.package,
                    )
                )
        else:
            console.print(
                t(
                    "step6.error",
                    profile=res.item.profile,
                    package=res.item.package,
                    error=res.detail,
                )
            )


def print_restrict_results(result: RestrictWorkflowResult) -> None:
    for res in result.results:
        if res.status == "skipped_state":
            console.print(
                t(
                    "step6.skipped_state",
                    profile=res.item.profile,
                    package=res.item.package,
                    state=res.detail,
                )
            )
        elif res.status == "skipped_unknown":
            console.print(
                t(
                    "restrict.skipped_unknown",
                    profile=res.item.profile,
                    package=res.item.package,
                    action=res.action,
                    error=res.detail,
                )
            )
        elif res.status == "restricted":
            console.print(
                t(
                    "restrict.ok",
                    profile=res.item.profile,
                    package=res.item.package,
                    action=res.action,
                )
            )
        else:
            console.print(
                t(
                    "restrict.error",
                    profile=res.item.profile,
                    package=res.item.package,
                    error=res.detail,
                )
            )


def print_hardening_results(result: HardeningWorkflowResult) -> None:
    for res in result.results:
        if res.status == "skipped_unknown":
            console.print(
                t(
                    "harden.skipped_unknown",
                    namespace=res.namespace,
                    key=res.key,
                    error=res.detail,
                )
            )
        elif res.status == "set":
            console.print(t("harden.ok", namespace=res.namespace, key=res.key, value=res.value))
        else:
            console.print(
                t(
                    "harden.error",
                    namespace=res.namespace,
                    key=res.key,
                    error=res.detail,
                )
            )


def _entry_label(entry: RollbackEntry) -> tuple[str, str]:
    if isinstance(entry, SettingRollbackEntry):
        return entry.namespace, entry.key
    return entry.profile, entry.package


def print_rollback_panel(rollback_path: Path, record: RollbackRecord) -> None:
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


def _format_uncertain_dry_run(entry: RollbackEntry, profile_or_ns: str, pkg_or_key: str) -> str:
    detail = entry.error or entry.status
    if entry.restore_checkpoint is not None:
        return t(
            "rollback.dry_run_checkpoint",
            done=entry.restore_checkpoint.completed_steps,
            total=entry.restore_checkpoint.total_steps,
            profile=profile_or_ns,
            package=pkg_or_key,
            detail=detail,
        )
    return t(
        "rollback.dry_run_uncertain",
        profile=profile_or_ns,
        package=pkg_or_key,
        detail=detail,
    )


def _format_non_candidate_dry_run(entry: RollbackEntry) -> str | None:
    profile_or_ns, pkg_or_key = _entry_label(entry)
    if entry.status in ("failed", "rolled_back"):
        return t(
            "rollback.dry_run_no_write",
            status=entry.status,
            profile=profile_or_ns,
            package=pkg_or_key,
        )
    if isinstance(entry, SettingRollbackEntry) and (
        entry.intended_value_unavailable or entry.intended_value is None
    ):
        return t("rollback.dry_run_unavailable", profile=profile_or_ns, package=pkg_or_key)
    if entry.status == "pending":
        return t("rollback.dry_run_pending", profile=profile_or_ns, package=pkg_or_key)
    if entry.status == "conflict":
        return t(
            "rollback.dry_run_conflict",
            profile=profile_or_ns,
            package=pkg_or_key,
            detail=entry.error or entry.status,
        )
    if entry.status == "uncertain":
        return _format_uncertain_dry_run(entry, profile_or_ns, pkg_or_key)
    return None


def _print_rollback_dry_run_entry(serial: str, entry: RollbackEntry) -> None:
    non_candidate = _format_non_candidate_dry_run(entry)
    if non_candidate is not None:
        console.print(non_candidate)
        return

    profile_or_ns, pkg_or_key = _entry_label(entry)
    console.print(t("rollback.dry_run_conditional", profile=profile_or_ns, package=pkg_or_key))
    for cmd in build_rollback_adb_commands(entry):
        console.print(f"    adb -s {serial} {' '.join(cmd)}", soft_wrap=True)


def print_rollback_dry_run(record: RollbackRecord) -> None:
    console.print(t("rollback.dry_run_notice"))
    for entry in reversed(record.entries):
        _print_rollback_dry_run_entry(record.device_serial, entry)


def _format_rollback_outcome(outcome: RollbackOutcome) -> str:
    profile_or_ns, pkg_or_key = _entry_label(outcome.entry)
    key_map = {
        "restored": ("rollback.restored", "output"),
        "skipped_unapplied": ("rollback.skipped_unapplied", "status"),
        "skipped_conflict": ("rollback.skipped_conflict", "detail"),
        "skipped_uncertain": ("rollback.skipped_uncertain", "detail"),
        "failed": ("rollback.error", "error"),
    }
    msg_key, detail_arg = key_map[outcome.outcome]
    return t(
        msg_key,
        profile=profile_or_ns,
        package=pkg_or_key,
        **{detail_arg: outcome.detail},
    )


def print_rollback_outcomes(summary: RollbackSummary) -> None:
    for outcome in summary.outcomes:
        console.print(_format_rollback_outcome(outcome))
    console.print(
        t(
            "rollback.summary",
            restored=summary.restored,
            skipped_unapplied=summary.skipped_unapplied,
            conflicts=summary.skipped_conflict,
            uncertain=summary.skipped_uncertain,
            failed=summary.failed,
        )
    )
    if not summary.is_complete:
        console.print(t("rollback.incomplete_exit", code=summary.exit_code))
