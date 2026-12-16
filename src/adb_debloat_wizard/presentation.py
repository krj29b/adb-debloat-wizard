"""Rich terminal and Markdown presentation helpers."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from adb_debloat_wizard.adb import APPOPS_RESTRICT_OPS, HardeningOption, build_rollback_adb_commands
from adb_debloat_wizard.agent import BundlePreview, ProviderSummary
from adb_debloat_wizard.diff import SnapshotDiff
from adb_debloat_wizard.history import AuditSummary, DeviceSummary, StoredAuditSnapshot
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
from adb_debloat_wizard.storage.database import DatabaseCheckReport
from adb_debloat_wizard.storage.history import PrunePreview, RecoveryIndexEntry

if TYPE_CHECKING:
    from adb_debloat_wizard.commands.doctor import DoctorCheck
    from adb_debloat_wizard.dlp import DlpPreviewSummary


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


def _preview_destination(provider: ProviderSummary) -> str:
    if provider.kind == "cli":
        return provider.destination
    url = urlsplit(provider.destination)
    return url._replace(netloc=url.netloc.rsplit("@", 1)[-1], query="", fragment="").geturl()


def provider_preview(
    provider: ProviderSummary,
    preview: BundlePreview,
    dlp_preview: DlpPreviewSummary | None = None,
) -> tuple[Text, ...]:
    """Only localized templates supply markup. Never include API credentials or headers."""
    summary = t(
        "step34.preview_panel",
        agent=escape(provider.name),
        kind=provider.kind,
        destination=escape(_preview_destination(provider)),
        model=escape(provider.model or "—"),
        categories=escape(", ".join(preview.categories) or "—"),
        files=len(preview.files),
        bytes=preview.total_bytes,
        excluded=escape(", ".join(preview.excluded_categories) or "—"),
        redacted=escape(", ".join(preview.redacted_fields) or "—"),
    )
    panels = [Text.from_markup(summary, emoji=False)]
    if dlp_preview is None:
        return tuple(panels)
    if dlp_preview.mode == "proxy-required":
        details = t(
            "step34.dlp_proxy_preview_panel",
            mode=dlp_preview.mode,
            proxy_url=escape(dlp_preview.proxy_url or "-"),
            local_sanitize="on" if dlp_preview.local_sanitized else "off",
            bytes=dlp_preview.sanitized_prompt_bytes,
            redactions=dlp_preview.redaction_count,
            packages=dlp_preview.retained_packages,
        )
    else:
        details = t(
            "step34.dlp_preview_panel",
            mode=dlp_preview.mode,
            policy=escape(dlp_preview.policy_file or "default"),
            bytes=dlp_preview.sanitized_prompt_bytes,
            redactions=dlp_preview.redaction_count,
            packages=dlp_preview.retained_packages,
        )
    panels.append(Text.from_markup(details, emoji=False))
    return tuple(panels)


def print_provider_preview(
    provider: ProviderSummary,
    preview: BundlePreview,
    *,
    dlp_preview: DlpPreviewSummary | None = None,
) -> None:
    panels = provider_preview(provider, preview, dlp_preview)
    panels[0].append("\n" + t("step34.dry_run_note"))
    for panel in panels:
        console.print(Panel.fit(panel))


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
        if res.status == "skipped_policy":
            console.print(
                t(
                    "step6.skipped_policy",
                    profile=res.item.profile,
                    package=res.item.package,
                    reason=res.detail,
                )
            )
        elif res.status == "skipped_state":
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
        if res.status == "skipped_policy":
            console.print(
                t(
                    "restrict.skipped_policy",
                    profile=res.item.profile,
                    package=res.item.package,
                    reason=res.detail,
                )
            )
        elif res.status == "skipped_state":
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
        elif res.status == "skipped_partial":
            console.print(
                t(
                    "harden.skipped_partial",
                    namespace=res.namespace,
                    key=res.key,
                    reason=res.detail,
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
    if result.partial_options:
        console.print(t("harden.partial_warning", options=", ".join(result.partial_options)))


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


def _format_uncertain_dry_run(
    entry: RollbackEntry, profile_or_ns: str, pkg_or_key: str, translate: Callable[..., str]
) -> str:
    detail = entry.error or entry.status
    if entry.restore_checkpoint is not None:
        return translate(
            "rollback.dry_run_checkpoint",
            done=entry.restore_checkpoint.completed_steps,
            total=entry.restore_checkpoint.total_steps,
            profile=profile_or_ns,
            package=pkg_or_key,
            detail=detail,
        )
    return translate(
        "rollback.dry_run_uncertain",
        profile=profile_or_ns,
        package=pkg_or_key,
        detail=detail,
    )


def _format_non_candidate_dry_run(
    entry: RollbackEntry, translate: Callable[..., str] = t
) -> str | None:
    profile_or_ns, pkg_or_key = _entry_label(entry)
    if entry.status in ("failed", "rolled_back"):
        return translate(
            "rollback.dry_run_no_write",
            status=entry.status,
            profile=profile_or_ns,
            package=pkg_or_key,
        )
    if isinstance(entry, SettingRollbackEntry) and (
        entry.intended_value_unavailable or entry.intended_value is None
    ):
        return translate("rollback.dry_run_unavailable", profile=profile_or_ns, package=pkg_or_key)
    if entry.status == "pending":
        return translate("rollback.dry_run_pending", profile=profile_or_ns, package=pkg_or_key)
    if entry.status == "conflict":
        return translate(
            "rollback.dry_run_conflict",
            profile=profile_or_ns,
            package=pkg_or_key,
            detail=entry.error or entry.status,
        )
    if entry.status == "uncertain":
        return _format_uncertain_dry_run(entry, profile_or_ns, pkg_or_key, translate)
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


def format_rollback_outcome(outcome: RollbackOutcome, translate: Callable[..., str] = t) -> str:
    profile_or_ns, pkg_or_key = _entry_label(outcome.entry)
    key_map = {
        "restored": ("rollback.restored", "output"),
        "skipped_unapplied": ("rollback.skipped_unapplied", "status"),
        "skipped_conflict": ("rollback.skipped_conflict", "detail"),
        "skipped_uncertain": ("rollback.skipped_uncertain", "detail"),
        "failed": ("rollback.error", "error"),
    }
    msg_key, detail_arg = key_map[outcome.outcome]
    return translate(
        msg_key,
        profile=profile_or_ns,
        package=pkg_or_key,
        **{detail_arg: outcome.detail},
    )


def rollback_message(key: str, **values: object) -> str:
    """Strip markup from the template before interpolating untrusted journal values."""
    return Text.from_markup(t(key), emoji=False).plain.format(**values)


def rollback_preview(record: RollbackRecord) -> str:
    lines = [rollback_message("rollback.dry_run_notice")]
    for entry in reversed(record.entries):
        label = _format_non_candidate_dry_run(entry, rollback_message)
        if label is not None:
            lines.append(label)
            continue
        profile, package = _entry_label(entry)
        lines.append(
            rollback_message("rollback.dry_run_conditional", profile=profile, package=package)
        )
        lines.extend("    " + " ".join(cmd) for cmd in build_rollback_adb_commands(entry))
    return "\n".join(lines)


def print_rollback_outcomes(summary: RollbackSummary) -> None:
    for outcome in summary.outcomes:
        console.print(format_rollback_outcome(outcome))
    console.print(rollback_summary(summary))
    if not summary.is_complete:
        console.print(t("rollback.incomplete_exit", code=summary.exit_code))


def rollback_summary(summary: RollbackSummary) -> str:
    return t(
        "rollback.summary",
        restored=summary.restored,
        skipped_unapplied=summary.skipped_unapplied,
        conflicts=summary.skipped_conflict,
        uncertain=summary.skipped_uncertain,
        failed=summary.failed,
    )


def _maybe_warn_missing_key(missing_key_path: Path | None) -> None:
    if missing_key_path is not None:
        console.print(t("history.missing_key_warning", key_path=missing_key_path))


def print_devices_table(
    devices: Sequence[DeviceSummary], *, missing_key_path: Path | None = None
) -> None:
    _maybe_warn_missing_key(missing_key_path)
    if not devices:
        console.print(t("history.no_devices"))
        return
    tbl = Table(title=t("history.devices_title"), show_lines=False)
    tbl.add_column(t("history.col_device_id"), style="bold", overflow="fold")
    tbl.add_column(t("history.col_alias"))
    tbl.add_column(t("history.col_audits"), justify="right")
    tbl.add_column(t("history.col_first_audit"))
    tbl.add_column(t("history.col_last_audit"))
    for dev in devices:
        tbl.add_row(
            dev.device_id,
            dev.alias or "-",
            str(dev.audit_count),
            dev.first_audit_at or "-",
            dev.last_audit_at or "-",
        )
    console.print(tbl)


def print_history_table(
    audits: Sequence[AuditSummary], *, missing_key_path: Path | None = None
) -> None:
    _maybe_warn_missing_key(missing_key_path)
    if not audits:
        console.print(t("history.no_audits"))
        return
    tbl = Table(title=t("history.audits_title"), show_lines=False)
    tbl.add_column(t("history.col_audit_id"), style="bold", overflow="fold")
    tbl.add_column(t("history.col_device_id"), style="cyan", overflow="fold")
    tbl.add_column(t("history.col_captured_at"))
    tbl.add_column(t("history.col_source"))
    tbl.add_column(t("history.col_provider"))
    tbl.add_column(t("history.col_profiles"), justify="right")
    tbl.add_column(t("history.col_packages"), justify="right")
    tbl.add_column(t("history.col_findings"), justify="right")
    for item in audits:
        provider_label = item.provider or "-"
        if item.model:
            provider_label = f"{provider_label} ({item.model})"
        tbl.add_row(
            item.audit_id,
            item.device_id,
            item.captured_at,
            item.source,
            provider_label,
            str(item.profile_count),
            str(item.package_count),
            str(item.finding_count),
        )
    console.print(tbl)


def print_audit_detail(
    stored: StoredAuditSnapshot, *, missing_key_path: Path | None = None
) -> None:
    _maybe_warn_missing_key(missing_key_path)
    snap = stored.snapshot
    console.print(
        Panel.fit(
            t(
                "history.show_panel",
                audit_id=snap.audit_id,
                device_id=stored.device_id,
                alias=stored.device_alias or "-",
                captured_at=snap.captured_at,
                recorded_at=snap.recorded_at,
                source=snap.source,
                provider=snap.provider or "-",
                model=snap.model or "-",
                wizard_version=snap.wizard_version,
            )
        )
    )
    prof_tbl = Table(title=t("history.profiles_title"), show_lines=False)
    prof_tbl.add_column(t("report.col_profile"), style="cyan")
    prof_tbl.add_column(t("history.col_coverage"))
    prof_tbl.add_column(t("history.col_packages"), justify="right")
    for prof in snap.profiles:
        prof_tbl.add_row(f"u{prof.profile_id}", prof.coverage, str(len(prof.packages)))
    console.print(prof_tbl)

    if not snap.findings:
        console.print(t("history.no_findings"))
        return
    find_tbl = Table(title=t("history.findings_title"), show_lines=False)
    find_tbl.add_column(t("report.col_profile"), style="cyan")
    find_tbl.add_column(t("report.col_package"), style="bold")
    find_tbl.add_column(t("history.col_category"))
    find_tbl.add_column(t("report.col_risk"))
    for finding in snap.findings:
        find_tbl.add_row(
            f"u{finding.profile_id}",
            finding.package,
            finding.category,
            finding.risk,
        )
    console.print(find_tbl)


def _print_diff_profile_and_package_changes(diff: SnapshotDiff) -> None:
    for prof in diff.profile_changes:
        key = "diff.profile_added" if prof.kind == "added" else "diff.profile_unavailable"
        console.print(t(key, profile=f"u{prof.profile_id}", count=prof.package_count))

    for pkg in diff.package_changes:
        if pkg.kind == "added":
            console.print(
                t(
                    "diff.pkg_added",
                    profile=f"u{pkg.profile_id}",
                    package=pkg.package,
                    state=pkg.after_state or "unknown",
                )
            )
        elif pkg.kind == "removed":
            console.print(
                t(
                    "diff.pkg_removed",
                    profile=f"u{pkg.profile_id}",
                    package=pkg.package,
                    state=pkg.before_state or "unknown",
                )
            )
        else:
            console.print(
                t("diff.pkg_unknown_coverage", profile=f"u{pkg.profile_id}", package=pkg.package)
            )


def _format_finding_pairs(pairs: tuple[tuple[str, str], ...]) -> str:
    if not pairs:
        return "-"
    return ", ".join(f"{cat}:{risk}" for cat, risk in pairs)


def _print_diff_state_and_version_changes(diff: SnapshotDiff) -> None:
    for st in diff.state_changes:
        console.print(
            t(
                "diff.state_changed",
                profile=f"u{st.profile_id}",
                package=st.package,
                before=st.before_state,
                after=st.after_state,
            )
        )
    for ver in diff.version_changes:
        console.print(
            t(
                "diff.version_changed",
                profile=f"u{ver.profile_id}",
                package=ver.package,
                before=ver.before_code,
                after=ver.after_code,
                direction=ver.direction,
            )
        )


def _print_diff_recommendation_changes(diff: SnapshotDiff) -> None:
    before_ctx = f"{diff.before_provider or '-'}/{diff.before_model or '-'}"
    after_ctx = f"{diff.after_provider or '-'}/{diff.after_model or '-'}"
    for rec in diff.recommendation_changes:
        console.print(
            t(
                "diff.recommendation_changed",
                profile=f"u{rec.profile_id}",
                package=rec.package,
                before=_format_finding_pairs(rec.before_findings),
                after=_format_finding_pairs(rec.after_findings),
                before_ctx=before_ctx,
                after_ctx=after_ctx,
            )
        )


def print_diff_summary(diff: SnapshotDiff) -> None:
    console.print(
        Panel.fit(
            t(
                "diff.panel",
                device_id=diff.device_id,
                before_id=diff.before_audit_id,
                before_at=diff.before_captured_at,
                before_ctx=f"{diff.before_provider or '-'}/{diff.before_model or '-'}",
                after_id=diff.after_audit_id,
                after_at=diff.after_captured_at,
                after_ctx=f"{diff.after_provider or '-'}/{diff.after_model or '-'}",
            )
        )
    )
    if not diff.has_changes:
        console.print(t("diff.no_changes"))
        return

    _print_diff_profile_and_package_changes(diff)
    _print_diff_state_and_version_changes(diff)
    _print_diff_recommendation_changes(diff)


def print_db_check(report: DatabaseCheckReport) -> None:
    integrity = "ok" if report.integrity_ok else ", ".join(report.integrity_messages)
    key_status = t("db.key_present") if report.key_present else t("db.key_missing")
    console.print(
        Panel.fit(
            t(
                "db.check_panel",
                path=report.db_path,
                version=report.schema_version,
                journal=report.journal_mode,
                integrity=integrity,
                fk_violations=report.foreign_key_violations,
                devices=report.device_count,
                audits=report.audit_count,
                key_status=key_status,
            )
        )
    )
    if report.schema_status != "valid" or report.schema_errors:
        console.print(
            t(
                "db.schema_issue",
                status=report.schema_status,
                details="; ".join(report.schema_errors) or report.schema_status,
            )
        )


def print_prune_preview(preview: PrunePreview, *, cutoff: str | None, dry_run: bool) -> None:
    devices_str = ", ".join(preview.device_ids) if preview.device_ids else "-"
    mode_key = "db.prune_dry_run" if dry_run else "db.prune_preview"
    console.print(
        t(
            mode_key,
            devices=devices_str,
            cutoff=cutoff or "-",
            audits=preview.audit_count,
            profiles=preview.profile_count,
            packages=preview.package_count,
            findings=preview.finding_count,
        )
    )


def print_recovery_index_table(entries: Sequence[RecoveryIndexEntry]) -> None:
    if not entries:
        console.print(t("db.recovery_index_empty"))
        return
    table = Table(title=t("db.recovery_index_title"))
    table.add_column(t("db.col_journal_id"), overflow="fold")
    table.add_column(t("db.col_device"), no_wrap=True)
    table.add_column(t("db.col_audit"), no_wrap=True)
    table.add_column(t("db.col_status"), overflow="fold")
    table.add_column(t("db.col_entries"), justify="right", no_wrap=True)
    table.add_column(t("db.col_sync_time"), no_wrap=True)
    for entry in entries:
        status_label = (
            f"{entry.last_observed_status} [{t('db.missing_source_tag')}]"
            if entry.source_missing
            else entry.last_observed_status
        )
        table.add_row(
            entry.journal_id.removeprefix("rollback_"),
            entry.device_id[:8],
            entry.audit_id[:8] if entry.audit_id else "-",
            status_label,
            str(entry.entry_count),
            entry.sync_time[:16],
        )
    console.print(table)
    for entry in entries:
        if entry.source_missing:
            console.print(
                f"[yellow]{t('db.missing_source_tag')}:[/yellow] {entry.journal_id} ({entry.source_path})"
            )


def print_doctor_report(checks: Sequence[DoctorCheck]) -> None:
    table = Table(title=t("doctor.title"))
    table.add_column(t("doctor.col_check"), no_wrap=True)
    table.add_column(t("doctor.col_status"), no_wrap=True)
    table.add_column(t("doctor.col_detail"), overflow="fold")
    badges = {
        "ok": "[green]OK[/green]",
        "warn": "[yellow]WARN[/yellow]",
        "error": "[red]ERROR[/red]",
    }
    for item in checks:
        table.add_row(item.name, badges[item.status], item.detail)
    console.print(table)

    error_count = sum(1 for item in checks if item.status == "error")
    warn_count = sum(1 for item in checks if item.status == "warn")
    if error_count:
        console.print(t("doctor.summary_error", errors=error_count, warnings=warn_count))
    elif warn_count:
        console.print(t("doctor.summary_warn", warnings=warn_count))
    else:
        console.print(t("doctor.summary_ok", count=len(checks)))
