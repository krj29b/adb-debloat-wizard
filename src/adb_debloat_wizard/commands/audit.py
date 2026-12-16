"""Audit command workflow orchestration."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass
from pathlib import Path

import questionary
import yaml
from pydantic import ValidationError
from rich.markup import escape

from adb_debloat_wizard.agent import (
    AnalysisFailed,
    describe_provider,
    freeze_audit_bundle,
)
from adb_debloat_wizard.audit_workflow import (
    AuditOptions,
    AuditResult,
    AuditServices,
    HistoryPolicy,
    Source,
    capture_device,
    prepare_audit,
    run_approved_audit,
    select_provider,
)
from adb_debloat_wizard.capture import FrozenAuditBundle
from adb_debloat_wizard.commands.progress import agent_progress, fail_analysis
from adb_debloat_wizard.config import ConfigNotFoundError, load_wrapper_config
from adb_debloat_wizard.dlp import (
    DlpError,
    DlpPreviewSummary,
)
from adb_debloat_wizard.i18n import console, set_language, t
from adb_debloat_wizard.llm_api import ProviderConfigError
from adb_debloat_wizard.models import (
    ApiAgentConfig,
    CliAgentConfig,
    DlpConfig,
    PackageFinding,
    RollbackEntry,
    SafePackageFinding,
    WrapperConfig,
)
from adb_debloat_wizard.planner import verify_imported_dump_for_writes
from adb_debloat_wizard.presentation import print_provider_preview
from adb_debloat_wizard.recovery import DEFAULT_RECOVERY_DIR, EXIT_ERROR


@dataclass(frozen=True, slots=True)
class AuditDeps(AuditServices):
    """Overridable collaborators injected from the CLI facade for testing and runtime."""

    find_adb: Callable[[], str]
    wait_for_adb_device: Callable[[str], str]
    dump_android_state: Callable[[str, str, Path], Path]
    confirm_provider_transmission: Callable[..., bool]
    select_packages_to_disable: Callable[..., list[SafePackageFinding]]
    select_packages_to_restrict: Callable[..., list[PackageFinding]]
    execute_disable: Callable[..., Path | None]
    execute_restrict: Callable[..., list[RollbackEntry]]


def confirm_provider_transmission(
    agent_name: str,
    agent_cfg: ApiAgentConfig | object,
    audit_dir: Path,
    exclude_categories: Sequence[str],
    redact_fields: Sequence[str],
    *,
    frozen_bundle: FrozenAuditBundle | None = None,
    dlp_preview: DlpPreviewSummary | None = None,
) -> bool:
    provider = describe_provider(agent_name, agent_cfg)  # type: ignore[arg-type]
    bundle = frozen_bundle or freeze_audit_bundle(
        audit_dir,
        exclude_categories=exclude_categories,
        redact_fields=redact_fields,
    )
    print_provider_preview(provider, bundle.preview, dlp_preview=dlp_preview)
    if not questionary.confirm(t("step34.confirm_send", agent=agent_name), default=False).ask():
        console.print(t("step34.send_cancelled"))
        return False
    return True


def _resolve_audit_write_mode(
    args: argparse.Namespace,
    audit_dir: Path,
    serial: str | None,
    required_profiles: Collection[str] | None,
    find_adb_fn: Callable[[], str],
) -> tuple[bool, str | None]:
    if args.dry_run:
        return True, serial
    if not args.skip_dump:
        return False, serial
    if not args.allow_writes:
        console.print(t("step2.imported_readonly"))
        return True, None
    adb_bin = find_adb_fn()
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


def _prepare_audit_source(args: argparse.Namespace, deps: AuditDeps) -> tuple[Source, str | None]:
    if args.skip_dump:
        console.print(t("step2.skipped", audit_dir=args.skip_dump))
        return Source(args.skip_dump), None
    adb = deps.find_adb()
    serial = deps.wait_for_adb_device(adb)
    return capture_device(adb, serial, dump=deps.dump_android_state), adb


def audit_options(cfg: WrapperConfig, args: argparse.Namespace) -> AuditOptions:
    try:
        name, provider = select_provider(cfg, args.agent, args.model)
    except ValueError as exc:
        console.print(str(exc), markup=False)
        sys.exit(EXIT_ERROR)
    return AuditOptions(
        name,
        provider,
        _resolve_dlp_config(cfg, args),
        args.prompt,
        args.retries,
        tuple(args.exclude_category or ()),
        tuple(args.redact or ()),
    )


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


def _print_saved(result: AuditResult) -> None:
    console.print(
        t(
            "step34.report_saved",
            json_out=result.output / "audit_result.json",
            md_out=result.output / "audit_result.md",
        )
    )
    outcome = result.history
    if outcome.saved:
        console.print(
            t(
                "history.audit_saved",
                audit_id=outcome.saved.audit_id,
                device_id=outcome.saved.device_id,
            )
        )
    elif outcome.missing_key:
        console.print(t("history.save_failed_missing_key", key_path=outcome.missing_key))
    elif outcome.error is not None:
        console.print(t("history.save_failed", error=escape(outcome.error)))


def load_audit_config(config_path: Path | None) -> WrapperConfig:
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
    result: AuditResult,
    source: Source,
    adb: str | None,
    deps: AuditDeps,
) -> None:
    report, plan = result.report, result.plan
    audit_dir, serial = source.directory, source.serial
    if plan.conflicts:
        console.print(t("step5.conflicts_found", conflicts=", ".join(plan.conflicts)))

    required_profiles = {i.profile for i in (*plan.eligible_disable, *plan.eligible_restrict)}
    effective_dry_run, verified_serial = _resolve_audit_write_mode(
        args, audit_dir, serial, required_profiles, deps.find_adb
    )
    write_adb = adb or (deps.find_adb() if not effective_dry_run else None)

    selected = deps.select_packages_to_disable(
        report,
        eligible_items=plan.eligible_disable,
        skipped_items=plan.skipped_ineligible,
    )
    deps.execute_disable(
        write_adb,
        verified_serial,
        selected,
        audit_dir,
        dry_run=effective_dry_run,
        recovery_dir=DEFAULT_RECOVERY_DIR,
    )

    restricted = deps.select_packages_to_restrict(
        report,
        eligible_items=plan.eligible_restrict,
        skipped_items=plan.skipped_restrict,
    )
    deps.execute_restrict(
        write_adb,
        verified_serial,
        restricted,
        audit_dir,
        dry_run=effective_dry_run,
        recovery_dir=DEFAULT_RECOVERY_DIR,
    )


def _resolve_dlp_config(cfg: WrapperConfig, args: argparse.Namespace) -> DlpConfig:
    updates: dict[str, object] = {}
    if getattr(args, "dlp_mode", None) is not None:
        updates["mode"] = args.dlp_mode
    if getattr(args, "dlp_policy", None) is not None:
        updates["policy_file"] = str(args.dlp_policy)
    if getattr(args, "dlp_executable", None) is not None:
        updates["executable"] = args.dlp_executable
    if getattr(args, "dlp_proxy_url", None) is not None:
        updates["proxy_url"] = args.dlp_proxy_url
    if getattr(args, "dlp_ca_bundle", None) is not None:
        updates["ca_bundle"] = str(args.dlp_ca_bundle)
    if getattr(args, "dlp_proxy_no_local_sanitize", False):
        updates["proxy_local_sanitize"] = False
    return cfg.dlp.model_copy(update=updates) if updates else cfg.dlp


def run_audit_command(args: argparse.Namespace, deps: AuditDeps) -> None:
    cfg = load_audit_config(args.config)
    set_language(args.lang or cfg.language)
    history = HistoryPolicy(
        _resolve_history_preference(args, cfg), cfg.history.include_reasons, args.db
    )
    options = audit_options(cfg, args)
    source, adb = _prepare_audit_source(args, deps)
    binary = (
        options.agent.command[0]
        if isinstance(options.agent, CliAgentConfig)
        else options.agent_name
    )
    control = agent_progress(options.agent_name, binary)
    try:
        prepared = prepare_audit(source, options, control)
        if not deps.confirm_provider_transmission(
            options.agent_name,
            options.agent,
            source.directory,
            options.excluded,
            options.redacted,
            frozen_bundle=prepared.bundle,
            dlp_preview=prepared.dlp_preview,
        ):
            return
        result = run_approved_audit(prepared, control, history=history, services=deps)
    except (AnalysisFailed, DlpError, ProviderConfigError) as exc:
        fail_analysis(exc)
    _print_saved(result)
    _execute_audit_actions(args, result, source, adb, deps)
