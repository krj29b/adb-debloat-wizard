"""Audit command workflow orchestration."""

from __future__ import annotations

import argparse
import sqlite3
import sys
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

import questionary
import yaml
from pydantic import ValidationError

from adb_debloat_wizard.adb import allocate_audit_dir
from adb_debloat_wizard.agent import build_prompt, describe_provider, freeze_audit_bundle
from adb_debloat_wizard.capture import AuditCapture, FrozenAuditBundle, load_audit_capture
from adb_debloat_wizard.config import ConfigNotFoundError, load_wrapper_config
from adb_debloat_wizard.dlp import (
    DlpError,
    DlpPreviewSummary,
    ProxyTransportConfig,
    extract_expected_bundle_contract,
    prepare_proxy_transport,
    sanitize_prompt_with_dlp,
)
from adb_debloat_wizard.history import AuditSnapshot
from adb_debloat_wizard.i18n import console, set_language, t
from adb_debloat_wizard.models import (
    AgentConfig,
    ApiAgentConfig,
    AuditReport,
    DlpConfig,
    PackageFinding,
    RollbackEntry,
    SafePackageFinding,
    WrapperConfig,
)
from adb_debloat_wizard.planner import build_action_plan, verify_imported_dump_for_writes
from adb_debloat_wizard.presentation import print_provider_preview, render_markdown
from adb_debloat_wizard.recovery import DEFAULT_RECOVERY_DIR, EXIT_ERROR
from adb_debloat_wizard.storage import (
    MissingIdentityKeyError,
    SaveSnapshotResult,
    StorageError,
    compute_serial_hmac,
    ensure_schema,
    load_or_create_installation_key,
)


@dataclass(frozen=True, slots=True)
class AuditDeps:
    """Overridable collaborators injected from the CLI facade for testing and runtime."""

    find_adb: Callable[[], str]
    wait_for_adb_device: Callable[[str], str]
    dump_android_state: Callable[[str, str, Path], Path]
    confirm_provider_transmission: Callable[..., bool]
    run_agent_with_retry: Callable[..., AuditReport]
    select_packages_to_disable: Callable[..., list[SafePackageFinding]]
    select_packages_to_restrict: Callable[..., list[PackageFinding]]
    execute_disable: Callable[..., Path | None]
    execute_restrict: Callable[..., list[RollbackEntry]]
    compute_prompt_template_hash: Callable[[Path | None], str]
    build_audit_snapshot: Callable[..., AuditSnapshot]
    resolve_db_path: Callable[[Path | None], Path]
    resolve_key_path: Callable[..., Path]
    connect_read_write: Callable[[Path], tuple[sqlite3.Connection, str]]
    save_audit_snapshot: Callable[..., SaveSnapshotResult]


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


def _prepare_audit_source(
    args: argparse.Namespace, deps: AuditDeps
) -> tuple[Path, str | None, str | None]:
    if args.skip_dump:
        console.print(t("step2.skipped", audit_dir=args.skip_dump))
        return args.skip_dump, None, None
    adb = deps.find_adb()
    serial = deps.wait_for_adb_device(adb)
    audit_dir = allocate_audit_dir(Path("audits"))
    deps.dump_android_state(adb, serial, audit_dir)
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
    capture: AuditCapture,
    report: AuditReport,
    serial: str,
    agent_name: str,
    agent_cfg: ApiAgentConfig | object,
    prompt_path: Path | None,
    include_reasons: bool,
    db_override: Path | None,
    deps: AuditDeps,
) -> None:
    key_path: Path | None = None
    try:
        db_path = deps.resolve_db_path(db_override)
        key_path = deps.resolve_key_path(
            data_dir=db_path.parent if db_override is not None else None
        )
        provider_summary = describe_provider(agent_name, agent_cfg)  # type: ignore[arg-type]
        prompt_hash = deps.compute_prompt_template_hash(prompt_path)
        snapshot = deps.build_audit_snapshot(
            audit_dir,
            report,
            audit_id=audit_id,
            source="live",
            provider=provider_summary.name,
            model=provider_summary.model,
            prompt_template_hash=prompt_hash,
            include_reasons=include_reasons,
            capture=capture,
        )
        key = load_or_create_installation_key(key_path, db_path=db_path)
        serial_hmac = compute_serial_hmac(serial, key)
        conn, _ = deps.connect_read_write(db_path)
        try:
            ensure_schema(conn, db_path=db_path)
            result = deps.save_audit_snapshot(conn, snapshot, serial_hmac=serial_hmac)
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
    capture: AuditCapture,
    adb: str | None,
    serial: str | None,
    deps: AuditDeps,
) -> None:
    plan = build_action_plan(report, audit_dir, capture=capture)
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


def _build_proxy_only_preview(
    raw_initial: str,
    bundle_text: str,
    dlp_cfg: DlpConfig,
    proxy_cfg: ProxyTransportConfig,
) -> DlpPreviewSummary:
    _, packages, _ = extract_expected_bundle_contract(bundle_text)
    return DlpPreviewSummary(
        mode=dlp_cfg.mode,
        executable=dlp_cfg.executable,
        policy_file=dlp_cfg.policy_file,
        sanitized_prompt_bytes=len(raw_initial.encode("utf-8")),
        redaction_count=0,
        retained_packages=len(packages),
        proxy_url=proxy_cfg.proxy_url,
        local_sanitized=False,
    )


def _prepare_dlp_preflight(
    args: argparse.Namespace,
    audit_dir: Path,
    frozen_bundle: FrozenAuditBundle,
    agent_cfg: AgentConfig | object,
    dlp_cfg: DlpConfig,
) -> tuple[DlpPreviewSummary | None, str | None, ProxyTransportConfig | None]:
    if dlp_cfg.mode == "off":
        return None, None, None
    raw_initial = build_prompt(args.prompt, audit_dir, frozen_bundle=frozen_bundle)
    try:
        proxy_cfg: ProxyTransportConfig | None = None
        if dlp_cfg.mode == "proxy-required":
            proxy_cfg = prepare_proxy_transport(agent_cfg, dlp_cfg)  # type: ignore[arg-type]
        if dlp_cfg.mode == "sanitize-required" or dlp_cfg.proxy_local_sanitize:
            sanitized = sanitize_prompt_with_dlp(
                raw_initial,
                dlp_cfg,
                bundle_text=frozen_bundle.rendered_bundle,
            )
            preview = sanitized.preview
            if proxy_cfg is not None:
                preview = DlpPreviewSummary(
                    mode=preview.mode,
                    executable=preview.executable,
                    policy_file=preview.policy_file,
                    sanitized_prompt_bytes=preview.sanitized_prompt_bytes,
                    redaction_count=preview.redaction_count,
                    retained_packages=preview.retained_packages,
                    proxy_url=proxy_cfg.proxy_url,
                    local_sanitized=True,
                )
            return preview, sanitized.prompt, proxy_cfg
        assert proxy_cfg is not None
        return (
            _build_proxy_only_preview(
                raw_initial, frozen_bundle.rendered_bundle, dlp_cfg, proxy_cfg
            ),
            raw_initial,
            proxy_cfg,
        )
    except DlpError as exc:
        console.print(f"[bold red]{exc}[/bold red]")
        sys.exit(EXIT_ERROR)


def run_audit_command(args: argparse.Namespace, deps: AuditDeps) -> None:
    cfg = _load_audit_config(args.config)
    set_language(args.lang or cfg.language)

    save_history = _resolve_history_preference(args, cfg)

    agent_name, agent_cfg = _resolve_agent_config(cfg, args)
    dlp_cfg = _resolve_dlp_config(cfg, args)
    audit_dir, adb, serial = _prepare_audit_source(args, deps)

    exclude_cats = args.exclude_category or []
    redact_fields = args.redact or []
    capture = load_audit_capture(audit_dir)
    frozen_bundle = capture.freeze_bundle(
        exclude_categories=exclude_cats,
        redact_fields=redact_fields,
    )
    dlp_preview, initial_sanitized_prompt, proxy_cfg = _prepare_dlp_preflight(
        args, audit_dir, frozen_bundle, agent_cfg, dlp_cfg
    )
    confirm_kwargs: dict[str, object] = {"frozen_bundle": frozen_bundle}
    if dlp_preview is not None:
        confirm_kwargs["dlp_preview"] = dlp_preview
    if not deps.confirm_provider_transmission(
        agent_name,
        agent_cfg,
        audit_dir,
        exclude_cats,
        redact_fields,
        **confirm_kwargs,
    ):
        return

    retry_kwargs: dict[str, object] = {
        "agent_name": agent_name,
        "agent_cfg": agent_cfg,
        "base_prompt": args.prompt,
        "audit_dir": audit_dir,
        "retries": args.retries,
        "exclude_categories": exclude_cats,
        "redact_fields": redact_fields,
        "frozen_bundle": frozen_bundle,
        "audit_capture": capture,
    }
    if dlp_cfg.mode != "off":
        retry_kwargs["dlp_config"] = dlp_cfg
        retry_kwargs["initial_sanitized_prompt"] = initial_sanitized_prompt
    if proxy_cfg is not None:
        retry_kwargs["proxy_config"] = proxy_cfg
    report = deps.run_agent_with_retry(**retry_kwargs)
    _write_audit_artifacts(audit_dir, report)
    if save_history and serial is not None:
        _persist_audit_history(
            audit_id=str(uuid4()),
            audit_dir=audit_dir,
            capture=capture,
            report=report,
            serial=serial,
            agent_name=agent_name,
            agent_cfg=agent_cfg,
            prompt_path=args.prompt,
            include_reasons=cfg.history.include_reasons,
            db_override=getattr(args, "db", None),
            deps=deps,
        )

    _execute_audit_actions(args, report, audit_dir, capture, adb, serial, deps)
