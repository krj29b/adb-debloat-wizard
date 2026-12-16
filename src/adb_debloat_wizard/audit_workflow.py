"""Shared, prompt-free audit stages. Device writes belong to separate workflows."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from uuid import uuid4

from adb_debloat_wizard.adb import allocate_audit_dir, dump_android_state
from adb_debloat_wizard.agent import (
    ProviderSummary,
    build_prompt,
    describe_provider,
    resolve_prompt_path,
    run_agent_with_retry,
)
from adb_debloat_wizard.capture import AuditCapture, FrozenAuditBundle, load_audit_capture
from adb_debloat_wizard.dlp import (
    DlpPreviewSummary,
    ProxyTransportConfig,
    extract_expected_bundle_contract,
    prepare_proxy_transport,
    sanitize_prompt_with_dlp,
)
from adb_debloat_wizard.history import (
    AuditSnapshot,
    build_audit_snapshot,
    compute_prompt_template_hash,
)
from adb_debloat_wizard.i18n import t
from adb_debloat_wizard.models import (
    AgentConfig,
    ApiAgentConfig,
    AuditReport,
    DlpConfig,
    WrapperConfig,
)
from adb_debloat_wizard.planner import ActionPlan, build_action_plan
from adb_debloat_wizard.presentation import render_markdown
from adb_debloat_wizard.progress import AuditControl, Progress
from adb_debloat_wizard.storage import (
    MissingIdentityKeyError,
    SaveSnapshotResult,
    StorageError,
    compute_serial_hmac,
    connect_read_write,
    ensure_schema,
    load_or_create_installation_key,
    resolve_db_path,
    resolve_key_path,
    save_audit_snapshot,
)


@dataclass(frozen=True, slots=True, kw_only=True)
class AuditServices:
    run_agent_with_retry: Callable[..., AuditReport] = run_agent_with_retry
    compute_prompt_template_hash: Callable[..., str] = compute_prompt_template_hash
    build_audit_snapshot: Callable[..., AuditSnapshot] = build_audit_snapshot
    resolve_db_path: Callable[[Path | None], Path] = resolve_db_path
    resolve_key_path: Callable[..., Path] = resolve_key_path
    connect_read_write: Callable[[Path], tuple[sqlite3.Connection, str]] = connect_read_write
    save_audit_snapshot: Callable[..., SaveSnapshotResult] = save_audit_snapshot


@dataclass(frozen=True, slots=True)
class Source:
    directory: Path
    serial: str | None = None


def capture_device(
    adb: str,
    serial: str,
    *,
    control: AuditControl | None = None,
    dump: Callable[..., Path] = dump_android_state,
) -> Source:
    """Capture only the caller's explicitly selected device."""
    if control:
        control.checkpoint()
    directory = allocate_audit_dir()
    if control is None:
        dump(adb, serial, directory)
    else:
        dump(adb, serial, directory, control=control)
    return Source(directory, serial)


@dataclass(frozen=True, slots=True, repr=False)
class AuditOptions:
    agent_name: str
    agent: AgentConfig
    dlp: DlpConfig
    prompt: Path | None = None
    retries: int = 1
    excluded: tuple[str, ...] = ()
    redacted: tuple[str, ...] = ()
    allow_writes: bool = False


def select_provider(
    config: WrapperConfig, agent: str | None, model: str | None
) -> tuple[str, AgentConfig]:
    name = agent or config.active_agent
    if name not in config.agents:
        raise ValueError(t("errors.unknown_agent", agent=name, available=", ".join(config.agents)))
    selected = config.agents[name].model_copy(deep=True)
    if model and isinstance(selected, ApiAgentConfig):
        selected = selected.model_copy(update={"model": model})
    return name, selected


@dataclass(frozen=True, slots=True, repr=False)
class PreparedAudit:
    source: Source
    options: AuditOptions
    provider: ProviderSummary
    capture: AuditCapture
    bundle: FrozenAuditBundle
    template: str
    raw_prompt: str
    first_prompt: str
    dlp_preview: DlpPreviewSummary | None
    proxy: ProxyTransportConfig | None


def _preflight(
    options: AuditOptions, bundle: FrozenAuditBundle, raw: str, control: AuditControl
) -> tuple[str, DlpPreviewSummary | None, ProxyTransportConfig | None]:
    dlp = options.dlp
    if dlp.mode == "off":
        return raw, None, None
    control.checkpoint()
    proxy = prepare_proxy_transport(options.agent, dlp) if dlp.mode == "proxy-required" else None
    control.checkpoint()
    if proxy is None or dlp.proxy_local_sanitize:
        sanitized = sanitize_prompt_with_dlp(raw, dlp, bundle_text=bundle.rendered_bundle)
        preview = sanitized.preview
        if proxy:
            preview = replace(preview, proxy_url=proxy.proxy_url, local_sanitized=True)
        return sanitized.prompt, preview, proxy
    _, packages, _ = extract_expected_bundle_contract(bundle.rendered_bundle)
    return (
        raw,
        DlpPreviewSummary(
            mode=dlp.mode,
            executable=dlp.executable,
            policy_file=dlp.policy_file,
            sanitized_prompt_bytes=len(raw.encode("utf-8")),
            redaction_count=0,
            retained_packages=len(packages),
            proxy_url=proxy.proxy_url,
            local_sanitized=False,
        ),
        proxy,
    )


def prepare_audit(source: Source, options: AuditOptions, control: AuditControl) -> PreparedAudit:
    """Freeze every input used to construct the initial prompt and retry feedback."""
    control.emit(Progress("preparing"))
    options = replace(
        options, agent=options.agent.model_copy(deep=True), dlp=options.dlp.model_copy(deep=True)
    )
    capture = load_audit_capture(source.directory)
    bundle = capture.freeze_bundle(
        exclude_categories=options.excluded, redact_fields=options.redacted
    )
    template = resolve_prompt_path(options.prompt).read_text(encoding="utf-8")
    raw = build_prompt(
        options.prompt,
        source.directory,
        frozen_bundle=bundle,
        prompt_template_text=template.strip(),
    )
    first, preview, proxy = _preflight(options, bundle, raw, control)
    control.checkpoint()
    return PreparedAudit(
        source,
        options,
        describe_provider(options.agent_name, options.agent),
        capture,
        bundle,
        template,
        raw,
        first,
        preview,
        proxy,
    )


@dataclass(frozen=True, slots=True)
class HistoryPolicy:
    enabled: bool = False
    include_reasons: bool = False
    db: Path | None = None


@dataclass(frozen=True, slots=True)
class HistoryOutcome:
    saved: SaveSnapshotResult | None = None
    missing_key: Path | None = None
    error: str | None = None


def _persist(
    prepared: PreparedAudit, report: AuditReport, policy: HistoryPolicy, deps: AuditServices
) -> HistoryOutcome:
    serial = prepared.source.serial
    if not policy.enabled or serial is None:
        return HistoryOutcome()
    key_path = None
    try:
        db_path = deps.resolve_db_path(policy.db)
        key_path = deps.resolve_key_path(data_dir=db_path.parent if policy.db is not None else None)
        prompt_hash = deps.compute_prompt_template_hash(
            prepared.options.prompt, template_text=prepared.template
        )
        snapshot = deps.build_audit_snapshot(
            prepared.source.directory,
            report,
            audit_id=str(uuid4()),
            source="live",
            provider=prepared.provider.name,
            model=prepared.provider.model,
            prompt_template_hash=prompt_hash,
            include_reasons=policy.include_reasons,
            capture=prepared.capture,
        )
        key = load_or_create_installation_key(key_path, db_path=db_path)
        serial_hmac = compute_serial_hmac(serial, key)
        conn, _ = deps.connect_read_write(db_path)
        try:
            ensure_schema(conn, db_path=db_path)
            result = deps.save_audit_snapshot(conn, snapshot, serial_hmac=serial_hmac)
        finally:
            conn.close()
        return HistoryOutcome(saved=result)
    except MissingIdentityKeyError:
        return HistoryOutcome(missing_key=key_path)
    except (StorageError, sqlite3.Error, OSError, ValueError, RuntimeError) as exc:
        return HistoryOutcome(error=str(exc))


@dataclass(frozen=True, slots=True)
class AuditResult:
    report: AuditReport
    plan: ActionPlan
    output: Path
    history: HistoryOutcome


def run_approved_audit(
    prepared: PreparedAudit,
    control: AuditControl,
    *,
    history: HistoryPolicy = HistoryPolicy(),
    services: AuditServices = AuditServices(),
    separate_output: bool = False,
) -> AuditResult:
    """Run only the reviewed request. No provider, prompt or dump is resolved again."""
    control.checkpoint()
    options = prepared.options
    report = services.run_agent_with_retry(
        agent_name=options.agent_name,
        agent_cfg=options.agent,
        base_prompt=options.prompt,
        audit_dir=prepared.source.directory,
        retries=options.retries,
        exclude_categories=options.excluded,
        redact_fields=options.redacted,
        frozen_bundle=prepared.bundle,
        audit_capture=prepared.capture,
        dlp_config=options.dlp,
        initial_sanitized_prompt=prepared.first_prompt,
        raw_prompt=prepared.raw_prompt,
        proxy_config=prepared.proxy,
        control=control,
    )
    control.emit(Progress("exporting"))
    output = allocate_audit_dir() if separate_output else prepared.source.directory
    (output / "audit_result.json").write_text(report.model_dump_json(indent=2), encoding="utf-8")
    (output / "audit_result.md").write_text(render_markdown(report), encoding="utf-8")
    if history.enabled and prepared.source.serial is not None:
        control.emit(Progress("history"))
    outcome = _persist(prepared, report, history, services)
    control.emit(Progress("planning"))
    plan = build_action_plan(report, prepared.source.directory, capture=prepared.capture)
    return AuditResult(report, plan, output, outcome)
