"""AI CLI agent runner, prompt assembly, bundle preview/redaction, and retry loop."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path

from pydantic import ValidationError

from adb_debloat_wizard.capture import (
    AUDIT_CATEGORIES,
    AuditCapture,
    BundlePreview,
    FrozenAuditBundle,
    load_audit_capture,
    redact_bundle_content,
)
from adb_debloat_wizard.dlp import (
    DlpError,
    ProxyTransportConfig,
    prepare_proxy_transport,
    sanitize_prompt_with_dlp,
)
from adb_debloat_wizard.i18n import get_translator, t
from adb_debloat_wizard.llm_api import (
    DEFAULT_BASE_URLS,
    ProviderConfigError,
    TransientProviderError,
    call_llm_api,
)
from adb_debloat_wizard.models import (
    AgentConfig,
    ApiAgentConfig,
    AuditReport,
    CliAgentConfig,
    DlpConfig,
)
from adb_debloat_wizard.progress import AuditControl, Progress

__all__ = [
    "AUDIT_CATEGORIES",
    "BundlePreview",
    "FrozenAuditBundle",
    "build_agent_env",
    "build_prompt",
    "describe_audit_bundle",
    "describe_provider",
    "extract_json_payload",
    "freeze_audit_bundle",
    "load_audit_bundle",
    "redact_bundle_content",
    "resolve_prompt_path",
    "run_agent_once",
    "run_agent_with_retry",
]

BASE_SAFE_ENV_VARS: frozenset[str] = frozenset(
    {
        "PATH",
        "SYSTEMROOT",
        "COMSPEC",
        "PATHEXT",
        "WINDIR",
        "TEMP",
        "TMP",
        "TMPDIR",
        "HOME",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "APPDATA",
        "LOCALAPPDATA",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "NO_COLOR",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "no_proxy",
    }
)


@dataclass(frozen=True, slots=True)
class ProviderSummary:
    name: str
    kind: str
    destination: str
    model: str | None


def describe_provider(agent_name: str, agent_cfg: AgentConfig) -> ProviderSummary:
    if isinstance(agent_cfg, ApiAgentConfig):
        destination = agent_cfg.base_url or DEFAULT_BASE_URLS[agent_cfg.kind]
        return ProviderSummary(
            name=agent_name,
            kind=agent_cfg.kind,
            destination=destination,
            model=agent_cfg.model,
        )
    return ProviderSummary(
        name=agent_name,
        kind="cli",
        destination=f"CLI: {agent_cfg.command[0]}",
        model=None,
    )


def build_agent_env(
    agent: CliAgentConfig,
    parent_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Filter parent environment to OS essentials + explicit per-agent pass_env allowlist."""
    source = os.environ if parent_env is None else parent_env
    allowed = BASE_SAFE_ENV_VARS | set(agent.pass_env)
    env = {k: v for k, v in source.items() if k in allowed}
    env.update(agent.env)
    return env


def freeze_audit_bundle(
    audit_dir: Path,
    exclude_categories: Collection[str] = (),
    redact_fields: Collection[str] = (),
) -> FrozenAuditBundle:
    """Read, sanitize, and freeze an immutable audit bundle for preview and transmission."""
    return load_audit_capture(audit_dir).freeze_bundle(
        exclude_categories=exclude_categories,
        redact_fields=redact_fields,
    )


def describe_audit_bundle(
    audit_dir: Path,
    exclude_categories: Collection[str] = (),
    redact_fields: Collection[str] = (),
) -> BundlePreview:
    return freeze_audit_bundle(
        audit_dir,
        exclude_categories=exclude_categories,
        redact_fields=redact_fields,
    ).preview


def load_audit_bundle(
    audit_dir: Path,
    exclude_categories: Collection[str] = (),
    redact_fields: Collection[str] = (),
) -> str:
    return freeze_audit_bundle(
        audit_dir,
        exclude_categories=exclude_categories,
        redact_fields=redact_fields,
    ).rendered_bundle


def resolve_prompt_path(explicit: Path | None = None) -> Path:
    if explicit is not None:
        return explicit
    cwd_prompt = Path("prompt.md")
    if cwd_prompt.is_file():
        return cwd_prompt
    return Path(str(files("adb_debloat_wizard").joinpath("prompt.md")))


def _scrub_redacted_values(text: str, redacted_values: Collection[str]) -> str:
    cleaned = text
    for secret in sorted(redacted_values, key=len, reverse=True):
        if secret:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned


def build_prompt(
    base_prompt: Path | None,
    audit_dir: Path,
    feedback_error: str | None = None,
    exclude_categories: Collection[str] = (),
    redact_fields: Collection[str] = (),
    *,
    frozen_bundle: FrozenAuditBundle | None = None,
    prompt_template_text: str | None = None,
) -> str:
    schema = json.dumps(AuditReport.model_json_schema(), indent=2)
    resolved_bundle = frozen_bundle or freeze_audit_bundle(
        audit_dir,
        exclude_categories=exclude_categories,
        redact_fields=redact_fields,
    )
    template = (
        prompt_template_text
        if prompt_template_text is not None
        else resolve_prompt_path(base_prompt).read_text(encoding="utf-8").strip()
    )

    prompt = (
        f"{template}\n\n"
        "### Execution Constraints\n"
        "- All audit files are provided inline below inside <file> tags.\n"
        "- Do NOT invoke any shell, ADB, or external tools, and do NOT modify any files.\n"
        f"- Write all 'reason' field values in {get_translator().language_name}.\n"
        "- Return ONLY raw JSON matching the JSON Schema below (no markdown, no prose).\n\n"
        f"### JSON Schema\n{schema}\n\n"
        f"### Audit Data\n{resolved_bundle.rendered_bundle}\n"
    )
    return _with_feedback(prompt, feedback_error, resolved_bundle)


def _with_feedback(
    prompt: str, feedback_error: str | None, resolved_bundle: FrozenAuditBundle
) -> str:
    if feedback_error:
        safe_feedback = _scrub_redacted_values(feedback_error, resolved_bundle.redacted_values)
        prompt += (
            "\n### Previous Attempt Validation Error (FIX THIS)\n"
            f"{safe_feedback}\n"
            "Return corrected raw JSON only.\n"
        )
    return prompt


def extract_json_payload(raw_text: str, envelope_key: str | None = None) -> str:
    text = raw_text.strip()
    if envelope_key:
        outer = json.loads(text)
        if envelope_key not in outer:
            raise ValueError(f"Missing envelope key '{envelope_key}' in CLI JSON output")
        inner = outer[envelope_key]
        text = inner if isinstance(inner, str) else json.dumps(inner)

    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, flags=re.DOTALL)
    if fenced:
        return fenced.group(1)

    decoder = json.JSONDecoder()
    for idx, ch in enumerate(text):
        if ch == "{":
            try:
                _, end_idx = decoder.raw_decode(text, idx)
                return text[idx:end_idx]
            except json.JSONDecodeError:
                continue

    return text


def _build_agent_command(
    binary: str,
    agent: CliAgentConfig,
    prompt: str,
    prompt_file: Path,
    output_file: Path,
    schema_file: Path,
    audit_dir: Path,
) -> list[str]:
    placeholders = {
        "prompt": prompt,
        "prompt_file": str(prompt_file),
        "output_file": str(output_file),
        "schema_file": str(schema_file),
        "audit_dir": str(audit_dir.resolve()),
    }
    cmd = [binary, *(arg.format(**placeholders) for arg in agent.command[1:])]
    if os.name == "nt":
        cmdline_len = sum(len(part) + 3 for part in cmd)
        if cmdline_len > 30_000:
            raise ProviderConfigError(t("errors.windows_cmdline_limit", length=cmdline_len))
    return cmd


def _run_cli_agent_once(
    agent: CliAgentConfig,
    prompt: str,
    audit_dir: Path,
    *,
    audit_capture: AuditCapture | None = None,
) -> AuditReport:
    binary = shutil.which(agent.command[0])
    if not binary:
        raise ProviderConfigError(t("errors.agent_binary_not_found", binary=agent.command[0]))

    with tempfile.TemporaryDirectory(
        prefix="andro_audit_",
        ignore_cleanup_errors=True,
    ) as tmp:
        tmp_path = Path(tmp)
        prompt_file = tmp_path / "prompt.md"
        output_file = tmp_path / "audit_result.json"
        schema_file = tmp_path / "schema.json"

        prompt_file.write_text(prompt, encoding="utf-8")
        schema_file.write_text(
            json.dumps(AuditReport.model_json_schema(), indent=2), encoding="utf-8"
        )

        cmd = _build_agent_command(
            binary, agent, prompt, prompt_file, output_file, schema_file, audit_dir
        )
        env = build_agent_env(agent)

        try:
            proc = subprocess.run(
                cmd,
                check=False,
                input=prompt if agent.input_mode == "stdin" else None,
                stdin=None if agent.input_mode == "stdin" else subprocess.DEVNULL,
                cwd=tmp_path,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=agent.timeout_seconds,
                env=env,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise TransientProviderError(
                t("errors.agent_timeout", binary=agent.command[0], timeout=agent.timeout_seconds)
            ) from exc

        if proc.returncode != 0:
            raise TransientProviderError(
                t("errors.agent_exit_code", code=proc.returncode, stderr=proc.stderr[:1500])
            )

        if agent.output_mode == "file":
            if not output_file.exists():
                raise TransientProviderError(t("errors.output_file_missing", path=output_file))
            raw_output = output_file.read_text(encoding="utf-8")
        else:
            raw_output = proc.stdout

        payload = extract_json_payload(raw_output, agent.stdout_envelope_key)
        return AuditReport.model_validate_json(
            payload, context={"audit_dir": audit_dir, "audit_capture": audit_capture}
        )


def run_agent_once(
    agent: AgentConfig,
    prompt: str,
    audit_dir: Path,
    *,
    audit_capture: AuditCapture | None = None,
    proxy_config: ProxyTransportConfig | None = None,
) -> AuditReport:
    if isinstance(agent, ApiAgentConfig):
        raw_output = (
            call_llm_api(agent, prompt, proxy_config=proxy_config)
            if proxy_config is not None
            else call_llm_api(agent, prompt)
        )
        payload = extract_json_payload(raw_output)
        return AuditReport.model_validate_json(
            payload, context={"audit_dir": audit_dir, "audit_capture": audit_capture}
        )
    if proxy_config is not None:
        raise DlpError(
            "unsupported_provider",
            t("errors.dlp_proxy_unsupported_provider", kind=agent.kind),
        )
    return _run_cli_agent_once(agent, prompt, audit_dir, audit_capture=audit_capture)


def _should_local_sanitize(dlp_config: DlpConfig | None) -> bool:
    if dlp_config is None:
        return False
    if dlp_config.mode == "sanitize-required":
        return True
    return dlp_config.mode == "proxy-required" and dlp_config.proxy_local_sanitize


def _prepare_attempt_prompt(
    *,
    attempt: int,
    raw_prompt: str,
    last_validation_error: str | None,
    bundle: FrozenAuditBundle,
    dlp_config: DlpConfig | None,
    initial_sanitized_prompt: str | None,
) -> str:
    if attempt == 1 and initial_sanitized_prompt is not None:
        return initial_sanitized_prompt
    prompt = _with_feedback(raw_prompt, last_validation_error, bundle)
    if _should_local_sanitize(dlp_config):
        assert dlp_config is not None
        return sanitize_prompt_with_dlp(
            prompt, dlp_config, bundle_text=bundle.rendered_bundle
        ).prompt
    return prompt


def run_agent_with_retry(
    agent_name: str,
    agent_cfg: AgentConfig,
    base_prompt: Path | None,
    audit_dir: Path,
    retries: int,
    exclude_categories: Collection[str] = (),
    redact_fields: Collection[str] = (),
    *,
    frozen_bundle: FrozenAuditBundle | None = None,
    audit_capture: AuditCapture | None = None,
    dlp_config: DlpConfig | None = None,
    initial_sanitized_prompt: str | None = None,
    proxy_config: ProxyTransportConfig | None = None,
    raw_prompt: str | None = None,
    control: AuditControl | None = None,
) -> AuditReport:
    # Existing direct callers receive the CLI adapter. Workers pass their own control.
    if control is None:
        from adb_debloat_wizard.commands.progress import agent_progress

        binary = agent_cfg.command[0] if isinstance(agent_cfg, CliAgentConfig) else agent_name
        active = agent_progress(agent_name, binary)
    else:
        active = control
    active.emit(Progress("analysis"))
    bundle = frozen_bundle or (audit_capture or load_audit_capture(audit_dir)).freeze_bundle(
        exclude_categories=exclude_categories, redact_fields=redact_fields
    )
    prompt = (
        raw_prompt
        if raw_prompt is not None
        else build_prompt(base_prompt, audit_dir, frozen_bundle=bundle)
    )
    try:
        return _analyze(
            agent_cfg,
            audit_dir,
            retries,
            audit_capture,
            bundle,
            prompt,
            dlp_config,
            initial_sanitized_prompt,
            proxy_config,
            active,
        )
    except (ProviderConfigError, DlpError, AnalysisFailed) as exc:
        if control is not None:
            raise
        from adb_debloat_wizard.commands.progress import fail_analysis

        fail_analysis(exc)


class AnalysisFailed(RuntimeError):
    """No attempt produced a validated report."""


def _analyze(
    agent_cfg: AgentConfig,
    audit_dir: Path,
    retries: int,
    audit_capture: AuditCapture | None,
    bundle: FrozenAuditBundle,
    raw_prompt: str,
    dlp_config: DlpConfig | None,
    initial_sanitized_prompt: str | None,
    proxy_config: ProxyTransportConfig | None,
    control: AuditControl,
) -> AuditReport:
    resolved_proxy = proxy_config
    last_validation_error: str | None = None
    for attempt in range(1, retries + 2):
        control.emit(Progress("attempt", attempt, retries + 1))

        try:
            if (
                resolved_proxy is None
                and dlp_config is not None
                and dlp_config.mode == "proxy-required"
            ):
                resolved_proxy = prepare_proxy_transport(agent_cfg, dlp_config)
            control.checkpoint()
            prompt = _prepare_attempt_prompt(
                attempt=attempt,
                raw_prompt=raw_prompt,
                last_validation_error=last_validation_error,
                bundle=bundle,
                dlp_config=dlp_config,
                initial_sanitized_prompt=initial_sanitized_prompt,
            )
            control.checkpoint()
            report = run_agent_once(
                agent_cfg,
                prompt,
                audit_dir,
                audit_capture=audit_capture,
                proxy_config=resolved_proxy,
            )
            control.emit(Progress("validated"))
            return report
        except (ProviderConfigError, DlpError):
            raise
        except TransientProviderError as exc:
            timeout = (
                agent_cfg.timeout_seconds
                if isinstance(exc.__cause__, subprocess.TimeoutExpired)
                else None
            )
            control.emit(Progress("provider_error", attempt, retries + 1, timeout=timeout))
        except (ValidationError, ValueError) as exc:
            last_validation_error = str(exc)
            control.emit(Progress("validation_error", attempt, retries + 1))
    raise AnalysisFailed(t("errors.failed_report"))
