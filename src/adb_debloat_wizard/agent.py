"""AI CLI agent runner, prompt assembly, and Pydantic retry loop."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from importlib.resources import files
from pathlib import Path

from pydantic import ValidationError
from rich.panel import Panel

from adb_debloat_wizard.i18n import console, get_translator, t
from adb_debloat_wizard.llm_api import call_llm_api
from adb_debloat_wizard.models import AgentConfig, ApiAgentConfig, AuditReport, CliAgentConfig

AUDIT_FILE_PATTERNS = (
    "users_ids.txt",
    "packages_*.txt",
    "running_services.txt",
    "device_admins.txt",
    "special_access.txt",
    "privacy_settings.txt",
)


def load_audit_bundle(audit_dir: Path) -> str:
    files: list[Path] = []
    for pattern in AUDIT_FILE_PATTERNS:
        files.extend(sorted(audit_dir.glob(pattern)))

    if not files:
        raise FileNotFoundError(t("errors.no_audit_files", audit_dir=audit_dir))

    sections: list[str] = []
    for path in files:
        content = path.read_text(encoding="utf-8").strip()
        sections.append(f'<file name="{path.name}">\n{content}\n</file>')
    return "\n\n".join(sections)


def resolve_prompt_path(explicit: Path | None = None) -> Path:
    if explicit is not None:
        return explicit
    cwd_prompt = Path("prompt.md")
    if cwd_prompt.is_file():
        return cwd_prompt
    return Path(str(files("adb_debloat_wizard").joinpath("prompt.md")))


def build_prompt(
    base_prompt: Path | None, audit_dir: Path, feedback_error: str | None = None
) -> str:
    schema = json.dumps(AuditReport.model_json_schema(), indent=2)
    bundle = load_audit_bundle(audit_dir)
    prompt_path = resolve_prompt_path(base_prompt)

    prompt = (
        f"{prompt_path.read_text(encoding='utf-8').strip()}\n\n"
        "### Execution Constraints\n"
        "- All audit files are provided inline below inside <file> tags.\n"
        "- Do NOT invoke any shell, ADB, or external tools, and do NOT modify any files.\n"
        f"- Write all 'reason' field values in {get_translator().language_name}.\n"
        "- Return ONLY raw JSON matching the JSON Schema below (no markdown, no prose).\n\n"
        f"### JSON Schema\n{schema}\n\n"
        f"### Audit Data\n{bundle}\n"
    )
    if feedback_error:
        prompt += (
            "\n### Previous Attempt Validation Error (FIX THIS)\n"
            f"{feedback_error}\n"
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
            raise RuntimeError(t("errors.windows_cmdline_limit", length=cmdline_len))
    return cmd


def _run_cli_agent_once(agent: CliAgentConfig, prompt: str, audit_dir: Path) -> AuditReport:
    binary = shutil.which(agent.command[0])
    if not binary:
        raise FileNotFoundError(t("errors.agent_binary_not_found", binary=agent.command[0]))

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
        env = {**os.environ, **agent.env}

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

        if proc.returncode != 0:
            raise RuntimeError(
                t("errors.agent_exit_code", code=proc.returncode, stderr=proc.stderr[:1500])
            )

        if agent.output_mode == "file":
            if not output_file.exists():
                raise FileNotFoundError(t("errors.output_file_missing", path=output_file))
            raw_output = output_file.read_text(encoding="utf-8")
        else:
            raw_output = proc.stdout

        payload = extract_json_payload(raw_output, agent.stdout_envelope_key)
        return AuditReport.model_validate_json(payload, context={"audit_dir": audit_dir})


def run_agent_once(agent: AgentConfig, prompt: str, audit_dir: Path) -> AuditReport:
    if isinstance(agent, ApiAgentConfig):
        raw_output = call_llm_api(agent, prompt)
        payload = extract_json_payload(raw_output)
        return AuditReport.model_validate_json(payload, context={"audit_dir": audit_dir})
    return _run_cli_agent_once(agent, prompt, audit_dir)


def run_agent_with_retry(
    agent_name: str,
    agent_cfg: AgentConfig,
    base_prompt: Path | None,
    audit_dir: Path,
    retries: int,
) -> AuditReport:
    console.print(Panel.fit(t("step34.panel", agent=agent_name)))

    last_error: str | None = None
    for attempt in range(1, retries + 2):
        prompt = build_prompt(base_prompt, audit_dir, feedback_error=last_error)
        console.print(t("step34.running", agent=agent_name, attempt=attempt, total=retries + 1))

        try:
            report = run_agent_once(agent_cfg, prompt, audit_dir)
            console.print(t("step34.validated"))
            return report
        except (ValidationError, ValueError, RuntimeError, FileNotFoundError) as exc:
            last_error = str(exc)
            console.print(t("step34.validation_error", attempt=attempt, error=last_error))

    console.print(f"[bold red]{t('errors.failed_report')}[/bold red]")
    sys.exit(1)
