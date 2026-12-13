# /// script
# requires-python = ">=3.12"
# dependencies = [
#   "pydantic>=2.10",
#   "pyyaml>=6.0",
#   "rich>=13.9",
#   "questionary>=2.0",
# ]
# ///

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import questionary
import yaml
from pydantic import BaseModel, Field, ValidationError, ValidationInfo, model_validator
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()
LOCALES_DIR = Path(__file__).resolve().parent / "locales"


class Translator:
    def __init__(self, lang: str = "en", locales_dir: Path = LOCALES_DIR) -> None:
        self.lang = lang.lower().strip() or "en"
        self.locales_dir = locales_dir
        self._strings: dict[str, str] = {}
        self.missing_locale = False

        base_file = locales_dir / "en.yml"
        if base_file.exists():
            data = yaml.safe_load(base_file.read_text(encoding="utf-8")) or {}
            self._strings.update({str(k): str(v) for k, v in data.items()})

        if self.lang != "en":
            target_file = locales_dir / f"{self.lang}.yml"
            if target_file.exists():
                data = yaml.safe_load(target_file.read_text(encoding="utf-8")) or {}
                self._strings.update({str(k): str(v) for k, v in data.items()})
            else:
                self.missing_locale = True

    @property
    def language_name(self) -> str:
        return self._strings.get("language_name", "English")

    def t(self, key: str, **kwargs: object) -> str:
        template = self._strings.get(key, key)
        return template.format(**kwargs) if kwargs else template


TR = Translator("en")


def set_language(lang: str, warn_missing: bool = True) -> Translator:
    global TR
    TR = Translator(lang)
    if warn_missing and TR.missing_locale:
        console.print(TR.t("errors.missing_locale", lang=lang, locales_dir=TR.locales_dir))
    return TR


def t(key: str, **kwargs: object) -> str:
    return TR.t(key, **kwargs)


def _extract_cli_flag(argv: list[str], flag: str) -> str | None:
    for idx, arg in enumerate(argv):
        if arg == flag and idx + 1 < len(argv):
            return argv[idx + 1]
        if arg.startswith(f"{flag}="):
            return arg.split("=", 1)[1]
    return None


def detect_initial_language(argv: list[str]) -> str:
    lang_arg = _extract_cli_flag(argv, "--lang")
    if lang_arg:
        return lang_arg

    config_raw = _extract_cli_flag(argv, "--config")
    config_path = Path(config_raw) if config_raw else Path("config.yml")
    if config_path.exists():
        try:
            raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            return "en"
        if isinstance(raw, dict) and isinstance(raw.get("language"), str):
            return raw["language"]

    return "en"


AUDIT_FILE_PATTERNS = (
    "users_ids.txt",
    "packages_*.txt",
    "running_services.txt",
)

CRITICAL_PACKAGE_TOKENS = (
    "systemui",
    "webview",
    "launcher",
    "telephony",
    "permissioncontroller",
    "keychain",
    "biometrics",
    "com.google.android.gms",
    "com.google.android.gsf",
    "com.android.settings",
)


# ============================================================================
# 1. Pydantic Models (Config, Audit Report, Rollback)
# ============================================================================


class AgentConfig(BaseModel):
    command: list[str] = Field(..., min_length=1)
    input_mode: Literal["stdin", "file", "arg"] = "stdin"
    output_mode: Literal["stdout", "file"] = "stdout"
    stdout_envelope_key: str | None = None
    timeout_seconds: int = Field(default=300, ge=10, le=3600)
    env: dict[str, str] = Field(default_factory=dict)


class WrapperConfig(BaseModel):
    language: str = "en"
    active_agent: str
    agents: dict[str, AgentConfig]

    @model_validator(mode="after")
    def check_active_exists(self) -> WrapperConfig:
        if self.active_agent not in self.agents:
            available = ", ".join(self.agents)
            raise ValueError(
                f"Active agent '{self.active_agent}' not found in config.yml (available: {available})"
            )
        return self


class _PackageFindingBase(BaseModel):
    package: str = Field(..., pattern=r"^[a-zA-Z0-9_]+(\.[a-zA-Z0-9_]+)+$")
    profile: str = Field(..., pattern=r"^u\d+$")
    reason: str = Field(..., min_length=5)


class PackageFinding(_PackageFindingBase):
    risk: Literal["low", "medium", "high", "NEEDS VERIFICATION"]


class SafePackageFinding(_PackageFindingBase):
    risk: Literal["low"] = "low"


def _collect_packages_by_profile(audit_dir: Path) -> dict[str, set[str]]:
    packages_by_profile: dict[str, set[str]] = {}
    for path in audit_dir.glob("packages_*.txt"):
        match = re.match(r"^packages_(u\d+)_", path.name)
        if not match:
            continue
        pkgs = packages_by_profile.setdefault(match.group(1), set())
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("package:"):
                pkgs.add(line.removeprefix("package:").strip())

    services_file = audit_dir / "running_services.txt"
    if services_file.exists():
        svc_re = re.compile(r"^(u\d+)\s+([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+)/")
        client_re = re.compile(r"\bc:([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+)\b")
        for line in services_file.read_text(encoding="utf-8").splitlines():
            m = svc_re.match(line.strip())
            if not m:
                continue
            pkgs = packages_by_profile.setdefault(m.group(1), set())
            pkgs.add(m.group(2))
            pkgs.update(client_re.findall(line))

    return packages_by_profile


def _collect_known_profiles(audit_dir: Path) -> set[str]:
    users_file = audit_dir / "users_ids.txt"
    if not users_file.exists():
        return set()
    return {f"u{token}" for token in re.findall(r"\b\d+\b", users_file.read_text(encoding="utf-8"))}


def _check_profiles_exist(
    all_items: Sequence[_PackageFindingBase], known_profiles: set[str]
) -> None:
    if not known_profiles:
        return
    bad_profiles = [i.profile for i in all_items if i.profile not in known_profiles]
    if bad_profiles:
        raise ValueError(
            f"Unknown profile IDs {sorted(set(bad_profiles))} (found in dump: {sorted(known_profiles)})"
        )


def _validate_findings_against_dump(
    all_items: Sequence[_PackageFindingBase],
    safe_items: Sequence[SafePackageFinding],
    packages_by_profile: dict[str, set[str]],
    known_profiles: set[str],
) -> None:
    _check_profiles_exist(all_items, known_profiles)

    missing_pkgs = [
        f"{i.profile}:{i.package}"
        for i in all_items
        if i.package not in packages_by_profile.get(i.profile, set())
    ]
    if missing_pkgs:
        raise ValueError(
            f"Hallucinated, misspelled, or wrong-profile packages not found in dump: {missing_pkgs}"
        )

    bad_risk = [i.package for i in safe_items if i.risk != "low"]
    if bad_risk:
        raise ValueError(f"safe_to_disable must only contain risk='low': {bad_risk}")


class AuditReport(BaseModel):
    safe_to_disable: list[SafePackageFinding]
    move_to_shelter: list[PackageFinding]
    manual_review: list[PackageFinding]

    @model_validator(mode="after")
    def verify_against_dump(self, info: ValidationInfo) -> AuditReport:
        audit_dir: Path | None = (info.context or {}).get("audit_dir")
        if audit_dir is None:
            return self

        _validate_findings_against_dump(
            [*self.safe_to_disable, *self.move_to_shelter, *self.manual_review],
            self.safe_to_disable,
            _collect_packages_by_profile(audit_dir),
            _collect_known_profiles(audit_dir),
        )
        return self


class RollbackEntry(BaseModel):
    package: str
    profile: str


class RollbackRecord(BaseModel):
    created_at: str
    device_serial: str
    entries: list[RollbackEntry]


# ============================================================================
# 2. ADB Helpers (Step 1 & Step 2)
# ============================================================================


def find_adb() -> str:
    adb = shutil.which("adb")
    if not adb:
        console.print(t("errors.adb_not_found"))
        sys.exit(1)
    return adb


def run_adb(adb: str, args: list[str], serial: str | None = None, check: bool = True) -> str:
    cmd = [adb]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)

    proc = subprocess.run(
        cmd,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"ADB error ({' '.join(args)}): {proc.stderr.strip() or proc.stdout.strip()}"
        )
    return proc.stdout


def list_adb_devices(adb: str) -> list[tuple[str, str]]:
    out = run_adb(adb, ["devices"], check=True)
    devices: list[tuple[str, str]] = []
    for line in out.splitlines()[1:]:
        parts = line.strip().split()
        if len(parts) >= 2:
            devices.append((parts[0], parts[1]))
    return devices


def _choose_ready_device(ready: list[str], status: object) -> str:
    if len(ready) == 1:
        serial = ready[0]
        console.print(t("step1.connected", serial=serial))
        return serial
    if hasattr(status, "stop"):
        status.stop()  # type: ignore[attr-defined]
    chosen = questionary.select(t("step1.select_device"), choices=ready).ask()
    if not chosen:
        sys.exit(1)
    return chosen


def _filtered_adb_devices(adb: str, preferred_serial: str | None) -> list[tuple[str, str]]:
    devices = list_adb_devices(adb)
    if preferred_serial:
        return [d for d in devices if d[0] == preferred_serial]
    return devices


def wait_for_adb_device(adb: str, preferred_serial: str | None = None) -> str:
    console.print(Panel.fit(t("step1.panel")))

    announced_state: str | None = None
    with console.status(t("step1.waiting"), spinner="dots") as status:
        while True:
            devices = _filtered_adb_devices(adb, preferred_serial)
            ready = [serial for serial, state in devices if state == "device"]
            if ready:
                return _choose_ready_device(ready, status)

            unauthorized = any(state == "unauthorized" for _, state in devices)
            next_state = "unauthorized" if unauthorized else "empty"
            if announced_state != next_state:
                status.update(t("step1.unauthorized" if unauthorized else "step1.no_device"))
                announced_state = next_state

            time.sleep(1.5)


def _dump_profile_packages(adb: str, serial: str, uid: str, out_dir: Path) -> int:
    total_for_uid = 0
    for flag, suffix in (
        ("-e", "enabled"),
        ("-3", "3rdparty"),
        ("-d", "disabled"),
        ("-u", "all_uninstalled"),
    ):
        raw = run_adb(adb, ["shell", "pm", "list", "packages", flag, "--user", uid], serial=serial)
        lines = sorted(line.strip() for line in raw.replace("\r", "").splitlines() if line.strip())
        total_for_uid += len(lines)
        (out_dir / f"packages_u{uid}_{suffix}.txt").write_text(
            "\n".join(lines) + ("\n" if lines else ""), encoding="utf-8"
        )
    return total_for_uid


def dump_android_state(adb: str, serial: str, out_dir: Path) -> Path:
    console.print(Panel.fit(t("step2.panel", out_dir=out_dir)))
    out_dir.mkdir(parents=True, exist_ok=True)

    users_raw = run_adb(adb, ["shell", "pm", "list", "users"], serial=serial)
    user_ids = sorted(set(re.findall(r"UserInfo\{(\d+):", users_raw)), key=int) or ["0"]
    (out_dir / "users_ids.txt").write_text(" ".join(user_ids) + "\n", encoding="utf-8")

    empty_profiles = [
        f"u{uid}" for uid in user_ids if _dump_profile_packages(adb, serial, uid, out_dir) == 0
    ]

    services_raw = run_adb(adb, ["shell", "dumpsys", "activity", "services"], serial=serial)
    service_pattern = re.compile(r"ServiceRecord\{[^}]*\s(u\d+\s+[^}]+)\}")
    services = sorted({m.strip() for m in service_pattern.findall(services_raw.replace("\r", ""))})
    (out_dir / "running_services.txt").write_text(
        "\n".join(services) + ("\n" if services else ""), encoding="utf-8"
    )

    if empty_profiles:
        console.print(t("step2.empty_profiles_warning", profiles=", ".join(empty_profiles)))

    console.print(
        t("step2.done", profiles=", ".join(f"u{u}" for u in user_ids), services=len(services))
    )
    return out_dir


# ============================================================================
# 3. Agent Wrapper & Pydantic Validation (Step 3 & Step 4)
# ============================================================================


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


def build_prompt(base_prompt: Path, audit_dir: Path, feedback_error: str | None = None) -> str:
    schema = json.dumps(AuditReport.model_json_schema(), indent=2)
    bundle = load_audit_bundle(audit_dir)

    prompt = (
        f"{base_prompt.read_text(encoding='utf-8').strip()}\n\n"
        "### Execution Constraints\n"
        "- All audit files are provided inline below inside <file> tags.\n"
        "- Do NOT invoke any shell, ADB, or external tools, and do NOT modify any files.\n"
        f"- Write all 'reason' field values in {TR.language_name}.\n"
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
                obj, _ = decoder.raw_decode(text[idx:])
                if isinstance(obj, dict):
                    return json.dumps(obj)
            except json.JSONDecodeError:
                continue

    raise ValueError("No valid JSON object found in agent output.")


def _build_agent_command(
    binary: str,
    agent: AgentConfig,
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


def run_agent_once(agent: AgentConfig, prompt: str, audit_dir: Path) -> AuditReport:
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


def run_agent_with_retry(
    agent_name: str,
    agent_cfg: AgentConfig,
    base_prompt: Path,
    audit_dir: Path,
    retries: int,
) -> AuditReport:
    console.print(Panel.fit(t("step34.panel", agent=agent_name)))

    last_error: str | None = None
    for attempt in range(1, retries + 2):
        prompt = build_prompt(base_prompt, audit_dir, feedback_error=last_error)
        with console.status(
            t("step34.running", agent=agent_name, attempt=attempt, total=retries + 1),
            spinner="dots",
        ):
            try:
                report = run_agent_once(agent_cfg, prompt, audit_dir)
                console.print(t("step34.validated"))
                return report
            except (ValidationError, ValueError, json.JSONDecodeError) as exc:
                last_error = str(exc)
                console.print(t("step34.validation_error", attempt=attempt, error=last_error[:300]))
                if attempt > retries:
                    raise

    raise RuntimeError(t("errors.failed_report"))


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


# ============================================================================
# 4. Interactive Review, Execution & Rollback (Step 5 & Step 6)
# ============================================================================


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


def is_potentially_critical(package: str) -> bool:
    low = package.lower()
    return any(tok in low for tok in CRITICAL_PACKAGE_TOKENS)


def select_packages_to_disable(report: AuditReport) -> list[SafePackageFinding]:
    console.print(Panel.fit(t("step5.panel")))
    print_report_tables(report)

    if not report.safe_to_disable:
        console.print(t("step5.no_safe"))
        return []

    choices = []
    for item in report.safe_to_disable:
        warn = t("step5.critical_warning") if is_potentially_critical(item.package) else ""
        choices.append(
            questionary.Choice(
                title=f"[{item.profile}] {item.package} — {item.reason}{warn}",
                value=item,
                checked=not bool(warn),
            )
        )

    selected: list[SafePackageFinding] | None = questionary.checkbox(
        t("step5.select_prompt"),
        choices=choices,
    ).ask()

    return selected or []


def execute_disable(
    adb: str | None,
    serial: str | None,
    items: Sequence[SafePackageFinding],
    out_dir: Path,
    dry_run: bool,
) -> None:
    console.print(Panel.fit(t("step6.panel")))

    if not items:
        console.print(t("step6.none_selected"))
        return

    if dry_run:
        console.print(t("step6.dry_run"))
        for item in items:
            uid = item.profile.removeprefix("u")
            console.print(f"  adb shell pm disable-user --user {uid} {item.package}")
        return

    if not questionary.confirm(
        t("step6.confirm_disable", count=len(items)),
        default=False,
    ).ask():
        console.print(t("step6.cancelled"))
        return

    adb_bin = adb or find_adb()
    active_serial = wait_for_adb_device(adb_bin, preferred_serial=serial)
    disabled: list[RollbackEntry] = []

    for item in items:
        uid = item.profile.removeprefix("u")
        try:
            out = run_adb(
                adb_bin,
                ["shell", "pm", "disable-user", "--user", uid, item.package],
                serial=active_serial,
            )
            console.print(
                t("step6.ok", profile=item.profile, package=item.package, output=out.strip())
            )
            disabled.append(RollbackEntry(package=item.package, profile=item.profile))
        except RuntimeError as exc:
            console.print(t("step6.error", profile=item.profile, package=item.package, error=exc))

    if disabled:
        ts = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        rollback_path = out_dir / f"rollback_{ts}.json"
        record = RollbackRecord(
            created_at=datetime.now(UTC).isoformat(),
            device_serial=active_serial,
            entries=disabled,
        )
        rollback_path.write_text(record.model_dump_json(indent=2), encoding="utf-8")
        console.print(t("step6.rollback_saved", path=rollback_path))

        if questionary.confirm(t("step6.confirm_reboot"), default=False).ask():
            run_adb(adb_bin, ["reboot"], serial=active_serial)
            console.print(t("step6.reboot_sent"))


def run_rollback(rollback_path: Path | None, dry_run: bool) -> None:
    if rollback_path is None:
        candidates = sorted(
            Path().rglob("rollback_*.json"), key=lambda p: p.stat().st_mtime, reverse=True
        )
        if not candidates:
            console.print(t("errors.no_rollback_file"))
            sys.exit(1)
        rollback_path = candidates[0]

    record = RollbackRecord.model_validate_json(rollback_path.read_text(encoding="utf-8"))
    console.print(
        Panel.fit(
            t(
                "rollback.panel",
                path=rollback_path,
                date=record.created_at,
                count=len(record.entries),
            )
        )
    )

    if dry_run:
        for entry in record.entries:
            uid = entry.profile.removeprefix("u")
            console.print(f"  adb shell pm enable --user {uid} {entry.package}")
        return

    if not questionary.confirm(
        t("rollback.confirm", count=len(record.entries)),
        default=True,
    ).ask():
        console.print(t("rollback.cancelled"))
        return

    adb = find_adb()
    serial = wait_for_adb_device(adb)
    for entry in record.entries:
        uid = entry.profile.removeprefix("u")
        try:
            out = run_adb(
                adb, ["shell", "pm", "enable", "--user", uid, entry.package], serial=serial
            )
            console.print(
                t(
                    "rollback.restored",
                    profile=entry.profile,
                    package=entry.package,
                    output=out.strip(),
                )
            )
        except RuntimeError as exc:
            console.print(
                t("rollback.error", profile=entry.profile, package=entry.package, error=exc)
            )


# ============================================================================
# 5. CLI Entrypoint
# ============================================================================


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=t("cli.description"))
    parser.add_argument("--lang", type=str, default=None, help=t("cli.lang_help"))
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help=t("cli.audit_help"))
    p_audit.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_audit.add_argument(
        "--config", type=Path, default=Path("config.yml"), help=t("cli.config_help")
    )
    p_audit.add_argument(
        "--prompt", type=Path, default=Path("prompt.md"), help=t("cli.prompt_help")
    )
    p_audit.add_argument("--agent", type=str, default=None, help=t("cli.agent_help"))
    p_audit.add_argument("--skip-dump", type=Path, default=None, help=t("cli.skip_dump_help"))
    p_audit.add_argument("--retries", type=int, default=1, help=t("cli.retries_help"))
    p_audit.add_argument("--dry-run", action="store_true", help=t("cli.dry_run_audit_help"))

    p_rb = sub.add_parser("rollback", help=t("cli.rollback_help"))
    p_rb.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_rb.add_argument("file", type=Path, nargs="?", default=None, help=t("cli.rollback_file_help"))
    p_rb.add_argument("--dry-run", action="store_true", help=t("cli.dry_run_rollback_help"))

    return parser.parse_args()


def main() -> None:
    set_language(detect_initial_language(sys.argv[1:]), warn_missing=False)
    args = parse_args()

    if args.command == "rollback":
        if args.lang:
            set_language(args.lang)
        run_rollback(args.file, dry_run=args.dry_run)
        return

    cfg = WrapperConfig.model_validate(yaml.safe_load(args.config.read_text(encoding="utf-8")))
    set_language(args.lang or cfg.language)

    agent_name = args.agent or cfg.active_agent
    if agent_name not in cfg.agents:
        console.print(t("errors.unknown_agent", agent=agent_name, available=", ".join(cfg.agents)))
        sys.exit(1)

    adb: str | None = None
    serial: str | None = None

    if args.skip_dump:
        audit_dir = args.skip_dump
        console.print(t("step2.skipped", audit_dir=audit_dir))
    else:
        adb = find_adb()
        serial = wait_for_adb_device(adb)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        audit_dir = Path("audits") / f"audit_{ts}"
        dump_android_state(adb, serial, audit_dir)

    report = run_agent_with_retry(
        agent_name=agent_name,
        agent_cfg=cfg.agents[agent_name],
        base_prompt=args.prompt,
        audit_dir=audit_dir,
        retries=args.retries,
    )

    json_out = audit_dir / "audit_result.json"
    md_out = audit_dir / "audit_result.md"
    json_out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    md_out.write_text(render_markdown(report), encoding="utf-8")
    console.print(t("step34.report_saved", json_out=json_out, md_out=md_out))

    selected = select_packages_to_disable(report)
    execute_disable(adb, serial, selected, audit_dir, dry_run=args.dry_run)


if __name__ == "__main__":
    main()
