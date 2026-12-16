"""Local standalone DLP prompt sanitizer (`agent-dlp sanitize --stdin`) with fail-closed checks."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from adb_debloat_wizard.i18n import t
from adb_debloat_wizard.models import DlpConfig, DlpMode

DLP_SAFE_ENV_VARS: frozenset[str] = frozenset(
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
    }
)

REQUIRED_SCHEMA_TOKENS: tuple[str, ...] = (
    '"safe_to_disable"',
    '"move_to_shelter"',
    '"manual_review"',
    '"package"',
    '"profile"',
    '"reason"',
    '"risk"',
)

_FILE_BLOCK_RE = re.compile(r'<file name="([^"]+)">\n(.*?)\n</file>', flags=re.DOTALL)
_PKG_LINE_RE = re.compile(r"^package:([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+)$", flags=re.MULTILINE)
_PKG_FILE_PROFILE_RE = re.compile(r"^packages_(u\d+)_")
_SVC_PROFILE_RE = re.compile(r"^(u\d+)\s+", flags=re.MULTILINE)
_REDACT_MARKER_RE = re.compile(r"\[REDACTED(?::[A-Z0-9_]+)?\]")


class DlpError(RuntimeError):
    """Fail-closed DLP sanitization or contract-verification error without raw diagnostic leaks."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class DlpPreviewSummary:
    mode: DlpMode
    executable: str
    policy_file: str | None
    sanitized_prompt_bytes: int
    redaction_count: int
    retained_packages: int


@dataclass(frozen=True, slots=True)
class SanitizedPromptResult:
    prompt: str
    preview: DlpPreviewSummary


def _sanitized_search_path(raw_path: str) -> str:
    entries = [
        entry.strip()
        for entry in raw_path.split(os.pathsep)
        if entry.strip() and entry.strip() != "." and Path(entry.strip()).is_absolute()
    ]
    return os.pathsep.join(entries)


def _resolve_explicit_executable(cleaned: str) -> str:
    candidate = Path(cleaned)
    if not candidate.is_absolute():
        raise DlpError(
            "untrusted_executable",
            t("errors.dlp_untrusted_executable", executable=cleaned),
        )
    if not candidate.is_file():
        raise DlpError(
            "missing_executable",
            t("errors.dlp_missing_executable", executable=cleaned),
        )
    return str(candidate)


def resolve_dlp_executable(executable: str, *, path_env: str | None = None) -> str:
    """Resolve a trusted absolute or PATH-based DLP executable without relative CWD lookups."""
    cleaned = executable.strip()
    if not cleaned:
        raise DlpError(
            "untrusted_executable",
            t("errors.dlp_untrusted_executable", executable=executable),
        )

    if "/" in cleaned or "\\" in cleaned or Path(cleaned).drive:
        return _resolve_explicit_executable(cleaned)

    raw_path = os.environ.get("PATH", "") if path_env is None else path_env
    search_path = _sanitized_search_path(raw_path)
    resolved = shutil.which(cleaned, path=search_path) if search_path else None
    if not resolved or not Path(resolved).is_file():
        raise DlpError(
            "missing_executable",
            t("errors.dlp_missing_executable", executable=cleaned),
        )
    return resolved


def resolve_dlp_policy_file(policy_file: str | None) -> Path | None:
    """Validate optional DLP policy file path when provided."""
    if policy_file is None:
        return None
    cleaned = policy_file.strip()
    if not cleaned:
        raise DlpError("missing_policy", t("errors.dlp_missing_policy", path=policy_file))
    path = Path(cleaned)
    if not path.is_file():
        raise DlpError("missing_policy", t("errors.dlp_missing_policy", path=cleaned))
    return path


def build_dlp_env(parent_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Build a minimal environment for the local DLP subprocess without credentials or proxies."""
    source = os.environ if parent_env is None else parent_env
    env = {k: v for k, v in source.items() if k in DLP_SAFE_ENV_VARS}
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _decode_dlp_output(stdout: bytes, *, max_output_bytes: int) -> str:
    if not stdout:
        raise DlpError("empty_output", t("errors.dlp_empty_output"))
    if len(stdout) > max_output_bytes:
        raise DlpError("output_too_large", t("errors.dlp_output_too_large", limit=max_output_bytes))
    try:
        decoded = stdout.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise DlpError("invalid_utf8", t("errors.dlp_invalid_utf8")) from exc
    if not decoded.strip():
        raise DlpError("empty_output", t("errors.dlp_empty_output"))
    return decoded


def _run_dlp_subprocess(
    cmd: list[str],
    payload: bytes,
    *,
    timeout: int,
    max_output_bytes: int,
    env: dict[str, str],
) -> str:
    with tempfile.TemporaryDirectory(prefix="andro_dlp_", ignore_cleanup_errors=True) as tmp:
        tmp_path = Path(tmp)
        try:
            proc = subprocess.run(
                cmd,
                input=payload,
                capture_output=True,
                text=False,
                timeout=timeout,
                env=env,
                cwd=tmp_path,
                shell=False,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise DlpError("timeout", t("errors.dlp_timeout", timeout=timeout)) from exc
        except OSError as exc:
            raise DlpError("exec_failed", t("errors.dlp_exec_failed")) from exc

    if proc.returncode != 0:
        raise DlpError("nonzero_exit", t("errors.dlp_nonzero_exit", code=proc.returncode))
    return _decode_dlp_output(proc.stdout, max_output_bytes=max_output_bytes)


def extract_expected_bundle_contract(
    bundle_text: str,
) -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """Extract retained filenames, package names, and profile tokens from the pre-DLP bundle."""
    files: set[str] = set()
    packages: set[str] = set()
    profiles: set[str] = set()

    for name, body in _FILE_BLOCK_RE.findall(bundle_text):
        files.add(name)
        if name.startswith("packages_"):
            packages.update(_PKG_LINE_RE.findall(body))
            match = _PKG_FILE_PROFILE_RE.match(name)
            if match:
                profiles.add(match.group(1))
        elif name == "users_ids.txt":
            profiles.update(f"u{tok}" for tok in re.findall(r"\b\d+\b", body))
        elif name == "running_services.txt":
            profiles.update(_SVC_PROFILE_RE.findall(body))

    return frozenset(files), frozenset(packages), frozenset(profiles)


def _count_missing_substrings(haystack: str, needles: frozenset[str] | tuple[str, ...]) -> int:
    return sum(1 for needle in needles if needle not in haystack)


def verify_sanitized_prompt_contract(sanitized_prompt: str, bundle_text: str) -> int:
    """Verify JSON Schema tokens and retained bundle identifiers survive DLP masking."""
    files, packages, profiles = extract_expected_bundle_contract(bundle_text)
    missing_schema = _count_missing_substrings(sanitized_prompt, REQUIRED_SCHEMA_TOKENS)
    missing_files = _count_missing_substrings(
        sanitized_prompt, frozenset(f'<file name="{fname}">' for fname in files)
    )
    missing_packages = _count_missing_substrings(
        sanitized_prompt, frozenset(f"package:{pkg}" for pkg in packages)
    )
    retained_profiles = frozenset(prof for prof in profiles if prof in bundle_text)
    missing_profiles = _count_missing_substrings(sanitized_prompt, retained_profiles)
    if missing_schema or missing_files or missing_packages or missing_profiles:
        raise DlpError(
            "contract_broken",
            t(
                "errors.dlp_contract_broken",
                missing_schema=missing_schema,
                missing_packages=missing_packages,
                missing_profiles=missing_profiles,
                missing_files=missing_files,
            ),
        )
    return len(packages)


def sanitize_prompt_with_dlp(
    prompt: str,
    cfg: DlpConfig,
    *,
    bundle_text: str,
) -> SanitizedPromptResult:
    """Filter a complete prompt through `agent-dlp sanitize --stdin` and verify contract survival."""
    exe = resolve_dlp_executable(cfg.executable)
    policy_path = resolve_dlp_policy_file(cfg.policy_file)
    cmd = [exe]
    if policy_path is not None:
        cmd.extend(["--dlp-policy-file", str(policy_path)])
    cmd.extend(["sanitize", "--stdin"])

    before_markers = len(_REDACT_MARKER_RE.findall(prompt))
    sanitized_prompt = _run_dlp_subprocess(
        cmd,
        prompt.encode("utf-8"),
        timeout=cfg.timeout_seconds,
        max_output_bytes=cfg.max_output_bytes,
        env=build_dlp_env(),
    )
    retained_packages = verify_sanitized_prompt_contract(sanitized_prompt, bundle_text)
    after_markers = len(_REDACT_MARKER_RE.findall(sanitized_prompt))

    preview = DlpPreviewSummary(
        mode=cfg.mode,
        executable=exe,
        policy_file=str(policy_path) if policy_path is not None else None,
        sanitized_prompt_bytes=len(sanitized_prompt.encode("utf-8")),
        redaction_count=max(0, after_markers - before_markers),
        retained_packages=retained_packages,
    )
    return SanitizedPromptResult(prompt=sanitized_prompt, preview=preview)
