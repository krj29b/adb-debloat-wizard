"""Pydantic v2 models and anti-hallucination dump verification."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, model_validator


class CliAgentConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["cli"] = "cli"
    command: list[str] = Field(..., min_length=1)
    input_mode: Literal["stdin", "file", "arg"] = "stdin"
    output_mode: Literal["stdout", "file"] = "stdout"
    stdout_envelope_key: str | None = None
    timeout_seconds: int = Field(default=300, ge=10, le=3600)
    env: dict[str, str] = Field(default_factory=dict)


class ApiAgentConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["openai_compat", "anthropic", "gemini"]
    model: str = Field(..., min_length=1)
    base_url: str | None = None
    api_key_env: str | None = None
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    max_tokens: int = Field(default=8192, ge=256, le=200_000)
    timeout_seconds: int = Field(default=180, ge=10, le=3600)
    structured_output: bool = True
    extra_headers: dict[str, str] = Field(default_factory=dict)


type AgentConfig = CliAgentConfig | ApiAgentConfig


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


class PackageFindingBase(BaseModel):
    package: str = Field(..., pattern=r"^[a-zA-Z0-9_]+(\.[a-zA-Z0-9_]+)+$")
    profile: str = Field(..., pattern=r"^u\d+$")
    reason: str = Field(..., min_length=5)


class PackageFinding(PackageFindingBase):
    risk: Literal["low", "medium", "high", "NEEDS VERIFICATION"]


class SafePackageFinding(PackageFindingBase):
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
    all_items: Sequence[PackageFindingBase], known_profiles: set[str]
) -> None:
    if not known_profiles:
        return
    bad_profiles = [i.profile for i in all_items if i.profile not in known_profiles]
    if bad_profiles:
        raise ValueError(
            f"Unknown profile IDs {sorted(set(bad_profiles))} (found in dump: {sorted(known_profiles)})"
        )


def _validate_findings_against_dump(
    all_items: Sequence[PackageFindingBase],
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
    action: Literal[
        "disable_user",
        "uninstall_user",
        "appops_set",
        "standby_bucket",
        "setting_put",
    ] = "disable_user"
    package: str = ""
    profile: str = "u0"
    op: str | None = None
    namespace: Literal["global", "secure", "system"] | None = None
    key: str | None = None
    previous_value: str | None = None


class RollbackRecord(BaseModel):
    created_at: str
    device_serial: str
    entries: list[RollbackEntry]
