"""Pydantic v2 models, anti-hallucination verification, and strict rollback schemas."""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal, Self
from uuid import uuid4

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    ValidationInfo,
    field_validator,
    model_validator,
)

PACKAGE_PATTERN = r"^[a-zA-Z0-9_]+(\.[a-zA-Z0-9_]+)+$"
PROFILE_PATTERN = r"^u\d+$"
APPOP_NAME_PATTERN = r"^[A-Z0-9_:]+$"
SETTING_KEY_PATTERN = r"^[a-zA-Z0-9_.-]+$"

type AppOpMode = Literal["allow", "ignore", "deny", "default", "foreground"]
type StandbyBucket = Literal[
    "exempted",
    "active",
    "working_set",
    "frequent",
    "rare",
    "restricted",
]
type SettingNamespace = Literal["global", "secure", "system"]
type EntryStatus = Literal["pending", "completed", "failed", "uncertain", "rolled_back", "conflict"]
type PackageEnabledOverride = Literal["default", "enabled", "unknown"]
type DlpMode = Literal["off", "sanitize-required", "proxy-required"]
type DlpProxyExpectedMode = Literal["dlp-only", "combined"]


class CliAgentConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["cli"] = "cli"
    command: list[str] = Field(..., min_length=1)
    input_mode: Literal["stdin", "file", "arg"] = "stdin"
    output_mode: Literal["stdout", "file"] = "stdout"
    stdout_envelope_key: str | None = None
    timeout_seconds: int = Field(default=300, ge=10, le=3600)
    env: dict[str, str] = Field(default_factory=dict)
    pass_env: list[str] = Field(default_factory=list)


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


class HistoryConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    include_reasons: bool = False


class DlpConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: DlpMode = "off"
    executable: str = Field(default="agent-dlp", min_length=1)
    policy_file: str | None = None
    timeout_seconds: int = Field(default=30, ge=5, le=300)
    max_output_bytes: int = Field(default=5_000_000, ge=65_536, le=50_000_000)
    proxy_url: str = Field(default="http://127.0.0.1:8080", min_length=1)
    ca_bundle: str | None = None
    proxy_expected_mode: DlpProxyExpectedMode = "dlp-only"
    proxy_local_sanitize: bool = True


class WrapperConfig(BaseModel):
    language: str = "en"
    active_agent: str
    agents: dict[str, AgentConfig]
    history: HistoryConfig = Field(default_factory=HistoryConfig)
    dlp: DlpConfig = Field(default_factory=DlpConfig)

    @model_validator(mode="after")
    def check_active_exists(self) -> WrapperConfig:
        if self.active_agent not in self.agents:
            available = ", ".join(self.agents)
            raise ValueError(
                f"Active agent '{self.active_agent}' not found in config.yml (available: {available})"
            )
        return self


class PackageFindingBase(BaseModel):
    package: str = Field(..., pattern=PACKAGE_PATTERN)
    profile: str = Field(..., pattern=PROFILE_PATTERN)
    reason: str = Field(..., min_length=5)


class PackageFinding(PackageFindingBase):
    risk: Literal["low", "medium", "high", "NEEDS VERIFICATION"]


class SafePackageFinding(PackageFindingBase):
    risk: Literal["low"] = "low"


@dataclass(frozen=True, slots=True)
class ProfilePackageInventory:
    """Per-profile package sets kept separate so disabled/uninstalled apps are not merged."""

    enabled: frozenset[str]
    disabled: frozenset[str]
    third_party: frozenset[str]
    all_uninstalled: frozenset[str]
    running_services: frozenset[str]
    has_enabled_file: bool

    def all_known_packages(self) -> set[str]:
        return set(
            self.enabled
            | self.disabled
            | self.third_party
            | self.all_uninstalled
            | self.running_services
        )


def parse_package_list_text(raw: str) -> set[str]:
    """Parse `pm list packages` text into package names."""
    pkgs: set[str] = set()
    for line in raw.splitlines():
        if line.startswith("package:"):
            pkg = line.removeprefix("package:").strip()
            if pkg:
                pkgs.add(pkg)
    return pkgs


def _read_package_list_file(path: Path) -> set[str]:
    return parse_package_list_text(path.read_text(encoding="utf-8"))


def parse_services_by_profile_text(raw: str) -> dict[str, set[str]]:
    """Parse running_services.txt content into per-profile package sets."""
    by_profile: dict[str, set[str]] = {}
    svc_re = re.compile(r"^(u\d+)\s+([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+)/")
    client_re = re.compile(r"\bc:([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+)\b")
    for line in raw.splitlines():
        m = svc_re.match(line.strip())
        if not m:
            continue
        pkgs = by_profile.setdefault(m.group(1), set())
        pkgs.add(m.group(2))
        pkgs.update(client_re.findall(line))
    return by_profile


def _read_services_by_profile(audit_dir: Path) -> dict[str, set[str]]:
    services_file = audit_dir / "running_services.txt"
    if not services_file.exists():
        return {}
    return parse_services_by_profile_text(services_file.read_text(encoding="utf-8"))


def parse_known_profiles_text(raw: str) -> set[str]:
    """Parse users_ids.txt content into normalized profile labels (e.g. 'u0')."""
    return {f"u{token}" for token in re.findall(r"\b\d+\b", raw)}


def load_profile_inventories(audit_dir: Path) -> dict[str, ProfilePackageInventory]:
    """Load per-profile dump files into separate state sets without merging them."""
    raw_sets: dict[str, dict[str, set[str]]] = {}
    has_enabled: set[str] = set()

    for path in sorted(audit_dir.glob("packages_*.txt")):
        match = re.match(
            r"^packages_(u\d+)_(enabled|disabled|3rdparty|all_uninstalled)\.txt$", path.name
        )
        if not match:
            continue
        profile, kind = match.group(1), match.group(2)
        profile_map = raw_sets.setdefault(
            profile,
            {"enabled": set(), "disabled": set(), "3rdparty": set(), "all_uninstalled": set()},
        )
        profile_map[kind].update(_read_package_list_file(path))
        if kind == "enabled":
            has_enabled.add(profile)

    services = _read_services_by_profile(audit_dir)
    all_profiles = set(raw_sets) | set(services)
    inventories: dict[str, ProfilePackageInventory] = {}
    for profile in sorted(all_profiles):
        entry = raw_sets.get(profile, {})
        inventories[profile] = ProfilePackageInventory(
            enabled=frozenset(entry.get("enabled", set())),
            disabled=frozenset(entry.get("disabled", set())),
            third_party=frozenset(entry.get("3rdparty", set())),
            all_uninstalled=frozenset(entry.get("all_uninstalled", set())),
            running_services=frozenset(services.get(profile, set())),
            has_enabled_file=profile in has_enabled,
        )
    return inventories


def _collect_packages_by_profile(audit_dir: Path) -> dict[str, set[str]]:
    inventories = load_profile_inventories(audit_dir)
    packages_by_profile: dict[str, set[str]] = {
        profile: inv.all_known_packages() for profile, inv in inventories.items()
    }
    # Preserve fallback for any custom packages_u<id>_*.txt suffix outside standard 4.
    for path in audit_dir.glob("packages_*.txt"):
        match = re.match(r"^packages_(u\d+)_", path.name)
        if match:
            packages_by_profile.setdefault(match.group(1), set()).update(
                _read_package_list_file(path)
            )
    return packages_by_profile


def load_known_profiles(audit_dir: Path) -> set[str]:
    """Return normalized profile labels (e.g. 'u0', 'u10') from users_ids.txt."""
    users_file = audit_dir / "users_ids.txt"
    if not users_file.exists():
        return set()
    return parse_known_profiles_text(users_file.read_text(encoding="utf-8"))


def _collect_known_profiles(audit_dir: Path) -> set[str]:
    return load_known_profiles(audit_dir)


def _check_profiles_exist(
    all_items: Sequence[PackageFindingBase], known_profiles: Collection[str]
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
    packages_by_profile: Mapping[str, Collection[str]],
    known_profiles: Collection[str],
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


def find_duplicate_or_conflicting_findings(report: AuditReport) -> list[str]:
    """Return sorted 'profile:package' keys that appear more than once across/within sections."""
    seen: dict[tuple[str, str], list[str]] = {}
    sections: tuple[tuple[str, Sequence[PackageFindingBase]], ...] = (
        ("safe_to_disable", report.safe_to_disable),
        ("move_to_shelter", report.move_to_shelter),
        ("manual_review", report.manual_review),
    )
    for section_name, items in sections:
        for item in items:
            seen.setdefault((item.profile, item.package), []).append(section_name)

    return sorted(
        f"{profile}:{package} ({', '.join(locs)})"
        for (profile, package), locs in seen.items()
        if len(locs) > 1
    )


class AuditReport(BaseModel):
    safe_to_disable: list[SafePackageFinding]
    move_to_shelter: list[PackageFinding]
    manual_review: list[PackageFinding]

    @model_validator(mode="after")
    def check_no_duplicates_or_conflicts(self) -> AuditReport:
        conflicts = find_duplicate_or_conflicting_findings(self)
        if conflicts:
            raise ValueError(
                f"Duplicate or conflicting classifications for (profile, package): {conflicts}"
            )
        return self

    @model_validator(mode="after")
    def verify_against_dump(self, info: ValidationInfo) -> AuditReport:
        context = info.context or {}
        capture = context.get("audit_capture")
        if capture is not None:
            _validate_findings_against_dump(
                [*self.safe_to_disable, *self.move_to_shelter, *self.manual_review],
                self.safe_to_disable,
                capture.packages_by_profile,
                capture.known_profiles,
            )
            return self

        audit_dir: Path | None = context.get("audit_dir")
        if audit_dir is None:
            return self

        _validate_findings_against_dump(
            [*self.safe_to_disable, *self.move_to_shelter, *self.manual_review],
            self.safe_to_disable,
            _collect_packages_by_profile(audit_dir),
            _collect_known_profiles(audit_dir),
        )
        return self


class DumpMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    device_serial: str = Field(..., min_length=1)
    created_at: str = Field(..., min_length=1)
    package_fingerprints: dict[str, str] = Field(default_factory=dict)
    profile_coverage: dict[str, Literal["complete", "partial", "unknown"]] = Field(
        default_factory=dict
    )
    android_version: str | None = None
    build_fingerprint: str | None = None
    package_versions: dict[str, dict[str, int]] = Field(default_factory=dict)

    @field_validator("device_serial")
    @classmethod
    def check_serial_non_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("device_serial must not be blank")
        return value


class RestoreCheckpoint(BaseModel):
    """Per-step progress checkpoint persisted before and after each restore write."""

    model_config = ConfigDict(extra="forbid")

    total_steps: int = Field(..., ge=1)
    completed_steps: int = Field(default=0, ge=0)
    in_progress_step: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def validate_bounds(self) -> RestoreCheckpoint:
        if self.completed_steps > self.total_steps:
            raise ValueError("completed_steps cannot exceed total_steps")
        if self.in_progress_step is not None and (
            self.in_progress_step >= self.total_steps
            or self.in_progress_step != self.completed_steps
        ):
            raise ValueError(
                "in_progress_step must equal completed_steps and be less than total_steps"
            )
        return self


class _RollbackEntryBase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entry_id: str = Field(default_factory=lambda: uuid4().hex[:12], min_length=1)
    status: EntryStatus = "completed"
    error: str | None = None
    restore_checkpoint: RestoreCheckpoint | None = None

    @model_validator(mode="after")
    def validate_restore_checkpoint(self) -> Self:
        if self.restore_checkpoint is not None and self.status in (
            "pending",
            "failed",
            "rolled_back",
        ):
            raise ValueError(
                "restore_checkpoint is only valid for active, uncertain, or conflicting entries"
            )
        return self


class DisableUserRollbackEntry(_RollbackEntryBase):
    action: Literal["disable_user"] = "disable_user"
    package: str = Field(..., pattern=PACKAGE_PATTERN)
    profile: str = Field(..., pattern=PROFILE_PATTERN)
    previous_state: Literal["enabled"] = "enabled"
    previous_enabled_override: PackageEnabledOverride = "unknown"
    intended_state: Literal["disabled"] = "disabled"


class UninstallUserRollbackEntry(_RollbackEntryBase):
    action: Literal["uninstall_user"] = "uninstall_user"
    package: str = Field(..., pattern=PACKAGE_PATTERN)
    profile: str = Field(..., pattern=PROFILE_PATTERN)
    previous_state: Literal["enabled", "disabled"] = "enabled"
    previous_enabled_override: PackageEnabledOverride = "unknown"
    intended_state: Literal["uninstalled"] = "uninstalled"


class AppOpsRollbackEntry(_RollbackEntryBase):
    action: Literal["appops_set"] = "appops_set"
    package: str = Field(..., pattern=PACKAGE_PATTERN)
    profile: str = Field(..., pattern=PROFILE_PATTERN)
    op: str = Field(..., pattern=APPOP_NAME_PATTERN)
    previous_mode: AppOpMode
    intended_mode: AppOpMode = "ignore"


class StandbyBucketRollbackEntry(_RollbackEntryBase):
    action: Literal["standby_bucket"] = "standby_bucket"
    package: str = Field(..., pattern=PACKAGE_PATTERN)
    profile: str = Field(..., pattern=PROFILE_PATTERN)
    previous_bucket: StandbyBucket
    intended_bucket: StandbyBucket = "restricted"


def _validate_previous_setting_fields(entry: SettingRollbackEntry) -> None:
    if entry.previous_present and entry.previous_value is None:
        raise ValueError("previous_value must be provided when previous_present is True")
    if not entry.previous_present and entry.previous_value is not None:
        raise ValueError("previous_value must be None when previous_present is False")


def _validate_intended_setting_fields(entry: SettingRollbackEntry) -> None:
    if entry.intended_value_unavailable and entry.intended_value is not None:
        raise ValueError("intended_value must be None when intended_value_unavailable is True")
    if entry.intended_value_unavailable and entry.status == "pending":
        raise ValueError("pending setting entries must provide intended_value")
    if (
        entry.status in ("pending", "uncertain")
        and entry.intended_value is None
        and not entry.intended_value_unavailable
    ):
        raise ValueError("intended_value is required for pending or uncertain setting entries")


class SettingRollbackEntry(_RollbackEntryBase):
    action: Literal["setting_put"] = "setting_put"
    namespace: SettingNamespace
    key: str = Field(..., pattern=SETTING_KEY_PATTERN)
    previous_present: bool
    previous_value: str | None = None
    intended_value: str | None = None
    intended_value_unavailable: bool = False
    group_id: str | None = None

    @model_validator(mode="after")
    def validate_setting_state(self) -> SettingRollbackEntry:
        _validate_previous_setting_fields(self)
        _validate_intended_setting_fields(self)
        return self


type RollbackEntry = Annotated[
    DisableUserRollbackEntry
    | UninstallUserRollbackEntry
    | AppOpsRollbackEntry
    | StandbyBucketRollbackEntry
    | SettingRollbackEntry,
    Field(discriminator="action"),
]


RECOVERY_SCHEMA_VERSION: Literal[2] = 2


class RollbackRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[2] = RECOVERY_SCHEMA_VERSION
    transaction_id: str = Field(default_factory=lambda: uuid4().hex[:12], min_length=1)
    created_at: str = Field(..., min_length=1)
    device_serial: str = Field(..., min_length=1)
    entries: list[RollbackEntry]
    _loaded_file_digest: str | None = PrivateAttr(default=None)

    @field_validator("device_serial")
    @classmethod
    def check_device_serial_non_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("device_serial must not be blank")
        return value
