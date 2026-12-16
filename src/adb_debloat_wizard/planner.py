"""Deterministic eligibility checks, conflict planning, and imported dump write guards."""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from pydantic import ValidationError

from adb_debloat_wizard.adb import (
    DeviceTargetError,
    compute_live_profile_fingerprint,
    compute_profile_package_fingerprint,
    require_adb_device,
)
from adb_debloat_wizard.models import (
    PROFILE_PATTERN,
    AuditReport,
    DumpMetadata,
    PackageFinding,
    PackageFindingBase,
    ProfilePackageInventory,
    SafePackageFinding,
    find_duplicate_or_conflicting_findings,
    load_known_profiles,
    load_profile_inventories,
)

if TYPE_CHECKING:
    from adb_debloat_wizard.capture import AuditCapture
from adb_debloat_wizard.policy import (
    CRITICAL_PACKAGE_TOKENS,
    check_package_policy_block,
    evaluate_package_eligibility,
    is_potentially_critical,
)

__all__ = [
    "CRITICAL_PACKAGE_TOKENS",
    "ActionPlan",
    "WriteGuardResult",
    "build_action_plan",
    "check_package_policy_block",
    "compute_local_profile_fingerprint",
    "dump_package_state",
    "is_potentially_critical",
    "verify_imported_dump_for_writes",
]


def dump_package_state(
    inventories: Mapping[str, ProfilePackageInventory],
    profile: str,
    package: str,
) -> Literal["enabled", "disabled", "uninstalled", "absent", "unknown"]:
    """Determine a package's recorded per-profile state without merging lists."""
    inv = inventories.get(profile)
    if inv is None:
        return "unknown"
    if package in inv.enabled:
        return "enabled"
    if package in inv.disabled:
        return "disabled"
    if package in inv.all_uninstalled:
        return "uninstalled"
    if not inv.has_enabled_file and package in inv.third_party:
        return "enabled"
    if inv.has_enabled_file:
        return "absent"
    return "unknown"


@dataclass(frozen=True, slots=True)
class ActionPlan:
    eligible_disable: list[SafePackageFinding]
    skipped_ineligible: list[tuple[SafePackageFinding, str]]
    conflicts: list[str]
    eligible_restrict: list[PackageFinding]
    skipped_restrict: list[tuple[PackageFinding, str]]


def _conflicting_pairs(report: AuditReport) -> set[tuple[str, str]]:
    counts: dict[tuple[str, str], int] = {}
    items: Sequence[PackageFindingBase] = (
        *report.safe_to_disable,
        *report.move_to_shelter,
        *report.manual_review,
    )
    for item in items:
        key = (item.profile, item.package)
        counts[key] = counts.get(key, 0) + 1
    return {key for key, count in counts.items() if count > 1}


def _eligibility_skip_reason(
    item: PackageFindingBase,
    conflict_keys: set[tuple[str, str]],
    inventories: Mapping[str, ProfilePackageInventory],
) -> str | None:
    decision = evaluate_package_eligibility(
        package=item.package,
        is_conflict=(item.profile, item.package) in conflict_keys,
        package_state=dump_package_state(inventories, item.profile, item.package),
    )
    return decision.reason


def build_action_plan(
    report: AuditReport,
    audit_dir: Path,
    *,
    capture: AuditCapture | None = None,
) -> ActionPlan:
    """Apply deterministic eligibility and conflict checks independently of the AI model."""
    inventories = (
        capture.inventories if capture is not None else load_profile_inventories(audit_dir)
    )
    conflicts = find_duplicate_or_conflicting_findings(report)
    conflict_keys = _conflicting_pairs(report)

    eligible_disable: list[SafePackageFinding] = []
    skipped_ineligible: list[tuple[SafePackageFinding, str]] = []
    for item in report.safe_to_disable:
        reason = _eligibility_skip_reason(item, conflict_keys, inventories)
        if reason is not None:
            skipped_ineligible.append((item, reason))
            continue
        eligible_disable.append(item)

    eligible_restrict: list[PackageFinding] = []
    skipped_restrict: list[tuple[PackageFinding, str]] = []
    for item in report.move_to_shelter:
        reason = _eligibility_skip_reason(item, conflict_keys, inventories)
        if reason is not None:
            skipped_restrict.append((item, reason))
            continue
        eligible_restrict.append(item)

    return ActionPlan(
        eligible_disable=eligible_disable,
        skipped_ineligible=skipped_ineligible,
        conflicts=conflicts,
        eligible_restrict=eligible_restrict,
        skipped_restrict=skipped_restrict,
    )


@dataclass(frozen=True, slots=True)
class WriteGuardResult:
    allowed: bool
    serial: str | None
    reason: str | None


def _is_metadata_fresh(meta: DumpMetadata, max_age_hours: float) -> bool:
    try:
        created_at = datetime.fromisoformat(meta.created_at)
    except ValueError:
        return False
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=UTC)
    age = datetime.now(UTC) - created_at
    return timedelta(minutes=-5) <= age <= timedelta(hours=max_age_hours)


def compute_local_profile_fingerprint(audit_dir: Path, profile: str) -> str | None:
    """Recompute a profile's canonical package fingerprint from local dump files."""
    if not re.fullmatch(PROFILE_PATTERN, profile):
        return None
    buckets: dict[str, list[str]] = {}
    for suffix in ("enabled", "disabled", "all_uninstalled"):
        path = audit_dir / f"packages_{profile}_{suffix}.txt"
        if not path.is_file():
            return None
        try:
            raw = path.read_text(encoding="utf-8")
        except OSError:
            return None
        buckets[suffix] = sorted(
            line.strip() for line in raw.replace("\r", "").splitlines() if line.strip()
        )
    return compute_profile_package_fingerprint(
        buckets["enabled"], buckets["disabled"], buckets["all_uninstalled"]
    )


def _captured_profiles(audit_dir: Path) -> set[str]:
    return load_known_profiles(audit_dir) | set(load_profile_inventories(audit_dir))


def _verify_single_profile_fingerprint(
    audit_dir: Path,
    adb: str,
    serial: str,
    profile: str,
    expected_fp: str,
) -> str | None:
    local_fp = compute_local_profile_fingerprint(audit_dir, profile)
    if local_fp is None:
        return "missing_profile_files"
    if local_fp != expected_fp:
        return "local_dump_modified"
    live_fp = compute_live_profile_fingerprint(adb, serial, profile.removeprefix("u"))
    if live_fp is None or live_fp != expected_fp:
        return "stale_dump"
    return None


def _verify_profile_fingerprints(
    audit_dir: Path,
    adb: str,
    meta: DumpMetadata,
    required_profiles: Collection[str] | None,
) -> str | None:
    if not meta.package_fingerprints:
        return "unverified_profiles"
    if any(not re.fullmatch(PROFILE_PATTERN, prof) for prof in meta.package_fingerprints):
        return "unverified_profiles"

    expected_profiles = _captured_profiles(audit_dir) | set(required_profiles or ())
    if not expected_profiles or not expected_profiles.issubset(meta.package_fingerprints):
        return "unverified_profiles"

    for profile in sorted(meta.package_fingerprints):
        err = _verify_single_profile_fingerprint(
            audit_dir, adb, meta.device_serial, profile, meta.package_fingerprints[profile]
        )
        if err is not None:
            return err
    return None


def verify_imported_dump_for_writes(
    audit_dir: Path,
    adb: str | None,
    allow_writes: bool,
    max_age_hours: float = 24.0,
    required_profiles: Collection[str] | None = None,
    *,
    expected_meta: DumpMetadata | None = None,
) -> WriteGuardResult:
    """Ensure imported dumps stay read-only unless target identity and freshness match live device."""
    if not allow_writes:
        return WriteGuardResult(allowed=False, serial=None, reason="imported_readonly")

    meta_path = audit_dir / "dump_meta.json"
    if not meta_path.is_file():
        return WriteGuardResult(allowed=False, serial=None, reason="missing_metadata")
    try:
        meta = DumpMetadata.model_validate_json(meta_path.read_text(encoding="utf-8"))
    except (OSError, ValidationError):
        return WriteGuardResult(allowed=False, serial=None, reason="missing_metadata")

    if expected_meta is not None and meta != expected_meta:
        return WriteGuardResult(allowed=False, serial=None, reason="metadata_changed")
    if adb is None:
        return WriteGuardResult(allowed=False, serial=meta.device_serial, reason="device_mismatch")

    try:
        require_adb_device(adb, meta.device_serial)
    except (DeviceTargetError, RuntimeError):
        return WriteGuardResult(allowed=False, serial=meta.device_serial, reason="device_mismatch")

    if not _is_metadata_fresh(meta, max_age_hours):
        return WriteGuardResult(allowed=False, serial=meta.device_serial, reason="stale_dump")

    fp_error = _verify_profile_fingerprints(audit_dir, adb, meta, required_profiles)
    if fp_error is not None:
        return WriteGuardResult(allowed=False, serial=meta.device_serial, reason=fp_error)

    return WriteGuardResult(allowed=True, serial=meta.device_serial, reason=None)
