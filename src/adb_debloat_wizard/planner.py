"""Deterministic eligibility checks, conflict planning, and imported dump write guards."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from pydantic import ValidationError

from adb_debloat_wizard.adb import (
    DeviceTargetError,
    compute_live_profile_fingerprint,
    require_adb_device,
)
from adb_debloat_wizard.models import (
    AuditReport,
    DumpMetadata,
    PackageFinding,
    PackageFindingBase,
    ProfilePackageInventory,
    SafePackageFinding,
    find_duplicate_or_conflicting_findings,
    load_profile_inventories,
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


def is_potentially_critical(package: str) -> bool:
    low = package.lower()
    return any(tok in low for tok in CRITICAL_PACKAGE_TOKENS)


def dump_package_state(
    inventories: dict[str, ProfilePackageInventory],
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


def _state_skip_reason(state: str) -> str:
    return {
        "disabled": "already_disabled",
        "uninstalled": "already_uninstalled",
        "absent": "absent_in_profile",
    }.get(state, "unknown_state")


def build_action_plan(report: AuditReport, audit_dir: Path) -> ActionPlan:
    """Apply deterministic eligibility and conflict checks independently of the AI model."""
    inventories = load_profile_inventories(audit_dir)
    conflicts = find_duplicate_or_conflicting_findings(report)
    conflict_keys = _conflicting_pairs(report)

    eligible_disable: list[SafePackageFinding] = []
    skipped_ineligible: list[tuple[SafePackageFinding, str]] = []
    for item in report.safe_to_disable:
        if (item.profile, item.package) in conflict_keys:
            skipped_ineligible.append((item, "conflict"))
            continue
        if is_potentially_critical(item.package):
            skipped_ineligible.append((item, "critical_package"))
            continue
        state = dump_package_state(inventories, item.profile, item.package)
        if state != "enabled":
            skipped_ineligible.append((item, _state_skip_reason(state)))
            continue
        eligible_disable.append(item)

    eligible_restrict: list[PackageFinding] = []
    skipped_restrict: list[tuple[PackageFinding, str]] = []
    for item in report.move_to_shelter:
        if (item.profile, item.package) in conflict_keys:
            skipped_restrict.append((item, "conflict"))
            continue
        state = dump_package_state(inventories, item.profile, item.package)
        if state != "enabled":
            skipped_restrict.append((item, _state_skip_reason(state)))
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


def _fingerprints_match_live(adb: str, meta: DumpMetadata) -> bool:
    if not meta.package_fingerprints:
        return False
    for profile, expected_fp in meta.package_fingerprints.items():
        uid = profile.removeprefix("u")
        live_fp = compute_live_profile_fingerprint(adb, meta.device_serial, uid)
        if live_fp is None or live_fp != expected_fp:
            return False
    return True


def verify_imported_dump_for_writes(
    audit_dir: Path,
    adb: str | None,
    allow_writes: bool,
    max_age_hours: float = 24.0,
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

    if adb is None:
        return WriteGuardResult(allowed=False, serial=meta.device_serial, reason="device_mismatch")

    try:
        require_adb_device(adb, meta.device_serial)
    except (DeviceTargetError, RuntimeError):
        return WriteGuardResult(allowed=False, serial=meta.device_serial, reason="device_mismatch")

    if not _is_metadata_fresh(meta, max_age_hours):
        return WriteGuardResult(allowed=False, serial=meta.device_serial, reason="stale_dump")

    if not _fingerprints_match_live(adb, meta):
        return WriteGuardResult(allowed=False, serial=meta.device_serial, reason="stale_dump")

    return WriteGuardResult(allowed=True, serial=meta.device_serial, reason=None)
