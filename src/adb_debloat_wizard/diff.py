"""Pure comparison of two stored audit snapshots without SQLite or ADB calls."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from adb_debloat_wizard.history import (
    FindingSnapshot,
    PackageSnapshot,
    PackageState,
    ProfileCoverage,
    ProfileSnapshot,
    StoredAuditSnapshot,
)


class DiffDeviceMismatchError(ValueError):
    """Raised when attempting to compare two audits from different devices."""


@dataclass(frozen=True, slots=True)
class ProfileChange:
    profile_id: int
    kind: Literal["added", "unavailable"]
    before_coverage: ProfileCoverage | None
    after_coverage: ProfileCoverage | None
    package_count: int


@dataclass(frozen=True, slots=True)
class PackageChange:
    profile_id: int
    package: str
    kind: Literal["added", "removed", "unknown_coverage"]
    before_state: PackageState | None
    after_state: PackageState | None


@dataclass(frozen=True, slots=True)
class StateChange:
    profile_id: int
    package: str
    before_state: PackageState
    after_state: PackageState


@dataclass(frozen=True, slots=True)
class VersionChange:
    profile_id: int
    package: str
    before_code: int
    after_code: int
    before_name: str | None
    after_name: str | None
    direction: Literal["upgrade", "downgrade"]


@dataclass(frozen=True, slots=True)
class RecommendationChange:
    profile_id: int
    package: str
    before_findings: tuple[tuple[str, str], ...]
    after_findings: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class SnapshotDiff:
    device_id: str
    device_alias: str | None
    before_audit_id: str
    after_audit_id: str
    before_captured_at: str
    after_captured_at: str
    before_provider: str | None
    before_model: str | None
    after_provider: str | None
    after_model: str | None
    profile_changes: tuple[ProfileChange, ...]
    package_changes: tuple[PackageChange, ...]
    state_changes: tuple[StateChange, ...]
    version_changes: tuple[VersionChange, ...]
    recommendation_changes: tuple[RecommendationChange, ...]

    @property
    def has_changes(self) -> bool:
        return bool(
            self.profile_changes
            or self.package_changes
            or self.state_changes
            or self.version_changes
            or self.recommendation_changes
        )


def _group_findings(
    findings: tuple[FindingSnapshot, ...],
) -> dict[tuple[int, str], tuple[tuple[str, str], ...]]:
    grouped: dict[tuple[int, str], list[tuple[str, str]]] = {}
    for item in findings:
        grouped.setdefault((item.profile_id, item.package), []).append((item.category, item.risk))
    return {key: tuple(sorted(items)) for key, items in grouped.items()}


def _compare_matched_package(
    profile_id: int,
    pkg_before: PackageSnapshot,
    pkg_after: PackageSnapshot,
    state_changes: list[StateChange],
    version_changes: list[VersionChange],
) -> None:
    if (
        pkg_before.state != "unknown"
        and pkg_after.state != "unknown"
        and pkg_before.state != pkg_after.state
    ):
        state_changes.append(
            StateChange(
                profile_id=profile_id,
                package=pkg_before.package,
                before_state=pkg_before.state,
                after_state=pkg_after.state,
            )
        )
    if (
        pkg_before.version_code is not None
        and pkg_after.version_code is not None
        and pkg_before.version_code != pkg_after.version_code
    ):
        direction: Literal["upgrade", "downgrade"] = (
            "upgrade" if pkg_after.version_code > pkg_before.version_code else "downgrade"
        )
        version_changes.append(
            VersionChange(
                profile_id=profile_id,
                package=pkg_before.package,
                before_code=pkg_before.version_code,
                after_code=pkg_after.version_code,
                before_name=pkg_before.version_name,
                after_name=pkg_after.version_name,
                direction=direction,
            )
        )


def _diff_missing_or_added_package(
    profile_id: int,
    pkg_name: str,
    b_pkg: PackageSnapshot | None,
    a_pkg: PackageSnapshot | None,
    both_complete: bool,
    uncertain_keys: set[tuple[int, str]],
) -> PackageChange:
    if b_pkg is None:
        assert a_pkg is not None
        kind: Literal["added", "unknown_coverage"] = (
            "added" if both_complete else "unknown_coverage"
        )
        if kind == "unknown_coverage":
            uncertain_keys.add((profile_id, pkg_name))
        return PackageChange(profile_id, pkg_name, kind, None, a_pkg.state)
    kind_removed: Literal["removed", "unknown_coverage"] = (
        "removed" if both_complete else "unknown_coverage"
    )
    if kind_removed == "unknown_coverage":
        uncertain_keys.add((profile_id, pkg_name))
    return PackageChange(profile_id, pkg_name, kind_removed, b_pkg.state, None)


def _compare_profile(
    prof_before: ProfileSnapshot,
    prof_after: ProfileSnapshot,
    package_changes: list[PackageChange],
    state_changes: list[StateChange],
    version_changes: list[VersionChange],
) -> set[tuple[int, str]]:
    both_complete = prof_before.coverage == "complete" and prof_after.coverage == "complete"
    before_pkgs = {pkg.package: pkg for pkg in prof_before.packages}
    after_pkgs = {pkg.package: pkg for pkg in prof_after.packages}
    uncertain_keys: set[tuple[int, str]] = set()

    for pkg_name in sorted(set(before_pkgs) | set(after_pkgs)):
        b_pkg = before_pkgs.get(pkg_name)
        a_pkg = after_pkgs.get(pkg_name)
        if b_pkg is not None and a_pkg is not None:
            _compare_matched_package(
                prof_before.profile_id, b_pkg, a_pkg, state_changes, version_changes
            )
            continue
        package_changes.append(
            _diff_missing_or_added_package(
                prof_before.profile_id, pkg_name, b_pkg, a_pkg, both_complete, uncertain_keys
            )
        )
    return uncertain_keys


def _compare_recommendations(
    shared_profiles: set[int],
    uncertain_keys: set[tuple[int, str]],
    before_findings: dict[tuple[int, str], tuple[tuple[str, str], ...]],
    after_findings: dict[tuple[int, str], tuple[tuple[str, str], ...]],
) -> tuple[RecommendationChange, ...]:
    changes: list[RecommendationChange] = []
    for key in sorted(set(before_findings) | set(after_findings)):
        if key[0] not in shared_profiles or key in uncertain_keys:
            continue
        b_val = before_findings.get(key, ())
        a_val = after_findings.get(key, ())
        if b_val != a_val:
            changes.append(
                RecommendationChange(
                    profile_id=key[0],
                    package=key[1],
                    before_findings=b_val,
                    after_findings=a_val,
                )
            )
    return tuple(changes)


def _compare_profiles_map(
    before_profiles: dict[int, ProfileSnapshot],
    after_profiles: dict[int, ProfileSnapshot],
) -> tuple[
    tuple[ProfileChange, ...],
    tuple[PackageChange, ...],
    tuple[StateChange, ...],
    tuple[VersionChange, ...],
    set[int],
    set[tuple[int, str]],
]:
    profile_changes: list[ProfileChange] = []
    package_changes: list[PackageChange] = []
    state_changes: list[StateChange] = []
    version_changes: list[VersionChange] = []
    uncertain_keys: set[tuple[int, str]] = set()
    shared_profiles: set[int] = set()

    for pid in sorted(set(before_profiles) | set(after_profiles)):
        b_prof = before_profiles.get(pid)
        a_prof = after_profiles.get(pid)
        if b_prof is None and a_prof is not None:
            profile_changes.append(
                ProfileChange(pid, "added", None, a_prof.coverage, len(a_prof.packages))
            )
        elif a_prof is None and b_prof is not None:
            profile_changes.append(
                ProfileChange(pid, "unavailable", b_prof.coverage, None, len(b_prof.packages))
            )
        elif b_prof is not None and a_prof is not None:
            shared_profiles.add(pid)
            uncertain_keys.update(
                _compare_profile(b_prof, a_prof, package_changes, state_changes, version_changes)
            )
    return (
        tuple(profile_changes),
        tuple(package_changes),
        tuple(state_changes),
        tuple(version_changes),
        shared_profiles,
        uncertain_keys,
    )


def diff_snapshots(before: StoredAuditSnapshot, after: StoredAuditSnapshot) -> SnapshotDiff:
    """Compare two snapshots belonging to the same device."""
    if before.device_id != after.device_id:
        raise DiffDeviceMismatchError(
            f"Cannot compare audits from different devices ({before.device_id} vs {after.device_id})."
        )

    before_profiles = {prof.profile_id: prof for prof in before.snapshot.profiles}
    after_profiles = {prof.profile_id: prof for prof in after.snapshot.profiles}
    (
        profile_changes,
        package_changes,
        state_changes,
        version_changes,
        shared_profiles,
        uncertain_keys,
    ) = _compare_profiles_map(before_profiles, after_profiles)

    rec_changes = _compare_recommendations(
        shared_profiles,
        uncertain_keys,
        _group_findings(before.snapshot.findings),
        _group_findings(after.snapshot.findings),
    )

    return SnapshotDiff(
        device_id=before.device_id,
        device_alias=after.device_alias or before.device_alias,
        before_audit_id=before.snapshot.audit_id,
        after_audit_id=after.snapshot.audit_id,
        before_captured_at=before.snapshot.captured_at,
        after_captured_at=after.snapshot.captured_at,
        before_provider=before.snapshot.provider,
        before_model=before.snapshot.model,
        after_provider=after.snapshot.provider,
        after_model=after.snapshot.model,
        profile_changes=profile_changes,
        package_changes=package_changes,
        state_changes=state_changes,
        version_changes=version_changes,
        recommendation_changes=rec_changes,
    )
