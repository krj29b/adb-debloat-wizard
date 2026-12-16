"""Immutable audit snapshot domain models and dump-to-snapshot conversion."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Literal
from uuid import uuid4

from adb_debloat_wizard import __version__
from adb_debloat_wizard.agent import resolve_prompt_path
from adb_debloat_wizard.models import (
    AuditReport,
    DumpMetadata,
    PackageFinding,
    ProfilePackageInventory,
    SafePackageFinding,
    load_known_profiles,
    load_profile_inventories,
)

if TYPE_CHECKING:
    from adb_debloat_wizard.capture import AuditCapture

type ProfileCoverage = Literal["complete", "partial", "unknown"]
type PackageState = Literal["enabled", "disabled", "uninstalled", "unknown"]
type FindingCategory = Literal["safe_to_disable", "move_to_shelter", "manual_review"]
type AuditSource = Literal["live", "import"]

_PROFILE_LABEL_RE = re.compile(r"^u(\d+)$")
_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class IncompatibleFindingError(ValueError):
    """Raised when duplicate findings in the same category disagree on risk or reason."""


@dataclass(frozen=True, slots=True)
class PackageSnapshot:
    profile_id: int
    package: str
    state: PackageState
    enabled_override: str | None = None
    version_code: int | None = None
    version_name: str | None = None


@dataclass(frozen=True, slots=True)
class ProfileSnapshot:
    profile_id: int
    coverage: ProfileCoverage
    packages: tuple[PackageSnapshot, ...]


@dataclass(frozen=True, slots=True)
class FindingSnapshot:
    profile_id: int
    package: str
    category: FindingCategory
    risk: str
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class AuditSnapshot:
    audit_id: str
    captured_at: str
    recorded_at: str
    source: AuditSource
    import_digest: str | None
    wizard_version: str
    android_version: str | None
    build_fingerprint: str | None
    provider: str | None
    model: str | None
    prompt_template_hash: str | None
    profiles: tuple[ProfileSnapshot, ...]
    findings: tuple[FindingSnapshot, ...]


@dataclass(frozen=True, slots=True)
class StoredAuditSnapshot:
    device_id: str
    device_alias: str | None
    snapshot: AuditSnapshot


@dataclass(frozen=True, slots=True)
class DeviceSummary:
    device_id: str
    alias: str | None
    created_at: str
    audit_count: int
    first_audit_at: str | None
    last_audit_at: str | None


@dataclass(frozen=True, slots=True)
class AuditSummary:
    audit_id: str
    device_id: str
    device_alias: str | None
    captured_at: str
    recorded_at: str
    source: AuditSource
    wizard_version: str
    provider: str | None
    model: str | None
    profile_count: int
    package_count: int
    finding_count: int


def normalize_profile_id(label: str | int) -> int:
    """Normalize profile identifiers like 'u10' or 10 to non-negative integers."""
    if isinstance(label, bool):
        raise ValueError(f"Invalid profile identifier: {label!r}")
    if isinstance(label, int):
        if label < 0:
            raise ValueError(f"Profile ID must be non-negative: {label}")
        return label
    text = label.strip()
    match = _PROFILE_LABEL_RE.match(text)
    if match:
        return int(match.group(1))
    if text.isdigit():
        return int(text)
    raise ValueError(f"Invalid profile label: {label!r}")


def format_utc_timestamp(dt: datetime | None = None) -> str:
    """Format a UTC timestamp as fixed-width ISO-8601 ending in Z."""
    resolved = datetime.now(UTC) if dt is None else dt.astimezone(UTC)
    return resolved.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_iso_timestamp_strict(raw: str) -> str:
    """Parse an ISO-8601 timestamp requiring an explicit timezone offset."""
    text = raw.strip()
    if not text:
        raise ValueError("Timestamp must not be empty.")
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"Timestamp requires an explicit timezone: {raw!r}")
    return format_utc_timestamp(dt)


def parse_prune_cutoff(raw: str) -> str:
    """Parse a YYYY-MM-DD date or timezone-aware ISO-8601 timestamp for pruning."""
    text = raw.strip()
    if _DATE_ONLY_RE.match(text):
        dt = datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=UTC)
        return format_utc_timestamp(dt)
    return parse_iso_timestamp_strict(text)


def compute_prompt_template_hash(
    prompt_path: Path | None, *, template_text: str | None = None
) -> str:
    """Return the SHA-256 hex digest of the resolved audit prompt template."""
    content = (
        template_text
        if template_text is not None
        else resolve_prompt_path(prompt_path).read_text(encoding="utf-8")
    )
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def normalize_findings(
    raw_findings: Sequence[FindingSnapshot],
    *,
    include_reasons: bool = False,
) -> tuple[FindingSnapshot, ...]:
    """Collapse exact duplicates, preserve cross-category entries, and reject incompatible ones."""
    deduped: dict[tuple[int, str, FindingCategory], FindingSnapshot] = {}
    for item in raw_findings:
        cleaned_reason = item.reason if include_reasons else None
        candidate = FindingSnapshot(
            profile_id=item.profile_id,
            package=item.package,
            category=item.category,
            risk=item.risk,
            reason=cleaned_reason,
        )
        key = (candidate.profile_id, candidate.package, candidate.category)
        existing = deduped.get(key)
        if existing is None:
            deduped[key] = candidate
            continue
        if existing.risk != candidate.risk or existing.reason != candidate.reason:
            raise IncompatibleFindingError(
                f"Incompatible duplicate finding for u{candidate.profile_id}:{candidate.package} "
                f"in {candidate.category}: ({existing.risk!r}) vs ({candidate.risk!r})"
            )
    return tuple(deduped[k] for k in sorted(deduped, key=lambda key: (key[0], key[1], key[2])))


def _extract_report_findings(report: AuditReport) -> list[FindingSnapshot]:
    items: list[FindingSnapshot] = []
    sections: tuple[tuple[FindingCategory, Sequence[PackageFinding | SafePackageFinding]], ...] = (
        ("safe_to_disable", report.safe_to_disable),
        ("move_to_shelter", report.move_to_shelter),
        ("manual_review", report.manual_review),
    )
    for category, entries in sections:
        for entry in entries:
            items.append(
                FindingSnapshot(
                    profile_id=normalize_profile_id(entry.profile),
                    package=entry.package,
                    category=category,
                    risk=entry.risk,
                    reason=entry.reason,
                )
            )
    return items


def _load_dump_metadata(audit_dir: Path) -> DumpMetadata | None:
    meta_path = audit_dir / "dump_meta.json"
    if not meta_path.is_file():
        return None
    return DumpMetadata.model_validate_json(meta_path.read_text(encoding="utf-8"))


def _coverage_with_all_required(
    has_required_pkgs: bool,
    has_partial_signals: bool,
    recorded_quality: ProfileCoverage | None,
) -> ProfileCoverage:
    if has_required_pkgs and recorded_quality in (None, "complete"):
        return "complete"
    if has_partial_signals or (has_required_pkgs and recorded_quality == "partial"):
        return "partial"
    return "unknown"


def _inventory_signals(inventory: ProfilePackageInventory | None) -> tuple[bool, bool]:
    if inventory is None:
        return False, False
    has_required = bool(inventory.enabled or inventory.disabled or inventory.all_uninstalled)
    has_partial = bool(inventory.third_party or inventory.running_services)
    return has_required, has_partial


def _package_file_flags(
    audit_dir: Path,
    profile_label: str,
    file_presence: Collection[str] | None,
) -> tuple[bool, bool]:
    required = ("enabled", "disabled", "all_uninstalled")
    if file_presence is not None:
        return (
            all(suffix in file_presence for suffix in required),
            any(suffix in file_presence for suffix in (*required, "3rdparty")),
        )
    return (
        all((audit_dir / f"packages_{profile_label}_{suffix}.txt").exists() for suffix in required),
        any(
            (audit_dir / f"packages_{profile_label}_{suffix}.txt").exists()
            for suffix in (*required, "3rdparty")
        ),
    )


def _determine_profile_coverage(
    audit_dir: Path,
    profile_label: str,
    inventory: ProfilePackageInventory | None,
    dump_meta: DumpMetadata | None = None,
    file_presence: Collection[str] | None = None,
) -> ProfileCoverage:
    recorded_quality = dump_meta.profile_coverage.get(profile_label) if dump_meta else None
    has_all_required, has_any_pkg_file = _package_file_flags(
        audit_dir, profile_label, file_presence
    )
    has_required_pkgs, has_partial_signals = _inventory_signals(inventory)
    if has_all_required:
        return _coverage_with_all_required(has_required_pkgs, has_partial_signals, recorded_quality)

    if has_any_pkg_file:
        if recorded_quality == "unknown" and not (has_required_pkgs or has_partial_signals):
            return "unknown"
        return "partial"
    return "partial" if has_partial_signals else "unknown"


def _package_state_from_inventory(package: str, inventory: ProfilePackageInventory) -> PackageState:
    if package in inventory.enabled:
        return "enabled"
    if package in inventory.disabled:
        return "disabled"
    if package in inventory.all_uninstalled:
        return "uninstalled"
    return "unknown"


def _build_profile_packages(
    profile_id: int,
    inventory: ProfilePackageInventory | None,
    finding_packages: set[str],
    version_codes: dict[str, int] | None = None,
) -> tuple[PackageSnapshot, ...]:
    versions = version_codes or {}
    if inventory is None:
        return tuple(
            PackageSnapshot(
                profile_id=profile_id,
                package=pkg,
                state="unknown",
                version_code=versions.get(pkg),
            )
            for pkg in sorted(finding_packages)
        )
    all_pkgs = inventory.all_known_packages() | finding_packages
    return tuple(
        PackageSnapshot(
            profile_id=profile_id,
            package=pkg,
            state=_package_state_from_inventory(pkg, inventory),
            version_code=versions.get(pkg),
        )
        for pkg in sorted(all_pkgs)
    )


def _resolve_captured_at(
    audit_dir: Path,
    captured_at: str | None,
    source: AuditSource,
    dump_meta: DumpMetadata | None = None,
) -> str:
    if captured_at is not None:
        return parse_iso_timestamp_strict(captured_at)
    meta = dump_meta if dump_meta is not None else _load_dump_metadata(audit_dir)
    if meta is not None:
        return parse_iso_timestamp_strict(meta.created_at)
    if source == "import":
        raise ValueError(
            "Imported audit requires an explicit capture timestamp with timezone (dump_meta.json missing)."
        )
    return format_utc_timestamp()


def compute_import_digest(
    *,
    captured_at: str,
    profiles: Sequence[ProfileSnapshot],
    findings: Sequence[FindingSnapshot],
    android_version: str | None,
    build_fingerprint: str | None,
    provider: str | None,
    model: str | None,
    prompt_template_hash: str | None,
) -> str:
    """Compute a deterministic SHA-256 digest over canonical snapshot content for idempotent import."""
    payload = {
        "captured_at": captured_at,
        "android_version": android_version,
        "build_fingerprint": build_fingerprint,
        "provider": provider,
        "model": model,
        "prompt_template_hash": prompt_template_hash,
        "profiles": [
            {
                "profile_id": prof.profile_id,
                "coverage": prof.coverage,
                "packages": [
                    {
                        "package": pkg.package,
                        "state": pkg.state,
                        "enabled_override": pkg.enabled_override,
                        "version_code": pkg.version_code,
                        "version_name": pkg.version_name,
                    }
                    for pkg in sorted(prof.packages, key=lambda item: item.package)
                ],
            }
            for prof in sorted(profiles, key=lambda item: item.profile_id)
        ],
        "findings": [
            {
                "profile_id": item.profile_id,
                "package": item.package,
                "category": item.category,
                "risk": item.risk,
                "reason": item.reason,
            }
            for item in sorted(findings, key=lambda f: (f.profile_id, f.package, f.category))
        ],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _resolve_optional_str(explicit: str | None, fallback: str | None) -> str | None:
    return explicit if explicit is not None else fallback


def _build_profile_snapshots(
    audit_dir: Path,
    findings: tuple[FindingSnapshot, ...],
    dump_meta: DumpMetadata | None,
    capture: AuditCapture | None,
) -> tuple[ProfileSnapshot, ...]:
    inventories = (
        capture.inventories if capture is not None else load_profile_inventories(audit_dir)
    )
    known_labels = capture.known_profiles if capture is not None else load_known_profiles(audit_dir)
    findings_by_profile: dict[int, set[str]] = {}
    for item in findings:
        findings_by_profile.setdefault(item.profile_id, set()).add(item.package)

    profile_ids = (
        {normalize_profile_id(lbl) for lbl in inventories}
        | {normalize_profile_id(lbl) for lbl in known_labels}
        | set(findings_by_profile)
    )
    profiles: list[ProfileSnapshot] = []
    for pid in sorted(profile_ids):
        label = f"u{pid}"
        inventory = inventories.get(label)
        presence = (
            capture.profile_file_presence.get(label, frozenset()) if capture is not None else None
        )
        coverage = _determine_profile_coverage(
            audit_dir, label, inventory, dump_meta=dump_meta, file_presence=presence
        )
        version_codes = dump_meta.package_versions.get(label) if dump_meta is not None else None
        packages = _build_profile_packages(
            pid, inventory, findings_by_profile.get(pid, set()), version_codes=version_codes
        )
        profiles.append(ProfileSnapshot(profile_id=pid, coverage=coverage, packages=packages))
    return tuple(profiles)


def build_audit_snapshot(
    audit_dir: Path,
    report: AuditReport,
    *,
    audit_id: str | None = None,
    captured_at: str | None = None,
    recorded_at: str | None = None,
    source: AuditSource = "live",
    provider: str | None = None,
    model: str | None = None,
    prompt_template_hash: str | None = None,
    android_version: str | None = None,
    build_fingerprint: str | None = None,
    include_reasons: bool = False,
    extra_findings: Sequence[FindingSnapshot] = (),
    capture: AuditCapture | None = None,
) -> AuditSnapshot:
    """Build an immutable AuditSnapshot from a dump directory and validated AuditReport."""
    dump_meta = capture.dump_meta if capture is not None else _load_dump_metadata(audit_dir)
    resolved_android_version = _resolve_optional_str(
        android_version, dump_meta.android_version if dump_meta is not None else None
    )
    resolved_build_fingerprint = _resolve_optional_str(
        build_fingerprint, dump_meta.build_fingerprint if dump_meta is not None else None
    )
    resolved_captured = _resolve_captured_at(audit_dir, captured_at, source, dump_meta=dump_meta)
    resolved_recorded = (
        parse_iso_timestamp_strict(recorded_at)
        if recorded_at is not None
        else format_utc_timestamp()
    )
    raw_findings = [*_extract_report_findings(report), *extra_findings]
    findings = normalize_findings(raw_findings, include_reasons=include_reasons)
    profile_tuple = _build_profile_snapshots(audit_dir, findings, dump_meta, capture)
    digest = (
        compute_import_digest(
            captured_at=resolved_captured,
            profiles=profile_tuple,
            findings=findings,
            android_version=resolved_android_version,
            build_fingerprint=resolved_build_fingerprint,
            provider=provider,
            model=model,
            prompt_template_hash=prompt_template_hash,
        )
        if source == "import"
        else None
    )

    return AuditSnapshot(
        audit_id=audit_id or str(uuid4()),
        captured_at=resolved_captured,
        recorded_at=resolved_recorded,
        source=source,
        import_digest=digest,
        wizard_version=__version__,
        android_version=resolved_android_version,
        build_fingerprint=resolved_build_fingerprint,
        provider=provider,
        model=model,
        prompt_template_hash=prompt_template_hash,
        profiles=profile_tuple,
        findings=findings,
    )
