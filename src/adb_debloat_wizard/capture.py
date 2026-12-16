"""Immutable audit capture and sanitized provider bundle builder."""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from adb_debloat_wizard.i18n import t
from adb_debloat_wizard.models import (
    DumpMetadata,
    ProfilePackageInventory,
    parse_known_profiles_text,
    parse_package_list_text,
    parse_services_by_profile_text,
)

AUDIT_CATEGORIES: tuple[tuple[str, str], ...] = (
    ("users", "users_ids.txt"),
    ("packages", "packages_*.txt"),
    ("services", "running_services.txt"),
    ("device_admins", "device_admins.txt"),
    ("special_access", "special_access.txt"),
    ("privacy_settings", "privacy_settings.txt"),
)

_STANDARD_PACKAGE_RE = re.compile(
    r"^packages_(u\d+)_(enabled|disabled|3rdparty|all_uninstalled)\.txt$"
)
_CUSTOM_PACKAGE_RE = re.compile(r"^packages_(u\d+)_")


@dataclass(frozen=True, slots=True)
class BundlePreview:
    categories: tuple[str, ...]
    files: tuple[str, ...]
    excluded_categories: tuple[str, ...]
    redacted_fields: tuple[str, ...]
    total_bytes: int


@dataclass(frozen=True, slots=True)
class FrozenAuditBundle:
    """Immutable sanitized audit bundle shared verbatim between preview and all transmission attempts."""

    preview: BundlePreview
    rendered_bundle: str
    redacted_values: frozenset[str]


def _redact_line(line: str, targets: set[str], redacted_values: set[str]) -> str:
    if "=" not in line:
        return line
    key_part, val_part = line.split("=", 1)
    key = key_part.strip()
    short_key = key.split(".")[-1]
    if key not in targets and short_key not in targets:
        return line
    val = val_part.strip()
    if val and val not in ("null", "none", "<unreadable>", "[REDACTED]"):
        redacted_values.add(val)
    return f"{key_part}=[REDACTED]"


def redact_bundle_content(content: str, redact_fields: Collection[str]) -> tuple[str, set[str]]:
    """Redact matching key=value fields and return sanitized text plus redacted raw values."""
    targets = {field.strip() for field in redact_fields if field.strip()}
    if not targets:
        return content, set()
    redacted_values: set[str] = set()
    lines = [_redact_line(line, targets, redacted_values) for line in content.splitlines()]
    return "\n".join(lines), redacted_values


def _collect_frozen_sections(
    raw_sections: Mapping[str, tuple[tuple[str, str], ...]],
    excluded: set[str],
    redact_fields: Collection[str],
) -> tuple[list[tuple[str, str]], set[str], list[str]]:
    sections: list[tuple[str, str]] = []
    redacted_values: set[str] = set()
    active_categories: list[str] = []

    for category, _pattern in AUDIT_CATEGORIES:
        if category in excluded:
            continue
        entries = raw_sections.get(category, ())
        if entries:
            active_categories.append(category)
        for filename, raw in entries:
            sanitized, vals = redact_bundle_content(raw, redact_fields)
            redacted_values.update(vals)
            sections.append((filename, sanitized))
    return sections, redacted_values, active_categories


def _clean_sorted_tokens(values: Collection[str]) -> tuple[str, ...]:
    return tuple(sorted({v for v in values if v.strip()}))


@dataclass(frozen=True, slots=True)
class AuditCapture:
    """Immutable in-memory snapshot of an audit dump directory read once from disk."""

    audit_dir: Path
    known_profiles: frozenset[str]
    inventories: Mapping[str, ProfilePackageInventory]
    packages_by_profile: Mapping[str, frozenset[str]]
    dump_meta: DumpMetadata | None
    profile_file_presence: Mapping[str, frozenset[str]]
    raw_sections: Mapping[str, tuple[tuple[str, str], ...]]

    def freeze_bundle(
        self,
        exclude_categories: Collection[str] = (),
        redact_fields: Collection[str] = (),
    ) -> FrozenAuditBundle:
        """Derive a sanitized immutable provider bundle from the captured sections."""
        excluded = {cat.strip() for cat in exclude_categories if cat.strip()}
        sections, redacted_values, active_categories = _collect_frozen_sections(
            self.raw_sections, excluded, redact_fields
        )
        if not sections:
            raise FileNotFoundError(t("errors.no_audit_files", audit_dir=self.audit_dir))

        rendered = "\n\n".join(
            f'<file name="{filename}">\n{content}\n</file>' for filename, content in sections
        )
        preview = BundlePreview(
            categories=tuple(active_categories),
            files=tuple(filename for filename, _ in sections),
            excluded_categories=_clean_sorted_tokens(exclude_categories),
            redacted_fields=_clean_sorted_tokens(redact_fields),
            total_bytes=len(rendered.encode("utf-8")),
        )
        return FrozenAuditBundle(
            preview=preview,
            rendered_bundle=rendered,
            redacted_values=frozenset(redacted_values),
        )


def _read_optional_text(path: Path) -> str | None:
    if not path.is_file():
        return None
    return path.read_text(encoding="utf-8")


def _read_package_dump_files(
    audit_dir: Path,
) -> tuple[
    list[tuple[str, str]],
    dict[str, dict[str, set[str]]],
    dict[str, set[str]],
    set[str],
    dict[str, set[str]],
]:
    pkg_sections: list[tuple[str, str]] = []
    raw_sets: dict[str, dict[str, set[str]]] = {}
    presence: dict[str, set[str]] = {}
    has_enabled: set[str] = set()
    custom_pkgs: dict[str, set[str]] = {}

    for path in sorted(audit_dir.glob("packages_*.txt")):
        text = path.read_text(encoding="utf-8")
        pkg_sections.append((path.name, text.strip()))
        std_match = _STANDARD_PACKAGE_RE.match(path.name)
        if std_match:
            profile, kind = std_match.group(1), std_match.group(2)
            profile_map = raw_sets.setdefault(
                profile,
                {"enabled": set(), "disabled": set(), "3rdparty": set(), "all_uninstalled": set()},
            )
            profile_map[kind].update(parse_package_list_text(text))
            presence.setdefault(profile, set()).add(kind)
            if kind == "enabled":
                has_enabled.add(profile)
            continue
        custom_match = _CUSTOM_PACKAGE_RE.match(path.name)
        if custom_match:
            custom_pkgs.setdefault(custom_match.group(1), set()).update(
                parse_package_list_text(text)
            )
    return pkg_sections, raw_sets, presence, has_enabled, custom_pkgs


def _read_optional_dump_meta(audit_dir: Path) -> DumpMetadata | None:
    meta_path = audit_dir / "dump_meta.json"
    if not meta_path.is_file():
        return None
    return DumpMetadata.model_validate_json(meta_path.read_text(encoding="utf-8"))


def _read_extra_sections(
    audit_dir: Path, raw_sections: dict[str, tuple[tuple[str, str], ...]]
) -> None:
    for category, filename in (
        ("device_admins", "device_admins.txt"),
        ("special_access", "special_access.txt"),
        ("privacy_settings", "privacy_settings.txt"),
    ):
        text = _read_optional_text(audit_dir / filename)
        if text is not None:
            raw_sections[category] = ((filename, text.strip()),)


def _build_inventories(
    raw_sets: dict[str, dict[str, set[str]]],
    services: dict[str, set[str]],
    has_enabled: set[str],
) -> dict[str, ProfilePackageInventory]:
    inventories: dict[str, ProfilePackageInventory] = {}
    for profile in sorted(set(raw_sets) | set(services)):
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


def _build_packages_by_profile(
    inventories: dict[str, ProfilePackageInventory],
    custom_pkgs: dict[str, set[str]],
) -> dict[str, frozenset[str]]:
    packages_by_profile: dict[str, frozenset[str]] = {
        profile: frozenset(inv.all_known_packages() | custom_pkgs.get(profile, set()))
        for profile, inv in inventories.items()
    }
    for profile, pkgs in custom_pkgs.items():
        packages_by_profile.setdefault(profile, frozenset(pkgs))
    return packages_by_profile


def load_audit_capture(audit_dir: Path) -> AuditCapture:
    """Read an audit dump directory once into an immutable AuditCapture."""
    raw_sections: dict[str, tuple[tuple[str, str], ...]] = {}

    users_text = _read_optional_text(audit_dir / "users_ids.txt")
    known_profiles = (
        frozenset(parse_known_profiles_text(users_text)) if users_text is not None else frozenset()
    )
    if users_text is not None:
        raw_sections["users"] = (("users_ids.txt", users_text.strip()),)

    pkg_sections, raw_sets, presence, has_enabled, custom_pkgs = _read_package_dump_files(audit_dir)
    if pkg_sections:
        raw_sections["packages"] = tuple(pkg_sections)

    services_text = _read_optional_text(audit_dir / "running_services.txt")
    services = parse_services_by_profile_text(services_text) if services_text is not None else {}
    if services_text is not None:
        raw_sections["services"] = (("running_services.txt", services_text.strip()),)

    _read_extra_sections(audit_dir, raw_sections)

    inventories = _build_inventories(raw_sets, services, has_enabled)
    packages_by_profile = _build_packages_by_profile(inventories, custom_pkgs)
    frozen_presence = {profile: frozenset(kinds) for profile, kinds in presence.items()}

    return AuditCapture(
        audit_dir=audit_dir,
        known_profiles=known_profiles,
        inventories=MappingProxyType(inventories),
        packages_by_profile=MappingProxyType(packages_by_profile),
        dump_meta=_read_optional_dump_meta(audit_dir),
        profile_file_presence=MappingProxyType(frozen_presence),
        raw_sections=MappingProxyType(raw_sections),
    )
