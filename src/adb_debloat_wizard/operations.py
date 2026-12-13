"""Prompt-free device operation workflows backed by RecoveryJournal."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, cast

from adb_debloat_wizard.adb import (
    ADB_TIMEOUT_PACKAGE,
    ADB_TIMEOUT_QUICK,
    APPOPS_RESTRICT_OPS,
    HardeningOption,
    is_system_package,
    read_appop_mode,
    read_package_enabled_override,
    read_package_state,
    read_setting_state,
    read_standby_bucket,
    require_adb_device,
    run_adb,
)
from adb_debloat_wizard.models import (
    AppOpsRollbackEntry,
    DisableUserRollbackEntry,
    PackageEnabledOverride,
    PackageFinding,
    RollbackEntry,
    SafePackageFinding,
    SettingNamespace,
    SettingRollbackEntry,
    StandbyBucketRollbackEntry,
    UninstallUserRollbackEntry,
)
from adb_debloat_wizard.recovery import RecoveryJournal


@dataclass(frozen=True, slots=True)
class DisableItemResult:
    item: SafePackageFinding
    status: Literal["disabled", "skipped_state", "failed", "uncertain"]
    detail: str = ""
    previous_enabled_override: PackageEnabledOverride = "unknown"
    entry: RollbackEntry | None = None


@dataclass(slots=True)
class DisableWorkflowResult:
    journal: RecoveryJournal
    results: list[DisableItemResult] = field(default_factory=list)
    failed_items: list[tuple[SafePackageFinding, PackageEnabledOverride]] = field(
        default_factory=list
    )

    @property
    def recovery_path(self) -> Path | None:
        return self.journal.path


@dataclass(frozen=True, slots=True)
class UninstallItemResult:
    item: SafePackageFinding
    status: Literal["uninstalled", "irreversible", "failed", "uncertain"]
    detail: str = ""
    previous_enabled_override: PackageEnabledOverride = "unknown"
    entry: RollbackEntry | None = None


@dataclass(slots=True)
class UninstallWorkflowResult:
    journal: RecoveryJournal
    results: list[UninstallItemResult] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class RestrictItemResult:
    item: PackageFinding
    action: str
    status: Literal["restricted", "skipped_state", "skipped_unknown", "failed", "uncertain"]
    detail: str = ""
    entry: RollbackEntry | None = None


@dataclass(slots=True)
class RestrictWorkflowResult:
    journal: RecoveryJournal
    entries: list[RollbackEntry] = field(default_factory=list)
    results: list[RestrictItemResult] = field(default_factory=list)

    @property
    def recovery_path(self) -> Path | None:
        return self.journal.path


@dataclass(frozen=True, slots=True)
class HardeningItemResult:
    namespace: SettingNamespace
    key: str
    value: str
    status: Literal["set", "skipped_unknown", "failed", "uncertain"]
    detail: str = ""
    entry: RollbackEntry | None = None


@dataclass(slots=True)
class HardeningWorkflowResult:
    journal: RecoveryJournal
    entries: list[RollbackEntry] = field(default_factory=list)
    results: list[HardeningItemResult] = field(default_factory=list)

    @property
    def recovery_path(self) -> Path | None:
        return self.journal.path


def _capture_enabled_override(
    adb: str, serial: str, uid: str, package: str
) -> PackageEnabledOverride:
    override_state = read_package_enabled_override(adb, serial, uid, package)
    if override_state.status == "value" and override_state.value in ("default", "enabled"):
        return cast(PackageEnabledOverride, override_state.value)
    return "unknown"


def _disable_single_item(
    adb: str,
    serial: str,
    item: SafePackageFinding,
    journal: RecoveryJournal,
) -> tuple[DisableItemResult, tuple[SafePackageFinding, PackageEnabledOverride] | None]:
    uid = item.profile.removeprefix("u")
    live_state = read_package_state(adb, serial, uid, item.package)
    if live_state.status != "value" or live_state.value != "enabled":
        return (
            DisableItemResult(
                item=item,
                status="skipped_state",
                detail=live_state.value or live_state.status,
            ),
            None,
        )

    override = _capture_enabled_override(adb, serial, uid, item.package)
    entry = journal.execute_entry(
        adb,
        DisableUserRollbackEntry(
            package=item.package,
            profile=item.profile,
            previous_enabled_override=override,
        ),
        ["shell", "pm", "disable-user", "--user", uid, item.package],
        timeout=ADB_TIMEOUT_PACKAGE,
    )
    if entry.status == "completed":
        return (
            DisableItemResult(
                item=item,
                status="disabled",
                detail="disabled",
                previous_enabled_override=override,
                entry=entry,
            ),
            None,
        )
    if entry.status == "failed":
        return (
            DisableItemResult(
                item=item,
                status="failed",
                detail=entry.error or entry.status,
                previous_enabled_override=override,
                entry=entry,
            ),
            (item, override),
        )
    return (
        DisableItemResult(
            item=item,
            status="uncertain",
            detail=entry.error or entry.status,
            previous_enabled_override=override,
            entry=entry,
        ),
        None,
    )


def apply_disable_packages(
    adb: str,
    serial: str,
    items: Sequence[SafePackageFinding],
    recovery_dir: Path,
    journal: RecoveryJournal | None = None,
) -> DisableWorkflowResult:
    """Disable verified enabled packages on target device with durable recovery journaling."""
    verified_serial = require_adb_device(adb, serial)
    active_journal = journal or RecoveryJournal(recovery_dir, verified_serial)
    workflow = DisableWorkflowResult(journal=active_journal)

    for item in items:
        res, failed = _disable_single_item(adb, verified_serial, item, active_journal)
        workflow.results.append(res)
        if failed is not None:
            workflow.failed_items.append(failed)

    return workflow


def filter_reversible_uninstalls(
    adb: str,
    serial: str,
    failed_items: Sequence[tuple[SafePackageFinding, PackageEnabledOverride]],
) -> tuple[list[tuple[SafePackageFinding, PackageEnabledOverride]], list[UninstallItemResult]]:
    """Separate system packages that can be restored via pm install-existing from non-system ones."""
    verified_serial = require_adb_device(adb, serial)
    reversible: list[tuple[SafePackageFinding, PackageEnabledOverride]] = []
    skipped: list[UninstallItemResult] = []
    for item, override in failed_items:
        uid = item.profile.removeprefix("u")
        sys_check = is_system_package(adb, verified_serial, uid, item.package)
        if sys_check.status == "value" and sys_check.value is True:
            reversible.append((item, override))
        else:
            skipped.append(
                UninstallItemResult(
                    item=item,
                    status="irreversible",
                    detail=sys_check.error or "non-system package",
                    previous_enabled_override=override,
                )
            )
    return reversible, skipped


def apply_uninstall_fallback(
    adb: str,
    serial: str,
    items: Sequence[tuple[SafePackageFinding, PackageEnabledOverride]],
    journal: RecoveryJournal,
) -> UninstallWorkflowResult:
    """Apply reversible `pm uninstall -k --user` fallback for system packages."""
    require_adb_device(adb, serial)
    workflow = UninstallWorkflowResult(journal=journal)
    for item, override in items:
        uid = item.profile.removeprefix("u")
        entry = journal.execute_entry(
            adb,
            UninstallUserRollbackEntry(
                package=item.package,
                profile=item.profile,
                previous_state="enabled",
                previous_enabled_override=override,
            ),
            ["shell", "pm", "uninstall", "-k", "--user", uid, item.package],
            timeout=ADB_TIMEOUT_PACKAGE,
        )
        if entry.status == "completed":
            status: Literal["uninstalled", "failed", "uncertain"] = "uninstalled"
            detail = "uninstalled"
        elif entry.status == "failed":
            status = "failed"
            detail = entry.error or entry.status
        else:
            status = "uncertain"
            detail = entry.error or entry.status
        workflow.results.append(
            UninstallItemResult(
                item=item,
                status=status,
                detail=detail,
                previous_enabled_override=override,
                entry=entry,
            )
        )
    return workflow


def _apply_single_appop(
    adb: str,
    serial: str,
    item: PackageFinding,
    op: str,
    journal: RecoveryJournal,
) -> RestrictItemResult:
    uid = item.profile.removeprefix("u")
    prev_state = read_appop_mode(adb, serial, uid, item.package, op)
    if prev_state.status != "value" or prev_state.value is None:
        return RestrictItemResult(
            item=item,
            action=op,
            status="skipped_unknown",
            detail=prev_state.error or "unknown",
        )

    entry = journal.execute_entry(
        adb,
        AppOpsRollbackEntry(
            package=item.package,
            profile=item.profile,
            op=op,
            previous_mode=prev_state.value,
            intended_mode="ignore",
        ),
        ["shell", "cmd", "appops", "set", "--user", uid, item.package, op, "ignore"],
        timeout=ADB_TIMEOUT_QUICK,
    )
    status: Literal["restricted", "failed", "uncertain"] = (
        "restricted"
        if entry.status == "completed"
        else ("failed" if entry.status == "failed" else "uncertain")
    )
    return RestrictItemResult(
        item=item,
        action=op,
        status=status,
        detail=entry.error or entry.status,
        entry=entry,
    )


def _apply_single_standby(
    adb: str,
    serial: str,
    item: PackageFinding,
    journal: RecoveryJournal,
) -> RestrictItemResult:
    uid = item.profile.removeprefix("u")
    bucket_state = read_standby_bucket(adb, serial, uid, item.package)
    if bucket_state.status != "value" or bucket_state.value is None:
        return RestrictItemResult(
            item=item,
            action="standby_bucket",
            status="skipped_unknown",
            detail=bucket_state.error or "unknown",
        )

    entry = journal.execute_entry(
        adb,
        StandbyBucketRollbackEntry(
            package=item.package,
            profile=item.profile,
            previous_bucket=bucket_state.value,
            intended_bucket="restricted",
        ),
        ["shell", "am", "set-standby-bucket", "--user", uid, item.package, "restricted"],
        timeout=ADB_TIMEOUT_QUICK,
    )
    status: Literal["restricted", "failed", "uncertain"] = (
        "restricted"
        if entry.status == "completed"
        else ("failed" if entry.status == "failed" else "uncertain")
    )
    return RestrictItemResult(
        item=item,
        action="standby=restricted",
        status=status,
        detail=entry.error or entry.status,
        entry=entry,
    )


def apply_restrict_packages(
    adb: str,
    serial: str,
    items: Sequence[PackageFinding],
    recovery_dir: Path,
) -> RestrictWorkflowResult:
    """Apply AppOps and restricted standby bucket rules with durable recovery journaling."""
    verified_serial = require_adb_device(adb, serial)
    journal = RecoveryJournal(recovery_dir, verified_serial)
    workflow = RestrictWorkflowResult(journal=journal)

    for item in items:
        uid = item.profile.removeprefix("u")
        live_state = read_package_state(adb, verified_serial, uid, item.package)
        if live_state.status != "value" or live_state.value != "enabled":
            workflow.results.append(
                RestrictItemResult(
                    item=item,
                    action="package_state",
                    status="skipped_state",
                    detail=live_state.value or live_state.status,
                )
            )
            continue

        for op in APPOPS_RESTRICT_OPS:
            res = _apply_single_appop(adb, verified_serial, item, op, journal)
            workflow.results.append(res)
            if res.entry is not None:
                workflow.entries.append(res.entry)

        standby_res = _apply_single_standby(adb, verified_serial, item, journal)
        workflow.results.append(standby_res)
        if standby_res.entry is not None:
            workflow.entries.append(standby_res.entry)

    return workflow


def apply_hardening_options(
    adb: str,
    serial: str,
    options: Sequence[HardeningOption],
    recovery_dir: Path,
) -> HardeningWorkflowResult:
    """Apply selected privacy hardening settings with durable pre-write snapshots."""
    verified_serial = require_adb_device(adb, serial)
    journal = RecoveryJournal(recovery_dir, verified_serial)
    workflow = HardeningWorkflowResult(journal=journal)

    for option in options:
        for namespace, key, value in option.settings:
            prev = read_setting_state(adb, verified_serial, namespace, key)
            if prev.status == "unknown":
                workflow.results.append(
                    HardeningItemResult(
                        namespace=namespace,
                        key=key,
                        value=value,
                        status="skipped_unknown",
                        detail=prev.error or "unknown",
                    )
                )
                continue

            prev_present = prev.status == "value"
            prev_value = prev.value if prev_present else None
            entry = journal.execute_entry(
                adb,
                SettingRollbackEntry(
                    namespace=namespace,
                    key=key,
                    previous_present=prev_present,
                    previous_value=prev_value,
                    intended_value=value,
                ),
                ["shell", "settings", "put", namespace, key, value],
                timeout=ADB_TIMEOUT_QUICK,
            )
            workflow.entries.append(entry)
            status: Literal["set", "failed", "uncertain"] = (
                "set"
                if entry.status == "completed"
                else ("failed" if entry.status == "failed" else "uncertain")
            )
            workflow.results.append(
                HardeningItemResult(
                    namespace=namespace,
                    key=key,
                    value=value,
                    status=status,
                    detail=entry.error or entry.status,
                    entry=entry,
                )
            )

    return workflow


def reboot_device(adb: str, serial: str) -> None:
    """Reboot the verified target device."""
    verified_serial = require_adb_device(adb, serial)
    run_adb(adb, ["reboot"], serial=verified_serial, timeout=ADB_TIMEOUT_QUICK)
