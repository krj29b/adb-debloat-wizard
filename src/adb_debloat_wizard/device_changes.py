"""Execute one reviewed batch through the journaled operations, without UI prompts."""

import shutil
from dataclasses import dataclass, field
from pathlib import Path
from threading import Event, Lock
from typing import Literal

from adb_debloat_wizard import adb, operations, planner
from adb_debloat_wizard.audit_workflow import Source
from adb_debloat_wizard.models import (
    DumpMetadata,
    PackageEnabledOverride,
    PackageFinding,
    RollbackEntry,
    SafePackageFinding,
)
from adb_debloat_wizard.recovery import DEFAULT_RECOVERY_DIR, RecoveryJournal

type Step = Literal["apply", "fallback", "reboot"]
type Fallback = tuple[SafePackageFinding, PackageEnabledOverride]
_ACTIVE = Lock()


class ScopeChanged(Exception):
    """The reviewed batch no longer matches the device or capture."""


class Stopped(Exception):
    """Cancellation at a boundary between reconciled writes."""


@dataclass(frozen=True, slots=True)
class Changes:
    serial: str
    source: Source | None = None
    meta: DumpMetadata | None = None
    disable: tuple[SafePackageFinding, ...] = ()
    restrict: tuple[PackageFinding, ...] = ()
    settings: tuple[adb.HardeningOption, ...] = ()

    def verify(self, binary: str) -> None:
        adb.require_adb_device(binary, self.serial)
        if self.source is None:
            if self.disable or self.restrict or not self.settings:
                raise ScopeChanged
            return
        if not self.meta or self.settings or self.source.serial not in (None, self.serial):
            raise ScopeChanged
        self.verify_packages(binary, self.source, self.meta)

    def verify_packages(self, binary: str, source: Source, meta: DumpMetadata) -> None:
        packages = (*self.disable, *self.restrict)
        guard = planner.verify_imported_dump_for_writes(
            source.directory,
            binary,
            allow_writes=True,
            required_profiles={p.profile for p in packages},
            expected_meta=meta,
        )
        if not guard.allowed or guard.serial != self.serial:
            raise ScopeChanged
        for item in packages:
            state = adb.read_package_state(binary, self.serial, item.profile[1:], item.package)
            if state.status != "value" or state.value != "enabled":
                raise ScopeChanged


class GuardedJournal(RecoveryJournal):
    def __init__(self, serial: str) -> None:
        super().__init__(DEFAULT_RECOVERY_DIR, serial)
        self.stop_requested = Event()

    def checkpoint(self) -> None:
        if self.stop_requested.is_set():
            raise Stopped

    def execute_entry(
        self, adb: str, entry: RollbackEntry, write_args: list[str], timeout: float
    ) -> RollbackEntry:
        self.checkpoint()
        operations.require_adb_device(adb, self.device_serial)
        self.checkpoint()
        result = super().execute_entry(adb, entry, write_args, timeout)
        self.checkpoint()
        return result


@dataclass(slots=True)
class ChangeSession:
    changes: Changes
    journal: GuardedJournal = field(init=False)
    next_step: Step | None = "apply"
    fallback: tuple[Fallback, ...] = ()
    results: list[tuple[str, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.journal = GuardedJournal(self.changes.serial)

    @property
    def path(self) -> Path | None:
        return self.journal.path

    def run(self, step: Step) -> None:
        if not _ACTIVE.acquire(blocking=False):
            raise ScopeChanged
        try:
            if self.next_step != step:
                raise ScopeChanged
            self.next_step = None
            self.journal.checkpoint()
            binary = shutil.which("adb")
            if not binary:
                raise ScopeChanged
            self._execute(binary, step)
        finally:
            _ACTIVE.release()

    def _execute(self, binary: str, step: Step) -> None:
        serial = self.changes.serial
        if step == "reboot":
            adb.require_adb_device(binary, serial)
            self.journal.checkpoint()
            operations.reboot_device(binary, serial)
            return
        self.changes.verify(binary)
        self.journal.checkpoint()
        if step == "fallback":
            fallback = operations.apply_uninstall_fallback(
                binary, serial, self.fallback, self.journal
            )
            for item in fallback.results:
                self.results.append((f"{item.item.profile}  {item.item.package}", item.status))
            self.fallback = ()
        else:
            self._apply(binary)
        self.journal.checkpoint()
        if self.fallback:
            self.next_step = "fallback"
        elif any(status in ("disabled", "uninstalled") for _, status in self.results):
            self.next_step = "reboot"

    def _apply(self, binary: str) -> None:
        serial = self.changes.serial
        directory = self.journal.recovery_dir
        if self.changes.settings:
            hardened = operations.apply_hardening_options(
                binary, serial, self.changes.settings, directory, journal=self.journal
            )
            for setting in hardened.results:
                self.results.append((f"{setting.namespace}.{setting.key}", setting.status))
            return
        for package in self.changes.restrict:
            self.journal.checkpoint()
            restricted = operations.apply_restrict_packages(
                binary, serial, [package], directory, journal=self.journal
            )
            for result in restricted.results:
                self.results.append(
                    (
                        f"{result.item.profile}  {result.item.package}  {result.action}",
                        result.status,
                    )
                )
                if result.status in ("skipped_state", "skipped_policy"):
                    raise ScopeChanged
        self.journal.checkpoint()
        if self.changes.disable:
            self._disable(binary)

    def _disable(self, binary: str) -> None:
        failed: list[Fallback] = []
        for package in self.changes.disable:
            self.journal.checkpoint()
            disabled = operations.apply_disable_packages(
                binary,
                self.changes.serial,
                [package],
                self.journal.recovery_dir,
                journal=self.journal,
            )
            result = disabled.results[0]
            self.results.append((f"{package.profile}  {package.package}", result.status))
            if result.status in ("skipped_state", "skipped_policy"):
                raise ScopeChanged
            failed.extend(disabled.failed_items)
        if failed:
            reversible, skipped = operations.filter_reversible_uninstalls(
                binary, self.changes.serial, failed
            )
            self.fallback = tuple(reversible)
            for skip in skipped:
                self.results.append((f"{skip.item.profile}  {skip.item.package}", skip.status))
