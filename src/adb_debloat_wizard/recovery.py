"""Durable recovery journals, strict validation, legacy migration, and reconciliation."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from adb_debloat_wizard.adb import (
    ADB_TIMEOUT_PACKAGE,
    ADB_TIMEOUT_QUICK,
    VALID_APPOP_MODES,
    VALID_STANDBY_BUCKETS,
    AdbTimeoutError,
    ReadState,
    build_rollback_adb_commands,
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
    RestoreCheckpoint,
    RollbackEntry,
    RollbackRecord,
    SettingRollbackEntry,
    StandbyBucketRollbackEntry,
    UninstallUserRollbackEntry,
)

DEFAULT_RECOVERY_DIR = Path("audits") / "recovery"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_ROLLBACK_INCOMPLETE = 2

type LiveObservation = Literal[
    "matches_previous",
    "matches_intended",
    "matches_both",
    "conflict",
    "insufficient_history",
    "unknown",
]
type StepObservation = Literal[
    "matches_previous",
    "matches_intended",
    "matches_both",
    "matches_intermediate",
    "conflict",
    "insufficient_history",
    "unknown",
]
type RestoreDecision = tuple[
    int | None,
    Literal["run", "already_restored", "conflict", "uncertain"],
    str,
]

_LEGACY_TOP_KEYS = frozenset({"created_at", "device_serial", "entries"})
_LEGACY_ENTRY_KEYS = frozenset(
    {"action", "package", "profile", "op", "namespace", "key", "previous_value"}
)


class RecoveryConcurrencyError(RuntimeError):
    """Base error for concurrent access or stale-revision conflicts on recovery journals."""


class RecoveryLockError(RecoveryConcurrencyError):
    """Raised when an exclusive recovery journal lock is already held."""


class StaleRecoveryRecordError(RecoveryConcurrencyError):
    """Raised when the recovery journal on disk changed since it was loaded or confirmed."""

    def __init__(
        self,
        message: str,
        *,
        current_record: RollbackRecord | None = None,
        current_digest: str | None = None,
    ) -> None:
        super().__init__(message)
        self.current_record = current_record
        self.current_digest = current_digest


_ACTIVE_LOCKS_GUARD = threading.Lock()
_ACTIVE_LOCKS: set[Path] = set()


def compute_recovery_file_digest(path: Path) -> str:
    """Return the SHA-256 hex digest of a recovery journal file on disk."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _acquire_os_lock(fd: int, path: Path) -> None:
    if sys.platform == "win32":
        import msvcrt

        try:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise RecoveryLockError(
                f"Recovery journal is locked by another operation: {path}"
            ) from exc
        return

    import fcntl

    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        raise RecoveryLockError(f"Recovery journal is locked by another operation: {path}") from exc


def _release_os_lock(fd: int) -> None:
    if sys.platform == "win32":
        import msvcrt

        try:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        except OSError:
            return
        return

    import fcntl

    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        return


@contextmanager
def recovery_journal_lock(path: Path) -> Iterator[None]:
    """Acquire an exclusive non-blocking process+OS lock for a recovery journal path."""
    resolved = path.resolve()
    with _ACTIVE_LOCKS_GUARD:
        if resolved in _ACTIVE_LOCKS:
            raise RecoveryLockError(f"Recovery journal is locked by another operation: {path}")
        _ACTIVE_LOCKS.add(resolved)

    lock_path = path.with_name(f"{path.name}.lock")
    fd: int | None = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        _acquire_os_lock(fd, path)
        yield
    finally:
        if fd is not None:
            _release_os_lock(fd)
            os.close(fd)
        with _ACTIVE_LOCKS_GUARD:
            _ACTIVE_LOCKS.discard(resolved)


@dataclass(frozen=True, slots=True)
class RollbackOutcome:
    entry: RollbackEntry
    outcome: Literal[
        "restored",
        "skipped_unapplied",
        "skipped_conflict",
        "skipped_uncertain",
        "failed",
    ]
    detail: str = ""


@dataclass(slots=True)
class RollbackSummary:
    restored: int = 0
    skipped_unapplied: int = 0
    skipped_conflict: int = 0
    skipped_uncertain: int = 0
    failed: int = 0
    outcomes: list[RollbackOutcome] = field(default_factory=list)

    @property
    def is_complete(self) -> bool:
        return self.failed == 0 and self.skipped_uncertain == 0 and self.skipped_conflict == 0

    @property
    def exit_code(self) -> int:
        return EXIT_OK if self.is_complete else EXIT_ROLLBACK_INCOMPLETE


def discover_recovery_files(recovery_dir: Path = DEFAULT_RECOVERY_DIR) -> list[Path]:
    """List only top-level recovery journals, newest first."""
    candidates = (p for p in recovery_dir.glob("rollback_*.json") if p.is_file())
    return sorted(candidates, key=lambda p: p.stat().st_mtime, reverse=True)


def discover_latest_recovery_file(recovery_dir: Path = DEFAULT_RECOVERY_DIR) -> Path | None:
    files = discover_recovery_files(recovery_dir)
    return files[0] if files else None


def legacy_v1_backup_path(path: Path) -> Path:
    """Return the companion backup path used to preserve original legacy v1 files."""
    return path.with_name(f"{path.name}.v1.bak")


def _preserve_legacy_v1_backup(path: Path) -> Path | None:
    if not path.is_file():
        return None
    raw_bytes = path.read_bytes()
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(parsed, dict) or "schema_version" in parsed:
        return None

    backup = legacy_v1_backup_path(path)
    try:
        with backup.open("xb") as fh:
            fh.write(raw_bytes)
            fh.flush()
            os.fsync(fh.fileno())
    except FileExistsError:
        return backup
    return backup


def create_transaction_file(
    recovery_dir: Path,
    device_serial: str,
    now: datetime | None = None,
) -> tuple[Path, RollbackRecord]:
    """Atomically and exclusively create a new uniquely named recovery transaction file."""
    recovery_dir.mkdir(parents=True, exist_ok=True)
    ts_dt = now or datetime.now(UTC)
    stamp = ts_dt.strftime("%Y%m%d_%H%M%S")

    for _ in range(10):
        tx_id = uuid4().hex[:12]
        path = recovery_dir / f"rollback_{stamp}_{tx_id}.json"
        record = RollbackRecord(
            transaction_id=tx_id,
            created_at=ts_dt.isoformat(),
            device_serial=device_serial,
            entries=[],
        )
        try:
            payload = record.model_dump_json(indent=2)
            payload_bytes = payload.encode("utf-8")
            with path.open("xb") as fh:
                fh.write(payload_bytes)
                fh.flush()
                os.fsync(fh.fileno())
            record._loaded_file_digest = hashlib.sha256(payload_bytes).hexdigest()
            return path, record
        except FileExistsError:
            continue

    raise RuntimeError("Failed to allocate unique recovery transaction file")


def _try_load_current_record(path: Path) -> RollbackRecord | None:
    try:
        return load_recovery_record(path)
    except (OSError, ValueError):
        return None


def _verify_record_freshness(
    path: Path,
    record: RollbackRecord,
    expected_digest: str | None,
    *,
    check_content_if_untracked: bool = False,
) -> None:
    if not path.is_file():
        return
    target_digest = expected_digest if expected_digest is not None else record._loaded_file_digest
    if target_digest is not None:
        actual_digest = compute_recovery_file_digest(path)
        if actual_digest != target_digest:
            raise StaleRecoveryRecordError(
                f"Recovery journal changed on disk before write: {path}",
                current_record=_try_load_current_record(path),
                current_digest=actual_digest,
            )
        return
    if check_content_if_untracked:
        actual_digest = compute_recovery_file_digest(path)
        disk_record = _try_load_current_record(path)
        if disk_record is None or disk_record.model_dump() != record.model_dump():
            raise StaleRecoveryRecordError(
                f"Recovery journal does not match current file on disk: {path}",
                current_record=disk_record,
                current_digest=actual_digest,
            )


def _write_atomic_replacement(path: Path, payload: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{uuid4().hex[:8]}.tmp")
    payload_bytes = payload.encode("utf-8")
    try:
        with tmp_path.open("xb") as fh:
            fh.write(payload_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        tmp_path.replace(path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def save_record_atomic(
    path: Path,
    record: RollbackRecord,
    *,
    expected_digest: str | None = None,
    _lock_held: bool = False,
) -> str:
    """Validate serialized replacement, preserve legacy v1 files, and write atomically."""
    payload = record.model_dump_json(indent=2)
    RollbackRecord.model_validate_json(payload)

    if not _lock_held:
        with recovery_journal_lock(path):
            return save_record_atomic(
                path, record, expected_digest=expected_digest, _lock_held=True
            )

    if expected_digest is not None:
        _verify_record_freshness(path, record, expected_digest)
    _preserve_legacy_v1_backup(path)
    _write_atomic_replacement(path, payload)
    new_digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    record._loaded_file_digest = new_digest
    return new_digest


def _require_nonempty_str(entry: dict[str, Any], key: str) -> str:
    val = entry.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"Legacy rollback entry missing required string '{key}'")
    return val


def _reject_fields(entry: dict[str, Any], action: str, forbidden: tuple[str, ...]) -> None:
    for field_name in forbidden:
        val = entry.get(field_name)
        if val not in (None, ""):
            raise ValueError(f"Unexpected field '{field_name}' for legacy action '{action}'")


def _migrate_package_action(entry: dict[str, Any], action: str) -> dict[str, Any]:
    _reject_fields(entry, action, ("op", "namespace", "key", "previous_value"))
    return {
        "action": action,
        "package": _require_nonempty_str(entry, "package"),
        "profile": entry.get("profile") or "u0",
        "status": "completed",
    }


def _migrate_appops_entry(entry: dict[str, Any]) -> dict[str, Any]:
    _reject_fields(entry, "appops_set", ("namespace", "key"))
    op = _require_nonempty_str(entry, "op")
    prev = entry.get("previous_value")
    if not isinstance(prev, str) or prev not in VALID_APPOP_MODES:
        raise ValueError(f"Invalid or missing 'previous_value' for appops_set: {prev!r}")
    return {
        "action": "appops_set",
        "package": _require_nonempty_str(entry, "package"),
        "profile": entry.get("profile") or "u0",
        "op": op,
        "previous_mode": prev,
        "intended_mode": "ignore",
        "status": "completed",
    }


def _migrate_standby_entry(entry: dict[str, Any]) -> dict[str, Any]:
    _reject_fields(entry, "standby_bucket", ("op", "namespace", "key"))
    prev = entry.get("previous_value")
    if not isinstance(prev, str) or prev not in VALID_STANDBY_BUCKETS:
        raise ValueError(f"Invalid or missing 'previous_value' for standby_bucket: {prev!r}")
    return {
        "action": "standby_bucket",
        "package": _require_nonempty_str(entry, "package"),
        "profile": entry.get("profile") or "u0",
        "previous_bucket": prev,
        "intended_bucket": "restricted",
        "status": "completed",
    }


def _migrate_setting_entry(entry: dict[str, Any]) -> dict[str, Any]:
    _reject_fields(entry, "setting_put", ("package", "op"))
    if "previous_value" not in entry:
        raise ValueError("Legacy setting_put entry missing explicit 'previous_value'")
    prev = entry["previous_value"]
    if prev is None or prev == "null":
        previous_present = False
        previous_value: str | None = None
    elif isinstance(prev, str):
        previous_present = True
        previous_value = prev
    else:
        raise ValueError(f"Invalid legacy setting 'previous_value': {prev!r}")

    return {
        "action": "setting_put",
        "namespace": _require_nonempty_str(entry, "namespace"),
        "key": _require_nonempty_str(entry, "key"),
        "previous_present": previous_present,
        "previous_value": previous_value,
        "intended_value": None,
        "intended_value_unavailable": True,
        "status": "completed",
    }


def _migrate_legacy_entry(entry: object) -> dict[str, Any]:
    if not isinstance(entry, dict):
        raise ValueError("Rollback entry must be a JSON object")
    extra = set(entry) - _LEGACY_ENTRY_KEYS
    if extra:
        raise ValueError(f"Unexpected keys in legacy rollback entry: {sorted(extra)}")
    action = entry.get("action", "disable_user")
    if action in ("disable_user", "uninstall_user"):
        return _migrate_package_action(entry, str(action))
    if action == "appops_set":
        return _migrate_appops_entry(entry)
    if action == "standby_bucket":
        return _migrate_standby_entry(entry)
    if action == "setting_put":
        return _migrate_setting_entry(entry)
    raise ValueError(f"Unknown rollback action: {action!r}")


def migrate_legacy_rollback_dict(raw: dict[str, Any]) -> dict[str, Any]:
    """Validate and migrate a legacy v1 rollback record into strict schema v2."""
    extra = set(raw) - _LEGACY_TOP_KEYS
    if extra:
        raise ValueError(f"Unexpected keys in legacy rollback record: {sorted(extra)}")
    entries = raw.get("entries")
    if not isinstance(entries, list):
        raise ValueError("Legacy rollback record 'entries' must be a list")
    return {
        "schema_version": 2,
        "created_at": raw.get("created_at"),
        "device_serial": raw.get("device_serial"),
        "entries": [_migrate_legacy_entry(item) for item in entries],
    }


def load_recovery_record(path: Path) -> RollbackRecord:
    """Load and strictly validate an entire recovery file before any ADB operation."""
    raw_bytes = path.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    raw: object = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Rollback file must contain a JSON object")
    if "schema_version" in raw:
        record = RollbackRecord.model_validate(raw)
    else:
        migrated = migrate_legacy_rollback_dict(raw)
        record = RollbackRecord.model_validate(migrated)
    record._loaded_file_digest = digest
    return record


def _observe_enabled_override(
    adb: str,
    serial: str,
    uid: str,
    package: str,
    expected_override: PackageEnabledOverride,
) -> tuple[LiveObservation, str]:
    if expected_override not in ("default", "enabled"):
        return "matches_previous", "enabled (effective availability only; override unknown)"
    ov = read_package_enabled_override(adb, serial, uid, package)
    if ov.status == "unknown":
        return "unknown", ov.error or "enabled override unreadable"
    if ov.status == "value" and ov.value == expected_override:
        return "matches_previous", f"enabled (override={ov.value})"
    observed = ov.value or ov.status
    return "conflict", f"enabled (override={observed})"


def _observe_disable_state(
    adb: str, serial: str, entry: DisableUserRollbackEntry
) -> tuple[LiveObservation, str]:
    uid = entry.profile.removeprefix("u")
    state = read_package_state(adb, serial, uid, entry.package)
    if state.status == "unknown":
        return "unknown", state.error or "package state unreadable"
    if state.status == "value" and state.value == "disabled":
        return "matches_intended", "disabled"
    if state.status == "value" and state.value == "enabled":
        return _observe_enabled_override(
            adb, serial, uid, entry.package, entry.previous_enabled_override
        )
    return "conflict", state.value or state.status


def _observe_uninstall_state(
    adb: str, serial: str, entry: UninstallUserRollbackEntry
) -> tuple[LiveObservation, str]:
    uid = entry.profile.removeprefix("u")
    state = read_package_state(adb, serial, uid, entry.package)
    if state.status == "unknown":
        return "unknown", state.error or "package state unreadable"
    if state.status == "absent" or (state.status == "value" and state.value == "uninstalled"):
        return "matches_intended", "uninstalled"
    if state.status == "value" and state.value == entry.previous_state:
        if entry.previous_state == "enabled":
            return _observe_enabled_override(
                adb, serial, uid, entry.package, entry.previous_enabled_override
            )
        return "matches_previous", "disabled"
    return "conflict", state.value or state.status


def _classify_value_match(
    observed: str, previous: str, intended: str
) -> tuple[LiveObservation, str]:
    if observed == previous and observed == intended:
        return "matches_both", observed
    if observed == intended:
        return "matches_intended", observed
    if observed == previous:
        return "matches_previous", observed
    return "conflict", observed


def _observe_appop_state(
    adb: str, serial: str, entry: AppOpsRollbackEntry
) -> tuple[LiveObservation, str]:
    uid = entry.profile.removeprefix("u")
    state = read_appop_mode(adb, serial, uid, entry.package, entry.op)
    if state.status != "value" or state.value is None:
        return "unknown", state.error or "appop state unreadable"
    return _classify_value_match(state.value, entry.previous_mode, entry.intended_mode)


def _observe_standby_state(
    adb: str, serial: str, entry: StandbyBucketRollbackEntry
) -> tuple[LiveObservation, str]:
    uid = entry.profile.removeprefix("u")
    state = read_standby_bucket(adb, serial, uid, entry.package)
    if state.status != "value" or state.value is None:
        return "unknown", state.error or "standby bucket unreadable"
    return _classify_value_match(state.value, entry.previous_bucket, entry.intended_bucket)


def _setting_matches_previous(state: ReadState[str], entry: SettingRollbackEntry) -> bool:
    if not entry.previous_present:
        return state.status == "absent"
    return state.status == "value" and state.value == entry.previous_value


def _classify_setting_match(
    is_prev: bool, is_intended: bool, observed: str
) -> tuple[LiveObservation, str]:
    if is_prev and is_intended:
        return "matches_both", observed
    if is_intended:
        return "matches_intended", observed
    if is_prev:
        return "matches_previous", observed
    return "conflict", observed


def _observe_setting_state(
    adb: str, serial: str, entry: SettingRollbackEntry
) -> tuple[LiveObservation, str]:
    state = read_setting_state(adb, serial, entry.namespace, entry.key)
    if state.status == "unknown":
        return "unknown", state.error or "setting state unreadable"

    observed = "null" if state.status == "absent" else (state.value or "")
    is_prev = _setting_matches_previous(state, entry)
    if entry.intended_value_unavailable or entry.intended_value is None:
        return ("matches_previous", observed) if is_prev else ("insufficient_history", observed)

    is_intended = state.status == "value" and state.value == entry.intended_value
    return _classify_setting_match(is_prev, is_intended, observed)


def observe_entry_live_state(
    adb: str, serial: str, entry: RollbackEntry
) -> tuple[LiveObservation, str]:
    """Observe live device state and classify it against previous and intended states."""
    match entry:
        case DisableUserRollbackEntry():
            return _observe_disable_state(adb, serial, entry)
        case UninstallUserRollbackEntry():
            return _observe_uninstall_state(adb, serial, entry)
        case AppOpsRollbackEntry():
            return _observe_appop_state(adb, serial, entry)
        case StandbyBucketRollbackEntry():
            return _observe_standby_state(adb, serial, entry)
        case SettingRollbackEntry():
            return _observe_setting_state(adb, serial, entry)
        case _:
            raise ValueError(f"Unsupported rollback entry: {entry!r}")


def _uncertain_reason(obs: LiveObservation, detail: str) -> str:
    if obs == "conflict":
        return f"Unexpected live state ({detail}) matches neither previous nor intended state"
    if obs == "insufficient_history":
        return f"Insufficient historical intended value to verify live state ({detail})"
    return f"Live state could not be read ({detail})"


def _reconcile_entry(adb: str, serial: str, entry: RollbackEntry, error_hint: str | None) -> None:
    obs, detail = observe_entry_live_state(adb, serial, entry)
    if obs in ("matches_intended", "matches_both"):
        entry.status = "completed"
        entry.error = None
        return
    if obs == "matches_previous":
        if isinstance(entry, SettingRollbackEntry) and entry.intended_value_unavailable:
            entry.status = "rolled_back"
            entry.error = None
            return
        entry.status = "failed"
        entry.error = error_hint or f"Confirmed previous state ({detail}); change was not applied"
        return
    entry.status = "uncertain"
    entry.error = error_hint or _uncertain_reason(obs, detail)


def reconcile_record(
    adb: str,
    serial: str,
    record: RollbackRecord,
    path: Path,
    *,
    _lock_held: bool = False,
) -> RollbackRecord:
    """Reconcile any pending or uncertain forward entries against live device state."""
    changed = False
    for entry in record.entries:
        if entry.status not in ("pending", "uncertain") or entry.restore_checkpoint is not None:
            continue
        changed = True
        _reconcile_entry(adb, serial, entry, entry.error)
    if changed:
        save_record_atomic(path, record, _lock_held=_lock_held)
    return record


class RecoveryJournal:
    """Persist each operation before execution and verify/reconcile it after."""

    def __init__(self, recovery_dir: Path, device_serial: str) -> None:
        self.recovery_dir = recovery_dir
        self.device_serial = device_serial
        self.path: Path | None = None
        self.record: RollbackRecord | None = None

    def ensure_initialized(self) -> tuple[Path, RollbackRecord]:
        if self.path is None or self.record is None:
            self.path, self.record = create_transaction_file(self.recovery_dir, self.device_serial)
        return self.path, self.record

    def execute_entry(
        self,
        adb: str,
        entry: RollbackEntry,
        write_args: list[str],
        timeout: float,
    ) -> RollbackEntry:
        """Persist pending entry, run ADB write, reconcile live state, and persist outcome."""
        path, record = self.ensure_initialized()
        with recovery_journal_lock(path):
            expected_digest = record._loaded_file_digest
            if expected_digest is not None:
                _verify_record_freshness(path, record, expected_digest)
            entry.status = "pending"
            entry.error = None
            record.entries.append(entry)
            save_record_atomic(path, record, expected_digest=expected_digest, _lock_held=True)

            error_hint: str | None = None
            try:
                run_adb(adb, write_args, serial=self.device_serial, timeout=timeout)
            except (AdbTimeoutError, RuntimeError) as exc:
                error_hint = str(exc)

            _reconcile_entry(adb, self.device_serial, entry, error_hint)
            save_record_atomic(path, record, _lock_held=True)
        return entry


def _entry_timeout(entry: RollbackEntry) -> float:
    if isinstance(entry, DisableUserRollbackEntry | UninstallUserRollbackEntry):
        return ADB_TIMEOUT_PACKAGE
    return ADB_TIMEOUT_QUICK


def _mark_restored(entry: RollbackEntry, summary: RollbackSummary, detail: str) -> None:
    entry.status = "rolled_back"
    entry.error = None
    entry.restore_checkpoint = None
    summary.restored += 1
    summary.outcomes.append(RollbackOutcome(entry=entry, outcome="restored", detail=detail))


def _mark_rollback_conflict(entry: RollbackEntry, summary: RollbackSummary, msg: str) -> None:
    entry.status = "conflict"
    entry.error = msg
    summary.skipped_conflict += 1
    summary.outcomes.append(RollbackOutcome(entry=entry, outcome="skipped_conflict", detail=msg))


def _mark_rollback_uncertain(entry: RollbackEntry, summary: RollbackSummary, msg: str) -> None:
    entry.status = "uncertain"
    entry.error = msg
    summary.skipped_uncertain += 1
    summary.outcomes.append(RollbackOutcome(entry=entry, outcome="skipped_uncertain", detail=msg))


def _mark_rollback_failed(entry: RollbackEntry, summary: RollbackSummary, msg: str) -> None:
    entry.status = "uncertain"
    entry.error = msg
    summary.failed += 1
    summary.outcomes.append(RollbackOutcome(entry=entry, outcome="failed", detail=msg))


def _is_effective_only_package(entry: RollbackEntry) -> bool:
    return (
        isinstance(entry, DisableUserRollbackEntry | UninstallUserRollbackEntry)
        and entry.previous_state == "enabled"
        and entry.previous_enabled_override == "unknown"
    )


def _observe_uninstall_intermediate_override(
    adb: str,
    serial: str,
    uid: str,
    package: str,
    expected: PackageEnabledOverride,
) -> tuple[StepObservation, str]:
    ov = read_package_enabled_override(adb, serial, uid, package)
    if ov.status == "unknown":
        return "unknown", ov.error or "enabled override unreadable"
    if ov.status == "value" and ov.value == expected:
        return "matches_previous", f"enabled (override={ov.value})"
    if ov.status == "value" and ov.value in ("default", "enabled"):
        return "matches_intermediate", f"enabled (override={ov.value}; override restore pending)"
    observed = ov.value or ov.status
    return "conflict", f"enabled (override={observed})"


def _observe_uninstall_disabled_prev(
    state: ReadState[Literal["enabled", "disabled", "uninstalled"]],
) -> tuple[StepObservation, str]:
    if state.status == "value" and state.value == "disabled":
        return "matches_previous", "disabled"
    if state.status == "value" and state.value == "enabled":
        return "matches_intermediate", "enabled (step 1/2 verified; disable-user pending)"
    return "conflict", state.value or state.status


def _observe_uninstall_enabled_prev(
    adb: str,
    serial: str,
    uid: str,
    entry: UninstallUserRollbackEntry,
    state: ReadState[Literal["enabled", "disabled", "uninstalled"]],
) -> tuple[StepObservation, str]:
    if state.status != "value" or state.value != "enabled":
        return "conflict", state.value or state.status
    if entry.previous_enabled_override in ("default", "enabled"):
        return _observe_uninstall_intermediate_override(
            adb, serial, uid, entry.package, entry.previous_enabled_override
        )
    return "matches_previous", "enabled (effective availability only; override unknown)"


def _observe_uninstall_step_state(
    adb: str, serial: str, entry: UninstallUserRollbackEntry
) -> tuple[StepObservation, str]:
    uid = entry.profile.removeprefix("u")
    state = read_package_state(adb, serial, uid, entry.package)
    if state.status == "unknown":
        return "unknown", state.error or "package state unreadable"
    if state.status == "absent" or (state.status == "value" and state.value == "uninstalled"):
        return "matches_intended", "uninstalled"
    if entry.previous_state == "disabled":
        return _observe_uninstall_disabled_prev(state)
    return _observe_uninstall_enabled_prev(adb, serial, uid, entry, state)


def _observe_entry_for_restore(
    adb: str, serial: str, entry: RollbackEntry, total_steps: int
) -> tuple[StepObservation, str]:
    if isinstance(entry, UninstallUserRollbackEntry) and total_steps > 1:
        return _observe_uninstall_step_state(adb, serial, entry)
    return observe_entry_live_state(adb, serial, entry)


def _resolve_uncheckpointed_restore(obs: StepObservation, detail: str) -> RestoreDecision:
    if obs in ("matches_previous", "matches_both"):
        return None, "already_restored", f"already at previous state ({detail})"
    if obs == "matches_intended":
        return 0, "run", ""
    if obs in ("conflict", "matches_intermediate"):
        return (
            None,
            "conflict",
            f"Conflict: live state ({detail}) differs from both previous and intended",
        )
    return None, "uncertain", _uncertain_reason(obs, detail)


def _resolve_step0_checkpoint(
    cp: RestoreCheckpoint, obs: StepObservation, detail: str, total_steps: int
) -> RestoreDecision:
    if obs == "matches_intended":
        return 0, "run", ""
    if obs == "matches_intermediate" and cp.in_progress_step == 0 and total_steps > 1:
        return 1, "run", ""
    return (
        None,
        "conflict",
        f"Device state changed during restore gap ({detail}); preserving current state (step 1/{total_steps} unresolved)",
    )


def _resolve_later_checkpoint(
    cp: RestoreCheckpoint, obs: StepObservation, detail: str, total_steps: int
) -> RestoreDecision:
    if obs == "matches_intermediate":
        return cp.completed_steps, "run", ""
    return (
        None,
        "conflict",
        f"Device state changed after step {cp.completed_steps}/{total_steps} ({detail}); "
        f"preserving current state (step {cp.completed_steps + 1}/{total_steps} unresolved)",
    )


def _resolve_checkpointed_restore(
    entry: RollbackEntry,
    cp: RestoreCheckpoint,
    obs: StepObservation,
    detail: str,
    total_steps: int,
) -> RestoreDecision:
    if cp.total_steps != total_steps:
        return (
            None,
            "uncertain",
            f"Ambiguous restore checkpoint (expected {total_steps} steps, found {cp.total_steps})",
        )
    if obs in ("matches_previous", "matches_both"):
        return None, "already_restored", f"already at previous state ({detail})"
    if obs in ("unknown", "insufficient_history"):
        return None, "uncertain", _uncertain_reason(obs, detail)
    if entry.status == "conflict":
        return (
            None,
            "conflict",
            entry.error
            or f"Conflict: live state ({detail}) diverged after partial restore; manual review required",
        )
    if cp.completed_steps == 0:
        return _resolve_step0_checkpoint(cp, obs, detail, total_steps)
    return _resolve_later_checkpoint(cp, obs, detail, total_steps)


def _handle_step_failure(
    entry: RollbackEntry,
    summary: RollbackSummary,
    step_idx: int,
    total_steps: int,
    obs: StepObservation,
    detail: str,
    cmd_error: str | None,
) -> None:
    if obs == "unknown":
        entry.restore_checkpoint = RestoreCheckpoint(
            total_steps=total_steps,
            completed_steps=step_idx,
            in_progress_step=step_idx,
        )
        _mark_rollback_failed(
            entry, summary, cmd_error or f"Post-rollback state unreadable ({detail})"
        )
        return
    entry.restore_checkpoint = RestoreCheckpoint(
        total_steps=total_steps,
        completed_steps=step_idx,
        in_progress_step=None,
    )
    still_at_step_input = (step_idx == 0 and obs == "matches_intended") or (
        step_idx > 0 and obs == "matches_intermediate"
    )
    if still_at_step_input:
        _mark_rollback_failed(
            entry, summary, cmd_error or f"Post-rollback verification failed ({detail})"
        )
        return
    _mark_rollback_conflict(
        entry,
        summary,
        f"Conflict after restore step {step_idx + 1}/{total_steps}: live state ({detail}) unexpected; preserving current state",
    )


def _persist_verified_step_checkpoint(
    entry: RollbackEntry,
    record: RollbackRecord,
    path: Path,
    completed_steps: int,
    total_steps: int,
) -> None:
    entry.restore_checkpoint = RestoreCheckpoint(
        total_steps=total_steps,
        completed_steps=completed_steps,
        in_progress_step=None,
    )
    entry.status = "uncertain"
    entry.error = (
        f"Restore step {completed_steps}/{total_steps} verified; "
        f"step {completed_steps + 1}/{total_steps} pending"
    )
    save_record_atomic(path, record, _lock_held=True)


def _run_single_restore_step(
    adb: str,
    serial: str,
    entry: RollbackEntry,
    cmd: list[str],
    timeout: float,
    outs: list[str],
    total_steps: int,
) -> tuple[StepObservation, str, str | None]:
    cmd_error: str | None = None
    try:
        out = run_adb(adb, cmd, serial=serial, timeout=timeout).strip()
        if out:
            outs.append(out)
    except RuntimeError as exc:
        cmd_error = str(exc)
    post_obs, post_detail = _observe_entry_for_restore(adb, serial, entry, total_steps)
    return post_obs, post_detail, cmd_error


def _prepare_resume_checkpoint(
    entry: RollbackEntry,
    record: RollbackRecord,
    path: Path,
    start_step: int,
    total_steps: int,
) -> None:
    if start_step <= 0:
        return
    cp = entry.restore_checkpoint
    if cp is not None and cp.completed_steps == start_step and cp.in_progress_step is None:
        return
    _persist_verified_step_checkpoint(entry, record, path, start_step, total_steps)


def _persist_in_progress_checkpoint(
    entry: RollbackEntry,
    record: RollbackRecord,
    path: Path,
    step_idx: int,
    total_steps: int,
) -> None:
    entry.status = "uncertain"
    entry.restore_checkpoint = RestoreCheckpoint(
        total_steps=total_steps,
        completed_steps=step_idx,
        in_progress_step=step_idx,
    )
    entry.error = f"Restore step {step_idx + 1}/{total_steps} in progress"
    save_record_atomic(path, record, _lock_held=True)


def _execute_restore_steps(
    adb: str,
    serial: str,
    entry: RollbackEntry,
    record: RollbackRecord,
    path: Path,
    summary: RollbackSummary,
    start_step: int,
    commands: list[list[str]],
) -> None:
    total_steps = len(commands)
    timeout = _entry_timeout(entry)
    outs: list[str] = []

    _prepare_resume_checkpoint(entry, record, path, start_step, total_steps)

    for step_idx in range(start_step, total_steps):
        _persist_in_progress_checkpoint(entry, record, path, step_idx, total_steps)
        post_obs, post_detail, cmd_error = _run_single_restore_step(
            adb, serial, entry, commands[step_idx], timeout, outs, total_steps
        )
        if post_obs in ("matches_previous", "matches_both"):
            cmd_out = " | ".join(outs) or entry.action
            detail = f"{cmd_out} ({post_detail})" if _is_effective_only_package(entry) else cmd_out
            _mark_restored(entry, summary, detail)
            save_record_atomic(path, record, _lock_held=True)
            return
        if step_idx < total_steps - 1 and post_obs == "matches_intermediate":
            _persist_verified_step_checkpoint(entry, record, path, step_idx + 1, total_steps)
            continue

        _handle_step_failure(
            entry, summary, step_idx, total_steps, post_obs, post_detail, cmd_error
        )
        save_record_atomic(path, record, _lock_held=True)
        return


def _restore_entry(
    adb: str,
    serial: str,
    entry: RollbackEntry,
    record: RollbackRecord,
    path: Path,
    summary: RollbackSummary,
) -> None:
    commands = build_rollback_adb_commands(entry)
    total_steps = len(commands)
    obs, detail = _observe_entry_for_restore(adb, serial, entry, total_steps)
    if entry.restore_checkpoint is None:
        start_step, decision, msg = _resolve_uncheckpointed_restore(obs, detail)
    else:
        start_step, decision, msg = _resolve_checkpointed_restore(
            entry, entry.restore_checkpoint, obs, detail, total_steps
        )

    if decision == "already_restored":
        _mark_restored(entry, summary, msg)
        save_record_atomic(path, record, _lock_held=True)
        return
    if decision == "conflict":
        _mark_rollback_conflict(entry, summary, msg)
        save_record_atomic(path, record, _lock_held=True)
        return
    if decision == "uncertain":
        _mark_rollback_uncertain(entry, summary, msg)
        save_record_atomic(path, record, _lock_held=True)
        return

    assert start_step is not None
    _execute_restore_steps(adb, serial, entry, record, path, summary, start_step, commands)


def execute_rollback_record(
    adb: str,
    record: RollbackRecord,
    path: Path,
    *,
    expected_digest: str | None = None,
) -> RollbackSummary:
    """Lock journal, verify freshness, verify target device, reconcile, and restore entries."""
    with recovery_journal_lock(path):
        _verify_record_freshness(
            path,
            record,
            expected_digest,
            check_content_if_untracked=True,
        )
        serial = require_adb_device(adb, record.device_serial)
        reconcile_record(adb, serial, record, path, _lock_held=True)

        summary = RollbackSummary()
        for entry in reversed(record.entries):
            if entry.status in ("failed", "rolled_back"):
                summary.skipped_unapplied += 1
                summary.outcomes.append(
                    RollbackOutcome(entry=entry, outcome="skipped_unapplied", detail=entry.status)
                )
                continue
            if entry.status not in ("completed", "conflict") and entry.restore_checkpoint is None:
                summary.skipped_uncertain += 1
                summary.outcomes.append(
                    RollbackOutcome(
                        entry=entry,
                        outcome="skipped_uncertain",
                        detail=entry.error or entry.status,
                    )
                )
                continue

            _restore_entry(adb, serial, entry, record, path, summary)

        return summary


def summarize_record_actions(record: RollbackRecord) -> dict[str, int]:
    counts: dict[str, int] = {}
    for entry in record.entries:
        counts[entry.action] = counts.get(entry.action, 0) + 1
    return counts
