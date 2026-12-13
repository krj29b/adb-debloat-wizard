"""Durable recovery journals, strict validation, legacy migration, and reconciliation."""

from __future__ import annotations

import json
import os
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
    build_rollback_adb_commands,
    read_appop_mode,
    read_package_state,
    read_setting_state,
    read_standby_bucket,
    require_adb_device,
    run_adb,
)
from adb_debloat_wizard.models import (
    AppOpsRollbackEntry,
    DisableUserRollbackEntry,
    RollbackEntry,
    RollbackRecord,
    SettingRollbackEntry,
    StandbyBucketRollbackEntry,
    UninstallUserRollbackEntry,
)

DEFAULT_RECOVERY_DIR = Path("audits") / "recovery"

_LEGACY_TOP_KEYS = frozenset({"created_at", "device_serial", "entries"})
_LEGACY_ENTRY_KEYS = frozenset(
    {"action", "package", "profile", "op", "namespace", "key", "previous_value"}
)


@dataclass(frozen=True, slots=True)
class RollbackOutcome:
    entry: RollbackEntry
    outcome: Literal["restored", "skipped_unapplied", "skipped_uncertain", "failed"]
    detail: str = ""


@dataclass(slots=True)
class RollbackSummary:
    restored: int = 0
    skipped_unapplied: int = 0
    skipped_uncertain: int = 0
    failed: int = 0
    outcomes: list[RollbackOutcome] = field(default_factory=list)


def discover_latest_recovery_file(recovery_dir: Path = DEFAULT_RECOVERY_DIR) -> Path | None:
    """Find the newest rollback_*.json inside the dedicated recovery directory only."""
    if not recovery_dir.is_dir():
        return None
    candidates = [p for p in recovery_dir.glob("rollback_*.json") if p.is_file()]
    if not candidates:
        return None
    return max(candidates, key=lambda p: p.stat().st_mtime)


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
            with path.open("x", encoding="utf-8") as fh:
                fh.write(record.model_dump_json(indent=2))
                fh.flush()
                os.fsync(fh.fileno())
            return path, record
        except FileExistsError:
            continue

    raise RuntimeError("Failed to allocate unique recovery transaction file")


def save_record_atomic(path: Path, record: RollbackRecord) -> None:
    """Persist a recovery record atomically via exclusive temp file + fsync + replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{uuid4().hex[:8]}.tmp")
    try:
        with tmp_path.open("x", encoding="utf-8") as fh:
            fh.write(record.model_dump_json(indent=2))
            fh.flush()
            os.fsync(fh.fileno())
        tmp_path.replace(path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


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
    raw: object = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Rollback file must contain a JSON object")
    if "schema_version" in raw:
        return RollbackRecord.model_validate(raw)
    migrated = migrate_legacy_rollback_dict(raw)
    return RollbackRecord.model_validate(migrated)


def _match_disable_state(
    adb: str,
    serial: str,
    entry: DisableUserRollbackEntry,
    target: Literal["previous", "intended"],
) -> Literal["matches", "mismatch", "unknown"]:
    uid = entry.profile.removeprefix("u")
    expected = entry.previous_state if target == "previous" else entry.intended_state
    state = read_package_state(adb, serial, uid, entry.package)
    if state.status == "unknown":
        return "unknown"
    if state.status == "value" and state.value == expected:
        return "matches"
    return "mismatch"


def _match_uninstall_state(
    adb: str,
    serial: str,
    entry: UninstallUserRollbackEntry,
    target: Literal["previous", "intended"],
) -> Literal["matches", "mismatch", "unknown"]:
    uid = entry.profile.removeprefix("u")
    expected = entry.previous_state if target == "previous" else entry.intended_state
    state = read_package_state(adb, serial, uid, entry.package)
    if state.status == "unknown":
        return "unknown"
    if state.status == "value" and state.value == expected:
        return "matches"
    if target == "intended" and state.status == "absent":
        return "matches"
    return "mismatch"


def _match_appop_state(
    adb: str,
    serial: str,
    entry: AppOpsRollbackEntry,
    target: Literal["previous", "intended"],
) -> Literal["matches", "mismatch", "unknown"]:
    uid = entry.profile.removeprefix("u")
    expected = entry.previous_mode if target == "previous" else entry.intended_mode
    state = read_appop_mode(adb, serial, uid, entry.package, entry.op)
    if state.status != "value":
        return "unknown"
    return "matches" if state.value == expected else "mismatch"


def _match_standby_state(
    adb: str,
    serial: str,
    entry: StandbyBucketRollbackEntry,
    target: Literal["previous", "intended"],
) -> Literal["matches", "mismatch", "unknown"]:
    uid = entry.profile.removeprefix("u")
    expected = entry.previous_bucket if target == "previous" else entry.intended_bucket
    state = read_standby_bucket(adb, serial, uid, entry.package)
    if state.status != "value":
        return "unknown"
    return "matches" if state.value == expected else "mismatch"


def _match_setting_state(
    adb: str,
    serial: str,
    entry: SettingRollbackEntry,
    target: Literal["previous", "intended"],
) -> Literal["matches", "mismatch", "unknown"]:
    state = read_setting_state(adb, serial, entry.namespace, entry.key)
    if state.status == "unknown":
        return "unknown"
    if target == "intended":
        if state.status == "value" and state.value == entry.intended_value:
            return "matches"
        return "mismatch"
    if not entry.previous_present:
        return "matches" if state.status == "absent" else "mismatch"
    if state.status == "value" and state.value == entry.previous_value:
        return "matches"
    return "mismatch"


def check_entry_live_match(
    adb: str,
    serial: str,
    entry: RollbackEntry,
    target: Literal["previous", "intended"],
) -> Literal["matches", "mismatch", "unknown"]:
    """Compare live device state against an entry's previous or intended state."""
    match entry:
        case DisableUserRollbackEntry():
            return _match_disable_state(adb, serial, entry, target)
        case UninstallUserRollbackEntry():
            return _match_uninstall_state(adb, serial, entry, target)
        case AppOpsRollbackEntry():
            return _match_appop_state(adb, serial, entry, target)
        case StandbyBucketRollbackEntry():
            return _match_standby_state(adb, serial, entry, target)
        case SettingRollbackEntry():
            return _match_setting_state(adb, serial, entry, target)
        case _:
            raise ValueError(f"Unsupported rollback entry: {entry!r}")


def _reconcile_entry(adb: str, serial: str, entry: RollbackEntry, error_hint: str) -> None:
    if check_entry_live_match(adb, serial, entry, "intended") == "matches":
        entry.status = "completed"
        entry.error = None
        return
    if check_entry_live_match(adb, serial, entry, "previous") == "matches":
        entry.status = "failed"
        entry.error = error_hint
        return
    entry.status = "uncertain"
    entry.error = error_hint


def reconcile_record(adb: str, serial: str, record: RollbackRecord, path: Path) -> RollbackRecord:
    """Reconcile any pending or uncertain entries against live device state."""
    changed = False
    for entry in record.entries:
        if entry.status not in ("pending", "uncertain"):
            continue
        changed = True
        _reconcile_entry(
            adb,
            serial,
            entry,
            entry.error or "Reconciled: change was not applied",
        )
    if changed:
        save_record_atomic(path, record)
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
        """Persist pending entry, run ADB write, verify live state, and persist outcome."""
        path, record = self.ensure_initialized()
        entry.status = "pending"
        entry.error = None
        record.entries.append(entry)
        save_record_atomic(path, record)

        try:
            run_adb(adb, write_args, serial=self.device_serial, timeout=timeout)
        except AdbTimeoutError as exc:
            _reconcile_entry(adb, self.device_serial, entry, str(exc))
            save_record_atomic(path, record)
            return entry
        except RuntimeError as exc:
            _reconcile_entry(adb, self.device_serial, entry, str(exc))
            save_record_atomic(path, record)
            return entry

        match = check_entry_live_match(adb, self.device_serial, entry, "intended")
        if match == "matches":
            entry.status = "completed"
            entry.error = None
        elif match == "mismatch":
            entry.status = "failed"
            entry.error = "Post-write verification did not observe intended state"
        else:
            entry.status = "uncertain"
            entry.error = "Post-write state could not be read"

        save_record_atomic(path, record)
        return entry


def _entry_timeout(entry: RollbackEntry) -> float:
    if isinstance(entry, DisableUserRollbackEntry | UninstallUserRollbackEntry):
        return ADB_TIMEOUT_PACKAGE
    return ADB_TIMEOUT_QUICK


def _restore_completed_entry(
    adb: str, serial: str, entry: RollbackEntry, summary: RollbackSummary
) -> None:
    try:
        outs: list[str] = []
        timeout = _entry_timeout(entry)
        for cmd in build_rollback_adb_commands(entry):
            outs.append(run_adb(adb, cmd, serial=serial, timeout=timeout).strip())
    except RuntimeError as exc:
        entry.status = "uncertain"
        entry.error = str(exc)
        summary.failed += 1
        summary.outcomes.append(RollbackOutcome(entry=entry, outcome="failed", detail=str(exc)))
        return

    verified = check_entry_live_match(adb, serial, entry, "previous")
    if verified == "matches":
        entry.status = "rolled_back"
        entry.error = None
        summary.restored += 1
        summary.outcomes.append(
            RollbackOutcome(
                entry=entry,
                outcome="restored",
                detail=" | ".join(o for o in outs if o) or entry.action,
            )
        )
        return

    msg = (
        "Post-rollback verification failed"
        if verified == "mismatch"
        else "Post-rollback state unreadable"
    )
    entry.status = "uncertain"
    entry.error = msg
    summary.failed += 1
    summary.outcomes.append(RollbackOutcome(entry=entry, outcome="failed", detail=msg))


def execute_rollback_record(adb: str, record: RollbackRecord, path: Path) -> RollbackSummary:
    """Verify target device, reconcile pending entries, and restore completed entries."""
    serial = require_adb_device(adb, record.device_serial)
    reconcile_record(adb, serial, record, path)

    summary = RollbackSummary()
    for entry in reversed(record.entries):
        if entry.status in ("failed", "rolled_back"):
            summary.skipped_unapplied += 1
            summary.outcomes.append(
                RollbackOutcome(entry=entry, outcome="skipped_unapplied", detail=entry.status)
            )
            continue
        if entry.status != "completed":
            summary.skipped_uncertain += 1
            summary.outcomes.append(
                RollbackOutcome(
                    entry=entry,
                    outcome="skipped_uncertain",
                    detail=entry.error or entry.status,
                )
            )
            continue

        _restore_completed_entry(adb, serial, entry, summary)
        save_record_atomic(path, record)

    return summary


def summarize_record_actions(record: RollbackRecord) -> dict[str, int]:
    counts: dict[str, int] = {}
    for entry in record.entries:
        counts[entry.action] = counts.get(entry.action, 0) + 1
    return counts
