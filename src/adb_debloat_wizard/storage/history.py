"""Parameterized SQLite history writes, queries, and pruning."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, cast

from pydantic import ValidationError

from adb_debloat_wizard.history import (
    AuditSnapshot,
    AuditSource,
    AuditSummary,
    DeviceSummary,
    FindingCategory,
    FindingSnapshot,
    PackageSnapshot,
    PackageState,
    ProfileCoverage,
    ProfileSnapshot,
    StoredAuditSnapshot,
    format_utc_timestamp,
)
from adb_debloat_wizard.models import RollbackRecord
from adb_debloat_wizard.recovery import migrate_legacy_rollback_dict
from adb_debloat_wizard.storage.database import (
    AmbiguousIdError,
    RecordNotFoundError,
    StorageError,
    transaction,
)
from adb_debloat_wizard.storage.identity import compute_serial_hmac, resolve_or_create_device


@dataclass(frozen=True, slots=True)
class SaveSnapshotResult:
    audit_id: str
    device_id: str
    device_created: bool
    already_imported: bool


@dataclass(frozen=True, slots=True)
class PrunePreview:
    device_ids: tuple[str, ...]
    audit_count: int
    profile_count: int
    package_count: int
    finding_count: int
    delete_device: bool
    audit_ids: tuple[str, ...] = ()
    selection_digest: str = ""


class PruneSelectionChangedError(StorageError):
    """Raised when the prune selection changed between preview and execution."""

    def __init__(self, message: str, *, current_preview: PrunePreview) -> None:
        super().__init__(message)
        self.current_preview = current_preview


@dataclass(frozen=True, slots=True)
class PruneResult:
    preview: PrunePreview
    deleted_devices: int
    deleted_audits: int


def _insert_snapshot_rows(
    conn: sqlite3.Connection, device_id: str, snapshot: AuditSnapshot
) -> None:
    conn.execute(
        """
        INSERT INTO audits (
            audit_id, device_id, captured_at, recorded_at, source, import_digest,
            wizard_version, android_version, build_fingerprint, provider, model, prompt_template_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            snapshot.audit_id,
            device_id,
            snapshot.captured_at,
            snapshot.recorded_at,
            snapshot.source,
            snapshot.import_digest,
            snapshot.wizard_version,
            snapshot.android_version,
            snapshot.build_fingerprint,
            snapshot.provider,
            snapshot.model,
            snapshot.prompt_template_hash,
        ),
    )
    conn.executemany(
        "INSERT INTO profiles (audit_id, profile_id, coverage) VALUES (?, ?, ?)",
        [(snapshot.audit_id, prof.profile_id, prof.coverage) for prof in snapshot.profiles],
    )
    pkg_rows = [
        (
            snapshot.audit_id,
            prof.profile_id,
            pkg.package,
            pkg.state,
            pkg.enabled_override,
            pkg.version_code,
            pkg.version_name,
        )
        for prof in snapshot.profiles
        for pkg in prof.packages
    ]
    conn.executemany(
        """
        INSERT INTO packages (
            audit_id, profile_id, package, state, enabled_override, version_code, version_name
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        pkg_rows,
    )
    finding_rows = [
        (
            snapshot.audit_id,
            item.profile_id,
            item.package,
            item.category,
            item.risk,
            item.reason,
        )
        for item in snapshot.findings
    ]
    conn.executemany(
        """
        INSERT INTO findings (
            audit_id, profile_id, package, category, risk, reason
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        finding_rows,
    )


def save_audit_snapshot(
    conn: sqlite3.Connection,
    snapshot: AuditSnapshot,
    *,
    serial_hmac: bytes | None = None,
    device_id: str | None = None,
    alias: str | None = None,
) -> SaveSnapshotResult:
    """Persist a complete validated AuditSnapshot atomically in one transaction."""
    if serial_hmac is None and device_id is None:
        raise ValueError("Either serial_hmac or device_id must be provided.")
    with transaction(conn):
        if device_id is not None:
            row = conn.execute(
                "SELECT device_id FROM devices WHERE device_id = ?", (device_id,)
            ).fetchone()
            if row is None:
                raise RecordNotFoundError(f"Unknown device_id: {device_id}")
            resolved_device_id = str(row["device_id"])
            device_created = False
        else:
            assert serial_hmac is not None
            resolved_device_id, device_created = resolve_or_create_device(
                conn,
                serial_hmac,
                created_at=snapshot.recorded_at,
                alias=alias,
            )
        if snapshot.source == "import" and snapshot.import_digest is not None:
            existing = conn.execute(
                "SELECT audit_id FROM audits WHERE device_id = ? AND import_digest = ?",
                (resolved_device_id, snapshot.import_digest),
            ).fetchone()
            if existing is not None:
                return SaveSnapshotResult(
                    audit_id=str(existing["audit_id"]),
                    device_id=resolved_device_id,
                    device_created=False,
                    already_imported=True,
                )
        _insert_snapshot_rows(conn, resolved_device_id, snapshot)
    return SaveSnapshotResult(
        audit_id=snapshot.audit_id,
        device_id=resolved_device_id,
        device_created=device_created,
        already_imported=False,
    )


def _escape_like_prefix(prefix: str) -> str:
    return prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _resolve_id(
    conn: sqlite3.Connection,
    *,
    table: Literal["devices", "audits"],
    column: Literal["device_id", "audit_id"],
    candidate: str,
) -> str:
    token = candidate.strip()
    if not token:
        raise RecordNotFoundError(f"Empty identifier for {table}.")
    exact = conn.execute(
        f"SELECT {column} FROM {table} WHERE {column} = ?",
        (token,),
    ).fetchone()
    if exact is not None:
        return str(exact[0])

    matches = conn.execute(
        f"SELECT {column} FROM {table} WHERE {column} LIKE ? ESCAPE '\\' ORDER BY {column}",
        (_escape_like_prefix(token),),
    ).fetchall()
    if not matches:
        raise RecordNotFoundError(f"No {table[:-1]} matching '{token}'.")
    if len(matches) > 1:
        raise AmbiguousIdError(f"Identifier '{token}' matches {len(matches)} {table}.")
    return str(matches[0][0])


def resolve_device_id(conn: sqlite3.Connection, device_id: str) -> str:
    """Resolve an exact or unambiguous prefix device UUID."""
    return _resolve_id(conn, table="devices", column="device_id", candidate=device_id)


def resolve_audit_id(conn: sqlite3.Connection, audit_id: str) -> str:
    """Resolve an exact or unambiguous prefix audit UUID."""
    return _resolve_id(conn, table="audits", column="audit_id", candidate=audit_id)


def list_devices(conn: sqlite3.Connection) -> list[DeviceSummary]:
    """List recorded devices and derived first/last audit timestamps."""
    rows = conn.execute(
        """
        SELECT
            d.device_id,
            d.alias,
            d.created_at,
            COUNT(a.audit_id) AS audit_count,
            MIN(a.captured_at) AS first_audit_at,
            MAX(a.captured_at) AS last_audit_at
        FROM devices d
        LEFT JOIN audits a ON a.device_id = d.device_id
        GROUP BY d.device_id, d.alias, d.created_at
        ORDER BY (last_audit_at IS NULL) ASC, last_audit_at DESC, d.created_at DESC
        """
    ).fetchall()
    return [
        DeviceSummary(
            device_id=str(row["device_id"]),
            alias=str(row["alias"]) if row["alias"] is not None else None,
            created_at=str(row["created_at"]),
            audit_count=int(row["audit_count"]),
            first_audit_at=str(row["first_audit_at"])
            if row["first_audit_at"] is not None
            else None,
            last_audit_at=str(row["last_audit_at"]) if row["last_audit_at"] is not None else None,
        )
        for row in rows
    ]


def list_audits(
    conn: sqlite3.Connection,
    *,
    device_id: str | None = None,
    limit: int | None = 20,
) -> list[AuditSummary]:
    """List newest first. An explicit None requests the complete history."""
    if limit is None:
        limit = -1  # SQLite's unbounded LIMIT
    elif limit <= 0:
        raise ValueError("limit must be positive.")
    resolved_device = resolve_device_id(conn, device_id) if device_id is not None else None
    where_clause = "WHERE a.device_id = ?" if resolved_device is not None else ""
    params: tuple[object, ...] = (
        (resolved_device, limit) if resolved_device is not None else (limit,)
    )
    rows = conn.execute(
        f"""
        SELECT
            a.audit_id,
            a.device_id,
            d.alias AS device_alias,
            a.captured_at,
            a.recorded_at,
            a.source,
            a.wizard_version,
            a.provider,
            a.model,
            (SELECT COUNT(*) FROM profiles p WHERE p.audit_id = a.audit_id) AS profile_count,
            (SELECT COUNT(*) FROM packages pk WHERE pk.audit_id = a.audit_id) AS package_count,
            (SELECT COUNT(*) FROM findings f WHERE f.audit_id = a.audit_id) AS finding_count
        FROM audits a
        JOIN devices d ON d.device_id = a.device_id
        {where_clause}
        ORDER BY a.captured_at DESC, a.audit_id DESC
        LIMIT ?
        """,
        params,
    ).fetchall()
    return [
        AuditSummary(
            audit_id=str(row["audit_id"]),
            device_id=str(row["device_id"]),
            device_alias=str(row["device_alias"]) if row["device_alias"] is not None else None,
            captured_at=str(row["captured_at"]),
            recorded_at=str(row["recorded_at"]),
            source=cast(AuditSource, str(row["source"])),
            wizard_version=str(row["wizard_version"]),
            provider=str(row["provider"]) if row["provider"] is not None else None,
            model=str(row["model"]) if row["model"] is not None else None,
            profile_count=int(row["profile_count"]),
            package_count=int(row["package_count"]),
            finding_count=int(row["finding_count"]),
        )
        for row in rows
    ]


def _opt_str(value: object) -> str | None:
    return str(value) if value is not None else None


def _opt_int(value: object) -> int | None:
    return int(value) if isinstance(value, int) else None


def _load_profile_snapshots(conn: sqlite3.Connection, audit_id: str) -> tuple[ProfileSnapshot, ...]:
    profile_rows = conn.execute(
        "SELECT profile_id, coverage FROM profiles WHERE audit_id = ? ORDER BY profile_id ASC",
        (audit_id,),
    ).fetchall()
    package_rows = conn.execute(
        """
        SELECT profile_id, package, state, enabled_override, version_code, version_name
        FROM packages
        WHERE audit_id = ?
        ORDER BY profile_id ASC, package ASC
        """,
        (audit_id,),
    ).fetchall()
    pkgs_by_profile: dict[int, list[PackageSnapshot]] = {}
    for row in package_rows:
        pid = int(row["profile_id"])
        pkgs_by_profile.setdefault(pid, []).append(
            PackageSnapshot(
                profile_id=pid,
                package=str(row["package"]),
                state=cast(PackageState, str(row["state"])),
                enabled_override=_opt_str(row["enabled_override"]),
                version_code=_opt_int(row["version_code"]),
                version_name=_opt_str(row["version_name"]),
            )
        )
    return tuple(
        ProfileSnapshot(
            profile_id=int(row["profile_id"]),
            coverage=cast(ProfileCoverage, str(row["coverage"])),
            packages=tuple(pkgs_by_profile.get(int(row["profile_id"]), ())),
        )
        for row in profile_rows
    )


def _load_finding_snapshots(conn: sqlite3.Connection, audit_id: str) -> tuple[FindingSnapshot, ...]:
    finding_rows = conn.execute(
        """
        SELECT profile_id, package, category, risk, reason
        FROM findings
        WHERE audit_id = ?
        ORDER BY profile_id ASC, package ASC, category ASC
        """,
        (audit_id,),
    ).fetchall()
    return tuple(
        FindingSnapshot(
            profile_id=int(row["profile_id"]),
            package=str(row["package"]),
            category=cast(FindingCategory, str(row["category"])),
            risk=str(row["risk"]),
            reason=_opt_str(row["reason"]),
        )
        for row in finding_rows
    )


def get_audit_snapshot(conn: sqlite3.Connection, audit_id: str) -> StoredAuditSnapshot:
    """Load one complete stored audit snapshot by exact ID or unique prefix."""
    resolved_id = resolve_audit_id(conn, audit_id)
    audit_row = conn.execute(
        """
        SELECT a.*, d.alias AS device_alias
        FROM audits a
        JOIN devices d ON d.device_id = a.device_id
        WHERE a.audit_id = ?
        """,
        (resolved_id,),
    ).fetchone()
    if audit_row is None:
        raise RecordNotFoundError(f"Audit not found: {resolved_id}")

    snapshot = AuditSnapshot(
        audit_id=str(audit_row["audit_id"]),
        captured_at=str(audit_row["captured_at"]),
        recorded_at=str(audit_row["recorded_at"]),
        source=cast(AuditSource, str(audit_row["source"])),
        import_digest=_opt_str(audit_row["import_digest"]),
        wizard_version=str(audit_row["wizard_version"]),
        android_version=_opt_str(audit_row["android_version"]),
        build_fingerprint=_opt_str(audit_row["build_fingerprint"]),
        provider=_opt_str(audit_row["provider"]),
        model=_opt_str(audit_row["model"]),
        prompt_template_hash=_opt_str(audit_row["prompt_template_hash"]),
        profiles=_load_profile_snapshots(conn, resolved_id),
        findings=_load_finding_snapshots(conn, resolved_id),
    )
    return StoredAuditSnapshot(
        device_id=str(audit_row["device_id"]),
        device_alias=_opt_str(audit_row["device_alias"]),
        snapshot=snapshot,
    )


def get_latest_two_audits(
    conn: sqlite3.Connection, device_id: str
) -> tuple[StoredAuditSnapshot, StoredAuditSnapshot]:
    """Return (older, newer) snapshots for the latest two audits of a device."""
    resolved_device = resolve_device_id(conn, device_id)
    rows = conn.execute(
        """
        SELECT audit_id
        FROM audits
        WHERE device_id = ?
        ORDER BY captured_at DESC, audit_id DESC
        LIMIT 2
        """,
        (resolved_device,),
    ).fetchall()
    if len(rows) < 2:
        raise RecordNotFoundError(
            f"Device '{resolved_device}' requires at least 2 audits to diff (found {len(rows)})."
        )
    newer = get_audit_snapshot(conn, str(rows[0]["audit_id"]))
    older = get_audit_snapshot(conn, str(rows[1]["audit_id"]))
    return older, newer


def _validate_prune_args(device_id: str | None, before: str | None, delete_device: bool) -> None:
    if delete_device:
        if device_id is None:
            raise ValueError("Deleting a device requires device_id.")
        if before is not None:
            raise ValueError("--delete-device cannot be combined with --before.")
    elif device_id is None and before is None:
        raise ValueError("Specify at least one of device_id or before.")


def _build_prune_where(
    conn: sqlite3.Connection, device_id: str | None, before: str | None
) -> tuple[str | None, str, tuple[object, ...]]:
    resolved_device = resolve_device_id(conn, device_id) if device_id is not None else None
    clauses: list[str] = []
    params: list[object] = []
    if resolved_device is not None:
        clauses.append("device_id = ?")
        params.append(resolved_device)
    if before is not None:
        clauses.append("captured_at < ?")
        params.append(before)
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    return resolved_device, where_sql, tuple(params)


_PRUNE_SQL_CHUNK = 500


def compute_prune_selection_digest(
    *,
    delete_device: bool,
    device_ids: Sequence[str],
    audit_ids: Sequence[str],
) -> str:
    """Compute a deterministic SHA-256 digest over the exact confirmed prune selection."""
    payload = {
        "delete_device": bool(delete_device),
        "device_ids": sorted(set(device_ids)),
        "audit_ids": sorted(set(audit_ids)),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _prune_selection_matches(expected: PrunePreview, current: PrunePreview) -> bool:
    expected_digest = expected.selection_digest or compute_prune_selection_digest(
        delete_device=expected.delete_device,
        device_ids=expected.device_ids,
        audit_ids=expected.audit_ids,
    )
    current_digest = current.selection_digest or compute_prune_selection_digest(
        delete_device=current.delete_device,
        device_ids=current.device_ids,
        audit_ids=current.audit_ids,
    )
    return (
        expected.delete_device == current.delete_device
        and expected.device_ids == current.device_ids
        and expected.audit_ids == current.audit_ids
        and expected_digest == current_digest
    )


def _count_table_for_audit_ids(
    conn: sqlite3.Connection,
    table: Literal["profiles", "packages", "findings"],
    audit_ids: Sequence[str],
) -> int:
    total = 0
    for idx in range(0, len(audit_ids), _PRUNE_SQL_CHUNK):
        chunk = audit_ids[idx : idx + _PRUNE_SQL_CHUNK]
        placeholders = ",".join("?" for _ in chunk)
        total += int(
            conn.execute(
                f"SELECT COUNT(*) FROM {table} WHERE audit_id IN ({placeholders})",
                chunk,
            ).fetchone()[0]
        )
    return total


def _delete_audits_by_ids(conn: sqlite3.Connection, audit_ids: Sequence[str]) -> int:
    deleted = 0
    for idx in range(0, len(audit_ids), _PRUNE_SQL_CHUNK):
        chunk = audit_ids[idx : idx + _PRUNE_SQL_CHUNK]
        placeholders = ",".join("?" for _ in chunk)
        cur = conn.execute(f"DELETE FROM audits WHERE audit_id IN ({placeholders})", chunk)
        deleted += cur.rowcount
    return deleted


def _compute_prune_preview(
    conn: sqlite3.Connection,
    *,
    device_id: str | None = None,
    before: str | None = None,
    delete_device: bool = False,
) -> tuple[PrunePreview, str | None]:
    _validate_prune_args(device_id, before, delete_device)
    resolved_device, where_sql, params = _build_prune_where(conn, device_id, before)
    audit_rows = conn.execute(
        f"SELECT audit_id, device_id FROM audits {where_sql}",
        params,
    ).fetchall()
    audit_ids = tuple(sorted(str(row["audit_id"]) for row in audit_rows))
    if delete_device and resolved_device is not None:
        affected_devices: tuple[str, ...] = (resolved_device,)
    else:
        affected_devices = tuple(sorted({str(row["device_id"]) for row in audit_rows}))
    digest = compute_prune_selection_digest(
        delete_device=delete_device,
        device_ids=affected_devices,
        audit_ids=audit_ids,
    )

    if not audit_ids:
        return (
            PrunePreview(
                device_ids=affected_devices,
                audit_count=0,
                profile_count=0,
                package_count=0,
                finding_count=0,
                delete_device=delete_device,
                audit_ids=(),
                selection_digest=digest,
            ),
            resolved_device,
        )

    profile_count = _count_table_for_audit_ids(conn, "profiles", audit_ids)
    package_count = _count_table_for_audit_ids(conn, "packages", audit_ids)
    finding_count = _count_table_for_audit_ids(conn, "findings", audit_ids)
    return (
        PrunePreview(
            device_ids=affected_devices,
            audit_count=len(audit_ids),
            profile_count=profile_count,
            package_count=package_count,
            finding_count=finding_count,
            delete_device=delete_device,
            audit_ids=audit_ids,
            selection_digest=digest,
        ),
        resolved_device,
    )


def preview_prune(
    conn: sqlite3.Connection,
    *,
    device_id: str | None = None,
    before: str | None = None,
    delete_device: bool = False,
) -> PrunePreview:
    """Count exact history rows affected by a prune or device deletion request."""
    preview, _ = _compute_prune_preview(
        conn, device_id=device_id, before=before, delete_device=delete_device
    )
    return preview


def execute_prune(
    conn: sqlite3.Connection,
    *,
    device_id: str | None = None,
    before: str | None = None,
    delete_device: bool = False,
    expected_preview: PrunePreview | None = None,
) -> PruneResult:
    """Delete matching audits or one entire device within one atomic transaction."""
    with transaction(conn):
        preview, resolved_device = _compute_prune_preview(
            conn, device_id=device_id, before=before, delete_device=delete_device
        )
        if expected_preview is not None and not _prune_selection_matches(expected_preview, preview):
            raise PruneSelectionChangedError(
                "Prune selection changed after confirmation; no rows were deleted.",
                current_preview=preview,
            )
        if delete_device and resolved_device is not None:
            cur = conn.execute("DELETE FROM devices WHERE device_id = ?", (resolved_device,))
            return PruneResult(
                preview=preview,
                deleted_devices=cur.rowcount,
                deleted_audits=preview.audit_count,
            )
        deleted_audits = _delete_audits_by_ids(conn, preview.audit_ids)
        return PruneResult(
            preview=preview,
            deleted_devices=0,
            deleted_audits=deleted_audits,
        )


@dataclass(frozen=True, slots=True)
class RecoveryIndexEntry:
    journal_id: str
    device_id: str
    audit_id: str | None
    source_path: str
    source_digest: str
    last_observed_status: str
    entry_count: int
    source_missing: bool
    sync_time: str


@dataclass(frozen=True, slots=True)
class RecoverySyncResult:
    indexed: int
    missing_flagged: int
    skipped_invalid: int


def _parse_recovery_journal_readonly(path: Path) -> tuple[RollbackRecord, str] | None:
    try:
        raw_bytes = path.read_bytes()
        data = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(data, dict):
            return None
        if data.get("schema_version") == 2:
            record = RollbackRecord.model_validate(data)
        else:
            migrated = migrate_legacy_rollback_dict(data)
            record = RollbackRecord.model_validate(migrated)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValidationError, ValueError):
        return None
    digest = hashlib.sha256(raw_bytes).hexdigest()
    return record, digest


def _summarize_journal_status(record: RollbackRecord) -> str:
    statuses = {entry.status for entry in record.entries}
    if not statuses:
        return "empty"
    for candidate in ("conflict", "uncertain", "pending", "failed"):
        if candidate in statuses:
            return candidate
    if statuses == {"rolled_back"}:
        return "rolled_back"
    return "completed"


def _upsert_recovery_entry(
    conn: sqlite3.Connection,
    *,
    path: Path,
    record: RollbackRecord,
    source_digest: str,
    key: bytes,
    sync_time: str,
    audit_id: str | None,
) -> None:
    serial_hmac = compute_serial_hmac(record.device_serial, key)
    device_id, _ = resolve_or_create_device(conn, serial_hmac, created_at=sync_time)
    resolved_path = str(path.resolve())
    journal_id = path.stem
    status = _summarize_journal_status(record)
    conn.execute(
        """
        INSERT INTO recovery_index(
            journal_id, device_id, audit_id, source_path, source_digest,
            last_observed_status, entry_count, source_missing, sync_time
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
        ON CONFLICT(journal_id) DO UPDATE SET
            device_id = excluded.device_id,
            audit_id = COALESCE(excluded.audit_id, recovery_index.audit_id),
            source_path = excluded.source_path,
            source_digest = excluded.source_digest,
            last_observed_status = excluded.last_observed_status,
            entry_count = excluded.entry_count,
            source_missing = 0,
            sync_time = excluded.sync_time
        """,
        (
            journal_id,
            device_id,
            audit_id,
            resolved_path,
            source_digest,
            status,
            len(record.entries),
            sync_time,
        ),
    )


def sync_recovery_index(
    conn: sqlite3.Connection,
    recovery_dir: Path,
    *,
    key: bytes,
    audit_id: str | None = None,
) -> RecoverySyncResult:
    """Rebuild/refresh recovery_index from validated rollback_*.json files without touching JSON files."""
    sync_time = format_utc_timestamp()
    files = sorted(recovery_dir.glob("rollback_*.json")) if recovery_dir.is_dir() else []
    parsed_entries: list[tuple[Path, RollbackRecord, str]] = []
    skipped_invalid = 0
    for path in files:
        if not path.is_file():
            continue
        parsed = _parse_recovery_journal_readonly(path)
        if parsed is None:
            skipped_invalid += 1
            continue
        parsed_entries.append((path, parsed[0], parsed[1]))

    with transaction(conn):
        for path, record, source_digest in parsed_entries:
            _upsert_recovery_entry(
                conn,
                path=path,
                record=record,
                source_digest=source_digest,
                key=key,
                sync_time=sync_time,
                audit_id=audit_id,
            )
        rows = conn.execute("SELECT journal_id, source_path FROM recovery_index").fetchall()
        missing_ids = [
            str(row["journal_id"]) for row in rows if not Path(str(row["source_path"])).exists()
        ]
        if missing_ids:
            placeholders = ",".join("?" for _ in missing_ids)
            conn.execute(
                f"UPDATE recovery_index SET source_missing = 1, sync_time = ? "
                f"WHERE journal_id IN ({placeholders})",
                [sync_time, *missing_ids],
            )
    return RecoverySyncResult(
        indexed=len(parsed_entries),
        missing_flagged=len(missing_ids),
        skipped_invalid=skipped_invalid,
    )


def list_recovery_index(
    conn: sqlite3.Connection,
    *,
    device_id: str | None = None,
    limit: int = 50,
) -> list[RecoveryIndexEntry]:
    """List indexed recovery transaction summaries, flagging missing source files."""
    sql = (
        "SELECT journal_id, device_id, audit_id, source_path, source_digest, "
        "last_observed_status, entry_count, source_missing, sync_time FROM recovery_index"
    )
    params: list[object] = []
    if device_id is not None:
        resolved = resolve_device_id(conn, device_id)
        sql += " WHERE device_id = ?"
        params.append(resolved)
    sql += " ORDER BY sync_time DESC, journal_id DESC LIMIT ?"
    params.append(limit)
    rows = conn.execute(sql, params).fetchall()
    return [
        RecoveryIndexEntry(
            journal_id=str(row["journal_id"]),
            device_id=str(row["device_id"]),
            audit_id=_opt_str(row["audit_id"]),
            source_path=str(row["source_path"]),
            source_digest=str(row["source_digest"]),
            last_observed_status=str(row["last_observed_status"]),
            entry_count=int(row["entry_count"]),
            source_missing=bool(row["source_missing"])
            or not Path(str(row["source_path"])).exists(),
            sync_time=str(row["sync_time"]),
        )
        for row in rows
    ]
