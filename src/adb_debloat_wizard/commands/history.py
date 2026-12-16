"""Offline history, diff, import, and SQLite database maintenance commands."""

from __future__ import annotations

import argparse
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

import questionary

from adb_debloat_wizard.diff import DiffDeviceMismatchError, diff_snapshots
from adb_debloat_wizard.history import AuditSnapshot, build_audit_snapshot, parse_prune_cutoff
from adb_debloat_wizard.i18n import console, t
from adb_debloat_wizard.models import AuditReport, DumpMetadata
from adb_debloat_wizard.presentation import (
    print_audit_detail,
    print_db_check,
    print_devices_table,
    print_diff_summary,
    print_history_table,
    print_prune_preview,
    print_recovery_index_table,
)
from adb_debloat_wizard.recovery import EXIT_ERROR
from adb_debloat_wizard.storage import (
    CURRENT_SCHEMA_VERSION,
    BackupExistsError,
    PrunePreview,
    PruneResult,
    PruneSelectionChangedError,
    SaveSnapshotResult,
    SchemaVersionError,
    StorageError,
    backup_database,
    check_database,
    compute_serial_hmac,
    connect_read_only,
    connect_read_write,
    ensure_schema,
    execute_prune,
    get_audit_snapshot,
    get_latest_two_audits,
    list_audits,
    list_devices,
    list_recovery_index,
    load_installation_key_readonly,
    load_or_create_installation_key,
    preview_prune,
    resolve_db_path,
    resolve_device_id,
    resolve_key_path,
    save_audit_snapshot,
    sync_recovery_index,
)


def _missing_key_hint(db_override: Path | None) -> Path | None:
    db_path = resolve_db_path(db_override)
    key_path = resolve_key_path(data_dir=db_path.parent if db_override is not None else None)
    try:
        key = load_installation_key_readonly(key_path)
    except StorageError:
        return key_path
    return key_path if key is None else None


def _open_readonly_checked(db_override: Path | None) -> sqlite3.Connection:
    db_path = resolve_db_path(db_override)
    conn = connect_read_only(db_path)
    try:
        row = conn.execute("PRAGMA user_version").fetchone()
        version = int(row[0]) if row is not None else 0
        if version > CURRENT_SCHEMA_VERSION:
            raise SchemaVersionError(
                f"Database schema version {version} is newer than supported v{CURRENT_SCHEMA_VERSION}."
            )
    except Exception:
        conn.close()
        raise
    return conn


def run_devices_command(args: argparse.Namespace) -> None:
    db_path = resolve_db_path(args.db)
    if not db_path.exists():
        print_devices_table([])
        return
    try:
        with closing(_open_readonly_checked(args.db)) as conn:
            devices = list_devices(conn)
    except (StorageError, sqlite3.Error, OSError) as exc:
        console.print(t("history.db_error", error=exc))
        sys.exit(EXIT_ERROR)
    print_devices_table(devices, missing_key_path=_missing_key_hint(args.db))


def run_history_command(args: argparse.Namespace) -> None:
    db_path = resolve_db_path(args.db)
    if not db_path.exists():
        print_history_table([])
        return
    try:
        with closing(_open_readonly_checked(args.db)) as conn:
            audits = list_audits(conn, device_id=args.device, limit=args.limit)
    except (StorageError, sqlite3.Error, OSError, ValueError) as exc:
        console.print(t("history.db_error", error=exc))
        sys.exit(EXIT_ERROR)
    print_history_table(audits, missing_key_path=_missing_key_hint(args.db))


def run_show_command(args: argparse.Namespace) -> None:
    db_path = resolve_db_path(args.db)
    if not db_path.exists():
        console.print(t("history.db_not_found", path=db_path))
        sys.exit(EXIT_ERROR)
    try:
        with closing(_open_readonly_checked(args.db)) as conn:
            stored = get_audit_snapshot(conn, args.audit_id)
    except (StorageError, sqlite3.Error, OSError) as exc:
        console.print(t("history.db_error", error=exc))
        sys.exit(EXIT_ERROR)
    print_audit_detail(stored, missing_key_path=_missing_key_hint(args.db))


def _validate_diff_args(args: argparse.Namespace) -> bool:
    if args.last:
        return args.device is not None and not args.audit_ids
    return args.device is None and len(args.audit_ids) == 2


def run_diff_command(args: argparse.Namespace) -> None:
    db_path = resolve_db_path(args.db)
    if not db_path.exists():
        console.print(t("history.db_not_found", path=db_path))
        sys.exit(EXIT_ERROR)
    if not _validate_diff_args(args):
        console.print(t("diff.invalid_args"))
        sys.exit(EXIT_ERROR)
    try:
        with closing(_open_readonly_checked(args.db)) as conn:
            if args.last:
                assert args.device is not None
                before, after = get_latest_two_audits(conn, args.device)
            else:
                before = get_audit_snapshot(conn, args.audit_ids[0])
                after = get_audit_snapshot(conn, args.audit_ids[1])
        diff = diff_snapshots(before, after)
    except (StorageError, DiffDeviceMismatchError, sqlite3.Error, OSError) as exc:
        console.print(t("history.db_error", error=exc))
        sys.exit(EXIT_ERROR)
    print_diff_summary(diff)


def _run_db_check(args: argparse.Namespace) -> None:
    db_path = resolve_db_path(args.db)
    if not db_path.exists():
        console.print(t("history.db_not_found", path=db_path))
        sys.exit(EXIT_ERROR)
    key_path = resolve_key_path(data_dir=db_path.parent if args.db is not None else None)
    try:
        report = check_database(db_path, key_path=key_path)
    except (StorageError, sqlite3.Error, OSError) as exc:
        console.print(t("history.db_error", error=exc))
        sys.exit(EXIT_ERROR)
    print_db_check(report)
    if not report.ok:
        sys.exit(EXIT_ERROR)


def _run_db_backup(args: argparse.Namespace) -> None:
    db_path = resolve_db_path(args.db)
    if not db_path.exists():
        console.print(t("history.db_not_found", path=db_path))
        sys.exit(EXIT_ERROR)
    key_path = resolve_key_path(data_dir=db_path.parent if args.db is not None else None)
    try:
        report = backup_database(db_path, args.output_path, key_path=key_path)
    except BackupExistsError:
        console.print(t("db.backup_exists", path=args.output_path))
        sys.exit(EXIT_ERROR)
    except (StorageError, sqlite3.Error, OSError) as exc:
        console.print(t("history.db_error", error=exc))
        sys.exit(EXIT_ERROR)
    console.print(
        t(
            "db.backup_saved",
            path=report.db_path,
            devices=report.device_count,
            audits=report.audit_count,
        )
    )


def _preview_prune_readonly(args: argparse.Namespace, cutoff: str | None) -> PrunePreview:
    with closing(_open_readonly_checked(args.db)) as ro_conn:
        return preview_prune(
            ro_conn,
            device_id=args.device,
            before=cutoff,
            delete_device=args.delete_device,
        )


def _execute_confirmed_prune(
    db_path: Path,
    args: argparse.Namespace,
    cutoff: str | None,
    expected_preview: PrunePreview,
) -> PruneResult:
    conn, _ = connect_read_write(db_path)
    try:
        ensure_schema(conn, db_path=db_path)
        return execute_prune(
            conn,
            device_id=args.device,
            before=cutoff,
            delete_device=args.delete_device,
            expected_preview=expected_preview,
        )
    finally:
        conn.close()


def _prune_has_targets(preview: PrunePreview, *, delete_device: bool) -> bool:
    return preview.audit_count > 0 or bool(delete_device and preview.device_ids)


def _run_db_prune(args: argparse.Namespace) -> None:
    db_path = resolve_db_path(args.db)
    if not db_path.exists():
        console.print(t("history.db_not_found", path=db_path))
        sys.exit(EXIT_ERROR)
    try:
        cutoff = parse_prune_cutoff(args.before) if args.before is not None else None
        preview = _preview_prune_readonly(args, cutoff)
    except (StorageError, sqlite3.Error, OSError, ValueError) as exc:
        console.print(t("history.db_error", error=exc))
        sys.exit(EXIT_ERROR)

    while True:
        print_prune_preview(preview, cutoff=cutoff, dry_run=args.dry_run)
        if args.dry_run or not _prune_has_targets(preview, delete_device=args.delete_device):
            return
        if not questionary.confirm(t("db.prune_confirm"), default=False).ask():
            console.print(t("db.prune_cancelled"))
            return
        try:
            result = _execute_confirmed_prune(db_path, args, cutoff, preview)
            break
        except PruneSelectionChangedError as changed:
            console.print(t("db.prune_selection_changed"))
            preview = changed.current_preview
        except (StorageError, sqlite3.Error, OSError, ValueError) as exc:
            console.print(t("history.db_error", error=exc))
            sys.exit(EXIT_ERROR)

    console.print(t("db.prune_done", devices=result.deleted_devices, audits=result.deleted_audits))
    console.print(t("db.prune_survivors_notice"))


def _resolve_import_serial(audit_dir: Path, serial_arg: str | None) -> str | None:
    if serial_arg:
        return serial_arg
    meta_path = audit_dir / "dump_meta.json"
    if meta_path.is_file():
        meta = DumpMetadata.model_validate_json(meta_path.read_text(encoding="utf-8"))
        return meta.device_serial
    return None


def _load_validated_import_snapshot(args: argparse.Namespace) -> AuditSnapshot:
    if not args.audit_dir.is_dir() or not args.report_json.is_file():
        console.print(t("history.import_missing_files"))
        sys.exit(EXIT_ERROR)
    try:
        report = AuditReport.model_validate_json(
            args.report_json.read_text(encoding="utf-8"),
            context={"audit_dir": args.audit_dir},
        )
        return build_audit_snapshot(
            args.audit_dir,
            report,
            source="import",
            captured_at=args.captured_at,
        )
    except (OSError, ValueError) as exc:
        console.print(t("history.import_invalid", error=exc))
        sys.exit(EXIT_ERROR)


def _save_imported_snapshot(
    args: argparse.Namespace, snapshot: AuditSnapshot
) -> SaveSnapshotResult:
    db_path = resolve_db_path(args.db)
    key_path = resolve_key_path(data_dir=db_path.parent if args.db is not None else None)
    serial = _resolve_import_serial(args.audit_dir, args.serial) if not args.device else None
    if not args.device and not serial:
        console.print(t("history.import_missing_device"))
        sys.exit(EXIT_ERROR)
    if not args.device:
        assert serial is not None
        key = load_or_create_installation_key(key_path, db_path=db_path)
        serial_hmac: bytes | None = compute_serial_hmac(serial, key)
    else:
        serial_hmac = None
    conn, _ = connect_read_write(db_path)
    with closing(conn):
        ensure_schema(conn, db_path=db_path)
        if args.device:
            return save_audit_snapshot(
                conn, snapshot, device_id=resolve_device_id(conn, args.device)
            )
        return save_audit_snapshot(conn, snapshot, serial_hmac=serial_hmac)


def run_import_command(args: argparse.Namespace) -> None:
    snapshot = _load_validated_import_snapshot(args)
    try:
        result = _save_imported_snapshot(args, snapshot)
    except (StorageError, sqlite3.Error, OSError, ValueError) as exc:
        console.print(t("history.db_error", error=exc))
        sys.exit(EXIT_ERROR)

    msg_key = "history.import_duplicate" if result.already_imported else "history.import_saved"
    console.print(t(msg_key, audit_id=result.audit_id, device_id=result.device_id))


def _run_db_sync_recovery(args: argparse.Namespace) -> None:
    db_path = resolve_db_path(args.db)
    key_path = resolve_key_path(data_dir=db_path.parent if args.db is not None else None)
    try:
        key = load_or_create_installation_key(key_path, db_path=db_path)
        conn, _ = connect_read_write(db_path)
        with closing(conn):
            ensure_schema(conn, db_path=db_path)
            res = sync_recovery_index(conn, args.recovery_dir, key=key)
    except (StorageError, sqlite3.Error, OSError) as exc:
        console.print(t("history.db_error", error=exc))
        sys.exit(EXIT_ERROR)
    console.print(
        t(
            "db.recovery_synced",
            indexed=res.indexed,
            missing=res.missing_flagged,
            skipped=res.skipped_invalid,
        )
    )


def _run_db_recovery_index(args: argparse.Namespace) -> None:
    db_path = resolve_db_path(args.db)
    if not db_path.exists():
        console.print(t("history.db_not_found", path=db_path))
        sys.exit(EXIT_ERROR)
    try:
        with closing(_open_readonly_checked(args.db)) as conn:
            entries = list_recovery_index(conn, device_id=args.device, limit=args.limit)
    except (StorageError, sqlite3.Error, OSError) as exc:
        console.print(t("history.db_error", error=exc))
        sys.exit(EXIT_ERROR)
    print_recovery_index_table(entries)


def run_db_command(args: argparse.Namespace) -> None:
    handlers = {
        "check": _run_db_check,
        "backup": _run_db_backup,
        "prune": _run_db_prune,
        "sync-recovery": _run_db_sync_recovery,
        "recovery-index": _run_db_recovery_index,
    }
    handlers[args.db_command](args)
