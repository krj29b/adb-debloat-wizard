"""Local installation key management and HMAC-SHA-256 device matching."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from pathlib import Path
from uuid import uuid4

from adb_debloat_wizard.storage.database import (
    MissingIdentityKeyError,
    StorageError,
    ensure_private_dir,
    restrict_file_permissions,
)

SERIAL_HMAC_DOMAIN_V1 = b"adb-debloat-wizard:device-serial:v1\x00"
KEY_BYTES = 32
_KEY_HEX_LEN = KEY_BYTES * 2


def _parse_hex_key(raw_text: str, key_path: Path) -> bytes:
    stripped = raw_text.strip()
    if len(stripped) != _KEY_HEX_LEN:
        raise StorageError(f"Invalid installation key length in {key_path}")
    try:
        key = bytes.fromhex(stripped)
    except ValueError as exc:
        raise StorageError(f"Invalid hex installation key in {key_path}") from exc
    if len(key) != KEY_BYTES:
        raise StorageError(f"Invalid installation key byte length in {key_path}")
    return key


def load_installation_key_readonly(key_path: Path) -> bytes | None:
    """Load an existing installation key without creating one."""
    if not key_path.exists():
        return None
    return _parse_hex_key(key_path.read_text(encoding="utf-8"), key_path)


def _wait_for_concurrent_key(key_path: Path) -> bytes:
    deadline = time.monotonic() + 0.5
    while True:
        raw_text = key_path.read_text(encoding="utf-8")
        if len(raw_text.strip()) >= _KEY_HEX_LEN:
            return _parse_hex_key(raw_text, key_path)
        if time.monotonic() >= deadline:
            return _parse_hex_key(raw_text, key_path)
        time.sleep(0.01)


def load_or_create_installation_key(key_path: Path, *, db_path: Path | None = None) -> bytes:
    """Load the installation key or atomically create it on first write."""
    if key_path.exists():
        return _wait_for_concurrent_key(key_path)

    if db_path is not None and db_path.exists() and db_path.stat().st_size > 0:
        raise MissingIdentityKeyError(
            f"Database {db_path} exists but installation key {key_path} is missing. "
            "Restore the original key before writing new live captures."
        )

    ensure_private_dir(key_path.parent)
    raw_key = secrets.token_bytes(KEY_BYTES)
    try:
        fd = os.open(key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        return _wait_for_concurrent_key(key_path)

    try:
        os.write(fd, raw_key.hex().encode("ascii"))
        os.fsync(fd)
    finally:
        os.close(fd)
    restrict_file_permissions(key_path)
    return raw_key


def compute_serial_hmac(serial: str, key: bytes) -> bytes:
    """Compute the 32-byte versioned HMAC-SHA-256 of an exact verified ADB serial."""
    if not serial.strip():
        raise ValueError("Device serial must not be blank.")
    if len(key) != KEY_BYTES:
        raise ValueError("Installation key must be 32 bytes.")
    return hmac.new(key, SERIAL_HMAC_DOMAIN_V1 + serial.encode("utf-8"), hashlib.sha256).digest()


def resolve_or_create_device(
    conn: sqlite3.Connection,
    serial_hmac: bytes,
    *,
    created_at: str,
    alias: str | None = None,
) -> tuple[str, bool]:
    """Resolve an existing device UUID by serial HMAC or insert a new device row."""
    if len(serial_hmac) != KEY_BYTES:
        raise ValueError("serial_hmac must be 32 bytes.")
    row = conn.execute(
        "SELECT device_id FROM devices WHERE serial_hmac = ?",
        (serial_hmac,),
    ).fetchone()
    if row is not None:
        return str(row["device_id"]), False

    device_id = str(uuid4())
    conn.execute(
        "INSERT INTO devices (device_id, serial_hmac, alias, created_at) VALUES (?, ?, ?, ?)",
        (device_id, serial_hmac, alias, created_at),
    )
    return device_id, True
