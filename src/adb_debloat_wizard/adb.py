"""ADB device discovery, strict state readers, and read-only Android state dumping."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, cast
from uuid import uuid4

import questionary
from rich.panel import Panel

from adb_debloat_wizard.i18n import console, t
from adb_debloat_wizard.models import (
    PACKAGE_PATTERN,
    AppOpMode,
    AppOpsRollbackEntry,
    DisableUserRollbackEntry,
    DumpMetadata,
    RollbackEntry,
    SettingNamespace,
    SettingRollbackEntry,
    StandbyBucket,
    StandbyBucketRollbackEntry,
    UninstallUserRollbackEntry,
)

ADB_TIMEOUT_QUICK = 10.0
ADB_TIMEOUT_PACKAGE = 30.0
ADB_TIMEOUT_DUMP = 60.0

_ERROR_MARKERS = (
    "securityexception",
    "permission denial",
    "unknown command",
    "invalid namespace",
    "cmd: can't find service",
    "failure [",
)
_WORD_ERROR_RE = re.compile(r"(?:^|\s)(?:error|exception):")

VALID_APPOP_MODES: frozenset[str] = frozenset({"allow", "ignore", "deny", "default", "foreground"})

STANDBY_BUCKET_CODES: dict[str, StandbyBucket] = {
    "5": "exempted",
    "10": "active",
    "20": "working_set",
    "30": "frequent",
    "40": "rare",
    "45": "restricted",
}
VALID_STANDBY_BUCKETS: frozenset[str] = frozenset(STANDBY_BUCKET_CODES.values())

type PackageEnabledState = Literal[
    "default", "enabled", "disabled", "disabled_user", "disabled_until_used"
]
PACKAGE_ENABLED_STATE_CODES: dict[str, PackageEnabledState] = {
    "0": "default",
    "1": "enabled",
    "2": "disabled",
    "3": "disabled_user",
    "4": "disabled_until_used",
}


class AdbTimeoutError(RuntimeError):
    """Raised when an ADB subprocess exceeds its operation timeout."""


class DeviceTargetError(RuntimeError):
    """Raised when a required target device is missing, unauthorized, or mismatched."""


@dataclass(frozen=True, slots=True)
class AdbCommandResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


@dataclass(frozen=True, slots=True)
class ReadState[T]:
    """Tri-state observation distinguishing a verified value, confirmed absence, or unknown."""

    status: Literal["value", "absent", "unknown"]
    value: T | None = None
    error: str | None = None


def _coerce_output(raw: str | bytes | None) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return raw


def _looks_like_adb_error(text: str) -> bool:
    low = text.strip().lower()
    return any(marker in low for marker in _ERROR_MARKERS) or bool(_WORD_ERROR_RE.search(low))


def find_adb() -> str:
    adb = shutil.which("adb")
    if not adb:
        console.print(t("errors.adb_not_found"))
        sys.exit(1)
    return adb


def run_adb_result(
    adb: str,
    args: list[str],
    serial: str | None = None,
    timeout: float = ADB_TIMEOUT_QUICK,
) -> AdbCommandResult:
    cmd = [adb]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)

    try:
        proc = subprocess.run(
            cmd,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
        )
        return AdbCommandResult(
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            timed_out=False,
        )
    except subprocess.TimeoutExpired as exc:
        return AdbCommandResult(
            returncode=-1,
            stdout=_coerce_output(exc.stdout),
            stderr=f"ADB command timed out after {timeout:.0f}s: {' '.join(args)}",
            timed_out=True,
        )


def run_adb(
    adb: str,
    args: list[str],
    serial: str | None = None,
    check: bool = True,
    timeout: float = ADB_TIMEOUT_QUICK,
) -> str:
    res = run_adb_result(adb, args, serial=serial, timeout=timeout)
    if res.timed_out:
        raise AdbTimeoutError(res.stderr)
    if check and res.returncode != 0:
        raise RuntimeError(
            f"ADB error ({' '.join(args)}): {res.stderr.strip() or res.stdout.strip()}"
        )
    return res.stdout


def list_adb_devices(adb: str) -> list[tuple[str, str]]:
    out = run_adb(adb, ["devices"], check=True, timeout=ADB_TIMEOUT_QUICK)
    devices: list[tuple[str, str]] = []
    for line in out.splitlines()[1:]:
        parts = line.strip().split()
        if len(parts) >= 2:
            devices.append((parts[0], parts[1]))
    return devices


def require_adb_device(adb: str, required_serial: str) -> str:
    """Ensure the exact required device serial is connected and authorized."""
    if not required_serial.strip():
        raise DeviceTargetError(t("errors.missing_device_serial"))
    devices = list_adb_devices(adb)
    for serial, state in devices:
        if serial == required_serial and state == "device":
            return serial
    attached = ", ".join(f"{serial} ({state})" for serial, state in devices) or "none"
    raise DeviceTargetError(
        t("errors.target_device_unavailable", serial=required_serial, devices=attached)
    )


def _choose_ready_device(ready: list[str], status: object) -> str:
    if len(ready) == 1:
        serial = ready[0]
        console.print(t("step1.connected", serial=serial))
        return serial
    if hasattr(status, "stop"):
        status.stop()  # type: ignore[attr-defined]
    chosen = questionary.select(t("step1.select_device"), choices=ready).ask()
    if not chosen:
        sys.exit(1)
    return chosen


def _filtered_adb_devices(adb: str, preferred_serial: str | None) -> list[tuple[str, str]]:
    devices = list_adb_devices(adb)
    if preferred_serial:
        return [d for d in devices if d[0] == preferred_serial]
    return devices


def _check_wait_timeout(
    started: float,
    max_wait_seconds: float | None,
    preferred_serial: str | None,
    devices: list[tuple[str, str]],
) -> None:
    if max_wait_seconds is None or (time.monotonic() - started) < max_wait_seconds:
        return
    attached = ", ".join(f"{s} ({st})" for s, st in devices) or "none"
    raise DeviceTargetError(
        t(
            "errors.target_device_unavailable",
            serial=preferred_serial or "<any>",
            devices=attached,
        )
    )


def _update_wait_status(
    status: object,
    devices: list[tuple[str, str]],
    announced_state: str | None,
) -> str:
    unauthorized = any(state == "unauthorized" for _, state in devices)
    next_state = "unauthorized" if unauthorized else "empty"
    if announced_state != next_state and hasattr(status, "update"):
        status.update(t("step1.unauthorized" if unauthorized else "step1.no_device"))  # type: ignore[attr-defined]
    return next_state


def wait_for_adb_device(
    adb: str,
    preferred_serial: str | None = None,
    max_wait_seconds: float | None = None,
) -> str:
    console.print(Panel.fit(t("step1.panel")))

    announced_state: str | None = None
    started = time.monotonic()
    with console.status(t("step1.waiting"), spinner="dots") as status:
        while True:
            devices = _filtered_adb_devices(adb, preferred_serial)
            ready = [serial for serial, state in devices if state == "device"]
            if ready:
                return _choose_ready_device(ready, status)

            _check_wait_timeout(started, max_wait_seconds, preferred_serial, devices)
            announced_state = _update_wait_status(status, devices, announced_state)
            time.sleep(1.5)


def compute_profile_package_fingerprint(
    enabled: Sequence[str],
    disabled: Sequence[str],
    all_uninstalled: Sequence[str],
) -> str:
    canonical = json.dumps(
        {
            "enabled": sorted(enabled),
            "disabled": sorted(disabled),
            "all_uninstalled": sorted(all_uninstalled),
        },
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_live_profile_fingerprint(adb: str, serial: str, uid: str) -> str | None:
    """Query live package lists for a profile and compute its canonical sha256 digest."""
    buckets: dict[str, list[str]] = {}
    for flag, name in (("-e", "enabled"), ("-d", "disabled"), ("-u", "all_uninstalled")):
        res = run_adb_result(
            adb,
            ["shell", "pm", "list", "packages", flag, "--user", uid],
            serial=serial,
            timeout=ADB_TIMEOUT_PACKAGE,
        )
        if res.timed_out or res.returncode != 0 or _looks_like_adb_error(res.stderr or res.stdout):
            return None
        buckets[name] = sorted(
            line.strip() for line in res.stdout.replace("\r", "").splitlines() if line.strip()
        )
    return compute_profile_package_fingerprint(
        buckets["enabled"], buckets["disabled"], buckets["all_uninstalled"]
    )


_VERSION_CODE_LINE_RE = re.compile(
    r"^package:([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+)\s+versionCode:(\d+)$"
)


def _read_device_prop(adb: str, serial: str, prop: str) -> str | None:
    res = run_adb_result(
        adb,
        ["shell", "getprop", prop],
        serial=serial,
        timeout=ADB_TIMEOUT_QUICK,
    )
    if res.timed_out or res.returncode != 0:
        return None
    text = res.stdout.replace("\r", "").strip()
    if not text or _looks_like_adb_error(text):
        return None
    first_line = text.splitlines()[0].strip()
    return first_line or None


def read_device_os_metadata(adb: str, serial: str) -> tuple[str | None, str | None]:
    """Read Android release version and build fingerprint (best-effort, strictly read-only)."""
    android_version = _read_device_prop(adb, serial, "ro.build.version.release")
    build_fingerprint = _read_device_prop(adb, serial, "ro.build.fingerprint")
    return android_version, build_fingerprint


def parse_package_version_lines(raw: str) -> dict[str, int]:
    """Parse `pm list packages --show-versioncode` output into {package: version_code}."""
    versions: dict[str, int] = {}
    for line in raw.replace("\r", "").splitlines():
        match = _VERSION_CODE_LINE_RE.match(line.strip())
        if match:
            versions[match.group(1)] = int(match.group(2))
    return versions


def read_profile_package_versions(adb: str, serial: str, uid: str) -> dict[str, int]:
    """Read per-profile package version codes (best-effort, returns {} when unavailable)."""
    res = run_adb_result(
        adb,
        ["shell", "pm", "list", "packages", "--show-versioncode", "-u", "--user", uid],
        serial=serial,
        timeout=ADB_TIMEOUT_PACKAGE,
    )
    if res.timed_out or res.returncode != 0:
        return {}
    err_text = (res.stderr or res.stdout).strip()
    if _looks_like_adb_error(err_text):
        return {}
    return parse_package_version_lines(res.stdout)


def _dump_profile_packages(adb: str, serial: str, uid: str, out_dir: Path) -> tuple[int, str]:
    total_for_uid = 0
    captured: dict[str, list[str]] = {}
    for flag, suffix in (
        ("-e", "enabled"),
        ("-3", "3rdparty"),
        ("-d", "disabled"),
        ("-u", "all_uninstalled"),
    ):
        raw = run_adb(
            adb,
            ["shell", "pm", "list", "packages", flag, "--user", uid],
            serial=serial,
            timeout=ADB_TIMEOUT_PACKAGE,
        )
        lines = sorted(line.strip() for line in raw.replace("\r", "").splitlines() if line.strip())
        total_for_uid += len(lines)
        captured[suffix] = lines
        (out_dir / f"packages_u{uid}_{suffix}.txt").write_text(
            "\n".join(lines) + ("\n" if lines else ""), encoding="utf-8"
        )
    fingerprint = compute_profile_package_fingerprint(
        captured["enabled"], captured["disabled"], captured["all_uninstalled"]
    )
    return total_for_uid, fingerprint


SPECIAL_APPOPS = (
    "SYSTEM_ALERT_WINDOW",
    "GET_USAGE_STATS",
    "REQUEST_INSTALL_PACKAGES",
)

PRIVACY_SETTINGS: tuple[tuple[SettingNamespace, str], ...] = (
    ("global", "private_dns_mode"),
    ("global", "private_dns_specifier"),
    ("global", "wifi_scan_always_enabled"),
    ("global", "ble_scan_always_enabled"),
    ("secure", "lock_screen_allow_private_notifications"),
    ("global", "send_action_app_error"),
    ("global", "captive_portal_http_url"),
    ("global", "captive_portal_https_url"),
)

DEVICE_ADMIN_LINE_RE = re.compile(r"(?:ComponentInfo\{[^}]+\}|Device Owner:|Profile Owner:)")


def _confirm_empty_setting(
    adb: str, serial: str, namespace: SettingNamespace, key: str
) -> ReadState[str]:
    list_res = run_adb_result(
        adb,
        ["shell", "settings", "list", namespace],
        serial=serial,
        timeout=ADB_TIMEOUT_QUICK,
    )
    if list_res.timed_out or list_res.returncode != 0 or _looks_like_adb_error(list_res.stderr):
        return ReadState(status="unknown", error=list_res.stderr.strip() or "settings list failed")
    target_prefix = f"{key}="
    for line in list_res.stdout.replace("\r", "").splitlines():
        if line == target_prefix:
            return ReadState(status="value", value="")
    return ReadState(status="unknown", error="Ambiguous empty setting output")


def _adb_read_failure(res: AdbCommandResult, empty_msg: str) -> str | None:
    if res.timed_out or res.returncode != 0 or res.stderr.strip():
        return res.stderr.strip() or res.stdout.strip() or f"exit={res.returncode}"
    if res.stdout == "":
        return empty_msg
    return None


def read_setting_state(
    adb: str, serial: str, namespace: SettingNamespace, key: str
) -> ReadState[str]:
    """Strictly read an Android setting, distinguishing value, confirmed absence, and unknown."""
    res = run_adb_result(
        adb,
        ["shell", "settings", "get", namespace, key],
        serial=serial,
        timeout=ADB_TIMEOUT_QUICK,
    )
    failure = _adb_read_failure(res, "Empty output from settings get")
    if failure is not None:
        return ReadState(status="unknown", error=failure)

    val = res.stdout.replace("\r", "")
    if val.endswith("\n"):
        val = val[:-1]

    if _looks_like_adb_error(val):
        return ReadState(status="unknown", error=val.strip())
    if val == "null":
        return ReadState(status="absent", value=None)
    if val == "":
        return _confirm_empty_setting(adb, serial, namespace, key)
    return ReadState(status="value", value=val)


def _format_setting_for_dump(state: ReadState[str]) -> str:
    if state.status == "value" and state.value is not None:
        return state.value
    if state.status == "absent":
        return "null"
    return "<unreadable>"


@dataclass(frozen=True, slots=True)
class HardeningOption:
    id: str
    label_key: str
    settings: tuple[tuple[SettingNamespace, str, str], ...]


HARDENING_OPTIONS: tuple[HardeningOption, ...] = (
    HardeningOption(
        id="wifi_scan",
        label_key="harden.opt_wifi_scan",
        settings=(("global", "wifi_scan_always_enabled", "0"),),
    ),
    HardeningOption(
        id="ble_scan",
        label_key="harden.opt_ble_scan",
        settings=(("global", "ble_scan_always_enabled", "0"),),
    ),
    HardeningOption(
        id="lockscreen_private",
        label_key="harden.opt_lockscreen_private",
        settings=(("secure", "lock_screen_allow_private_notifications", "0"),),
    ),
    HardeningOption(
        id="crash_reports",
        label_key="harden.opt_crash_reports",
        settings=(("global", "send_action_app_error", "0"),),
    ),
    HardeningOption(
        id="private_dns_quad9",
        label_key="harden.opt_private_dns_quad9",
        settings=(
            ("global", "private_dns_mode", "hostname"),
            ("global", "private_dns_specifier", "dns.quad9.net"),
        ),
    ),
    HardeningOption(
        id="captive_portal_grapheneos",
        label_key="harden.opt_captive_portal_grapheneos",
        settings=(
            (
                "global",
                "captive_portal_http_url",
                "http://connectivitycheck.grapheneos.network/generate_204",
            ),
            (
                "global",
                "captive_portal_https_url",
                "https://connectivitycheck.grapheneos.network/generate_204",
            ),
        ),
    ),
)


def allocate_audit_dir(
    base_dir: Path = Path("audits"),
    *,
    prefix: str = "audit",
    now: datetime | None = None,
) -> Path:
    """Exclusively create a unique output directory for a single capture run."""
    base_dir.mkdir(parents=True, exist_ok=True)
    stamp = (now or datetime.now(UTC)).strftime("%Y%m%d_%H%M%S")
    for _ in range(10):
        candidate = base_dir / f"{prefix}_{stamp}_{uuid4().hex[:8]}"
        try:
            candidate.mkdir(exist_ok=False)
            return candidate
        except FileExistsError:
            continue
    raise RuntimeError("Failed to allocate unique audit directory")


def _dump_device_admins(adb: str, serial: str, out_dir: Path) -> None:
    res = run_adb_result(
        adb, ["shell", "dumpsys", "device_policy"], serial=serial, timeout=ADB_TIMEOUT_DUMP
    )
    if (
        res.timed_out
        or res.returncode != 0
        or res.stderr.strip()
        or _looks_like_adb_error(res.stdout)
    ):
        (out_dir / "device_admins.txt").write_text("<unreadable>\n", encoding="utf-8")
        return
    lines = sorted(
        {
            line.strip()
            for line in res.stdout.replace("\r", "").splitlines()
            if DEVICE_ADMIN_LINE_RE.search(line)
        }
    )
    (out_dir / "device_admins.txt").write_text(
        "\n".join(lines) + ("\n" if lines else ""), encoding="utf-8"
    )


def _parse_special_appop_lines(stdout: str) -> ReadState[tuple[str, ...]]:
    if _looks_like_adb_error(stdout):
        return ReadState(status="unknown", error=stdout.strip())
    lines = [line.strip() for line in stdout.replace("\r", "").splitlines() if line.strip()]
    if not lines:
        return ReadState(status="value", value=())
    if any(not re.fullmatch(PACKAGE_PATTERN, line) for line in lines):
        return ReadState(
            status="unknown",
            error=f"Unrecognized appops query-op output: {lines[0][:120]}",
        )
    return ReadState(status="value", value=tuple(sorted(set(lines))))


def read_special_appop_grants(
    adb: str, serial: str, uid: str, op: str
) -> ReadState[tuple[str, ...]]:
    """Query special AppOp grants, distinguishing confirmed none from read failures."""
    res = run_adb_result(
        adb,
        ["shell", "cmd", "appops", "query-op", "--user", uid, op, "allow"],
        serial=serial,
        timeout=ADB_TIMEOUT_QUICK,
    )
    if res.timed_out:
        return ReadState(status="unknown", error=f"Timed out querying {op}")
    if res.returncode != 0 or res.stderr.strip():
        return ReadState(
            status="unknown",
            error=res.stderr.strip() or res.stdout.strip() or f"exit={res.returncode}",
        )
    return _parse_special_appop_lines(res.stdout)


def _dump_special_access(adb: str, serial: str, user_ids: list[str], out_dir: Path) -> None:
    a11y = _format_setting_for_dump(
        read_setting_state(adb, serial, "secure", "enabled_accessibility_services")
    )
    notif = _format_setting_for_dump(
        read_setting_state(adb, serial, "secure", "enabled_notification_listeners")
    )
    sections = [
        f"enabled_accessibility_services={a11y}",
        f"enabled_notification_listeners={notif}",
    ]
    for uid in user_ids:
        for op in SPECIAL_APPOPS:
            grants = read_special_appop_grants(adb, serial, uid, op)
            if grants.status == "unknown":
                formatted = "<unreadable>"
            else:
                pkgs = grants.value or ()
                formatted = ",".join(pkgs) if pkgs else "none"
            sections.append(f"u{uid} {op} allow={formatted}")
    (out_dir / "special_access.txt").write_text("\n".join(sections) + "\n", encoding="utf-8")


def _dump_privacy_settings(adb: str, serial: str, out_dir: Path) -> None:
    lines = [
        f"{ns}.{key}={_format_setting_for_dump(read_setting_state(adb, serial, ns, key))}"
        for ns, key in PRIVACY_SETTINGS
    ]
    (out_dir / "privacy_settings.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


APPOPS_RESTRICT_OPS = (
    "RUN_IN_BACKGROUND",
    "RUN_ANY_IN_BACKGROUND",
    "READ_CLIPBOARD",
    "ACCESS_BACKGROUND_LOCATION",
)


def _parse_appop_output(text: str, op: str) -> ReadState[AppOpMode]:
    if not text:
        return ReadState(status="unknown", error="Empty output from appops get")
    if _looks_like_adb_error(text):
        return ReadState(status="unknown", error=text)
    if text == "No operations.":
        return ReadState(status="value", value="default")

    op_match = re.search(rf"(?im)^{re.escape(op)}:\s*([a-z0-9_]+)\b", text)
    uid_match = re.search(r"(?im)^Uid mode:\s*([a-z0-9_]+)\b", text)
    match = op_match or uid_match
    if match and match.group(1).lower() in VALID_APPOP_MODES:
        return ReadState(status="value", value=cast(AppOpMode, match.group(1).lower()))
    return ReadState(status="unknown", error=f"Unrecognized appops output: {text[:120]}")


def read_appop_mode(adb: str, serial: str, uid: str, package: str, op: str) -> ReadState[AppOpMode]:
    """Read an AppOp mode strictly; never invent 'default' on failure or unfamiliar output."""
    res = run_adb_result(
        adb,
        ["shell", "cmd", "appops", "get", "--user", uid, package, op],
        serial=serial,
        timeout=ADB_TIMEOUT_QUICK,
    )
    failure = _adb_read_failure(res, "Empty output from appops get")
    if failure is not None:
        return ReadState(status="unknown", error=failure)
    return _parse_appop_output(res.stdout.replace("\r", "").strip(), op)


def read_standby_bucket(adb: str, serial: str, uid: str, package: str) -> ReadState[StandbyBucket]:
    """Read a package's standby bucket strictly; never invent 'active' on failure."""
    res = run_adb_result(
        adb,
        ["shell", "am", "get-standby-bucket", "--user", uid, package],
        serial=serial,
        timeout=ADB_TIMEOUT_QUICK,
    )
    if res.timed_out or res.returncode != 0 or res.stderr.strip():
        return ReadState(
            status="unknown",
            error=res.stderr.strip() or res.stdout.strip() or f"exit={res.returncode}",
        )

    token = res.stdout.replace("\r", "").strip().lower()
    if not token:
        return ReadState(status="unknown", error="Empty output from get-standby-bucket")
    if _looks_like_adb_error(token):
        return ReadState(status="unknown", error=token)
    if token in STANDBY_BUCKET_CODES:
        return ReadState(status="value", value=STANDBY_BUCKET_CODES[token])
    if token in VALID_STANDBY_BUCKETS:
        return ReadState(status="value", value=cast(StandbyBucket, token))
    return ReadState(status="unknown", error=f"Unrecognized standby bucket: {token[:80]}")


def _query_package_in_list(adb: str, serial: str, uid: str, flag: str, package: str) -> bool | None:
    res = run_adb_result(
        adb,
        ["shell", "pm", "list", "packages", flag, "--user", uid, package],
        serial=serial,
        timeout=ADB_TIMEOUT_PACKAGE,
    )
    if res.timed_out or res.returncode != 0 or _looks_like_adb_error(res.stderr or res.stdout):
        return None
    target_line = f"package:{package}"
    return any(line.strip() == target_line for line in res.stdout.replace("\r", "").splitlines())


def read_package_state(
    adb: str, serial: str, uid: str, package: str
) -> ReadState[Literal["enabled", "disabled", "uninstalled"]]:
    """Determine live per-profile package state without merging lists."""
    for flag, state in (("-e", "enabled"), ("-d", "disabled"), ("-u", "uninstalled")):
        found = _query_package_in_list(adb, serial, uid, flag, package)
        if found is None:
            return ReadState(status="unknown", error=f"Failed querying package list ({flag})")
        if found:
            return ReadState(
                status="value",
                value=cast(Literal["enabled", "disabled", "uninstalled"], state),
            )
    return ReadState(status="absent", value=None)


def is_system_package(adb: str, serial: str, uid: str, package: str) -> ReadState[bool]:
    """Check whether a package is a system package (so pm install-existing can restore it)."""
    found = _query_package_in_list(adb, serial, uid, "-s", package)
    if found is None:
        return ReadState(status="unknown", error="Failed querying system package status")
    return ReadState(status="value", value=found)


def _extract_active_package_section(dumpsys_text: str, package: str) -> list[str]:
    header = f"Package [{package}]"
    lines = dumpsys_text.replace("\r", "").splitlines()
    start_idx: int | None = None
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("Hidden system packages:"):
            break
        if stripped.startswith(header):
            start_idx = idx + 1
            break
    if start_idx is None:
        return []
    section: list[str] = []
    for line in lines[start_idx:]:
        stripped = line.strip()
        if stripped.startswith("Hidden system packages:") or stripped.startswith("Package ["):
            break
        section.append(line)
    return section


def _parse_package_enabled_override(
    dumpsys_text: str, package: str, uid: str
) -> ReadState[PackageEnabledState]:
    section = _extract_active_package_section(dumpsys_text, package)
    if not section:
        return ReadState(status="unknown", error=f"Package section not found in dumpsys: {package}")

    user_re = re.compile(rf"^\s*User\s+{re.escape(uid)}:\s+(?P<attrs>.*)$")
    attrs: str | None = None
    for line in section:
        match = user_re.match(line)
        if match:
            attrs = match.group("attrs")
            break
    if attrs is None:
        return ReadState(status="unknown", error=f"User {uid} block not found in dumpsys")
    if re.search(r"\binstalled=false\b", attrs):
        return ReadState(status="absent", value=None)

    enabled_match = re.search(r"\benabled=(\d+)\b", attrs)
    if not enabled_match:
        return ReadState(status="unknown", error=f"enabled= flag missing for user {uid}")
    code = enabled_match.group(1)
    mapped = PACKAGE_ENABLED_STATE_CODES.get(code)
    if mapped is None:
        return ReadState(status="unknown", error=f"Unrecognized enabled code: {code}")
    return ReadState(status="value", value=mapped)


def read_package_enabled_override(
    adb: str, serial: str, uid: str, package: str
) -> ReadState[PackageEnabledState]:
    """Read exact per-user enabled override from dumpsys package when supported."""
    res = run_adb_result(
        adb,
        ["shell", "dumpsys", "package", package],
        serial=serial,
        timeout=ADB_TIMEOUT_PACKAGE,
    )
    failure = _adb_read_failure(res, "Empty output from dumpsys package")
    if failure is not None:
        return ReadState(status="unknown", error=failure)
    parsed = _parse_package_enabled_override(res.stdout, package, uid)
    if parsed.status != "unknown":
        return parsed
    if _looks_like_adb_error(res.stdout):
        return ReadState(status="unknown", error=res.stdout.strip())
    return parsed


def build_rollback_adb_args(entry: RollbackEntry) -> list[str]:
    """Build the primary ADB restore command using explicit discriminated-union dispatch."""
    match entry:
        case DisableUserRollbackEntry():
            uid = entry.profile.removeprefix("u")
            cmd = "default-state" if entry.previous_enabled_override == "default" else "enable"
            return ["shell", "pm", cmd, "--user", uid, entry.package]
        case UninstallUserRollbackEntry():
            uid = entry.profile.removeprefix("u")
            return ["shell", "pm", "install-existing", "--user", uid, entry.package]
        case AppOpsRollbackEntry():
            uid = entry.profile.removeprefix("u")
            return [
                "shell",
                "cmd",
                "appops",
                "set",
                "--user",
                uid,
                entry.package,
                entry.op,
                entry.previous_mode,
            ]
        case StandbyBucketRollbackEntry():
            uid = entry.profile.removeprefix("u")
            return [
                "shell",
                "am",
                "set-standby-bucket",
                "--user",
                uid,
                entry.package,
                entry.previous_bucket,
            ]
        case SettingRollbackEntry():
            if not entry.previous_present:
                return ["shell", "settings", "delete", entry.namespace, entry.key]
            assert entry.previous_value is not None
            return ["shell", "settings", "put", entry.namespace, entry.key, entry.previous_value]
        case _:
            raise ValueError(f"Unsupported rollback entry: {entry!r}")


def build_rollback_adb_commands(entry: RollbackEntry) -> list[list[str]]:
    """Build full ordered restore command sequence for an entry."""
    if isinstance(entry, UninstallUserRollbackEntry):
        uid = entry.profile.removeprefix("u")
        install_cmd = ["shell", "pm", "install-existing", "--user", uid, entry.package]
        if entry.previous_state == "disabled":
            return [install_cmd, ["shell", "pm", "disable-user", "--user", uid, entry.package]]
        if entry.previous_enabled_override == "default":
            return [install_cmd, ["shell", "pm", "default-state", "--user", uid, entry.package]]
        if entry.previous_enabled_override == "enabled":
            return [install_cmd, ["shell", "pm", "enable", "--user", uid, entry.package]]
        return [install_cmd]
    return [build_rollback_adb_args(entry)]


def dump_android_state(adb: str, serial: str, out_dir: Path, *, exclusive: bool = False) -> Path:
    console.print(Panel.fit(t("step2.panel", out_dir=out_dir)))
    out_dir.mkdir(parents=True, exist_ok=not exclusive)

    users_raw = run_adb(
        adb, ["shell", "pm", "list", "users"], serial=serial, timeout=ADB_TIMEOUT_PACKAGE
    )
    user_ids = sorted(set(re.findall(r"UserInfo\{(\d+):", users_raw)), key=int) or ["0"]
    (out_dir / "users_ids.txt").write_text(" ".join(user_ids) + "\n", encoding="utf-8")

    empty_profiles: list[str] = []
    fingerprints: dict[str, str] = {}
    profile_coverage: dict[str, Literal["complete", "partial", "unknown"]] = {}
    package_versions: dict[str, dict[str, int]] = {}
    for uid in user_ids:
        count, fp = _dump_profile_packages(adb, serial, uid, out_dir)
        profile_label = f"u{uid}"
        fingerprints[profile_label] = fp
        if count == 0:
            empty_profiles.append(profile_label)
            profile_coverage[profile_label] = "unknown"
        else:
            profile_coverage[profile_label] = "complete"
            versions = read_profile_package_versions(adb, serial, uid)
            if versions:
                package_versions[profile_label] = versions

    services_raw = run_adb(
        adb, ["shell", "dumpsys", "activity", "services"], serial=serial, timeout=ADB_TIMEOUT_DUMP
    )
    service_pattern = re.compile(r"ServiceRecord\{[^}]*\s(u\d+\s+[^}]+)\}")
    services = sorted({m.strip() for m in service_pattern.findall(services_raw.replace("\r", ""))})
    (out_dir / "running_services.txt").write_text(
        "\n".join(services) + ("\n" if services else ""), encoding="utf-8"
    )

    _dump_device_admins(adb, serial, out_dir)
    _dump_special_access(adb, serial, user_ids, out_dir)
    _dump_privacy_settings(adb, serial, out_dir)
    android_version, build_fingerprint = read_device_os_metadata(adb, serial)

    meta = DumpMetadata(
        device_serial=serial,
        created_at=datetime.now(UTC).isoformat(),
        package_fingerprints=fingerprints,
        profile_coverage=profile_coverage,
        android_version=android_version,
        build_fingerprint=build_fingerprint,
        package_versions=package_versions,
    )
    (out_dir / "dump_meta.json").write_text(meta.model_dump_json(indent=2), encoding="utf-8")

    if empty_profiles:
        console.print(t("step2.empty_profiles_warning", profiles=", ".join(empty_profiles)))

    console.print(
        t("step2.done", profiles=", ".join(f"u{u}" for u in user_ids), services=len(services))
    )
    return out_dir
