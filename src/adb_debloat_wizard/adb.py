"""ADB device discovery and read-only Android state dumping."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import questionary
from rich.panel import Panel

from adb_debloat_wizard.i18n import console, t
from adb_debloat_wizard.models import RollbackEntry


def find_adb() -> str:
    adb = shutil.which("adb")
    if not adb:
        console.print(t("errors.adb_not_found"))
        sys.exit(1)
    return adb


def run_adb(adb: str, args: list[str], serial: str | None = None, check: bool = True) -> str:
    cmd = [adb]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)

    proc = subprocess.run(
        cmd,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"ADB error ({' '.join(args)}): {proc.stderr.strip() or proc.stdout.strip()}"
        )
    return proc.stdout


def list_adb_devices(adb: str) -> list[tuple[str, str]]:
    out = run_adb(adb, ["devices"], check=True)
    devices: list[tuple[str, str]] = []
    for line in out.splitlines()[1:]:
        parts = line.strip().split()
        if len(parts) >= 2:
            devices.append((parts[0], parts[1]))
    return devices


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


def wait_for_adb_device(adb: str, preferred_serial: str | None = None) -> str:
    console.print(Panel.fit(t("step1.panel")))

    announced_state: str | None = None
    with console.status(t("step1.waiting"), spinner="dots") as status:
        while True:
            devices = _filtered_adb_devices(adb, preferred_serial)
            ready = [serial for serial, state in devices if state == "device"]
            if ready:
                return _choose_ready_device(ready, status)

            unauthorized = any(state == "unauthorized" for _, state in devices)
            next_state = "unauthorized" if unauthorized else "empty"
            if announced_state != next_state:
                status.update(t("step1.unauthorized" if unauthorized else "step1.no_device"))
                announced_state = next_state

            time.sleep(1.5)


def _dump_profile_packages(adb: str, serial: str, uid: str, out_dir: Path) -> int:
    total_for_uid = 0
    for flag, suffix in (
        ("-e", "enabled"),
        ("-3", "3rdparty"),
        ("-d", "disabled"),
        ("-u", "all_uninstalled"),
    ):
        raw = run_adb(adb, ["shell", "pm", "list", "packages", flag, "--user", uid], serial=serial)
        lines = sorted(line.strip() for line in raw.replace("\r", "").splitlines() if line.strip())
        total_for_uid += len(lines)
        (out_dir / f"packages_u{uid}_{suffix}.txt").write_text(
            "\n".join(lines) + ("\n" if lines else ""), encoding="utf-8"
        )
    return total_for_uid


SPECIAL_APPOPS = (
    "SYSTEM_ALERT_WINDOW",
    "GET_USAGE_STATS",
    "REQUEST_INSTALL_PACKAGES",
)

PRIVACY_SETTINGS = (
    ("global", "private_dns_mode"),
    ("global", "private_dns_specifier"),
    ("global", "wifi_scan_always_enabled"),
    ("global", "ble_scan_always_enabled"),
    ("secure", "lock_screen_allow_private_notifications"),
    ("global", "send_action_app_error"),
)

DEVICE_ADMIN_LINE_RE = re.compile(r"(?:ComponentInfo\{[^}]+\}|Device Owner:|Profile Owner:)")


def read_setting(adb: str, serial: str, namespace: str, key: str) -> str:
    raw = run_adb(adb, ["shell", "settings", "get", namespace, key], serial=serial, check=False)
    value = raw.replace("\r", "").strip()
    return value or "null"


@dataclass(frozen=True, slots=True)
class HardeningOption:
    id: str
    label_key: str
    settings: tuple[tuple[Literal["global", "secure", "system"], str, str], ...]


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
)


def _dump_device_admins(adb: str, serial: str, out_dir: Path) -> None:
    raw = run_adb(adb, ["shell", "dumpsys", "device_policy"], serial=serial, check=False)
    lines = sorted(
        {
            line.strip()
            for line in raw.replace("\r", "").splitlines()
            if DEVICE_ADMIN_LINE_RE.search(line)
        }
    )
    (out_dir / "device_admins.txt").write_text(
        "\n".join(lines) + ("\n" if lines else ""), encoding="utf-8"
    )


def _dump_special_access(adb: str, serial: str, user_ids: list[str], out_dir: Path) -> None:
    sections = [
        f"enabled_accessibility_services={read_setting(adb, serial, 'secure', 'enabled_accessibility_services')}",
        f"enabled_notification_listeners={read_setting(adb, serial, 'secure', 'enabled_notification_listeners')}",
    ]
    for uid in user_ids:
        for op in SPECIAL_APPOPS:
            raw = run_adb(
                adb,
                ["shell", "cmd", "appops", "query-op", "--user", uid, op, "allow"],
                serial=serial,
                check=False,
            )
            pkgs = sorted(
                line.strip() for line in raw.replace("\r", "").splitlines() if line.strip()
            )
            sections.append(f"u{uid} {op} allow={','.join(pkgs) if pkgs else 'none'}")
    (out_dir / "special_access.txt").write_text("\n".join(sections) + "\n", encoding="utf-8")


def _dump_privacy_settings(adb: str, serial: str, out_dir: Path) -> None:
    lines = [f"{ns}.{key}={read_setting(adb, serial, ns, key)}" for ns, key in PRIVACY_SETTINGS]
    (out_dir / "privacy_settings.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


APPOPS_RESTRICT_OPS = (
    "RUN_IN_BACKGROUND",
    "RUN_ANY_IN_BACKGROUND",
    "READ_CLIPBOARD",
)

STANDBY_BUCKET_CODES: dict[str, str] = {
    "5": "exempted",
    "10": "active",
    "20": "working_set",
    "30": "frequent",
    "40": "rare",
    "45": "restricted",
}

APPOP_MODE_RE = re.compile(r"\b(allow|ignore|deny|default|foreground)\b")


def get_appop_mode(adb: str, serial: str, uid: str, package: str, op: str) -> str:
    raw = run_adb(
        adb,
        ["shell", "cmd", "appops", "get", "--user", uid, package, op],
        serial=serial,
        check=False,
    )
    match = APPOP_MODE_RE.search(raw.lower())
    return match.group(1) if match else "default"


def get_standby_bucket(adb: str, serial: str, uid: str, package: str) -> str:
    raw = run_adb(
        adb,
        ["shell", "am", "get-standby-bucket", "--user", uid, package],
        serial=serial,
        check=False,
    )
    token = raw.replace("\r", "").strip().lower()
    if token in STANDBY_BUCKET_CODES:
        return STANDBY_BUCKET_CODES[token]
    if token in STANDBY_BUCKET_CODES.values():
        return token
    return "active"


def _setting_rollback_args(entry: RollbackEntry) -> list[str]:
    assert entry.namespace is not None and entry.key is not None
    if entry.previous_value in (None, "", "null"):
        return ["shell", "settings", "delete", entry.namespace, entry.key]
    return ["shell", "settings", "put", entry.namespace, entry.key, entry.previous_value]


def build_rollback_adb_args(entry: RollbackEntry) -> list[str]:
    uid = entry.profile.removeprefix("u")
    if entry.action == "uninstall_user":
        return ["shell", "pm", "install-existing", "--user", uid, entry.package]
    if entry.action == "appops_set" and entry.op:
        mode = entry.previous_value or "default"
        return ["shell", "cmd", "appops", "set", "--user", uid, entry.package, entry.op, mode]
    if entry.action == "standby_bucket":
        bucket = entry.previous_value or "active"
        return ["shell", "am", "set-standby-bucket", "--user", uid, entry.package, bucket]
    if entry.action == "setting_put" and entry.namespace and entry.key:
        return _setting_rollback_args(entry)
    return ["shell", "pm", "enable", "--user", uid, entry.package]


def dump_android_state(adb: str, serial: str, out_dir: Path) -> Path:
    console.print(Panel.fit(t("step2.panel", out_dir=out_dir)))
    out_dir.mkdir(parents=True, exist_ok=True)

    users_raw = run_adb(adb, ["shell", "pm", "list", "users"], serial=serial)
    user_ids = sorted(set(re.findall(r"UserInfo\{(\d+):", users_raw)), key=int) or ["0"]
    (out_dir / "users_ids.txt").write_text(" ".join(user_ids) + "\n", encoding="utf-8")

    empty_profiles = [
        f"u{uid}" for uid in user_ids if _dump_profile_packages(adb, serial, uid, out_dir) == 0
    ]

    services_raw = run_adb(adb, ["shell", "dumpsys", "activity", "services"], serial=serial)
    service_pattern = re.compile(r"ServiceRecord\{[^}]*\s(u\d+\s+[^}]+)\}")
    services = sorted({m.strip() for m in service_pattern.findall(services_raw.replace("\r", ""))})
    (out_dir / "running_services.txt").write_text(
        "\n".join(services) + ("\n" if services else ""), encoding="utf-8"
    )

    _dump_device_admins(adb, serial, out_dir)
    _dump_special_access(adb, serial, user_ids, out_dir)
    _dump_privacy_settings(adb, serial, out_dir)

    if empty_profiles:
        console.print(t("step2.empty_profiles_warning", profiles=", ".join(empty_profiles)))

    console.print(
        t("step2.done", profiles=", ".join(f"u{u}" for u in user_ids), services=len(services))
    )
    return out_dir
