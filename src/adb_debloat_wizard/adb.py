"""ADB device discovery and read-only Android state dumping."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import questionary
from rich.panel import Panel

from adb_debloat_wizard.i18n import console, t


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

    if empty_profiles:
        console.print(t("step2.empty_profiles_warning", profiles=", ".join(empty_profiles)))

    console.print(
        t("step2.done", profiles=", ".join(f"u{u}" for u in user_ids), services=len(services))
    )
    return out_dir
