"""CLI-only device prompts and waiting status."""

import sys
from typing import Never

import questionary
from rich.panel import Panel

from adb_debloat_wizard.adb import wait_for_ready_devices
from adb_debloat_wizard.i18n import console, t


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


def pick_device(adb: str, preferred_serial: str | None, max_wait_seconds: float | None) -> str:
    console.print(Panel.fit(t("step1.panel")))
    with console.status(t("step1.waiting"), spinner="dots") as status:
        announced: str | None = None

        def waiting(devices: list[tuple[str, str]]) -> None:
            nonlocal announced
            announced = _update_wait_status(status, devices, announced)

        ready = wait_for_ready_devices(adb, preferred_serial, max_wait_seconds, waiting=waiting)
        return _choose_ready_device(ready, status)


def missing_adb() -> Never:
    console.print(t("errors.adb_not_found"))
    raise SystemExit(1)
