"""Rich rendering for the legacy interactive CLI."""

from pathlib import Path
from typing import Never

from rich.markup import escape
from rich.panel import Panel

from adb_debloat_wizard.i18n import console, t
from adb_debloat_wizard.progress import AuditControl, Progress


def dump_progress(out_dir: Path) -> AuditControl:
    def render(event: Progress) -> None:
        if event.stage == "dump":
            console.print(Panel.fit(t("step2.panel", out_dir=out_dir)))
        elif event.stage == "dumped":
            if event.empty_profiles:
                console.print(
                    t("step2.empty_profiles_warning", profiles=", ".join(event.empty_profiles))
                )
            console.print(
                t("step2.done", profiles=", ".join(event.profiles), services=event.services)
            )

    return AuditControl(render)


def agent_progress(name: str, binary: str) -> AuditControl:
    def render(event: Progress) -> None:
        if event.stage == "analysis":
            console.print(Panel.fit(t("step34.panel", agent=escape(name))))
        elif event.stage == "attempt":
            console.print(
                t("step34.running", agent=escape(name), attempt=event.attempt, total=event.total)
            )
        elif event.stage == "validated":
            console.print(t("step34.validated"))
        elif event.stage == "provider_error":
            reason = (
                t("errors.agent_timeout", binary=escape(binary), timeout=event.timeout)
                if event.timeout
                else t("audit.provider_failed")
            )
            console.print(t("step34.provider_error", attempt=event.attempt, error=reason))
        elif event.stage == "validation_error":
            console.print(
                t("step34.validation_error", attempt=event.attempt, error=t("errors.failed_report"))
            )

    return AuditControl(render)


def fail_analysis(error: Exception) -> Never:
    console.print(f"[bold red]{escape(str(error))}[/bold red]")
    raise SystemExit(1)
