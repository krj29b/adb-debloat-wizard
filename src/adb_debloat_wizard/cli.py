"""Interactive CLI entrypoint, report rendering, disable execution, and rollback."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

import questionary
import yaml
from rich.panel import Panel
from rich.table import Table

from adb_debloat_wizard.adb import dump_android_state, find_adb, run_adb, wait_for_adb_device
from adb_debloat_wizard.agent import run_agent_with_retry
from adb_debloat_wizard.i18n import console, detect_initial_language, set_language, t
from adb_debloat_wizard.models import (
    ApiAgentConfig,
    AuditReport,
    PackageFinding,
    RollbackEntry,
    RollbackRecord,
    SafePackageFinding,
    WrapperConfig,
)

CRITICAL_PACKAGE_TOKENS = (
    "systemui",
    "webview",
    "launcher",
    "telephony",
    "permissioncontroller",
    "keychain",
    "biometrics",
    "com.google.android.gms",
    "com.google.android.gsf",
    "com.android.settings",
)


def render_markdown(report: AuditReport) -> str:
    def table(items: Sequence[PackageFinding | SafePackageFinding]) -> str:
        if not items:
            return t("report.empty")
        rows = [
            f"| {t('report.col_package')} | {t('report.col_profile')} | {t('report.col_reason')} | {t('report.col_risk')} |",
            "|---|---|---|---|",
        ]
        rows += [f"| `{i.package}` | `{i.profile}` | {i.reason} | {i.risk} |" for i in items]
        return "\n".join(rows)

    adb_cmds = "\n".join(
        f"adb shell pm disable-user --user {i.profile.removeprefix('u')} {i.package}"
        for i in report.safe_to_disable
    )

    return (
        f"## {t('report.section1')}\n\n{table(report.safe_to_disable)}\n\n"
        f"## {t('report.section2')}\n\n{table(report.move_to_shelter)}\n\n"
        f"## {t('report.section3')}\n\n{table(report.manual_review)}\n\n"
        f"## {t('report.adb_commands')}\n\n```bash\n{adb_cmds}\n```\n"
    )


def print_report_tables(report: AuditReport) -> None:
    sections = [
        (t("report.section1"), report.safe_to_disable, "green"),
        (t("report.section2"), report.move_to_shelter, "yellow"),
        (t("report.section3"), report.manual_review, "red"),
    ]
    for title, items, color in sections:
        tbl = Table(title=title, border_style=color, show_lines=False)
        tbl.add_column(t("report.col_package"), style="bold")
        tbl.add_column(t("report.col_profile"), style="cyan")
        tbl.add_column(t("report.col_reason"))
        tbl.add_column(t("report.col_risk"))
        for item in items:
            tbl.add_row(item.package, item.profile, item.reason, item.risk)
        console.print(tbl)


def is_potentially_critical(package: str) -> bool:
    low = package.lower()
    return any(tok in low for tok in CRITICAL_PACKAGE_TOKENS)


def select_packages_to_disable(report: AuditReport) -> list[SafePackageFinding]:
    console.print(Panel.fit(t("step5.panel")))
    print_report_tables(report)

    if not report.safe_to_disable:
        console.print(t("step5.no_safe"))
        return []

    choices = []
    for item in report.safe_to_disable:
        warn = t("step5.critical_warning") if is_potentially_critical(item.package) else ""
        choices.append(
            questionary.Choice(
                title=f"[{item.profile}] {item.package} — {item.reason}{warn}",
                value=item,
                checked=not bool(warn),
            )
        )

    selected: list[SafePackageFinding] | None = questionary.checkbox(
        t("step5.select_prompt"),
        choices=choices,
    ).ask()

    return selected or []


def execute_disable(
    adb: str | None,
    serial: str | None,
    items: Sequence[SafePackageFinding],
    out_dir: Path,
    dry_run: bool,
) -> None:
    console.print(Panel.fit(t("step6.panel")))

    if not items:
        console.print(t("step6.none_selected"))
        return

    if dry_run:
        console.print(t("step6.dry_run"))
        for item in items:
            uid = item.profile.removeprefix("u")
            console.print(f"  adb shell pm disable-user --user {uid} {item.package}")
        return

    if not questionary.confirm(
        t("step6.confirm_disable", count=len(items)),
        default=False,
    ).ask():
        console.print(t("step6.cancelled"))
        return

    adb_bin = adb or find_adb()
    active_serial = wait_for_adb_device(adb_bin, preferred_serial=serial)
    disabled: list[RollbackEntry] = []

    for item in items:
        uid = item.profile.removeprefix("u")
        try:
            out = run_adb(
                adb_bin,
                ["shell", "pm", "disable-user", "--user", uid, item.package],
                serial=active_serial,
            )
            console.print(
                t("step6.ok", profile=item.profile, package=item.package, output=out.strip())
            )
            disabled.append(RollbackEntry(package=item.package, profile=item.profile))
        except RuntimeError as exc:
            console.print(t("step6.error", profile=item.profile, package=item.package, error=exc))

    if disabled:
        ts = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        rollback_path = out_dir / f"rollback_{ts}.json"
        record = RollbackRecord(
            created_at=datetime.now(UTC).isoformat(),
            device_serial=active_serial,
            entries=disabled,
        )
        rollback_path.write_text(record.model_dump_json(indent=2), encoding="utf-8")
        console.print(t("step6.rollback_saved", path=rollback_path))

        if questionary.confirm(t("step6.confirm_reboot"), default=False).ask():
            run_adb(adb_bin, ["reboot"], serial=active_serial)
            console.print(t("step6.reboot_sent"))


def run_rollback(rollback_path: Path | None, dry_run: bool) -> None:
    if rollback_path is None:
        candidates = sorted(
            Path().rglob("rollback_*.json"), key=lambda p: p.stat().st_mtime, reverse=True
        )
        if not candidates:
            console.print(t("errors.no_rollback_file"))
            sys.exit(1)
        rollback_path = candidates[0]

    record = RollbackRecord.model_validate_json(rollback_path.read_text(encoding="utf-8"))
    console.print(
        Panel.fit(
            t(
                "rollback.panel",
                path=rollback_path,
                date=record.created_at,
                count=len(record.entries),
            )
        )
    )

    if dry_run:
        for entry in record.entries:
            uid = entry.profile.removeprefix("u")
            console.print(f"  adb shell pm enable --user {uid} {entry.package}")
        return

    if not questionary.confirm(
        t("rollback.confirm", count=len(record.entries)),
        default=True,
    ).ask():
        console.print(t("rollback.cancelled"))
        return

    adb = find_adb()
    serial = wait_for_adb_device(adb)
    for entry in record.entries:
        uid = entry.profile.removeprefix("u")
        try:
            out = run_adb(
                adb, ["shell", "pm", "enable", "--user", uid, entry.package], serial=serial
            )
            console.print(
                t(
                    "rollback.restored",
                    profile=entry.profile,
                    package=entry.package,
                    output=out.strip(),
                )
            )
        except RuntimeError as exc:
            console.print(
                t("rollback.error", profile=entry.profile, package=entry.package, error=exc)
            )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=t("cli.description"))
    parser.add_argument("--lang", type=str, default=None, help=t("cli.lang_help"))
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help=t("cli.audit_help"))
    p_audit.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_audit.add_argument(
        "--config", type=Path, default=Path("config.yml"), help=t("cli.config_help")
    )
    p_audit.add_argument("--prompt", type=Path, default=None, help=t("cli.prompt_help"))
    p_audit.add_argument("--agent", type=str, default=None, help=t("cli.agent_help"))
    p_audit.add_argument("--model", type=str, default=None, help=t("cli.model_help"))
    p_audit.add_argument("--skip-dump", type=Path, default=None, help=t("cli.skip_dump_help"))
    p_audit.add_argument("--retries", type=int, default=1, help=t("cli.retries_help"))
    p_audit.add_argument("--dry-run", action="store_true", help=t("cli.dry_run_audit_help"))

    p_rb = sub.add_parser("rollback", help=t("cli.rollback_help"))
    p_rb.add_argument("--lang", type=str, default=argparse.SUPPRESS, help=t("cli.lang_help"))
    p_rb.add_argument("file", type=Path, nargs="?", default=None, help=t("cli.rollback_file_help"))
    p_rb.add_argument("--dry-run", action="store_true", help=t("cli.dry_run_rollback_help"))

    return parser.parse_args()


def main() -> None:
    set_language(detect_initial_language(sys.argv[1:]), warn_missing=False)
    args = parse_args()

    if args.command == "rollback":
        if args.lang:
            set_language(args.lang)
        run_rollback(args.file, dry_run=args.dry_run)
        return

    cfg = WrapperConfig.model_validate(yaml.safe_load(args.config.read_text(encoding="utf-8")))
    set_language(args.lang or cfg.language)

    agent_name = args.agent or cfg.active_agent
    if agent_name not in cfg.agents:
        console.print(t("errors.unknown_agent", agent=agent_name, available=", ".join(cfg.agents)))
        sys.exit(1)

    adb: str | None = None
    serial: str | None = None

    if args.skip_dump:
        audit_dir = args.skip_dump
        console.print(t("step2.skipped", audit_dir=audit_dir))
    else:
        adb = find_adb()
        serial = wait_for_adb_device(adb)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        audit_dir = Path("audits") / f"audit_{ts}"
        dump_android_state(adb, serial, audit_dir)

    agent_cfg = cfg.agents[agent_name]
    if args.model and isinstance(agent_cfg, ApiAgentConfig):
        agent_cfg = agent_cfg.model_copy(update={"model": args.model})

    report = run_agent_with_retry(
        agent_name=agent_name,
        agent_cfg=agent_cfg,
        base_prompt=args.prompt,
        audit_dir=audit_dir,
        retries=args.retries,
    )

    json_out = audit_dir / "audit_result.json"
    md_out = audit_dir / "audit_result.md"
    json_out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    md_out.write_text(render_markdown(report), encoding="utf-8")
    console.print(t("step34.report_saved", json_out=json_out, md_out=md_out))

    selected = select_packages_to_disable(report)
    execute_disable(adb, serial, selected, audit_dir, dry_run=args.dry_run)
