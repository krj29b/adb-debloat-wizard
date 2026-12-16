"""Strictly read-only environment, config, provider, ADB, SQLite, and recovery diagnostics."""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import sqlite3
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml
from pydantic import ValidationError

from adb_debloat_wizard import PACKAGE_NAME, __version__
from adb_debloat_wizard.config import ConfigNotFoundError, load_config_text, load_wrapper_config
from adb_debloat_wizard.dlp import (
    DlpError,
    prepare_proxy_transport,
    resolve_dlp_executable,
    resolve_dlp_policy_file,
)
from adb_debloat_wizard.i18n import t
from adb_debloat_wizard.models import ApiAgentConfig, CliAgentConfig, WrapperConfig
from adb_debloat_wizard.presentation import print_doctor_report
from adb_debloat_wizard.recovery import EXIT_ERROR, load_recovery_record
from adb_debloat_wizard.storage import (
    StorageError,
    check_database,
    resolve_db_path,
    resolve_key_path,
)

type DoctorStatus = Literal["ok", "warn", "error"]


@dataclass(frozen=True, slots=True)
class DoctorCheck:
    name: str
    status: DoctorStatus
    detail: str


def _check_runtime() -> DoctorCheck:
    return DoctorCheck(
        name=t("doctor.check_runtime"),
        status="ok",
        detail=t(
            "doctor.detail_runtime",
            package=PACKAGE_NAME,
            version=__version__,
            python=platform.python_version(),
        ),
    )


def _check_config(config_path: Path | None) -> tuple[DoctorCheck, WrapperConfig | None]:
    label = t("doctor.check_config")
    try:
        _, source = load_config_text(config_path)
        cfg = load_wrapper_config(config_path)
    except ConfigNotFoundError:
        return (
            DoctorCheck(
                name=label,
                status="error",
                detail=t("doctor.detail_config_missing", path=config_path),
            ),
            None,
        )
    except (OSError, yaml.YAMLError, ValidationError, ValueError) as exc:
        return (
            DoctorCheck(
                name=label,
                status="error",
                detail=t("doctor.detail_config_invalid", error=exc),
            ),
            None,
        )
    return (
        DoctorCheck(
            name=label,
            status="ok",
            detail=t("doctor.detail_config_ok", source=source, language=cfg.language),
        ),
        cfg,
    )


def _check_cli_provider(
    label: str,
    agent_name: str,
    agent_cfg: CliAgentConfig,
    which_fn: Callable[[str], str | None],
) -> DoctorCheck:
    binary = agent_cfg.command[0]
    resolved = which_fn(binary)
    if resolved:
        return DoctorCheck(
            name=label,
            status="ok",
            detail=t("doctor.detail_provider_cli_ok", agent=agent_name, path=resolved),
        )
    return DoctorCheck(
        name=label,
        status="warn",
        detail=t("doctor.detail_provider_cli_missing", agent=agent_name, binary=binary),
    )


def _check_api_provider(label: str, agent_name: str, agent_cfg: ApiAgentConfig) -> DoctorCheck:
    env_var = agent_cfg.api_key_env
    if env_var is None:
        return DoctorCheck(
            name=label,
            status="ok",
            detail=t(
                "doctor.detail_provider_api_no_key",
                agent=agent_name,
                kind=agent_cfg.kind,
                model=agent_cfg.model,
            ),
        )
    if os.environ.get(env_var, "").strip():
        return DoctorCheck(
            name=label,
            status="ok",
            detail=t(
                "doctor.detail_provider_api_ok",
                agent=agent_name,
                kind=agent_cfg.kind,
                env_var=env_var,
            ),
        )
    return DoctorCheck(
        name=label,
        status="warn",
        detail=t(
            "doctor.detail_provider_api_missing_key",
            agent=agent_name,
            env_var=env_var,
        ),
    )


def _check_provider(
    cfg: WrapperConfig,
    agent_override: str | None,
    which_fn: Callable[[str], str | None],
) -> DoctorCheck:
    label = t("doctor.check_provider")
    agent_name = agent_override or cfg.active_agent
    if agent_name not in cfg.agents:
        return DoctorCheck(
            name=label,
            status="error",
            detail=t(
                "doctor.detail_provider_unknown",
                agent=agent_name,
                available=", ".join(cfg.agents),
            ),
        )
    agent_cfg = cfg.agents[agent_name]
    if isinstance(agent_cfg, ApiAgentConfig):
        return _check_api_provider(label, agent_name, agent_cfg)
    return _check_cli_provider(label, agent_name, agent_cfg, which_fn)


def _check_adb(which_fn: Callable[[str], str | None]) -> DoctorCheck:
    label = t("doctor.check_adb")
    resolved = which_fn("adb")
    if resolved:
        return DoctorCheck(name=label, status="ok", detail=t("doctor.detail_adb_ok", path=resolved))
    return DoctorCheck(name=label, status="warn", detail=t("doctor.detail_adb_missing"))


def _check_history_db(db_override: Path | None) -> DoctorCheck:
    label = t("doctor.check_history_db")
    db_path = resolve_db_path(db_override)
    if not db_path.exists():
        return DoctorCheck(
            name=label,
            status="ok",
            detail=t("doctor.detail_db_uninitialized", path=db_path),
        )
    key_path = resolve_key_path(data_dir=db_path.parent if db_override is not None else None)
    try:
        report = check_database(db_path, key_path=key_path)
    except (StorageError, sqlite3.Error, OSError) as exc:
        return DoctorCheck(
            name=label,
            status="error",
            detail=t("doctor.detail_db_error", path=db_path, error=exc),
        )
    if report.ok:
        key_status = t("db.key_present") if report.key_present else t("db.key_missing")
        return DoctorCheck(
            name=label,
            status="ok",
            detail=t(
                "doctor.detail_db_ok",
                path=db_path,
                version=report.schema_version,
                devices=report.device_count,
                audits=report.audit_count,
                key_status=key_status,
            ),
        )
    details = "; ".join(report.schema_errors) or report.schema_status
    return DoctorCheck(
        name=label,
        status="error",
        detail=t("doctor.detail_db_error", path=db_path, error=details),
    )


def _check_recovery_dir(recovery_dir: Path) -> DoctorCheck:
    label = t("doctor.check_recovery")
    if not recovery_dir.exists():
        return DoctorCheck(
            name=label,
            status="ok",
            detail=t("doctor.detail_recovery_absent", path=recovery_dir),
        )
    valid = 0
    invalid = 0
    for candidate in sorted(recovery_dir.glob("rollback_*.json")):
        try:
            load_recovery_record(candidate)
            valid += 1
        except (OSError, ValueError, ValidationError):
            invalid += 1
    if invalid:
        return DoctorCheck(
            name=label,
            status="warn",
            detail=t(
                "doctor.detail_recovery_warn",
                path=recovery_dir,
                valid=valid,
                invalid=invalid,
            ),
        )
    return DoctorCheck(
        name=label,
        status="ok",
        detail=t("doctor.detail_recovery_ok", path=recovery_dir, valid=valid),
    )


def _check_dlp_proxy(cfg: WrapperConfig, agent_override: str | None) -> DoctorCheck:
    label = t("doctor.check_dlp")
    agent_name = agent_override or cfg.active_agent
    if agent_name not in cfg.agents:
        return DoctorCheck(
            name=label,
            status="error",
            detail=t(
                "doctor.detail_provider_unknown",
                agent=agent_name,
                available=", ".join(cfg.agents),
            ),
        )
    try:
        proxy_cfg = prepare_proxy_transport(cfg.agents[agent_name], cfg.dlp)
        if cfg.dlp.proxy_local_sanitize:
            resolve_dlp_policy_file(cfg.dlp.policy_file)
    except DlpError as exc:
        return DoctorCheck(name=label, status="error", detail=str(exc))
    return DoctorCheck(
        name=label,
        status="ok",
        detail=t(
            "doctor.detail_dlp_proxy_ok",
            proxy_url=proxy_cfg.proxy_url,
            proxy_mode=proxy_cfg.verified_mode,
        ),
    )


def _check_dlp(cfg: WrapperConfig, agent_override: str | None = None) -> DoctorCheck:
    label = t("doctor.check_dlp")
    if cfg.dlp.mode == "off":
        return DoctorCheck(name=label, status="ok", detail=t("doctor.detail_dlp_off"))
    if cfg.dlp.mode == "proxy-required":
        return _check_dlp_proxy(cfg, agent_override)
    try:
        exe = resolve_dlp_executable(cfg.dlp.executable)
        policy = resolve_dlp_policy_file(cfg.dlp.policy_file)
    except DlpError as exc:
        return DoctorCheck(name=label, status="error", detail=str(exc))
    return DoctorCheck(
        name=label,
        status="ok",
        detail=t(
            "doctor.detail_dlp_ok",
            executable=exe,
            policy=str(policy) if policy is not None else "default",
        ),
    )


def run_doctor_checks(
    *,
    config_path: Path | None,
    agent_override: str | None,
    db_override: Path | None,
    recovery_dir: Path,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> list[DoctorCheck]:
    """Run read-only local readiness checks without mutating files or contacting providers."""
    checks: list[DoctorCheck] = [_check_runtime()]
    config_check, cfg = _check_config(config_path)
    checks.append(config_check)
    if cfg is not None:
        checks.append(_check_provider(cfg, agent_override, which_fn))
        checks.append(_check_dlp(cfg, agent_override))
    checks.append(_check_adb(which_fn))
    checks.append(_check_history_db(db_override))
    checks.append(_check_recovery_dir(recovery_dir))
    return checks


def run_doctor_command(args: argparse.Namespace) -> None:
    checks = run_doctor_checks(
        config_path=args.config,
        agent_override=args.agent,
        db_override=args.db,
        recovery_dir=args.recovery_dir,
    )
    print_doctor_report(checks)
    if any(chk.status == "error" for chk in checks):
        sys.exit(EXIT_ERROR)
