#!/usr/bin/env python3
"""Out-of-tree clean-environment smoke test for built wheel and sdist artifacts."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from contextlib import closing
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[1]

LOCALE_HELP_MARKERS: dict[str, str] = {
    "de": "Vollständigen Audit-Assistenten",
    "en": "Run the full audit wizard",
    "es": "Ejecutar el asistente completo",
    "fr": "Lancer l'assistant d'audit complet",
    "it": "Avvia la procedura guidata",
    "pl": "Uruchom pełny kreator audytu",
}

STRIP_ENV_KEYS = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "PYTHONPATH",
)


def _venv_bin(venv_dir: Path, name: str) -> Path:
    if sys.platform == "win32":
        return venv_dir / "Scripts" / f"{name}.exe"
    return venv_dir / "bin" / name


def _isolated_env(home_dir: Path) -> dict[str, str]:
    env = dict(os.environ)
    for key in STRIP_ENV_KEYS:
        env.pop(key, None)

    data_dir = home_dir / "data"
    config_dir = home_dir / "config"
    cache_dir = home_dir / "cache"
    for path in (home_dir, data_dir, config_dir, cache_dir):
        path.mkdir(parents=True, exist_ok=True)

    env.update(
        {
            "HOME": str(home_dir),
            "USERPROFILE": str(home_dir),
            "APPDATA": str(config_dir),
            "LOCALAPPDATA": str(data_dir),
            "XDG_CONFIG_HOME": str(config_dir),
            "XDG_DATA_HOME": str(data_dir),
            "XDG_CACHE_HOME": str(cache_dir),
            "ADB_DEBLOAT_WIZARD_DATA_DIR": str(data_dir / "app"),
            "ADB_DEBLOAT_WIZARD_KEY_PATH": str(data_dir / "keys" / "installation.key"),
            "COLUMNS": "200",
            "PYTHONUTF8": "1",
        }
    )
    return env


def _run_cmd(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def _install_artifact(
    artifact: Path,
    venv_dir: Path,
    *,
    python_spec: str | None,
    find_links: Path | None,
    no_index: bool,
    env: dict[str, str],
) -> tuple[Path, Path]:
    venv_cmd = ["uv", "venv", str(venv_dir)]
    if python_spec:
        venv_cmd.extend(["--python", python_spec])
    _run_cmd(venv_cmd, cwd=venv_dir.parent, env=env)

    venv_py = _venv_bin(venv_dir, "python")
    pip_cmd = ["uv", "pip", "install", "--python", str(venv_py)]
    if find_links is not None:
        pip_cmd.extend(["--find-links", str(find_links)])
    if no_index:
        pip_cmd.append("--no-index")
    pip_cmd.append(str(artifact.resolve()))
    _run_cmd(pip_cmd, cwd=venv_dir.parent, env=env)

    exe = _venv_bin(venv_dir, "adb-debloat-wizard")
    if not exe.is_file():
        raise FileNotFoundError(f"Console script missing after install: {exe}")
    return venv_py, exe


def _prepare_cwds(tmp_path: Path) -> tuple[Path, Path]:
    empty_cwd = tmp_path / "empty_cwd"
    decoy_cwd = tmp_path / "decoy_cwd"
    empty_cwd.mkdir(parents=True, exist_ok=True)
    decoy_cwd.mkdir(parents=True, exist_ok=True)
    (decoy_cwd / "config.yml").write_text(
        "language: pl\n"
        "active_agent: hostile\n"
        "agents:\n"
        "  hostile:\n"
        "    command: ['python', '-c', 'raise SystemExit(99)']\n",
        encoding="utf-8",
    )
    return empty_cwd, decoy_cwd


def _check_cli_basics(
    exe: Path,
    empty_cwd: Path,
    decoy_cwd: Path,
    env: dict[str, str],
    expected_version: str | None,
) -> str:
    ver_empty = _run_cmd([str(exe), "--version"], cwd=empty_cwd, env=env).stdout.strip()
    ver_decoy = _run_cmd([str(exe), "--version"], cwd=decoy_cwd, env=env).stdout.strip()
    if ver_empty != ver_decoy:
        raise AssertionError(f"--version differed across CWDs: {ver_empty!r} != {ver_decoy!r}")
    if not ver_empty.startswith("adb-debloat-wizard "):
        raise AssertionError(f"Unexpected --version output: {ver_empty!r}")
    actual_version = ver_empty.split(" ", 1)[1]
    if expected_version is not None and actual_version != expected_version:
        raise AssertionError(f"Expected version {expected_version!r}, got {actual_version!r}")

    for lang, marker in LOCALE_HELP_MARKERS.items():
        out = _run_cmd([str(exe), "--lang", lang, "--help"], cwd=empty_cwd, env=env).stdout
        if "cli.audit_help" in out or marker not in out:
            raise AssertionError(f"Locale {lang!r} help failed validation")

    fallback_out = _run_cmd([str(exe), "--lang", "zz", "--help"], cwd=empty_cwd, env=env).stdout
    if LOCALE_HELP_MARKERS["en"] not in fallback_out:
        raise AssertionError("Unknown-language fallback to English failed")

    # Decoy CWD config.yml sets language: pl; default --help must remain English
    decoy_help = _run_cmd([str(exe), "--help"], cwd=decoy_cwd, env=env).stdout
    if LOCALE_HELP_MARKERS["en"] not in decoy_help:
        raise AssertionError("Decoy CWD config.yml influenced default CLI language")
    return actual_version


def _check_empty_history_and_rollback(
    exe: Path,
    empty_cwd: Path,
    env: dict[str, str],
    root: Path,
    tmp_path: Path,
) -> None:
    _run_cmd([str(exe), "devices"], cwd=empty_cwd, env=env)
    _run_cmd([str(exe), "history"], cwd=empty_cwd, env=env)
    _run_cmd([str(exe), "db", "--help"], cwd=empty_cwd, env=env)

    data_dir = Path(env["ADB_DEBLOAT_WIZARD_DATA_DIR"])
    key_path = Path(env["ADB_DEBLOAT_WIZARD_KEY_PATH"])
    if (data_dir / "history.sqlite3").exists() or key_path.exists():
        raise AssertionError("Empty history commands must create neither SQLite DB nor key")

    fixtures = root / "tests" / "fixtures"
    for name in ("recovery_legacy_v1.json", "recovery_schema_v2.json"):
        copy_path = tmp_path / name
        shutil.copy2(fixtures / name, copy_path)
        out = _run_cmd(
            [str(exe), "rollback", "--dry-run", str(copy_path)], cwd=empty_cwd, env=env
        ).stdout
        if "OFFLINE PREVIEW" not in out:
            raise AssertionError(f"Unexpected rollback --dry-run output for {name}")


def _check_synthetic_history_commands(
    exe: Path,
    empty_cwd: Path,
    env: dict[str, str],
    root: Path,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "synthetic_db" / "history.sqlite3"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    sql_text = (root / "tests" / "fixtures" / "storage_schema_v1.sql").read_text(encoding="utf-8")
    with closing(sqlite3.connect(db_path)) as conn:
        conn.executescript(sql_text)
        before_counts = (
            conn.execute("SELECT COUNT(*) FROM audits").fetchone()[0],
            conn.execute("SELECT COUNT(*) FROM packages").fetchone()[0],
        )

    dev_out = _run_cmd([str(exe), "devices", "--db", str(db_path)], cwd=empty_cwd, env=env).stdout
    if "synthetic-pixel" not in dev_out:
        raise AssertionError("devices output missing synthetic-pixel")

    hist_out = _run_cmd([str(exe), "history", "--db", str(db_path)], cwd=empty_cwd, env=env).stdout
    if "aaaaaaaa" not in hist_out:
        raise AssertionError("history output missing synthetic audit ID")

    show_out = _run_cmd(
        [str(exe), "show", "--db", str(db_path), "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1"],
        cwd=empty_cwd,
        env=env,
    ).stdout
    if "com.example.telemetry" not in show_out:
        raise AssertionError("show output missing synthetic package")

    diff_out = _run_cmd(
        [
            str(exe),
            "diff",
            "--db",
            str(db_path),
            "--device",
            "11111111-1111-4111-8111-111111111111",
            "--last",
        ],
        cwd=empty_cwd,
        env=env,
    ).stdout
    if "com.example.telemetry" not in diff_out:
        raise AssertionError("diff output missing expected state change")

    _run_cmd([str(exe), "db", "check", "--db", str(db_path)], cwd=empty_cwd, env=env)
    backup_file = tmp_path / "synthetic_backup.sqlite3"
    _run_cmd(
        [str(exe), "db", "backup", "--db", str(db_path), str(backup_file)], cwd=empty_cwd, env=env
    )
    if not backup_file.is_file():
        raise AssertionError("db backup did not create backup file")

    _run_cmd(
        [str(exe), "db", "prune", "--db", str(db_path), "--before", "2026-12-03", "--dry-run"],
        cwd=empty_cwd,
        env=env,
    )
    with closing(sqlite3.connect(db_path)) as conn:
        after_counts = (
            conn.execute("SELECT COUNT(*) FROM audits").fetchone()[0],
            conn.execute("SELECT COUNT(*) FROM packages").fetchone()[0],
        )
    if before_counts != after_counts:
        raise AssertionError(f"db prune --dry-run modified rows: {before_counts} -> {after_counts}")


def _check_installed_offline_audit(
    venv_py: Path,
    venv_dir: Path,
    decoy_cwd: Path,
    env: dict[str, str],
    actual_version: str,
    tmp_path: Path,
) -> None:
    dump_dir = tmp_path / "offline_dump"
    dump_dir.mkdir(parents=True, exist_ok=True)
    (dump_dir / "users_ids.txt").write_text("0\n", encoding="utf-8")
    (dump_dir / "packages_u0_enabled.txt").write_text(
        "package:com.example.bloat\npackage:com.android.settings\n", encoding="utf-8"
    )
    (dump_dir / "running_services.txt").write_text("", encoding="utf-8")
    (dump_dir / "dump_meta.json").write_text(
        json.dumps({"device_serial": "SMOKE-01", "created_at": "2026-12-14T00:00:00+00:00"}),
        encoding="utf-8",
    )

    fake_provider = tmp_path / "fake_provider.py"
    fake_provider.write_text(
        "import json, sys\n"
        "_ = sys.stdin.read()\n"
        "print(json.dumps({\n"
        "  'safe_to_disable': [{'package': 'com.example.bloat', 'profile': 'u0', "
        "'reason': 'Smoke test bloat package', 'risk': 'low'}],\n"
        "  'move_to_shelter': [],\n"
        "  'manual_review': []\n"
        "}))\n",
        encoding="utf-8",
    )
    explicit_cfg = tmp_path / "smoke_config.yml"
    explicit_cfg.write_text(
        "language: en\n"
        "active_agent: fake_local\n"
        "agents:\n"
        "  fake_local:\n"
        f"    command: [{json.dumps(str(venv_py))}, {json.dumps(str(fake_provider))}]\n"
        "    input_mode: stdin\n"
        "    output_mode: stdout\n",
        encoding="utf-8",
    )

    script = (
        "import sys\n"
        "from importlib.metadata import version\n"
        "from pathlib import Path\n"
        "import questionary\n"
        "import adb_debloat_wizard\n"
        "from adb_debloat_wizard import adb, cli, config, history, models\n"
        f"venv_root = Path({json.dumps(str(venv_dir.resolve()))})\n"
        "pkg_file = Path(adb_debloat_wizard.__file__).resolve()\n"
        "assert pkg_file.is_relative_to(venv_root), f'Imported outside venv: {pkg_file}'\n"
        f"assert version('adb-debloat-wizard') == {json.dumps(actual_version)}\n"
        "assert 'hostile' not in config.load_wrapper_config(None).agents\n"
        "def _forbid_adb(*_a, **_k): raise AssertionError('ADB must not run in offline smoke')\n"
        "adb.find_adb = _forbid_adb\n"
        "cli.find_adb = _forbid_adb\n"
        "questionary.confirm = lambda *_a, **_k: type('_C', (), {'ask': lambda _s: True})()\n"
        "questionary.checkbox = lambda *_a, **_k: type('_S', (), {'ask': lambda _s: []})()\n"
        f"dump_dir = Path({json.dumps(str(dump_dir))})\n"
        f"cfg_path = Path({json.dumps(str(explicit_cfg))})\n"
        "sys.argv = ['adb-debloat-wizard', 'audit', '--config', str(cfg_path), '--skip-dump', str(dump_dir), '--dry-run']\n"
        "cli.main()\n"
        "report = models.AuditReport.model_validate_json((dump_dir / 'audit_result.json').read_text(encoding='utf-8'))\n"
        "snap = history.build_audit_snapshot(dump_dir, report, audit_id='smoke-audit-1')\n"
        f"assert snap.wizard_version == {json.dumps(actual_version)}\n"
    )
    _run_cmd([str(venv_py), "-c", script], cwd=decoy_cwd, env=env)
    if (
        not (dump_dir / "audit_result.json").is_file()
        or not (dump_dir / "audit_result.md").is_file()
    ):
        raise AssertionError("Offline audit did not write audit_result.json and audit_result.md")


def smoke_distribution(
    artifact: Path,
    *,
    expected_version: str | None = None,
    python_spec: str | None = None,
    find_links: Path | None = None,
    no_index: bool = False,
    root: Path = DEFAULT_ROOT,
) -> str:
    """Install artifact into an isolated venv outside repo and run full smoke checks."""
    if not artifact.is_file():
        raise FileNotFoundError(f"Artifact not found: {artifact}")

    with tempfile.TemporaryDirectory(prefix="adb-wizard-smoke-") as tmp:
        tmp_path = Path(tmp)
        env = _isolated_env(tmp_path / "home")
        venv_dir = tmp_path / "venv"
        venv_py, exe = _install_artifact(
            artifact,
            venv_dir,
            python_spec=python_spec,
            find_links=find_links,
            no_index=no_index,
            env=env,
        )
        empty_cwd, decoy_cwd = _prepare_cwds(tmp_path)
        actual_version = _check_cli_basics(exe, empty_cwd, decoy_cwd, env, expected_version)
        _check_empty_history_and_rollback(exe, empty_cwd, env, root, tmp_path)
        _check_synthetic_history_commands(exe, empty_cwd, env, root, tmp_path)
        _check_installed_offline_audit(venv_py, venv_dir, decoy_cwd, env, actual_version, tmp_path)
        return actual_version


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Install a built wheel/sdist in an isolated venv and run smoke checks."
    )
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--expected-version", type=str, default=None)
    parser.add_argument("--python", type=str, default=None)
    parser.add_argument("--find-links", type=Path, default=None)
    parser.add_argument("--no-index", action="store_true")
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        version = smoke_distribution(
            args.artifact,
            expected_version=args.expected_version,
            python_spec=args.python,
            find_links=args.find_links,
            no_index=args.no_index,
            root=args.root,
        )
    except (AssertionError, FileNotFoundError, subprocess.CalledProcessError) as exc:
        print(f"[FAILED] Distribution smoke check failed: {exc}", file=sys.stderr)
        if isinstance(exc, subprocess.CalledProcessError):
            if exc.stdout:
                print(exc.stdout, file=sys.stderr)
            if exc.stderr:
                print(exc.stderr, file=sys.stderr)
        return 1

    print(f"[OK] Distribution smoke check passed for {args.artifact.name} (version={version})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
