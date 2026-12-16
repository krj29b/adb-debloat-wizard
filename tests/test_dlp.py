from __future__ import annotations

import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from threading import Event, Thread
from typing import cast

import certifi
import httpx
import pytest
import questionary

from adb_debloat_wizard import agent, capture, cli, dlp, i18n, llm_api, models, planner


def _make_dump(tmp_path: Path) -> Path:
    audit_dir = tmp_path / "dump"
    audit_dir.mkdir(parents=True, exist_ok=True)
    (audit_dir / "users_ids.txt").write_text("0\n", encoding="utf-8")
    (audit_dir / "packages_u0_enabled.txt").write_text(
        "package:com.example.health\npackage:com.example.keep\n",
        encoding="utf-8",
    )
    (audit_dir / "packages_u0_disabled.txt").write_text("", encoding="utf-8")
    (audit_dir / "packages_u0_all_uninstalled.txt").write_text(
        "package:com.example.health\npackage:com.example.keep\n",
        encoding="utf-8",
    )
    (audit_dir / "running_services.txt").write_text("", encoding="utf-8")
    (audit_dir / "privacy_settings.txt").write_text(
        "global.owner_email=dev@example.invalid\n"
        "global.proxy_ip=10.4.3.2\n"
        "global.wifi_scan_always_enabled=1\n",
        encoding="utf-8",
    )
    return audit_dir


def _write_fake_dlp_executable(tmp_path: Path, name: str = "fake-agent-dlp") -> Path:
    py_script = tmp_path / f"{name}_impl.py"
    py_script.write_text(
        "import os, sys\n"
        "if os.environ.get('DLP_RECORD_ARGS'):\n"
        "    with open(os.environ['DLP_RECORD_ARGS'], 'w', encoding='utf-8') as f:\n"
        "        f.write('\\n'.join(sys.argv[1:]))\n"
        "if os.environ.get('DLP_RECORD_ENV'):\n"
        "    with open(os.environ['DLP_RECORD_ENV'], 'w', encoding='utf-8') as f:\n"
        "        f.write('\\n'.join(sorted(os.environ.keys())))\n"
        "text = sys.stdin.read()\n"
        "text = text.replace('dev@example.invalid', '[REDACTED:EMAIL_ADDRESS]')\n"
        "text = text.replace('10.4.3.2', '[REDACTED:IP_ADDRESS]')\n"
        "text = text.replace('retry-leak@example.invalid', '[REDACTED:EMAIL_ADDRESS]')\n"
        "sys.stdout.write(text)\n",
        encoding="utf-8",
    )
    if os.name == "nt":
        wrapper = tmp_path / f"{name}.cmd"
        wrapper.write_text(
            f'@echo off\r\n"{sys.executable}" "{py_script}" %*\r\n', encoding="utf-8"
        )
        return wrapper
    wrapper = tmp_path / name
    wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{py_script}" "$@"\n', encoding="utf-8")
    wrapper.chmod(0o755)
    return wrapper


def _valid_report_json() -> str:
    return json.dumps(
        {
            "safe_to_disable": [
                {
                    "package": "com.example.health",
                    "profile": "u0",
                    "reason": "Optional telemetry stub",
                    "risk": "low",
                }
            ],
            "move_to_shelter": [],
            "manual_review": [],
        }
    )


def test_default_off_works_without_dlp_executable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = models.WrapperConfig.model_validate(
        {
            "active_agent": "openai",
            "agents": {
                "openai": {"kind": "openai_compat", "model": "gpt-4.1-mini", "api_key_env": None}
            },
        }
    )
    assert cfg.dlp.mode == "off"

    audit_dir = _make_dump(tmp_path)
    monkeypatch.setattr(
        dlp,
        "sanitize_prompt_with_dlp",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("DLP must not run in off mode")),
    )
    monkeypatch.setattr(agent, "call_llm_api", lambda *_a, **_k: _valid_report_json())
    report = agent.run_agent_with_retry(
        "openai",
        cfg.agents["openai"],
        base_prompt=None,
        audit_dir=audit_dir,
        retries=0,
        dlp_config=cfg.dlp,
    )
    assert [item.package for item in report.safe_to_disable] == ["com.example.health"]


def test_resolve_executable_policy_and_minimal_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    with pytest.raises(dlp.DlpError) as exc_blank:
        dlp.resolve_dlp_executable("   ")
    assert exc_blank.value.reason == "untrusted_executable"

    with pytest.raises(dlp.DlpError) as exc_rel:
        dlp.resolve_dlp_executable("./agent-dlp")
    assert exc_rel.value.reason == "untrusted_executable"

    with pytest.raises(dlp.DlpError) as exc_missing:
        dlp.resolve_dlp_executable(str(tmp_path / "does-not-exist"))
    assert exc_missing.value.reason == "missing_executable"

    with pytest.raises(dlp.DlpError) as exc_policy:
        dlp.resolve_dlp_policy_file(str(tmp_path / "missing-policy.toml"))
    assert exc_policy.value.reason == "missing_policy"

    # Relative "." in PATH must be ignored when resolving bare names
    monkeypatch.chdir(tmp_path)
    exe = _write_fake_dlp_executable(tmp_path, "local-dlp")
    with pytest.raises(dlp.DlpError) as exc_cwd:
        dlp.resolve_dlp_executable(exe.name, path_env=f".{os.pathsep}relative_dir")
    assert exc_cwd.value.reason == "missing_executable"

    resolved = dlp.resolve_dlp_executable(exe.name, path_env=f".{os.pathsep}{tmp_path}")
    assert Path(resolved).resolve() == exe.resolve()

    env = dlp.build_dlp_env(
        {
            "PATH": str(tmp_path),
            "OPENAI_API_KEY": "sk-secret",
            "ANTHROPIC_API_KEY": "sk-ant",
            "GEMINI_API_KEY": "AIza-secret",
            "HTTPS_PROXY": "http://127.0.0.1:8080",
            "UNRELATED_SECRET": "top-secret",
        }
    )
    assert "OPENAI_API_KEY" not in env
    assert "ANTHROPIC_API_KEY" not in env
    assert "GEMINI_API_KEY" not in env
    assert "HTTPS_PROXY" not in env
    assert "UNRELATED_SECRET" not in env
    assert env["PYTHONUTF8"] == "1"

    policy_file = tmp_path / "policy.toml"
    policy_file.write_text("[dlp]\nmode = 'dlp-only'\n", encoding="utf-8")
    seen_cmds: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        seen_cmds.append(cmd)
        payload = cast(bytes, kwargs["input"])
        return subprocess.CompletedProcess(cmd, 0, stdout=payload, stderr=b"")

    monkeypatch.setattr(dlp.subprocess, "run", fake_run)
    bundle = capture.load_audit_capture(tmp_path).raw_sections if False else ""
    audit_dir = _make_dump(tmp_path / "d")
    bundle_text = capture.load_audit_capture(audit_dir).freeze_bundle().rendered_bundle
    prompt = agent.build_prompt(
        None, audit_dir, frozen_bundle=capture.load_audit_capture(audit_dir).freeze_bundle()
    )
    res = dlp.sanitize_prompt_with_dlp(
        prompt,
        models.DlpConfig(
            mode="sanitize-required",
            executable=str(exe),
            policy_file=str(policy_file),
        ),
        bundle_text=bundle_text,
    )
    assert seen_cmds[0][1:] == ["--dlp-policy-file", str(policy_file), "sanitize", "--stdin"]
    assert res.preview.retained_packages == 2
    assert bundle == ""


def test_outbound_json_and_cli_sanitization_across_all_providers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    audit_dir = _make_dump(tmp_path)
    custom_prompt = tmp_path / "custom_prompt.md"
    custom_prompt.write_text(
        "Audit for owner dev@example.invalid on host 10.4.3.2.\nReturn strict JSON.",
        encoding="utf-8",
    )
    exe = _write_fake_dlp_executable(tmp_path)
    dlp_cfg = models.DlpConfig(mode="sanitize-required", executable=str(exe))

    monkeypatch.setenv("TEST_OPENAI_KEY", "sk-openai")
    monkeypatch.setenv("TEST_ANTHROPIC_KEY", "sk-ant")
    monkeypatch.setenv("TEST_GEMINI_KEY", "AIza-gem")

    captured_payloads: list[tuple[str, bytes]] = []
    orig_client = httpx.Client

    def _mock_client_factory(*_args: object, **_kwargs: object) -> httpx.Client:
        def handler(request: httpx.Request) -> httpx.Response:
            captured_payloads.append((str(request.url), request.content))
            if "anthropic.com" in str(request.url):
                return httpx.Response(
                    200, json={"content": [{"type": "text", "text": _valid_report_json()}]}
                )
            if "googleapis.com" in str(request.url):
                return httpx.Response(
                    200,
                    json={"candidates": [{"content": {"parts": [{"text": _valid_report_json()}]}}]},
                )
            return httpx.Response(
                200,
                json={"choices": [{"message": {"content": _valid_report_json()}}]},
            )

        return orig_client(transport=httpx.MockTransport(handler))

    monkeypatch.setattr(llm_api.httpx, "Client", _mock_client_factory)

    api_agents = [
        models.ApiAgentConfig(
            kind="openai_compat", model="gpt-4.1-mini", api_key_env="TEST_OPENAI_KEY"
        ),
        models.ApiAgentConfig(
            kind="anthropic", model="claude-sonnet-4-5", api_key_env="TEST_ANTHROPIC_KEY"
        ),
        models.ApiAgentConfig(
            kind="gemini", model="gemini-flash-latest", api_key_env="TEST_GEMINI_KEY"
        ),
    ]
    for idx, cfg in enumerate(api_agents):
        report = agent.run_agent_with_retry(
            f"api-{idx}",
            cfg,
            base_prompt=custom_prompt,
            audit_dir=audit_dir,
            retries=0,
            dlp_config=dlp_cfg,
        )
        assert [i.package for i in report.safe_to_disable] == ["com.example.health"]
        plan = planner.build_action_plan(report, audit_dir)
        assert [i.package for i in plan.eligible_disable] == ["com.example.health"]

    assert len(captured_payloads) == 3
    for _url, raw_body in captured_payloads:
        text = raw_body.decode("utf-8")
        assert "dev@example.invalid" not in text
        assert "10.4.3.2" not in text
        assert "[REDACTED:EMAIL_ADDRESS]" in text
        assert "[REDACTED:IP_ADDRESS]" in text
        assert "com.example.health" in text

    # Also test CliAgentConfig path (preserving real subprocess.run for DLP executable)
    cli_seen: list[str] = []
    orig_subprocess_run = subprocess.run

    def fake_cli_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[object]:
        if cmd[0].endswith("fake-cli"):
            cli_seen.append(cast(str, kwargs["input"]))
            return subprocess.CompletedProcess(cmd, 0, stdout=_valid_report_json(), stderr="")
        return orig_subprocess_run(cmd, **kwargs)  # type: ignore[call-overload]

    monkeypatch.setattr(
        agent.shutil, "which", lambda name: "/usr/bin/fake-cli" if name == "fake-cli" else None
    )
    monkeypatch.setattr(agent.subprocess, "run", fake_cli_run)
    cli_cfg = models.CliAgentConfig(command=["fake-cli"], input_mode="stdin", output_mode="stdout")
    cli_report = agent.run_agent_with_retry(
        "cli",
        cli_cfg,
        base_prompt=custom_prompt,
        audit_dir=audit_dir,
        retries=0,
        dlp_config=dlp_cfg,
    )
    assert [i.package for i in cli_report.safe_to_disable] == ["com.example.health"]
    assert "dev@example.invalid" not in cli_seen[0]
    assert "10.4.3.2" not in cli_seen[0]
    assert "com.example.health" in cli_seen[0]


def test_retry_feedback_is_sanitized_before_next_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    audit_dir = _make_dump(tmp_path)
    exe = _write_fake_dlp_executable(tmp_path)
    dlp_cfg = models.DlpConfig(mode="sanitize-required", executable=str(exe))
    api_cfg = models.ApiAgentConfig(kind="openai_compat", model="gpt-4.1-mini", api_key_env=None)

    seen_prompts: list[str] = []
    attempts = {"n": 0}

    def fake_api(_cfg: models.ApiAgentConfig, prompt: str) -> str:
        seen_prompts.append(prompt)
        attempts["n"] += 1
        if attempts["n"] == 1:
            return json.dumps(
                {
                    "safe_to_disable": [
                        {
                            "package": "com.hallucinated.pkg",
                            "profile": "u0",
                            "reason": "leaks retry-leak@example.invalid",
                            "risk": "low",
                        }
                    ],
                    "move_to_shelter": [],
                    "manual_review": [],
                }
            )
        return _valid_report_json()

    monkeypatch.setattr(agent, "call_llm_api", fake_api)
    report = agent.run_agent_with_retry(
        "openai",
        api_cfg,
        base_prompt=None,
        audit_dir=audit_dir,
        retries=1,
        dlp_config=dlp_cfg,
    )
    assert [i.package for i in report.safe_to_disable] == ["com.example.health"]
    assert len(seen_prompts) == 2
    assert "retry-leak@example.invalid" not in seen_prompts[1]
    assert "[REDACTED:EMAIL_ADDRESS]" in seen_prompts[1]


def test_dlp_failures_are_terminal_with_zero_upstream_calls_and_no_leaks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    i18n.set_language("en")
    audit_dir = _make_dump(tmp_path)
    exe = _write_fake_dlp_executable(tmp_path)
    api_cfg = models.ApiAgentConfig(kind="openai_compat", model="gpt-4.1-mini", api_key_env=None)

    upstream_calls = {"n": 0}

    def forbid_upstream(*_args: object, **_kwargs: object) -> str:
        upstream_calls["n"] += 1
        raise AssertionError("Upstream provider must never be called on DLP failure")

    monkeypatch.setattr(agent, "call_llm_api", forbid_upstream)

    secret_canary = "canary-secret-string-9911"
    secret_prompt = tmp_path / "p.md"
    secret_prompt.write_text(f"Audit with {secret_canary}", encoding="utf-8")

    # 1. Missing executable
    with pytest.raises(SystemExit) as exc1:
        agent.run_agent_with_retry(
            "openai",
            api_cfg,
            base_prompt=secret_prompt,
            audit_dir=audit_dir,
            retries=1,
            dlp_config=models.DlpConfig(
                mode="sanitize-required",
                executable=str(tmp_path / "missing-dlp"),
            ),
        )
    assert exc1.value.code == 1

    # 2. Non-zero exit with raw secret in stderr/stdout
    def fake_nonzero(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(
            cmd,
            2,
            stdout=secret_canary.encode("utf-8"),
            stderr=f"blocked {secret_canary}".encode(),
        )

    monkeypatch.setattr(dlp.subprocess, "run", fake_nonzero)
    with pytest.raises(SystemExit) as exc2:
        agent.run_agent_with_retry(
            "openai",
            api_cfg,
            base_prompt=secret_prompt,
            audit_dir=audit_dir,
            retries=1,
            dlp_config=models.DlpConfig(mode="sanitize-required", executable=str(exe)),
        )
    assert exc2.value.code == 1

    # 3. Timeout with raw output attached
    def fake_timeout(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[bytes]:
        raise subprocess.TimeoutExpired(cmd, 30, output=secret_canary.encode("utf-8"))

    monkeypatch.setattr(dlp.subprocess, "run", fake_timeout)
    with pytest.raises(SystemExit) as exc3:
        agent.run_agent_with_retry(
            "openai",
            api_cfg,
            base_prompt=secret_prompt,
            audit_dir=audit_dir,
            retries=1,
            dlp_config=models.DlpConfig(mode="sanitize-required", executable=str(exe)),
        )
    assert exc3.value.code == 1

    # 4. Empty output, invalid UTF-8, oversized output
    for bad_stdout in (b"", b"   \n", b"\xff\xfe", b"x" * 70_000):
        monkeypatch.setattr(
            dlp.subprocess,
            "run",
            lambda cmd, _out=bad_stdout, **_kw: subprocess.CompletedProcess(
                cmd, 0, stdout=_out, stderr=b""
            ),
        )
        with pytest.raises(SystemExit) as exc_bad:
            agent.run_agent_with_retry(
                "openai",
                api_cfg,
                base_prompt=secret_prompt,
                audit_dir=audit_dir,
                retries=0,
                dlp_config=models.DlpConfig(
                    mode="sanitize-required",
                    executable=str(exe),
                    max_output_bytes=65_536,
                ),
            )
        assert exc_bad.value.code == 1

    assert upstream_calls["n"] == 0
    combined_out = capsys.readouterr().out
    assert secret_canary not in combined_out
    assert "dev@example.invalid" not in combined_out


def test_contract_preservation_and_exclude_category(tmp_path: Path) -> None:
    i18n.set_language("en")
    audit_dir = _make_dump(tmp_path)
    cap = capture.load_audit_capture(audit_dir)

    full_bundle = cap.freeze_bundle()
    full_prompt = agent.build_prompt(None, audit_dir, frozen_bundle=full_bundle)
    assert dlp.verify_sanitized_prompt_contract(full_prompt, full_bundle.rendered_bundle) == 2

    with pytest.raises(dlp.DlpError) as exc_schema:
        dlp.verify_sanitized_prompt_contract(
            full_prompt.replace('"safe_to_disable"', "[REDACTED]"),
            full_bundle.rendered_bundle,
        )
    assert exc_schema.value.reason == "contract_broken"

    with pytest.raises(dlp.DlpError) as exc_pkg:
        dlp.verify_sanitized_prompt_contract(
            full_prompt.replace("package:com.example.health", "package:[REDACTED]"),
            full_bundle.rendered_bundle,
        )
    assert exc_pkg.value.reason == "contract_broken"

    with pytest.raises(dlp.DlpError) as exc_file:
        dlp.verify_sanitized_prompt_contract(
            full_prompt.replace('<file name="privacy_settings.txt">', "<file>"),
            full_bundle.rendered_bundle,
        )
    assert exc_file.value.reason == "contract_broken"

    # Excluding packages category must not trigger missing package/profile contract failures
    no_pkgs_bundle = cap.freeze_bundle(exclude_categories=["packages"])
    no_pkgs_prompt = agent.build_prompt(None, audit_dir, frozen_bundle=no_pkgs_bundle)
    assert dlp.verify_sanitized_prompt_contract(no_pkgs_prompt, no_pkgs_bundle.rendered_bundle) == 0


def test_cli_audit_preconsent_dlp_preview_and_doctor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    i18n.set_language("en")
    audit_dir = _make_dump(tmp_path)
    exe = _write_fake_dlp_executable(tmp_path)
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(
        "language: en\n"
        "active_agent: openai\n"
        "dlp:\n"
        "  mode: sanitize-required\n"
        f"  executable: {json.dumps(str(exe))}\n"
        "agents:\n"
        "  openai:\n"
        "    kind: openai_compat\n"
        "    model: gpt-4.1-mini\n"
        "    api_key_env: null\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(
        questionary, "confirm", lambda *_a, **_k: type("_A", (), {"ask": lambda _s: True})()
    )
    monkeypatch.setattr(
        questionary, "checkbox", lambda *_a, **_k: type("_A", (), {"ask": lambda _s: []})()
    )

    sent_prompts: list[str] = []

    def fake_api(_cfg: models.ApiAgentConfig, prompt: str) -> str:
        sent_prompts.append(prompt)
        return _valid_report_json()

    monkeypatch.setattr(agent, "call_llm_api", fake_api)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "adb-debloat-wizard",
            "audit",
            "--config",
            str(cfg_path),
            "--skip-dump",
            str(audit_dir),
            "--dry-run",
        ],
    )
    cli.main()
    out = capsys.readouterr().out
    assert "Local DLP Sanitization Preview" in out
    assert "Retained package identifiers disclosed to provider: 2" in out
    assert len(sent_prompts) == 1
    assert "dev@example.invalid" not in sent_prompts[0]
    assert "10.4.3.2" not in sent_prompts[0]
    # No prompt or replacement map artifacts are persisted in audit_dir
    assert not any("prompt" in p.name or "map" in p.name for p in audit_dir.iterdir())

    # Doctor checks: valid DLP -> exit 0; missing DLP executable -> exit 1
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "adb-debloat-wizard",
            "doctor",
            "--config",
            str(cfg_path),
            "--db",
            str(tmp_path / "missing.sqlite3"),
            "--recovery-dir",
            str(tmp_path / "missing_rec"),
        ],
    )
    cli.main()
    doc_out = capsys.readouterr().out
    assert "Local DLP" in doc_out

    bad_cfg = tmp_path / "bad_dlp_cfg.yml"
    bad_cfg.write_text(
        "language: en\n"
        "active_agent: openai\n"
        "dlp:\n"
        "  mode: sanitize-required\n"
        f"  executable: {json.dumps(str(tmp_path / 'missing-dlp'))}\n"
        "agents:\n"
        "  openai:\n"
        "    kind: openai_compat\n"
        "    model: gpt-4.1-mini\n"
        "    api_key_env: null\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "adb-debloat-wizard",
            "doctor",
            "--config",
            str(bad_cfg),
            "--db",
            str(tmp_path / "missing.sqlite3"),
            "--recovery-dir",
            str(tmp_path / "missing_rec"),
        ],
    )
    with pytest.raises(SystemExit) as exc_doc:
        cli.main()
    assert exc_doc.value.code == 1


@pytest.mark.skipif(shutil.which("agent-dlp") is None, reason="agent-dlp executable not installed")
def test_live_local_agent_dlp_smoke(tmp_path: Path) -> None:
    i18n.set_language("en")
    audit_dir = _make_dump(tmp_path)
    bundle = capture.load_audit_capture(audit_dir).freeze_bundle()
    prompt = agent.build_prompt(None, audit_dir, frozen_bundle=bundle)
    res = dlp.sanitize_prompt_with_dlp(
        prompt,
        models.DlpConfig(mode="sanitize-required", executable="agent-dlp"),
        bundle_text=bundle.rendered_bundle,
    )
    assert "dev@example.invalid" not in res.prompt
    assert "10.4.3.2" not in res.prompt
    assert "[REDACTED:EMAIL_ADDRESS]" in res.prompt
    assert "[REDACTED:IP_ADDRESS]" in res.prompt
    assert "package:com.example.health" in res.prompt
    assert res.preview.retained_packages == 2


def _write_test_ca_bundle(tmp_path: Path) -> Path:
    certifi_txt = Path(certifi.where()).read_text(encoding="utf-8")
    begin = "-----BEGIN CERTIFICATE-----"
    end = "-----END CERTIFICATE-----"
    start_idx = certifi_txt.index(begin)
    end_idx = certifi_txt.index(end, start_idx) + len(end)
    ca_path = tmp_path / "ca-bundle.pem"
    ca_path.write_text(certifi_txt[start_idx:end_idx] + "\n", encoding="utf-8")
    return ca_path


def _write_fake_proxy_cli(
    tmp_path: Path,
    status_payload: dict[str, object],
    name: str = "fake-proxy-dlp",
) -> Path:
    status_file = tmp_path / f"{name}_status.json"
    status_file.write_text(json.dumps(status_payload), encoding="utf-8")
    py_script = tmp_path / f"{name}_impl.py"
    py_script.write_text(
        "import pathlib, sys\n"
        "args = sys.argv[1:]\n"
        "if args == ['status', '--json']:\n"
        f"    sys.stdout.write(pathlib.Path({str(status_file)!r}).read_text(encoding='utf-8'))\n"
        "elif 'sanitize' in args:\n"
        "    text = sys.stdin.read()\n"
        "    text = text.replace('dev@example.invalid', '[REDACTED:EMAIL_ADDRESS]')\n"
        "    text = text.replace('10.4.3.2', '[REDACTED:IP_ADDRESS]')\n"
        "    text = text.replace('retry-leak@example.invalid', '[REDACTED:EMAIL_ADDRESS]')\n"
        "    sys.stdout.write(text)\n"
        "else:\n"
        "    sys.exit(2)\n",
        encoding="utf-8",
    )
    if os.name == "nt":
        wrapper = tmp_path / f"{name}.cmd"
        wrapper.write_text(
            f'@echo off\r\n"{sys.executable}" "{py_script}" %*\r\n', encoding="utf-8"
        )
        return wrapper
    wrapper = tmp_path / name
    wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{py_script}" "$@"\n', encoding="utf-8")
    wrapper.chmod(0o755)
    return wrapper


def _healthy_status_payload(port: int, *, mode: str = "dlp-only") -> dict[str, object]:
    return {
        "schema_version": 1,
        "state": "RUNNING",
        "mode": mode,
        "protection": "verified",
        "components": [{"name": "mitmdump", "port": port, "state": "running"}],
    }


@contextmanager
def _open_stub_proxy_port() -> Iterator[int]:
    stop_event = Event()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(16)
        srv.settimeout(0.05)
        port = int(srv.getsockname()[1])

        def _accept_loop() -> None:
            while not stop_event.is_set():
                try:
                    conn, _addr = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                conn.close()

        worker = Thread(target=_accept_loop, daemon=True)
        worker.start()
        try:
            yield port
        finally:
            stop_event.set()
            srv.close()
            worker.join(timeout=1.0)


def test_proxy_route_url_ca_status_and_stopped_proxy_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    ca_path = _write_test_ca_bundle(tmp_path)

    # Supported provider routes
    for url in (
        "https://api.openai.com/v1/chat/completions",
        "https://api.anthropic.com/v1/messages",
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-flash-latest:generateContent",
    ):
        dlp.validate_proxy_route(url)

    # Unsupported routes, custom gateways, HTTP, and non-443 ports fail closed
    for bad_url in (
        "http://api.openai.com/v1/chat/completions",
        "https://api.openai.com:8443/v1/chat/completions",
        "https://openrouter.ai/api/v1/chat/completions",
        "http://localhost:11434/v1/chat/completions",
        "https://api.openai.com/v1/embeddings",
    ):
        with pytest.raises(dlp.DlpError) as exc_route:
            dlp.validate_proxy_route(bad_url)
        assert exc_route.value.reason == "unsupported_route"

    # Invalid proxy URLs fail closed
    for bad_proxy in (
        "https://evil.example:8080",
        "http://127.0.0.1",
        "http://user:pass@127.0.0.1:8080",
        "ftp://127.0.0.1:8080",
        "http://127.0.0.1:8080/path",
    ):
        with pytest.raises(dlp.DlpError) as exc_url:
            dlp.validate_proxy_url(bad_proxy)
        assert exc_url.value.reason == "invalid_proxy_url"

    # Invalid / missing / relative CA bundles fail closed
    bad_pem = tmp_path / "bad.pem"
    bad_pem.write_bytes(b"not-a-valid-pem-certificate")
    monkeypatch.chdir(tmp_path)
    for bad_ca in (None, "ca-bundle.pem", str(tmp_path / "missing.pem"), str(bad_pem)):
        with pytest.raises(dlp.DlpError) as exc_ca:
            dlp.load_proxy_ssl_context(bad_ca)
        assert exc_ca.value.reason == "invalid_ca_bundle"

    # CLI agent rejected in proxy-required mode
    with _open_stub_proxy_port() as port:
        exe = _write_fake_proxy_cli(tmp_path, _healthy_status_payload(port))

        with pytest.raises(dlp.DlpError) as exc_cli:
            dlp.prepare_proxy_transport(
                models.CliAgentConfig(command=["codex", "exec"]),
                models.DlpConfig(
                    mode="proxy-required",
                    executable=str(exe),
                    proxy_url=f"http://127.0.0.1:{port}",
                    ca_bundle=str(ca_path),
                ),
            )
        assert exc_cli.value.reason == "unsupported_provider"

        # Unverified status JSON -> fail closed
        bad_status_exe = _write_fake_proxy_cli(
            tmp_path,
            {
                "state": "DEGRADED",
                "mode": "dlp-only",
                "protection": "unverified",
                "components": [{"name": "mitmdump", "port": port, "state": "stopped"}],
            },
            name="bad-status-dlp",
        )
        with pytest.raises(dlp.DlpError) as exc_unverified:
            dlp.prepare_proxy_transport(
                models.ApiAgentConfig(kind="openai_compat", model="gpt-4.1-mini"),
                models.DlpConfig(
                    mode="proxy-required",
                    executable=str(bad_status_exe),
                    proxy_url=f"http://127.0.0.1:{port}",
                    ca_bundle=str(ca_path),
                ),
            )
        assert exc_unverified.value.reason == "proxy_unverified"

        # Mode mismatch (combined when dlp-only expected) -> fail closed
        combined_exe = _write_fake_proxy_cli(
            tmp_path, _healthy_status_payload(port, mode="combined"), name="combined-dlp"
        )
        with pytest.raises(dlp.DlpError) as exc_mode:
            dlp.prepare_proxy_transport(
                models.ApiAgentConfig(kind="openai_compat", model="gpt-4.1-mini"),
                models.DlpConfig(
                    mode="proxy-required",
                    executable=str(combined_exe),
                    proxy_url=f"http://127.0.0.1:{port}",
                    ca_bundle=str(ca_path),
                    proxy_expected_mode="dlp-only",
                ),
            )
        assert exc_mode.value.reason == "proxy_mode_mismatch"

    # Closed ephemeral port -> stopped proxy fails closed
    with pytest.raises(dlp.DlpError) as exc_stopped:
        dlp.prepare_proxy_transport(
            models.ApiAgentConfig(kind="openai_compat", model="gpt-4.1-mini"),
            models.DlpConfig(
                mode="proxy-required",
                executable=str(exe),
                proxy_url=f"http://127.0.0.1:{port}",
                ca_bundle=str(ca_path),
            ),
        )
    assert exc_stopped.value.reason == "proxy_stopped"


def test_explicit_proxy_binding_ignores_no_proxy_and_blocks_direct_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    ca_path = _write_test_ca_bundle(tmp_path)
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("no_proxy", "*")
    monkeypatch.setenv("HTTPS_PROXY", "http://unrelated.invalid:9999")
    monkeypatch.setenv("TEST_OPENAI_KEY", "sk-proxy-test")

    with _open_stub_proxy_port() as port:
        exe = _write_fake_proxy_cli(tmp_path, _healthy_status_payload(port))
        api_cfg = models.ApiAgentConfig(
            kind="openai_compat", model="gpt-4.1-mini", api_key_env="TEST_OPENAI_KEY"
        )
        dlp_cfg = models.DlpConfig(
            mode="proxy-required",
            executable=str(exe),
            proxy_url=f"http://127.0.0.1:{port}",
            ca_bundle=str(ca_path),
        )
        proxy_cfg = dlp.prepare_proxy_transport(api_cfg, dlp_cfg)

    seen_client_kwargs: list[dict[str, object]] = []

    class FakeClient:
        def __init__(self, **kwargs: object) -> None:
            seen_client_kwargs.append(kwargs)

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def post(self, _url: str, **_kwargs: object) -> httpx.Response:
            return httpx.Response(
                200, json={"choices": [{"message": {"content": _valid_report_json()}}]}
            )

    monkeypatch.setattr(llm_api.httpx, "Client", FakeClient)
    out = llm_api.call_llm_api(api_cfg, "prompt", proxy_config=proxy_cfg)
    assert json.loads(out)["safe_to_disable"][0]["package"] == "com.example.health"
    assert len(seen_client_kwargs) == 1
    kw = seen_client_kwargs[0]
    assert kw["proxy"] == f"http://127.0.0.1:{port}"
    assert kw["trust_env"] is False
    verify_ctx = cast(ssl.SSLContext, kw["verify"])
    assert verify_ctx.verify_mode == ssl.CERT_REQUIRED
    assert verify_ctx.check_hostname is True

    # ProxyError must fail closed with DlpError (no direct fallback)
    class FailingProxyClient(FakeClient):
        def post(self, _url: str, **_kwargs: object) -> httpx.Response:
            raise httpx.ProxyError("proxy down")

    monkeypatch.setattr(llm_api.httpx, "Client", FailingProxyClient)
    with pytest.raises(dlp.DlpError) as exc_conn:
        llm_api.call_llm_api(api_cfg, "prompt", proxy_config=proxy_cfg)
    assert exc_conn.value.reason == "proxy_connection_failed"


def _build_reversible_session_client(upstream_seen: dict[str, str]) -> type:
    class SessionProxyClient:
        def __init__(self, **_kwargs: object) -> None:
            self._session_map: dict[str, str] = {}

        def __enter__(self) -> SessionProxyClient:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def post(self, _url: str, **kwargs: object) -> httpx.Response:
            payload = cast(dict[str, object], kwargs["json"])
            messages = cast(list[dict[str, str]], payload["messages"])
            raw_text = messages[0]["content"]
            placeholder = "<<DLP_EMAIL_1>>"
            email = (
                "alice@example.invalid"
                if "alice@example.invalid" in raw_text
                else "bob@example.invalid"
            )
            assert email in raw_text
            self._session_map[placeholder] = email
            masked = raw_text.replace(email, placeholder)
            upstream_seen[email] = masked
            assert email not in masked
            upstream_resp = json.dumps(
                {
                    "safe_to_disable": [
                        {
                            "package": "com.example.health",
                            "profile": "u0",
                            "reason": f"Telemetry for {placeholder}",
                            "risk": "low",
                        }
                    ],
                    "move_to_shelter": [],
                    "manual_review": [],
                }
            )
            restored = upstream_resp.replace(placeholder, self._session_map[placeholder])
            return httpx.Response(200, json={"choices": [{"message": {"content": restored}}]})

    return SessionProxyClient


def _build_defense_proxy_client(port: int, seen_prompts: list[str]) -> type:
    attempts = {"n": 0}

    class DefenseProxyClient:
        def __init__(self, **kwargs: object) -> None:
            assert kwargs["proxy"] == f"http://127.0.0.1:{port}"
            assert kwargs["trust_env"] is False

        def __enter__(self) -> DefenseProxyClient:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def post(self, _url: str, **kwargs: object) -> httpx.Response:
            payload = cast(dict[str, object], kwargs["json"])
            messages = cast(list[dict[str, str]], payload["messages"])
            seen_prompts.append(messages[0]["content"])
            attempts["n"] += 1
            if attempts["n"] == 1:
                bad = json.dumps(
                    {
                        "safe_to_disable": [
                            {
                                "package": "com.hallucinated.pkg",
                                "profile": "u0",
                                "reason": "leaks retry-leak@example.invalid",
                                "risk": "low",
                            }
                        ],
                        "move_to_shelter": [],
                        "manual_review": [],
                    }
                )
                return httpx.Response(200, json={"choices": [{"message": {"content": bad}}]})
            return httpx.Response(
                200, json={"choices": [{"message": {"content": _valid_report_json()}}]}
            )

    return DefenseProxyClient


def test_reversible_proxy_placeholders_session_isolation_and_defense_in_depth_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    ca_path = _write_test_ca_bundle(tmp_path)

    with _open_stub_proxy_port() as port:
        exe = _write_fake_proxy_cli(tmp_path, _healthy_status_payload(port))
        api_cfg = models.ApiAgentConfig(
            kind="openai_compat", model="gpt-4.1-mini", api_key_env=None
        )

        # 1. Compare reversible proxy placeholders (proxy_local_sanitize=False) across concurrent sessions
        upstream_seen: dict[str, str] = {}
        audit_a = _make_dump(tmp_path / "sess_a")
        (audit_a / "privacy_settings.txt").write_text(
            "global.owner_email=alice@example.invalid\n", encoding="utf-8"
        )
        audit_b = _make_dump(tmp_path / "sess_b")
        (audit_b / "privacy_settings.txt").write_text(
            "global.owner_email=bob@example.invalid\n", encoding="utf-8"
        )

        proxy_only_cfg = models.DlpConfig(
            mode="proxy-required",
            executable=str(exe),
            proxy_url=f"http://127.0.0.1:{port}",
            ca_bundle=str(ca_path),
            proxy_local_sanitize=False,
        )
        proxy_cfg = dlp.prepare_proxy_transport(api_cfg, proxy_only_cfg)

        def _run_session(audit_dir: Path) -> str:
            prompt = agent.build_prompt(
                None,
                audit_dir,
                frozen_bundle=capture.load_audit_capture(audit_dir).freeze_bundle(),
            )
            return llm_api.call_llm_api(api_cfg, prompt, proxy_config=proxy_cfg)

        monkeypatch.setattr(
            llm_api.httpx, "Client", _build_reversible_session_client(upstream_seen)
        )
        with ThreadPoolExecutor(max_workers=2) as pool:
            fut_a = pool.submit(_run_session, audit_a)
            fut_b = pool.submit(_run_session, audit_b)
            res_a = json.loads(fut_a.result())
            res_b = json.loads(fut_b.result())

        assert "alice@example.invalid" not in upstream_seen["alice@example.invalid"]
        assert "bob@example.invalid" not in upstream_seen["bob@example.invalid"]
        assert "<<DLP_EMAIL_1>>" in upstream_seen["alice@example.invalid"]
        assert "<<DLP_EMAIL_1>>" in upstream_seen["bob@example.invalid"]
        assert res_a["safe_to_disable"][0]["reason"] == "Telemetry for alice@example.invalid"
        assert res_b["safe_to_disable"][0]["reason"] == "Telemetry for bob@example.invalid"

        # 2. Defense-in-depth default (proxy_local_sanitize=True) enforces local sanitization + retry filtering
        defense_cfg = models.DlpConfig(
            mode="proxy-required",
            executable=str(exe),
            proxy_url=f"http://127.0.0.1:{port}",
            ca_bundle=str(ca_path),
            proxy_local_sanitize=True,
        )
        seen_prompts: list[str] = []
        monkeypatch.setattr(
            llm_api.httpx, "Client", _build_defense_proxy_client(port, seen_prompts)
        )
        report = agent.run_agent_with_retry(
            "openai",
            api_cfg,
            base_prompt=None,
            audit_dir=_make_dump(tmp_path / "def"),
            retries=1,
            dlp_config=defense_cfg,
        )
        assert [i.package for i in report.safe_to_disable] == ["com.example.health"]
        assert len(seen_prompts) == 2
        assert "dev@example.invalid" not in seen_prompts[0]
        assert "retry-leak@example.invalid" not in seen_prompts[1]
        assert "[REDACTED:EMAIL_ADDRESS]" in seen_prompts[1]


def test_cli_audit_proxy_required_preview_abort_and_doctor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    i18n.set_language("en")
    ca_path = _write_test_ca_bundle(tmp_path)
    audit_dir = _make_dump(tmp_path)
    monkeypatch.setattr(
        questionary, "confirm", lambda *_a, **_k: type("_A", (), {"ask": lambda _s: True})()
    )
    monkeypatch.setattr(
        questionary, "checkbox", lambda *_a, **_k: type("_A", (), {"ask": lambda _s: []})()
    )

    with _open_stub_proxy_port() as port:
        exe = _write_fake_proxy_cli(tmp_path, _healthy_status_payload(port))
        cfg_path = tmp_path / "proxy_cfg.yml"
        cfg_path.write_text(
            "language: en\n"
            "active_agent: openai\n"
            "dlp:\n"
            "  mode: proxy-required\n"
            f"  executable: {json.dumps(str(exe))}\n"
            f"  proxy_url: http://127.0.0.1:{port}\n"
            f"  ca_bundle: {json.dumps(str(ca_path))}\n"
            "agents:\n"
            "  openai:\n"
            "    kind: openai_compat\n"
            "    model: gpt-4.1-mini\n"
            "    api_key_env: null\n"
            "  codex:\n"
            "    command: ['codex', 'exec']\n",
            encoding="utf-8",
        )

        # doctor succeeds when proxy is healthy
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "adb-debloat-wizard",
                "doctor",
                "--config",
                str(cfg_path),
                "--db",
                str(tmp_path / "missing.sqlite3"),
                "--recovery-dir",
                str(tmp_path / "missing_rec"),
            ],
        )
        cli.main()
        doc_out = capsys.readouterr().out
        assert "Proxy ready" in doc_out

        # audit --dlp-mode proxy-required --dlp-proxy-no-local-sanitize shows proxy preview
        class ProxyAuditClient:
            def __init__(self, **_kwargs: object) -> None:
                pass

            def __enter__(self) -> ProxyAuditClient:
                return self

            def __exit__(self, *_args: object) -> None:
                return None

            def post(self, _url: str, **_kwargs: object) -> httpx.Response:
                return httpx.Response(
                    200, json={"choices": [{"message": {"content": _valid_report_json()}}]}
                )

        monkeypatch.setattr(llm_api.httpx, "Client", ProxyAuditClient)
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "adb-debloat-wizard",
                "audit",
                "--config",
                str(cfg_path),
                "--skip-dump",
                str(audit_dir),
                "--dry-run",
                "--dlp-proxy-no-local-sanitize",
            ],
        )
        cli.main()
        audit_out = capsys.readouterr().out
        assert "DLP HTTPS Proxy Preview" in audit_out
        assert f"http://127.0.0.1:{port}" in audit_out
        assert "Local Sanitize: off" in audit_out

        # CLI agent in proxy-required mode aborts before consent with zero upstream calls
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "adb-debloat-wizard",
                "audit",
                "--config",
                str(cfg_path),
                "--agent",
                "codex",
                "--skip-dump",
                str(audit_dir),
                "--dry-run",
            ],
        )
        with pytest.raises(SystemExit) as exc_cli_abort:
            cli.main()
        assert exc_cli_abort.value.code == 1
        capsys.readouterr()

    # Stopped proxy causes doctor to exit 1
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "adb-debloat-wizard",
            "doctor",
            "--config",
            str(cfg_path),
            "--db",
            str(tmp_path / "missing.sqlite3"),
            "--recovery-dir",
            str(tmp_path / "missing_rec"),
        ],
    )
    with pytest.raises(SystemExit) as exc_stopped_doc:
        cli.main()
    assert exc_stopped_doc.value.code == 1
