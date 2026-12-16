from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import cast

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
