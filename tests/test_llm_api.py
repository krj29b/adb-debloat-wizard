from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from adb_debloat_wizard import agent, cli, i18n, llm_api, models


def _make_dump(tmp_path: Path) -> Path:
    audit_dir = tmp_path / "dump"
    audit_dir.mkdir(parents=True, exist_ok=True)
    (audit_dir / "users_ids.txt").write_text("0\n", encoding="utf-8")
    (audit_dir / "packages_u0_enabled.txt").write_text(
        "package:com.example.bloat\n",
        encoding="utf-8",
    )
    (audit_dir / "running_services.txt").write_text("", encoding="utf-8")
    return audit_dir


def test_wrapper_config_backwards_compat_and_forbids_literal_api_key() -> None:
    cfg = models.WrapperConfig.model_validate(
        {
            "active_agent": "legacy",
            "agents": {
                "legacy": {"command": ["codex", "exec"]},
                "api": {
                    "kind": "openai_compat",
                    "model": "gpt-4.1-mini",
                    "api_key_env": "OPENAI_API_KEY",
                },
            },
        }
    )
    assert isinstance(cfg.agents["legacy"], models.CliAgentConfig)
    assert cfg.agents["legacy"].kind == "cli"
    assert isinstance(cfg.agents["api"], models.ApiAgentConfig)

    with pytest.raises(ValidationError):
        models.ApiAgentConfig.model_validate(
            {
                "kind": "openai_compat",
                "model": "gpt-4.1-mini",
                "api_key": "sk-secret-must-be-rejected",
            }
        )


def test_call_openai_compat_and_keyless_ollama(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TEST_OPENAI_KEY", "sk-test-12345")
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": '{"safe_to_disable": []}'}}]},
        )

    transport = httpx.MockTransport(handler)
    openai_cfg = models.ApiAgentConfig(
        kind="openai_compat",
        model="gpt-4.1-mini",
        api_key_env="TEST_OPENAI_KEY",
        extra_headers={"X-Custom": "1"},
    )
    out = llm_api.call_llm_api(openai_cfg, "audit prompt", transport=transport)
    assert out == '{"safe_to_disable": []}'
    assert str(captured[0].url) == "https://api.openai.com/v1/chat/completions"
    assert captured[0].headers["authorization"] == "Bearer sk-test-12345"
    assert captured[0].headers["x-custom"] == "1"
    body = json.loads(captured[0].content)
    assert body["response_format"] == {"type": "json_object"}

    ollama_cfg = models.ApiAgentConfig(
        kind="openai_compat",
        base_url="http://localhost:11434/v1/",
        model="llama3.3",
        api_key_env=None,
        structured_output=False,
    )
    out2 = llm_api.call_llm_api(ollama_cfg, "audit prompt", transport=transport)
    assert out2 == '{"safe_to_disable": []}'
    assert str(captured[1].url) == "http://localhost:11434/v1/chat/completions"
    assert "authorization" not in captured[1].headers
    assert "response_format" not in json.loads(captured[1].content)


def test_call_anthropic_formats_headers_and_joins_blocks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TEST_ANTHROPIC_KEY", "sk-ant-999")
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={"content": [{"type": "text", "text": '{"safe_to_disable": []}'}]},
        )

    cfg = models.ApiAgentConfig(
        kind="anthropic",
        model="claude-sonnet-4-5",
        api_key_env="TEST_ANTHROPIC_KEY",
    )
    out = llm_api.call_llm_api(cfg, "hello", transport=httpx.MockTransport(handler))
    assert out == '{"safe_to_disable": []}'
    assert str(seen[0].url) == "https://api.anthropic.com/v1/messages"
    assert seen[0].headers["x-api-key"] == "sk-ant-999"
    assert seen[0].headers["anthropic-version"] == llm_api.ANTHROPIC_VERSION


def test_call_gemini_uses_header_not_query_param(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TEST_GEMINI_KEY", "AIza-test-key")
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={"candidates": [{"content": {"parts": [{"text": '{"safe_to_disable": []}'}]}}]},
        )

    cfg = models.ApiAgentConfig(
        kind="gemini",
        model="gemini-2.5-pro",
        api_key_env="TEST_GEMINI_KEY",
    )
    out = llm_api.call_llm_api(cfg, "hello", transport=httpx.MockTransport(handler))
    assert out == '{"safe_to_disable": []}'
    assert "AIza-test-key" not in str(seen[0].url)
    assert seen[0].headers["x-goog-api-key"] == "AIza-test-key"
    body = json.loads(seen[0].content)
    assert body["generationConfig"]["responseMimeType"] == "application/json"


def test_api_errors_redact_keys_and_handle_missing_env(monkeypatch: pytest.MonkeyPatch) -> None:
    i18n.set_language("en")
    monkeypatch.delenv("MISSING_KEY_ENV", raising=False)
    cfg = models.ApiAgentConfig(
        kind="openai_compat",
        model="gpt-4.1-mini",
        api_key_env="MISSING_KEY_ENV",
    )
    with pytest.raises(RuntimeError, match="MISSING_KEY_ENV"):
        llm_api.call_llm_api(cfg, "hello")

    monkeypatch.setenv("SECRET_KEY_ENV", "super-secret-token")
    cfg_secret = cfg.model_copy(update={"api_key_env": "SECRET_KEY_ENV"})

    def err_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text="Invalid token super-secret-token")

    with pytest.raises(RuntimeError) as exc_info:
        llm_api.call_llm_api(cfg_secret, "hello", transport=httpx.MockTransport(err_handler))
    assert "401" in str(exc_info.value)
    assert "super-secret-token" not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("timed out", request=request)

    with pytest.raises(RuntimeError, match="timed out"):
        llm_api.call_llm_api(cfg_secret, "hello", transport=httpx.MockTransport(timeout_handler))


def test_run_agent_with_retry_works_with_api_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    i18n.set_language("en")
    audit_dir = _make_dump(tmp_path)
    calls = {"count": 0}

    def fake_call_llm_api(_cfg: models.ApiAgentConfig, prompt: str) -> str:
        calls["count"] += 1
        if calls["count"] == 1:
            return json.dumps(
                {
                    "safe_to_disable": [
                        {
                            "package": "com.fake.hallucinated",
                            "profile": "u0",
                            "reason": "Hallucinated on first try",
                            "risk": "low",
                        }
                    ],
                    "move_to_shelter": [],
                    "manual_review": [],
                }
            )
        assert "Hallucinated" in prompt
        return json.dumps(
            {
                "safe_to_disable": [
                    {
                        "package": "com.example.bloat",
                        "profile": "u0",
                        "reason": "Verified bloat package",
                        "risk": "low",
                    }
                ],
                "move_to_shelter": [],
                "manual_review": [],
            }
        )

    monkeypatch.setattr(agent, "call_llm_api", fake_call_llm_api)
    api_cfg = models.ApiAgentConfig(kind="openai_compat", model="gpt-4.1-mini", api_key_env=None)
    report = agent.run_agent_with_retry("openai", api_cfg, None, audit_dir, retries=1)
    assert calls["count"] == 2
    assert [i.package for i in report.safe_to_disable] == ["com.example.bloat"]


def test_parse_args_model_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "sys.argv", ["wizard.py", "audit", "--agent", "openai", "--model", "gpt-4.1", "--dry-run"]
    )
    args = cli.parse_args()
    assert args.agent == "openai"
    assert args.model == "gpt-4.1"
