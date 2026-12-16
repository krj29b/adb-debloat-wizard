"""Direct HTTP LLM API clients (OpenAI-compatible, Anthropic, Gemini)."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, Any

import httpx

from adb_debloat_wizard.i18n import t
from adb_debloat_wizard.models import ApiAgentConfig

if TYPE_CHECKING:
    from adb_debloat_wizard.dlp import ProxyTransportConfig

DEFAULT_BASE_URLS: dict[str, str] = {
    "openai_compat": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com",
    "gemini": "https://generativelanguage.googleapis.com/v1beta",
}

ANTHROPIC_VERSION = "2023-06-01"


class ProviderError(RuntimeError):
    """Base error for LLM provider failures (distinct from report schema validation errors)."""


class ProviderConfigError(ProviderError):
    """Non-retryable provider configuration, credential, or request-rejection error."""


class TransientProviderError(ProviderError):
    """Retryable network, timeout, rate-limit, or temporary provider runtime error."""


def _resolve_api_key(agent: ApiAgentConfig) -> str | None:
    if not agent.api_key_env:
        return None
    key = os.environ.get(agent.api_key_env, "").strip()
    if not key:
        raise ProviderConfigError(t("errors.missing_api_key", env_var=agent.api_key_env))
    return key


def _sanitize_error_text(text: str, api_key: str | None) -> str:
    cleaned = text[:1500]
    if api_key:
        cleaned = cleaned.replace(api_key, "[REDACTED]")
    return cleaned


def build_provider_url(agent: ApiAgentConfig) -> str:
    """Build the target endpoint URL for an API agent."""
    base = (agent.base_url or DEFAULT_BASE_URLS[agent.kind]).rstrip("/")
    if agent.kind == "openai_compat":
        return f"{base}/chat/completions"
    if agent.kind == "anthropic":
        return f"{base}/v1/messages"
    return f"{base}/models/{agent.model}:generateContent"


def _build_httpx_client(
    timeout_seconds: int,
    transport: httpx.BaseTransport | None,
    proxy_config: ProxyTransportConfig | None,
) -> httpx.Client:
    if transport is not None:
        return httpx.Client(timeout=float(timeout_seconds), transport=transport)
    if proxy_config is not None:
        return httpx.Client(
            timeout=float(timeout_seconds),
            proxy=proxy_config.proxy_url,
            verify=proxy_config.ssl_context,
            trust_env=False,
        )
    return httpx.Client(timeout=float(timeout_seconds))


def _post_json(
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    timeout_seconds: int,
    api_key: str | None,
    transport: httpx.BaseTransport | None = None,
    proxy_config: ProxyTransportConfig | None = None,
) -> dict[str, Any]:
    try:
        with _build_httpx_client(timeout_seconds, transport, proxy_config) as client:
            resp = client.post(url, headers=headers, json=payload)
    except httpx.HTTPError as exc:
        if proxy_config is not None and isinstance(exc, (httpx.ProxyError, httpx.ConnectError)):
            from adb_debloat_wizard.dlp import DlpError

            raise DlpError(
                "proxy_connection_failed",
                t("errors.dlp_proxy_connection_failed"),
            ) from exc
        msg = _sanitize_error_text(str(exc), api_key)
        raise TransientProviderError(t("errors.api_network_error", error=msg)) from exc

    if resp.status_code >= 400:
        body = _sanitize_error_text(resp.text, api_key)
        err_msg = t("errors.api_http_error", status=resp.status_code, body=body)
        if resp.status_code == 429 or resp.status_code >= 500:
            raise TransientProviderError(err_msg)
        raise ProviderConfigError(err_msg)

    data: object = resp.json()
    if not isinstance(data, dict):
        raise ValueError("LLM API returned non-object JSON response")
    return data


def _call_openai_compat(
    agent: ApiAgentConfig,
    prompt: str,
    api_key: str | None,
    transport: httpx.BaseTransport | None = None,
    proxy_config: ProxyTransportConfig | None = None,
) -> str:
    url = build_provider_url(agent)
    headers = {"Content-Type": "application/json", **agent.extra_headers}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    payload: dict[str, Any] = {
        "model": agent.model,
        "temperature": agent.temperature,
        "max_tokens": agent.max_tokens,
        "messages": [{"role": "user", "content": prompt}],
    }
    if agent.structured_output:
        payload["response_format"] = {"type": "json_object"}

    data = _post_json(
        url,
        headers,
        payload,
        agent.timeout_seconds,
        api_key,
        transport=transport,
        proxy_config=proxy_config,
    )
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        raise ValueError("OpenAI-compatible API response missing 'choices'")
    content = choices[0].get("message", {}).get("content")
    if not isinstance(content, str):
        raise ValueError("OpenAI-compatible API response missing text content")
    return content


def _call_anthropic(
    agent: ApiAgentConfig,
    prompt: str,
    api_key: str | None,
    transport: httpx.BaseTransport | None = None,
    proxy_config: ProxyTransportConfig | None = None,
) -> str:
    url = build_provider_url(agent)
    headers = {
        "Content-Type": "application/json",
        "anthropic-version": ANTHROPIC_VERSION,
        **agent.extra_headers,
    }
    if api_key:
        headers["x-api-key"] = api_key

    payload: dict[str, Any] = {
        "model": agent.model,
        "temperature": agent.temperature,
        "max_tokens": agent.max_tokens,
        "messages": [{"role": "user", "content": prompt}],
    }

    data = _post_json(
        url,
        headers,
        payload,
        agent.timeout_seconds,
        api_key,
        transport=transport,
        proxy_config=proxy_config,
    )
    blocks = data.get("content")
    if not isinstance(blocks, list) or not blocks:
        raise ValueError("Anthropic API response missing 'content' blocks")
    parts = [b["text"] for b in blocks if isinstance(b, dict) and isinstance(b.get("text"), str)]
    if not parts:
        raise ValueError("Anthropic API response contained no text blocks")
    return "\n".join(parts)


def _extract_gemini_text(data: dict[str, Any]) -> str:
    candidates = data.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        raise ValueError("Gemini API response missing 'candidates'")
    parts = candidates[0].get("content", {}).get("parts")
    if not isinstance(parts, list) or not parts:
        raise ValueError("Gemini API response missing 'parts'")
    texts = [p["text"] for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)]
    if not texts:
        raise ValueError("Gemini API response contained no text parts")
    return "\n".join(texts)


def _call_gemini(
    agent: ApiAgentConfig,
    prompt: str,
    api_key: str | None,
    transport: httpx.BaseTransport | None = None,
    proxy_config: ProxyTransportConfig | None = None,
) -> str:
    url = build_provider_url(agent)
    headers = {"Content-Type": "application/json", **agent.extra_headers}
    if api_key:
        headers["x-goog-api-key"] = api_key

    gen_cfg: dict[str, Any] = {
        "temperature": agent.temperature,
        "maxOutputTokens": agent.max_tokens,
    }
    if agent.structured_output:
        gen_cfg["responseMimeType"] = "application/json"

    payload: dict[str, Any] = {
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": gen_cfg,
    }

    data = _post_json(
        url,
        headers,
        payload,
        agent.timeout_seconds,
        api_key,
        transport=transport,
        proxy_config=proxy_config,
    )
    return _extract_gemini_text(data)


def call_llm_api(
    agent: ApiAgentConfig,
    prompt: str,
    transport: httpx.BaseTransport | None = None,
    proxy_config: ProxyTransportConfig | None = None,
) -> str:
    """Send prompt to the configured LLM HTTP API and return the raw text response."""
    api_key = _resolve_api_key(agent)
    if agent.kind == "openai_compat":
        return _call_openai_compat(
            agent, prompt, api_key, transport=transport, proxy_config=proxy_config
        )
    if agent.kind == "anthropic":
        return _call_anthropic(
            agent, prompt, api_key, transport=transport, proxy_config=proxy_config
        )
    return _call_gemini(agent, prompt, api_key, transport=transport, proxy_config=proxy_config)
