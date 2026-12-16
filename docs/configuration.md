# Configuration, Prompts & Localization

Back to [README.md](../README.md) · See also [CLI Reference](cli-reference.md) · [Recovery & History](recovery-and-history.md) · [Architecture](architecture.md)

---

## Configuration Resolution & Migration

`adb-debloat-wizard` resolves `config.yml` in strict descending priority:

1. **Explicit `--config PATH`**: Fails immediately with a clear error if the file does not exist.
2. **OS per-user configuration file**:
   - **Linux**: `$XDG_CONFIG_HOME/adb-debloat-wizard/config.yml` (fallback `~/.config/adb-debloat-wizard/config.yml`)
   - **macOS**: `~/Library/Application Support/adb-debloat-wizard/config.yml`
   - **Windows**: `%APPDATA%\adb-debloat-wizard\config.yml`
3. **Bundled package defaults**: `src/adb_debloat_wizard/config.yml` loaded via `importlib.resources` (contains zero secrets or local paths).

> **Security note**: An unrequested `config.yml` in the current working directory is intentionally ignored because `config.yml` can define executable CLI agent commands. If you previously customized `./config.yml` in a working directory, copy it to your per-user path above or pass `--config ./config.yml` explicitly.

## `config.yml` Overview

`config.yml` defines the default `language`, `active_agent`, optional `history` preferences, and each agent's invocation settings:

```yaml
language: en
active_agent: codex

history:
  enabled: false
  include_reasons: false

agents:
  codex:
    command: ["codex", "exec", "--sandbox", "read-only", "--skip-git-repo-check", "--ephemeral", "-o", "{output_file}", "-"]
    input_mode: stdin
    output_mode: file
    timeout_seconds: 300
```

Preconfigured entries in `config.yml` include CLI agents (`claude`, `codex`, `agy`, `opencode`, `custom_local`) and direct LLM API agents (`openai`, `anthropic`, `gemini`, `ollama`).

---

## CLI Agent Fields (`kind: cli`, default)

| Field | Values / Default | Description |
| :--- | :--- | :--- |
| `kind` | `"cli"` (default) | Optional for backwards compatibility with CLI agents. |
| `command` | `list[str]` (required) | Executable and arguments. Supports placeholders: `{prompt_file}`, `{output_file}`, `{schema_file}`, `{prompt}`. |
| `input_mode` | `"stdin"` \| `"file"` \| `"arg"` (default: `"stdin"`) | How the prompt is passed to the agent. Prefer `stdin` or `file` over `arg` to avoid hitting Windows' ~32 KB command-line length limit on large dumps. |
| `output_mode` | `"stdout"` \| `"file"` (default: `"stdout"`) | Whether the agent writes its response to stdout or to `{output_file}`. |
| `stdout_envelope_key` | `str \| null` (default: `null`) | JSON key to unwrap when an agent wraps its output in a JSON envelope (e.g., `result` for `claude`, `response` for `agy`). |
| `timeout_seconds` | `10`–`3600` (default: `300`) | Subprocess timeout in seconds. |
| `env` | `dict[str, str]` (default: `{}`) | Extra environment variables passed to the agent process (e.g., `NO_COLOR: "1"`). |
| `pass_env` | `list[str]` (default: `[]`) | Explicit allowlist of parent environment variable names (e.g., `OPENAI_API_KEY`) forwarded to the CLI subprocess; unrelated parent secrets are stripped. |

---

## Direct LLM API Fields (`kind: openai_compat | anthropic | gemini`)

```yaml
agents:
  openai:
    kind: openai_compat
    model: gpt-4.1-mini
    api_key_env: OPENAI_API_KEY

  ollama:
    kind: openai_compat
    base_url: http://localhost:11434/v1
    model: llama3.3
    api_key_env: null
```

| Field | Values / Default | Description |
| :--- | :--- | :--- |
| `kind` | `"openai_compat"` \| `"anthropic"` \| `"gemini"` | Provider wire format (`openai_compat` works with OpenAI, OpenRouter, Ollama, LM Studio, vLLM, Groq, etc.). |
| `model` | `str` (required) | Model identifier (overridable via `--model`). |
| `base_url` | `str \| null` (default: provider URL) | Override API endpoint (e.g., `http://localhost:11434/v1` for Ollama). |
| `api_key_env` | `str \| null` (default: `null`) | Environment variable name holding the API key (`null` for keyless local servers). Literal `api_key` fields are intentionally rejected to prevent accidental commits. |
| `temperature` | `0.0`–`2.0` (default: `0.0`) | Sampling temperature. |
| `max_tokens` | `256`–`200000` (default: `8192`) | Maximum output tokens. |
| `timeout_seconds` | `10`–`3600` (default: `180`) | HTTP request timeout in seconds. |
| `structured_output` | `bool` (default: `true`) | Requests JSON response mode when supported by the provider. |
| `extra_headers` | `dict[str, str]` (default: `{}`) | Optional extra HTTP headers (e.g., OpenRouter `HTTP-Referer` / `X-Title`). |

> **Privacy note for cloud APIs**: Cloud LLM APIs receive your device's package list and running services for analysis. To keep all audit data strictly on-device, use a local `ollama` / `openai_compat` endpoint or `custom_local` CLI agent, or trim transmitted data with `--exclude-category` and `--redact`.

---

## `history` Configuration

| Field | Default | Description |
| :--- | :--- | :--- |
| `enabled` | `false` | Whether live non-dry-run audits save a pre-change snapshot to SQLite by default. `--history` / `--no-history` on the CLI always override this setting; `--dry-run` skips saving unless `--history` is explicitly passed. |
| `include_reasons` | `false` | Whether AI-generated free-text `reason` strings are persisted in SQLite `findings`. Left `false` by default because model reasons can repeat sensitive details. |

---

## Optional Local DLP Sanitization & HTTPS Proxy (`dlp`, Agent DLP `0.8.0` / rev `178cb7f`)

`adb-debloat-wizard` can optionally filter outgoing audit prompts (including custom `prompt.md`, JSON Schema, audit bundle, and retry error feedback) through a separately installed `agent-dlp` binary—either locally via `agent-dlp sanitize --stdin` or over an explicit verified HTTPS proxy (`proxy-required`):

```yaml
dlp:
  mode: off                        # "off" (default), "sanitize-required", or "proxy-required"
  executable: agent-dlp            # bare command name in PATH or trusted absolute path
  policy_file: null                # optional path to a local policy TOML file
  timeout_seconds: 30              # 5–300 seconds
  max_output_bytes: 5000000
  proxy_url: http://127.0.0.1:8080 # explicit loopback HTTPS proxy URL (proxy-required)
  ca_bundle: null                  # path to the Agent DLP CA certificate bundle (PEM)
  proxy_expected_mode: dlp-only    # expected agent-dlp status mode: "dlp-only" or "combined"
  proxy_local_sanitize: true       # defense-in-depth local sanitization before proxy forwarding
```

| Field | Default | Description |
| :--- | :--- | :--- |
| `mode` | `"off"` | `"off"` skips DLP; `"sanitize-required"` requires `agent-dlp sanitize --stdin` on every attempt; `"proxy-required"` binds HTTP API traffic to the verified `agent-dlp` HTTPS proxy (`trust_env=False`, zero direct fallback). Missing binary, relative paths, missing policy/CA, timeout, refusal, unsupported routes/providers, or stopped proxies fail closed before sending any provider call. |
| `executable` | `"agent-dlp"` | Bare executable name resolved from absolute `PATH` entries (relative/`.` `PATH` entries are ignored) or an explicit absolute path. Overrideable via `--dlp-executable`. |
| `policy_file` | `null` | Optional local policy TOML passed via `--dlp-policy-file`. Overrideable via `--dlp-policy`. |
| `timeout_seconds` | `30` | Subprocess timeout in seconds (`5`–`300`). |
| `max_output_bytes` | `5000000` | Maximum accepted UTF-8 stdout bytes (`65536`–`50000000`). |
| `proxy_url` | `"http://127.0.0.1:8080"` | Loopback HTTP proxy URL (`http://127.0.0.1:<port>`, `http://localhost:<port>`, or `http://[::1]:<port>`). Overrideable via `--dlp-proxy-url`. |
| `ca_bundle` | `null` | Readable PEM certificate file trusted for TLS verification through the proxy (required when `mode: proxy-required`). Overrideable via `--dlp-ca-bundle`. |
| `proxy_expected_mode` | `"dlp-only"` | Expected `mode` field reported by `agent-dlp status --json` (`"dlp-only"` or `"combined"`). Mismatches, `"unverified"` protection, or stopped proxy components abort fail-closed. |
| `proxy_local_sanitize` | `true` | Runs local `agent-dlp sanitize --stdin` before sending through the proxy for defense-in-depth across initial prompts and retries. Disable only with `proxy_local_sanitize: false` or `--dlp-proxy-no-local-sanitize`. |

> **Verified proxy routes & provider restrictions**: `proxy-required` only supports HTTP API providers configured on the verified Agent DLP HTTPS routes: `https://api.openai.com/v1/chat/completions`, `https://api.anthropic.com/v1/messages`, and `https://generativelanguage.googleapis.com/v1beta/models`. CLI subprocess agents (`gemini_cli`, `codex_cli`, `claude_cli`, `opencode_cli`, etc.), local Ollama endpoints, and custom base URLs/gateways are rejected in `proxy-required` mode.

> **Credential-sensitive TLS termination & reduced disclosure**: Because `proxy-required` routes TLS-terminated HTTPS requests through a local MITM proxy, **that proxy inspects HTTP authorization headers (`Authorization`, `x-api-key`, `x-goog-api-key`) as well as prompt and response payloads**. Run only a trusted local `agent-dlp` instance with a dedicated local CA bundle and appropriate filesystem permissions. In both `sanitize-required` and `proxy-required` modes, Android package identifiers and schema structure remain preserved so `AuditReport` validation and planning work—combine DLP with `--exclude-category` / `--redact` or an on-device model (`ollama` / `custom_local`) when strict privacy is required. Note also that external CLI agents in `sanitize-required` mode may still initiate independent context or network requests outside the supplied prompt.

---

## Prompt Customization (`prompt.md`)

The default audit instructions are bundled inside the package at `src/adb_debloat_wizard/prompt.md` (covering leftover data from uninstalled apps, cross-profile duplicates between `u0` and Shelter `u10`, OEM/carrier bloatware & telemetry, and unjustified background services).

To customize the instructions, either place a `prompt.md` in your working directory or pass `--prompt path/to/custom.md`. At runtime, the wizard appends the dump files, the strict JSON Schema, and the target report language instruction.

---

## Localization (`src/adb_debloat_wizard/locales/`)

Translation catalogs are packaged inside `src/adb_debloat_wizard/locales/*.yml` and loaded via `importlib.resources` so installed wheels work from any directory:

- `en.yml` (English — canonical fallback)
- `pl.yml` (Polish)
- `de.yml` (German)
- `fr.yml` (French)
- `it.yml` (Italian)
- `es.yml` (Spanish)

To add a new language:
1. Copy `src/adb_debloat_wizard/locales/en.yml` to `src/adb_debloat_wizard/locales/<code>.yml` and translate the values (preserving `{placeholder}` tokens).
2. Run with `--lang <code>` or set `language: <code>` in `config.yml`. Any missing keys automatically fall back to `en.yml`.
3. Verify 100% key parity across all locales with `uv run python scripts/quality_gate.py`.
