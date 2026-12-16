# Privacy Notice

## What Leaves Your Machine During `audit`

When you run `adb-debloat-wizard audit` and confirm the **Data Transmission Preview**, the selected AI backend receives the assembled audit bundle containing:

- `users_ids.txt` (Android profile IDs such as `u0`, `u10`)
- `packages_u*_*.txt` (installed, enabled, disabled, and uninstalled package identifiers per profile)
- `running_services.txt` (active background services and client packages)
- `device_admins.txt` (Device/Profile Owners and active device administrators)
- `special_access.txt` (Accessibility services, Notification Listeners, and sensitive AppOps grants)
- `privacy_settings.txt` (Private DNS, Wi-Fi/BLE scanning, lockscreen notification, and crash reporting settings)

**Important**:
- Even with `--dry-run`, `audit` still sends the previewed bundle to the selected AI provider for analysis unless you cancel at the confirmation prompt.
- `harden`, `rollback`, `doctor`, `import`, `devices`, `history`, `show`, `diff`, `db`, and read-only `tui` never contact any AI provider (`tui --skip-dump` sends the reviewed audit bundle to the selected AI provider only after confirmation).

### Minimizing or Eliminating Cloud Transmission

- **100% on-device / local**: Use `--agent ollama` (local OpenAI-compatible server) or `custom_local`.
- **Exclude categories**: Pass `--exclude-category <name>` (repeatable) to omit `users`, `packages`, `services`, `device_admins`, `special_access`, or `privacy_settings`.
- **Redact fields**: Pass `--redact <field>` (repeatable) to replace matching `key=value` entries with `[REDACTED]` across both the initial prompt and all validation retry prompts.
- **Optional local DLP sanitization**: Set `dlp.mode: sanitize-required` (or pass `--dlp-mode sanitize-required`) when `agent-dlp` (`0.8.0` / rev `178cb7f`) is installed locally to scan and redact sensitive patterns in the complete prompt before every attempt (fail-closed, zero unsanitized fallback, no stored prompt or replacement maps). Note that local sanitization provides **reduced disclosure**—installed Android package identifiers remain visible for analysis and can still fingerprint a device or user, and external CLI agents may make independent tool/network calls outside the wizard's prompt.
- **Optional HTTPS DLP proxy (`proxy-required`)**: Set `dlp.mode: proxy-required` with `dlp.ca_bundle` and a verified loopback `dlp.proxy_url` (or pass `--dlp-mode proxy-required --dlp-ca-bundle ...`) to bind HTTP API calls (`api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`) to `agent-dlp` with `trust_env=False`, explicit CA verification, live `agent-dlp status --json` and proxy reachability checks, zero direct fallback, and optional defense-in-depth local sanitization before forwarding. CLI agents, local endpoints, and custom base URLs are rejected in `proxy-required` mode. Because HTTPS proxy forwarding terminates TLS locally, the proxy process sees API credentials (`Authorization`, `x-api-key`, `x-goog-api-key`) in transit as well as request/response payloads; keep the local proxy CA and process restricted to trusted local access.

## What Is Stored Locally on Disk

| Artifact | Location | Opt-in / Always | Contents & Sensitivity |
| :--- | :--- | :--- | :--- |
| Audit dumps & reports | `audits/audit_<timestamp>/` | Created by `audit` | Raw package lists, `dump_meta.json` (contains device serial), `audit_result.json`, `audit_result.md`. |
| Recovery journals | `audits/recovery/rollback_*.json` | Created on device writes | Recorded `device_serial`, modified packages/settings, prior states, and checkpoints. Independent of SQLite. |
| SQLite history DB | OS user data dir (`history.sqlite3`) | **Opt-in** (`--history` or `history.enabled: true`) | Package snapshots and HMAC-SHA-256 device IDs. Unencrypted SQLite; omits finding `reason` strings unless `history.include_reasons: true`. Empty `devices`/`history` queries never create a DB. |
| Installation key | OS user config/data dir (`installation.key`) | Created only when saving live history | 32-byte random secret used to compute `serial_hmac` so raw ADB serials are never stored in SQLite. |

See [docs/recovery-and-history.md](docs/recovery-and-history.md) for exact per-OS paths, separate key backup guidance, and manual pruning (`db prune`).
