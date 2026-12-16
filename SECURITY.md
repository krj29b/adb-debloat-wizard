# Security Policy

## Reporting a Vulnerability

If you discover a security issue in `adb-debloat-wizard`, please avoid disclosing exploit details in public issues before a fix is available.

- Open a private security advisory on GitHub (`https://github.com/krj29b/adb-debloat-wizard/security/advisories/new`) or contact the maintainer listed in `pyproject.toml`.
- Include the affected version (`adb-debloat-wizard --version`), reproduction steps, and potential impact.

## Security Model & Invariants

`adb-debloat-wizard` runs with the privileges of the invoking OS user and can execute `adb` device commands and configured local CLI agent executables. The codebase enforces the following boundaries:

1. **Untrusted working-directory `config.yml` is ignored**: When `--config` is not explicitly passed, `adb-debloat-wizard` resolves configuration only from the OS per-user config directory or the packaged default `config.yml`. Because `config.yml` can define executable `command` arrays for CLI agents, placing a `config.yml` in a shared or downloaded folder has no effect unless explicitly requested via `--config`.
2. **CLI agent isolation**: CLI agents execute inside a fresh `TemporaryDirectory` (`cwd=tmp_path`) with a filtered environment (`BASE_SAFE_ENV_VARS` + per-agent `pass_env` + explicit `env`). Unrelated environment secrets are stripped.
3. **No literal API keys in config**: `ApiAgentConfig` forbids unknown fields (`extra="forbid"`) and accepts only `api_key_env` (the name of an environment variable), never raw secret literals.
4. **Strict device serial binding**: Every device write and rollback binds to the exact `device_serial` verified by `require_adb_device()`. Imported dumps (`--skip-dump`) default to read-only dry-run unless `--allow-writes` is passed and `dump_meta.json` matches the live serial, freshness window, and per-profile package SHA-256 fingerprints.
5. **Private file permissions & ACLs**: Newly created SQLite history databases, backups, and `installation.key` files are created exclusively (`O_CREAT | O_EXCL`) with owner-only permissions (`0o600` on POSIX, single-owner ACLs on Windows) without weakening or overwriting permissions on existing parent directories.
6. **Zero automatic device changes**: All interactive package and setting selectors default to unchecked / `False`.
7. **Fail-closed Agent DLP boundaries**: Optional `sanitize-required` mode resolves `agent-dlp` and policy files only from trusted absolute/explicit `PATH` locations (ignoring relative `PATH` entries) and aborts with zero provider calls on error, timeout, or prompt-contract damage. Optional `proxy-required` mode rejects CLI subprocesses and unverified endpoints, requires a loopback proxy URL without embedded credentials, verifies `agent-dlp status --json` and proxy reachability, and binds `httpx.Client(..., trust_env=False, verify=<CA SSLContext>)` with explicit CA verification and zero direct fallback.

## Leaked Secret or Accidental Exposure Response

If sensitive data (an API key, `installation.key`, device dump, or SQLite history database) is accidentally committed or published:

1. Pause automation or revoke the exposed credential immediately at the provider.
2. Rotate `installation.key` if device HMAC linkability is affected, and remove untracked `audits/`, `android_audit/`, `*.sqlite3*`, and `*.key` files from any shared location.
3. For PyPI/GitHub release incidents, follow the incident recovery procedures in [RELEASING.md](RELEASING.md).
