# Changelog

All notable changes to `adb-debloat-wizard` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (PEP 440 canonical tags `v<version>`).

## [Unreleased]

## [0.2.0] - 2026-12-18

### Added
- Self-contained PyPI/sdist packaging with bundled default `config.yml`, `prompt.md`, and all six locale catalogs (`de`, `en`, `es`, `fr`, `it`, `pl`).
- Configuration precedence `--config` -> per-user OS config path -> bundled defaults, ignoring unrequested working-directory `config.yml` files.
- `--version` CLI flag backed by installed distribution metadata.
- Full Textual TUI (`tui`) with offline recent-audits dashboard, device browser, snapshot diff viewer, live device picker (`--live`) and imported dump consent (`--skip-dump`), per-profile package review, offline recovery journal browser and confirmed rollback (`--recovery`), confirmed package changes (`--allow-writes`) and device hardening (`--harden`), and in-session settings (`s`) with language switching, three accessible themes, provider switching with consent invalidation, and secret-free config/storage display.
- Optional Agent DLP prompt sanitization (`dlp.mode: sanitize-required`) and verified HTTPS proxy forwarding (`dlp.mode: proxy-required`) with loopback/CA checks, verified provider route allowlist, zero direct fallback, pre-consent preview, and `doctor` diagnostics.
- SQLite history schema `v2` with automatic v1-to-v2 migration, `import` command for legacy dumps/reports, and optional rebuildable `recovery_index` (`db sync-recovery`, `db recovery-index`).
- Read-only `doctor` diagnostic command, local OS metadata and per-profile package version-code capture for `diff` upgrade/downgrade tracking, `ACCESS_BACKGROUND_LOCATION` AppOps restriction, and GrapheneOS captive-portal hardening option.
- Release pipeline validation (`scripts/check_release.py`, `scripts/release_manifest.py`, `scripts/smoke_distribution.py`), storage compatibility matrix (`tests/test_storage_compat.py`), `LICENSE`, `SECURITY.md`, `PRIVACY.md`, and `RELEASING.md`.

### Fixed & Hardened
- Hardened recovery journal locking and revision checks (`A02`), imported-dump profile fingerprint verification (`A01`), frozen audit transmission bundles (`A03`), preflighted dependent hardening groups (`A04`), shared critical-package policy (`A05`), dump quality markers (`A06`, `A07`, `A10`), bounded CLI agent timeout retries (`A08`), SQLite schema/backup safety (`A09`, `A11`), and release CI compatibility isolation (`A12`, `A13`).
- Architectural cleanup: centralized `policy.py`, single-pass immutable `capture.py` (`AuditCapture`), shared `audit_workflow.py` stages, cancellable `progress.py` events, and modular `commands/` CLI subpackages.
- Hardened quality gate & PR CI: locale `{placeholder}` and `t()` call-site kwarg parity checks, `80%` minimum coverage floor, Python `3.12`/`3.13` PR CI matrix, and hashed `pip-audit` dependency vulnerability checks.

### Compatibility & Dependencies
- **Supported Python**: Python 3.12 and 3.13 (Windows and Linux).
- **External dependencies**: Android Platform-Tools (`adb`) for live device operations and rollback; an external AI CLI (`codex`, `claude`, `agy`, `opencode`, `custom_local`), API key (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`), or local endpoint (`ollama`) for `audit`.
- **Schema baselines**: Application `0.2.0` · SQLite history schema `v2` (auto-migrates `v1` with pre-upgrade `.bak` backup) · Recovery JSON schema `v2` (independent of SQLite; preserves legacy `v1` in `.v1.bak`).
- **Privacy notice**: Local browsing (`tui`, `devices`, `history`, `show`, `diff`, `rollback --dry-run`) is offline; `audit` sends only the explicitly previewed and approved bundle to your chosen AI provider; history is opt-in (`--history`) with separate `installation.key` recovery and manual pruning (`db prune`).

## [0.1.0] - 2026-12-14

### Added
- Multi-profile Android ADB read-only dump and AI-assisted audit (`audit`), non-root privacy hardening (`harden`), soft AppOps/standby restrictions, and one-command `rollback`.
- Strict Pydantic v2 anti-hallucination dump verification and schema-locked low-risk `safe_to_disable` findings.
- Atomic pre-write recovery journals (`audits/recovery/rollback_*.json`, recovery JSON schema v2) bound strictly to the verified `device_serial`, with live drift/conflict detection, override fidelity (`pm default-state` / `pm enable`), and checkpointed multi-step restore resumption.
- Opt-in local SQLite audit history (`--history`, `devices`, `history`, `show`, `diff`, `db check`, `db backup`, `db prune`, SQLite schema v1) with HMAC-SHA-256 device matching and a separate `installation.key`.
- Built-in localizations for English (`en`), Polish (`pl`), German (`de`), French (`fr`), Italian (`it`), and Spanish (`es`).
- Closed Audit 004 storage and packaging findings (`S401`–`S405`).

### Compatibility & Dependencies
- **Supported Python**: Python 3.12+.
- **External dependencies**: Android Platform-Tools (`adb`) for live device operations and rollback; an external AI CLI (`codex`, `claude`, `agy`, `opencode`, `custom_local`), API key (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`), or local endpoint (`ollama`) for `audit`.
- **Schema baselines**: Application `0.1.0` · SQLite history schema `v1` · Recovery JSON schema `v2`.
