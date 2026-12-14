# Releasing `adb-debloat-wizard`

This runbook documents the release authority setup, release workflow, schema compatibility rules, and incident recovery procedures for maintainers.

## 1. Core Release Invariant

**Build each candidate once.** The `build` job produces one wheel (`.whl`) and one source archive (`.tar.gz`), records their exact byte sizes and SHA-256 digests in `manifest.json` and `SHA256SUMS`, and uploads immutable workflow artifacts. Every downstream job (`smoke`, `test-publish`, `test-install`, `publish`, `verify-public`, `github-release`) verifies and consumes those exact bytes—never rebuilding or substituting files.

## 2. One-Time GitHub & PyPI Authority Setup (PR 3 Checklist)

1. **PyPI & TestPyPI project control**:
   - Verify availability/ownership of the normalized project name `adb-debloat-wizard` separately on [PyPI](https://pypi.org/) and [TestPyPI](https://test.pypi.org/).
   - Enable hardware/app MFA on both accounts and store recovery codes offline.
2. **GitHub deployment environments**:
   - Create environments named `testpypi` and `pypi` in repository settings.
   - Restrict `pypi` deployments to protected release tags (`v*`) and require manual reviewer approval before `publish` executes.
   - Protect `main` and release tag patterns (`v*`): require PR review for workflow/build/publishing changes and restrict tag creation, force-push, and deletion.
3. **Trusted Publishers (OIDC — no persistent API tokens)**:
   Configure a GitHub Trusted Publisher (or pending publisher) on each index matching these exact values:

| Field | TestPyPI | PyPI |
| :--- | :--- | :--- |
| Project | `adb-debloat-wizard` | `adb-debloat-wizard` |
| Owner | `krj29b` | `krj29b` |
| Repository | `adb-debloat-wizard` | `adb-debloat-wizard` |
| Workflow filename | `release.yml` | `release.yml` |
| Environment | `testpypi` | `pypi` |
| Upload endpoint | `https://test.pypi.org/legacy/` | `https://upload.pypi.org/legacy/` |

## 3. Preparing and Executing a Release

1. **Pre-release checks locally**:
   ```bash
   uv lock --check
   uv sync --frozen --group dev
   uv run --frozen python scripts/quality_gate.py
   ```
2. **Prepare the release PR**:
   - Update `[project].version` in `pyproject.toml` (canonical PEP 440, e.g. `0.2.0b1` or `0.2.0`; no local `+...` or `.dev...` suffixes).
   - Keep `wizard.py` PEP 723 dependencies synchronized with `pyproject.toml`.
   - Add a `## [<version>] - YYYY-MM-DD` section to `CHANGELOG.md` documenting supported Python versions, external dependencies (`adb`, AI clients), provider privacy notice, known limitations, and schema compatibility.
   - Run `uv lock` and commit `uv.lock`.
3. **Manual TestPyPI staging rehearsal (optional, recommended before first production release)**:
   - Run `workflow_dispatch` on `.github/workflows/release.yml` from `main` with `publish_testpypi: true` (note: rehearsals consume that version number on TestPyPI; use a distinct prerelease version or bump before production).
   - Verify `publish`, `verify-public`, and `github-release` do not run on manual dispatches.
4. **Create the protected release tag on the merged `main` commit**:
   ```bash
   git tag -s v0.2.0b1 -m "Release v0.2.0b1"
   git push origin v0.2.0b1
   ```
5. **Candidate review & approval**:
   - Inspect `validate`, `quality`, `storage-compat` (sanitized summary only), `archive-negative`, `build`, `smoke` (Ubuntu/Windows x Python 3.12/3.13), `test-publish`, and `test-install`.
   - Approve the `pypi` environment deployment only after confirming the commit SHA, version, test summary, and `manifest.json` / `SHA256SUMS` digests match.
6. **Post-publication installation verification**:
   - For prereleases (e.g. `0.2.0b1`), document explicit version pins:
     ```bash
     uvx --from 'adb-debloat-wizard==0.2.0b1' adb-debloat-wizard --version
     pipx install 'adb-debloat-wizard==0.2.0b1'
     ```
   - For final releases, verify unpinned installation as well (`uvx adb-debloat-wizard --version` / `pipx install adb-debloat-wizard`).

## 4. Schema Compatibility & Downgrade Policy

- **Independent version numbers**: Application version (`pyproject.toml`), SQLite history schema (`CURRENT_SCHEMA_VERSION = 1`), and Recovery JSON schema (`RECOVERY_SCHEMA_VERSION = 2`) evolve independently.
- **Preserving user data across upgrades/downgrades**:
  - `audits/recovery/rollback_*.json` files remain readable across upgrades (legacy v1 files migrate safely with a one-time `.v1.bak` backup).
  - If an older application build refuses to open a SQLite history database created by a newer schema (`SchemaVersionError`), **never edit `PRAGMA user_version`**. Preserve the existing `history.sqlite3` and `installation.key` untouched, and restore a verified compatible backup (`db backup`) into a separate path (`--db`).

## 5. Failure Handling & Incident Recovery

| Failure | Maintainer Action |
| :--- | :--- |
| Tag/metadata mismatch, test failure, or prohibited archive file | Stop before upload. Fix the source via reviewed PR and create a fresh candidate tag. |
| OIDC authorization fails | Verify Trusted Publisher owner, repository, `release.yml` filename, environment name (`testpypi`/`pypi`), and upload endpoint. Never add a long-lived API token. |
| Upload times out or partially succeeds | Query the target index JSON API (`/pypi/adb-debloat-wizard/<version>/json`). Compare filenames and SHA-256 digests against the retained `manifest.json` from the workflow run (`retention-days: 90`). Stop on any mismatch; upload only missing files from the exact original build artifacts after approval. |
| PyPI succeeds but GitHub Release fails | Re-run only the `github-release` step against the existing tag and original verified workflow artifacts (`dist-artifacts` + `release-metadata`). Never rebuild or republish to PyPI. |
| Published version is defective | Assess impact, warn users, yank the affected PyPI release if appropriate, and publish a corrected patch/beta version with a tested downgrade/recovery note. |
| Sensitive information is published | Pause release automation immediately, revoke exposed credentials, follow [SECURITY.md](SECURITY.md), and contact PyPI/GitHub support (yanking alone does not remove already-downloaded copies). |
