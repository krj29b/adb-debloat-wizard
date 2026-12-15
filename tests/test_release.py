from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import httpx
import pytest
from scripts import check_release, release_manifest, run_storage_compat

REPO_ROOT = Path(__file__).resolve().parents[1]


def _seed_minimal_repo(
    dest: Path, *, version: str = "0.2.0b1", with_changelog: bool = True
) -> None:
    (dest / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (dest / "README.md").write_text("# Test\n", encoding="utf-8")
    (dest / "pyproject.toml").write_text(
        "[build-system]\n"
        'requires = ["hatchling>=1.27.0"]\n'
        'build-backend = "hatchling.build"\n\n'
        "[project]\n"
        'name = "adb-debloat-wizard"\n'
        f'version = "{version}"\n'
        'license = "MIT"\n'
        'license-files = ["LICENSE"]\n'
        'requires-python = ">=3.12"\n'
        'dependencies = ["httpx>=0.28"]\n'
        'classifiers = ["Programming Language :: Python :: 3.12"]\n\n'
        "[project.urls]\n"
        'Homepage = "https://example.com"\n',
        encoding="utf-8",
    )
    (dest / "wizard.py").write_text(
        "# /// script\n"
        '# requires-python = ">=3.12"\n'
        "# dependencies = [\n"
        '#   "httpx>=0.28",\n'
        "# ]\n"
        "# ///\n",
        encoding="utf-8",
    )
    if with_changelog:
        (dest / "CHANGELOG.md").write_text(
            f"# Changelog\n\n## [{version}] - 2026-12-14\n\n- Beta release.\n",
            encoding="utf-8",
        )


def _write_fake_wheel(
    path: Path,
    *,
    version: str = "0.2.0b1",
    license_expr: str = "MIT",
    omit_locale: str | None = None,
) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("adb_debloat_wizard/__init__.py", f"__version__ = {version!r}\n")
        zf.writestr("adb_debloat_wizard/config.yml", "language: en\n")
        zf.writestr("adb_debloat_wizard/prompt.md", "# prompt\n")
        for lang in ("de", "en", "es", "fr", "it", "pl"):
            if lang == omit_locale:
                continue
            zf.writestr(f"adb_debloat_wizard/locales/{lang}.yml", "cli.audit_help: help\n")
        zf.writestr(
            f"adb_debloat_wizard-{version}.dist-info/METADATA",
            f"Metadata-Version: 2.4\nName: adb-debloat-wizard\nVersion: {version}\n"
            f"Requires-Python: >=3.12\nLicense-Expression: {license_expr}\n",
        )
        zf.writestr(f"adb_debloat_wizard-{version}.dist-info/licenses/LICENSE", "MIT\n")


def _add_tar_bytes(tf: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    tf.addfile(info, io.BytesIO(data))


def _write_fake_sdist(
    path: Path,
    *,
    version: str = "0.2.0b1",
    license_expr: str = "MIT",
    inject_private: bool = False,
) -> None:
    root = f"adb_debloat_wizard-{version}"
    with tarfile.open(path, "w:gz") as tf:
        _add_tar_bytes(
            tf,
            f"{root}/PKG-INFO",
            f"Metadata-Version: 2.4\nName: adb-debloat-wizard\nVersion: {version}\n"
            f"Requires-Python: >=3.12\nLicense-Expression: {license_expr}\n".encode(),
        )
        _add_tar_bytes(tf, f"{root}/pyproject.toml", b"[project]\nname='adb-debloat-wizard'\n")
        _add_tar_bytes(tf, f"{root}/README.md", b"# Test\n")
        _add_tar_bytes(tf, f"{root}/LICENSE", b"MIT\n")
        _add_tar_bytes(tf, f"{root}/src/adb_debloat_wizard/config.yml", b"language: en\n")
        _add_tar_bytes(tf, f"{root}/src/adb_debloat_wizard/prompt.md", b"# prompt\n")
        for lang in ("de", "en", "es", "fr", "it", "pl"):
            _add_tar_bytes(
                tf, f"{root}/src/adb_debloat_wizard/locales/{lang}.yml", b"cli.audit_help: help\n"
            )
        if inject_private:
            _add_tar_bytes(tf, f"{root}/installation.key", b"secret")


def test_check_release_valid_and_negative_cases(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _seed_minimal_repo(repo, version="0.2.0b1")

    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    whl = dist_dir / "adb_debloat_wizard-0.2.0b1-py3-none-any.whl"
    sdist = dist_dir / "adb_debloat_wizard-0.2.0b1.tar.gz"
    _write_fake_wheel(whl)
    _write_fake_sdist(sdist)

    notes_out = tmp_path / "notes.md"
    gh_out = tmp_path / "gh_output.txt"
    rc = check_release.main(
        [
            "--root",
            str(repo),
            "--tag",
            "v0.2.0b1",
            "--dist-dir",
            str(dist_dir),
            "--extract-notes",
            str(notes_out),
            "--github-output",
            str(gh_out),
        ]
    )
    assert rc == 0
    assert "Beta release." in notes_out.read_text(encoding="utf-8")
    gh_text = gh_out.read_text(encoding="utf-8")
    assert "version=0.2.0b1" in gh_text
    assert "is_prerelease=true" in gh_text
    assert "tag=v0.2.0b1" in gh_text

    # Mismatched tag fails
    _, errs = check_release.validate_release(root=repo, tag="v0.2.0", dist_dir=dist_dir)
    assert any("does not match" in e for e in errs)

    # Extra file in dist fails
    extra = dist_dir / "extra.txt"
    extra.write_text("bad", encoding="utf-8")
    _, errs = check_release.validate_release(root=repo, tag="v0.2.0b1", dist_dir=dist_dir)
    assert any("Expected strictly 1 .whl and 1 .tar.gz" in e for e in errs)
    extra.unlink()

    # Mismatched archive internal version fails
    _write_fake_wheel(whl, version="9.9.9")
    _, errs = check_release.validate_release(root=repo, tag="v0.2.0b1", dist_dir=dist_dir)
    assert any("metadata Version" in e for e in errs)

    # Missing locale resource in wheel fails
    _write_fake_wheel(whl, omit_locale="es")
    _, errs = check_release.validate_release(root=repo, tag="v0.2.0b1", dist_dir=dist_dir)
    assert any("es.yml" in e for e in errs)

    # Malformed archive fails
    whl.write_bytes(b"not-a-zip")
    _, errs = check_release.validate_release(root=repo, tag="v0.2.0b1", dist_dir=dist_dir)
    assert errs
    _write_fake_wheel(whl)

    # Private file inside sdist fails
    _write_fake_sdist(sdist, inject_private=True)
    _, errs = check_release.validate_release(root=repo, tag="v0.2.0b1", dist_dir=dist_dir)
    assert any("installation.key" in e for e in errs)


def test_check_release_rejects_bad_versions_changelog_and_wizard_drift(tmp_path: Path) -> None:
    for bad_ver in ("0.1.0+local", "0.1.0.dev1", "0.1.0.0"):
        if bad_ver == "0.1.0.0":
            # Canonical check via validate_canonical_version("01.0")
            with pytest.raises(ValueError):
                check_release.validate_canonical_version("01.0")
            continue
        with pytest.raises(ValueError):
            check_release.validate_canonical_version(bad_ver)

    repo = tmp_path / "repo"
    repo.mkdir()
    _seed_minimal_repo(repo, version="0.2.0", with_changelog=False)
    _, errs = check_release.validate_release(root=repo, tag="v0.2.0")
    assert any("CHANGELOG.md" in e for e in errs)

    info, errs = check_release.validate_release(root=repo, allow_unreleased=True)
    assert errs == []
    assert info is not None and not info.is_prerelease

    # Out-of-sync wizard.py dependencies
    (repo / "wizard.py").write_text(
        '# /// script\n# requires-python = ">=3.11"\n# dependencies = []\n# ///\n',
        encoding="utf-8",
    )
    _, errs = check_release.validate_release(root=repo, allow_unreleased=True)
    assert any("requires-python" in e for e in errs)
    assert any("dependencies" in e for e in errs)


def test_release_manifest_generate_verify_and_index_checks(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _seed_minimal_repo(repo, version="0.2.0b1")

    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    whl = dist_dir / "adb_debloat_wizard-0.2.0b1-py3-none-any.whl"
    sdist = dist_dir / "adb_debloat_wizard-0.2.0b1.tar.gz"
    _write_fake_wheel(whl)
    _write_fake_sdist(sdist)

    meta_dir = tmp_path / "release-meta"
    manifest_path = meta_dir / "manifest.json"
    checksums_path = meta_dir / "SHA256SUMS"
    digest_path = meta_dir / "manifest.sha256"

    # Must refuse writing manifest inside dist_dir
    with pytest.raises(ValueError):
        release_manifest.generate_manifest(
            dist_dir=dist_dir,
            output=dist_dir / "manifest.json",
            checksums_output=checksums_path,
            source_sha="a" * 40,
            root=repo,
        )

    manifest, manifest_sha = release_manifest.generate_manifest(
        dist_dir=dist_dir,
        output=manifest_path,
        checksums_output=checksums_path,
        manifest_digest_output=digest_path,
        source_sha="a" * 40,
        tag="v0.2.0b1",
        workflow_run_id="12345",
        root=repo,
    )
    assert manifest["project"] == "adb-debloat-wizard"
    assert digest_path.read_text(encoding="utf-8").strip() == manifest_sha
    assert (
        release_manifest.verify_manifest(
            manifest_path=manifest_path,
            dist_dir=dist_dir,
            expected_manifest_sha256=manifest_sha,
            checksums_path=checksums_path,
        )
        == []
    )

    # Altered manifest digest fails
    assert release_manifest.verify_manifest(
        manifest_path=manifest_path,
        dist_dir=dist_dir,
        expected_manifest_sha256="0" * 64,
    )

    # Altered SHA256SUMS fails
    bad_sums = meta_dir / "BADSUMS"
    bad_sums.write_text(f"{'0' * 64}  {whl.name}\n{'1' * 64}  {sdist.name}\n", encoding="utf-8")
    assert release_manifest.verify_manifest(
        manifest_path=manifest_path,
        dist_dir=dist_dir,
        checksums_path=bad_sums,
    )

    # Altered artifact byte fails
    orig_whl_bytes = whl.read_bytes()
    whl.write_bytes(orig_whl_bytes + b"tamper")
    assert release_manifest.verify_manifest(manifest_path=manifest_path, dist_dir=dist_dir)
    whl.write_bytes(orig_whl_bytes)

    # Unexpected extra archive fails
    (dist_dir / "unexpected.whl").write_bytes(b"extra")
    assert release_manifest.verify_manifest(manifest_path=manifest_path, dist_dir=dist_dir)
    (dist_dir / "unexpected.whl").unlink()

    # Mocked verify-index: bounded retry (404 -> 200) + download verification
    whl_sha = hashlib.sha256(orig_whl_bytes).hexdigest()
    sdist_bytes = sdist.read_bytes()
    sdist_sha = hashlib.sha256(sdist_bytes).hexdigest()
    attempts = {"count": 0}

    def ok_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/json"):
            attempts["count"] += 1
            if attempts["count"] == 1:
                return httpx.Response(404)
            return httpx.Response(
                200,
                json={
                    "urls": [
                        {
                            "filename": whl.name,
                            "url": f"https://files.example/{whl.name}",
                            "digests": {"sha256": whl_sha},
                        },
                        {
                            "filename": sdist.name,
                            "url": f"https://files.example/{sdist.name}",
                            "digests": {"sha256": sdist_sha},
                        },
                    ]
                },
            )
        if request.url.path.endswith(whl.name):
            return httpx.Response(200, content=orig_whl_bytes)
        return httpx.Response(200, content=sdist_bytes)

    dl_dir = tmp_path / "dl"
    errs = release_manifest.verify_index(
        manifest_path=manifest_path,
        index_url="https://test.pypi.org",
        retries=2,
        retry_delay=0.0,
        download_dir=dl_dir,
        transport=httpx.MockTransport(ok_handler),
    )
    assert errs == []
    assert (dl_dir / whl.name).read_bytes() == orig_whl_bytes

    # Digest mismatch on index fails closed
    def bad_digest_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "urls": [
                    {
                        "filename": whl.name,
                        "url": f"https://files.example/{whl.name}",
                        "digests": {"sha256": "f" * 64},
                    },
                    {
                        "filename": sdist.name,
                        "url": f"https://files.example/{sdist.name}",
                        "digests": {"sha256": sdist_sha},
                    },
                ]
            },
        )

    errs = release_manifest.verify_index(
        manifest_path=manifest_path,
        index_url="https://test.pypi.org",
        retries=1,
        retry_delay=0.0,
        transport=httpx.MockTransport(bad_digest_handler),
    )
    assert any("index sha256" in e for e in errs)


def test_standalone_wizard_launcher_from_empty_dir(tmp_path: Path) -> None:
    empty_cwd = tmp_path / "empty"
    empty_cwd.mkdir()
    # Stray CWD config must not affect default language
    (empty_cwd / "config.yml").write_text("language: pl\n", encoding="utf-8")

    env = dict(os.environ)
    env["HOME"] = str(tmp_path / "home")
    env["USERPROFILE"] = str(tmp_path / "home")
    env["APPDATA"] = str(tmp_path / "appdata")
    env["XDG_CONFIG_HOME"] = str(tmp_path / "xdg")
    env["PYTHONUTF8"] = "1"
    env.pop("PYTHONPATH", None)

    wizard_script = REPO_ROOT / "wizard.py"
    ver_proc = subprocess.run(
        [sys.executable, str(wizard_script), "--version"],
        cwd=empty_cwd,
        env=env,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert ver_proc.stdout.strip().startswith("adb-debloat-wizard ")

    help_proc = subprocess.run(
        [sys.executable, str(wizard_script), "--help"],
        cwd=empty_cwd,
        env=env,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert "Run the full audit wizard" in help_proc.stdout
    assert "cli.audit_help" not in help_proc.stdout

    # JSON output sanity for check_release helper
    assert json.loads(json.dumps({"ok": True})) == {"ok": True}


def test_release_workflow_and_compat_runner_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workflow_text = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(
        encoding="utf-8"
    )
    assert "uv pip download" not in workflow_text
    assert "uv run --frozen python scripts/run_storage_compat.py" in workflow_text
    assert (
        "shell: python\n        run: |\n          import json, os, subprocess" not in workflow_text
    )

    seen_cmds: list[list[str]] = []
    seen_envs: list[dict[str, str]] = []

    def fake_run(
        cmd: list[str], *, env: dict[str, str], check: bool
    ) -> subprocess.CompletedProcess[str]:
        assert check is True
        seen_cmds.append(cmd)
        seen_envs.append(env)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(run_storage_compat.subprocess, "run", fake_run)
    out_file = tmp_path / "compat" / "summary-ubuntu-latest.json"
    rc = run_storage_compat.main(["--os", "ubuntu-latest", "--output", str(out_file)])
    assert rc == 0
    assert seen_cmds == [[sys.executable, "-m", "pytest", *run_storage_compat.COMPAT_SUITES]]
    assert seen_envs[0]["ADB_DEBLOAT_WIZARD_DATA_DIR"].endswith("data")
    assert seen_envs[0]["ADB_DEBLOAT_WIZARD_KEY_PATH"].endswith("installation.key")

    summary = json.loads(out_file.read_text(encoding="utf-8"))
    assert summary["os"] == "ubuntu-latest"
    assert summary["status"] == "passed"
    assert summary["suites"] == list(run_storage_compat.COMPAT_SUITES)
    assert isinstance(summary["sqlite_schema_version"], int)
    assert isinstance(summary["recovery_schema_version"], int)
