from __future__ import annotations

import io
import shutil
import subprocess
import tarfile
import tomllib
import zipfile
from pathlib import Path

import yaml
from scripts import inspect_archives, quality_gate

REPO_ROOT = Path(__file__).resolve().parents[1]


def _seed_clean_wheel_entries(zf: zipfile.ZipFile) -> None:
    zf.writestr("adb_debloat_wizard/__init__.py", "__version__ = '0.1.0'\n")
    zf.writestr("adb_debloat_wizard/config.yml", "language: en\n")
    zf.writestr("adb_debloat_wizard/prompt.md", "# prompt\n")
    for lang in inspect_archives.REQUIRED_LOCALES:
        zf.writestr(f"adb_debloat_wizard/locales/{lang}.yml", "app.title: test\n")
    zf.writestr(
        "adb_debloat_wizard-0.1.0.dist-info/METADATA",
        "Metadata-Version: 2.4\nName: adb-debloat-wizard\nVersion: 0.1.0\n",
    )
    zf.writestr("adb_debloat_wizard-0.1.0.dist-info/licenses/LICENSE", "MIT License\n")


def _add_tar_bytes(tf: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    tf.addfile(info, io.BytesIO(data))


def _seed_clean_sdist_entries(tf: tarfile.TarFile, root: str = "adb_debloat_wizard-0.1.0") -> None:
    _add_tar_bytes(tf, f"{root}/pyproject.toml", b"[project]\nname = 'adb-debloat-wizard'\n")
    _add_tar_bytes(tf, f"{root}/README.md", b"# readme\n")
    _add_tar_bytes(tf, f"{root}/LICENSE", b"MIT\n")
    _add_tar_bytes(tf, f"{root}/src/adb_debloat_wizard/config.yml", b"language: en\n")
    _add_tar_bytes(tf, f"{root}/src/adb_debloat_wizard/prompt.md", b"# prompt\n")
    for lang in inspect_archives.REQUIRED_LOCALES:
        _add_tar_bytes(
            tf, f"{root}/src/adb_debloat_wizard/locales/{lang}.yml", b"app.title: test\n"
        )


def test_forbidden_tracked_regex_catches_backups_dbs_keys_and_allows_safe_assets() -> None:
    forbidden = (
        "history.sqlite3",
        "history.sqlite3.pre_v2_12345678.bak",
        "nested/dir/history.sqlite3.pre_v2_deadbeef.bak",
        "history.sqlite3-wal",
        "history.sqlite3-shm",
        "history.sqlite3-journal",
        "test.sqlite",
        "data/local.db",
        "data/local.db-wal",
        "notes.bak",
        "installation.key",
        "keys/dev.key",
        "cert.pem",
        ".env",
        ".env.production",
        "config.local.yml",
        "config.private.yaml",
        "audits/recovery/rollback_tx1.json",
        "android_audit/packages_u0_enabled.txt",
        "dump_meta.json",
        "rollback_20261214.json",
        "audit_result.json",
        "audit_result.md",
    )
    for item in forbidden:
        assert quality_gate.FORBIDDEN_TRACKED_RE.search(item), f"Expected forbidden match: {item}"

    allowed = (
        "config.yml",
        "src/adb_debloat_wizard/prompt.md",
        "src/adb_debloat_wizard/locales/en.yml",
        "src/adb_debloat_wizard/storage/database.py",
        "README.md",
    )
    for item in allowed:
        assert not quality_gate.FORBIDDEN_TRACKED_RE.search(item), f"False positive: {item}"


def test_inspect_archives_rejects_contaminated_and_incomplete_archives(tmp_path: Path) -> None:
    clean_whl = tmp_path / "pkg-0.1.0-py3-none-any.whl"
    with zipfile.ZipFile(clean_whl, "w") as zf:
        _seed_clean_wheel_entries(zf)
    assert inspect_archives.inspect_archive(clean_whl) == []

    clean_sdist = tmp_path / "pkg-0.1.0.tar.gz"
    with tarfile.open(clean_sdist, "w:gz") as tf:
        _seed_clean_sdist_entries(tf)
    assert inspect_archives.inspect_archive(clean_sdist) == []

    # Missing required locale in wheel fails
    missing_locale_whl = tmp_path / "missing_locale-0.1.0-py3-none-any.whl"
    with zipfile.ZipFile(missing_locale_whl, "w") as zf:
        zf.writestr("adb_debloat_wizard/config.yml", "language: en\n")
        zf.writestr("adb_debloat_wizard/prompt.md", "# prompt\n")
        zf.writestr("adb_debloat_wizard/locales/en.yml", "app.title: test\n")
    assert any("es.yml" in err for err in inspect_archives.inspect_archive(missing_locale_whl))

    # Synthetic migration backup, renamed SQLite magic bytes, traversal, and config.local.yml fail
    bad_cases: list[tuple[str, bytes]] = [
        ("adb_debloat_wizard/history.sqlite3.pre_v2_12345678.bak", b"bak"),
        ("adb_debloat_wizard/renamed.txt", inspect_archives.SQLITE_MAGIC + b"rest"),
        ("adb_debloat_wizard/installation.key", b"00" * 32),
        ("../escape.txt", b"escape"),
        ("/abs/path.txt", b"abs"),
        ("adb_debloat_wizard/config.local.yml", b"secret: 1\n"),
        ("config.yml", b"language: en\n"),
    ]
    for idx, (member_name, payload) in enumerate(bad_cases):
        bad_whl = tmp_path / f"bad_{idx}-0.1.0-py3-none-any.whl"
        with zipfile.ZipFile(bad_whl, "w") as zf:
            _seed_clean_wheel_entries(zf)
            zf.writestr(member_name, payload)
        assert inspect_archives.inspect_archive(bad_whl), f"Expected failure for {member_name}"

    # Tarball symlink and migration backup fail
    symlink_sdist = tmp_path / "symlink-0.1.0.tar.gz"
    with tarfile.open(symlink_sdist, "w:gz") as tf:
        _seed_clean_sdist_entries(tf)
        sym = tarfile.TarInfo(name="adb_debloat_wizard-0.1.0/link")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tf.addfile(sym)
    assert any("link" in err.lower() for err in inspect_archives.inspect_archive(symlink_sdist))


def _copy_repo_without_git(dest: Path) -> None:
    tracked = subprocess.run(
        ["git", "ls-files"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.splitlines()
    for rel in tracked:
        src = REPO_ROOT / rel
        if not src.is_file():
            continue
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)


def _seed_sensitive_markers(repo_copy: Path) -> None:
    markers = (
        "history.sqlite3.pre_v2_12345678.bak",
        "history.sqlite3",
        "history.sqlite3-wal",
        "history.sqlite3-shm",
        "history.sqlite3-journal",
        "extra.db",
        "installation.key",
        ".env",
        "config.local.yml",
        "audits/recovery/rollback_tx1.json",
        "android_audit/dump_meta.json",
    )
    parents = (
        repo_copy,
        repo_copy / "src" / "adb_debloat_wizard",
        repo_copy / "src" / "adb_debloat_wizard" / "storage",
        repo_copy / "tests",
    )
    for parent in parents:
        for marker in markers:
            target = parent / marker
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(
                inspect_archives.SQLITE_MAGIC + b"synthetic"
                if "sqlite" in marker or marker.endswith(".db")
                else b"synthetic-marker\n"
            )
    # Stray root config.yml must also be excluded from builds
    (repo_copy / "config.yml").write_text("language: pl\n", encoding="utf-8")


def _inject_wheel_member(src_whl: Path, dest_whl: Path, member: str, data: bytes) -> None:
    with zipfile.ZipFile(src_whl, "r") as zin, zipfile.ZipFile(dest_whl, "w") as zout:
        for item in zin.infolist():
            zout.writestr(item, zin.read(item.filename))
        zout.writestr(member, data)


def _inject_sdist_member(src_sdist: Path, dest_sdist: Path, rel_member: str, data: bytes) -> None:
    with tarfile.open(src_sdist, "r:gz") as tin, tarfile.open(dest_sdist, "w:gz") as tout:
        root_name: str | None = None
        for member in tin.getmembers():
            if root_name is None:
                root_name = member.name.split("/", 1)[0]
            extracted = tin.extractfile(member) if member.isfile() else None
            if extracted is not None:
                with extracted:
                    tout.addfile(member, extracted)
            else:
                tout.addfile(member)
        assert root_name is not None
        _add_tar_bytes(tout, f"{root_name}/{rel_member}", data)


def test_real_build_excludes_nested_markers_and_rejects_contaminated_copies(tmp_path: Path) -> None:
    src_copy = tmp_path / "src_copy"
    _copy_repo_without_git(src_copy)
    _seed_sensitive_markers(src_copy)

    dist_dir = tmp_path / "dist"
    subprocess.run(
        ["uv", "build", str(src_copy), "--out-dir", str(dist_dir)],
        check=True,
        capture_output=True,
        text=True,
    )

    wheel = next(dist_dir.glob("*.whl"))
    sdist = next(dist_dir.glob("*.tar.gz"))
    assert inspect_archives.inspect_archive(wheel) == []
    assert inspect_archives.inspect_archive(sdist) == []

    # Deliberately contaminate copies of both real archives and verify inspector fails closed
    bad_wheel = tmp_path / "contaminated-0.1.0-py3-none-any.whl"
    _inject_wheel_member(
        wheel,
        bad_wheel,
        "adb_debloat_wizard/history.sqlite3.pre_v2_12345678.bak",
        b"synthetic",
    )
    assert inspect_archives.inspect_archive(bad_wheel)

    bad_sdist = tmp_path / "contaminated-0.1.0.tar.gz"
    _inject_sdist_member(
        sdist,
        bad_sdist,
        "src/adb_debloat_wizard/history.sqlite3.pre_v2_12345678.bak",
        b"synthetic",
    )
    assert inspect_archives.inspect_archive(bad_sdist)


def test_locale_parity_validates_placeholders_syntax_and_callsite_kwargs(tmp_path: Path) -> None:
    locales = tmp_path / "locales"
    src_dir = tmp_path / "src"
    locales.mkdir()
    src_dir.mkdir()

    (locales / "en.yml").write_text(
        'language_name: English\nmsg: "Hello {package} in {profile}"\n', encoding="utf-8"
    )
    (locales / "pl.yml").write_text(
        'language_name: Polski\nmsg: "Witaj {package} w {profile}"\n', encoding="utf-8"
    )
    (src_dir / "sample.py").write_text(
        "def ok(kw: dict[str, str]) -> str:\n"
        '    return t("msg", package="p", profile="u0") + t("msg", **kw)\n',
        encoding="utf-8",
    )
    errors, key_count, call_count = quality_gate._check_locale_parity(locales, src_dir)
    assert errors == []
    assert key_count == 2
    assert call_count == 2

    # 1. Mismatched placeholder in translation catalog
    (locales / "pl.yml").write_text(
        'language_name: Polski\nmsg: "Witaj {pakage} w {profile}"\n', encoding="utf-8"
    )
    bad_placeholder, _, _ = quality_gate._check_locale_parity(locales, src_dir)
    assert any("pl.yml [msg]" in err for err in bad_placeholder)

    # 2. Malformed format brace syntax
    (locales / "pl.yml").write_text(
        'language_name: Polski\nmsg: "Witaj {unclosed"\n', encoding="utf-8"
    )
    bad_syntax, _, _ = quality_gate._check_locale_parity(locales, src_dir)
    assert any("invalid format string" in err for err in bad_syntax)

    # 3. Call-site kwarg mismatch
    (locales / "pl.yml").write_text(
        'language_name: Polski\nmsg: "Witaj {package} w {profile}"\n', encoding="utf-8"
    )
    (src_dir / "sample.py").write_text('t("msg", wrong="x")\n', encoding="utf-8")
    bad_kwargs, _, _ = quality_gate._check_locale_parity(locales, src_dir)
    assert any("t('msg') kwargs" in err for err in bad_kwargs)


def test_ci_workflow_covers_python_matrix_compat_doctor_and_dep_audit() -> None:
    ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    ci = yaml.safe_load(ci_text)
    jobs = ci["jobs"]
    matrix = jobs["quality-gate"]["strategy"]["matrix"]
    assert set(matrix["os"]) >= {"ubuntu-latest", "windows-latest"}
    assert set(matrix["python-version"]) >= {"3.12", "3.13"}
    assert jobs["quality-gate"]["env"]["UV_PYTHON"] == "${{ matrix.python-version }}"
    assert "scripts/run_storage_compat.py" in ci_text
    assert "wizard.py doctor" in ci_text
    assert "uv run --frozen wizard.py" not in ci_text
    assert "dependency-audit" in jobs
    assert "pip-audit" in ci_text

    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert int(pyproject["tool"]["coverage"]["report"]["fail_under"]) >= 80
