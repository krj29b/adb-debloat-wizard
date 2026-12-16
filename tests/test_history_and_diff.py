from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from adb_debloat_wizard import models
from adb_debloat_wizard.diff import DiffDeviceMismatchError, diff_snapshots
from adb_debloat_wizard.history import (
    AuditSnapshot,
    FindingSnapshot,
    IncompatibleFindingError,
    PackageSnapshot,
    ProfileSnapshot,
    StoredAuditSnapshot,
    build_audit_snapshot,
    compute_prompt_template_hash,
    normalize_findings,
    normalize_profile_id,
    parse_iso_timestamp_strict,
    parse_prune_cutoff,
)
from adb_debloat_wizard.storage import (
    compute_serial_hmac,
    connect_read_only,
    connect_read_write,
    ensure_schema,
    get_audit_snapshot,
    list_audits,
    list_devices,
    load_or_create_installation_key,
    save_audit_snapshot,
)


def _make_dump(
    base_dir: Path,
    *,
    serial: str = "SER_ALPHA",
    created_at: str = "2026-12-10T10:00:00+00:00",
    u0_enabled: tuple[str, ...] = ("com.example.a", "com.example.b"),
    u0_disabled: tuple[str, ...] = (),
    u0_uninstalled: tuple[str, ...] = (),
    u10_enabled: tuple[str, ...] | None = ("com.example.work",),
    u10_complete: bool = True,
    services: tuple[str, ...] = (),
) -> Path:
    base_dir.mkdir(parents=True, exist_ok=True)
    users = ["0"] + (["10"] if u10_enabled is not None else [])
    (base_dir / "users_ids.txt").write_text(" ".join(users) + "\n", encoding="utf-8")
    (base_dir / "packages_u0_enabled.txt").write_text(
        "".join(f"package:{p}\n" for p in u0_enabled), encoding="utf-8"
    )
    (base_dir / "packages_u0_disabled.txt").write_text(
        "".join(f"package:{p}\n" for p in u0_disabled), encoding="utf-8"
    )
    (base_dir / "packages_u0_all_uninstalled.txt").write_text(
        "".join(f"package:{p}\n" for p in u0_uninstalled), encoding="utf-8"
    )
    if u10_enabled is not None:
        (base_dir / "packages_u10_enabled.txt").write_text(
            "".join(f"package:{p}\n" for p in u10_enabled), encoding="utf-8"
        )
        if u10_complete:
            (base_dir / "packages_u10_disabled.txt").write_text("", encoding="utf-8")
            (base_dir / "packages_u10_all_uninstalled.txt").write_text("", encoding="utf-8")
    (base_dir / "running_services.txt").write_text(
        "".join(f"{line}\n" for line in services), encoding="utf-8"
    )
    meta = models.DumpMetadata(device_serial=serial, created_at=created_at, package_fingerprints={})
    (base_dir / "dump_meta.json").write_text(meta.model_dump_json(indent=2), encoding="utf-8")
    return base_dir


def test_profile_normalization_timestamps_and_findings_validation(tmp_path: Path) -> None:
    assert normalize_profile_id("u0") == 0
    assert normalize_profile_id("u10") == 10
    assert normalize_profile_id(10) == 10
    with pytest.raises(ValueError):
        normalize_profile_id(-1)
    with pytest.raises(ValueError):
        normalize_profile_id("bad")

    assert parse_iso_timestamp_strict("2026-12-10T12:00:00+02:00") == "2026-12-10T10:00:00.000000Z"
    with pytest.raises(ValueError):
        parse_iso_timestamp_strict("2026-12-10T12:00:00")

    assert parse_prune_cutoff("2026-01-01") == "2026-01-01T00:00:00.000000Z"
    with pytest.raises(ValueError):
        parse_prune_cutoff("2026-01-01T12:00:00")

    # Findings normalization: strips reasons by default, preserves cross-category, collapses exact dupes
    f1 = FindingSnapshot(0, "com.example.a", "safe_to_disable", "low", "Telemetry stub")
    f2 = FindingSnapshot(0, "com.example.a", "safe_to_disable", "low", "Different reason")
    f3 = FindingSnapshot(0, "com.example.a", "manual_review", "medium", "Check again")
    normalized = normalize_findings([f1, f2, f3], include_reasons=False)
    assert len(normalized) == 2
    assert all(item.reason is None for item in normalized)

    # Incompatible duplicates within the same category raise
    with pytest.raises(IncompatibleFindingError):
        normalize_findings(
            [
                FindingSnapshot(0, "com.example.a", "manual_review", "low", "A"),
                FindingSnapshot(0, "com.example.a", "manual_review", "high", "A"),
            ],
            include_reasons=False,
        )

    # Service-only package recorded as 'unknown', partial coverage when files missing
    dump = _make_dump(
        tmp_path / "dump",
        u10_enabled=("com.example.work",),
        u10_complete=False,
        services=("u0 com.example.svc/.Svc c:com.example.client",),
    )
    report = models.AuditReport.model_validate(
        {
            "safe_to_disable": [
                {
                    "package": "com.example.a",
                    "profile": "u0",
                    "reason": "Safe telemetry",
                    "risk": "low",
                }
            ],
            "move_to_shelter": [],
            "manual_review": [],
        },
        context={"audit_dir": dump},
    )
    snap = build_audit_snapshot(dump, report, provider="codex")
    prof0 = next(p for p in snap.profiles if p.profile_id == 0)
    prof10 = next(p for p in snap.profiles if p.profile_id == 10)
    assert prof0.coverage == "complete"
    assert prof10.coverage == "partial"
    svc_pkg = next(pkg for pkg in prof0.packages if pkg.package == "com.example.svc")
    assert svc_pkg.state == "unknown"
    assert svc_pkg.version_code is None
    assert svc_pkg.enabled_override is None
    assert snap.android_version is None
    assert snap.findings[0].reason is None


def test_two_phones_isolation_equal_timestamps_and_idempotent_import(tmp_path: Path) -> None:
    db_path = tmp_path / "history.sqlite3"
    key = load_or_create_installation_key(tmp_path / "keys" / "installation.key", db_path=db_path)

    dump_a = _make_dump(tmp_path / "dump_a", serial="PHONE_A")
    dump_b = _make_dump(tmp_path / "dump_b", serial="PHONE_B", u10_enabled=None)
    report_empty = models.AuditReport(safe_to_disable=[], move_to_shelter=[], manual_review=[])

    snap1 = build_audit_snapshot(
        dump_a, report_empty, audit_id="00000000-0000-0000-0000-000000000001", source="live"
    )
    snap2 = build_audit_snapshot(
        dump_a, report_empty, audit_id="00000000-0000-0000-0000-000000000002", source="live"
    )
    snap_b = build_audit_snapshot(
        dump_b, report_empty, audit_id="00000000-0000-0000-0000-000000000003", source="live"
    )
    imp1 = build_audit_snapshot(
        dump_a, report_empty, source="import", provider="openai", model="gpt-4.1-mini"
    )
    imp2 = build_audit_snapshot(
        dump_a, report_empty, source="import", provider="openai", model="gpt-4.1-mini"
    )

    conn, _ = connect_read_write(db_path)
    with closing(conn):
        ensure_schema(conn, db_path=db_path)
        hmac_a = compute_serial_hmac("PHONE_A", key)
        hmac_b = compute_serial_hmac("PHONE_B", key)
        res_a1 = save_audit_snapshot(conn, snap1, serial_hmac=hmac_a)
        res_a2 = save_audit_snapshot(conn, snap2, serial_hmac=hmac_a)
        res_b = save_audit_snapshot(conn, snap_b, serial_hmac=hmac_b)
        res_imp1 = save_audit_snapshot(conn, imp1, serial_hmac=hmac_a)
        res_imp2 = save_audit_snapshot(conn, imp2, serial_hmac=hmac_a)

        assert res_a1.device_id == res_a2.device_id
        assert res_a1.device_id != res_b.device_id
        assert res_imp1.already_imported is False
        assert res_imp2.already_imported is True
        assert res_imp2.audit_id == res_imp1.audit_id

    with closing(connect_read_only(db_path)) as ro:
        assert len(list_devices(ro)) == 2
        audits_a = list_audits(ro, device_id=res_a1.device_id)
        # Equal captured_at orders deterministically by audit_id DESC
        assert [a.audit_id for a in audits_a] == [
            imp1.audit_id,
            "00000000-0000-0000-0000-000000000002",
            "00000000-0000-0000-0000-000000000001",
        ]
        loaded_a = get_audit_snapshot(ro, res_a1.audit_id)
        assert len(loaded_a.snapshot.profiles) == 2


def test_diff_acceptance_missing_work_profile_partial_coverage_states_versions_and_findings() -> (
    None
):
    work_apps = tuple(PackageSnapshot(10, f"com.work.app{i}", "enabled") for i in range(85))
    before = StoredAuditSnapshot(
        device_id="dev-1",
        device_alias=None,
        snapshot=AuditSnapshot(
            audit_id="a1",
            captured_at="2026-12-01T10:00:00.000000Z",
            recorded_at="2026-12-01T10:00:01.000000Z",
            source="live",
            import_digest=None,
            wizard_version="0.1.0",
            android_version=None,
            build_fingerprint=None,
            provider="openai",
            model="gpt-4.1-mini",
            prompt_template_hash=None,
            profiles=(
                ProfileSnapshot(
                    profile_id=0,
                    coverage="complete",
                    packages=(
                        PackageSnapshot(0, "com.example.removed", "enabled"),
                        PackageSnapshot(0, "com.example.shared", "enabled"),
                        PackageSnapshot(
                            0, "com.example.state", "enabled", version_code=10, version_name="1.0"
                        ),
                        PackageSnapshot(
                            0,
                            "com.example.downgrade",
                            "enabled",
                            version_code=20,
                            version_name="2.0",
                        ),
                        PackageSnapshot(0, "com.example.unk", "unknown"),
                    ),
                ),
                ProfileSnapshot(profile_id=10, coverage="complete", packages=work_apps),
            ),
            findings=(
                FindingSnapshot(0, "com.example.state", "manual_review", "medium"),
                FindingSnapshot(0, "com.example.shared", "safe_to_disable", "low"),
                FindingSnapshot(0, "com.example.shared", "manual_review", "high"),
            ),
        ),
    )
    after = StoredAuditSnapshot(
        device_id="dev-1",
        device_alias=None,
        snapshot=AuditSnapshot(
            audit_id="a2",
            captured_at="2026-12-02T10:00:00.000000Z",
            recorded_at="2026-12-02T10:00:01.000000Z",
            source="live",
            import_digest=None,
            wizard_version="0.1.0",
            android_version=None,
            build_fingerprint=None,
            provider="anthropic",
            model="claude-sonnet-4-5",
            prompt_template_hash=None,
            profiles=(
                ProfileSnapshot(
                    profile_id=0,
                    coverage="complete",
                    packages=(
                        PackageSnapshot(0, "com.example.added", "enabled"),
                        PackageSnapshot(0, "com.example.shared", "enabled"),
                        PackageSnapshot(
                            0, "com.example.state", "disabled", version_code=12, version_name="1.2"
                        ),
                        PackageSnapshot(
                            0,
                            "com.example.downgrade",
                            "enabled",
                            version_code=15,
                            version_name="1.5",
                        ),
                        PackageSnapshot(0, "com.example.unk", "enabled"),
                    ),
                ),
                ProfileSnapshot(
                    profile_id=12,
                    coverage="partial",
                    packages=(
                        PackageSnapshot(12, "com.private.app", "enabled"),
                        PackageSnapshot(12, "com.example.shared", "disabled"),
                    ),
                ),
            ),
            findings=(
                FindingSnapshot(0, "com.example.state", "safe_to_disable", "low"),
                FindingSnapshot(0, "com.example.shared", "move_to_shelter", "medium"),
            ),
        ),
    )

    diff = diff_snapshots(before, after)
    assert diff.has_changes
    assert [(p.profile_id, p.kind, p.package_count) for p in diff.profile_changes] == [
        (10, "unavailable", 85),
        (12, "added", 2),
    ]
    # Zero removals inferred for missing u10 profile!
    assert [(c.profile_id, c.package, c.kind) for c in diff.package_changes] == [
        (0, "com.example.added", "added"),
        (0, "com.example.removed", "removed"),
    ]
    assert [(s.package, s.before_state, s.after_state) for s in diff.state_changes] == [
        ("com.example.state", "enabled", "disabled"),
    ]
    assert [
        (v.package, v.before_code, v.after_code, v.direction) for v in diff.version_changes
    ] == [
        ("com.example.downgrade", 20, 15, "downgrade"),
        ("com.example.state", 10, 12, "upgrade"),
    ]
    rec_by_pkg = {r.package: r for r in diff.recommendation_changes}
    assert set(rec_by_pkg) == {"com.example.shared", "com.example.state"}
    assert rec_by_pkg["com.example.state"].after_findings == (("safe_to_disable", "low"),)
    assert rec_by_pkg["com.example.shared"].before_findings == (
        ("manual_review", "high"),
        ("safe_to_disable", "low"),
    )
    assert rec_by_pkg["com.example.shared"].after_findings == (("move_to_shelter", "medium"),)

    # Same package in u0 and u10 produces separate rows when both profiles are shared
    two_prof_before = StoredAuditSnapshot(
        device_id="dev-1",
        device_alias=None,
        snapshot=AuditSnapshot(
            audit_id="b1",
            captured_at="2026-12-01T10:00:00.000000Z",
            recorded_at="2026-12-01T10:00:01.000000Z",
            source="live",
            import_digest=None,
            wizard_version="0.1.0",
            android_version=None,
            build_fingerprint=None,
            provider=None,
            model=None,
            prompt_template_hash=None,
            profiles=(
                ProfileSnapshot(0, "complete", (PackageSnapshot(0, "com.example.dup", "enabled"),)),
                ProfileSnapshot(
                    10, "complete", (PackageSnapshot(10, "com.example.dup", "enabled"),)
                ),
            ),
            findings=(),
        ),
    )
    two_prof_after = StoredAuditSnapshot(
        device_id="dev-1",
        device_alias=None,
        snapshot=AuditSnapshot(
            audit_id="b2",
            captured_at="2026-12-02T10:00:00.000000Z",
            recorded_at="2026-12-02T10:00:01.000000Z",
            source="live",
            import_digest=None,
            wizard_version="0.1.0",
            android_version=None,
            build_fingerprint=None,
            provider=None,
            model=None,
            prompt_template_hash=None,
            profiles=(
                ProfileSnapshot(
                    0, "complete", (PackageSnapshot(0, "com.example.dup", "disabled"),)
                ),
                ProfileSnapshot(
                    10, "complete", (PackageSnapshot(10, "com.example.dup", "uninstalled"),)
                ),
            ),
            findings=(),
        ),
    )
    two_prof_diff = diff_snapshots(two_prof_before, two_prof_after)
    assert [(s.profile_id, s.before_state, s.after_state) for s in two_prof_diff.state_changes] == [
        (0, "enabled", "disabled"),
        (10, "enabled", "uninstalled"),
    ]

    # Partial coverage missing package -> unknown_coverage, never removed
    partial_after = StoredAuditSnapshot(
        device_id="dev-1",
        device_alias=None,
        snapshot=AuditSnapshot(
            audit_id="a3",
            captured_at="2026-12-03T10:00:00.000000Z",
            recorded_at="2026-12-03T10:00:01.000000Z",
            source="live",
            import_digest=None,
            wizard_version="0.1.0",
            android_version=None,
            build_fingerprint=None,
            provider=None,
            model=None,
            prompt_template_hash=None,
            profiles=(ProfileSnapshot(0, "partial", ()),),
            findings=(),
        ),
    )
    partial_diff = diff_snapshots(before, partial_after)
    assert all(c.kind == "unknown_coverage" for c in partial_diff.package_changes)
    assert not any(c.kind == "removed" for c in partial_diff.package_changes)

    with pytest.raises(DiffDeviceMismatchError):
        diff_snapshots(
            before,
            StoredAuditSnapshot(device_id="dev-2", device_alias=None, snapshot=after.snapshot),
        )


def test_privacy_no_serial_api_key_or_raw_prompt_leaked_into_sqlite(tmp_path: Path) -> None:
    seeded_serial = "SEEDED_PRIVATE_SERIAL_999"
    seeded_api_key = "sk-secret-api-key-never-store-12345"
    seeded_prompt_marker = "UNIQUE_PROMPT_BODY_MARKER_XYZ"

    prompt_file = tmp_path / "prompt.md"
    prompt_file.write_text(f"Audit instructions {seeded_prompt_marker}", encoding="utf-8")
    dump = _make_dump(tmp_path / "dump", serial=seeded_serial, u10_enabled=None)
    report = models.AuditReport.model_validate(
        {
            "safe_to_disable": [
                {
                    "package": "com.example.a",
                    "profile": "u0",
                    "reason": f"Contains {seeded_serial} and {seeded_api_key}",
                    "risk": "low",
                }
            ],
            "move_to_shelter": [],
            "manual_review": [],
        },
        context={"audit_dir": dump},
    )
    snap = build_audit_snapshot(
        dump,
        report,
        provider="openai",
        model="gpt-4.1-mini",
        prompt_template_hash=compute_prompt_template_hash(prompt_file),
        include_reasons=False,
    )

    db_path = tmp_path / "privacy.sqlite3"
    key = load_or_create_installation_key(tmp_path / "keys" / "installation.key", db_path=db_path)
    with closing(connect_read_write(db_path)[0]) as conn:
        ensure_schema(conn, db_path=db_path)
        save_audit_snapshot(conn, snap, serial_hmac=compute_serial_hmac(seeded_serial, key))

    # Inspect every row of every table directly
    with closing(sqlite3.connect(db_path)) as raw:
        tables = [
            r[0]
            for r in raw.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        ]
        all_cells = [
            repr(cell)
            for table in tables
            for row in raw.execute(f"SELECT * FROM {table}").fetchall()
            for cell in row
        ]
    joined = json.dumps(all_cells)
    assert seeded_serial not in joined
    assert seeded_api_key not in joined
    assert seeded_prompt_marker not in joined


def test_a07_empty_inventories_record_unknown_coverage_and_avoid_false_removals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from adb_debloat_wizard import adb

    # 1. dump_android_state records profile_coverage="unknown" for empty profile u10 and "complete" for u0
    def fake_adb(
        _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
    ) -> adb.AdbCommandResult:
        cmd = " ".join(args)
        if cmd == "shell pm list users":
            return adb.AdbCommandResult(
                0, "UserInfo{0:Owner:13} running\nUserInfo{10:Work:30}\n", ""
            )
        if cmd == "shell pm list packages -e --user 0":
            return adb.AdbCommandResult(0, "package:com.example.a\n", "")
        if cmd == "shell pm list packages -u --user 0":
            return adb.AdbCommandResult(0, "package:com.example.a\n", "")
        if cmd.startswith("shell settings get "):
            return adb.AdbCommandResult(0, "null\n", "")
        return adb.AdbCommandResult(0, "", "")

    monkeypatch.setattr(adb, "run_adb_result", fake_adb)
    dumped = adb.dump_android_state("adb", "SER_A07", tmp_path / "dumped")
    meta = models.DumpMetadata.model_validate_json(
        (dumped / "dump_meta.json").read_text(encoding="utf-8")
    )
    assert meta.profile_coverage == {"u0": "complete", "u10": "unknown"}

    empty_report = models.AuditReport(safe_to_disable=[], move_to_shelter=[], manual_review=[])
    dumped_snap = build_audit_snapshot(dumped, empty_report, audit_id="dumped-1")
    dumped_u10 = next(p for p in dumped_snap.profiles if p.profile_id == 10)
    assert dumped_u10.coverage == "unknown"

    # 2. Three empty inventory files (even without dump_meta quality) -> coverage="unknown", not "complete"
    dump_populated = _make_dump(
        tmp_path / "pop",
        u0_enabled=("com.example.a", "com.example.b"),
        u10_enabled=None,
    )
    dump_empty_u0 = _make_dump(
        tmp_path / "empty_u0",
        u0_enabled=(),
        u0_disabled=(),
        u0_uninstalled=(),
        u10_enabled=None,
    )
    snap_pop = build_audit_snapshot(dump_populated, empty_report, audit_id="pop-1")
    snap_empty = build_audit_snapshot(dump_empty_u0, empty_report, audit_id="empty-1")
    assert snap_pop.profiles[0].coverage == "complete"
    assert snap_empty.profiles[0].coverage == "unknown"

    diff_uncertain = diff_snapshots(
        StoredAuditSnapshot("dev-1", None, snap_pop),
        StoredAuditSnapshot("dev-1", None, snap_empty),
    )
    assert diff_uncertain.package_changes
    assert all(c.kind == "unknown_coverage" for c in diff_uncertain.package_changes)
    assert not any(c.kind == "removed" for c in diff_uncertain.package_changes)

    # 3. Confirmed removal still reported when both snapshots have populated complete coverage
    dump_after = _make_dump(
        tmp_path / "after_pop",
        u0_enabled=("com.example.a",),
        u10_enabled=None,
    )
    snap_after = build_audit_snapshot(dump_after, empty_report, audit_id="pop-2")
    diff_confirmed = diff_snapshots(
        StoredAuditSnapshot("dev-1", None, snap_pop),
        StoredAuditSnapshot("dev-1", None, snap_after),
    )
    assert [(c.package, c.kind) for c in diff_confirmed.package_changes] == [
        ("com.example.b", "removed")
    ]


def test_package_versions_and_os_metadata_flow_into_snapshots_and_diffs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from adb_debloat_wizard import adb, agent

    parsed = adb.parse_package_version_lines(
        "package:com.example.app versionCode:102\n"
        "package:com.example.bad versionCode:-1\n"
        "not a package line\n"
        "package:com.example.other versionCode:500\n"
    )
    assert parsed == {"com.example.app": 102, "com.example.other": 500}

    def _run_dump(serial: str, out_dir: Path, ver_a: int, ver_b: int, android_rel: str) -> Path:
        def fake_adb(
            _adb: str, args: list[str], serial: str | None = None, timeout: float = 10.0
        ) -> adb.AdbCommandResult:
            cmd = " ".join(args)
            if cmd == "shell pm list users":
                return adb.AdbCommandResult(0, "UserInfo{0:Owner:13} running\n", "")
            if cmd == "shell pm list packages -e --user 0":
                return adb.AdbCommandResult(
                    0, "package:com.example.app\npackage:com.example.other\n", ""
                )
            if cmd == "shell pm list packages -u --user 0":
                return adb.AdbCommandResult(
                    0, "package:com.example.app\npackage:com.example.other\n", ""
                )
            if cmd == "shell pm list packages --show-versioncode -u --user 0":
                return adb.AdbCommandResult(
                    0,
                    f"package:com.example.app versionCode:{ver_a}\n"
                    f"package:com.example.other versionCode:{ver_b}\n",
                    "",
                )
            if cmd == "shell getprop ro.build.version.release":
                return adb.AdbCommandResult(0, f"{android_rel}\n", "")
            if cmd == "shell getprop ro.build.fingerprint":
                return adb.AdbCommandResult(0, "oem/device/fp:14/BUILD/123:user/release-keys\n", "")
            if cmd.startswith("shell settings get "):
                return adb.AdbCommandResult(0, "null\n", "")
            return adb.AdbCommandResult(0, "", "")

        monkeypatch.setattr(adb, "run_adb_result", fake_adb)
        return adb.dump_android_state("adb", serial, out_dir)

    d1 = _run_dump("SER_VER", tmp_path / "d1", ver_a=100, ver_b=300, android_rel="14")
    d2 = _run_dump("SER_VER", tmp_path / "d2", ver_a=150, ver_b=250, android_rel="15")

    meta1 = models.DumpMetadata.model_validate_json(
        (d1 / "dump_meta.json").read_text(encoding="utf-8")
    )
    assert meta1.android_version == "14"
    assert meta1.build_fingerprint == "oem/device/fp:14/BUILD/123:user/release-keys"
    assert meta1.package_versions == {"u0": {"com.example.app": 100, "com.example.other": 300}}

    # OS fingerprint and dump_meta.json stay local and are never included in provider bundles
    bundle = agent.freeze_audit_bundle(d1)
    assert "dump_meta.json" not in bundle.preview.files
    assert "oem/device/fp:14/BUILD/123" not in bundle.rendered_bundle

    empty_report = models.AuditReport(safe_to_disable=[], move_to_shelter=[], manual_review=[])
    snap1 = build_audit_snapshot(d1, empty_report, audit_id="v1")
    snap2 = build_audit_snapshot(d2, empty_report, audit_id="v2")
    assert snap1.android_version == "14"
    assert snap2.android_version == "15"

    diff = diff_snapshots(
        StoredAuditSnapshot("dev-v", None, snap1),
        StoredAuditSnapshot("dev-v", None, snap2),
    )
    assert [
        (vc.package, vc.before_code, vc.after_code, vc.direction) for vc in diff.version_changes
    ] == [
        ("com.example.app", 100, 150, "upgrade"),
        ("com.example.other", 300, 250, "downgrade"),
    ]
