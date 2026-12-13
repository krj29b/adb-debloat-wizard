from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from adb_debloat_wizard import agent, cli, i18n, models


def _make_dump(tmp_path: Path) -> Path:
    audit_dir = tmp_path / "dump"
    audit_dir.mkdir(parents=True, exist_ok=True)
    (audit_dir / "users_ids.txt").write_text("0 10\n", encoding="utf-8")
    (audit_dir / "packages_u0_enabled.txt").write_text(
        "package:com.example.bloat\npackage:com.android.settings\n",
        encoding="utf-8",
    )
    (audit_dir / "packages_u10_3rdparty.txt").write_text(
        "package:com.example.workapp\n",
        encoding="utf-8",
    )
    (audit_dir / "running_services.txt").write_text(
        "u0 com.example.service/.BgService c:com.example.client\n",
        encoding="utf-8",
    )
    return audit_dir


def test_verify_against_dump_accepts_valid_packages_and_service_clients(tmp_path: Path) -> None:
    audit_dir = _make_dump(tmp_path)
    payload = {
        "safe_to_disable": [
            {
                "package": "com.example.bloat",
                "profile": "u0",
                "reason": "Preinstalled telemetry stub",
                "risk": "low",
            }
        ],
        "move_to_shelter": [
            {
                "package": "com.example.client",
                "profile": "u0",
                "reason": "Active client in running_services.txt",
                "risk": "medium",
            }
        ],
        "manual_review": [
            {
                "package": "com.example.workapp",
                "profile": "u10",
                "reason": "Installed in work profile",
                "risk": "NEEDS VERIFICATION",
            }
        ],
    }

    report = models.AuditReport.model_validate(payload, context={"audit_dir": audit_dir})
    assert len(report.safe_to_disable) == 1
    assert report.safe_to_disable[0].risk == "low"
    assert report.move_to_shelter[0].package == "com.example.client"


def test_verify_against_dump_rejects_hallucinated_package(tmp_path: Path) -> None:
    audit_dir = _make_dump(tmp_path)
    payload = {
        "safe_to_disable": [
            {
                "package": "com.nonexistent.fake",
                "profile": "u0",
                "reason": "Hallucinated package",
                "risk": "low",
            }
        ],
        "move_to_shelter": [],
        "manual_review": [],
    }

    with pytest.raises(ValidationError, match="Hallucinated"):
        models.AuditReport.model_validate(payload, context={"audit_dir": audit_dir})


def test_verify_against_dump_rejects_wrong_profile_and_unknown_profile(tmp_path: Path) -> None:
    audit_dir = _make_dump(tmp_path)
    wrong_profile = {
        "safe_to_disable": [
            {
                "package": "com.example.workapp",
                "profile": "u0",
                "reason": "Present only in u10",
                "risk": "low",
            }
        ],
        "move_to_shelter": [],
        "manual_review": [],
    }
    with pytest.raises(ValidationError, match="wrong-profile"):
        models.AuditReport.model_validate(wrong_profile, context={"audit_dir": audit_dir})

    unknown_profile = {
        "safe_to_disable": [],
        "move_to_shelter": [],
        "manual_review": [
            {
                "package": "com.example.bloat",
                "profile": "u99",
                "reason": "Nonexistent profile",
                "risk": "medium",
            }
        ],
    }
    with pytest.raises(ValidationError, match="Unknown profile IDs"):
        models.AuditReport.model_validate(unknown_profile, context={"audit_dir": audit_dir})


def test_safe_to_disable_rejects_non_low_risk(tmp_path: Path) -> None:
    audit_dir = _make_dump(tmp_path)
    payload = {
        "safe_to_disable": [
            {
                "package": "com.example.bloat",
                "profile": "u0",
                "reason": "Should be low risk only",
                "risk": "high",
            }
        ],
        "move_to_shelter": [],
        "manual_review": [],
    }

    with pytest.raises(ValidationError):
        models.AuditReport.model_validate(payload, context={"audit_dir": audit_dir})


def test_extract_json_payload_handles_fences_and_envelope() -> None:
    envelope = '{"response": "{\\"safe_to_disable\\": []}"}'
    assert (
        agent.extract_json_payload(envelope, envelope_key="response") == '{"safe_to_disable": []}'
    )

    fenced = '```json\n{"safe_to_disable": []}\n```'
    assert agent.extract_json_payload(fenced) == '{"safe_to_disable": []}'

    plain = 'prefix text {"a": 1, "b": [2]} trailing'
    assert agent.extract_json_payload(plain) == '{"a": 1, "b": [2]}'


def test_build_prompt_includes_dump_schema_and_feedback(tmp_path: Path) -> None:
    audit_dir = _make_dump(tmp_path)
    base_prompt = tmp_path / "prompt.md"
    base_prompt.write_text("Base instructions.", encoding="utf-8")

    i18n.set_language("en")
    prompt = agent.build_prompt(base_prompt, audit_dir, feedback_error="Bad JSON")
    assert "Base instructions." in prompt
    assert '<file name="users_ids.txt">' in prompt
    assert "safe_to_disable" in prompt
    assert "Bad JSON" in prompt


def test_render_markdown_and_critical_detection(tmp_path: Path) -> None:
    audit_dir = _make_dump(tmp_path)
    report = models.AuditReport.model_validate(
        {
            "safe_to_disable": [
                {
                    "package": "com.example.bloat",
                    "profile": "u0",
                    "reason": "Unused bloatware",
                    "risk": "low",
                }
            ],
            "move_to_shelter": [],
            "manual_review": [],
        },
        context={"audit_dir": audit_dir},
    )
    md = cli.render_markdown(report)
    assert "com.example.bloat" in md
    assert "adb shell pm disable-user --user 0 com.example.bloat" in md

    assert cli.is_potentially_critical("com.android.systemui") is True
    assert cli.is_potentially_critical("com.example.bloat") is False


def test_run_rollback_dry_run_reads_rollback_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rb_file = tmp_path / "rollback_20261213_080000.json"
    record = models.RollbackRecord(
        created_at="2026-12-13T08:00:00+00:00",
        device_serial="emulator-5554",
        entries=[models.RollbackEntry(package="com.example.bloat", profile="u0")],
    )
    rb_file.write_text(record.model_dump_json(indent=2), encoding="utf-8")

    i18n.set_language("en")
    cli.run_rollback(rb_file, dry_run=True)
    captured = capsys.readouterr()
    assert "adb shell pm enable --user 0 com.example.bloat" in captured.out


def test_config_yml_validates_against_wrapper_config() -> None:
    cfg_path = Path(__file__).resolve().parents[1] / "config.yml"
    raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    cfg = models.WrapperConfig.model_validate(raw)
    assert cfg.active_agent in cfg.agents


def test_detect_initial_language_and_fallback(tmp_path: Path) -> None:
    cfg = tmp_path / "config.yml"
    cfg.write_text("language: pl\n", encoding="utf-8")
    assert i18n.detect_initial_language(["audit", "--lang", "de"]) == "de"
    assert i18n.detect_initial_language(["audit", "--lang=fr"]) == "fr"
    assert i18n.detect_initial_language(["audit", "--config", str(cfg)]) == "pl"

    tr = i18n.set_language("zz", warn_missing=False)
    assert tr.t("report.empty") == "_No entries._"


def test_execute_disable_dry_run_and_print_tables(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    audit_dir = _make_dump(tmp_path)
    report = models.AuditReport.model_validate(
        {
            "safe_to_disable": [
                {
                    "package": "com.example.bloat",
                    "profile": "u0",
                    "reason": "Unused bloatware",
                    "risk": "low",
                }
            ],
            "move_to_shelter": [],
            "manual_review": [],
        },
        context={"audit_dir": audit_dir},
    )
    i18n.set_language("en")
    cli.print_report_tables(report)
    cli.execute_disable(None, None, report.safe_to_disable, audit_dir, dry_run=True)
    out = capsys.readouterr().out
    assert "com.example.bloat" in out
    assert "adb shell pm disable-user --user 0 com.example.bloat" in out


def test_parse_args_audit_and_rollback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.argv", ["wizard.py", "audit", "--dry-run", "--retries", "2"])
    args = cli.parse_args()
    assert args.command == "audit"
    assert args.dry_run is True
    assert args.retries == 2

    monkeypatch.setattr("sys.argv", ["wizard.py", "rollback", "--dry-run"])
    rb_args = cli.parse_args()
    assert rb_args.command == "rollback"
    assert rb_args.dry_run is True


def test_resolve_prompt_path_uses_bundled_default_and_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    default_path = agent.resolve_prompt_path(None)
    assert default_path.is_file()
    assert "Shelter" in default_path.read_text(encoding="utf-8")

    cwd_prompt = tmp_path / "prompt.md"
    cwd_prompt.write_text("CWD override", encoding="utf-8")
    assert agent.resolve_prompt_path(None) == Path("prompt.md")

    explicit = tmp_path / "custom.md"
    explicit.write_text("Explicit", encoding="utf-8")
    assert agent.resolve_prompt_path(explicit) == explicit
