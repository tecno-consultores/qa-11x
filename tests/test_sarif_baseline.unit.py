# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Pruebas unitarias para sarif_baseline.py (M45 REQ-001..REQ-006)."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / ".agents" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import sarif_baseline as sb  # noqa: E402

FIXED_NOW = datetime(2026, 12, 16, 12, 0, 0, tzinfo=UTC)
REPO_ROOT = Path(__file__).resolve().parent.parent


def _write_sarif(
    workspace: Path, rel: str, results: list[dict[str, Any]]
) -> None:
    target = workspace / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "qa-11x", "rules": []}},
                "results": results,
            }
        ],
    }
    target.write_text(json.dumps(doc, indent=2), encoding="utf-8")


def _make_result(
    rule_id: str,
    uri: str,
    line: int,
    severity: str,
    msg: str = "Legacy issue",
) -> dict[str, Any]:
    fp = sb.compute_primary_location_line_hash(rule_id, uri, line)
    return {
        "ruleId": rule_id,
        "level": "error" if severity in {"CRITICAL", "HIGH"} else "warning",
        "message": {"text": msg},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line},
                }
            }
        ],
        "partialFingerprints": {"primaryLocationLineHash": fp},
        "properties": {"severity": severity},
    }


def _write_baseline(
    workspace: Path, entries: list[Any], version: str = "1.0"
) -> None:
    target = workspace / ".agents" / "sarif-baseline.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps({"schema_version": version, "entries": entries}, indent=2),
        encoding="utf-8",
    )


def _valid_entry(
    rule_id: str, uri: str, line: int, severity: str = "HIGH"
) -> dict[str, Any]:
    return {
        "fingerprint": sb.compute_primary_location_line_hash(rule_id, uri, line),
        "rule_id": rule_id,
        "severity": severity,
        "owner": "team-platform",
        "reason": "Legacy endpoint scheduled for Q1 refactor",
        "created_at": "2026-12-01T00:00:00Z",
        "expires_at": "2027-02-15T00:00:00Z",
    }


def test_req_001_schema_published_and_invalid_inputs_rejected(
    tmp_path: Path,
) -> None:
    """REQ-001: schema exists and invalid/duplicate/symlink baselines fail."""
    schema_path = REPO_ROOT / ".agents" / "schemas" / "sarif-baseline.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    assert schema["properties"]["schema_version"]["const"] == "1.0"
    assert schema["additionalProperties"] is False

    bad_path = tmp_path / ".agents" / "sarif-baseline.json"
    bad_path.parent.mkdir(parents=True, exist_ok=True)
    bad_path.write_text(
        '{"schema_version":"1.0","schema_version":"1.0","entries":[]}',
        encoding="utf-8",
    )
    loaded = sb.load_and_validate_baseline(tmp_path, now_utc=FIXED_NOW)
    assert loaded.valid is False
    assert loaded.diagnostics[0].code == sb.DIAG_INVALID

    outside = tmp_path.parent / f"outside-baseline-{tmp_path.name}.json"
    outside.write_text('{"schema_version":"1.0","entries":[]}', encoding="utf-8")
    try:
        bad_path.unlink()
        bad_path.symlink_to(outside)
        loaded_sym = sb.load_and_validate_baseline(tmp_path, now_utc=FIXED_NOW)
        assert loaded_sym.valid is False
        assert loaded_sym.diagnostics[0].code == sb.DIAG_INVALID
    finally:
        outside.unlink(missing_ok=True)


def test_req_002_forbids_critical_secret_rules_and_ttl_over_90d(
    tmp_path: Path,
) -> None:
    """REQ-002: QA-BASELINE-FORBIDDEN on CRITICAL, SEC-03/04/06/10, TTL>90d."""
    for rule_id in ("SEC-03", "SEC-04", "SEC-06", "SEC-10"):
        _write_baseline(tmp_path, [_valid_entry(rule_id, "src/app.py", 10, "HIGH")])
        loaded = sb.load_and_validate_baseline(tmp_path, now_utc=FIXED_NOW)
        assert loaded.valid is False
        assert any(d.code == sb.DIAG_FORBIDDEN for d in loaded.diagnostics)

    _write_baseline(tmp_path, [_valid_entry("SEC-05", "src/app.py", 12, "CRITICAL")])
    loaded_crit = sb.load_and_validate_baseline(tmp_path, now_utc=FIXED_NOW)
    assert loaded_crit.valid is False
    assert any(d.code == sb.DIAG_FORBIDDEN for d in loaded_crit.diagnostics)

    long_ttl = _valid_entry("SEC-05", "src/app.py", 12, "HIGH")
    long_ttl["expires_at"] = "2027-06-01T00:00:00Z"
    _write_baseline(tmp_path, [long_ttl])
    loaded_ttl = sb.load_and_validate_baseline(tmp_path, now_utc=FIXED_NOW)
    assert loaded_ttl.valid is False
    assert any(d.code == sb.DIAG_FORBIDDEN for d in loaded_ttl.diagnostics)

    _write_baseline(tmp_path, [_valid_entry("SEC-05", "src/app.py", 12, "HIGH")])
    _write_sarif(
        tmp_path,
        ".agents/.cache/sarif/scan.sarif",
        [_make_result("SEC-05", "src/app.py", 12, "CRITICAL")],
    )
    ev = sb.evaluate_sarif_baseline(tmp_path, now_utc=FIXED_NOW)
    assert ev.blocking is True
    assert any(d.code == sb.DIAG_FORBIDDEN for d in ev.diagnostics)


def test_req_003_valid_baseline_allows_legacy_blocks_new_and_expired(
    tmp_path: Path,
) -> None:
    """REQ-003: legacy HIGH passes; new HIGH fails; expired fails closed."""
    legacy = _valid_entry("SEC-07", "src/server.py", 42, "HIGH")
    _write_baseline(tmp_path, [legacy])
    _write_sarif(
        tmp_path,
        ".agents/artifacts/audit.sarif",
        [_make_result("SEC-07", "src/server.py", 42, "HIGH")],
    )

    ev_pass = sb.evaluate_sarif_baseline(tmp_path, now_utc=FIXED_NOW)
    assert ev_pass.blocking is False
    assert len(ev_pass.baselined) == 1
    assert len(ev_pass.new_or_unbaselined) == 0

    _write_sarif(
        tmp_path,
        ".agents/artifacts/audit.sarif",
        [
            _make_result("SEC-07", "src/server.py", 42, "HIGH"),
            _make_result("SEC-08", "src/edge.py", 7, "HIGH"),
        ],
    )
    ev_new = sb.evaluate_sarif_baseline(tmp_path, now_utc=FIXED_NOW)
    assert ev_new.blocking is True
    assert len(ev_new.baselined) == 1
    assert len(ev_new.new_or_unbaselined) == 1

    after_expiry = datetime(2027, 3, 1, 0, 0, 0, tzinfo=UTC)
    ev_exp = sb.evaluate_sarif_baseline(tmp_path, now_utc=after_expiry)
    assert ev_exp.blocking is True
    assert any(d.code == sb.DIAG_EXPIRED for d in ev_exp.diagnostics)


def test_req_004_automatic_ratchet_prunes_resolved_entries_atomically(
    tmp_path: Path,
) -> None:
    """REQ-004: --prune atomically removes resolved fingerprints."""
    kept = _valid_entry("SEC-07", "src/server.py", 42, "HIGH")
    resolved = _valid_entry("SEC-08", "src/old.py", 5, "MEDIUM")
    _write_baseline(tmp_path, [kept, resolved])
    _write_sarif(
        tmp_path,
        ".agents/.cache/sarif/scan.sarif",
        [_make_result("SEC-07", "src/server.py", 42, "HIGH")],
    )

    rc = sb.main(
        [
            "--workspace",
            str(tmp_path),
            "--now",
            "2026-12-16T12:00:00Z",
            "--prune",
            "--json",
        ]
    )
    assert rc == sb.EXIT_PASS
    updated = json.loads(
        (tmp_path / ".agents" / "sarif-baseline.json").read_text(encoding="utf-8")
    )
    assert len(updated["entries"]) == 1
    assert updated["entries"][0]["fingerprint"] == kept["fingerprint"]


def test_req_005_and_req_006_absent_baseline_cli_skip_and_errors(
    tmp_path: Path,
) -> None:
    """REQ-005 & REQ-006: absent baseline no-op, skip-if-absent, redaction."""
    rc_skip = sb.main(["--workspace", str(tmp_path), "--skip-if-absent"])
    assert rc_skip == sb.EXIT_SKIPPED

    rc_bad_now = sb.main(["--workspace", str(tmp_path), "--now", "not-a-date"])
    assert rc_bad_now == sb.EXIT_CLI_ERROR

    _write_sarif(
        tmp_path,
        ".agents/.cache/sarif/scan.sarif",
        [
            _make_result(
                "SEC-07",
                "src/server.py",
                42,
                "HIGH",
                msg="Bearer secret_token_123456",
            )
        ],
    )
    ev = sb.evaluate_sarif_baseline(tmp_path, now_utc=FIXED_NOW)
    assert ev.baseline_present is False
    assert ev.blocking is True
    assert "secret_token_123456" not in ev.new_or_unbaselined[0].message
    assert "[REDACTED]" in ev.new_or_unbaselined[0].message


def test_req_001_schema_validation_edge_cases(tmp_path: Path) -> None:
    """REQ-001: malformed root, extra keys, duplicate fingerprints, bad SARIF."""
    bpath = tmp_path / ".agents" / "sarif-baseline.json"
    bpath.parent.mkdir(parents=True, exist_ok=True)
    bpath.write_text(
        '{"schema_version":"2.0","extra":1,"entries":"bad"}',
        encoding="utf-8",
    )
    loaded = sb.load_and_validate_baseline(tmp_path, now_utc=FIXED_NOW)
    assert loaded.valid is False
    assert len(loaded.diagnostics) >= 3

    dup = _valid_entry("SEC-05", "src/a.py", 1, "MEDIUM")
    _write_baseline(tmp_path, [dup, dup, "not-obj", {"fingerprint": "short"}])
    loaded2 = sb.load_and_validate_baseline(tmp_path, now_utc=FIXED_NOW)
    assert loaded2.valid is False
    assert any("Duplicate fingerprint" in d.message for d in loaded2.diagnostics)

    bad_sarif = tmp_path / ".agents" / "artifacts" / "bad.sarif"
    bad_sarif.parent.mkdir(parents=True, exist_ok=True)
    bad_sarif.write_text('{"version":"1.0.0","runs":[]}', encoding="utf-8")
    ev = sb.evaluate_sarif_baseline(tmp_path, now_utc=FIXED_NOW)
    assert ev.blocking is True

    with pytest.raises(sb.BaselinePathError):
        sb.resolve_contained_path(tmp_path, "../escape.json")

    rc_text = sb.main(["--workspace", str(tmp_path), "--now", "2026-12-16T12:00:00Z"])
    assert rc_text == sb.EXIT_FAIL


def test_req_001_path_date_and_entry_field_validation_edges(tmp_path: Path) -> None:
    """REQ-001: cover path containment, ISO UTC, and entry field validation."""
    with pytest.raises(sb.BaselinePathError):
        sb.resolve_contained_path(tmp_path, "")
    with pytest.raises(sb.BaselinePathError):
        sb.resolve_contained_path(tmp_path, "/etc/passwd")
    assert sb.resolve_contained_path(tmp_path, "./.agents/b.json").is_relative_to(
        tmp_path.resolve()
    )

    assert sb._parse_iso_utc(123) is None
    assert sb._parse_iso_utc("2026-12-16T12:00:00") is None

    bad_entry = {
        "fingerprint": "not-hex",
        "rule_id": "",
        "severity": "MEDIUM",
        "owner": " ",
        "reason": "short",
        "created_at": "invalid",
        "expires_at": "2026-12-30T00:00:00Z",
    }
    extra_entry = {**_valid_entry("SEC-05", "src/a.py", 1, "MEDIUM"), "extra": 1}
    _write_baseline(tmp_path, [bad_entry, extra_entry])
    loaded = sb.load_and_validate_baseline(tmp_path, now_utc=FIXED_NOW)
    assert loaded.valid is False
    assert any("fingerprint not 64-hex" in d.message for d in loaded.diagnostics)
    assert any("unexpected" in d.message for d in loaded.diagnostics)

    arr_path = tmp_path / ".agents" / "sarif-baseline.json"
    arr_path.write_text("[]", encoding="utf-8")
    assert sb.load_and_validate_baseline(tmp_path, now_utc=FIXED_NOW).valid is False


def test_req_003_and_req_006_sarif_severity_suppression_and_corrupt_files(
    tmp_path: Path,
) -> None:
    """REQ-003 & REQ-006: CVSS mapping, suppressions, missing locs, corrupt SARIF."""
    assert sb._cvss_to_severity(True) is None
    assert sb._cvss_to_severity("bad") is None
    assert sb._cvss_to_severity(float("inf")) is None
    assert sb._cvss_to_severity(9.8) == "CRITICAL"
    assert sb._cvss_to_severity(7.5) == "HIGH"
    assert sb._cvss_to_severity(5.0) == "MEDIUM"
    assert sb._cvss_to_severity(2.0) == "LOW"
    assert sb._severity_from_props({"security-severity": "7.2"}) == "HIGH"
    assert sb._resolve_sarif_severity({}, {}) == "MEDIUM"

    sarif_path = tmp_path / ".agents" / "artifacts" / "edge.sarif"
    sarif_path.parent.mkdir(parents=True, exist_ok=True)
    sarif_doc = {
        "version": "2.1.0",
        "runs": [
            "non-dict-run",
            {"tool": {"driver": {}}, "results": "non-list"},
            {
                "tool": {"driver": {}},
                "results": [
                    {
                        "ruleId": "SEC-05",
                        "level": "warning",
                        "message": {"text": "accepted suppression"},
                        "suppressions": [{"status": "accepted"}],
                    },
                    {
                        "ruleId": "SEC-05",
                        "level": "warning",
                        "message": {"text": "rejected suppression active"},
                        "suppressions": [{"status": "rejected"}],
                        "locations": [{}],
                    },
                    {
                        "ruleId": "SEC-05",
                        "level": "note",
                        "message": {"text": "no locations"},
                    },
                ],
            },
        ],
    }
    sarif_path.write_text(json.dumps(sarif_doc), encoding="utf-8")
    broken_path = tmp_path / ".agents" / "artifacts" / "broken.sarif"
    broken_path.write_text("{not-json", encoding="utf-8")

    findings, diags = sb.extract_sarif_findings(
        tmp_path,
        [".agents/artifacts/edge.sarif", ".agents/artifacts/broken.sarif"],
    )
    assert len(findings) == 2
    assert len(diags) == 1
    assert sb.main(["--workspace", str(tmp_path), "--sarif", "missing.sarif"]) == 1


def test_req_004_and_req_006_atomic_write_rollback_and_skip_edges(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-004 & REQ-006: atomic rollback, skip-if-absent guards, import hook."""
    import importlib.util
    import os

    # Cover sys.path insertion guard and "." path segment
    sb._check_segments_no_symlink(tmp_path.resolve(), (".", "sub"))
    scripts_dir = sb._SCRIPTS_DIR
    cleaned_path = [p for p in sys.path if p != scripts_dir]
    monkeypatch.setattr(sys, "path", cleaned_path)
    spec = importlib.util.spec_from_file_location(
        "sarif_baseline_reload_cov",
        REPO_ROOT / ".agents" / "scripts" / "sarif_baseline.py",
    )
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(importlib.util.module_from_spec(spec))
    assert scripts_dir in sys.path

    # Cover --skip-if-absent with explicit --sarif and invalid --baseline
    assert (
        sb._should_skip_absent(tmp_path, ".agents/sarif-baseline.json", ["a.sarif"])
        is False
    )
    assert sb._should_skip_absent(tmp_path, "../escape.json", []) is False

    # Cover defense-in-depth relative_to escape guard
    monkeypatch.setattr(Path, "is_relative_to", lambda _self, _other: False)
    with pytest.raises(sb.BaselinePathError, match="escapes workspace"):
        sb.resolve_contained_path(tmp_path, ".agents/sarif-baseline.json")
    monkeypatch.undo()

    # Cover atomic write cleanup on os.replace failure
    def _boom(_src: object, _dst: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", _boom)
    with pytest.raises(OSError, match="disk full"):
        sb._atomic_write_baseline(tmp_path, ".agents/sarif-baseline.json", [])
    assert list((tmp_path / ".agents").glob(".sarif-baseline.*.tmp")) == []


def test_c03_secret_rules_non_baselinable_fail_closed_critical(
    tmp_path: Path,
) -> None:
    """C-03: gitleaks*, trufflehog*, OPS-SEC-001 are non-baselinable CRITICAL."""
    for rule_id in (
        "gitleaks",
        "gitleaks-aws-access-token",
        "Gitleaks:generic-api-key",
        "SARIF:gitleaks:aws-key",
        "trufflehog",
        "trufflehog-github-pat",
        "TruffleHog:Slack",
        "SARIF:trufflehog:slack-webhook",
        "OPS-SEC-001",
        "ops-sec-001",
        "SARIF:ops-11x:OPS-SEC-001",
    ):
        assert sb.is_critical_secret_rule(rule_id) is True
        assert sb.is_forbidden_rule(rule_id) is True

    assert sb.is_critical_secret_rule("SEC-07") is False
    assert sb.is_critical_secret_rule("OPS-SEC-002") is False
    assert sb.is_forbidden_rule("OPS-SEC-002") is False
    assert sb.is_forbidden_rule("my-gitleaks-note") is False
    assert sb.is_forbidden_rule("SARIF:qa-11x:SEC-10") is True

    # Baseline entries naming gitleaks*, trufflehog*, or OPS-SEC-001 fail closed
    entries = [
        _valid_entry("gitleaks-aws-key", "src/a.py", 1, "HIGH"),
        _valid_entry("TruffleHog:github", "src/b.py", 2, "MEDIUM"),
        _valid_entry("ops-sec-001", "src/c.py", 3, "LOW"),
    ]
    _write_baseline(tmp_path, entries)
    loaded = sb.load_and_validate_baseline(tmp_path, now_utc=FIXED_NOW)
    assert loaded.valid is False
    assert sum(1 for d in loaded.diagnostics if d.code == sb.DIAG_FORBIDDEN) == 3


def test_c03_secret_sarif_promoted_to_critical_and_blocks_forged_baseline(
    tmp_path: Path,
) -> None:
    """C-03: secret SARIF findings promote to CRITICAL even if reported LOW."""
    gitleaks_sarif = tmp_path / ".agents" / ".cache" / "sarif" / "gitleaks.sarif"
    gitleaks_sarif.parent.mkdir(parents=True, exist_ok=True)
    fp_gl = sb.compute_primary_location_line_hash("aws-access-key", "src/cfg.py", 5)
    fp_ops = sb.compute_primary_location_line_hash("ops-sec-001", "infra/env.yml", 9)
    doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "gitleaks", "rules": []}},
                "results": [
                    {
                        "ruleId": "aws-access-key",
                        "level": "note",
                        "message": {"text": "Secret detected"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/cfg.py"},
                                    "region": {"startLine": 5},
                                }
                            }
                        ],
                        "partialFingerprints": {"primaryLocationLineHash": fp_gl},
                        "properties": {"severity": "LOW"},
                    }
                ],
            },
            {
                "tool": {"driver": {"name": "ops-11x", "rules": []}},
                "results": [
                    {
                        "ruleId": "ops-sec-001",
                        "level": "warning",
                        "message": {"text": "Secret leaked in IaC"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "infra/env.yml"},
                                    "region": {"startLine": 9},
                                }
                            }
                        ],
                        "partialFingerprints": {"primaryLocationLineHash": fp_ops},
                        "properties": {"severity": "MEDIUM"},
                    }
                ],
            },
        ],
    }
    gitleaks_sarif.write_text(json.dumps(doc), encoding="utf-8")

    # Without baseline: both promoted to CRITICAL -> blocking=True
    ev_no_base = sb.evaluate_sarif_baseline(tmp_path, now_utc=FIXED_NOW)
    assert ev_no_base.blocking is True
    assert [f.severity for f in ev_no_base.new_or_unbaselined] == [
        "CRITICAL",
        "CRITICAL",
    ]

    # Forged baseline using benign rule_id but matching fingerprints -> FORBIDDEN
    forged_gl = {
        **_valid_entry("SEC-07", "src/cfg.py", 5, "HIGH"),
        "fingerprint": fp_gl,
    }
    forged_ops = {
        **_valid_entry("SEC-07", "infra/env.yml", 9, "HIGH"),
        "fingerprint": fp_ops,
    }
    _write_baseline(tmp_path, [forged_gl, forged_ops])
    ev_forged = sb.evaluate_sarif_baseline(tmp_path, now_utc=FIXED_NOW)
    assert ev_forged.blocking is True
    assert ev_forged.baseline_valid is False
    assert len(ev_forged.baselined) == 0
    assert sum(1 for d in ev_forged.diagnostics if d.code == sb.DIAG_FORBIDDEN) == 2
    assert sb._level_to_severity("critical") == "CRITICAL"
