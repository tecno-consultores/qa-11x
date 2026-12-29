# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Offline unit & integration tests for Wave 5 M47 (Squawk), I4 SARIF & M49 (Cosign).

SDD Traceability: REQ-001, REQ-002, REQ-003, REQ-004, REQ-005, REQ-006.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / ".agents" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import _sarif_sanitizer as san  # noqa: E402
import cosign_sidecar as cs  # noqa: E402
import generate_pr_verdict as gpv  # noqa: E402
import verify_pg_migration_safety as pgm  # noqa: E402


def _init_git_repo(repo: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
    subprocess.run(
        ["git", "config", "user.email", "qa@example.invalid"], cwd=str(repo), check=True
    )
    subprocess.run(["git", "config", "user.name", "QA11X"], cwd=str(repo), check=True)
    (repo / "README.md").write_text("# test\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=str(repo), check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo), check=True)


def _generate_cosign_keypair(key_dir: Path) -> tuple[Path, Path]:
    key_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["COSIGN_PASSWORD"] = ""
    env["HOME"] = "/tmp"
    subprocess.run(
        ["cosign", "generate-key-pair"],
        cwd=str(key_dir),
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return key_dir / "cosign.key", key_dir / "cosign.pub"


# ---------------------------------------------------------------------------
# I4 Shared SARIF 2.1.0 Sanitizer Tests
# ---------------------------------------------------------------------------


def test_sarif_sanitizer_strips_snippets_normalizes_uri_and_redacts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    raw = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Opengrep",
                        "semanticVersion": "2.2.0",
                        "rules": [
                            {
                                "id": "qa11x.python.security.cmd",
                                "shortDescription": {
                                    "text": "Token ghp_ABCDEFGHIJKLMNOP1234"
                                },
                                "defaultConfiguration": {"level": "error"},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "qa11x.python.security.cmd",
                        "message": {"text": "Leaked ghp_ABCDEFGHIJKLMNOP1234 in call"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {
                                        "uri": "file:///src/./app/main.py"
                                    },
                                    "region": {
                                        "startLine": 12,
                                        "snippet": {
                                            "text": "subprocess.run(x, shell=True)"
                                        },
                                    },
                                    "contextRegion": {"snippet": {"text": "secret"}},
                                }
                            }
                        ],
                        "rendered": {"text": "raw"},
                    }
                ],
                "artifacts": [{"contents": {"text": "full source"}}],
            }
        ],
    }
    raw_in = tmp_path / "raw.sarif"
    raw_in.write_text(json.dumps(raw), encoding="utf-8")
    rc = san.main(
        [
            "--input",
            str(raw_in),
            "--output",
            ".agents/.cache/sarif/opengrep.sarif",
            "--workspace",
            str(tmp_path),
            "--tool-name",
            "opengrep",
            "--json",
        ]
    )
    assert rc == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["results_count"] == 1

    out_file = tmp_path / ".agents" / ".cache" / "sarif" / "opengrep.sarif"
    assert (out_file.stat().st_mode & 0o777) == 0o600
    cleaned = json.loads(out_file.read_text(encoding="utf-8"))
    san.assert_zero_forbidden_keys(cleaned)
    raw_text = out_file.read_text(encoding="utf-8")
    assert "ghp_ABCDEFGHIJKLMNOP1234" not in raw_text
    assert "subprocess.run" not in raw_text

    res = cleaned["runs"][0]["results"][0]
    assert res["level"] == "error"
    assert res["properties"]["severity"] == "HIGH"
    loc = res["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "app/main.py"
    assert loc["region"] == {"startLine": 12}
    fp = res["partialFingerprints"]["primaryLocationLineHash"]
    expected_fp = hashlib.sha256(
        b"qa11x.python.security.cmd|app/main.py|12"
    ).hexdigest()
    assert fp == expected_fp


def test_sarif_sanitizer_errors_and_edge_cases(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert san.map_severity_to_r6("note", "r1", critical_rules=frozenset({"r1"})) == (
        "CRITICAL",
        "error",
    )
    assert san.map_severity_to_r6("note", "r2", high_rules=frozenset({"r2"})) == (
        "HIGH",
        "error",
    )
    assert san.map_severity_to_r6("unknown", "r3") == ("MEDIUM", "warning")
    with pytest.raises(san.SarifSanitizerError):
        san.normalize_rel_posix_uri("../../etc/passwd", tmp_path)
    with pytest.raises(san.SarifSanitizerError):
        san.resolve_contained_output(tmp_path, "/etc/shadow")
    with pytest.raises(san.SarifSanitizerError):
        san.resolve_contained_output(tmp_path, "")
    with pytest.raises(san.SarifSanitizerError):
        san.assert_zero_forbidden_keys({"runs": [{"snippet": "bad"}]})
    with pytest.raises(san.SarifSanitizerError):
        san.sanitize_sarif_document({"runs": []}, tmp_path)

    sym = tmp_path / "out.sarif"
    sym.symlink_to("/tmp/outside.sarif")
    with pytest.raises(san.SarifSanitizerError):
        san.resolve_contained_output(tmp_path, "out.sarif")

    bad_in = tmp_path / "bad.json"
    bad_in.write_text("[]", encoding="utf-8")
    assert (
        san.main(
            [
                "--input",
                str(bad_in),
                "--output",
                "x.sarif",
                "--workspace",
                str(tmp_path),
            ]
        )
        == 2
    )
    assert "sarif-sanitizer" in capsys.readouterr().err

    assert (
        san.main(
            [
                "--input",
                str(bad_in),
                "--output",
                "x.sarif",
                "--workspace",
                str(tmp_path),
                "--json",
            ]
        )
        == 2
    )
    assert json.loads(capsys.readouterr().out)["status"] == "ERROR"


def test_sarif_sanitizer_preserves_opengrep_critical_and_r6_metadata(
    tmp_path: Path,
) -> None:
    """C-03: OpenGrep CRITICAL signals stay CRITICAL instead of flattening to HIGH."""
    raw = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Opengrep",
                        "semanticVersion": "2.2.0",
                        "rules": [
                            {
                                "id": "og.cvss.crit",
                                "defaultConfiguration": {"level": "error"},
                                "properties": {
                                    "severity": "ERROR",
                                    "security-severity": "9.8",
                                },
                            },
                            {
                                "id": "og.tag.crit",
                                "defaultConfiguration": {"level": "error"},
                                "properties": {"tags": [123, "security", "CRITICAL"]},
                            },
                            {
                                "id": "og.meta.crit",
                                "defaultConfiguration": {"level": "error"},
                                "properties": {"metadata": {"severity": "CRITICAL"}},
                            },
                            {
                                "id": "og.tag.sev.high",
                                "defaultConfiguration": {"level": "warning"},
                                "properties": {"tags": ["severity:high"]},
                            },
                            {
                                "id": "og.tag.none",
                                "defaultConfiguration": {"level": "error"},
                                "properties": {"tags": ["CWE-78", "MEDIUM CONFIDENCE"]},
                            },
                            {
                                "id": "og.info.low",
                                "defaultConfiguration": {"level": "note"},
                                "properties": {"severity": "INFO"},
                            },
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "og.cvss.crit",
                        "level": "error",
                        "message": {"text": "RCE via CVSS 9.8"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "/src/api/rce.py"},
                                    "region": {
                                        "startLine": 7,
                                        "snippet": {"text": "eval(x)"},
                                    },
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "og.tag.crit",
                        "level": "error",
                        "message": {"text": "CRITICAL tag"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "/src/api/tag.py"},
                                    "region": {"startLine": 8},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "og.meta.crit",
                        "level": "error",
                        "message": {"text": "CRITICAL metadata"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "/src/api/meta.py"},
                                    "region": {"startLine": 9},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "og.tag.sev.high",
                        "level": "warning",
                        "message": {"text": "HIGH from severity tag"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "/src/api/high.py"},
                                    "region": {"startLine": 10},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "og.tag.none",
                        "level": "error",
                        "properties": {"severity": "CRITICAL"},
                        "message": {"text": "Result CRITICAL beats error level"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "/src/api/res.py"},
                                    "region": {"startLine": 11},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "og.tag.none",
                        "level": "error",
                        "message": {"text": "Non-critical tag stays HIGH"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "/src/api/noncrit.py"},
                                    "region": {"startLine": 12},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "og.info.low",
                        "level": "warning",
                        "message": {"text": "INFO maps to LOW"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "/src/api/info.py"},
                                    "region": {"startLine": 13},
                                }
                            }
                        ],
                    },
                ],
            }
        ],
    }
    cleaned = san.sanitize_sarif_document(raw, tmp_path, tool_name="opengrep")
    san.assert_zero_forbidden_keys(cleaned)
    results = cleaned["runs"][0]["results"]
    sevs = [r["properties"]["severity"] for r in results]
    assert sevs == [
        "CRITICAL",
        "CRITICAL",
        "CRITICAL",
        "HIGH",
        "CRITICAL",
        "HIGH",
        "LOW",
    ]
    assert results[0]["level"] == "error"
    assert results[6]["level"] == "note"
    rules_by_id = {
        r["id"]: r for r in cleaned["runs"][0]["tool"]["driver"]["rules"]
    }
    assert rules_by_id["og.cvss.crit"]["properties"] == {"severity": "CRITICAL"}
    assert "properties" not in rules_by_id["og.tag.none"]


def test_sarif_sanitizer_cvss_and_driver_helper_branches() -> None:
    """C-03: cover CVSS thresholds, invalid floats, and malformed tool drivers."""
    assert san._cvss_to_r6_label(None) is None
    assert san._cvss_to_r6_label(True) is None
    assert san._cvss_to_r6_label("not-a-float") is None
    assert san._cvss_to_r6_label(float("inf")) is None
    assert san._cvss_to_r6_label(9.0) == "CRITICAL"
    assert san._cvss_to_r6_label("7.2") == "HIGH"
    assert san._cvss_to_r6_label("4.5") == "MEDIUM"
    assert san._cvss_to_r6_label(1.5) == "LOW"
    assert san._severity_from_label(123) is None
    assert san._severity_from_tags("not-a-list") is None
    assert san._get_driver_rules({"tool": "bad"}) == []
    assert san._get_driver_rules({"tool": {"driver": "bad"}}) == []
    assert san._rule_default_level({"defaultConfiguration": "bad"}) is None
    assert san._rule_default_level({"defaultConfiguration": {"level": 5}}) is None


def test_sarif_sanitizer_preserves_sanitized_code_flows_and_bounds(
    tmp_path: Path,
) -> None:
    """REQ-001 (v3.25): preserve sanitized codeFlows with zero snippets and bounds."""
    excessive_locs = [
        {
            "location": {
                "physicalLocation": {
                    "artifactLocation": {"uri": f"/src/app/step_{idx}.py"},
                    "region": {
                        "startLine": idx + 1,
                        "snippet": {"text": "secret_code()"},
                    },
                    "contextRegion": {"snippet": {"text": "ctx"}},
                },
                "message": {"text": f"Step {idx} token ghp_ABCDEFGHIJKLMNOP1234"},
            }
        }
        for idx in range(40)
    ]
    raw = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Opengrep", "semanticVersion": "2.2.0"}},
                "results": [
                    {
                        "ruleId": "qa11x.taint.sql",
                        "level": "error",
                        "message": {"text": "SQL taint flow"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "/src/app/sink.py"},
                                    "region": {"startLine": 42},
                                }
                            }
                        ],
                        "codeFlows": [
                            {
                                "message": {
                                    "text": f"Flow {flow_idx} ghp_ABCDEFGHIJKLMNOP1234"
                                },
                                "threadFlows": [
                                    {
                                        "message": {"text": f"Thread {tf_idx}"},
                                        "locations": excessive_locs,
                                    }
                                    for tf_idx in range(5)
                                ],
                            }
                            for flow_idx in range(7)
                        ],
                    },
                    {
                        "ruleId": "qa11x.plain.rule",
                        "level": "warning",
                        "message": {"text": "No code flows here"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app/plain.py"},
                                    "region": {"startLine": 3},
                                }
                            }
                        ],
                    },
                ],
            }
        ],
    }
    cleaned = san.sanitize_sarif_document(raw, tmp_path, tool_name="opengrep")
    san.assert_zero_forbidden_keys(cleaned)
    raw_dump = json.dumps(cleaned)
    assert "ghp_ABCDEFGHIJKLMNOP1234" not in raw_dump
    assert "secret_code" not in raw_dump

    taint_res = cleaned["runs"][0]["results"][0]
    flows = taint_res["codeFlows"]
    assert len(flows) == san.MAX_CODE_FLOWS == 5
    assert "ghp_" not in flows[0]["message"]["text"]
    assert len(flows[0]["threadFlows"]) == san.MAX_THREAD_FLOWS == 3
    assert flows[0]["threadFlows"][0]["message"] == {"text": "Thread 0"}
    locs = flows[0]["threadFlows"][0]["locations"]
    assert len(locs) == san.MAX_THREAD_FLOW_LOCATIONS == 32
    assert locs[0]["location"]["physicalLocation"] == {
        "artifactLocation": {"uri": "app/step_0.py"},
        "region": {"startLine": 1},
    }
    assert "ghp_" not in locs[0]["location"]["message"]["text"]

    plain_res = cleaned["runs"][0]["results"][1]
    assert "codeFlows" not in plain_res


def test_sarif_sanitizer_code_flows_edge_cases_and_traversal_rejection(
    tmp_path: Path,
) -> None:
    """REQ-001 (v3.25): omit malformed codeFlows; fail closed on traversal URIs."""
    malformed_doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Opengrep", "semanticVersion": "2.2.0"}},
                "results": [
                    {
                        "ruleId": "qa11x.edge",
                        "level": "warning",
                        "message": {"text": "Malformed flows"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app/a.py"},
                                    "region": {"startLine": True},
                                }
                            }
                        ],
                        "codeFlows": [
                            "not-a-dict",
                            {"threadFlows": "not-a-list"},
                            {"threadFlows": ["bad", {"locations": "bad"}]},
                            {
                                "threadFlows": [
                                    {
                                        "locations": [
                                            "bad-tfl",
                                            {"location": "bad-loc"},
                                            {"location": {"physicalLocation": "bad"}},
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {"uri": ""},
                                                        "region": {"startLine": 0},
                                                    }
                                                }
                                            },
                                        ]
                                    }
                                ]
                            },
                        ],
                    }
                ],
            }
        ],
    }
    cleaned = san.sanitize_sarif_document(malformed_doc, tmp_path)
    res = cleaned["runs"][0]["results"][0]
    assert res["locations"][0]["physicalLocation"]["region"] == {"startLine": 1}
    assert "codeFlows" not in res

    traversal_doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Opengrep", "semanticVersion": "2.2.0"}},
                "results": [
                    {
                        "ruleId": "qa11x.traversal",
                        "level": "error",
                        "message": {"text": "Traversal in flow"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app/ok.py"},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                        "codeFlows": [
                            {
                                "threadFlows": [
                                    {
                                        "locations": [
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {
                                                            "uri": "../../etc/passwd"
                                                        },
                                                        "region": {"startLine": 1},
                                                    }
                                                }
                                            }
                                        ]
                                    }
                                ]
                            }
                        ],
                    }
                ],
            }
        ],
    }
    with pytest.raises(san.SarifSanitizerError):
        san.sanitize_sarif_document(traversal_doc, tmp_path)


def test_sarif_sanitizer_code_flows_optional_blank_message_omitted(
    tmp_path: Path,
) -> None:
    """REQ-001 (v3.25): blank/non-string messages inside codeFlows are omitted."""
    doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Opengrep", "semanticVersion": "2.2.0"}},
                "results": [
                    {
                        "ruleId": "qa11x.blankmsg",
                        "level": "note",
                        "message": {"text": "Blank flow msg"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app/x.py"},
                                    "region": {"startLine": 2},
                                }
                            }
                        ],
                        "codeFlows": [
                            {
                                "message": {"text": "   "},
                                "threadFlows": [
                                    {
                                        "message": {"text": 123},
                                        "locations": [
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {
                                                            "uri": "app/x.py"
                                                        },
                                                        "region": {"startLine": -5},
                                                    },
                                                    "message": {"text": ""},
                                                }
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ],
    }
    cleaned = san.sanitize_sarif_document(doc, tmp_path)
    cf = cleaned["runs"][0]["results"][0]["codeFlows"][0]
    assert "message" not in cf
    assert "message" not in cf["threadFlows"][0]
    loc = cf["threadFlows"][0]["locations"][0]["location"]
    assert "message" not in loc
    assert loc["physicalLocation"]["region"] == {"startLine": 1}


def test_cosign_sidecar_sign_blob_passes_non_interactive_yes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """C-02: cosign sign-blob invocation always passes --yes (QA-CLI-DUAL-UX-01)."""
    art = tmp_path / "verdict.json"
    art.write_text('{"ok":true}\n', encoding="utf-8")
    key_file = tmp_path / "cosign.key"
    key_file.write_text("dummy-pem\n", encoding="utf-8")
    captured_cmds: list[list[str]] = []

    def _fake_run(
        cmd: list[str], **_kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        captured_cmds.append(list(cmd))
        bundle_out = Path(cmd[cmd.index("--bundle") + 1])
        bundle_out.write_text(
            '{"messageSignature":{"messageDigest":{"algorithm":"SHA2_256"}}}\n',
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(cs, "_resolve_cosign_binary", lambda _b=None: "/usr/bin/cosign")
    monkeypatch.setattr("cosign_sidecar.subprocess.run", _fake_run)
    res = cs.sign_artifact_detached(art, key_file)
    assert res.status == "SIGNED"
    assert len(captured_cmds) == 1
    assert captured_cmds[0][:3] == ["/usr/bin/cosign", "sign-blob", "--yes"]


# ---------------------------------------------------------------------------
# Step 17 (M47): verify_pg_migration_safety.py Tests (Real Squawk + Alembic AST)
# ---------------------------------------------------------------------------


def test_pg_migration_guard_skips_when_zero_migrations(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _init_git_repo(tmp_path)
    rc = pgm.main(["--workspace", str(tmp_path), "--json"])
    assert rc == pgm.EXIT_SKIPPED
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "SKIPPED"
    assert payload["sarif_path"] is None
    assert not (tmp_path / pgm.DEFAULT_SARIF_OUT).exists()

    assert pgm.main(["--workspace", str(tmp_path)]) == pgm.EXIT_SKIPPED
    assert "SKIPPED" in capsys.readouterr().out


def _skip_or_fail_missing_bin(bin_name: str) -> bool:
    if shutil.which(bin_name) is not None:
        return False
    strict = (
        os.environ.get("CI") == "true"
        or os.environ.get("QA11X_REQUIRE_WAVE5_BINS") == "1"
    )
    if strict:
        raise AssertionError(
            f"[QA-06] Missing required Wave 5 binary '{bin_name}' under strict CI."
        )
    return True


def test_pg_migration_guard_real_squawk_sql_high_medium_and_safe(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    if _skip_or_fail_missing_bin("squawk"):
        pytest.skip("squawk binary required")
    _init_git_repo(tmp_path)
    mig_dir = tmp_path / "migrations"
    mig_dir.mkdir()
    bad_sql = mig_dir / "001_bad_index.sql"
    bad_sql.write_text("CREATE INDEX idx_u_email ON users (email);\n", encoding="utf-8")

    rc_bad = pgm.main(["--workspace", str(tmp_path), "--json"])
    assert rc_bad == pgm.EXIT_BLOCKED
    out_bad = json.loads(capsys.readouterr().out)
    assert out_bad["status"] == "BLOCKED"
    assert out_bad["active_high_count"] >= 1
    sarif_file = tmp_path / pgm.DEFAULT_SARIF_OUT
    assert sarif_file.is_file()
    sarif_doc = json.loads(sarif_file.read_text(encoding="utf-8"))
    san.assert_zero_forbidden_keys(sarif_doc)
    res0 = sarif_doc["runs"][0]["results"][0]
    assert res0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
        "migrations/001_bad_index.sql"
    )
    assert len(res0["partialFingerprints"]["primaryLocationLineHash"]) == 64

    # Safe PG17 migration passes cleanly
    bad_sql.write_text(
        "SET lock_timeout = '5s';\n"
        "SET statement_timeout = '30s';\n"
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_u_email ON users (email);\n",
        encoding="utf-8",
    )
    rc_good = pgm.main(["--workspace", str(tmp_path)])
    assert rc_good == pgm.EXIT_PASS
    assert "[PASS]" in capsys.readouterr().out

    # Stylistic-only (MEDIUM) passes by default, blocks with --strict-style
    bad_sql.write_text(
        "CREATE INDEX CONCURRENTLY idx_u_email ON users (email);\n", encoding="utf-8"
    )
    assert pgm.main(["--workspace", str(tmp_path), "--all", "--json"]) == pgm.EXIT_PASS
    med_payload = json.loads(capsys.readouterr().out)
    assert med_payload["active_high_count"] == 0
    assert med_payload["active_medium_count"] >= 1

    assert (
        pgm.main(["--workspace", str(tmp_path), "--all", "--strict-style"])
        == pgm.EXIT_BLOCKED
    )
    assert "Remediación" in capsys.readouterr().err


def test_pg_migration_guard_alembic_ast_and_baseline_integration(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    if _skip_or_fail_missing_bin("squawk"):
        pytest.skip("squawk binary required")
    _init_git_repo(tmp_path)
    ver_dir = tmp_path / "backend" / "migrations" / "versions"
    ver_dir.mkdir(parents=True)
    rev = ver_dir / "20261216_0003_unsafe.py"
    rev.write_text(
        "from alembic import op\n"
        "import sqlalchemy as sa\n"
        "def upgrade() -> None:\n"
        "    op.create_index('ix_x', 't', ['c'])\n"
        "    op.drop_index('ix_old', 't')\n"
        "    op.add_column('t', sa.Column('x', sa.Text(), nullable=False))\n"
        "    op.create_foreign_key('fk_a', 't', 'u', ['u_id'], ['id'])\n"
        "    op.alter_column('t', 'c', type_=sa.BigInteger())\n"
        "    op.drop_column('t', 'legacy')\n"
        "    op.drop_table('obsolete')\n"
        "    op.execute('CREATE INDEX ix_raw ON t (c);')\n",
        encoding="utf-8",
    )
    rc = pgm.main(["--workspace", str(tmp_path), "--all", "--json"])
    assert rc == pgm.EXIT_BLOCKED
    data = json.loads(capsys.readouterr().out)
    assert data["active_high_count"] >= 8

    # Baseline all current HIGH fingerprints with valid 30d TTL -> PASS
    sarif_doc = json.loads(
        (tmp_path / pgm.DEFAULT_SARIF_OUT).read_text(encoding="utf-8")
    )
    entries = [
        {
            "fingerprint": r["partialFingerprints"]["primaryLocationLineHash"],
            "rule_id": r["ruleId"],
            "severity": r["properties"]["severity"],
            "owner": "@db-team",
            "reason": "Legacy migration tracked for wave5 rollout",
            "created_at": "2026-12-01T00:00:00Z",
            "expires_at": "2027-01-15T00:00:00Z",
        }
        for r in sarif_doc["runs"][0]["results"]
    ]
    baseline_file = tmp_path / ".agents" / "sarif-baseline.json"
    baseline_file.parent.mkdir(parents=True, exist_ok=True)
    baseline_file.write_text(
        json.dumps({"schema_version": "1.0", "entries": entries}), encoding="utf-8"
    )
    assert (
        pgm.main(
            ["--workspace", str(tmp_path), "--all", "--now", "2026-12-16T00:00:00Z"]
        )
        == pgm.EXIT_PASS
    )
    capsys.readouterr()

    # Expired baseline fails closed
    assert (
        pgm.main(
            ["--workspace", str(tmp_path), "--all", "--now", "2027-02-01T00:00:00Z"]
        )
        == pgm.EXIT_BLOCKED
    )
    assert "QA-BASELINE-EXPIRED" in capsys.readouterr().err

    # Safe Alembic revision passes cleanly without baseline (downgrade + lock_timeout)
    baseline_file.unlink()
    rev.write_text(
        "from alembic import op\n"
        "import sqlalchemy as sa\n"
        "def upgrade() -> None:\n"
        "    op.execute(\"SET lock_timeout = '5s'\")\n"
        "    op.create_index('ix_x', 't', ['c'], postgresql_concurrently=True)\n"
        "    op.add_column(\n"
        "        't', sa.Column('x', sa.Text(), nullable=False, server_default='ok')\n"
        "    )\n"
        "    op.create_foreign_key(\n"
        "        'fk_a', 't', 'u', ['u_id'], ['id'], postgresql_not_valid=True\n"
        "    )\n"
        "def downgrade() -> None:\n"
        "    op.drop_index('ix_x', table_name='t')\n",
        encoding="utf-8",
    )
    assert pgm.main(["--workspace", str(tmp_path), "--all"]) == pgm.EXIT_PASS
    capsys.readouterr()


def test_pg_migration_guard_fail_closed_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _init_git_repo(tmp_path)
    (tmp_path / "migrations").mkdir()
    (tmp_path / "migrations" / "001.sql").write_text("SELECT 1;\n", encoding="utf-8")

    # Missing squawk binary -> exit 2
    monkeypatch.setenv("QA11X_SQUAWK_BIN", "nonexistent-squawk-binary-xyz")
    assert (
        pgm.main(["--workspace", str(tmp_path), "--all", "--json"])
        == pgm.EXIT_CLI_ERROR
    )
    err_json = json.loads(capsys.readouterr().out)
    assert "QA-PG-MIG-NO-BIN" in err_json["error"]

    # Invalid base-ref -> exit 2
    monkeypatch.delenv("QA11X_SQUAWK_BIN", raising=False)
    assert (
        pgm.main(["--workspace", str(tmp_path), "--base-ref", "bad;ref"])
        == pgm.EXIT_CLI_ERROR
    )
    assert "pg-migration-safety" in capsys.readouterr().err

    # Symlink .squawk.toml -> exit 2
    (tmp_path / ".squawk.toml").symlink_to("/etc/hosts")
    assert pgm.main(["--workspace", str(tmp_path), "--all"]) == pgm.EXIT_CLI_ERROR
    capsys.readouterr()


# ---------------------------------------------------------------------------
# Step 19 (M49): cosign_sidecar.py + generate_pr_verdict.py Offline Tests
# ---------------------------------------------------------------------------


def test_cosign_sidecar_offline_sign_verify_tamper_and_key_guards(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    if _skip_or_fail_missing_bin("cosign"):
        pytest.skip("cosign binary required")
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)
    ext_keys = tmp_path / "external-keys"
    priv_key, pub_key = _generate_cosign_keypair(ext_keys)
    other_keys = tmp_path / "other-keys"
    _, wrong_pub = _generate_cosign_keypair(other_keys)

    art = repo / ".agents" / "artifacts" / "pr_verdict_attestation.json"
    art.parent.mkdir(parents=True)
    art.write_text(
        '{"schema_version":1,"verdict":"APTO PARA MERGE"}\n', encoding="utf-8"
    )
    before_bytes = art.read_bytes()

    # Unsigned artifact: exit 20 when opt-in, exit 1 when --require-cosign
    assert (
        cs.main(
            [
                "verify",
                "--artifact",
                str(art),
                "--pub",
                str(pub_key),
                "--workspace",
                str(repo),
            ]
        )
        == cs.EXIT_SKIPPED
    )
    capsys.readouterr()
    assert (
        cs.main(
            [
                "verify",
                "--artifact",
                str(art),
                "--pub",
                str(pub_key),
                "--workspace",
                str(repo),
                "--require-cosign",
                "--json",
            ]
        )
        == cs.EXIT_FAIL
    )
    assert "QA-COSIGN-MISSING" in json.loads(capsys.readouterr().out)["error"]

    # Sign offline -> detached .cosign.bundle, target bytes 100% unchanged (I1)
    assert (
        cs.main(
            [
                "sign",
                "--artifact",
                str(art),
                "--key",
                str(priv_key),
                "--workspace",
                str(repo),
                "--json",
            ]
        )
        == cs.EXIT_OK
    )
    sign_out = json.loads(capsys.readouterr().out)
    assert sign_out["status"] == "SIGNED"
    assert art.read_bytes() == before_bytes
    bundle = cs.default_bundle_path(art)
    assert bundle.is_file()

    # Verify offline -> exit 0
    assert (
        cs.main(
            [
                "verify",
                "--artifact",
                str(art),
                "--pub",
                str(pub_key),
                "--workspace",
                str(repo),
            ]
        )
        == cs.EXIT_OK
    )
    assert "VERIFIED" in capsys.readouterr().out

    # Wrong public key -> exit 1
    assert (
        cs.main(
            [
                "verify",
                "--artifact",
                str(art),
                "--pub",
                str(wrong_pub),
                "--workspace",
                str(repo),
                "--json",
            ]
        )
        == cs.EXIT_FAIL
    )
    assert "QA-COSIGN-VERIFY-FAIL" in json.loads(capsys.readouterr().out)["error"]

    # Bit-flip tamper in artifact -> exit 1
    art.write_text('{"schema_version":1,"verdict":"TAMPERED"}\n', encoding="utf-8")
    assert (
        cs.main(
            [
                "verify",
                "--artifact",
                str(art),
                "--pub",
                str(pub_key),
                "--workspace",
                str(repo),
            ]
        )
        == cs.EXIT_FAIL
    )
    capsys.readouterr()

    # Corrupt bundle JSON -> exit 1
    art.write_bytes(before_bytes)
    bundle.write_text("{corrupt", encoding="utf-8")
    assert (
        cs.main(
            [
                "verify",
                "--artifact",
                str(art),
                "--pub",
                str(pub_key),
                "--workspace",
                str(repo),
                "--json",
            ]
        )
        == cs.EXIT_FAIL
    )
    assert "QA-COSIGN-INVALID-BUNDLE" in json.loads(capsys.readouterr().out)["error"]

    # Private key inside Git repo -> fail closed exit 2 (QA-COSIGN-KEY-IN-REPO)
    leaked_key = repo / "leaked.key"
    leaked_key.write_text(priv_key.read_text(encoding="utf-8"), encoding="utf-8")
    assert (
        cs.main(
            [
                "sign",
                "--artifact",
                str(art),
                "--key",
                str(leaked_key),
                "--workspace",
                str(repo),
                "--json",
            ]
        )
        == cs.EXIT_CLI_ERROR
    )
    assert "QA-COSIGN-KEY-IN-REPO" in json.loads(capsys.readouterr().out)["error"]


def test_generate_pr_verdict_cosign_key_preserves_i1_attestation_bytes(
    tmp_path: Path,
) -> None:
    if _skip_or_fail_missing_bin("cosign"):
        pytest.skip("cosign binary required")
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)
    ext_keys = tmp_path / "keys"
    priv_key, pub_key = _generate_cosign_keypair(ext_keys)

    head_sha = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    ev = repo / ".agents" / ".qa-evidence.json"
    ev.parent.mkdir(parents=True, exist_ok=True)
    ev.write_text(
        json.dumps(
            {
                "head_sha": head_sha,
                "stages": {"unit": {"status": "PASSED", "head_sha": head_sha}},
            }
        ),
        encoding="utf-8",
    )

    inputs_unsigned = gpv.VerdictInputs(
        workspace=repo,
        base_ref=None,
        reports_dir=gpv.DEFAULT_REPORTS_DIR,
        junit_xml=None,
        telemetry_json=None,
        defects_json=None,
        expected_head_sha=None,
        expected_tree_sha=None,
        timestamp="2026-12-16T00:00:00Z",
        report_only=True,
    )
    _, att_unsigned, _ = gpv.generate_pr_verdict(
        inputs_unsigned, gpv.DEFAULT_OUTPUT_MD, gpv.DEFAULT_OUTPUT_JSON
    )
    unsigned_bytes = (repo / gpv.DEFAULT_OUTPUT_JSON).read_bytes()

    inputs_signed = gpv.VerdictInputs(
        workspace=repo,
        base_ref=None,
        reports_dir=gpv.DEFAULT_REPORTS_DIR,
        junit_xml=None,
        telemetry_json=None,
        defects_json=None,
        expected_head_sha=None,
        expected_tree_sha=None,
        timestamp="2026-12-16T00:00:00Z",
        report_only=True,
        cosign_key=str(priv_key),
    )
    _, att_signed, _ = gpv.generate_pr_verdict(
        inputs_signed, gpv.DEFAULT_OUTPUT_MD, gpv.DEFAULT_OUTPUT_JSON
    )
    signed_bytes = (repo / gpv.DEFAULT_OUTPUT_JSON).read_bytes()
    assert signed_bytes == unsigned_bytes
    assert att_signed["attestation_sha256"] == att_unsigned["attestation_sha256"]

    rc, verify_res = cs.verify_artifact_detached(
        repo / gpv.DEFAULT_OUTPUT_JSON, pub_key, workspace=repo, require_cosign=True
    )
    assert rc == cs.EXIT_OK
    assert verify_res.verified is True


def test_wave5_edge_cases_for_full_branch_coverage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # _sarif_sanitizer edge cases: parent symlink, non-mapping run/rule, plain text CLI
    real_sub = tmp_path / "real"
    real_sub.mkdir()
    sym_parent = tmp_path / "symdir"
    sym_parent.symlink_to(real_sub)
    with pytest.raises(san.SarifSanitizerError):
        san.resolve_contained_output(tmp_path, "symdir/out.sarif")

    raw_weird = {
        "version": "2.1.0",
        "runs": [
            "skip-non-dict",
            {
                "tool": {
                    "driver": {
                        "name": "t",
                        "rules": ["skip", {"id": ""}, {"id": "r1"}],
                    }
                },
                "results": [
                    {"ruleId": "r1", "locations": []},
                    {"ruleId": "r1", "locations": [{"physicalLocation": "bad"}]},
                ],
            },
        ],
    }
    in_path = tmp_path / "weird.sarif"
    in_path.write_text(json.dumps(raw_weird), encoding="utf-8")
    assert (
        san.main(
            [
                "--input",
                str(in_path),
                "--output",
                ".agents/.cache/sarif/weird.sarif",
                "--workspace",
                str(tmp_path),
            ]
        )
        == 0
    )
    assert "sanitized" in capsys.readouterr().out

    # verify_pg_migration_safety edge cases
    assert not pgm.is_migration_file("migrations/__init__.py")
    assert pgm._parse_porcelain_paths(["", "R  old.sql -> migrations/new.sql"]) == [
        "migrations/new.sql"
    ]
    assert pgm._parse_squawk_json("   ", "m.sql", tmp_path) == []
    with pytest.raises(pgm.MigrationGuardError):
        pgm._parse_squawk_json("{bad", "m.sql", tmp_path)
    with pytest.raises(pgm.MigrationGuardError):
        pgm._parse_squawk_json("{}", "m.sql", tmp_path)
    assert pgm._git_lines(tmp_path, ["status"]) == []
    assert (
        pgm.run_squawk_on_sql(
            "   ", "m.sql", tmp_path, squawk_bin="squawk", config_path=None
        )
        == []
    )

    repo = tmp_path / "migrepo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / ".squawk.toml").write_text("excluded_rules = []\n", encoding="utf-8")
    assert pgm._resolve_squawk_config(repo) == (repo / ".squawk.toml").resolve()
    ver = repo / "migrations" / "versions"
    ver.mkdir(parents=True)
    bad_py = ver / "0001_syntax.py"
    bad_py.write_text("def upgrade(:\n", encoding="utf-8")
    assert (
        pgm.main(["--workspace", str(repo), "--base-ref", "HEAD"]) == pgm.EXIT_CLI_ERROR
    )
    capsys.readouterr()

    bad_py.write_text(
        "def upgrade():\n"
        "    helper(1)\n"
        "    op.add_column('t')\n"
        "    op.execute(123)\n"
        "def downgrade():\n"
        "    op.drop_column('t', 'c')\n",
        encoding="utf-8",
    )
    assert pgm.main(["--workspace", str(repo), "--all"]) == pgm.EXIT_PASS
    capsys.readouterr()

    # cosign_sidecar edge cases: missing bin, missing key/pub, escaping workspace
    outside_art = tmp_path / "outside.json"
    outside_art.write_text("{}\n", encoding="utf-8")
    ext_key = tmp_path / "ext.key"
    ext_key.write_text("dummy\n", encoding="utf-8")
    assert (
        cs.main(
            [
                "sign",
                "--artifact",
                str(outside_art),
                "--key",
                str(ext_key),
                "--workspace",
                str(repo),
            ]
        )
        == cs.EXIT_CLI_ERROR
    )
    capsys.readouterr()
    assert (
        cs.main(
            [
                "sign",
                "--artifact",
                str(tmp_path / "missing.json"),
                "--key",
                str(ext_key),
            ]
        )
        == cs.EXIT_CLI_ERROR
    )
    capsys.readouterr()
    assert (
        cs.main(
            [
                "sign",
                "--artifact",
                str(outside_art),
                "--key",
                str(tmp_path / "missing.key"),
            ]
        )
        == cs.EXIT_CLI_ERROR
    )
    capsys.readouterr()

    monkeypatch.setenv("QA11X_COSIGN_BIN", "nonexistent-cosign-xyz")
    assert (
        cs.main(["sign", "--artifact", str(outside_art), "--key", str(ext_key)])
        == cs.EXIT_CLI_ERROR
    )
    capsys.readouterr()
    monkeypatch.delenv("QA11X_COSIGN_BIN", raising=False)

    # Missing pub key when bundle exists
    bnd = cs.default_bundle_path(outside_art)
    bnd.write_text(
        '{"messageSignature":{"messageDigest":{"algorithm":"SHA2_256"}}}\n',
        encoding="utf-8",
    )
    assert (
        cs.main(
            [
                "verify",
                "--artifact",
                str(outside_art),
                "--pub",
                str(tmp_path / "missing.pub"),
            ]
        )
        == cs.EXIT_CLI_ERROR
    )
    capsys.readouterr()

    # Non-dict bundle JSON, bad PEM key sign failure, symlink artifact & bundle escape
    bnd.write_text("[]\n", encoding="utf-8")
    with pytest.raises(cs.CosignSidecarError):
        cs._extract_bundle_algorithm(bnd)
    assert (
        cs.main(["sign", "--artifact", str(outside_art), "--key", str(ext_key)])
        == cs.EXIT_CLI_ERROR
    )
    capsys.readouterr()
    sym_art = repo / "sym.json"
    sym_art.symlink_to(outside_art)
    with pytest.raises(cs.CosignSidecarError):
        cs._validate_artifact_and_bundle(sym_art, None, repo)
    real_in_repo = repo / "ok.json"
    real_in_repo.write_text("{}\n", encoding="utf-8")
    with pytest.raises(cs.CosignSidecarError):
        cs._validate_artifact_and_bundle(
            real_in_repo, tmp_path / "escape.cosign.bundle", repo
        )
    # Key inside a git repo without explicit workspace argument
    git_key = repo / "inside.key"
    git_key.write_text("k\n", encoding="utf-8")
    with pytest.raises(cs.CosignSidecarError):
        cs.assert_private_key_outside_repo(git_key, None)

    # Extra coverage for atomic-write failures, I1 guard, PR verdict error & edge paths
    no_rules = san.sanitize_sarif_document(
        {
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "og"}}, "results": []}],
        },
        repo,
    )
    assert no_rules["runs"][0]["tool"]["driver"]["rules"] == []

    def _boom_replace(_src: object, _dst: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", _boom_replace)
    with pytest.raises(OSError, match="disk full"):
        san.write_sanitized_sarif(no_rules, ".agents/.cache/sarif/fail.sarif", repo)
    monkeypatch.undo()

    # Cosign atomic write failure + I1 mutation guard
    key_dir = tmp_path / "cov-keys"
    cov_priv, _cov_pub = _generate_cosign_keypair(key_dir)
    monkeypatch.setattr(os, "replace", _boom_replace)
    with pytest.raises(OSError, match="disk full"):
        cs.sign_artifact_detached(real_in_repo, cov_priv, workspace=repo)
    monkeypatch.undo()

    sha_calls = {"n": 0}

    def _mutated_sha(_p: Path) -> str:
        sha_calls["n"] += 1
        return "0" * 64 if sha_calls["n"] == 1 else "f" * 64

    monkeypatch.setattr(cs, "_sha256_file", _mutated_sha)
    with pytest.raises(cs.CosignSidecarError, match="I1 invariant violation"):
        cs.sign_artifact_detached(real_in_repo, cov_priv, workspace=repo)
    monkeypatch.undo()

    # generate_pr_verdict cosign error handling (in-repo private key)
    sym_art.unlink()
    junit_xml = repo / ".agents" / ".cache" / "junit.xml"
    junit_xml.parent.mkdir(parents=True, exist_ok=True)
    junit_xml.write_text(
        '<?xml version="1.0"?><testsuite tests="1" failures="0" errors="0"/>\n',
        encoding="utf-8",
    )
    verdict_inputs = gpv.VerdictInputs(
        workspace=repo,
        base_ref=None,
        reports_dir=gpv.DEFAULT_REPORTS_DIR,
        junit_xml=".agents/.cache/junit.xml",
        telemetry_json=None,
        defects_json=None,
        expected_head_sha=None,
        expected_tree_sha=None,
        timestamp="2026-12-16T00:00:00Z",
        report_only=True,
        cosign_key=str(git_key),
    )
    with pytest.raises(gpv.VerdictDivergenceError, match="Cosign"):
        gpv.generate_pr_verdict(
            verdict_inputs, gpv.DEFAULT_OUTPUT_MD, gpv.DEFAULT_OUTPUT_JSON
        )

    # verify_pg_migration_safety edge lines: escaping/missing path, .squawk.toml config,
    # squawk exit 2, Alembic nullable=True / non-op execute
    with pytest.raises(pgm.MigrationGuardError):
        pgm._validate_migration_path(repo, "../escape.sql")
    with pytest.raises(pgm.MigrationGuardError):
        pgm._validate_migration_path(repo, "migrations/missing.sql")

    sq_cfg = repo / ".squawk.toml"
    sq_cfg.write_text("pg_version = '17'\n", encoding="utf-8")
    good_sql = "SET lock_timeout = '5s';\nSET statement_timeout = '30s';\n"
    assert (
        pgm.run_squawk_on_sql(
            good_sql,
            "migrations/ok.sql",
            repo,
            squawk_bin=pgm._resolve_squawk_binary(),
            config_path=sq_cfg,
        )
        == []
    )
    bad_stub = tmp_path / "squawk_err.sh"
    bad_stub.write_text("#!/bin/sh\necho bad >&2\nexit 2\n", encoding="utf-8")
    bad_stub.chmod(0o755)
    with pytest.raises(pgm.MigrationGuardError, match="squawk exited 2"):
        pgm.run_squawk_on_sql(
            good_sql,
            "migrations/ok.sql",
            repo,
            squawk_bin=str(bad_stub),
            config_path=None,
        )
    alembic_edge = repo / "migrations" / "versions" / "edge_001.py"
    alembic_edge.parent.mkdir(parents=True, exist_ok=True)
    alembic_edge.write_text(
        "def upgrade():\n"
        "    op.execute(\"SET lock_timeout = '5s'\")\n"
        "    op.add_column('t', sa.Column('x', sa.Integer()))\n"
        "    other.execute('SELECT 1')\n",
        encoding="utf-8",
    )
    assert (
        pgm._inspect_alembic_ast(
            alembic_edge,
            "migrations/versions/edge_001.py",
            repo,
            squawk_bin=pgm._resolve_squawk_binary(),
            config_path=None,
        )
        == []
    )

    # Cover sys.path bootstrap branch on all 3 scripts
    import importlib.util

    saved_path = list(sys.path)
    try:
        for mod_file in (
            "_sarif_sanitizer.py",
            "cosign_sidecar.py",
            "verify_pg_migration_safety.py",
        ):
            sys.path[:] = [p for p in sys.path if p != str(SCRIPTS_DIR)]
            spec = importlib.util.spec_from_file_location(
                f"_boot_{mod_file[:-3]}", SCRIPTS_DIR / mod_file
            )
            assert spec is not None and spec.loader is not None
            mod_obj = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod_obj)
    finally:
        sys.path[:] = saved_path


def test_mandate5_ai_token_economy_cli_json_and_docs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-001/003: compact ANSI-free bounded --json and llms/AGENTS byte caps."""
    import _common as common
    import sarif_baseline as sb
    import select_tests_by_blast_radius as selector

    assert common.strip_ansi("\x1b[31mERR\x1b[0m") == "ERR"
    raw_compact = common.compact_json_dumps(
        {"msg": "\x1b[32mOK\x1b[0m", "items": ["\x1b[33mA\x1b[0m"], "n": 1}
    )
    assert "\n" not in raw_compact and "\x1b[" not in raw_compact
    assert raw_compact == '{"msg":"OK","items":["A"],"n":1}'
    items, trunc, rem = common.truncate_json_list(list(range(30)), limit=5, full=False)
    assert items == [0, 1, 2, 3, 4] and trunc is True and rem == 25
    full_items, f_trunc, f_rem = common.truncate_json_list(
        list(range(30)), limit=5, full=True
    )
    assert len(full_items) == 30 and f_trunc is False and f_rem == 0

    # sarif_baseline --skip-if-absent --json + massive truncated FAIL <= 8192 B
    empty_ws = tmp_path / "empty_ws"
    empty_ws.mkdir()
    rc_skip = sb.main(["--workspace", str(empty_ws), "--skip-if-absent", "--json"])
    assert rc_skip == sb.EXIT_SKIPPED
    skip_out = capsys.readouterr().out.strip()
    assert "\n" not in skip_out and "\x1b[" not in skip_out
    assert json.loads(skip_out)["status"] == "SKIPPED"

    many_diags = tuple(
        sb.BaselineDiagnostic(code="QA-BASELINE-EXPIRED", message=f"Expired entry #{i}")
        for i in range(40)
    )
    many_eval = sb.BaselineEvaluation(
        baseline_present=True,
        baseline_valid=False,
        baselined=(),
        new_or_unbaselined=(),
        resolved_entries=(),
        diagnostics=many_diags,
        pruned_count=0,
        blocking=True,
    )
    sb._print_cli_result(many_eval, True, limit=15, full=False)
    fail_out = capsys.readouterr().out.strip()
    assert "\n" not in fail_out and "\x1b[" not in fail_out
    assert len(fail_out.encode("utf-8")) <= 8192
    fail_data = json.loads(fail_out)
    assert fail_data["truncated"] is True and fail_data["remaining"] == 25
    assert len(fail_data["diagnostics"]) == 15

    # verify_pg_migration_safety bounded FAIL <= 8192 B with report_path
    mig_res = pgm.MigrationGuardResult(
        status="BLOCKED",
        exit_code=1,
        files_scanned=tuple(f"migrations/m{i:03d}.sql" for i in range(35)),
        sarif_path=".agents/.cache/sarif/squawk-migrations.sarif",
        total_findings=35,
        active_high_count=35,
        active_medium_count=0,
        baselined_count=0,
        diagnostics=tuple(f"m{i:03d}.sql:1 ban-drop-column" for i in range(35)),
    )
    pgm._print_result(mig_res, True, limit=10, full=False)
    mig_out = capsys.readouterr().out.strip()
    assert "\n" not in mig_out and "\x1b[" not in mig_out
    assert len(mig_out.encode("utf-8")) <= 8192
    mig_data = json.loads(mig_out)
    assert mig_data["truncated"] is True and mig_data["remaining"] == 50
    assert mig_data["report_path"] == ".agents/.cache/sarif/squawk-migrations.sarif"

    # select_tests_by_blast_radius bounded mutation stdout
    mut_bounded = selector._bound_mutation_stdout(
        {"files": [f"src/f{i}.py" for i in range(30)], "direct_callers": []},
        limit=10,
        full=False,
    )
    assert mut_bounded["truncated"] is True and mut_bounded["remaining"] == 20
    assert len(mut_bounded["files"]) == 10

    # Doc budgets on real repo root
    repo_root = SCRIPTS_DIR.parents[1]
    assert (repo_root / "llms.txt").stat().st_size <= 4096
    assert (repo_root / "AGENTS.md").stat().st_size <= 8192
    token_ref = (
        repo_root
        / ".agents"
        / "skills"
        / "qa-11x-architect"
        / "references"
        / "18-ai-token-economy.md"
    )
    assert token_ref.is_file()
    token_text = token_ref.read_text(encoding="utf-8")
    assert "mygit capabilities --json" in token_text
    assert "MYGIT_READ_ONLY=1" in token_text
    assert "QA-GIT-GATE-01" in token_text
    git_gate_text = (repo_root / ".agents" / "rules" / "git_closure_gate.md").read_text(
        encoding="utf-8"
    )
    assert "mygit-cli" in git_gate_text
    assert "MYGIT_READ_ONLY=1" in git_gate_text
