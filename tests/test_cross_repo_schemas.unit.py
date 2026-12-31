# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Contract tests for Milestone 43 .agents/schemas/*.schema.json (REQ-001..REQ-006)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import sys
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMAS_DIR = REPO_ROOT / ".agents" / "schemas"
DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
CITATION_RE = re.compile(r"^.+:\d+$")

EXPECTED_FIVE_SCHEMAS: tuple[tuple[str, str, int | str], ...] = (
    ("qa-11x-config.v3.schema.json", "schemaVersion", 3),
    ("qa-evidence.v1.schema.json", "version", 1),
    ("pr-verdict-attestation.v1.schema.json", "schema_version", 1),
    ("session-diagnosis.v1.schema.json", "schema_version", "1.0.0"),
    ("sarif-profile.v1.schema.json", "version", "2.1.0"),
)

ECOSYSTEM_TEN_REPOS: tuple[str, ...] = (
    "tecno-consultores/qa-11x-ecosystem",
    "tecno-consultores/qa-11x",
    "tecno-consultores/qa-11x-website",
    "tecno-consultores/qa-11x-lab",
    "tecno-consultores/qa-11x-fleet-sync",
    "tecno-consultores/qa-11x-ci-adapters",
    "tecno-consultores/qa-11x-compliance-bundle",
    "tecno-consultores/qa-11x-hub",
    "tecno-consultores/qa-11x-ui",
    "tecno-consultores/qa-11x-bench",
)


def _load_mod(name: str, rel_path: str) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    target = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, target)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_COMMON = _load_mod("_common", ".agents/scripts/_common.py")
_SYNC_GOV = _load_mod("sync_governance", ".agents/scripts/sync_governance.py")
_DOCS_CFG = _load_mod(
    "_docs_invariants_config", ".agents/scripts/_docs_invariants_config.py"
)
_DOCS_CNT = _load_mod(
    "_docs_invariants_counts", ".agents/scripts/_docs_invariants_counts.py"
)


def _load_schema_strict(filename: str) -> dict[str, Any]:
    raw = (SCHEMAS_DIR / filename).read_text(encoding="utf-8")
    parsed = json.loads(raw, object_pairs_hook=_COMMON.reject_duplicate_json_keys)
    assert isinstance(parsed, dict)
    return parsed


def _canonical_attestation_sha256(core: dict[str, Any]) -> str:
    serialized = json.dumps(
        core, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _sample_pr_attestation(manifest_sha: str | None) -> dict[str, Any]:
    core: dict[str, Any] = {
        "schema_version": 1,
        "generated_at_utc": "2026-12-14T00:00:00Z",
        "git_head_sha": "a" * 40,
        "git_tree_sha": "b" * 40,
        "worktree_clean": True,
        "manifest_sha256": manifest_sha,
        "verdict": "APTO PARA MERGE",
        "risk_level": "BAJO",
        "changed_files": ["src/app.py"],
        "ast_dependents": [],
        "qa_evidence_stages": ["lint", "unit"],
        "release_gate": {"decision": "GO", "scope": "full"},
        "diff_coverage": {
            "status": "PASSED",
            "line_coverage_pct": 100.0,
            "branch_coverage_pct": 96.0,
        },
        "breaker_health": {
            "blocked": False,
            "max_streak": 0,
            "total_oscillations": 0,
        },
        "blocking_reasons": [],
    }
    return {**core, "attestation_sha256": _canonical_attestation_sha256(core)}


def _is_valid_manifest_sha(value: Any) -> bool:
    return value is None or (
        isinstance(value, str) and bool(SHA256_HEX_RE.match(value))
    )


def _strip_attestation_seals(doc: dict[str, Any]) -> dict[str, Any]:
    core = dict(doc)
    core.pop("attestation_sha256", None)
    core.pop("hmac_sha256", None)
    return core


def _is_valid_attestation(doc: dict[str, Any], schema: dict[str, Any]) -> bool:
    required = set(schema["required"])
    ver = doc.get("schema_version")
    fields_ok = (
        required.issubset(doc.keys())
        and type(ver) is int
        and ver == 1
        and _is_valid_manifest_sha(doc.get("manifest_sha256"))
    )
    if not fields_ok:
        return False
    expected = _canonical_attestation_sha256(_strip_attestation_seals(doc))
    return doc.get("attestation_sha256") == expected


def _sample_diagnosis_report(*, empty: bool) -> dict[str, Any]:
    if empty:
        return {
            "transcript_path": "session.jsonl",
            "findings": [],
            "skill_timeline": [],
            "token_and_turn_stats": {
                "total_events": 0,
                "tool_calls": 0,
                "approx_tokens": 0,
                "top_tools": [],
            },
            "dimensions_summary": {
                "skill_timeline": 0,
                "rule_zero_violations": 0,
                "repeated_work": 0,
                "token_and_turn_stats": 0,
                "plan_and_evidence_gaps": 0,
            },
        }
    return {
        "transcript_path": "session.jsonl",
        "findings": [
            {
                "dimension": "rule_zero_violations",
                "severity": "HIGH",
                "citation": "session.jsonl:2",
                "lineNumber": 2,
                "message": "Host pytest detected",
            }
        ],
        "skill_timeline": [
            {"skill": "qa-11x-architect", "citation": "session.jsonl:1"}
        ],
        "token_and_turn_stats": {
            "total_events": 2,
            "tool_calls": 1,
            "approx_tokens": 120,
            "top_tools": [{"tool": "run_command", "count": 1}],
        },
        "dimensions_summary": {
            "skill_timeline": 1,
            "rule_zero_violations": 1,
            "repeated_work": 0,
            "token_and_turn_stats": 0,
            "plan_and_evidence_gaps": 0,
        },
    }


def _has_valid_diagnosis_findings(report: dict[str, Any]) -> bool:
    for item in report.get("findings", []):
        valid_cit = bool(CITATION_RE.match(str(item.get("citation", ""))))
        valid_line = type(item.get("lineNumber")) is int and item["lineNumber"] >= 1
        if not (valid_cit and valid_line):
            return False
    return True


def _is_valid_diagnosis_envelope(
    doc: dict[str, Any], schema: dict[str, Any], *, is_cli_json: bool
) -> bool:
    branch = schema["oneOf"][int(is_cli_json)]
    redact_enum = set(schema["$defs"]["redactionLevel"]["enum"])
    header_ok = (
        set(doc.keys()) == set(branch["required"])
        and doc.get("schema_version") == "1.0.0"
        and doc.get("redact") in redact_enum
    )
    report = doc.get("report")
    return header_ok and isinstance(report, dict) and _has_valid_diagnosis_findings(
        report
    )


def _is_valid_config_v3(doc: dict[str, Any], schema: dict[str, Any]) -> bool:
    gov_enum = set(
        schema["properties"]["governanceDocs"]["additionalProperties"]["enum"]
    )
    gov = doc.get("governanceDocs")
    header_ok = (
        set(schema["required"]).issubset(doc.keys())
        and type(doc.get("schemaVersion")) is int
        and doc.get("schemaVersion") == 3
        and doc.get("ruleZeroEphemeralDocker") is True
    )
    return (
        header_ok
        and isinstance(gov, dict)
        and all(v in gov_enum for v in gov.values())
    )


def _is_valid_evidence_v1(doc: dict[str, Any], schema: dict[str, Any]) -> bool:
    red_map = doc.get("red_verified", {})
    header_ok = (
        set(schema["required"]).issubset(doc.keys())
        and type(doc.get("version")) is int
        and doc.get("version") == 1
        and isinstance(red_map, dict)
    )
    if not header_ok:
        return False
    return all(
        type(entry.get("failed_count")) is int and entry["failed_count"] >= 1
        for entry in red_map.values()
    )


def _has_forbidden_sarif_keys(obj: Any, forbidden: set[str]) -> bool:
    if isinstance(obj, dict):
        return any(
            k in forbidden or _has_forbidden_sarif_keys(v, forbidden)
            for k, v in obj.items()
        )
    if isinstance(obj, list):
        return any(_has_forbidden_sarif_keys(item, forbidden) for item in obj)
    return False


def _schema_root_props(schema: dict[str, Any]) -> dict[str, Any]:
    if "oneOf" in schema:
        first_branch: dict[str, Any] = schema["oneOf"][0]
        return dict(first_branch["properties"])
    return dict(schema["properties"])


class TestCrossRepoSchemas(unittest.TestCase):
    """Trimodal contract suites for Milestone 43 schemas and governance."""

    def test_req_001_five_schemas_draft2020_manifest_sync_and_surface_caps(
        self,
    ) -> None:
        """REQ-001: 5 schemas, manifest SHA-256 sync, 20 tools & _budgets.py."""
        gov_entries = {
            e["path"]: e for e in _SYNC_GOV.scan_agent_governance_files(REPO_ROOT)
        }
        for filename, version_key, expected_val in EXPECTED_FIVE_SCHEMAS:
            schema = _load_schema_strict(filename)
            self.assertEqual(schema.get("$schema"), DRAFT_2020_12)
            self.assertTrue(str(schema.get("$id", "")).endswith(filename))
            props = _schema_root_props(schema)
            self.assertEqual(props[version_key]["const"], expected_val)
            self.assertIs(type(props[version_key]["const"]), type(expected_val))

            rel = f".agents/schemas/{filename}"
            self.assertIn(rel, gov_entries)
            self.assertEqual(gov_entries[rel]["merge_strategy"], "copy_or_overwrite")
            self.assertRegex(str(gov_entries[rel]["sha256"]), SHA256_HEX_RE)

        with self.assertRaises(ValueError):
            json.loads(
                '{"schemaVersion": 3, "schemaVersion": 4}',
                object_pairs_hook=_COMMON.reject_duplicate_json_keys,
            )

        self.assertEqual(len(_DOCS_CFG.CANONICAL_MCP_TOOLS), 20)
        catalog_sha = _SYNC_GOV.compute_mcp_tools_catalog_sha256(REPO_ROOT)
        self.assertRegex(str(catalog_sha), SHA256_HEX_RE)
        self.assertEqual(_DOCS_CNT.check_cognitive_budgets(REPO_ROOT), [])

    def test_req_002_pr_verdict_attestation_v1_schema_and_r1_null_manifest(
        self,
    ) -> None:
        """REQ-002 (R1): pr-verdict-attestation.v1 manifest_sha256 string|null."""
        schema = _load_schema_strict("pr-verdict-attestation.v1.schema.json")
        manifest_prop = schema["properties"]["manifest_sha256"]
        self.assertEqual(manifest_prop["type"], ["string", "null"])
        self.assertEqual(manifest_prop["pattern"], "^[0-9a-f]{64}$")
        self.assertNotIn("hmac_sha256", schema["required"])

        self.assertTrue(_is_valid_attestation(_sample_pr_attestation(None), schema))
        self.assertTrue(
            _is_valid_attestation(_sample_pr_attestation("c" * 64), schema)
        )

        bad_manifest = _sample_pr_attestation("NOT_64_HEX")
        self.assertFalse(_is_valid_attestation(bad_manifest, schema))
        bad_ver = {**_sample_pr_attestation(None), "schema_version": "1"}
        self.assertFalse(_is_valid_attestation(bad_ver, schema))
        tampered = {**_sample_pr_attestation(None), "attestation_sha256": "0" * 64}
        self.assertFalse(_is_valid_attestation(tampered, schema))

    def test_req_003_session_diagnosis_v1_schema_case_and_json_envelopes(
        self,
    ) -> None:
        """REQ-003 (R3): session-diagnosis.v1 case.json & --json v1.0.0."""
        schema = _load_schema_strict("session-diagnosis.v1.schema.json")
        self.assertEqual(len(schema["oneOf"]), 2)

        virgin_case = {
            "schema_version": "1.0.0",
            "redact": "skeleton",
            "report": _sample_diagnosis_report(empty=True),
        }
        self.assertTrue(
            _is_valid_diagnosis_envelope(virgin_case, schema, is_cli_json=False)
        )

        nominal_cli = {
            "schema_version": "1.0.0",
            "mode": "analyze",
            "redact": "evidence",
            "report": _sample_diagnosis_report(empty=False),
            "exported_files": [".agents/.cache/forensics/case.json"],
        }
        self.assertTrue(
            _is_valid_diagnosis_envelope(nominal_cli, schema, is_cli_json=True)
        )

        missing_ver = {
            "redact": "skeleton",
            "report": _sample_diagnosis_report(empty=True),
        }
        self.assertFalse(
            _is_valid_diagnosis_envelope(missing_ver, schema, is_cli_json=False)
        )
        bad_redact = {**virgin_case, "redact": "raw"}
        self.assertFalse(
            _is_valid_diagnosis_envelope(bad_redact, schema, is_cli_json=False)
        )
        bad_report = _sample_diagnosis_report(empty=False)
        bad_report["findings"][0]["citation"] = "missing-line"
        self.assertFalse(
            _is_valid_diagnosis_envelope(
                {**virgin_case, "report": bad_report}, schema, is_cli_json=False
            )
        )

    def test_req_004_sarif_profile_v1_schema_precedence_and_zero_snippets(
        self,
    ) -> None:
        """REQ-004 (R6): sarif-profile.v1 precedence, rejected & SEC-06."""
        schema = _load_schema_strict("sarif-profile.v1.schema.json")
        profile = schema["x-qa11x-profile"]
        self.assertEqual(
            profile["normalized_severities"], ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        )
        self.assertEqual(profile["severity_aliases"], {"INFO": "LOW"})
        self.assertEqual(
            profile["precedence_order"],
            [
                "result.properties.severity",
                "result.properties.security-severity",
                "rule.properties.severity",
                "rule.properties.security-severity",
                "result.level",
                "rule.defaultConfiguration.level",
            ],
        )
        self.assertEqual(profile["ignored_suppression_statuses"], ["rejected"])
        forbidden = set(profile["forbidden_source_fields"])
        self.assertEqual(
            forbidden, {"snippet", "contextRegion", "contents", "rendered"}
        )

        digest = hashlib.sha256(b"SEC-10|src/app.py|12").hexdigest()
        nominal_sarif = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "@sinfallas/mcp-qa-11x"}},
                    "results": [
                        {
                            "ruleId": "SEC-10",
                            "message": {"text": "Secret redacted"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "src/app.py"},
                                        "region": {"startLine": 12},
                                    }
                                }
                            ],
                            "partialFingerprints": {"primaryLocationLineHash": digest},
                        }
                    ],
                }
            ],
        }
        self.assertRegex(digest, SHA256_HEX_RE)
        self.assertFalse(_has_forbidden_sarif_keys(nominal_sarif, forbidden))

        bad_loc = {"physicalLocation": {"region": {"snippet": {"text": "x"}}}}
        degraded_sarif = {"version": "2.1.0", "runs": [{"results": [bad_loc]}]}
        self.assertTrue(_has_forbidden_sarif_keys(degraded_sarif, forbidden))

    def test_req_005_qa_config_v3_and_qa_evidence_v1_trimodal_contracts(
        self,
    ) -> None:
        """REQ-005: .qa-11x.json v3 and .qa-evidence.json v1 contracts."""
        cfg_schema = _load_schema_strict("qa-11x-config.v3.schema.json")
        ev_schema = _load_schema_strict("qa-evidence.v1.schema.json")

        self.assertEqual(
            cfg_schema["properties"]["roadmapPolicy"]["enum"],
            ["living", "cumulative"],
        )
        remote_schema = cfg_schema["properties"]["remoteRunner"]
        self.assertFalse(remote_schema["additionalProperties"])
        self.assertEqual(
            remote_schema["properties"]["mode"]["enum"],
            ["off", "ssh", "auto"],
        )
        self.assertEqual(
            remote_schema["properties"]["syncMethod"]["enum"],
            ["tar", "rsync"],
        )
        self.assertEqual(
            remote_schema["properties"]["strictHostKeyChecking"]["enum"],
            ["yes", "accept-new"],
        )
        forbidden_remote_keys = (
            "password",
            "privateKey",
            "identityFile",
            "preCommand",
            "postCommand",
        )
        for forbidden_key in forbidden_remote_keys:
            self.assertNotIn(forbidden_key, remote_schema["properties"])

        nominal_cfg = {
            "schemaVersion": 3,
            "tier": "enterprise",
            "tierConfirmedByUser": True,
            "lang": "en",
            "stacks": ["python", "bash-scripts"],
            "governanceDocs": {"ROADMAP.md": "enabled", "SECURITY.md": "enabled"},
            "ruleZeroEphemeralDocker": True,
            "roadmapPolicy": "living",
        }
        self.assertTrue(_is_valid_config_v3(nominal_cfg, cfg_schema))
        self.assertTrue(_is_valid_evidence_v1({"version": 1, "stages": {}}, ev_schema))
        nominal_ev = {
            "version": 1,
            "stages": {
                "unit": {
                    "fingerprint": "d" * 64,
                    "recorded_at": "2026-12-14T00:00:00Z",
                }
            },
            "red_verified": {
                "unit": {
                    "fingerprint": "e" * 64,
                    "recorded_at": "2026-12-14T00:00:00Z",
                    "failed_count": 2,
                }
            },
        }
        self.assertTrue(_is_valid_evidence_v1(nominal_ev, ev_schema))

        bad_gov = {**nominal_cfg, "governanceDocs": {"ROADMAP.md": "present"}}
        self.assertFalse(_is_valid_config_v3(bad_gov, cfg_schema))
        bad_r0 = {**nominal_cfg, "ruleZeroEphemeralDocker": False}
        self.assertFalse(_is_valid_config_v3(bad_r0, cfg_schema))
        bad_red = {
            "version": 1,
            "stages": {},
            "red_verified": {
                "unit": {
                    "fingerprint": "e" * 64,
                    "recorded_at": "2026-12-14T00:00:00Z",
                    "failed_count": 0,
                }
            },
        }
        self.assertFalse(_is_valid_evidence_v1(bad_red, ev_schema))

    def test_req_006_bilingual_ecosystem_10_repos_and_local_sovereignty(
        self,
    ) -> None:
        """REQ-006: README/CHANGELOG EN+ES 10-repo sync & QA-GIT-GATE-01."""
        home_leak = "/" + "home/"
        users_leak = "/" + "Users/"
        for rel in ("README.md", "README.es.md"):
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("https://qa-11x.tecnoconsultores.net/", text)
            self.assertNotIn("github.com/sinfallas/qa-11x-", text)
            self.assertNotIn(home_leak, text)
            self.assertNotIn(users_leak, text)
            for repo_slug in ECOSYSTEM_TEN_REPOS:
                self.assertIn(repo_slug, text, f"Missing {repo_slug} in {rel}")

        for rel, marker in (
            ("CHANGELOG.md", "Milestone 43"),
            ("CHANGELOG.es.md", "Hito 43"),
        ):
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("## [Unreleased]", text)
            self.assertIn(marker, text)
            self.assertIn("QA-GIT-GATE-01", text)


if __name__ == "__main__":
    unittest.main()
