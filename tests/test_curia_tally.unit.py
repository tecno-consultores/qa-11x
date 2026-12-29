# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Pruebas unitarias trimodales para curia_tally.py y Skill #15 qa-11x-curia."""

from __future__ import annotations

import io
import json
import os
import runpy
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / ".agents" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import convergence_loop_ctl as loop_ctl  # noqa: E402
import curia_tally  # noqa: E402


def _write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def _run_curia(argv: list[str]) -> tuple[int, dict[str, Any]]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = curia_tally.main(argv)
    return rc, json.loads(buf.getvalue())


def _sample_request(
    *,
    topic_key: str = "arch.cache-strategy",
    category: str = "DESIGN_TRADEOFF",
    requires_human_only: bool = False,
    spec_action_type: str | None = None,
    non_delegable_reason: str | None = None,
    override_poc: str | None = None,
    options: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    opts = options or [
        {
            "id": "keydb-sidecar",
            "title": "Use KeyDB sidecar (Recommended)",
            "pros": ["Low latency [Recommended]"],
            "cons": ["Extra container"],
            "breaking": False,
        },
        {
            "id": "in-memory-lru",
            "title": "Use in-memory LRU cache",
            "pros": ["Zero infra"],
            "cons": ["Single process only"],
            "breaking": False,
        },
        {
            "id": "pg-unlogged",
            "title": "Use PostgreSQL UNLOGGED table",
            "pros": ["Reuse existing DB"],
            "cons": ["Higher write load"],
            "breaking": False,
        },
    ]
    payload: dict[str, Any] = {
        "topic_key": topic_key,
        "category": category,
        "round_number": 1,
        "summary": "Recommended: choose caching layer for rate-limiter.",
        "options": opts,
        "evidence": "src/cache.py:L12 shows 40% read contention.",
        "spec_refs": ["REQ-003"],
        "roadmap_refs": ["Milestone 51"],
        "affected_files": ["src/cache.py"],
        "requires_human_only": requires_human_only,
    }
    if spec_action_type is not None:
        payload["spec_action_type"] = spec_action_type
    if non_delegable_reason is not None:
        payload["non_delegable_reason"] = non_delegable_reason
    if override_poc is not None:
        payload["override_poc"] = override_poc
    return {"schema_version": "1.0", "kind": "request", "payload": payload}


def _ballot(
    seat_id: str,
    rank: list[str],
    *,
    confidence: float = 0.85,
    rationale: str = "Evidence-backed technical rationale.",
    veto: dict[str, str] | None = None,
) -> dict[str, Any]:
    return {
        "seat_id": seat_id,
        "rank_order": rank,
        "confidence": confidence,
        "evidence_refs": ["src/cache.py:L12", "REQ-003"],
        "strongest_counterargument": "Alternative reduces operational footprint.",
        "rationale": rationale,
        "blocking_objection": veto,
    }


class TestCuriaTallyEngine(unittest.TestCase):
    """Cobertura trimodal de REQ-001..REQ-008 para qa-11x-curia y curia_tally.py."""

    def test_req_001_skill_structure_budgets_and_executable_mode(self) -> None:
        """REQ-001 & REQ-007: SKILL.md <= 20KB, 6 roles en refs, modo +x y schema."""
        skill_md = REPO_ROOT / ".agents/skills/qa-11x-curia/SKILL.md"
        ref_seats = (
            REPO_ROOT
            / ".agents/skills/qa-11x-curia/references/panel-seats-and-rubric.md"
        )
        ref_docket = (
            REPO_ROOT
            / ".agents/skills/qa-11x-curia/references/docket-verdict-and-acta.md"
        )
        schema_path = REPO_ROOT / ".agents/schemas/curia-verdict.v1.schema.json"
        script_path = REPO_ROOT / ".agents/scripts/curia_tally.py"

        self.assertTrue(skill_md.is_file())
        self.assertLessEqual(skill_md.stat().st_size, 20_480)
        skill_text = skill_md.read_text(encoding="utf-8")
        self.assertIn("Automatic Loop Mode", skill_text)
        self.assertIn("Manual Advisory Mode", skill_text)
        self.assertIn("FALLBACK_ASK_USER", skill_text)
        self.assertIn("panel-seats-and-rubric.md", skill_text)
        self.assertIn("docket-verdict-and-acta.md", skill_text)

        seats_text = ref_seats.read_text(encoding="utf-8")
        for seat in (
            "spec-guardian",
            "security-skeptic",
            "pragmatic-maintainer",
            "real-world-qa",
            "domain-specialist",
            "curia-arbiter",
        ):
            self.assertIn(seat, seats_text)
        self.assertTrue(ref_docket.is_file())
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        self.assertEqual(
            schema["$schema"], "https://json-schema.org/draft/2020-12/schema"
        )
        self.assertTrue(bool(script_path.stat().st_mode & stat.S_IXUSR))

    def test_req_002_and_003_virgin_3seat_win_bias_strip_0600_and_fallback(
        self,
    ) -> None:
        """REQ-002 & REQ-003: Virgin 3-seat win, bias stripped, 0600, fallback < 3."""
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            req_file = _write_json(ws / "req.json", _sample_request())
            rc, prep = _run_curia(
                [
                    "prepare-docket",
                    "--workspace",
                    str(ws),
                    "--session-id",
                    "sess-virgin-3",
                    "--mode",
                    "manual",
                    "--panel-size",
                    "3",
                    "--input",
                    str(req_file),
                ]
            )
            self.assertEqual(rc, 0)
            docket = prep["docket"]
            self.assertEqual(docket["panel_size"], 3)
            self.assertEqual(len(docket["seats"]), 3)
            # Bias tags stripped and options anonymized as OPT-A/B/C
            first_dilemma = docket["dilemmas"][0]
            self.assertNotIn("Recommended", first_dilemma["summary"])
            self.assertEqual(
                [o["id"] for o in first_dilemma["options"]],
                ["OPT-A", "OPT-B", "OPT-C"],
            )
            self.assertNotIn("Recommended", first_dilemma["options"][0]["title"])
            docket_file = Path(prep["docket_path"])
            self.assertEqual(stat.S_IMODE(docket_file.stat().st_mode), 0o600)

            # 3-seat win with SEC-06 secret redaction in rationale -> acta.md
            secret_tok = "ghp_" + "a1b2c3d4e5f6g7h8i9j0k1l2"
            ballots_file = _write_json(
                ws / "ballots.json",
                {
                    "panel_size": 3,
                    "ballots": [
                        _ballot(
                            "spec-guardian",
                            ["OPT-A", "OPT-B"],
                            rationale=f"Bearer {secret_tok} favors OPT-A",
                        ),
                        _ballot("security-skeptic", ["OPT-A", "OPT-C"]),
                        _ballot("pragmatic-maintainer", ["OPT-B", "OPT-A"]),
                    ],
                },
            )
            rc_t, tally = _run_curia(
                [
                    "tally",
                    "--workspace",
                    str(ws),
                    "--session-id",
                    "sess-virgin-3",
                    "--ballots",
                    str(ballots_file),
                ]
            )
            self.assertEqual(rc_t, 0)
            verdict = tally["verdict"]
            self.assertEqual(verdict["status"], "DECIDED")
            self.assertEqual(verdict["chosen_option_id"], "OPT-A")
            self.assertEqual(verdict["chosen_source_option_id"], "keydb-sidecar")
            self.assertNotIn(secret_tok, verdict["rationale"])
            self.assertEqual(
                stat.S_IMODE(Path(tally["verdict_path"]).stat().st_mode), 0o600
            )

            rc_a, acta_res = _run_curia(
                [
                    "render-acta",
                    "--workspace",
                    str(ws),
                    "--session-id",
                    "sess-virgin-3",
                ]
            )
            self.assertEqual(rc_a, 0)
            acta_text = Path(acta_res["acta_path"]).read_text(encoding="utf-8")
            self.assertNotIn(secret_tok, acta_text)
            self.assertIn("Human Action Required", acta_text)
            self.assertIn("spec-guardian", acta_text)

            # Subagent incompatible -> FALLBACK_ASK_USER (never fake personas)
            rc_fb, fb = _run_curia(
                [
                    "tally",
                    "--workspace",
                    str(ws),
                    "--session-id",
                    "sess-virgin-3",
                    "--subagent-capable",
                    "false",
                    "--ballots",
                    str(ballots_file),
                ]
            )
            self.assertEqual(rc_fb, 0)
            self.assertEqual(fb["verdict"]["status"], "FALLBACK_ASK_USER")

            # Quorum loss (< 3 valid ballots; missing rank_order/evidence_refs excluded)
            bad_ballots = _write_json(
                ws / "bad_ballots.json",
                [
                    _ballot("spec-guardian", ["OPT-A"]),
                    {
                        "seat_id": "security-skeptic",
                        "rank_order": [],
                        "confidence": 0.9,
                    },
                    {
                        "seat_id": "pragmatic-maintainer",
                        "rank_order": ["OPT-A"],
                        "confidence": 0.9,
                        "evidence_refs": [],
                        "strongest_counterargument": "x",
                        "rationale": "y",
                    },
                    "not-a-dict",
                    _ballot("spec-guardian", ["OPT-A"]),  # duplicate seat ignored
                ],
            )
            rc_q, q_res = _run_curia(
                [
                    "tally",
                    "--workspace",
                    str(ws),
                    "--session-id",
                    "sess-virgin-3",
                    "--ballots",
                    str(bad_ballots),
                ]
            )
            self.assertEqual(rc_q, 0)
            self.assertEqual(q_res["verdict"]["status"], "FALLBACK_ASK_USER")
            self.assertEqual(q_res["verdict"]["valid_ballots_count"], 1)
            self.assertEqual(q_res["verdict"]["excluded_ballots_count"], 4)

    def test_req_004_irv_221_zero_extra_agents_and_tie_breaker_anonymized(self) -> None:
        """REQ-004: IRV resuelve 2-2-1 sin arbitro; empate 1-1-1 dispara rc=10."""
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            # 1. 5-seat panel with 2-2-1 split resolved in Round 2 (0 extra agents)
            docket_in = _write_json(
                ws / "batch.json",
                {
                    "mode": "loop",
                    "panel_size": 5,
                    "dilemmas": [
                        _sample_request()["payload"],
                        {
                            **_sample_request(topic_key="arch.queue-choice")["payload"],
                            "dilemma_id": "D-02",
                        },
                    ],
                },
            )
            rc, prep = _run_curia(
                [
                    "prepare-docket",
                    "--workspace",
                    str(ws),
                    "--session-id",
                    "sess-irv-5",
                    "--input",
                    str(docket_in),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(len(prep["docket"]["dilemmas"]), 2)
            self.assertEqual(len(prep["docket"]["seats"]), 5)

            ballots_221 = _write_json(
                ws / "ballots_221.json",
                [
                    _ballot("spec-guardian", ["OPT-A", "OPT-B", "OPT-C"]),
                    _ballot("security-skeptic", ["OPT-A", "OPT-C", "OPT-B"]),
                    _ballot("pragmatic-maintainer", ["OPT-B", "OPT-C", "OPT-A"]),
                    _ballot("real-world-qa", ["OPT-B", "OPT-A", "OPT-C"]),
                    _ballot("domain-specialist", ["OPT-C", "OPT-A", "OPT-B"]),
                ],
            )
            rc_irv, irv = _run_curia(
                [
                    "tally",
                    "--workspace",
                    str(ws),
                    "--session-id",
                    "sess-irv-5",
                    "--dilemma-id",
                    "D-02",
                    "--ballots",
                    str(ballots_221),
                ]
            )
            self.assertEqual(rc_irv, 0)
            self.assertEqual(irv["verdict"]["status"], "DECIDED")
            self.assertEqual(irv["verdict"]["chosen_option_id"], "OPT-A")
            self.assertEqual(len(irv["verdict"]["irv_rounds"]), 2)
            self.assertEqual(irv["verdict"]["irv_rounds"][0]["eliminated"], ["OPT-C"])
            self.assertEqual(irv["verdict"]["arbiter_count"], 0)

            # 2. Genuine 1-1-1 tie on 3-seat panel -> rc=10 with anonymized briefs
            req3 = _write_json(ws / "req3.json", _sample_request()["payload"])
            self.assertEqual(
                _run_curia(
                    [
                        "prepare-docket",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        "sess-tie",
                        "--panel-size",
                        "3",
                        "--input",
                        str(req3),
                    ]
                )[0],
                0,
            )
            ballots_tie = _write_json(
                ws / "tie.json",
                [
                    _ballot(
                        "spec-guardian",
                        ["OPT-A"],
                        rationale="As spec-guardian I prefer OPT-A.",
                    ),
                    _ballot(
                        "security-skeptic",
                        ["OPT-B"],
                        rationale="security-skeptic prefers OPT-B.",
                    ),
                    _ballot(
                        "pragmatic-maintainer",
                        ["OPT-C"],
                        rationale="pragmatic-maintainer prefers OPT-C.",
                    ),
                ],
            )
            rc_tie, tie_res = _run_curia(
                [
                    "tally",
                    "--workspace",
                    str(ws),
                    "--session-id",
                    "sess-tie",
                    "--ballots",
                    str(ballots_tie),
                ]
            )
            self.assertEqual(rc_tie, 10)
            self.assertEqual(tie_res["verdict"]["status"], "TIE_BREAKER_REQUIRED")
            self.assertEqual(
                tie_res["verdict"]["tied_finalists"], ["OPT-A", "OPT-B", "OPT-C"]
            )
            briefs_raw = json.dumps(tie_res["verdict"]["anonymized_briefs"])
            for seat in ("spec-guardian", "security-skeptic", "pragmatic-maintainer"):
                self.assertNotIn(seat, briefs_raw)

            # Export ledger fails while tie is unresolved (rc=2)
            rc_exp_fail, _ = _run_curia(
                ["export-ledger", "--workspace", str(ws), "--session-id", "sess-tie"]
            )
            self.assertEqual(rc_exp_fail, 2)

            # Invalid arbiter choice outside tied finalists -> rc=2
            bad_arb = _write_json(
                ws / "bad_arb.json",
                {
                    "seat_id": "curia-arbiter",
                    "chosen_option_id": "OPT-Z",
                    "confidence": 0.9,
                    "evidence_refs": ["REQ-004"],
                    "rationale": "Out of set",
                },
            )
            self.assertEqual(
                _run_curia(
                    [
                        "record-arbiter",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        "sess-tie",
                        "--arbiter-ballot",
                        str(bad_arb),
                    ]
                )[0],
                2,
            )

            # Valid single curia-arbiter breaks tie -> DECIDED (arbiter_count=1)
            ok_arb = _write_json(
                ws / "ok_arb.json",
                {
                    "seat_id": "curia-arbiter",
                    "chosen_option_id": "OPT-B",
                    "confidence": 0.88,
                    "evidence_refs": ["src/cache.py:L12"],
                    "rationale": (
                        "OPT-B avoids container overhead with zero contract break."
                    ),
                },
            )
            rc_arb, arb_res = _run_curia(
                [
                    "record-arbiter",
                    "--workspace",
                    str(ws),
                    "--session-id",
                    "sess-tie",
                    "--arbiter-ballot",
                    str(ok_arb),
                ]
            )
            self.assertEqual(rc_arb, 0)
            self.assertEqual(arb_res["verdict"]["status"], "DECIDED")
            self.assertEqual(arb_res["verdict"]["chosen_option_id"], "OPT-B")
            self.assertEqual(arb_res["verdict"]["arbiter_count"], 1)

            # Render acta includes arbiter section
            rc_acta, acta_out = _run_curia(
                ["render-acta", "--workspace", str(ws), "--session-id", "sess-tie"]
            )
            self.assertEqual(rc_acta, 0)
            self.assertIn(
                "curia-arbiter", Path(acta_out["acta_path"]).read_text("utf-8")
            )

            # Second arbiter attempt (arbiter_count > 1) -> rc=2
            self.assertEqual(
                _run_curia(
                    [
                        "record-arbiter",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        "sess-tie",
                        "--arbiter-ballot",
                        str(ok_arb),
                    ]
                )[0],
                2,
            )

            # Arbiter choosing ESCALATE_TO_HUMAN -> status ESCALATE_TO_HUMAN (rc=0)
            self.assertEqual(
                _run_curia(
                    [
                        "prepare-docket",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        "sess-tie-esc",
                        "--panel-size",
                        "3",
                        "--input",
                        str(req3),
                    ]
                )[0],
                0,
            )
            self.assertEqual(
                _run_curia(
                    [
                        "tally",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        "sess-tie-esc",
                        "--ballots",
                        str(ballots_tie),
                    ]
                )[0],
                10,
            )
            esc_arb = _write_json(
                ws / "esc_arb.json",
                {
                    "seat_id": "curia-arbiter",
                    "chosen_option_id": "ESCALATE_TO_HUMAN",
                    "confidence": 0.9,
                    "evidence_refs": ["src/cache.py:L12"],
                    "rationale": "Genuine deadlock requires product owner input.",
                },
            )
            rc_ae, ae = _run_curia(
                [
                    "record-arbiter",
                    "--workspace",
                    str(ws),
                    "--session-id",
                    "sess-tie-esc",
                    "--arbiter-ballot",
                    str(esc_arb),
                ]
            )
            self.assertEqual(rc_ae, 0)
            self.assertEqual(ae["verdict"]["status"], "ESCALATE_TO_HUMAN")

    def test_req_005_fail_closed_veto_confidence_boundaries_and_draft_only(
        self,
    ) -> None:
        """REQ-005: vetos, <0.60, >=2 escalaciones, DRAFT-only y bloqueo de evasion."""
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            # 1. Evidence-backed security veto overrides 2-1 -> ESCALATE_TO_HUMAN
            req = _write_json(ws / "r1.json", _sample_request())
            _run_curia(
                [
                    "prepare-docket",
                    "--workspace",
                    str(ws),
                    "--session-id",
                    "s-veto",
                    "--input",
                    str(req),
                ]
            )
            veto_ballots = _write_json(
                ws / "b_veto.json",
                [
                    _ballot("spec-guardian", ["OPT-A", "OPT-B"]),
                    _ballot("pragmatic-maintainer", ["OPT-A", "OPT-B"]),
                    _ballot(
                        "security-skeptic",
                        ["OPT-B", "OPT-A"],
                        veto={
                            "type": "SECURITY_STIG_CVE",
                            "evidence_ref": "src/auth.py:L20",
                            "mechanism": "Bypasses tenant RLS isolation.",
                        },
                    ),
                ],
            )
            rc, res = _run_curia(
                [
                    "tally",
                    "--workspace",
                    str(ws),
                    "--session-id",
                    "s-veto",
                    "--ballots",
                    str(veto_ballots),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(res["verdict"]["status"], "ESCALATE_TO_HUMAN")
            self.assertTrue(
                any(
                    "EVIDENCE_BACKED_VETO" in r
                    for r in res["verdict"]["escalation_reasons"]
                )
            )

            # 2. >= 2 ESCALATE_TO_HUMAN votes -> ESCALATE_TO_HUMAN
            esc_ballots = _write_json(
                ws / "b_esc.json",
                [
                    _ballot("spec-guardian", ["ESCALATE_TO_HUMAN", "OPT-A"]),
                    _ballot("security-skeptic", ["ESCALATE_TO_HUMAN", "OPT-B"]),
                    _ballot("pragmatic-maintainer", ["OPT-A"]),
                ],
            )
            _, res_esc = _run_curia(
                [
                    "tally",
                    "--workspace",
                    str(ws),
                    "--session-id",
                    "s-veto",
                    "--ballots",
                    str(esc_ballots),
                ]
            )
            self.assertEqual(res_esc["verdict"]["status"], "ESCALATE_TO_HUMAN")
            self.assertTrue(
                any(
                    "ESCALATION_VOTE_THRESHOLD" in r
                    for r in res_esc["verdict"]["escalation_reasons"]
                )
            )

            # 3. Mean coalition confidence < 0.60 -> ESCALATE_TO_HUMAN
            low_conf = _write_json(
                ws / "b_low.json",
                [
                    _ballot("spec-guardian", ["OPT-A"], confidence=0.50),
                    _ballot("security-skeptic", ["OPT-A"], confidence=0.55),
                    _ballot("pragmatic-maintainer", ["OPT-B"], confidence=0.90),
                ],
            )
            _, res_low = _run_curia(
                [
                    "tally",
                    "--workspace",
                    str(ws),
                    "--session-id",
                    "s-veto",
                    "--ballots",
                    str(low_conf),
                ]
            )
            self.assertEqual(res_low["verdict"]["status"], "ESCALATE_TO_HUMAN")
            self.assertTrue(
                any(
                    "LOW_COALITION_CONFIDENCE" in r
                    for r in res_low["verdict"]["escalation_reasons"]
                )
            )

            # 4. DELTA_SPEC / PHASE0_RATIFICATION / PROMOTE_DRAFT -> DRAFT-only
            for slug, cat, sact, ndr in (
                ("s-delta", "DELTA_SPEC", "DELTA_SPEC", None),
                ("s-phase0", "PHASE0_RATIFICATION", "PHASE0_RATIFICATION", None),
                ("s-promote", "AMBIGUITY", "PROMOTE_DRAFT_TO_APPROVED", None),
                ("s-sec", "SECURITY_CRITICAL_WAIVER", None, "QA-GIT-GATE-01"),
            ):
                rf = _write_json(
                    ws / f"{slug}.json",
                    _sample_request(
                        topic_key=f"spec.{slug}",
                        category=cat,
                        spec_action_type=sact,
                        non_delegable_reason=ndr,
                    ),
                )
                _run_curia(
                    [
                        "prepare-docket",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        slug,
                        "--input",
                        str(rf),
                    ]
                )
                ok_b = _write_json(
                    ws / f"b_{slug}.json",
                    [
                        _ballot("spec-guardian", ["OPT-A"]),
                        _ballot("security-skeptic", ["OPT-A"]),
                        _ballot("pragmatic-maintainer", ["OPT-A"]),
                    ],
                )
                rc_s, v_s = _run_curia(
                    [
                        "tally",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        slug,
                        "--ballots",
                        str(ok_b),
                    ]
                )
                self.assertEqual(rc_s, 0)
                self.assertEqual(v_s["verdict"]["status"], "ESCALATE_TO_HUMAN")
                _, exp = _run_curia(
                    ["export-ledger", "--workspace", str(ws), "--session-id", slug]
                )
                self.assertEqual(
                    exp["envelope"]["payload"]["resolver"], "deferred_human"
                )
                self.assertEqual(exp["envelope"]["payload"]["status"], "DEFERRED_HUMAN")
                self.assertIsNone(exp["envelope"]["payload"]["chosen_option_id"])

            # 5. Policy-bypass attempt (override_veto / promote_draft) -> rc=2
            bypass = _write_json(
                ws / "bypass.json",
                {**_sample_request()["payload"], "promote_draft_to_approved": True},
            )
            self.assertEqual(
                _run_curia(
                    [
                        "prepare-docket",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        "s-bypass",
                        "--input",
                        str(bypass),
                    ]
                )[0],
                2,
            )

    def test_req_006_and_008_ledger_roundtrip_into_convergence_loop_and_locked_rc42(
        self,
    ) -> None:
        """REQ-006 & REQ-008: round-trip export-ledger -> loop --decision-file."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            subprocess.run(
                ["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True
            )
            subprocess.run(
                ["git", "config", "user.email", "qa@example.com"], cwd=repo, check=True
            )
            subprocess.run(
                ["git", "config", "user.name", "QA Bot"], cwd=repo, check=True
            )
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(
                ["git", "commit", "-m", "init"],
                cwd=repo,
                check=True,
                capture_output=True,
            )

            # Initialize convergence loop state
            self.assertEqual(
                loop_ctl.main(["init", "--workspace", str(repo), "--run-id", "r1"]),
                0,
            )
            state_path = repo / ".agents/.cache/convergence_state.json"

            # Curia decides DESIGN_TRADEOFF -> exports verdict -> loop ingests it
            req_f = _write_json(repo / "req.json", _sample_request())
            self.assertEqual(
                _run_curia(
                    [
                        "prepare-docket",
                        "--workspace",
                        str(repo),
                        "--session-id",
                        "loop-d1",
                        "--ledger",
                        str(state_path),
                        "--input",
                        str(req_f),
                    ]
                )[0],
                0,
            )
            b_f = _write_json(
                repo / "ballots.json",
                [
                    _ballot("spec-guardian", ["OPT-A", "OPT-B"]),
                    _ballot("security-skeptic", ["OPT-A", "OPT-B"]),
                    _ballot("pragmatic-maintainer", ["OPT-A", "OPT-B"]),
                ],
            )
            self.assertEqual(
                _run_curia(
                    [
                        "tally",
                        "--workspace",
                        str(repo),
                        "--session-id",
                        "loop-d1",
                        "--ledger",
                        str(state_path),
                        "--ballots",
                        str(b_f),
                    ]
                )[0],
                0,
            )
            rc_exp, exp = _run_curia(
                [
                    "export-ledger",
                    "--workspace",
                    str(repo),
                    "--session-id",
                    "loop-d1",
                    "--output",
                    ".agents/.cache/curia/loop-d1/out.json",
                ]
            )
            self.assertEqual(rc_exp, 0)
            envelope = exp["envelope"]
            self.assertEqual(envelope["schema_version"], "1.0")
            self.assertEqual(envelope["kind"], "verdict")
            self.assertEqual(envelope["payload"]["resolver"], "curia")
            self.assertEqual(envelope["payload"]["status"], "LOCKED")
            self.assertEqual(envelope["payload"]["chosen_option_id"], "keydb-sidecar")

            # Real CLI round-trip into convergence_loop_ctl --decision-file
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "convergence_loop_ctl.py"),
                    "record-decision",
                    "--workspace",
                    str(repo),
                    "--decision-file",
                    exp["ledger_path"],
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            recorded = json.loads(proc.stdout)
            self.assertTrue(recorded["ok"])
            self.assertEqual(recorded["decision"]["status"], "LOCKED")

            # Reopening LOCKED topic without override_poc -> rc=42 conflict
            rc_lock, lock_err = _run_curia(
                [
                    "prepare-docket",
                    "--workspace",
                    str(repo),
                    "--session-id",
                    "loop-reopen",
                    "--ledger",
                    str(state_path),
                    "--input",
                    str(req_f),
                ]
            )
            self.assertEqual(rc_lock, 42)
            self.assertEqual(lock_err["error"], "LOCKED_DECISION_CONFLICT")

            # Reopening LOCKED topic WITH reproducible override_poc -> allowed (rc=0)
            req_poc = _write_json(
                repo / "req_poc.json",
                _sample_request(
                    override_poc="pytest tests/cache.py FAILED with OOM PoC"
                ),
            )
            rc_poc, _ = _run_curia(
                [
                    "prepare-docket",
                    "--workspace",
                    str(repo),
                    "--session-id",
                    "loop-reopen-poc",
                    "--ledger",
                    str(state_path),
                    "--input",
                    str(req_poc),
                ]
            )
            self.assertEqual(rc_poc, 0)

    def test_req_008_degraded_inputs_even_panel_dups_symlinks_traversal_and_edge_cases(
        self,
    ) -> None:
        """REQ-008: panel par, claves duplicadas, symlinks/traversal y bordes."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "ws"
            ws.mkdir()
            outside = root / "outside.json"
            outside.write_text("{}", encoding="utf-8")

            req = _write_json(ws / "req.json", _sample_request())
            # Even panel sizes 2 and 4 -> rc=2
            for bad_size in ("2", "4"):
                rc, err = _run_curia(
                    [
                        "prepare-docket",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        "bad-panel",
                        "--panel-size",
                        bad_size,
                        "--input",
                        str(req),
                    ]
                )
                self.assertEqual(rc, 2)
                self.assertEqual(err["error"], "INVALID_PANEL_SIZE")

            # Duplicate JSON keys -> rc=2
            dup = ws / "dup.json"
            dup.write_text('{"topic_key":"a.b","topic_key":"a.b"}', encoding="utf-8")
            self.assertEqual(
                _run_curia(
                    [
                        "prepare-docket",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        "dup-k",
                        "--input",
                        str(dup),
                    ]
                )[0],
                2,
            )

            # Path traversal and symlink rejected (SEC-PATH-01 -> rc=2)
            sym = ws / "sym.json"
            os.symlink(outside, sym)
            for bad_path in ("../outside.json", str(sym), str(ws / "missing.json")):
                self.assertEqual(
                    _run_curia(
                        [
                            "prepare-docket",
                            "--workspace",
                            str(ws),
                            "--session-id",
                            "sec-path",
                            "--input",
                            bad_path,
                        ]
                    )[0],
                    2,
                )

            # Invalid workspace, mode, bool, id, spec_action, options, ledger, arbiter
            self.assertEqual(
                _run_curia(
                    [
                        "prepare-docket",
                        "--workspace",
                        str(root / "nope"),
                        "--session-id",
                        "s1",
                        "--input",
                        "req.json",
                    ]
                )[0],
                2,
            )
            self.assertEqual(
                _run_curia(
                    [
                        "prepare-docket",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        "s1",
                        "--mode",
                        "invalid",
                        "--input",
                        str(req),
                    ]
                )[0],
                2,
            )
            self.assertEqual(
                _run_curia(
                    [
                        "prepare-docket",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        "s1",
                        "--subagent-capable",
                        "maybe",
                        "--input",
                        str(req),
                    ]
                )[0],
                2,
            )
            self.assertEqual(
                _run_curia(
                    [
                        "prepare-docket",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        "bad/id",
                        "--input",
                        str(req),
                    ]
                )[0],
                2,
            )

            # Bad inputs to normalize_option / dilemma / ledger / ballots / arbiter
            self._assert_bad_docket_payloads(ws)

            bad_ledger = _write_json(ws / "bad_ledger.json", {"decisions": "not-list"})
            self.assertEqual(
                _run_curia(
                    [
                        "prepare-docket",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        "bad-led",
                        "--ledger",
                        str(bad_ledger),
                        "--input",
                        str(req),
                    ]
                )[0],
                2,
            )

            # Valid docket -> panel mismatch, bad ballots, arbiter not required
            self.assertEqual(
                _run_curia(
                    [
                        "prepare-docket",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        "edge-ok",
                        "--input",
                        str(req),
                    ]
                )[0],
                0,
            )
            self.assertEqual(
                _run_curia(
                    [
                        "tally",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        "edge-ok",
                        "--dilemma-id",
                        "NOPE",
                        "--ballots",
                        str(_write_json(ws / "b0.json", [])),
                    ]
                )[0],
                2,
            )
            for bad_b in (
                "not-list-or-dict",
                {"panel_size": 5, "ballots": []},
                {"panel_size": 3, "ballots": "bad"},
            ):
                self.assertEqual(
                    _run_curia(
                        [
                            "tally",
                            "--workspace",
                            str(ws),
                            "--session-id",
                            "edge-ok",
                            "--ballots",
                            str(_write_json(ws / "bb.json", bad_b)),
                        ]
                    )[0],
                    2,
                )

            # Tally to DECIDED, then record-arbiter fails ARBITER_NOT_REQUIRED
            ok_b = _write_json(
                ws / "ok_b.json",
                [
                    _ballot("spec-guardian", ["OPT-A"]),
                    _ballot("security-skeptic", ["OPT-A"]),
                    _ballot("pragmatic-maintainer", ["OPT-B"]),
                ],
            )
            self.assertEqual(
                _run_curia(
                    [
                        "tally",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        "edge-ok",
                        "--ballots",
                        str(ok_b),
                    ]
                )[0],
                0,
            )
            self.assertEqual(
                _run_curia(
                    [
                        "record-arbiter",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        "edge-ok",
                        "--arbiter-ballot",
                        str(ok_b),
                    ]
                )[0],
                2,
            )

            # Invalid arbiter shapes (non-dict, wrong seat, bad rationale) on tie
            self.assertEqual(
                _run_curia(
                    [
                        "prepare-docket",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        "arb-err",
                        "--input",
                        str(req),
                    ]
                )[0],
                0,
            )
            tie_b = _write_json(
                ws / "tie_b.json",
                [
                    _ballot("spec-guardian", ["OPT-A"]),
                    _ballot("security-skeptic", ["OPT-B"]),
                    _ballot("pragmatic-maintainer", ["OPT-C"]),
                ],
            )
            self.assertEqual(
                _run_curia(
                    [
                        "tally",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        "arb-err",
                        "--ballots",
                        str(tie_b),
                    ]
                )[0],
                10,
            )
            bad_arbiters: tuple[Any, ...] = (
                [],
                {"seat_id": "wrong", "chosen_option_id": "OPT-A"},
                {
                    "seat_id": "curia-arbiter",
                    "chosen_option_id": "OPT-A",
                    "confidence": 1.5,
                    "evidence_refs": [],
                    "rationale": "",
                },
            )
            for bad_a in bad_arbiters:
                self.assertEqual(
                    _run_curia(
                        [
                            "record-arbiter",
                            "--workspace",
                            str(ws),
                            "--session-id",
                            "arb-err",
                            "--arbiter-ballot",
                            str(_write_json(ws / "ba.json", bad_a)),
                        ]
                    )[0],
                    2,
                )

            # Direct unit checks for small defensive helpers
            self.assertEqual(curia_tally._clean_str_list("not-list"), [])
            self.assertIsNone(curia_tally._validate_confidence(True))
            self.assertIsNone(curia_tally._normalize_veto({"type": "UNKNOWN"}))
            self.assertEqual(
                curia_tally._validate_rank_order("not-list", {"OPT-A"}), []
            )
            self.assertIsNone(curia_tally._option_source_id({"options": []}, None))
            self.assertIsNone(curia_tally._option_source_id({"options": []}, "OPT-Z"))
            self.assertEqual(
                curia_tally._option_title({"options": []}, "OPT-Z"),
                "No option selected",
            )
            self.assertEqual(
                curia_tally._render_irv_lines([]),
                ["- _IRV not executed (early escalation or fallback)._"],
            )
            self.assertEqual(curia_tally._render_ballot_lines([]), [])
            self.assertEqual(curia_tally._run_irv([], []), (None, [], [], []))
            self.assertTrue(curia_tally._parse_bool_flag("true", False))
            with self.assertRaises(curia_tally.CuriaInputError):
                curia_tally._resolve_contained_path(ws, "a\0b")
            self._assert_main_entrypoint(ws, req)

    def _assert_main_entrypoint(self, ws: Path, req: Path) -> None:
        script_path = SCRIPTS_DIR / "curia_tally.py"
        filtered_path = [p for p in sys.path if p != str(SCRIPTS_DIR)]
        buf = io.StringIO()
        with (
            patch.object(sys, "path", filtered_path),
            patch.object(
                sys,
                "argv",
                [
                    str(script_path),
                    "prepare-docket",
                    "--workspace",
                    str(ws),
                    "--session-id",
                    "runpy-main",
                    "--input",
                    str(req),
                ],
            ),
            redirect_stdout(buf),
            self.assertRaises(SystemExit) as main_exit,
        ):
            runpy.run_path(str(script_path), run_name="__main__")
        self.assertEqual(main_exit.exception.code, 0)
        self.assertTrue(json.loads(buf.getvalue())["ok"])

    def _assert_bad_docket_payloads(self, ws: Path) -> None:
        bad_payloads: tuple[Any, ...] = (
            [],
            {"foo": "bar"},
            {"dilemmas": ["not-dict"]},
            {**_sample_request()["payload"], "topic_key": "BAD KEY"},
            {**_sample_request()["payload"], "summary": ""},
            {
                **_sample_request()["payload"],
                "options": [{"id": "a", "title": "only1"}],
            },
            {**_sample_request()["payload"], "options": ["bad", "opt"]},
            {
                **_sample_request()["payload"],
                "options": [
                    {"id": "bad id!", "title": "x"},
                    {"id": "b", "title": "y"},
                ],
            },
            {
                **_sample_request()["payload"],
                "options": [{"id": "a", "title": ""}, {"id": "b", "title": "y"}],
            },
            {**_sample_request()["payload"], "evidence": ""},
            {**_sample_request()["payload"], "spec_action_type": "BOGUS"},
            {**_sample_request()["payload"], "requires_human_only": "false"},
        )
        for bad_payload in bad_payloads:
            bf = _write_json(ws / "bad_in.json", bad_payload)
            self.assertEqual(
                _run_curia(
                    [
                        "prepare-docket",
                        "--workspace",
                        str(ws),
                        "--session-id",
                        "bad-in",
                        "--input",
                        str(bf),
                    ]
                )[0],
                2,
            )


if __name__ == "__main__":
    unittest.main()
