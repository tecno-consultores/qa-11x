# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Pruebas unitarias trimodales para .agents/scripts/convergence_loop_ctl.py.

Cubre REQ-004, REQ-005 y REQ-007 (SPEC-QA-11X-CONVERGENCE-LOOP).
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import runpy
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / ".agents" / "scripts" / "convergence_loop_ctl.py"
STATE_SCHEMA_PATH = (
    REPO_ROOT / ".agents" / "schemas" / "convergence-state.v1.schema.json"
)
CURIA_SCHEMA_PATH = REPO_ROOT / ".agents" / "schemas" / "curia-decision.v1.schema.json"


def _load_ctl() -> Any:
    spec = importlib.util.spec_from_file_location("convergence_loop_ctl", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_git_repo(root: Path) -> None:
    _git(root, "init", "-q", "-b", "main")
    _git(root, "config", "user.email", "qa@example.com")
    _git(root, "config", "user.name", "QA 11X")
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "src" / "crypto.py").write_text(
        '# cipher module\nALGO = "AES-256-GCM"\n'
        "def encrypt(data: bytes) -> bytes:\n    return data\n",
        encoding="utf-8",
    )
    (root / "CHANGELOG.md").write_text(
        "# Changelog\n\n## [Unreleased]\n", encoding="utf-8"
    )
    (root / "manifest.json").write_text('{"version": "1.0.0"}\n', encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "chore: initial baseline")


def _commit_file(repo: Path, rel_path: str, content: str, msg: str) -> str:
    target = repo / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    _git(repo, "add", rel_path)
    _git(repo, "commit", "-q", "-m", msg)
    return _git(repo, "rev-parse", "HEAD")


def _run_cli(ctl: Any, argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = int(ctl.main(argv))
    return rc, out.getvalue(), err.getvalue()


class TestConvergenceLoopCtl(unittest.TestCase):
    """Suite trimodal para convergence_loop_ctl.py (REQ-004, REQ-005, REQ-007)."""

    ctl: Any

    @classmethod
    def setUpClass(cls) -> None:
        cls.ctl = _load_ctl()

    def test_schemas_and_script_permissions(self) -> None:  # REQ-004 REQ-005
        state_schema = json.loads(STATE_SCHEMA_PATH.read_text(encoding="utf-8"))
        curia_schema = json.loads(CURIA_SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertEqual(state_schema["properties"]["schema_version"]["const"], "1.0")
        self.assertIn("initial_tree_sha", state_schema["required"])
        self.assertIn("baseline_file_blobs", state_schema["required"])
        self.assertIn("DecisionRequest", curia_schema["$defs"])
        self.assertIn("DecisionVerdict", curia_schema["$defs"])
        self.assertTrue(os.access(SCRIPT_PATH, os.X_OK))

    def test_virgin_dirty_tree_rejected_unless_audit_only(
        self,
    ) -> None:  # REQ-001 REQ-004 REQ-007
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "src" / "crypto.py").write_text("# dirty\n", encoding="utf-8")

            rc, out, _ = _run_cli(
                self.ctl,
                ["init", "--workspace", str(repo), "--run-id", "run-dirty", "--json"],
            )
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(out)["error"], "DIRTY_WORKING_TREE")

            rc_ro, out_ro, _ = _run_cli(
                self.ctl,
                [
                    "init",
                    "--workspace",
                    str(repo),
                    "--run-id",
                    "run-ro",
                    "--audit-only",
                    "--json",
                ],
            )
            self.assertEqual(rc_ro, 0)
            self.assertTrue(json.loads(out_ro)["state"]["audit_only"])
            state_file = repo / ".agents" / ".cache" / "convergence_state.json"
            self.assertEqual(stat.S_IMODE(state_file.stat().st_mode), 0o600)

            # Audit-only list input + decide -> AUDIT_ONLY_COMPLETE
            list_f = repo / "audit_list.json"
            list_f.write_text(
                json.dumps(
                    [
                        {
                            "axis": "omission",
                            "severity": "HIGH",
                            "status": "OPEN",
                            "file": "./src/crypto.py",
                            "summary": "Missing nonce rotation",
                            "evidence": "Read-only scan",
                        }
                    ]
                ),
                encoding="utf-8",
            )
            rc_r, out_r, _ = _run_cli(
                self.ctl,
                [
                    "record-round",
                    "--workspace",
                    str(repo),
                    "--findings-file",
                    str(list_f),
                    "--json",
                ],
            )
            self.assertEqual(rc_r, 0)
            self.assertEqual(json.loads(out_r)["status"], "AUDIT_ONLY")
            rc_d, out_d, _ = _run_cli(
                self.ctl, ["decide", "--workspace", str(repo), "--json"]
            )
            self.assertEqual(rc_d, 0)
            self.assertEqual(json.loads(out_d)["decision"], "AUDIT_ONLY_COMPLETE")

    def test_init_invalid_args_non_git_and_path_guards(self) -> None:  # REQ-004 REQ-007
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            repo.mkdir()
            self.assertEqual(
                _run_cli(
                    self.ctl, ["init", "--workspace", str(repo), "--max-rounds", "99"]
                )[0],
                2,
            )
            self.assertEqual(
                _run_cli(
                    self.ctl, ["init", "--workspace", str(repo), "--run-id", "../bad"]
                )[0],
                2,
            )
            self.assertEqual(
                _run_cli(self.ctl, ["init", "--workspace", str(base / "missing")])[0], 2
            )
            sym_ws = base / "sym_ws"
            os.symlink(repo, sym_ws)
            self.assertEqual(
                _run_cli(self.ctl, ["init", "--workspace", str(sym_ws)])[0], 2
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "init",
                        "--workspace",
                        str(repo),
                        "--state-path",
                        str(base / "outside.json"),
                    ],
                )[0],
                2,
            )
            self.assertEqual(
                _run_cli(self.ctl, ["status", "--workspace", str(repo)])[0], 2
            )

            rc_ok, out_ok, _ = _run_cli(
                self.ctl,
                ["init", "--workspace", str(repo), "--run-id", "nogit-1", "--json"],
            )
            self.assertEqual(rc_ok, 0)
            data = json.loads(out_ok)
            self.assertEqual(data["state"]["base_branch"], "nogit")
            self.assertEqual(data["state"]["work_branch"], "qa-11x/converge-nogit-1")

            # decide before any rounds returns CONTINUE / CRITICAL_HIGH
            rc_d, out_d, _ = _run_cli(
                self.ctl, ["decide", "--workspace", str(repo), "--json"]
            )
            self.assertEqual(rc_d, 0)
            self.assertEqual(json.loads(out_d)["next_wave"], "CRITICAL_HIGH")

            # status nominal
            rc_st, out_st, _ = _run_cli(
                self.ctl, ["status", "--workspace", str(repo), "--json"]
            )
            self.assertEqual(rc_st, 0)
            self.assertEqual(json.loads(out_st)["run_id"], "nogit-1")

    def test_baseline_and_severity_wave_convergence_to_converged(
        self,
    ) -> None:  # REQ-002 REQ-004 REQ-007
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "init",
                        "--workspace",
                        str(repo),
                        "--run-id",
                        "wave-run",
                        "--max-rounds",
                        "5",
                    ],
                )[0],
                0,
            )

            # record-baseline via flags + SEC-06 redaction
            fake_gh_token = "ghp" + "_" + "1234567890abcdef123456"
            rc_b, out_b, _ = _run_cli(
                self.ctl,
                [
                    "record-baseline",
                    "--workspace",
                    str(repo),
                    "--changelog-scope",
                    f"Unreleased + last 3 (token={fake_gh_token})",
                    "--roadmap-status",
                    "EMPTY_LIVING",
                    "--active-spec",
                    "docs/specs/features/core.spec.md",
                    "--draft-pending-spec",
                    "docs/specs/features/future.spec.md",
                    "--out-of-scope-guard",
                    "No new MCP tools beyond 20",
                    "--json",
                ],
            )
            self.assertEqual(rc_b, 0)
            b_data = json.loads(out_b)["baseline_intent"]
            self.assertNotIn(fake_gh_token, b_data["changelog_scope"])
            self.assertIn("[REDACTED]", b_data["changelog_scope"])

            # record-baseline via JSON file + invalid baseline tests
            bfile = repo / "baseline.json"
            bfile.write_text(
                json.dumps(
                    {
                        "changelog_scope": "Last 2 releases",
                        "roadmap_status": "ALIGNED",
                        "active_specs": ["docs/specs/features/a.spec.md"],
                        "draft_pending_specs": [],
                        "out_of_scope_guards": ["No auto push"],
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-baseline",
                        "--workspace",
                        str(repo),
                        "--input",
                        "baseline.json",
                    ],
                )[0],
                0,
            )
            bad_b = repo / "bad_b.json"
            bad_b.write_text("[]", encoding="utf-8")
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-baseline",
                        "--workspace",
                        str(repo),
                        "--input",
                        str(bad_b),
                    ],
                )[0],
                2,
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-baseline",
                        "--workspace",
                        str(repo),
                        "--roadmap-status",
                        "INVALID",
                    ],
                )[0],
                2,
            )

            # Wave 1: CRITICAL_HIGH fixed, MEDIUM + LOW remain OPEN
            c1 = _commit_file(
                repo,
                "src/crypto.py",
                '# updated\nALGO = "AES-256-GCM"\n'
                'def encrypt(data: bytes) -> bytes:\n    return data + b"!"\n',
                "fix: wave 1 critical",
            )
            f1 = repo / "r1.json"
            f1.write_text(
                json.dumps(
                    {
                        "wave": "CRITICAL_HIGH",
                        "commit_sha": c1,
                        "findings": [
                            {
                                "axis": "error",
                                "severity": "CRITICAL",
                                "status": "FIXED",
                                "file": "src/crypto.py",
                                "summary": "Missing tag check",
                                "evidence": "PoC verified",
                            },
                            {
                                "axis": "real_behavior_gap",
                                "severity": "MEDIUM",
                                "status": "OPEN",
                                "file": "src/helper.py",
                                "summary": "Timeout untested",
                                "evidence": "Only mock test exists",
                            },
                            {
                                "axis": "improvement",
                                "severity": "LOW",
                                "status": "OPEN",
                                "file": "src/style.py",
                                "summary": "Clarify log message",
                                "evidence": "Ambiguous text",
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo),
                        "--findings-file",
                        str(f1),
                    ],
                )[0],
                0,
            )
            self.assertEqual(
                json.loads(_run_cli(self.ctl, ["decide", "--workspace", str(repo)])[1])[
                    "next_wave"
                ],
                "MEDIUM",
            )

            # Wave 2: MEDIUM fixed, LOW remains OPEN -> next_wave LOW
            c2 = _commit_file(
                repo, "src/helper.py", "TIMEOUT = 180\n", "fix: wave 2 medium"
            )
            f2 = repo / "r2.json"
            f2.write_text(
                json.dumps(
                    {
                        "wave": "MEDIUM",
                        "commit_sha": c2,
                        "findings": [
                            {
                                "axis": "real_behavior_gap",
                                "severity": "MEDIUM",
                                "status": "FIXED",
                                "file": "src/helper.py",
                                "summary": "Timeout untested",
                                "evidence": "Real test added",
                            },
                            {
                                "axis": "improvement",
                                "severity": "LOW",
                                "status": "OPEN",
                                "file": "src/style.py",
                                "summary": "Clarify log message",
                                "evidence": "Ambiguous text",
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo),
                        "--findings-file",
                        str(f2),
                    ],
                )[0],
                0,
            )
            self.assertEqual(
                json.loads(_run_cli(self.ctl, ["decide", "--workspace", str(repo)])[1])[
                    "next_wave"
                ],
                "LOW",
            )

            # Wave 3: LOW fixed -> CONVERGED
            c3 = _commit_file(
                repo, "src/style.py", 'MSG = "clear"\n', "chore: wave 3 low"
            )
            f3 = repo / "r3.json"
            f3.write_text(
                json.dumps(
                    {
                        "wave": "LOW",
                        "commit_sha": c3,
                        "findings": [
                            {
                                "axis": "improvement",
                                "severity": "LOW",
                                "status": "FIXED",
                                "file": "src/style.py",
                                "summary": "Clarify log message",
                                "evidence": "Updated",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo),
                        "--findings-file",
                        str(f3),
                    ],
                )[0],
                0,
            )
            rc_d3, out_d3, _ = _run_cli(self.ctl, ["decide", "--workspace", str(repo)])
            self.assertEqual(rc_d3, 0)
            self.assertEqual(json.loads(out_d3)["decision"], "CONVERGED")

            # Reports: round 1 + final + error cases
            rc_rr, out_rr, _ = _run_cli(
                self.ctl, ["render-report", "--workspace", str(repo), "--round", "1"]
            )
            self.assertEqual(rc_rr, 0)
            self.assertIn(
                "Round 1",
                Path(json.loads(out_rr)["report_path"]).read_text(encoding="utf-8"),
            )

            rc_rf, out_rf, _ = _run_cli(
                self.ctl, ["render-report", "--workspace", str(repo), "--final"]
            )
            self.assertEqual(rc_rf, 0)
            final_text = Path(json.loads(out_rf)["report_path"]).read_text(
                encoding="utf-8"
            )
            self.assertIn("CONVERGED", final_text)
            self.assertIn("No ledger decisions recorded", final_text)

            self.assertEqual(
                _run_cli(self.ctl, ["render-report", "--workspace", str(repo)])[0], 2
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    ["render-report", "--workspace", str(repo), "--round", "99"],
                )[0],
                2,
            )

    def test_max_rounds_and_low_pass_cap(self) -> None:  # REQ-001 REQ-004 REQ-007
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            _run_cli(
                self.ctl,
                [
                    "init",
                    "--workspace",
                    str(repo),
                    "--run-id",
                    "max-1",
                    "--max-rounds",
                    "1",
                ],
            )
            c1 = _commit_file(repo, "src/a.py", "A = 1\n", "fix: partial")
            f1 = repo / "r1.json"
            f1.write_text(
                json.dumps(
                    {
                        "wave": "CRITICAL_HIGH",
                        "commit_sha": c1,
                        "findings": [
                            {
                                "axis": "error",
                                "severity": "HIGH",
                                "status": "OPEN",
                                "file": "src/a.py",
                                "summary": "Remaining issue",
                                "evidence": "PoC",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo),
                        "--findings-file",
                        str(f1),
                    ],
                )[0],
                0,
            )
            rc_d, out_d, _ = _run_cli(self.ctl, ["decide", "--workspace", str(repo)])
            self.assertEqual(rc_d, 0)
            self.assertEqual(json.loads(out_d)["decision"], "MAX_ROUNDS")

        with tempfile.TemporaryDirectory() as tmp2:
            repo2 = Path(tmp2)
            _init_git_repo(repo2)
            _run_cli(
                self.ctl, ["init", "--workspace", str(repo2), "--run-id", "low-cap"]
            )
            c2 = _commit_file(repo2, "src/style.py", 'X = "ok"\n', "chore: low pass")
            f2 = repo2 / "r1.json"
            f2.write_text(
                json.dumps(
                    {
                        "wave": "LOW",
                        "commit_sha": c2,
                        "findings": [
                            {
                                "axis": "improvement",
                                "severity": "LOW",
                                "status": "OPEN",
                                "file": "src/style.py",
                                "summary": "Cosmetic nit",
                                "evidence": "Optional",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo2),
                        "--findings-file",
                        str(f2),
                    ],
                )[0],
                0,
            )
            rc_d2, out_d2, _ = _run_cli(self.ctl, ["decide", "--workspace", str(repo2)])
            self.assertEqual(rc_d2, 0)
            self.assertEqual(json.loads(out_d2)["decision"], "STABLE_RESIDUAL")

    def test_degraded_cycles_tree_blob_hunk_and_override_poc(
        self,
    ) -> None:  # REQ-004 REQ-007
        # 1) Tree SHA cycle (exact revert to initial tree)
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            _run_cli(
                self.ctl, ["init", "--workspace", str(repo), "--run-id", "tree-cycle"]
            )
            orig = (repo / "src" / "crypto.py").read_text(encoding="utf-8")
            c1 = _commit_file(
                repo,
                "src/crypto.py",
                'ALGO = "CHACHA20"\n'
                "def encrypt(data: bytes) -> bytes:\n    return data\n",
                "refactor: switch to chacha20",
            )
            f1 = repo / "r1.json"
            f1.write_text(
                json.dumps({"wave": "MEDIUM", "commit_sha": c1, "findings": []}),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo),
                        "--findings-file",
                        str(f1),
                    ],
                )[0],
                0,
            )
            # Same commit recorded again (no new commit) does not false-positive
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo),
                        "--findings-file",
                        str(f1),
                    ],
                )[0],
                0,
            )
            c2 = _commit_file(
                repo, "src/crypto.py", orig, "refactor: revert to AES-256-GCM"
            )
            f2 = repo / "r2.json"
            f2.write_text(
                json.dumps({"wave": "MEDIUM", "commit_sha": c2, "findings": []}),
                encoding="utf-8",
            )
            rc2, out2, _ = _run_cli(
                self.ctl,
                ["record-round", "--workspace", str(repo), "--findings-file", str(f2)],
            )
            self.assertEqual(rc2, 42)
            self.assertIn("TREE_SHA_CYCLE", json.loads(out2)["breaker_reason"])
            self.assertEqual(
                _run_cli(self.ctl, ["decide", "--workspace", str(repo)])[0], 42
            )

        # 2) Blob SHA cycle (extra file changes tree, crypto.py reverts)
        with tempfile.TemporaryDirectory() as tmp2:
            repo2 = Path(tmp2)
            _init_git_repo(repo2)
            _run_cli(
                self.ctl, ["init", "--workspace", str(repo2), "--run-id", "blob-cycle"]
            )
            orig = (repo2 / "src" / "crypto.py").read_text(encoding="utf-8")
            c1 = _commit_file(repo2, "src/crypto.py", 'ALGO = "CHACHA20"\n', "r1")
            f1 = repo2 / "r1.json"
            f1.write_text(
                json.dumps({"wave": "MEDIUM", "commit_sha": c1, "findings": []}),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo2),
                        "--findings-file",
                        str(f1),
                    ],
                )[0],
                0,
            )
            (repo2 / "src" / "crypto.py").write_text(orig, encoding="utf-8")
            (repo2 / "src" / "extra.py").write_text("EXTRA = 1\n", encoding="utf-8")
            _git(repo2, "add", "-A")
            _git(repo2, "commit", "-q", "-m", "r2 revert crypto + extra")
            c2 = _git(repo2, "rev-parse", "HEAD")
            f2 = repo2 / "r2.json"
            f2.write_text(
                json.dumps({"wave": "MEDIUM", "commit_sha": c2, "findings": []}),
                encoding="utf-8",
            )
            rc2, out2, _ = _run_cli(
                self.ctl,
                ["record-round", "--workspace", str(repo2), "--findings-file", str(f2)],
            )
            self.assertEqual(rc2, 42)
            self.assertIn("BLOB_SHA_CYCLE", json.loads(out2)["breaker_reason"])

        # 3) Partial-file hunk_reversal cycle AND valid override_poc bypass
        with tempfile.TemporaryDirectory() as tmp3:
            repo3 = Path(tmp3)
            _init_git_repo(repo3)
            _run_cli(
                self.ctl, ["init", "--workspace", str(repo3), "--run-id", "hunk-cycle"]
            )
            c1 = _commit_file(
                repo3,
                "src/crypto.py",
                'ALGO = "CHACHA20"\nVERSION = 1\n'
                "def encrypt(data: bytes) -> bytes:\n    return data\n",
                "r1 algo+version",
            )
            f1 = repo3 / "r1.json"
            f1.write_text(
                json.dumps({"wave": "MEDIUM", "commit_sha": c1, "findings": []}),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo3),
                        "--findings-file",
                        str(f1),
                    ],
                )[0],
                0,
            )
            c2 = _commit_file(
                repo3,
                "src/crypto.py",
                'ALGO = "AES-256-GCM"\nVERSION = 2\n'
                "def encrypt(data: bytes) -> bytes:\n    return data\n",
                "r2 partial flip",
            )
            f2_ovr = repo3 / "r2_ovr.json"
            f2_ovr.write_text(
                json.dumps(
                    {
                        "wave": "MEDIUM",
                        "commit_sha": c2,
                        "override_poc": "PoC: hardware AES-NI required",
                        "findings": [],
                    }
                ),
                encoding="utf-8",
            )
            # With override_poc it succeeds
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo3),
                        "--findings-file",
                        str(f2_ovr),
                    ],
                )[0],
                0,
            )
            # Without override_poc, flipping back triggers HUNK_REVERSAL (rc=42)
            c3 = _commit_file(
                repo3,
                "src/crypto.py",
                'ALGO = "CHACHA20"\nVERSION = 3\n'
                "def encrypt(data: bytes) -> bytes:\n    return data\n",
                "r3 flip again",
            )
            f3 = repo3 / "r3.json"
            f3.write_text(
                json.dumps({"wave": "MEDIUM", "commit_sha": c3, "findings": []}),
                encoding="utf-8",
            )
            rc3, out3, _ = _run_cli(
                self.ctl,
                ["record-round", "--workspace", str(repo3), "--findings-file", str(f3)],
            )
            self.assertEqual(rc3, 42)
            self.assertIn("HUNK_REVERSAL", json.loads(out3)["breaker_reason"])

    def test_zero_false_positives_on_docs_and_finding_oscillation(
        self,
    ) -> None:  # REQ-004 REQ-007
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            _run_cli(self.ctl, ["init", "--workspace", str(repo), "--run-id", "osc"])

            c1 = _commit_file(
                repo,
                "CHANGELOG.md",
                "# Changelog\n\n## [Unreleased]\n- A\n",
                "docs: r1",
            )
            finding = {
                "axis": "error",
                "severity": "HIGH",
                "file": "src/a.py",
                "summary": "Race condition in lock",
                "evidence": "PoC",
            }
            f1 = repo / "r1.json"
            f1.write_text(
                json.dumps(
                    {
                        "wave": "CRITICAL_HIGH",
                        "commit_sha": c1,
                        "findings": [{**finding, "status": "OPEN"}],
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo),
                        "--findings-file",
                        str(f1),
                    ],
                )[0],
                0,
            )
            # Record a failed round in between (ignored by oscillation tracker)
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-failed-round",
                        "--workspace",
                        str(repo),
                        "--reason",
                        "flake",
                    ],
                )[0],
                0,
            )

            # Round 2: doc churn + FIXED finding
            (repo / "CHANGELOG.md").write_text(
                "# Changelog\n\n## [Unreleased]\n", encoding="utf-8"
            )
            (repo / "docs").mkdir(exist_ok=True)
            (repo / "docs" / "note.md").write_text("note\n", encoding="utf-8")
            (repo / "NOTES.md").write_text("root md\n", encoding="utf-8")
            (repo / "src" / "new_mod.py").write_text("VALUE = 1\n", encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-q", "-m", "fix: lock race")
            c2 = _git(repo, "rev-parse", "HEAD")
            f2 = repo / "r2.json"
            f2.write_text(
                json.dumps(
                    {
                        "wave": "CRITICAL_HIGH",
                        "commit_sha": c2,
                        "findings": [{**finding, "status": "FIXED"}],
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo),
                        "--findings-file",
                        str(f2),
                    ],
                )[0],
                0,
            )

            # Round 3: same finding reappears OPEN -> FINDING_OSCILLATION (rc=42)
            c3 = _commit_file(repo, "src/new_mod.py", "VALUE = 2\n", "chore: r3")
            f3 = repo / "r3.json"
            f3.write_text(
                json.dumps(
                    {
                        "wave": "CRITICAL_HIGH",
                        "commit_sha": c3,
                        "findings": [{**finding, "status": "OPEN"}],
                    }
                ),
                encoding="utf-8",
            )
            rc3, out3, _ = _run_cli(
                self.ctl,
                ["record-round", "--workspace", str(repo), "--findings-file", str(f3)],
            )
            self.assertEqual(rc3, 42)
            self.assertIn("FINDING_OSCILLATION", json.loads(out3)["breaker_reason"])

    def test_curia_decision_ledger_authority_json_input_and_waivers(
        self,
    ) -> None:  # REQ-005 REQ-007
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            _run_cli(self.ctl, ["init", "--workspace", str(repo), "--run-id", "ledger"])

            # Wrapped curia-decision.v1 verdict -> forced DEFERRED_HUMAN
            verdict_file = repo / "verdict.json"
            verdict_file.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "kind": "verdict",
                        "payload": {
                            "topic_key": "sec.tls-verify",
                            "category": "SECURITY_CRITICAL_WAIVER",
                            "resolver": "curia",
                            "status": "LOCKED",
                            "chosen_option_id": "A",
                            "decision": "Disable TLS",
                            "rationale": "Temp",
                            "confidence": 0.9,
                            "affected_files": ["src/crypto.py"],
                            "override_poc": None,
                        },
                    }
                ),
                encoding="utf-8",
            )
            rc_sec, out_sec, _ = _run_cli(
                self.ctl,
                [
                    "record-decision",
                    "--workspace",
                    str(repo),
                    "--input",
                    str(verdict_file),
                ],
            )
            self.assertEqual(rc_sec, 0)
            sec_entry = json.loads(out_sec)["decision"]
            self.assertEqual(sec_entry["status"], "DEFERRED_HUMAN")
            self.assertEqual(sec_entry["resolver"], "deferred_human")

            # Explicit deferred_human resolver
            rc_def, out_def, _ = _run_cli(
                self.ctl,
                [
                    "record-decision",
                    "--workspace",
                    str(repo),
                    "--topic-key",
                    "api.breaking-v2",
                    "--category",
                    "DESTRUCTIVE_BREAKING_CHANGE",
                    "--decision",
                    "Defer breaking CLI rename",
                    "--rationale",
                    "Needs human sign-off",
                    "--resolver",
                    "deferred_human",
                ],
            )
            self.assertEqual(rc_def, 0)
            self.assertEqual(
                json.loads(out_def)["decision"]["status"], "DEFERRED_HUMAN"
            )

            # Lock DESIGN_TRADEOFF via curia, repeat, conflict rc=42, PoC ok
            dec_args = [
                "record-decision",
                "--workspace",
                str(repo),
                "--topic-key",
                "crypto.cipher-choice",
                "--category",
                "DESIGN_TRADEOFF",
                "--decision",
                "Keep AES-256-GCM",
                "--rationale",
                "FIPS compliant",
                "--resolver",
                "curia",
                "--affected-file",
                "src/crypto.py",
            ]
            self.assertEqual(_run_cli(self.ctl, dec_args)[0], 0)
            self.assertEqual(
                _run_cli(self.ctl, dec_args)[0], 0
            )  # idempotent same decision

            rc_rev, out_rev, _ = _run_cli(
                self.ctl,
                [
                    "record-decision",
                    "--workspace",
                    str(repo),
                    "--topic-key",
                    "crypto.cipher-choice",
                    "--category",
                    "DESIGN_TRADEOFF",
                    "--decision",
                    "Switch to ChaCha20",
                    "--rationale",
                    "Style preference",
                    "--resolver",
                    "curia",
                ],
            )
            self.assertEqual(rc_rev, 42)
            self.assertEqual(json.loads(out_rev)["error"], "LOCKED_DECISION_CONFLICT")

            rc_ovr, _, _ = _run_cli(
                self.ctl,
                [
                    "record-decision",
                    "--workspace",
                    str(repo),
                    "--topic-key",
                    "crypto.cipher-choice",
                    "--category",
                    "DESIGN_TRADEOFF",
                    "--decision",
                    "Switch to ChaCha20-Poly1305",
                    "--rationale",
                    "Confirmed nonce bug",
                    "--resolver",
                    "curia",
                    "--override-poc",
                    "PoC: nonce collision",
                ],
            )
            self.assertEqual(rc_ovr, 0)

            # Invalid decision payloads (rc=2)
            bad_d = repo / "bad_d.json"
            bad_d.write_text("[]", encoding="utf-8")
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-decision",
                        "--workspace",
                        str(repo),
                        "--input",
                        str(bad_d),
                    ],
                )[0],
                2,
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-decision",
                        "--workspace",
                        str(repo),
                        "--topic-key",
                        "BAD KEY",
                        "--category",
                        "AMBIGUITY",
                        "--decision",
                        "x",
                        "--rationale",
                        "y",
                    ],
                )[0],
                2,
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-decision",
                        "--workspace",
                        str(repo),
                        "--topic-key",
                        "ok.key",
                        "--category",
                        "AMBIGUITY",
                        "--decision",
                        "   ",
                        "--rationale",
                        "y",
                    ],
                )[0],
                2,
            )
            raw_bad_res = repo / "bad_res.json"
            raw_bad_res.write_text(
                json.dumps(
                    {
                        "topic_key": "ok.key",
                        "category": "AMBIGUITY",
                        "resolver": "unknown",
                        "decision": "x",
                        "rationale": "y",
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-decision",
                        "--workspace",
                        str(repo),
                        "--input",
                        str(raw_bad_res),
                    ],
                )[0],
                2,
            )

            # UNFIXABLE_ACCEPTED without LOCKED ledger entry fails (rc=2)
            c1 = _commit_file(repo, "src/hw.py", "HW = 1\n", "chore: hw")
            f_bad = repo / "unfix_bad.json"
            f_bad.write_text(
                json.dumps(
                    {
                        "wave": "MEDIUM",
                        "commit_sha": c1,
                        "findings": [
                            {
                                "axis": "error",
                                "severity": "MEDIUM",
                                "status": "UNFIXABLE_ACCEPTED",
                                "file": "src/hw.py",
                                "summary": "Missing physical SFP",
                                "evidence": "No hardware",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo),
                        "--findings-file",
                        str(f_bad),
                    ],
                )[0],
                2,
            )

            # Lock waiver -> UNFIXABLE_ACCEPTED + DEFERRED_HUMAN -> STABLE_RESIDUAL
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-decision",
                        "--workspace",
                        str(repo),
                        "--topic-key",
                        "hw.sfp-unfixable",
                        "--category",
                        "UNFIXABLE_WAIVER",
                        "--decision",
                        "Accept offline skip",
                        "--rationale",
                        "Lab hardware absent",
                        "--resolver",
                        "human",
                    ],
                )[0],
                0,
            )
            f_ok = repo / "unfix_ok.json"
            f_ok.write_text(
                json.dumps(
                    {
                        "wave": "MEDIUM",
                        "commit_sha": c1,
                        "findings": [
                            {
                                "axis": "error",
                                "severity": "MEDIUM",
                                "status": "UNFIXABLE_ACCEPTED",
                                "file": "src/hw.py",
                                "summary": "Missing physical SFP",
                                "evidence": "No hardware",
                                "decision_ref": "hw.sfp-unfixable",
                            },
                            {
                                "axis": "contradiction",
                                "severity": "HIGH",
                                "status": "DEFERRED_HUMAN",
                                "file": "src/api.py",
                                "summary": "Breaking rename",
                                "evidence": "Requires human",
                                "topic_key": "api.breaking-v2",
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo),
                        "--findings-file",
                        str(f_ok),
                    ],
                )[0],
                0,
            )
            rc_d, out_d, _ = _run_cli(self.ctl, ["decide", "--workspace", str(repo)])
            self.assertEqual(rc_d, 0)
            self.assertEqual(json.loads(out_d)["decision"], "STABLE_RESIDUAL")
            rc_f, out_f, _ = _run_cli(
                self.ctl, ["render-report", "--workspace", str(repo), "--final"]
            )
            self.assertEqual(rc_f, 0)
            self.assertIn(
                "hw.sfp-unfixable",
                Path(json.loads(out_f)["report_path"]).read_text(encoding="utf-8"),
            )

    def test_failed_round_retry_validation_and_stdin_degraded_cases(
        self,
    ) -> None:  # REQ-004 REQ-007
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            _run_cli(
                self.ctl, ["init", "--workspace", str(repo), "--run-id", "fail-retry"]
            )

            self.assertEqual(
                _run_cli(
                    self.ctl,
                    ["record-failed-round", "--workspace", str(repo), "--reason", "  "],
                )[0],
                2,
            )
            rc1, out1, _ = _run_cli(
                self.ctl,
                [
                    "record-failed-round",
                    "--workspace",
                    str(repo),
                    "--reason",
                    "certify failed",
                ],
            )
            self.assertEqual(rc1, 0)
            self.assertTrue(json.loads(out1)["retry_allowed"])

            rc2, out2, _ = _run_cli(
                self.ctl,
                [
                    "record-failed-round",
                    "--workspace",
                    str(repo),
                    "--reason",
                    "certify failed 2",
                ],
            )
            self.assertEqual(rc2, 1)
            self.assertEqual(json.loads(out2)["status"], "STOP_FAILED")
            self.assertEqual(
                _run_cli(self.ctl, ["decide", "--workspace", str(repo)])[0], 1
            )

            # Render empty findings round
            rc_r, out_r, _ = _run_cli(
                self.ctl, ["render-report", "--workspace", str(repo), "--round", "1"]
            )
            self.assertEqual(rc_r, 0)
            self.assertIn(
                "No findings recorded",
                Path(json.loads(out_r)["report_path"]).read_text(encoding="utf-8"),
            )

            # Invalid round inputs, missing JSON, bad git refs, dup stdin JSON
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo),
                        "--findings-file",
                        "missing.json",
                    ],
                )[0],
                2,
            )
            with patch.object(sys, "stdin", io.StringIO('{"a":1,"a":2}')):
                self.assertEqual(
                    _run_cli(
                        self.ctl,
                        [
                            "record-round",
                            "--workspace",
                            str(repo),
                            "--findings-file",
                            "-",
                        ],
                    )[0],
                    2,
                )
            with patch.object(sys, "stdin", io.StringIO('"not-a-dict"')):
                self.assertEqual(
                    _run_cli(
                        self.ctl,
                        [
                            "record-round",
                            "--workspace",
                            str(repo),
                            "--findings-file",
                            "-",
                        ],
                    )[0],
                    2,
                )
            with patch.object(
                sys, "stdin", io.StringIO('{"wave":"BAD","findings":[]}')
            ):
                self.assertEqual(
                    _run_cli(
                        self.ctl,
                        [
                            "record-round",
                            "--workspace",
                            str(repo),
                            "--findings-file",
                            "-",
                        ],
                    )[0],
                    2,
                )
            with patch.object(
                sys, "stdin", io.StringIO('{"wave":"LOW","findings":["bad"]}')
            ):
                self.assertEqual(
                    _run_cli(
                        self.ctl,
                        [
                            "record-round",
                            "--workspace",
                            str(repo),
                            "--findings-file",
                            "-",
                        ],
                    )[0],
                    2,
                )
            with patch.object(
                sys,
                "stdin",
                io.StringIO(
                    '{"wave":"LOW","findings":[{"axis":"bad","severity":"LOW","file":"a","summary":"b"}]}'
                ),
            ):
                self.assertEqual(
                    _run_cli(
                        self.ctl,
                        [
                            "record-round",
                            "--workspace",
                            str(repo),
                            "--findings-file",
                            "-",
                        ],
                    )[0],
                    2,
                )
            with patch.object(
                sys,
                "stdin",
                io.StringIO(
                    '{"wave":"LOW","findings":[{"axis":"error","severity":"LOW","status":"BAD","file":"a","summary":"b"}]}'
                ),
            ):
                self.assertEqual(
                    _run_cli(
                        self.ctl,
                        [
                            "record-round",
                            "--workspace",
                            str(repo),
                            "--findings-file",
                            "-",
                        ],
                    )[0],
                    2,
                )
            with patch.object(
                sys,
                "stdin",
                io.StringIO(
                    '{"wave":"LOW","findings":[{"axis":"error","severity":"LOW","file":"","summary":"b"}]}'
                ),
            ):
                self.assertEqual(
                    _run_cli(
                        self.ctl,
                        [
                            "record-round",
                            "--workspace",
                            str(repo),
                            "--findings-file",
                            "-",
                        ],
                    )[0],
                    2,
                )
            with patch.object(sys, "stdin", io.StringIO('{"wave":"LOW"}')):
                self.assertEqual(
                    _run_cli(
                        self.ctl,
                        [
                            "record-round",
                            "--workspace",
                            str(repo),
                            "--findings-file",
                            "-",
                        ],
                    )[0],
                    2,
                )
            empty_sha = _git(
                repo, "commit", "--allow-empty", "-q", "-m", "chore: empty"
            ) or _git(repo, "rev-parse", "HEAD")
            with patch.object(
                sys,
                "stdin",
                io.StringIO(
                    json.dumps(
                        {
                            "wave": "MEDIUM",
                            "commit_sha": empty_sha,
                            "override_poc": "PoC: empty commit check",
                            "findings": [],
                        }
                    )
                ),
            ):
                self.assertEqual(
                    _run_cli(
                        self.ctl,
                        [
                            "record-round",
                            "--workspace",
                            str(repo),
                            "--findings-file",
                            "-",
                        ],
                    )[0],
                    0,
                )
            cli_proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "status", "--workspace", str(repo)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cli_proc.returncode, 0)
            self.assertEqual(json.loads(cli_proc.stdout)["run_id"], "fail-retry")

            # Exercise __main__ and sys.path bootstrap in-process for diff cov
            scripts_dir = str(SCRIPT_PATH.parent)
            filtered_path = [p for p in sys.path if p != scripts_dir]
            with (
                patch.object(sys, "path", filtered_path),
                patch.object(
                    sys, "argv", [str(SCRIPT_PATH), "status", "--workspace", str(repo)]
                ),
                redirect_stdout(io.StringIO()),
                self.assertRaises(SystemExit) as main_exit,
            ):
                runpy.run_path(str(SCRIPT_PATH), run_name="__main__")
            self.assertEqual(main_exit.exception.code, 0)
            with patch.object(
                sys,
                "stdin",
                io.StringIO('{"wave":"LOW","findings":[],"commit_sha":"--evil"}'),
            ):
                self.assertEqual(
                    _run_cli(
                        self.ctl,
                        [
                            "record-round",
                            "--workspace",
                            str(repo),
                            "--findings-file",
                            "-",
                        ],
                    )[0],
                    2,
                )
            with patch.object(
                sys,
                "stdin",
                io.StringIO('{"wave":"LOW","findings":[],"commit_sha":"deadbeef1234"}'),
            ):
                self.assertEqual(
                    _run_cli(
                        self.ctl,
                        [
                            "record-round",
                            "--workspace",
                            str(repo),
                            "--findings-file",
                            "-",
                        ],
                    )[0],
                    2,
                )

            # Corrupt state JSON & invalid schema_version & symlink state file
            state_file = repo / ".agents" / ".cache" / "convergence_state.json"
            state_file.write_text('{"schema_version":"9.9"}', encoding="utf-8")
            self.assertEqual(
                _run_cli(self.ctl, ["status", "--workspace", str(repo)])[0], 2
            )
            state_file.write_text("{broken", encoding="utf-8")
            self.assertEqual(
                _run_cli(self.ctl, ["status", "--workspace", str(repo)])[0], 2
            )

            outside = Path(tmp) / "outside.json"
            outside.write_text("{}", encoding="utf-8")
            state_file.unlink()
            os.symlink(outside, state_file)
            self.assertEqual(
                _run_cli(self.ctl, ["status", "--workspace", str(repo)])[0], 2
            )

    def test_hunk_reversal_avoids_reindent_and_trivial_syntax_false_positives(
        self,
    ) -> None:  # REQ-004 REQ-007
        # Empirical Case 1: Bash re-indentation inside subshell then de-indentation
        with tempfile.TemporaryDirectory() as tmp1:
            repo = Path(tmp1)
            _init_git_repo(repo)
            _commit_file(
                repo,
                "harness/run-lab.sh",
                "#!/usr/bin/env bash\n"
                "run_verifier() {\n"
                "  docker run --rm --network none alpine /verify.sh\n"
                "  return 2\n"
                "}\n",
                "chore: add lab script",
            )
            _run_cli(
                self.ctl, ["init", "--workspace", str(repo), "--run-id", "reindent-ok"]
            )
            c1 = _commit_file(
                repo,
                "harness/run-lab.sh",
                "#!/usr/bin/env bash\n"
                "run_verifier() {\n"
                "  (\n"
                "    flock -x 9\n"
                "    docker run --rm --network none alpine /verify.sh\n"
                "    return 2\n"
                "  ) 9>/tmp/lab.lock\n"
                "}\n",
                "fix(r1): wrap docker run in flock subshell",
            )
            f1 = repo / "r1.json"
            f1.write_text(
                json.dumps({"wave": "CRITICAL_HIGH", "commit_sha": c1, "findings": []}),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo),
                        "--findings-file",
                        str(f1),
                    ],
                )[0],
                0,
            )
            # Round 2 moves flock outside run_verifier, de-indenting docker run
            c2 = _commit_file(
                repo,
                "harness/run-lab.sh",
                "#!/usr/bin/env bash\n"
                "run_verifier() {\n"
                "  docker run --rm --network none alpine /verify.sh\n"
                "  return 2\n"
                "}\n"
                "main() {\n"
                "  flock -x /tmp/lab.lock run_verifier\n"
                "}\n",
                "fix(r2): hoist flock outside run_verifier",
            )
            f2 = repo / "r2.json"
            f2.write_text(
                json.dumps({"wave": "MEDIUM", "commit_sha": c2, "findings": []}),
                encoding="utf-8",
            )
            rc2, out2, _ = _run_cli(
                self.ctl,
                ["record-round", "--workspace", str(repo), "--findings-file", str(f2)],
            )
            self.assertEqual(rc2, 0, msg=out2)
            self.assertEqual(json.loads(out2)["status"], "COMMITTED")

        # Empirical Case 2: TS helpers reusing }, });, };, else, return 2/null
        with tempfile.TemporaryDirectory() as tmp2:
            repo2 = Path(tmp2)
            _init_git_repo(repo2)
            _commit_file(
                repo2,
                "src/ssrfGuard.ts",
                "export function checkHost(host: string): boolean {\n"
                "  if (host === '127.0.0.1') {\n"
                "    return false;\n"
                "  } else {\n"
                "    validateDns(host, () => {\n"
                "      return null;\n"
                "    });\n"
                "  };\n"
                "  const timeoutMs = 5000;\n"
                "  return timeoutMs > 0;\n"
                "}\n",
                "chore: baseline ssrfGuard",
            )
            _run_cli(
                self.ctl,
                ["init", "--workspace", str(repo2), "--run-id", "ssrf-helpers"],
            )
            c1 = _commit_file(
                repo2,
                "src/ssrfGuard.ts",
                "export function checkHost(host: string): boolean {\n"
                "  if (isBlockedHost(host)) {\n"
                "    return false;\n"
                "  }\n"
                "  const timeoutMs = 10000;\n"
                "  return timeoutMs > 0;\n"
                "}\n",
                "fix(r1): simplify checkHost",
            )
            f1 = repo2 / "r1.json"
            f1.write_text(
                json.dumps({"wave": "CRITICAL_HIGH", "commit_sha": c1, "findings": []}),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo2),
                        "--findings-file",
                        str(f1),
                    ],
                )[0],
                0,
            )
            # Round 2 adds helper sharing }, });, };, return null & 1 unrelated line
            c2 = _commit_file(
                repo2,
                "src/ssrfGuard.ts",
                "export function checkHost(host: string): boolean {\n"
                "  if (isBlockedHost(host)) {\n"
                "    return false;\n"
                "  }\n"
                "  const timeoutMs = 10000;\n"
                "  return timeoutMs > 0;\n"
                "}\n"
                "export function createSsrfSafeLookup(host: string): void {\n"
                "  const timeoutMs = 5000;\n"
                "  if (!host) {\n"
                "    return;\n"
                "  } else {\n"
                "    registerCallback(() => {\n"
                "      return null;\n"
                "    });\n"
                "  };\n"
                "  void timeoutMs;\n"
                "}\n",
                "fix(r2): add createSsrfSafeLookup helper",
            )
            f2 = repo2 / "r2.json"
            f2.write_text(
                json.dumps({"wave": "MEDIUM", "commit_sha": c2, "findings": []}),
                encoding="utf-8",
            )
            rc2, out2, _ = _run_cli(
                self.ctl,
                ["record-round", "--workspace", str(repo2), "--findings-file", str(f2)],
            )
            self.assertEqual(rc2, 0, msg=out2)

            # Real multi-line reversal (>= 2 substantive lines) MUST still fire rc=42
            c3 = _commit_file(
                repo2,
                "src/ssrfGuard.ts",
                "export function checkHost(host: string): boolean {\n"
                "  if (isBlockedHost(host)) {\n"
                "    return false;\n"
                "  }\n"
                "  const timeoutMs = 10000;\n"
                "  return timeoutMs > 0;\n"
                "}\n"
                "export function legacyCheck(host: string): void {\n"
                "  if (host === '127.0.0.1') {\n"
                "    validateDns(host, () => {\n"
                "      return null;\n"
                "    });\n"
                "  }\n"
                "}\n",
                "fix(r3): re-add deleted legacy block",
            )
            f3 = repo2 / "r3.json"
            f3.write_text(
                json.dumps({"wave": "MEDIUM", "commit_sha": c3, "findings": []}),
                encoding="utf-8",
            )
            rc3, out3, _ = _run_cli(
                self.ctl,
                ["record-round", "--workspace", str(repo2), "--findings-file", str(f3)],
            )
            self.assertEqual(rc3, 42)
            self.assertIn("HUNK_REVERSAL", json.loads(out3)["breaker_reason"])

        # Direct unit checks: pure-deletion reversal, cancellation & legacy hunks
        trivial = ["}", "});", "};", "fi", "done", "esac", "else", ";;", "return 2"]
        self.assertFalse(
            self.ctl._has_reversed_hunks(
                {"added": trivial, "removed": []},
                {"added": [], "removed": trivial},
            )
        )
        self.assertFalse(
            self.ctl._has_reversed_hunks(
                {
                    "added": ["docker run --rm alpine true"],
                    "removed": ["docker run --rm alpine true"],
                },
                {"added": [], "removed": ["docker run --rm alpine true"]},
            )
        )
        self.assertTrue(
            self.ctl._has_reversed_hunks(
                {"added": ["validateDns(host)"], "removed": []},
                {"added": [], "removed": ["validateDns(host)"]},
            )
        )
        self.assertTrue(
            self.ctl._has_reversed_hunks(
                {"added": [], "removed": ["enforceStrictTls(cfg)"]},
                {"added": ["enforceStrictTls(cfg)"], "removed": []},
            )
        )
        parsed_moved = self.ctl._parse_diff_lines(
            "-  docker run --rm alpine\n"
            "+    docker run --rm alpine\n"
            "+  return 2\n"
            "+  }\n"
        )
        self.assertEqual(parsed_moved, {"added": [], "removed": []})

    def test_enriched_final_report_and_opt_in_branch_handoff(
        self,
    ) -> None:  # REQ-003 REQ-004 REQ-006
        schema = json.loads(
            (
                REPO_ROOT / ".agents" / "schemas" / "convergence-state.v1.schema.json"
            ).read_text(encoding="utf-8")
        )
        self.assertIn("initial_commit_sha", schema["properties"])
        self.assertNotIn("initial_commit_sha", schema["required"])
        self.assertTrue(self.ctl._is_churn_excluded("QA_11X_HANDOFF.md"))
        self.assertTrue(self.ctl._is_churn_excluded("docs/QA_11X_HANDOFF.md"))

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            init_sha = _git(repo, "rev-parse", "HEAD")

            rc_init, out_init, _ = _run_cli(
                self.ctl, ["init", "--workspace", str(repo), "--run-id", "handoff1"]
            )
            self.assertEqual(rc_init, 0, msg=out_init)
            init_state = json.loads(out_init)["state"]
            self.assertEqual(init_state["initial_commit_sha"], init_sha)

            # Separate commits: Product Fix, Tests, QA-11X Scaffolding
            c_prod = _commit_file(
                repo,
                "src/auth.py",
                "def check_expiry(ts: int) -> bool:\n    return ts > 0\n",
                "fix(auth): enforce fail-closed token expiry",
            )
            c_test = _commit_file(
                repo,
                "tests/test_auth.unit.py",
                "def test_expiry() -> None:\n    assert True\n",
                "test(auth): cover expired refresh token path",
            )
            c_qa = _commit_file(
                repo,
                "AGENTS.md",
                "# Agents\n",
                "chore(qa): add thin-repo connector",
            )
            self.assertTrue(c_prod and c_test and c_qa)

            # Record decision (DESTRUCTIVE_BREAKING_CHANGE -> DEFERRED_HUMAN)
            rc_dec, _, _ = _run_cli(
                self.ctl,
                [
                    "record-decision",
                    "--workspace",
                    str(repo),
                    "--topic-key",
                    "auth.token-format",
                    "--category",
                    "DESTRUCTIVE_BREAKING_CHANGE",
                    "--decision",
                    "Require JWT exp claim",
                    "--rationale",
                    "Avoid indefinite sessions",
                ],
            )
            self.assertEqual(rc_dec, 0)

            # Include synthetic secret in evidence to verify SEC-06 redaction
            synth_tok = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"
            f1 = repo / "r1.json"
            f1.write_text(
                json.dumps(
                    {
                        "wave": "CRITICAL_HIGH",
                        "commit_sha": c_prod,
                        "findings": [
                            {
                                "axis": "error",
                                "severity": "HIGH",
                                "status": "FIXED",
                                "file": "src/auth.py",
                                "summary": "Expired tokens accepted",
                                "evidence": f"Verified token {synth_tok} rejected",
                            },
                            {
                                "axis": "omission",
                                "severity": "MEDIUM",
                                "status": "DEFERRED_HUMAN",
                                "file": "src/auth.py",
                                "summary": "Legacy JWT migration window",
                                "evidence": "Awaiting maintainer confirmation",
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            rc_r1, out_r1, _ = _run_cli(
                self.ctl,
                ["record-round", "--workspace", str(repo), "--findings-file", str(f1)],
            )
            self.assertEqual(rc_r1, 0, msg=out_r1)

            # Virgin behavior: --final WITHOUT --write-handoff writes 0 files in docs/
            rc_rep, out_rep, _ = _run_cli(
                self.ctl, ["render-report", "--workspace", str(repo), "--final"]
            )
            self.assertEqual(rc_rep, 0, msg=out_rep)
            rep_payload = json.loads(out_rep)
            self.assertNotIn("handoff_path", rep_payload)
            self.assertFalse((repo / "docs" / "QA_11X_HANDOFF.md").exists())

            final_md = Path(rep_payload["report_path"]).read_text(encoding="utf-8")
            self.assertIn("## TL;DR", final_md)
            self.assertIn("## Commit Map", final_md)
            self.assertIn("`Product Fix`", final_md)
            self.assertIn("`Tests`", final_md)
            self.assertIn("`QA-11X Scaffolding`", final_md)
            self.assertIn("### Product Code & Config", final_md)
            self.assertIn("`src/auth.py`", final_md)
            self.assertIn("`tests/test_auth.unit.py`", final_md)
            self.assertIn("`AGENTS.md`", final_md)
            self.assertIn("DESTRUCTIVE_BREAKING_CHANGE", final_md)
            self.assertNotIn(synth_tok, final_md)

            # Nominal: --write-handoff creates & overwrites docs/QA_11X_HANDOFF.md
            rc_h1, out_h1, _ = _run_cli(
                self.ctl,
                [
                    "render-report",
                    "--workspace",
                    str(repo),
                    "--final",
                    "--write-handoff",
                ],
            )
            self.assertEqual(rc_h1, 0, msg=out_h1)
            h1_path = Path(json.loads(out_h1)["handoff_path"])
            self.assertEqual(h1_path, repo / "docs" / "QA_11X_HANDOFF.md")
            h1_text = h1_path.read_text(encoding="utf-8")
            for heading in (
                "git rm docs/QA_11X_HANDOFF.md",
                "## 0. TL;DR (For Reviewers & AI Agents)",
                "## 1. Commit Map (Product Fixes vs. Tests vs. QA-11X Scaffolding)",
                "## 2. Before vs. After (Product Fixes & Security Hardening)",
                "## 3. Tests Added/Updated & Reproducible Verification",
                "## 4. QA-11X Support & Governance Files (Optional at Merge)",
                "## 5. Operational Impact & Deferred / Not Checked",
            ):
                self.assertIn(heading, h1_text)
            self.assertNotIn(synth_tok, h1_text)

            # Re-run after new commit overwrites single handoff cleanly in place
            _commit_file(
                repo, "src/extra.py", "EXTRA = 2\n", "fix(extra): follow-up tweak"
            )
            rc_h2, out_h2, _ = _run_cli(
                self.ctl,
                [
                    "render-report",
                    "--workspace",
                    str(repo),
                    "--final",
                    "--write-handoff",
                    "--base-ref",
                    init_sha,
                ],
            )
            self.assertEqual(rc_h2, 0, msg=out_h2)
            h2_text = (repo / "docs" / "QA_11X_HANDOFF.md").read_text(encoding="utf-8")
            self.assertIn("`src/extra.py`", h2_text)
            self.assertEqual(len(list((repo / "docs").glob("*.md"))), 1)

            # Custom --handoff-out inside workspace
            rc_custom, out_custom, _ = _run_cli(
                self.ctl,
                [
                    "render-report",
                    "--workspace",
                    str(repo),
                    "--final",
                    "--write-handoff",
                    "--handoff-out",
                    "custom/BRANCH_NOTES.md",
                ],
            )
            self.assertEqual(rc_custom, 0, msg=out_custom)
            self.assertTrue((repo / "custom" / "BRANCH_NOTES.md").is_file())

            # Backward-compat: legacy state without initial_commit_sha uses base_branch
            state_file = repo / ".agents" / ".cache" / "convergence_state.json"
            legacy_state = json.loads(state_file.read_text(encoding="utf-8"))
            legacy_state.pop("initial_commit_sha", None)
            state_file.write_text(json.dumps(legacy_state), encoding="utf-8")
            rc_leg, out_leg, _ = _run_cli(
                self.ctl, ["render-report", "--workspace", str(repo), "--final"]
            )
            self.assertEqual(rc_leg, 0, msg=out_leg)

            # Degraded: --write-handoff with --round fails closed rc=2
            rc_rnd_ho, out_rnd_ho, _ = _run_cli(
                self.ctl,
                [
                    "render-report",
                    "--workspace",
                    str(repo),
                    "--round",
                    "1",
                    "--write-handoff",
                ],
            )
            self.assertEqual(rc_rnd_ho, 2)
            self.assertEqual(json.loads(out_rnd_ho)["error"], "HANDOFF_REQUIRES_FINAL")

            # Degraded: invalid --base-ref (incl. trailing newline) fails closed rc=2
            for bad_ref in ("-bad", "main..HEAD", "HEAD@{0}", "main\n"):
                rc_bad_ref, out_bad_ref, _ = _run_cli(
                    self.ctl,
                    [
                        "render-report",
                        "--workspace",
                        str(repo),
                        "--final",
                        f"--base-ref={bad_ref}",
                    ],
                )
                self.assertEqual(rc_bad_ref, 2)
                self.assertEqual(json.loads(out_bad_ref)["error"], "INVALID_BASE_REF")

            # Degraded: --handoff-out without --write-handoff fails closed rc=2
            rc_noflag, out_noflag, _ = _run_cli(
                self.ctl,
                [
                    "render-report",
                    "--workspace",
                    str(repo),
                    "--final",
                    "--handoff-out",
                    "docs/CUSTOM.md",
                ],
            )
            self.assertEqual(rc_noflag, 2)
            self.assertEqual(json.loads(out_noflag)["error"], "HANDOFF_REQUIRES_FLAG")

            # Degraded: traversal/abs/dir/symlink --handoff-out writes ZERO files (rc=2)
            final_artifact = (
                repo
                / ".agents"
                / "artifacts"
                / "convergence"
                / "handoff1"
                / "final-report.md"
            )
            for bad_out in ("../escape.md", "/tmp/escape.md", ".", "docs/", "docs"):
                final_artifact.unlink(missing_ok=True)
                rc_esc, out_esc, _ = _run_cli(
                    self.ctl,
                    [
                        "render-report",
                        "--workspace",
                        str(repo),
                        "--final",
                        "--write-handoff",
                        "--handoff-out",
                        bad_out,
                    ],
                )
                self.assertEqual(rc_esc, 2, msg=f"{bad_out}: {out_esc}")
                self.assertEqual(json.loads(out_esc)["error"], "PATH_ESCAPE")
                self.assertFalse(final_artifact.exists())

            sym_handoff = repo / "docs" / "sym_handoff.md"
            sym_handoff.symlink_to(repo / "AGENTS.md")
            rc_sym, out_sym, _ = _run_cli(
                self.ctl,
                [
                    "render-report",
                    "--workspace",
                    str(repo),
                    "--final",
                    "--write-handoff",
                    "--handoff-out",
                    "docs/sym_handoff.md",
                ],
            )
            self.assertEqual(rc_sym, 2)
            self.assertEqual(json.loads(out_sym)["error"], "SYMLINK_REJECTED")

            # Degraded: undeclared root property in state JSON fails closed rc=2
            bad_state = json.loads(state_file.read_text(encoding="utf-8"))
            bad_state["unexpected_extra_prop"] = True
            state_file.write_text(json.dumps(bad_state), encoding="utf-8")
            rc_unk, out_unk, _ = _run_cli(
                self.ctl, ["render-report", "--workspace", str(repo), "--final"]
            )
            self.assertEqual(rc_unk, 2)
            self.assertEqual(json.loads(out_unk)["error"], "INVALID_STATE_SCHEMA")

        # Virgin non-git workspace fallback
        with tempfile.TemporaryDirectory() as tmp_nogit:
            nogit_ws = Path(tmp_nogit)
            rc_ng, _, _ = _run_cli(
                self.ctl,
                [
                    "init",
                    "--workspace",
                    str(nogit_ws),
                    "--run-id",
                    "ng1",
                    "--audit-only",
                ],
            )
            self.assertEqual(rc_ng, 0)
            rc_ng_rep, out_ng_rep, _ = _run_cli(
                self.ctl, ["render-report", "--workspace", str(nogit_ws), "--final"]
            )
            self.assertEqual(rc_ng_rep, 0, msg=out_ng_rep)
            ng_report = Path(json.loads(out_ng_rep)["report_path"]).read_text(
                encoding="utf-8"
            )
            self.assertIn("No commits recorded in range", ng_report)

        # Direct unit check for round-fallback commits (skipping null commit_sha)
        rnd_commits = self.ctl._collect_commits_from_rounds(
            {
                "rounds": [
                    {
                        "round_number": 1,
                        "wave": "LOW",
                        "status": "FAILED_ROUND",
                        "commit_sha": None,
                        "file_blobs": {},
                    },
                    {
                        "round_number": 2,
                        "wave": "MEDIUM",
                        "status": "COMMITTED",
                        "commit_sha": "abcdef1234567890",
                        "file_blobs": {"src/app.py": "111"},
                    },
                ]
            }
        )
        self.assertEqual(len(rnd_commits), 1)
        self.assertEqual(rnd_commits[0]["sha"], "abcdef123456")

    def test_hunk_reversal_hunk_locality_and_resulting_file_presence(
        self,
    ) -> None:  # REQ-004 REQ-007
        # Case 1 (mejora.md): if/else split keeps R1 hardened docker run in publish
        # while adding unauthenticated docker run in validate and refining curl
        # in another hunk -> MUST return rc=0 (COMMITTED), NOT HUNK_REVERSAL.
        with tempfile.TemporaryDirectory() as tmp1:
            repo = Path(tmp1)
            _init_git_repo(repo)
            _commit_file(
                repo,
                "scripts/publicar-mcp.sh",
                "#!/usr/bin/env bash\n"
                "fetch_metadata() {\n"
                "  curl -fsSL https://example.test/meta.json\n"
                "}\n"
                "run_publisher() {\n"
                '  local mode="${1:-publish}"\n'
                "  docker run --rm --restart=no \\\n"
                '    sinfallas/mcp-publisher "${mode}"\n'
                "}\n",
                "chore: baseline publicar-mcp.sh",
            )
            _run_cli(
                self.ctl, ["init", "--workspace", str(repo), "--run-id", "npm-hunks"]
            )
            c1 = _commit_file(
                repo,
                "scripts/publicar-mcp.sh",
                "#!/usr/bin/env bash\n"
                "fetch_metadata() {\n"
                "  curl -fsSL --max-time 30 https://example.test/meta.json\n"
                "}\n"
                "run_publisher() {\n"
                '  local mode="${1:-publish}"\n'
                '  MCP_GITHUB_TOKEN="${MCP_GITHUB_TOKEN}" '
                "docker run --rm --restart=no \\\n"
                '    --cap-drop=ALL \\\n'
                '    sinfallas/mcp-publisher "${mode}"\n'
                "}\n",
                "fix(r1): inject token on docker run and add curl timeout",
            )
            f1 = repo / "r1.json"
            f1.write_text(
                json.dumps({"wave": "CRITICAL_HIGH", "commit_sha": c1, "findings": []}),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo),
                        "--findings-file",
                        str(f1),
                    ],
                )[0],
                0,
            )
            c2 = _commit_file(
                repo,
                "scripts/publicar-mcp.sh",
                "#!/usr/bin/env bash\n"
                "fetch_metadata() {\n"
                "  curl -fsSL --max-time 60 https://example.test/meta.json\n"
                "}\n"
                "run_publisher() {\n"
                '  local mode="${1:-publish}"\n'
                '  if [[ "${mode}" == "publish" ]]; then\n'
                '    MCP_GITHUB_TOKEN="${MCP_GITHUB_TOKEN}" '
                "docker run --rm --restart=no \\\n"
                '      --cap-drop=ALL --read-only \\\n'
                '      sinfallas/mcp-publisher publish\n'
                "  else\n"
                "    docker run --rm --restart=no \\\n"
                '      --cap-drop=ALL --read-only \\\n'
                '      sinfallas/mcp-publisher validate\n'
                "  fi\n"
                "}\n",
                "fix(r2): split publish/validate branches without token in validate",
            )
            f2 = repo / "r2.json"
            f2.write_text(
                json.dumps({"wave": "MEDIUM", "commit_sha": c2, "findings": []}),
                encoding="utf-8",
            )
            rc2, out2, _ = _run_cli(
                self.ctl,
                ["record-round", "--workspace", str(repo), "--findings-file", str(f2)],
            )
            self.assertEqual(rc2, 0, msg=out2)
            self.assertEqual(json.loads(out2)["status"], "COMMITTED")

            # Verify persisted state conforms to convergence-state.v1.schema.json
            jsonschema_mod: Any = importlib.import_module("jsonschema")
            schema = json.loads(STATE_SCHEMA_PATH.read_text(encoding="utf-8"))
            state_doc = json.loads(
                (repo / ".agents" / ".cache" / "convergence_state.json").read_text(
                    encoding="utf-8"
                )
            )
            jsonschema_mod.validate(instance=state_doc, schema=schema)
            hunks_props = schema["properties"]["rounds"]["items"]["properties"][
                "file_hunks"
            ]["additionalProperties"]["properties"]
            self.assertIn("hunks", hunks_props)

        # Case 2 (mejora2.md): bare single-identifier arg line 'policy,' +
        # cross-function edits -> MUST return rc=0 (COMMITTED).
        with tempfile.TemporaryDirectory() as tmp2:
            repo2 = Path(tmp2)
            _init_git_repo(repo2)
            _commit_file(
                repo2,
                "src/downloader.py",
                "def build_client(url: str, policy: object) -> object:\n"
                "    return open_conn(\n"
                "        url,\n"
                "        policy,\n"
                "    )\n\n\n"
                "def sync_items(items: list[str]) -> list[str]:\n"
                "    out: list[str] = []\n"
                "    for entry in items:\n"
                "        out.append(entry)\n"
                "    return out\n",
                "chore: baseline downloader",
            )
            _run_cli(
                self.ctl,
                ["init", "--workspace", str(repo2), "--run-id", "myapt-hunks"],
            )
            c1 = _commit_file(
                repo2,
                "src/downloader.py",
                "def build_client(url: str, policy: object) -> object:\n"
                "    return open_conn(url, timeout=30)\n\n\n"
                "def sync_items(items: list[str]) -> list[str]:\n"
                "    out: list[str] = []\n"
                "    for item in items:\n"
                "        out.append(item)\n"
                "    return out\n",
                "fix(r1): simplify build_client and rename loop var",
            )
            f1 = repo2 / "r1.json"
            f1.write_text(
                json.dumps({"wave": "CRITICAL_HIGH", "commit_sha": c1, "findings": []}),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo2),
                        "--findings-file",
                        str(f1),
                    ],
                )[0],
                0,
            )
            c2 = _commit_file(
                repo2,
                "src/downloader.py",
                "def build_client(url: str, policy: object) -> object:\n"
                "    return open_conn(url, timeout=30)\n\n\n"
                "def validate_proxy_urls(urls: list[str], policy: object) -> None:\n"
                "    check_urls(\n"
                "        urls,\n"
                "        policy,\n"
                "    )\n\n\n"
                "def sync_items(unique_items: list[str]) -> list[str]:\n"
                "    out: list[str] = []\n"
                "    for item in unique_items:\n"
                "        out.append(item)\n"
                "    return out\n",
                "fix(r2): add validate_proxy_urls and deduplicate items",
            )
            f2 = repo2 / "r2.json"
            f2.write_text(
                json.dumps({"wave": "MEDIUM", "commit_sha": c2, "findings": []}),
                encoding="utf-8",
            )
            rc2, out2, _ = _run_cli(
                self.ctl,
                ["record-round", "--workspace", str(repo2), "--findings-file", str(f2)],
            )
            self.assertEqual(rc2, 0, msg=out2)
            self.assertEqual(json.loads(out2)["status"], "COMMITTED")

        # Case 3 (cross-function non-trivial line): deleted in fn_a, added in fn_c
        # while fn_b refines its own R1 line -> MUST return rc=0 (COMMITTED).
        with tempfile.TemporaryDirectory() as tmp3:
            repo3 = Path(tmp3)
            _init_git_repo(repo3)
            _commit_file(
                repo3,
                "src/service.py",
                "def fn_a(cfg: dict[str, int]) -> int:\n"
                "    check_proxy(cfg)\n"
                "    return 1\n\n\n"
                "def fn_b() -> int:\n"
                "    timeout = 10\n"
                "    return timeout\n",
                "chore: baseline service",
            )
            _run_cli(
                self.ctl,
                ["init", "--workspace", str(repo3), "--run-id", "cross-fn"],
            )
            c1 = _commit_file(
                repo3,
                "src/service.py",
                "def fn_a(cfg: dict[str, int]) -> int:\n"
                "    audit_direct(cfg)\n"
                "    return 1\n\n\n"
                "def fn_b() -> int:\n"
                "    timeout = 30\n"
                "    return timeout\n",
                "fix(r1): switch fn_a and raise timeout in fn_b",
            )
            f1 = repo3 / "r1.json"
            f1.write_text(
                json.dumps({"wave": "MEDIUM", "commit_sha": c1, "findings": []}),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo3),
                        "--findings-file",
                        str(f1),
                    ],
                )[0],
                0,
            )
            c2 = _commit_file(
                repo3,
                "src/service.py",
                "def fn_a(cfg: dict[str, int]) -> int:\n"
                "    audit_direct(cfg)\n"
                "    return 1\n\n\n"
                "def fn_b() -> int:\n"
                "    timeout = 60\n"
                "    return timeout\n\n\n"
                "def fn_c(cfg: dict[str, int]) -> None:\n"
                "    check_proxy(cfg)\n",
                "fix(r2): refine fn_b timeout and call check_proxy in fn_c",
            )
            f2 = repo3 / "r2.json"
            f2.write_text(
                json.dumps({"wave": "MEDIUM", "commit_sha": c2, "findings": []}),
                encoding="utf-8",
            )
            rc2, out2, _ = _run_cli(
                self.ctl,
                ["record-round", "--workspace", str(repo3), "--findings-file", str(f2)],
            )
            self.assertEqual(rc2, 0, msg=out2)

        # Case 4 (True positive preserved — mejora.md §4): same-hunk swap
        # foo = unsafe() -> foo = safe() -> foo = unsafe() MUST still fire rc=42.
        with tempfile.TemporaryDirectory() as tmp4:
            repo4 = Path(tmp4)
            _init_git_repo(repo4)
            _commit_file(
                repo4,
                "src/handler.py",
                "def handle() -> str:\n"
                "    foo = unsafe()\n"
                "    return foo\n",
                "chore: baseline handler",
            )
            _run_cli(
                self.ctl, ["init", "--workspace", str(repo4), "--run-id", "tp-swap"]
            )
            c1 = _commit_file(
                repo4,
                "src/handler.py",
                "def handle() -> str:\n"
                "    foo = safe()\n"
                "    return foo\n",
                "fix(r1): use safe()",
            )
            f1 = repo4 / "r1.json"
            f1.write_text(
                json.dumps({"wave": "CRITICAL_HIGH", "commit_sha": c1, "findings": []}),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo4),
                        "--findings-file",
                        str(f1),
                    ],
                )[0],
                0,
            )
            c2 = _commit_file(
                repo4,
                "src/handler.py",
                "def handle() -> str:\n"
                "    foo = unsafe()\n"
                "    marker = 2\n"
                "    return f'{foo}:{marker}'\n",
                "fix(r2): revert safe() back to unsafe()",
            )
            f2 = repo4 / "r2.json"
            f2.write_text(
                json.dumps({"wave": "MEDIUM", "commit_sha": c2, "findings": []}),
                encoding="utf-8",
            )
            rc2, out2, _ = _run_cli(
                self.ctl,
                ["record-round", "--workspace", str(repo4), "--findings-file", str(f2)],
            )
            self.assertEqual(rc2, 42, msg=out2)
            self.assertIn("HUNK_REVERSAL", json.loads(out2)["breaker_reason"])

        # Case 5 (True positive preserved — mejora2.md _select_scenarios):
        # inverting condition inside the SAME function MUST still fire rc=42.
        with tempfile.TemporaryDirectory() as tmp5:
            repo5 = Path(tmp5)
            _init_git_repo(repo5)
            _commit_file(
                repo5,
                "src/runner.py",
                "def _select_scenarios(args: list[str]) -> list[str]:\n"
                '    if len(args) == 2 and args[0] == "--scenario":\n'
                "        return [args[1]]\n"
                "    return ['all']\n",
                "chore: baseline runner",
            )
            _run_cli(
                self.ctl,
                ["init", "--workspace", str(repo5), "--run-id", "tp-same-fn"],
            )
            c1 = _commit_file(
                repo5,
                "src/runner.py",
                "def _select_scenarios(args: list[str]) -> list[str]:\n"
                '    if len(args) >= 2 and "--scenario" in args:\n'
                "        return [args[1]]\n"
                "    return ['all']\n",
                "fix(r1): generalize scenario filter",
            )
            f1 = repo5 / "r1.json"
            f1.write_text(
                json.dumps({"wave": "MEDIUM", "commit_sha": c1, "findings": []}),
                encoding="utf-8",
            )
            self.assertEqual(
                _run_cli(
                    self.ctl,
                    [
                        "record-round",
                        "--workspace",
                        str(repo5),
                        "--findings-file",
                        str(f1),
                    ],
                )[0],
                0,
            )
            c2 = _commit_file(
                repo5,
                "src/runner.py",
                "def _select_scenarios(args: list[str]) -> list[str]:\n"
                '    if len(args) == 2 and args[0] == "--scenario":\n'
                "        return [args[1].strip()]\n"
                "    return ['all']\n",
                "fix(r2): invert condition back to R1 in _select_scenarios",
            )
            f2 = repo5 / "r2.json"
            f2.write_text(
                json.dumps({"wave": "MEDIUM", "commit_sha": c2, "findings": []}),
                encoding="utf-8",
            )
            rc2, out2, _ = _run_cli(
                self.ctl,
                ["record-round", "--workspace", str(repo5), "--findings-file", str(f2)],
            )
            self.assertEqual(rc2, 42, msg=out2)
            self.assertIn("HUNK_REVERSAL", json.loads(out2)["breaker_reason"])

        # Direct edge-case checks: bare ident filter, missing commit/file, pure-delete
        self.assertTrue(self.ctl._is_trivial_diff_line("policy,"))
        self.assertTrue(self.ctl._is_trivial_diff_line("ctx;"))
        self.assertFalse(self.ctl._is_trivial_diff_line("foo = safe()"))
        self.assertIsNone(
            self.ctl._read_commit_file_lines(Path(tmp5), None, "src/runner.py")
        )
        self.assertIsNone(
            self.ctl._read_commit_file_lines(Path(tmp5), "HEAD", "nonexistent.py")
        )
        self.assertFalse(
            self.ctl._has_reversed_hunks(
                {"added": [], "removed": ["enforceStrictTls(cfg)"]},
                {"added": ["enforceStrictTls(cfg)"], "removed": []},
                resulting_lines={"enforceStrictTls(cfg)"},
            )
        )


if __name__ == "__main__":
    unittest.main()
