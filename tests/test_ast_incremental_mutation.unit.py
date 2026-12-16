# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Pruebas unitarias para mutación incremental AST y atestación (M46 REQ-001..006)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / ".agents" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import _budgets as budgets  # noqa: E402
import generate_pr_verdict as gpv  # noqa: E402
import select_tests_by_blast_radius as selector  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent


def _write_graph(
    workspace: Path, nodes: list[dict[str, Any]], links: list[dict[str, Any]]
) -> Path:
    graph_path = workspace / "graphify-out" / "graph.json"
    graph_path.parent.mkdir(parents=True, exist_ok=True)
    graph_path.write_text(
        json.dumps({"nodes": nodes, "links": links}), encoding="utf-8"
    )
    return graph_path


def test_req_001_incremental_mutation_targets_diff_plus_one_hop_only(
    tmp_path: Path,
) -> None:
    """REQ-001: diff + 1-hop direct callers; excludes 2-hop, tests and docs."""
    graph_path = _write_graph(
        tmp_path,
        nodes=[
            {"id": "calc", "source_file": "src/billing/calc.py"},
            {"id": "svc", "source_file": "src/billing/service.py"},
            {"id": "api", "source_file": "src/billing/router.py"},
            {"id": "tst", "source_file": "tests/test_calc.py"},
        ],
        links=[
            {"source": "svc", "target": "calc", "relation": "calls"},
            {"source": "api", "target": "svc", "relation": "calls"},
            {"source": "tst", "target": "calc", "relation": "calls"},
            {"source": "api", "target": "calc", "relation": "documented_in"},
        ],
    )
    res = selector.compute_mutation_targets(
        event="pull_request",
        changed_files=["src/billing/calc.py", "tests/test_calc.py", "README.md"],
        graph_path=graph_path,
        branch="feat/billing-calc",
        workspace=tmp_path,
    )
    assert res["mode"] == "incremental"
    assert res["escalation_reasons"] == []
    assert res["files"] == ["src/billing/calc.py", "src/billing/service.py"]
    assert res["changed_production_files"] == ["src/billing/calc.py"]
    assert res["direct_caller_files"] == ["src/billing/service.py"]
    assert res["direct_callers_count"] == 2
    assert res["min_msi_pct"] == 80


def test_req_002_fail_closed_escalation_triggers_to_full(tmp_path: Path) -> None:
    """REQ-002: callers>=5, security path, missing graph, protected branch, --full."""
    nodes = [{"id": "core", "source_file": "src/core.py"}]
    links = []
    for idx in range(5):
        nodes.append({"id": f"c{idx}", "source_file": f"src/caller_{idx}.py"})
        links.append({"source": f"c{idx}", "target": "core", "relation": "calls"})
    graph_path = _write_graph(tmp_path, nodes, links)

    res_callers = selector.compute_mutation_targets(
        event="pull_request",
        changed_files=["src/core.py"],
        graph_path=graph_path,
        branch="feat/core",
        workspace=tmp_path,
    )
    assert res_callers["mode"] == "full"
    assert res_callers["files"] == []
    assert any("direct_callers_gte_5" in r for r in res_callers["escalation_reasons"])

    small_graph = _write_graph(
        tmp_path,
        nodes=[{"id": "a", "source_file": "src/auth/login.py"}],
        links=[],
    )
    res_sec = selector.compute_mutation_targets(
        event="pull_request",
        changed_files=["src/auth/login.py"],
        graph_path=small_graph,
        branch="feat/login",
        workspace=tmp_path,
    )
    assert res_sec["mode"] == "full"
    assert "security_or_critical_path" in res_sec["escalation_reasons"]

    for branch in ("main", "master", "release/v1.1.0"):
        res_br = selector.compute_mutation_targets(
            event="pull_request",
            changed_files=["src/billing/calc.py"],
            graph_path=small_graph,
            branch=branch,
            workspace=tmp_path,
        )
        assert res_br["mode"] == "full"
        assert any(
            r.startswith("protected_branch:") for r in res_br["escalation_reasons"]
        )

    res_missing = selector.compute_mutation_targets(
        event="pull_request",
        changed_files=["src/billing/calc.py"],
        graph_path=tmp_path / "graphify-out" / "missing.json",
        branch="feat/x",
        workspace=tmp_path,
    )
    assert res_missing["mode"] == "full"
    assert "missing_or_corrupt_graph" in res_missing["escalation_reasons"]

    res_flag = selector.compute_mutation_targets(
        event="pull_request",
        changed_files=["src/billing/calc.py"],
        graph_path=small_graph,
        branch="feat/x",
        force_full=True,
        workspace=tmp_path,
    )
    assert res_flag["mode"] == "full"
    assert "explicit_full_flag" in res_flag["escalation_reasons"]


def test_req_003_and_req_005_budgets_untouched_and_blueprint_makefiles_wired() -> None:
    """REQ-003 & REQ-005: _budgets.py thresholds intact and 9 stack Makefiles wired."""
    assert budgets.HIGH_BLAST_CALLERS_THRESHOLD == 15
    assert budgets.MODERATE_BLAST_CALLERS_THRESHOLD == 5
    stacks = (
        "node-backend",
        "react-frontend",
        "vue3",
        "python",
        "fastapi",
        "java",
        "rust",
        "go",
        "dotnet",
    )
    for stack in stacks:
        text = (REPO_ROOT / stack / "Makefile.example").read_text(encoding="utf-8")
        assert "QA_MUTATION_MODE" in text
        assert "--emit-mutation-targets" in text


def _init_temp_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(
        ["git", "config", "user.email", "qa@example.test"], cwd=repo, check=True
    )
    subprocess.run(["git", "config", "user.name", "QA Tester"], cwd=repo, check=True)
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    head = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=repo, text=True
    ).strip()
    tree = subprocess.check_output(
        ["git", "rev-parse", "HEAD^{tree}"], cwd=repo, text=True
    ).strip()
    ev = repo / ".agents" / ".qa-evidence.json"
    ev.parent.mkdir(parents=True, exist_ok=True)
    ev.write_text(
        json.dumps(
            {
                "stages": {
                    "unit": {
                        "status": "PASSED",
                        "git_head_sha": head,
                        "git_tree_sha": tree,
                        "worktree_clean": True,
                        "code_fingerprint": None,
                        "timestamp": "2026-12-16T12:00:00Z",
                    }
                }
            }
        ),
        encoding="utf-8",
    )


def test_req_004_and_req_006_conditional_mutation_attestation_and_fail_closed(
    tmp_path: Path,
) -> None:
    """REQ-004 & REQ-006: omits mutation fields when absent; emits when valid."""
    repo = tmp_path / "repo"
    _init_temp_git_repo(repo)

    schema_file = (
        REPO_ROOT / ".agents" / "schemas" / "pr-verdict-attestation.v1.schema.json"
    )
    schema = json.loads(schema_file.read_text(encoding="utf-8"))
    assert "mutation_msi_pct" in schema["properties"]
    assert "mutation_mode" in schema["properties"]
    assert "mutation_msi_pct" not in schema["required"]
    assert "mutation_mode" not in schema["required"]

    inputs = gpv.VerdictInputs(
        workspace=repo,
        base_ref=None,
        reports_dir=".agents/.cache/coverage",
        junit_xml=None,
        telemetry_json=None,
        defects_json=None,
        expected_head_sha=None,
        expected_tree_sha=None,
        timestamp="2026-12-16T12:00:00Z",
        report_only=True,
    )
    out_md = ".agents/artifacts/PR_VERDICT.md"
    out_json = ".agents/artifacts/pr_verdict_attestation.json"

    _, att_absent, _ = gpv.generate_pr_verdict(inputs, out_md, out_json)
    assert "mutation_msi_pct" not in att_absent
    assert "mutation_mode" not in att_absent

    mut_file = repo / ".agents" / ".cache" / "mutation-summary.json"
    mut_file.parent.mkdir(parents=True, exist_ok=True)
    mut_file.write_text(
        json.dumps({"mutation_msi_pct": 88.456, "mutation_mode": "incremental"}),
        encoding="utf-8",
    )
    _, att_present, md_present = gpv.generate_pr_verdict(inputs, out_md, out_json)
    assert att_present["mutation_msi_pct"] == 88.46
    assert att_present["mutation_mode"] == "incremental"
    assert "Mutación AST" in md_present

    bad_payloads = (
        '{"mutation_msi_pct": 120.0, "mutation_mode": "full"}',
        '{"mutation_msi_pct": 85.0, "mutation_mode": "partial"}',
        '{"mutation_msi_pct": 85.0, "mutation_msi_pct": 85.0, "mutation_mode": "full"}',
        '["not-an-object"]',
        '{"mutation_msi_pct": true, "mutation_mode": "full"}',
    )
    for bad_raw in bad_payloads:
        mut_file.write_text(bad_raw, encoding="utf-8")
        with pytest.raises(gpv.VerdictDivergenceError):
            gpv.generate_pr_verdict(inputs, out_md, out_json)


def test_req_002_graph_symlink_corrupt_json_and_git_oserror(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-002: symlinked/corrupt graph.json and subprocess OSError fail closed."""
    outside = tmp_path / "outside.json"
    outside.write_text('{"nodes": [], "links": []}', encoding="utf-8")
    ws = tmp_path / "ws"
    gdir = ws / "graphify-out"
    gdir.mkdir(parents=True)
    sym_graph = gdir / "graph.json"
    sym_graph.symlink_to(outside)

    sym_res = selector.compute_mutation_targets(
        event="pull_request",
        changed_files=["src/calc.py"],
        graph_path=Path("graphify-out/graph.json"),
        branch="feat/calc",
        workspace=ws,
    )
    assert sym_res["mode"] == "full"
    assert "missing_or_corrupt_graph" in sym_res["escalation_reasons"]

    sym_graph.unlink()
    sym_graph.write_text("{corrupt-json", encoding="utf-8")
    bad_res = selector.compute_mutation_targets(
        event="pull_request",
        changed_files=["src/calc.py"],
        graph_path=Path("graphify-out/graph.json"),
        branch="feat/calc",
        workspace=ws,
    )
    assert bad_res["mode"] == "full"
    assert "missing_or_corrupt_graph" in bad_res["escalation_reasons"]

    def _raise_oserror(*_args: object, **_kwargs: object) -> object:
        raise OSError("git missing")

    monkeypatch.setattr(subprocess, "run", _raise_oserror)
    assert selector._resolve_current_branch(ws, None) == ""
