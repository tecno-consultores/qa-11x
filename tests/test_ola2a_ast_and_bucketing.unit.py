# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for Ola 2A AST fixture filtering, bucketing, and secret redaction."""

from __future__ import annotations

from pathlib import Path

import inspect_blast_radius
import verify_topological_health
from _common import is_fixture_subtree, redact_secrets, resolve_module_bucket


def test_con07_fixture_subtrees_excluded_from_ast_discovery(tmp_path: Path) -> None:
    """CON-07: scenarios/, tests/lab/, and fixtures/ graphs must not pollute AST."""
    assert is_fixture_subtree("scenarios/01-trap") is True
    assert is_fixture_subtree("tests/lab/fixtures/nominal") is True
    assert is_fixture_subtree("packages/app/fixtures/sample") is True
    assert is_fixture_subtree("backend/src/qa_hub") is False
    assert is_fixture_subtree("") is False

    (tmp_path / "graphify-out").mkdir(parents=True)
    (tmp_path / "graphify-out" / "graph.json").write_text(
        '{"nodes":[],"links":[]}', encoding="utf-8"
    )
    (tmp_path / "scenarios" / "01-trap" / "graphify-out").mkdir(parents=True)
    (tmp_path / "scenarios" / "01-trap" / "graphify-out" / "graph.json").write_text(
        '{"nodes":[],"links":[]}', encoding="utf-8"
    )
    lab_graph_dir = tmp_path / "tests" / "lab" / "fixtures" / "nominal" / "graphify-out"
    lab_graph_dir.mkdir(parents=True)
    (lab_graph_dir / "graph.json").write_text(
        '{"nodes":[],"links":[]}', encoding="utf-8"
    )

    topo_graphs = verify_topological_health.find_graph_files(tmp_path)
    blast_graphs = inspect_blast_radius.find_graph_files(tmp_path)
    assert [p.relative_to(tmp_path).as_posix() for p in topo_graphs] == [
        "graphify-out/graph.json"
    ]
    assert [p.relative_to(tmp_path).as_posix() for p in blast_graphs] == [
        "graphify-out/graph.json"
    ]


def test_con14_deep_package_bucketing_exposes_subpackages() -> None:
    """CON-14: <svc>/src/<pkg>/<subpkg> and src/<pkg>/<subpkg> keep granular buckets."""
    assert resolve_module_bucket("README.md") == "(root)"
    assert (
        resolve_module_bucket("backend/src/qa_hub/services/repo_service.py")
        == "backend/src/qa_hub/services"
    )
    assert (
        resolve_module_bucket("backend/src/qa_hub/main.py")
        == "backend/src/qa_hub"
    )
    assert (
        resolve_module_bucket("src/compliance_bundle/_verify_archive.py")
        == "src/compliance_bundle"
    )
    assert (
        resolve_module_bucket("src/fleet_sync/sub/client.py")
        == "src/fleet_sync/sub"
    )
    assert resolve_module_bucket("core/sarif_to_ci.py") == "core"
    assert (
        verify_topological_health._module_key_from_source(
            "backend/src/qa_hub/services/ingest_service.py"
        )
        == "backend/src/qa_hub/services"
    )
    assert (
        inspect_blast_radius._module_key_from_path(
            "backend/src/qa_hub/security/vault.py"
        )
        == "backend/src/qa_hub/security"
    )


def test_con30_redact_secrets_direct_unit_contract() -> None:
    """CON-30: Direct unit tests for high fan-in redact_secrets helper."""
    fake_ghp = "ghp" + "_" + "12345678901234567890"
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    raw = (
        "Bearer eyJ01234567890123456 "
        "postgres://user:s3cr3t@db.internal/app "
        f"{fake_ghp} "
        f"{fake_aws} "
        "--token supersecretval"
    )
    cleaned = redact_secrets(raw)
    leaked_tokens = (
        "eyJ01234567890123456",
        "s3cr3t",
        "ghp" + "_",
        fake_aws,
        "supersecretval",
    )
    for leaked in leaked_tokens:
        assert leaked not in cleaned
    assert "[REDACTED]" in cleaned
