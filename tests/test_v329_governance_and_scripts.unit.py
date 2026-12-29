# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for QA-11X v3.29.0 governance, security, chaos, migration & lint upgrades.

Covers REQ-005, REQ-006, REQ-008, REQ-009, REQ-010, REQ-011.
"""

from __future__ import annotations

import asyncio
import json
import random
import runpy
import socket
import subprocess
from pathlib import Path

import convergence_loop_ctl as clc
import cosign_sidecar as cs
import curia_tally as ct
import find_test_polluter as ftp
import lint_test_antipatterns as lta
import pytest
import socketless_chaos_proxy as scp
import sync_governance as sg
import verify_pg_migration_safety as pgm

REPO_ROOT = Path(__file__).resolve().parent.parent


def _init_git_repo(root: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(
        ["git", "config", "user.email", "qa@example.com"], cwd=root, check=True
    )
    subprocess.run(["git", "config", "user.name", "QA Bot"], cwd=root, check=True)


def test_req_005_convergence_override_poc_and_human_attestation(
    tmp_path: Path,
) -> None:
    """REQ-005: rejects trivial override_poc and unverified human-only overrides."""
    _init_git_repo(tmp_path)
    (tmp_path / "README.md").write_text("# Demo\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)

    assert (
        clc.main(["init", "--workspace", str(tmp_path), "--run-id", "run-01", "--json"])
        == 0
    )

    # Trivial override_poc rejected
    assert (
        clc.main(
            [
                "record-decision",
                "--workspace",
                str(tmp_path),
                "--topic-key",
                "t-1",
                "--category",
                "DESIGN_TRADEOFF",
                "--decision",
                "Use option A",
                "--rationale",
                "Verified benchmark rationale",
                "--resolver",
                "human",
                "--override-poc",
                "ok",
                "--json",
            ]
        )
        == 2
    )

    # Human-only security category without --human-attestation fails closed
    assert (
        clc.main(
            [
                "record-decision",
                "--workspace",
                str(tmp_path),
                "--topic-key",
                "sec-1",
                "--category",
                "SECURITY_CRITICAL_WAIVER",
                "--decision",
                "Keep strict TLS",
                "--rationale",
                "Mandatory security boundary",
                "--resolver",
                "human",
                "--json",
            ]
        )
        == 2
    )

    # Valid --human-attestation + verifiable --override-poc succeeds
    assert (
        clc.main(
            [
                "record-decision",
                "--workspace",
                str(tmp_path),
                "--topic-key",
                "sec-1",
                "--category",
                "SECURITY_CRITICAL_WAIVER",
                "--decision",
                "Keep strict TLS",
                "--rationale",
                "Mandatory security boundary",
                "--resolver",
                "human",
                "--human-attestation",
                "approved-by-sec-lead-2026",
                "--override-poc",
                "pytest tests/test_tls.py PASSED (commit abc1234)",
                "--json",
            ]
        )
        == 0
    )


def test_req_005_curia_sha256_integrity_chain_and_tamper_detection(
    tmp_path: Path,
) -> None:
    """REQ-005: curia_tally seals SHA-256 chain and detects tampering."""
    dilemma_file = tmp_path / "dilemma.json"
    dilemma_file.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "kind": "request",
                "payload": {
                    "topic_key": "arch.cache-layer",
                    "category": "DESIGN_TRADEOFF",
                    "round_number": 1,
                    "summary": "Select deterministic cache backend.",
                    "options": [
                        {
                            "id": "keydb",
                            "title": "Use KeyDB",
                            "pros": ["Multi-threaded Redis"],
                            "cons": ["Container memory"],
                            "breaking": False,
                        },
                        {
                            "id": "sqlite",
                            "title": "Use SQLite",
                            "pros": ["Zero infra"],
                            "cons": ["Single process"],
                            "breaking": False,
                        },
                    ],
                    "evidence": "src/cache.py:L12 contention",
                    "spec_refs": ["REQ-005"],
                    "roadmap_refs": ["M52"],
                    "affected_files": ["src/cache.py"],
                    "requires_human_only": False,
                },
            }
        ),
        encoding="utf-8",
    )
    assert (
        ct.main(
            [
                "prepare-docket",
                "--workspace",
                str(tmp_path),
                "--session-id",
                "curia-sec-01",
                "--input",
                "dilemma.json",
                "--panel-size",
                "3",
                "--subagent-capable",
                "true",
            ]
        )
        == 0
    )
    session_dir = tmp_path / ".agents" / ".cache" / "curia" / "curia-sec-01"
    docket = json.loads((session_dir / "docket.json").read_text(encoding="utf-8"))
    docket_sha = docket["docket_sha256"]
    assert len(docket_sha) == 64

    ballots_file = tmp_path / "ballots.json"
    ballots_file.write_text(
        json.dumps(
            {
                "panel_size": 3,
                "docket_sha256": docket_sha,
                "ballots": [
                    {
                        "seat_id": "architecture-minimalist",
                        "rank_order": ["keydb", "sqlite"],
                        "confidence": 0.9,
                        "evidence_refs": ["src/cache.py:L12"],
                        "strongest_counterargument": "SQLite is simpler.",
                        "rationale": "KeyDB handles pubsub.",
                        "blocking_objection": None,
                    },
                    {
                        "seat_id": "security-adversary",
                        "rank_order": ["keydb", "sqlite"],
                        "confidence": 0.85,
                        "evidence_refs": ["SECURITY.md"],
                        "strongest_counterargument": "Local file avoids sockets.",
                        "rationale": "KeyDB ACL verified.",
                        "blocking_objection": None,
                    },
                    {
                        "seat_id": "runtime-verifier",
                        "rank_order": ["keydb", "sqlite"],
                        "confidence": 0.8,
                        "evidence_refs": ["Makefile"],
                        "strongest_counterargument": "Less RAM.",
                        "rationale": "Zero new images.",
                        "blocking_objection": None,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    assert (
        ct.main(
            [
                "tally",
                "--workspace",
                str(tmp_path),
                "--session-id",
                "curia-sec-01",
                "--ballots",
                "ballots.json",
                "--subagent-capable",
                "true",
            ]
        )
        == 0
    )
    verdict_path = session_dir / "verdict.json"
    verdict = json.loads(verdict_path.read_text(encoding="utf-8"))
    assert len(verdict["session_integrity_sha256"]) == 64
    assert verdict["docket_sha256"] == docket_sha

    # Tamper with verdict decision -> export-ledger MUST fail closed with rc=2
    verdict["decision"] = "Tampered unauthorized decision"
    verdict_path.write_text(json.dumps(verdict), encoding="utf-8")
    assert (
        ct.main(
            [
                "export-ledger",
                "--workspace",
                str(tmp_path),
                "--session-id",
                "curia-sec-01",
                "--output",
                "out.json",
            ]
        )
        == 2
    )
    # Missing session_integrity_sha256 is tolerated for backward compatibility
    ct._verify_verdict_integrity({"decision": "legacy"})

    # Tampered docket.json -> tally fails closed with DOCKET_TAMPERED (rc=2)
    docket["dilemmas"][0]["summary"] = "Tampered docket summary"
    (session_dir / "docket.json").write_text(json.dumps(docket), encoding="utf-8")
    assert (
        ct.main(
            [
                "tally",
                "--workspace",
                str(tmp_path),
                "--session-id",
                "curia-sec-01",
                "--ballots",
                "ballots.json",
                "--subagent-capable",
                "true",
            ]
        )
        == 2
    )


def test_req_006_socketless_chaos_proxy_and_rule_zero_compose_hardening() -> None:
    """REQ-006: live socketless proxy loopback and zero SYS_PTRACE/docker.sock."""

    async def _run_proxy_roundtrip() -> bytes:
        async def _echo(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            data = await reader.read(1024)
            writer.write(b"ECHO:" + data)
            await writer.drain()
            writer.close()

        upstream = await asyncio.start_server(_echo, "127.0.0.1", 0)
        up_port = int(upstream.sockets[0].getsockname()[1])
        rng = random.Random(11)
        proxy = await asyncio.start_server(
            lambda r, w: scp._handle_client(r, w, "127.0.0.1", up_port, rng, 1, 1, 0.0),
            "127.0.0.1",
            0,
        )
        proxy_port = int(proxy.sockets[0].getsockname()[1])
        try:
            r, w = await asyncio.open_connection("127.0.0.1", proxy_port)
            w.write(b"ping")
            await w.drain()
            w.write_eof()
            reply = await r.read(1024)
            w.close()
            return reply
        finally:
            proxy.close()
            upstream.close()
            await proxy.wait_closed()
            await upstream.wait_closed()

    assert asyncio.run(_run_proxy_roundtrip()) == b"ECHO:ping"
    assert scp._env_int("QA_NONEXISTENT_INT", 42) == 42
    assert scp._env_float("QA_NONEXISTENT_FLOAT", 0.25) == 0.25

    for stack in ("fastapi", "python"):
        qa_yml = (REPO_ROOT / stack / "docker-compose.qa.yml").read_text("utf-8")
        assert "SYS_PTRACE" not in qa_yml, stack
        assert "seccomp:unconfined" not in qa_yml, stack
        assert "py-spy" not in qa_yml, stack
    vue_yml = (REPO_ROOT / "vue3" / "docker-compose.qa.yml").read_text("utf-8")
    assert "/tmp/.corepack-bin" not in vue_yml


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _DummyWriter:
    def __init__(self, closing: bool, can_eof: bool) -> None:
        self._closing = closing
        self._can_eof = can_eof
        self.closed = False

    def is_closing(self) -> bool:
        return self._closing

    def can_write_eof(self) -> bool:
        return self._can_eof

    def write_eof(self) -> None:
        pass

    def close(self) -> None:
        self.closed = True

    def write(self, _data: bytes) -> None:
        pass

    async def drain(self) -> None:
        pass


class _ResetReader:
    async def read(self, _n: int) -> bytes:
        raise ConnectionResetError("reset")


class _ChunkReader:
    def __init__(self) -> None:
        self._done = False

    async def read(self, _n: int) -> bytes:
        if self._done:
            return b""
        self._done = True
        return b"payload"


async def _exercise_chaos_proxy_helpers() -> None:
    rng = random.Random(1)
    await scp._maybe_inject_delay(rng, 0, 0)
    w_closing = _DummyWriter(closing=True, can_eof=False)
    scp._half_close_writer(w_closing)  # type: ignore[arg-type]
    assert not w_closing.closed
    w_no_eof = _DummyWriter(closing=False, can_eof=False)
    scp._half_close_writer(w_no_eof)  # type: ignore[arg-type]
    assert w_no_eof.closed

    w_drop = _DummyWriter(closing=False, can_eof=False)
    await scp._pipe_stream(_ChunkReader(), w_drop, rng, 0, 0, 1.0)  # type: ignore[arg-type]
    assert w_drop.closed

    w_err = _DummyWriter(closing=False, can_eof=False)
    await scp._pipe_stream(_ResetReader(), w_err, rng, 0, 0, 0.0)  # type: ignore[arg-type]
    assert w_err.closed

    unused_port = _pick_free_port()
    w_refused = _DummyWriter(closing=False, can_eof=False)
    await scp._handle_client(
        _ChunkReader(),  # type: ignore[arg-type]
        w_refused,  # type: ignore[arg-type]
        "127.0.0.1",
        unused_port,
        rng,
        0,
        0,
        0.0,
    )
    assert w_refused.closed


async def _instant_event_wait(self: asyncio.Event) -> bool:
    return True


def test_req_006_socketless_chaos_proxy_edge_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-006: covers env parsing, drop_rate, EOF fallback & _serve."""
    monkeypatch.setenv("CHAOS_DELAY_MS", "5")
    monkeypatch.setenv("CHAOS_DROP_RATE", "0.5")
    assert scp._env_int("CHAOS_DELAY_MS", 0) == 5
    assert scp._env_float("CHAOS_DROP_RATE", 0.0) == 0.5

    asyncio.run(_exercise_chaos_proxy_helpers())

    listen_port = _pick_free_port()
    monkeypatch.setenv("CHAOS_LISTEN_HOST", "127.0.0.1")
    monkeypatch.setenv("CHAOS_LISTEN_PORT", str(listen_port))
    monkeypatch.setenv("CHAOS_UPSTREAM_HOST", "127.0.0.1")
    monkeypatch.setenv("CHAOS_UPSTREAM_PORT", str(_pick_free_port()))
    monkeypatch.setenv("CHAOS_DURATION_SEC", "1")
    assert scp.main() == 0

    monkeypatch.setenv("CHAOS_LISTEN_PORT", str(_pick_free_port()))
    monkeypatch.setenv("CHAOS_DURATION_SEC", "0")
    monkeypatch.setattr(asyncio.Event, "wait", _instant_event_wait)
    with pytest.raises(SystemExit) as exc_info:
        runpy.run_module("socketless_chaos_proxy", run_name="__main__")
    assert exc_info.value.code == 0


def test_req_008_find_test_polluter_victim_binary_and_linear(tmp_path: Path) -> None:
    """REQ-008: bisects in-memory/DB victim polluter in O(log N) and linear mode."""
    tests = [f"tests/test_{i}.py" for i in range(8)]
    for rel in tests:
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("def test_ok(): pass\n", encoding="utf-8")
    victim = "tests/test_7.py"
    culprit = "tests/test_3.py"

    def _runner(batch: list[str]) -> int:
        return 1 if culprit in batch and victim in batch else 0

    res_bin = ftp.find_victim_polluter(tmp_path, victim, tests, _runner, linear=False)
    assert res_bin.status == "FOUND"
    assert res_bin.polluter == culprit
    assert res_bin.runs_executed <= 6

    res_lin = ftp.find_victim_polluter(tmp_path, victim, tests, _runner, linear=True)
    assert res_lin.status == "FOUND"
    assert res_lin.polluter == culprit

    res_clean = ftp.find_victim_polluter(tmp_path, victim, tests, lambda _b: 0)
    assert res_clean.status == "CLEAN"

    res_lin_clean = ftp.find_victim_polluter(
        tmp_path, victim, tests, lambda _b: 0, linear=True
    )
    assert res_lin_clean.status == "CLEAN"

    res_pre = ftp.find_victim_polluter(tmp_path, victim, tests, lambda _b: 1)
    assert res_pre.status == "PREEXISTING"

    res_none = ftp.find_victim_polluter(tmp_path, victim, [victim], lambda _b: 0)
    assert res_none.status == "NO_TESTS"

    assert (
        ftp.main(
            [
                "--root",
                str(tmp_path),
                "--victim",
                victim,
                "--glob",
                "tests/test_*.py",
                "--cmd-template",
                "python3 -c 'import sys' {tests}",
                "--json",
            ]
        )
        == 0
    )


def test_req_009_alembic_downgrade_lock_timeout_and_cosign_supply_chain(
    tmp_path: Path,
) -> None:
    """REQ-009: verifies Alembic downgrade/lock_timeout and SLSA/repro/OpenVEX."""
    _init_git_repo(tmp_path)
    mig_dir = tmp_path / "alembic" / "versions"
    mig_dir.mkdir(parents=True)

    # Empty downgrade + missing lock_timeout -> flagged
    bad_mig = mig_dir / "001_bad.py"
    bad_mig.write_text(
        "from alembic import op\n"
        "def upgrade():\n"
        "    op.create_index('ix_a', 't', ['c'], postgresql_concurrently=True)\n"
        "def downgrade():\n"
        "    pass\n",
        encoding="utf-8",
    )
    findings = pgm._inspect_alembic_ast(
        bad_mig,
        "alembic/versions/001_bad.py",
        tmp_path,
        squawk_bin="squawk",
        config_path=None,
    )
    rule_ids = {f.rule_id for f in findings}
    assert "missing-downgrade-implementation" in rule_ids
    assert "missing-lock-timeout" in rule_ids

    # Irreversible pragma + lock_timeout -> clean
    ok_mig = mig_dir / "002_ok.py"
    ok_mig.write_text(
        "from alembic import op\n"
        "def upgrade():\n"
        "    op.execute(\"SET LOCAL lock_timeout = '3s'\")\n"
        "    op.create_index('ix_b', 't', ['c'], postgresql_concurrently=True)\n"
        "def downgrade():\n"
        "    # qa-11x-irreversible-ok: destructive archive table purge\n"
        "    pass\n",
        encoding="utf-8",
    )
    ok_findings = pgm._inspect_alembic_ast(
        ok_mig,
        "alembic/versions/002_ok.py",
        tmp_path,
        squawk_bin="squawk",
        config_path=None,
    )
    assert ok_findings == []

    # Cosign sidecar: reproducible builds, SLSA v1.0 offline provenance, OpenVEX
    a = tmp_path / "a.tar"
    b = tmp_path / "b.tar"
    c = tmp_path / "c.tar"
    a.write_bytes(b"deterministic-build")
    b.write_bytes(b"deterministic-build")
    c.write_bytes(b"drifted-build")
    assert (
        cs.main(
            [
                "verify-reproducible",
                "--build-a",
                str(a),
                "--build-b",
                str(b),
                "--workspace",
                str(tmp_path),
            ]
        )
        == 0
    )
    assert (
        cs.main(
            [
                "verify-reproducible",
                "--build-a",
                str(a),
                "--build-b",
                str(c),
                "--workspace",
                str(tmp_path),
            ]
        )
        == 1
    )

    digest_hex = cs._sha256_file(a).removeprefix("sha256:")
    prov = tmp_path / "prov.intoto.jsonl"
    prov.write_text(
        json.dumps(
            {
                "_type": cs.INTOTO_STATEMENT_TYPE,
                "subject": [{"name": "a.tar", "digest": {"sha256": digest_hex}}],
                "predicateType": cs.SLSA_V1_PREDICATE_TYPE,
                "predicate": {
                    "runDetails": {"builder": {"id": "https://qa-11x.local/builder/v1"}}
                },
            }
        ),
        encoding="utf-8",
    )
    assert (
        cs.main(
            [
                "verify-provenance",
                "--artifact",
                str(a),
                "--provenance",
                str(prov),
                "--allowed-builder",
                "https://qa-11x.local/builder/v1",
                "--workspace",
                str(tmp_path),
            ]
        )
        == 0
    )
    assert (
        cs.main(
            [
                "verify-provenance",
                "--artifact",
                str(c),
                "--provenance",
                str(prov),
                "--workspace",
                str(tmp_path),
            ]
        )
        == 1
    )

    graph = tmp_path / "graph.json"
    graph.write_text(
        json.dumps(
            {"nodes": [{"id": "src/xml_parser.py::parse_xml", "name": "parse_xml"}]}
        ),
        encoding="utf-8",
    )
    vex_bad = tmp_path / "bad.openvex.json"
    vex_bad.write_text(
        json.dumps(
            {
                "statements": [
                    {
                        "vulnerability": {"name": "CVE-2026-9999"},
                        "status": "not_affected",
                        "products": [
                            {"@id": "pkg:pypi/xml_parser@1.0.0", "symbol": "parse_xml"}
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert (
        cs.main(
            [
                "verify-vex-reachability",
                "--vex",
                str(vex_bad),
                "--graph",
                str(graph),
                "--workspace",
                str(tmp_path),
            ]
        )
        == 1
    )

    vex_ok = tmp_path / "ok.openvex.json"
    vex_ok.write_text(
        json.dumps(
            {
                "statements": [
                    {
                        "vulnerability": {"name": "CVE-2026-0001"},
                        "status": "not_affected",
                        "products": [{"symbol": "unused_legacy_helper"}],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert (
        cs.main(
            [
                "verify-vex-reachability",
                "--vex",
                str(vex_ok),
                "--graph",
                str(graph),
                "--workspace",
                str(tmp_path),
            ]
        )
        == 0
    )


def test_req_009_cosign_sidecar_and_sync_governance_edge_paths(
    tmp_path: Path,
) -> None:
    """Covers cosign_sidecar guards and sync_governance schema digest."""
    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")

    with pytest.raises(cs.CosignSidecarError):
        cs._load_json_strict(outside, "prov", ws)
    with pytest.raises(cs.CosignSidecarError):
        cs._load_json_strict(ws / "missing.json", "prov", ws)
    with pytest.raises(cs.CosignSidecarError):
        cs._assert_workspace_file(outside, "art", ws)
    with pytest.raises(cs.CosignSidecarError):
        cs._assert_workspace_file(ws / "missing.bin", "art", ws)

    art = ws / "art.bin"
    art.write_bytes(b"ok")
    arr_prov = ws / "arr.json"
    arr_prov.write_text("[]", encoding="utf-8")
    rc, payload = cs.verify_slsa_provenance_offline(art, arr_prov, workspace=ws)
    assert rc == 1 and payload["status"] == "INVALID_PROVENANCE"

    graph_mixed = ws / "graph.json"
    graph_mixed.write_text(
        json.dumps({"nodes": ["ignore-str", {"id": "mod::fn"}]}), encoding="utf-8"
    )
    vex_mixed = ws / "vex.json"
    vex_mixed.write_text(
        json.dumps(
            {
                "statements": [
                    {"status": "affected", "products": ["pkg:a"]},
                    {
                        "status": "not_affected",
                        "vulnerability": "CVE-2026-1111",
                        "products": ["pkg:safe/other", 123],
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    rc_v, _ = cs.verify_openvex_reachability(vex_mixed, graph_mixed, workspace=ws)
    assert rc_v == 0

    with pytest.raises(cs.CosignSidecarError):
        cs.verify_openvex_reachability(arr_prov, graph_mixed, workspace=ws)

    # sync_governance.compute_mcp_tools_schema_sha256 edge paths
    assert sg.compute_mcp_tools_schema_sha256(ws) is None
    existing_man = {
        "schema_version": "1.0",
        "blueprint_version": "3.29.0",
        "mcp_tools_schema_sha256": "a" * 64,
    }
    built = sg.build_expected_manifest(ws, existing_man, "2026-12-29T00:00:00Z")
    assert built["mcp_tools_schema_sha256"] == "a" * 64

    mcp_dir = ws / "mcp-server"
    mcp_dir.mkdir()
    (mcp_dir / "tools-schemas.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError):
        sg.compute_mcp_tools_schema_sha256(ws)
    (mcp_dir / "tools-schemas.json").write_text('[{"name": 123}]', encoding="utf-8")
    with pytest.raises(ValueError):
        sg.compute_mcp_tools_schema_sha256(ws)


def test_req_010_and_req_011_ui_antipatterns_and_iac_finops_policy(
    tmp_path: Path,
) -> None:
    """REQ-010 & REQ-011: validates QA-UI-ANTI-006/007 and iac/policy/finops.rego."""
    bad_vrt = tmp_path / "bad.e2e.ts"
    bad_vrt.write_text(
        "test('snap', async ({ page }) => {\n"
        "  await expect(page).toHaveScreenshot('home.png');\n"
        "});\n",
        encoding="utf-8",
    )
    bad_clock = tmp_path / "dst.spec.ts"
    bad_clock.write_text(
        "test('dst starts_at window', () => {\n"
        "  const now = new Date();\n"
        "  expect(now).toBeDefined();\n"
        "});\n",
        encoding="utf-8",
    )
    good_spec = tmp_path / "good.e2e.ts"
    good_spec.write_text(
        "test('deterministic dst starts_at', async ({ page }) => {\n"
        "  await page.clock.install();\n"
        "  const now = new Date();\n"
        "  await expect(page).toHaveScreenshot('h.png', { animations: 'disabled' });\n"
        "});\n",
        encoding="utf-8",
    )
    v_vrt = lta._audit_single_file(bad_vrt, tmp_path, [])
    v_clock = lta._audit_single_file(bad_clock, tmp_path, [])
    v_good = lta._audit_single_file(good_spec, tmp_path, [])
    assert any(v.rule_id == "QA-UI-ANTI-006" for v in v_vrt)
    assert any(v.rule_id == "QA-UI-ANTI-007" for v in v_clock)
    assert not any(v.rule_id in {"QA-UI-ANTI-006", "QA-UI-ANTI-007"} for v in v_good)
    assert lta._first_matching_line("no match here", lta.RE_VRT_SCREENSHOT) is None

    finops = REPO_ROOT / "iac" / "policy" / "finops.rego.example"
    assert finops.is_file()
    rego_text = finops.read_text(encoding="utf-8")
    assert "package main" in rego_text
    assert "deny contains msg" in rego_text
