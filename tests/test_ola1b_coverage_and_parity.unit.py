# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Tests de regresión Ola 1B.3b para verify_diff_coverage y generate_pr_verdict."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / ".agents" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import _api_parity_frameworks as apf  # noqa: E402
import _api_parity_web_frameworks as apw  # noqa: E402
import generate_pr_verdict as gpv  # noqa: E402
import verify_diff_coverage as vdc  # noqa: E402
import verify_no_orphan_api_endpoints as vna  # noqa: E402


def test_r016_verify_diff_coverage_allows_known_jacoco_cobertura_dtd_and_blocks_xxe(
    tmp_path: Path,
) -> None:
    """R-016: allowlist DTD JaCoCo/Cobertura sin abrir SYSTEM externo ni <!ENTITY."""
    src_file = tmp_path / "src" / "main" / "java" / "App.java"
    src_file.parent.mkdir(parents=True)
    src_file.write_text("class App { int x() { return 1; } }\n", encoding="utf-8")

    jacoco_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd">\n'
        '<report name="demo"><package name="">'
        '<sourcefile name="App.java"><line nr="1" mi="0" ci="1" mb="0" cb="0"/>'
        "</sourcefile></package></report>\n"
    )
    cov_map: dict[str, vdc.FileCoverageData] = {}
    vdc.parse_cobertura_xml(jacoco_xml, tmp_path, cov_map, "java-jacoco")
    assert "src/main/java/App.java" in cov_map

    cobertura_xml = (
        '<?xml version="1.0" ?>\n'
        '<!DOCTYPE coverage SYSTEM '
        '"http://cobertura.sourceforge.net/xml/coverage-04.dtd">\n'
        '<coverage><packages><package><classes>'
        '<class filename="src/main/java/App.java"><lines>'
        '<line number="1" hits="1"/>'
        "</lines></class></classes></package></packages></coverage>\n"
    )
    cov_map_2: dict[str, vdc.FileCoverageData] = {}
    vdc.parse_cobertura_xml(cobertura_xml, tmp_path, cov_map_2, "cobertura")
    assert "src/main/java/App.java" in cov_map_2

    evil_system_dtd = (
        '<!DOCTYPE report SYSTEM "http://evil.invalid/ssrf.dtd">'
        '<report name="x"/>'
    )
    with pytest.raises(vdc.SecurityValidationError):
        vdc.parse_cobertura_xml(evil_system_dtd, tmp_path, {}, "evil")

    evil_entity_dtd = (
        '<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd" '
        '[<!ENTITY xxe SYSTEM "file:///etc/passwd">]><report/>'
    )
    with pytest.raises(vdc.SecurityValidationError):
        vdc.parse_cobertura_xml(evil_entity_dtd, tmp_path, {}, "evil2")


def test_r016_verify_diff_coverage_cli_without_pythonpath_and_go_out_in_verdict(
    tmp_path: Path,
) -> None:
    """R-016: sys.path bootstrap sin PYTHONPATH, untracked con --base-ref y *.out."""
    proc = subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / "verify_diff_coverage.py"), "--help"],
        cwd=tmp_path,
        env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    reports = tmp_path / ".agents" / ".cache" / "coverage"
    reports.mkdir(parents=True)
    (reports / "go-coverage.out").write_text("mode: set\n", encoding="utf-8")
    assert gpv._has_coverage_reports(tmp_path, ".agents/.cache/coverage") is True

    # Git repo with --base-ref + untracked productive file
    subprocess.run(["git", "init", "-b", "main"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "config", "user.email", "qa@test.local"], cwd=tmp_path, check=True
    )
    subprocess.run(["git", "config", "user.name", "QA"], cwd=tmp_path, check=True)
    (tmp_path / "README.md").write_text("# Demo\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "commit", "--no-verify", "-m", "init"], cwd=tmp_path, check=True
    )
    untracked = tmp_path / "src" / "new_mod.py"
    untracked.parent.mkdir(parents=True, exist_ok=True)
    untracked.write_text("def f() -> int:\n    return 1\n", encoding="utf-8")
    changes = vdc.collect_git_changes(tmp_path, "main")
    assert "src/new_mod.py" in changes


def test_r018_python_parity_extractors_rust_java_hono_fastify_and_root_src(
    tmp_path: Path,
) -> None:
    """R-018: Rust .nest por bloque, Java class/array, Hono/Fastify y root src."""
    # 1. Express router.route() must NOT be hijacked as Hono
    expr_chain = "router.route('/api/v1/users').get(listUsers);"
    assert apw.is_koa_or_hono_code(expr_chain) is False
    assert apw.is_koa_or_hono_code("app.route('/api/v1', subApp);") is True

    # 2. Rust .nest() scoped ONLY to its nested block (not file-global)
    rs_file = tmp_path / "rust-api" / "src" / "main.rs"
    rs_file.parent.mkdir(parents=True)
    rs_file.write_text(
        "pub fn router() -> Router {\n"
        "  Router::new()\n"
        '    .route("/health", get(health))\n'
        '    .nest("/api/v1", Router::new()'
        '.route("/orders", get(list_orders).post(create_order)))\n'
        "}\n",
        encoding="utf-8",
    )
    rs_raw = apf.extract_rust_routes_from_scope(tmp_path / "rust-api", tmp_path)
    rs_routes = {(r[0], r[1]) for r in rs_raw}
    assert ("GET", "/health") in rs_routes
    assert ("GET", "/api/v1/orders") in rs_routes
    assert ("POST", "/api/v1/orders") in rs_routes
    assert ("GET", "/api/v1/health") not in rs_routes

    # 3. Java Spring: literal "class " in comment & array @RequestMapping & produces=
    java_file = tmp_path / "java-api" / "OrdersController.java"
    java_file.parent.mkdir(parents=True)
    java_file.write_text(
        "import org.springframework.web.bind.annotation.*;\n"
        "/* note: subclass helper */\n"
        "@RestController\n"
        '@RequestMapping(produces = "application/json", value = {"/api/v1/orders"})\n'
        "public class OrdersController {\n"
        '  @GetMapping(produces = "application/json", path = "/{id}")\n'
        '  public String getOne() { return "class name"; }\n'
        "}\n",
        encoding="utf-8",
    )
    java_raw = apf.extract_java_routes_from_scope(tmp_path / "java-api", tmp_path)
    java_routes = {(r[0], r[1]) for r in java_raw}
    assert ("GET", "/api/v1/orders/{id}") in java_routes

    # 4. Hono OpenAPI outerPrefix, multiline chains & Fastify empty prefix + typed param
    hono_dir = tmp_path / "hono-api" / "src"
    hono_dir.mkdir(parents=True)
    (hono_dir / "app.ts").write_text(
        "import { ordersApp } from './orders';\napp.route('/api/v1', ordersApp);\n",
        encoding="utf-8",
    )
    (hono_dir / "orders.ts").write_text(
        "const listOrders = createRoute({ method: 'get', path: '/orders' });\n"
        "ordersApp.openapi(listOrders, handler);\n"
        "ordersApp\n"
        "  .get('/orders/:id', handler)\n"
        "  .post('/orders', handler);\n",
        encoding="utf-8",
    )
    hono_raw = apw.extract_koa_hono_routes_from_scope([hono_dir], tmp_path)
    hono_routes = {(r[0], r[1]) for r in hono_raw}
    assert ("GET", "/api/v1/orders") in hono_routes
    assert ("GET", "/api/v1/orders/:id") in hono_routes
    assert ("POST", "/api/v1/orders") in hono_routes

    fast_dir = tmp_path / "fast-api" / "src"
    fast_dir.mkdir(parents=True)
    (fast_dir / "app.ts").write_text(
        "import Fastify from 'fastify';\n"
        "import middle from './middle';\n"
        "const app = Fastify();\n"
        "app.register(middle);\n"
        "app.register(async (inst: FastifyInstance, opts: { prefix?: string }) => {\n"
        "  inst.get('/typed', async () => ({}));\n"
        "}, { prefix: '/api/v2' });\n",
        encoding="utf-8",
    )
    (fast_dir / "middle.ts").write_text(
        "import leaf from './leaf';\n"
        "export default async function middle(fastify: FastifyInstance) {\n"
        "  fastify.register(leaf, { prefix: '/api/v1' });\n"
        "}\n",
        encoding="utf-8",
    )
    (fast_dir / "leaf.ts").write_text(
        "export default async function leaf(fastify: FastifyInstance) {\n"
        "  fastify.get('/items', async () => []);\n"
        "}\n",
        encoding="utf-8",
    )
    fast_routes, _ = apw.extract_fastify_routes_with_handled([fast_dir], tmp_path)
    fast_sigs = {(r[0], r[1]) for r in fast_routes}
    assert ("GET", "/api/v1/items") in fast_sigs
    assert ("GET", "/api/v2/typed") in fast_sigs

    # 5. Root src/ Express app + polyglot _has_backend_dir
    express_root = tmp_path / "express-root"
    (express_root / "src").mkdir(parents=True)
    (express_root / "frontend" / "src").mkdir(parents=True)
    (express_root / "package.json").write_text(
        '{"dependencies":{"express":"^4.19.0"}}\n', encoding="utf-8"
    )
    (express_root / "src" / "server.ts").write_text(
        "import express from 'express';\n"
        "const app = express();\n"
        "app.get('/api/v1/orders', (_req, res) => res.json([]));\n",
        encoding="utf-8",
    )
    (express_root / "frontend" / "src" / "api.ts").write_text(
        "export const load = () => fetch('/api/v1/orders');\n",
        encoding="utf-8",
    )
    assert vna._has_backend_dir(express_root) is True
    assert vna.main(target_root=express_root, exit_skipped_code=2) == 0

    go_root = tmp_path / "go-only"
    go_root.mkdir()
    (go_root / "go.mod").write_text("module demo\n", encoding="utf-8")
    assert vna._has_backend_dir(go_root) is True
