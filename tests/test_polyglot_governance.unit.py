# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for Wave 3 polyglot governance scripts (.NET, Java, Go, Flutter, Rust)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _api_parity_frameworks as api_fw
import verify_alembic_orm_parity as orm_parity
import verify_diff_coverage as diff_cov
import verify_no_orphan_api_endpoints as api_orphan
import verify_zero_orphan_vue_components as ui_orphan


def _write(root: Path, rel: str, content: str) -> Path:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


class TestPolyglotApiParity(unittest.TestCase):
    """Covers .NET, Java Spring Boot, Go, and Rust route extractors."""

    def test_dotnet_controller_and_minimal_routes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Controllers/OrdersController.cs",
                (
                    '[Route("api/[controller]/[action]")]\n'
                    "public class OrdersController : ControllerBase {\n"
                    '  [HttpGet("{id}")]\n'
                    "  public async Task<IActionResult> Fetch(int id) => Ok();\n"
                    "  [HttpPost]\n"
                    "  public IActionResult Create() => Ok();\n"
                    "}\n"
                    'var grp = app.MapGroup("/api/v1/billing");\n'
                    'grp.MapPost("/charge", handler);\n'
                ),
            )
            routes = api_fw.extract_dotnet_routes_from_scope(root, root)
            pairs = {(r[0], r[1]) for r in routes}
            self.assertIn(("GET", "/api/orders/fetch/{id}"), pairs)
            self.assertIn(("POST", "/api/orders/create"), pairs)
            self.assertIn(("POST", "/api/v1/billing/charge"), pairs)

    def test_java_spring_routes_and_non_controller_skip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "PlainHelper.java", "public class PlainHelper {}\n")
            _write(
                root,
                "OrderController.java",
                (
                    "@RestController\n"
                    '@RequestMapping("/api/v1/orders")\n'
                    "public class OrderController {\n"
                    '  @GetMapping("/{id}") public void get() {}\n'
                    "  @PostMapping public void create() {}\n"
                    '  @RequestMapping(path = "/export",\n'
                    "    method = RequestMethod.DELETE)\n"
                    "  public void export() {}\n"
                    "}\n"
                ),
            )
            routes = api_fw.extract_java_routes_from_scope(root, root)
            pairs = {(r[0], r[1]) for r in routes}
            self.assertEqual(
                pairs,
                {
                    ("GET", "/api/v1/orders/{id}"),
                    ("POST", "/api/v1/orders"),
                    ("DELETE", "/api/v1/orders/export"),
                },
            )
            self.assertEqual(
                api_fw._extract_java_class_prefix("interface OrderApi {}"), ""
            )

    def test_go_and_rust_routes_and_collector(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "backend/routes_test.go", 'r.GET("/ignored", h)\n')
            _write(
                root,
                "backend/routes.go",
                (
                    "package main\n"
                    'func init() {\n'
                    '  mux.HandleFunc("GET /api/v1/health", h)\n'
                    '  mux.Handle("/metrics", m)\n'
                    '  v1 := r.Group("/api/v1")\n'
                    '  v1.POST("/items", create)\n'
                    "}\n"
                ),
            )
            _write(
                root,
                "backend/routes.rs",
                (
                    '#[get("/nodes")] async fn list() {}\n'
                    'Router::new().nest("/api/v1", r)\n'
                    '.route("/nodes/{id}", post(create).delete(del));\n'
                    '.route("/fallback", unknown_handler);\n'
                ),
            )
            go_routes = api_fw.extract_go_routes_from_scope(root / "backend", root)
            self.assertIn(("GET", "/api/v1/health"), {(r[0], r[1]) for r in go_routes})
            self.assertIn(("*", "/metrics"), {(r[0], r[1]) for r in go_routes})
            self.assertIn(("POST", "/api/v1/items"), {(r[0], r[1]) for r in go_routes})

            rs_routes = api_fw.extract_rust_routes_from_scope(root / "backend", root)
            rs_pairs = {(r[0], r[1]) for r in rs_routes}
            self.assertIn(("GET", "/api/v1/nodes"), rs_pairs)
            self.assertIn(("POST", "/api/v1/nodes/{id}"), rs_pairs)
            self.assertIn(("DELETE", "/api/v1/nodes/{id}"), rs_pairs)
            self.assertIn(("GET", "/api/v1/fallback"), rs_pairs)

            collected = api_orphan._collect_polyglot_backend_routes(root)
            self.assertGreaterEqual(len(collected), 6)


class TestPolyglotFlutterUiParity(unittest.TestCase):
    """Covers Flutter widget orphan validation in verify_zero_orphan_vue_components."""

    def test_flutter_widget_orphan_and_tested_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Empty repo -> SKIPPED
            self.assertEqual(ui_orphan.main(root, exit_skipped_code=2), 2)

            _write(root, "pubspec.yaml", "name: demo\n")
            _write(root, "lib/main.dart", "class MyApp extends StatelessWidget {}\n")
            _write(
                root,
                "lib/widgets/banner.dart",
                "class BannerCard extends StatelessWidget {}\n",
            )
            _write(root, "lib/utils/math.dart", "int add(int a, int b) => a + b;\n")
            # Orphan widget -> fails (exit 1)
            self.assertEqual(ui_orphan.main(root, exit_skipped_code=2), 1)

            # Tested widget -> passes (exit 0)
            _write(root, "test/banner_test.dart", "void main() { BannerCard(); }\n")
            self.assertEqual(ui_orphan.main(root, exit_skipped_code=2), 0)


class TestPolyglotOrmParity(unittest.TestCase):
    """Covers EF Core, JPA/Flyway-Liquibase, Go sqlc/goose, and Rust Diesel parity."""

    def test_ef_core_parity_missing_and_synced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Data/AppDbContext.cs",
                (
                    "public class AppDbContext {\n"
                    "  public DbSet<Order> Orders { get; set; }\n"
                    "}\n"
                ),
            )
            self.assertEqual(orm_parity._try_polyglot_orm_validation(root), 1)

            _write(
                root,
                "Migrations/20260101_Init.cs",
                (
                    'migrationBuilder.CreateTable(name: "LegacyOrders");\n'
                    'migrationBuilder.RenameTable(\n'
                    '  name: "LegacyOrders", newName: "Orders");\n'
                    'migrationBuilder.CreateTable(name: "TempTbl");\n'
                    'migrationBuilder.DropTable(name: "TempTbl");\n'
                ),
            )
            self.assertEqual(orm_parity._try_polyglot_orm_validation(root), 0)
            self.assertIsNone(orm_parity._try_polyglot_orm_validation(None))
            with mock.patch.object(orm_parity, "_read_text_safe", return_value=None):
                self.assertIsNone(orm_parity._collect_ef_core_parity(root))
                self.assertEqual(
                    orm_parity._extract_liquibase_file_tables(root / "a.xml"), set()
                )

    def test_jpa_flyway_and_liquibase_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "src/main/java/PlainDto.java",
                "public class PlainDto {}\n",
            )
            _write(
                root,
                "src/main/java/OrderItem.java",
                "@Entity\npublic class OrderItem {}\n",
            )
            _write(
                root,
                "src/main/java/Invoice.java",
                '@Entity\n@Table(name = "invoices")\npublic class Invoice {}\n',
            )
            self.assertEqual(orm_parity._try_polyglot_orm_validation(root), 1)

            _write(
                root,
                "src/main/resources/db/migration/V1__init.sql",
                (
                    "CREATE TABLE legacy_items (id INT);\n"
                    "ALTER TABLE legacy_items RENAME TO order_item;\n"
                    "CREATE TABLE scratch (id INT);\n"
                    "DROP TABLE scratch;\n"
                ),
            )
            _write(
                root,
                "src/main/resources/db/changelog/001.xml",
                '<createTable tableName="invoices"/>\n',
            )
            self.assertEqual(orm_parity._try_polyglot_orm_validation(root), 0)

    def test_go_sqlc_and_rust_diesel_parity(self) -> None:
        with tempfile.TemporaryDirectory() as go_tmp:
            go_root = Path(go_tmp)
            _write(go_root, "go.mod", "module example.com/app\n")
            self.assertIsNone(orm_parity._collect_go_sql_parity(go_root))
            _write(go_root, "db/queries/orders.sql", "SELECT * FROM orders;\n")
            self.assertEqual(orm_parity._try_polyglot_orm_validation(go_root), 1)
            _write(
                go_root,
                "db/migrations/001_orders.up.sql",
                "CREATE TABLE orders (id INT);\n",
            )
            _write(
                go_root,
                "db/migrations/001_orders.down.sql",
                "DROP TABLE orders;\n",
            )
            self.assertEqual(orm_parity._try_polyglot_orm_validation(go_root), 0)

        with tempfile.TemporaryDirectory() as rs_tmp:
            rs_root = Path(rs_tmp)
            _write(
                rs_root,
                "src/schema.rs",
                "diesel::table! { ledger_entries (id) { id -> Int4, } }\n",
            )
            self.assertEqual(orm_parity._try_polyglot_orm_validation(rs_root), 1)
            _write(
                rs_root,
                "migrations/001/up.sql",
                "CREATE TABLE ledger_entries (id INT);\n",
            )
            _write(
                rs_root,
                "migrations/001/down.sql",
                "DROP TABLE ledger_entries;\n",
            )
            self.assertEqual(orm_parity._try_polyglot_orm_validation(rs_root), 0)


class TestPolyglotDiffCoverage(unittest.TestCase):
    """Covers JaCoCo XML, Go coverprofile, and polyglot evasion markers."""

    def test_jacoco_xml_parsing_and_invalid_line_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "src/main/java/com/acme/App.java", "class App {}\n")
            jacoco_xml = (
                '<?xml version="1.0"?>\n'
                '<report name="demo">\n'
                '  <package name="com/acme">\n'
                '    <sourcefile name="">\n'
                '      <line nr="1" mi="0" ci="1" mb="0" cb="0"/>\n'
                "    </sourcefile>\n"
                '    <sourcefile name="App.java">\n'
                '      <line nr="1" mi="0" ci="2" mb="1" cb="1"/>\n'
                '      <line nr="2" mi="1" ci="0" mb="0" cb="0"/>\n'
                "    </sourcefile>\n"
                "  </package>\n"
                "</report>\n"
            )
            cov_map: dict[str, diff_cov.FileCoverageData] = {}
            diff_cov.parse_cobertura_xml(jacoco_xml, root, cov_map, "jacoco")
            diff_cov.parse_jacoco_xml(
                '<report><package name=""><sourcefile name="/app/">'
                '<line nr="1" ci="1"/></sourcefile></package></report>',
                root,
                cov_map,
                "jacoco",
            )
            entry = cov_map["src/main/java/com/acme/App.java"]
            self.assertEqual(entry.line_hits[1], 1)
            self.assertEqual(entry.line_hits[2], 0)
            self.assertEqual(entry.branch_counts[1], (1, 2))

            bad_xml = (
                '<report><package name="com/acme"><sourcefile name="App.java">'
                '<line nr="bad" ci="1"/></sourcefile></package></report>'
            )
            with self.assertRaises(diff_cov.SecurityValidationError):
                diff_cov.parse_jacoco_xml(bad_xml, root, {}, "jacoco")

    def test_go_coverprofile_and_load_single_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "go.mod", "module example.com/demo\n")
            _write(root, "pkg/calc.go", "package pkg\nfunc Add() {}\n")
            _write(root, "sub/fallback.go", "package sub\nfunc F() {}\n")
            profile = (
                "mode: atomic\n"
                "not-a-valid-line\n"
                "example.com/demo/pkg/calc.go:1.1,2.2 1 1\n"
                "github.com/other/repo/sub/fallback.go:1.1,1.5 1 0\n"
            )
            rep_file = _write(root, ".agents/.cache/coverage/go.out", profile)
            cov_map: dict[str, diff_cov.FileCoverageData] = {}
            diff_cov._load_single_report(rep_file, root, cov_map)
            self.assertEqual(cov_map["pkg/calc.go"].line_hits[1], 1)
            self.assertEqual(cov_map["pkg/calc.go"].line_hits[2], 1)
            self.assertEqual(cov_map["sub/fallback.go"].line_hits[1], 0)

            with mock.patch.object(Path, "read_text", side_effect=OSError("io")):
                self.assertEqual(diff_cov._read_go_module_prefix(root), "")

        with tempfile.TemporaryDirectory() as no_mod_tmp:
            no_mod_root = Path(no_mod_tmp)
            no_mod_cov: dict[str, diff_cov.FileCoverageData] = {}
            diff_cov.parse_go_coverprofile(
                "mode: set\nghost/missing.go:3.1,3.5 1 1\n/app/:1.1,1.2 1 1\n",
                no_mod_root,
                no_mod_cov,
            )
            self.assertEqual(no_mod_cov["ghost/missing.go"].line_hits[3], 1)

    def test_polyglot_evasion_markers_detected(self) -> None:
        for rel in (
            "Services/Order.cs",
            "src/App.java",
            "pkg/calc.go",
            "lib/main.dart",
            "src/lib.rs",
        ):
            self.assertTrue(
                diff_cov.is_productive_source_file(rel),
                f"Expected productive source file: {rel}",
            )
        evasion_samples = [
            ("Services/Order.cs", "[ExcludeFromCodeCoverage]"),
            ("lib/main.dart", "void f() {} // coverage:ignore-line"),
            ("src/lib.rs", "#[coverage(off)]"),
        ]
        for rel, line in evasion_samples:
            change = diff_cov.DiffFileChange(
                path=rel, is_new_file=True, added_lines={1: line}
            )
            markers = diff_cov.detect_diff_evasions({rel: change})
            self.assertGreater(len(markers), 0, f"Expected evasion marker in {rel}")
        gov_md = ".agents/skills/qa-11x-architect/references/11-stack-dotnet.md"
        self.assertFalse(diff_cov.is_doc_file(gov_md))
        gov_change = diff_cov.DiffFileChange(
            path=gov_md,
            is_new_file=True,
            added_lines={15: "Never abuse `[ExcludeFromCodeCoverage]`."},
        )
        self.assertEqual(diff_cov.detect_diff_evasions({gov_md: gov_change}), ())
