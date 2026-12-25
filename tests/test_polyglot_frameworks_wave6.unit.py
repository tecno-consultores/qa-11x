# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Pruebas Dual-Consumer Python para Wave 6: Astro, Remix/RRv7/TanStack,
Drizzle/TypeORM, Litestar, Blazor/Razor, Quarkus/Micronaut/Ktor y Kotlin JVM."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / ".agents" / "scripts"


def _load_script(name: str) -> ModuleType:
    if str(SCRIPTS_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPTS_DIR))
    path = SCRIPTS_DIR / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _write_tree(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def test_astro_remix_tanstack_python_parity(tmp_path: Path) -> None:
    """REQ-001 & REQ-002: Astro, Remix/RRv7 and TanStack Start Python parity."""
    fw = _load_script("_api_parity_frameworks")
    ui = _load_script("verify_zero_orphan_vue_components")

    _write_tree(
        tmp_path,
        {
            "package.json": '{"name":"modern","dependencies":{"astro":"^5.0.0"}}\n',
            "astro.config.mjs": "export default {};\n",
            "src/layouts/Base.astro": "<html><slot /></html>\n",
            "src/pages/404.astro": "<h1>404</h1>\n",
            "src/pages/Home.astro": (
                "---\nconst r = await fetch('/api/users/1');\n---\n"
            ),
            "src/pages/api/users/[id].ts": (
                "export const GET = async () => new Response('ok');\n"
                "export const ALL = async () => new Response('ok');\n"
            ),
            "app/routes/api.orders.$id.ts": (
                "export async function loader() {}\n"
                "export async function action() {}\n"
            ),
            "app/routes/api._index.ts": "export async function loader() {}\n",
            "app/routes/api.$.ts": "export async function loader() {}\n",
            "app/routes/api.page.tsx": (
                "export async function loader() {}\n"
                "export default function P() { return null; }\n"
            ),
            "src/routes/api/items.ts": (
                'export const APIRoute = createAPIFileRoute("/api/items/$id")'
                "({ GET: () => {}, POST: () => {} });\n"
                'export const NonApi = createAPIFileRoute("/dashboard")'
                "({ GET: () => {} });\n"
                'export const NoH = createFileRoute("/api/noh")'
                "({ component: () => null });\n"
            ),
            "src/routes/api/v2.ts": (
                'export const R = createFileRoute("/api/v2/health")'
                "({ server: { handlers: { GET: () => {} } } });\n"
            ),
            "tests/Home.unit.ts": "import Home from '../src/pages/Home.astro';\n",
            "tests/api.page.unit.tsx": "import P from '../app/routes/api.page';\n",
        },
    )
    routes = fw.extract_fullstack_js_routes(tmp_path, tmp_path)
    pairs = {(v, p) for v, p, *_ in routes}
    assert ("GET", "/api/users/{id}") in pairs
    assert ("*", "/api/users/{id}") in pairs
    assert ("GET", "/api/orders/{id}") in pairs
    assert ("POST|PUT|PATCH|DELETE", "/api/orders/{id}") in pairs
    assert ("GET", "/api") in pairs
    assert ("GET", "/api/{splat:path}") in pairs
    assert ("GET", "/api/items/{id}") in pairs
    assert ("POST", "/api/items/{id}") in pairs
    assert ("GET", "/api/v2/health") in pairs
    assert not any(p == "/api/page" for _, p in pairs)
    assert ui.main(target_root=tmp_path) == 0


def test_drizzle_typeorm_and_kotlin_exposed_orm_parity_python(tmp_path: Path) -> None:
    """REQ-003 & REQ-007: Drizzle ORM, TypeORM, and Kotlin Exposed migration parity."""
    orm = _load_script("verify_alembic_orm_parity")

    ok_dir = tmp_path / "ok"
    _write_tree(
        ok_dir,
        {
            "drizzle.config.ts": 'export default { out: "./migs" };\n',
            "sub/drizzle.config.js": "export default { schema: './s.ts' };\n",
            "src/schema.ts": (
                'import { pgTable } from "drizzle-orm/pg-core";\n'
                'export const u = pgTable("users", {});\n'
            ),
            "migs/0001.sql": "CREATE TABLE users (id int);\n",
            "migs/0001_down.down.sql": "DROP TABLE users;\n",
            "src/Skip.ts": '@Entity("ignored")\nexport class Skip {}\n',
            "src/Invoice.entity.ts": (
                'import { Entity } from "typeorm";\n'
                '@Entity({ name: "invoices" })\n'
                "export class Invoice {}\n"
                '@Entity("direct_orders")\n'
                "export class DirectOrder {}\n"
                "@Entity()\n"
                "export class AuditEntry {}\n"
            ),
            "src/migrations/001.ts": (
                "export class M implements MigrationInterface {\n"
                "  async up(q) {\n"
                '    await q.createTable(new Table({ name: "invoices" }));\n'
                '    await q.query("CREATE TABLE direct_orders (id int)");\n'
                '    await q.query("CREATE TABLE audit_entry (id int)");\n'
                "  }\n"
                '  async down(q) { await q.dropTable("invoices"); }\n'
                "}\n"
            ),
            "src/main/kotlin/Plain.kt": "class PlainHelper\n",
            "src/main/kotlin/Tables.kt": (
                "import org.jetbrains.exposed.dao.id.IntIdTable\n"
                'object Orders : IntIdTable("orders")\n'
            ),
            "src/main/resources/db/migration/V1__orders.sql": (
                "CREATE TABLE orders (id int);\n"
            ),
        },
    )
    assert orm.main(target_root=ok_dir) == 0

    bad_dir = tmp_path / "bad"
    _write_tree(
        bad_dir,
        {
            "src/schema.ts": 'export const x = pgTable("missing_tbl", {});\n',
            "drizzle/0001.sql": "CREATE TABLE other_tbl (id int);\n",
        },
    )
    assert orm.main(target_root=bad_dir) == 1


def test_litestar_and_jvm_quarkus_micronaut_ktor_python_parity(tmp_path: Path) -> None:
    """REQ-004, REQ-005 & REQ-006: Litestar, Blazor/Razor, Quarkus/Micronaut/Ktor."""
    web = _load_script("_api_parity_web_frameworks")
    fw = _load_script("_api_parity_frameworks")
    ui = _load_script("verify_zero_orphan_vue_components")
    api = _load_script("verify_no_orphan_api_endpoints")

    ls_dir = tmp_path / "litestar_app"
    _write_tree(
        ls_dir,
        {
            "src/app.py": (
                "from litestar import Controller, Litestar, Router, get, route\n"
                "from litestar import HttpMethod\n"
                "class ItemsController(Controller):\n"
                '    path = "/items"\n'
                '    @get("/{item_id:uuid}")\n'
                "    async def show(self, item_id: str) -> dict: return {}\n"
                '    @get(["/a", "/b"])\n'
                "    async def ab(self) -> dict: return {}\n"
                "    @get()\n"
                "    async def root(self) -> dict: return {}\n"
                '    @get(sync=False, path="/kw")\n'
                "    async def kw(self) -> dict: return {}\n"
                '    @route("/batch", http_method=[HttpMethod.POST, "DELETE"])\n'
                "    async def batch(self) -> dict: return {}\n"
                '    @route("/put", http_method="PUT")\n'
                "    async def put_ep(self) -> dict: return {}\n"
                '    @route("/fb")\n'
                "    async def fb(self) -> dict: return {}\n"
                'empty_r = Router(path="/empty")\n'
                'api_r = Router(path="/api/v1", route_handlers=[ItemsController])\n'
                'app = Litestar(path="/svc", route_handlers=[api_r])\n'
            )
        },
    )
    ls_routes = web.extract_litestar_routes_from_scope([ls_dir / "src"], ls_dir)
    ls_pairs = {(v, p) for v, p, *_ in ls_routes}
    assert ("GET", "/svc/api/v1/items/{item_id}") in ls_pairs
    assert ("GET", "/svc/api/v1/items/a") in ls_pairs
    assert ("GET", "/svc/api/v1/items/b") in ls_pairs
    assert ("GET", "/svc/api/v1/items") in ls_pairs
    assert ("GET", "/svc/api/v1/items/kw") in ls_pairs
    assert ("POST", "/svc/api/v1/items/batch") in ls_pairs
    assert ("DELETE", "/svc/api/v1/items/batch") in ls_pairs
    assert ("PUT", "/svc/api/v1/items/put") in ls_pairs
    assert ("GET", "/svc/api/v1/items/fb") in ls_pairs

    jvm_dir = tmp_path / "jvm_app"
    _write_tree(
        jvm_dir,
        {
            "src/main/kotlin/Q.java": (
                '@Path("/api/q")\n'
                'class Q {\n  @GET @Path("/x") void a() {}\n'
                '  @Path("/before")\n  @POST void b() {}\n}\n'
            ),
            "src/main/kotlin/M.kt": (
                "import io.micronaut.http.annotation.*\n"
                '@Controller("/api/m")\nclass M { @Post("/y") fun b() {} }\n'
            ),
            "src/main/kotlin/K.kt": (
                "import io.ktor.server.routing.*\n"
                'fun r() { routing { route("/api/k") { get("/z") {}; post {} } } }\n'
            ),
        },
    )
    jvm_routes = fw.extract_java_routes_from_scope(jvm_dir, jvm_dir)
    assert {(v, p) for v, p, *_ in jvm_routes} == {
        ("GET", "/api/q/x"),
        ("POST", "/api/q/before"),
        ("POST", "/api/m/y"),
        ("GET", "/api/k/z"),
        ("POST", "/api/k"),
    }

    blazor_dir = tmp_path / "blazor_app"
    _write_tree(
        blazor_dir,
        {
            "Controllers/PingController.cs": (
                '[Route("api/[controller]")]\n'
                "public class PingController {\n"
                '  [HttpGet] public string Get() => "ok";\n'
                '  [HttpPost] public string Post() => "ok";\n'
                "}\n"
            ),
            "Pages/_Imports.razor": "@using System\n",
            "Pages/Ping.razor": (
                '@page "/ping"\n'
                "@code {\n"
                '  async Task X() { await Http.GetAsync("/api/ping"); }\n'
                '  async Task Y() { await Http.PostAsJsonAsync("/api/ping", 1); }\n'
                "  async Task Z() { await Http.GetAsync<Unclosed; }\n"
                "  async Task W() { await Http.GetAsync(dynamicUrl); }\n"
                "}\n"
            ),
            "Components/Card.razor": "<div>Card</div>\n",
            "Tests/PingTests.cs": "public class PingTests { void P() {} }\n",
            "Tests/AllUiTests.cs": (
                "public class AllUiTests {\n"
                "  void T() { RenderComponent<Card>(); }\n"
                "}\n"
            ),
        },
    )
    assert ui.main(target_root=blazor_dir) == 0
    assert api.main(target_root=blazor_dir) == 0

    (blazor_dir / "Components" / "Orphan.razor").write_text(
        "<div>Orphan</div>\n", encoding="utf-8"
    )
    assert ui.main(target_root=blazor_dir) == 1
