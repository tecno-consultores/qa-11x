# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Pruebas unitarias para paridad API por stack/AST/fetch y componentes UI."""

from __future__ import annotations

import ast
import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
AGENTS_SCRIPTS = REPO_ROOT / ".agents" / "scripts"


_MOD_CACHE: dict[tuple[str, str], ModuleType] = {}


def _load_mod(alias: str, filename: str) -> ModuleType:
    key = (alias, filename)
    if key in _MOD_CACHE:
        return _MOD_CACHE[key]
    mod_name = f"{alias}_{filename.removesuffix('.py')}"
    path = AGENTS_SCRIPTS / filename
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    _MOD_CACHE[key] = mod
    return mod


def _write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def test_api_stack_pairing_isolates_vue_fastapi_from_react_node(
    tmp_path: Path,
) -> None:
    mod = _load_mod("api_pair_ok", "verify_no_orphan_api_endpoints.py")
    paired_ok = tmp_path / "paired_ok"
    _write_files(
        paired_ok,
        {
            "vue3/src/Items.vue": '<script setup>fetch("/api/v1/items")</script>',
            "fastapi/src/api/v1/items.py": (
                "from fastapi import APIRouter\n"
                "router = APIRouter()\n"
                '@router.get("/items")\n'
                "def list_items(): return []\n"
            ),
            "react-frontend/src/Jobs.tsx": (
                "export const run = () => fetch('/api/v1/jobs', { method: 'POST' });\n"
            ),
            "node-backend/src/jobs.ts": "router.post('/api/v1/jobs', handler);\n",
        },
    )
    assert mod.main(paired_ok) == 0

    cross_wired = tmp_path / "cross_wired"
    _write_files(
        cross_wired,
        {
            "vue3/src/App.vue": '<script setup>http.get("/api/v1/jobs")</script>',
            "fastapi/src/api/v1/items.py": (
                "from fastapi import APIRouter\n"
                "router = APIRouter()\n"
                '@router.get("/items")\n'
                "def list_items(): return []\n"
            ),
            "react-frontend/src/App.tsx": "http.get('/api/v1/items');\n",
            "node-backend/src/jobs.ts": "router.get('/api/v1/jobs', handler);\n",
        },
    )
    assert mod.main(cross_wired) == 1


def test_api_generic_pair_and_public_extractors(tmp_path: Path) -> None:
    mod = _load_mod("api_generic", "verify_no_orphan_api_endpoints.py")
    generic_fe_be = tmp_path / "generic_fe_be"
    _write_files(
        generic_fe_be,
        {
            "frontend/src/api.ts": (
                "fetch('/api/v1/ping');\nfetch('/api/v1/tasks', { method: 'POST' });\n"
            ),
            "backend/src/main.py": (
                'app.add_api_route("/api/v1/ping", ping, methods=["GET"])\n'
            ),
            "backend/src/tasks.ts": "app.post('/api/v1/tasks', createTask);\n",
        },
    )
    assert mod.main(generic_fe_be) == 0
    assert (
        len(
            mod._extract_fastapi_routes_from_src(
                generic_fe_be / "backend" / "src", generic_fe_be
            )
        )
        == 1
    )
    assert (
        len(
            mod._extract_node_routes_from_dirs(
                [generic_fe_be / "backend" / "src"], generic_fe_be
            )
        )
        == 1
    )
    assert (
        len(
            mod._extract_frontend_calls_from_dirs(
                [generic_fe_be / "frontend" / "src"], generic_fe_be
            )
        )
        == 2
    )

    generic_src = tmp_path / "generic_src"
    _write_files(
        generic_src,
        {
            "src/components/Box.tsx": (
                "export const Box = () => { fetch('/api/v1/box'); return null; };\n"
            ),
            "src/api/box.py": (
                "from fastapi import APIRouter\n"
                'router = APIRouter(prefix="/api/v1")\n'
                '@router.get("/box")\n'
                "def get_box(): return {}\n"
            ),
        },
    )
    assert mod.main(generic_src) == 0
    assert (
        len(
            mod._extract_frontend_calls_from_dirs(
                [generic_src / "src"], generic_src
            )
        )
        == 1
    )
    assert mod._find_fastapi_src(tmp_path / "empty_re") is None
    assert mod._detect_frontend_dirs(tmp_path / "empty_fe") == []

    # Comentarios JS/TS y dirs tests/dist/coverage/node_modules no dan falsos positivos
    commented_ws = tmp_path / "commented_ws"
    _write_files(
        commented_ws,
        {
            "node-backend/src/routes.ts": (
                "// router.get('/api/v1/commented-be', h);\n"
                "/* router.post('/api/v1/block-be', h); */\n"
                "router.get('/api/v1/live', h);\n"
            ),
            "node-backend/src/tests/ignored.ts": (
                "router.get('/api/v1/test-dir-be', h);\n"
            ),
            "react-frontend/src/client.ts": (
                "// fetch('/api/v1/commented-fe');\n"
                "/* axios.post('/api/v1/block-fe'); */\n"
                "fetch('/api/v1/live');\n"
            ),
            "react-frontend/src/dist/bundle.js": (
                "fetch('/api/v1/dist-ignored');\n"
            ),
        },
    )
    assert mod.main(commented_ws) == 0


def test_api_per_line_parity_ignore_does_not_skip_whole_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    mod = _load_mod("api_line_ignore", "verify_no_orphan_api_endpoints.py")
    repo_be = tmp_path / "repo_be"
    _write_files(
        repo_be,
        {
            "vue3/src/api.ts": (
                "fetch('/api/v1/used');\n"
                "fetch('/api/v1/fe-ignored'); // api-parity-ignore\n"
                "fetch('/api/v1/fe-unignored');\n"
                "// api-parity-ignore\n"
                "await fetch('/api/v1/fe-above', {\n"
                "  method: 'POST',\n"
                "});\n"
                "await fetch('/api/v1/fe-inside', {\n"
                "  method: 'PUT', // api-parity-ignore\n"
                "});\n"
            ),
            "fastapi/src/api/v1/routes.py": (
                "# api-parity-ignore\n"
                "from fastapi import APIRouter\n"
                "router = APIRouter()\n"
                '@router.get("/used")\n'
                "def used(): return {}\n"
                "# api-parity-ignore\n"
                '@router.get("/be-above")\n'
                "def be_above(): return {}\n"
                '@router.get("/be-inline")  # api-parity-ignore\n'
                "def be_inline(): return {}\n"
                '@router.get("/be-unignored")\n'
                "def be_unignored(): return {}\n"
            ),
        },
    )
    assert mod.main(repo_be) == 1
    out = capsys.readouterr().out
    assert "/api/v1/fe-unignored" in out
    assert "/api/v1/be-unignored" in out
    for suppressed in (
        "/api/v1/fe-ignored",
        "/api/v1/fe-above",
        "/api/v1/fe-inside",
        "/api/v1/be-above",
        "/api/v1/be-inline",
    ):
        assert suppressed not in out


def test_api_include_router_cross_module_nested_and_cycle_safe(
    tmp_path: Path,
) -> None:
    mod = _load_mod("api_include_router", "verify_no_orphan_api_endpoints.py")
    _write_files(
        tmp_path,
        {
            "fastapi/src/main.py": (
                "import os\n"
                "import nonexistent as _nx\n"
                "from fastapi import FastAPI\n"
                "from api import api_router, reexported_router\n"
                "import api.extra as extra_mod\n"
                "import api.direct_mod\n"
                "app = FastAPI()\n"
                'app.include_router(api_router, prefix="/api/v1")\n'
                'app.include_router(reexported_router, prefix="/api/v1/re")\n'
                'app.include_router(extra_mod.router, prefix="/api/v1/extra")\n'
                'app.include_router(api.direct_mod.router, prefix="/api/v1/direct")\n'
                'app.include_router(unknown_obj.router, prefix="/api/v1/ignored")\n'
                'app.include_router(tags=["x"])\n'
            ),
            "fastapi/src/api/__init__.py": (
                "from fastapi import APIRouter\n"
                "from . import users\n"
                "from .sub import sub_router as admin_sub\n"
                "from .reexport import router as reexported_router\n"
                "api_router = APIRouter()\n"
                'api_router.include_router(users.router, prefix="/users")\n'
                'api_router.include_router(router=admin_sub, prefix="/admin")\n'
            ),
            "fastapi/src/api/reexport.py": (
                "from fastapi import APIRouter\n"
                "router = APIRouter()\n"
                '@router.get(path="/ok")\n'
                "def ok(): return {}\n"
            ),
            "fastapi/src/api/direct_mod.py": (
                "from fastapi import APIRouter\n"
                "router = APIRouter()\n"
                '@router.get("/item")\n'
                "def direct_item(): return {}\n"
            ),
            "fastapi/src/api/users.py": (
                "from fastapi import APIRouter\n"
                "router = APIRouter()\n"
                'local_sub = APIRouter(prefix="/prefs")\n'
                '@router.get("/")\n'
                "def list_users(): return []\n"
                '@router.get("/{user_id}")\n'
                "def get_user(user_id: str): return {}\n"
                '@local_sub.patch("")\n'
                "def patch_prefs(): return {}\n"
                'router.include_router(local_sub, prefix="/me")\n'
            ),
            "fastapi/src/api/sub.py": (
                "from fastapi import APIRouter\n"
                'sub_router = APIRouter(prefix="/roles")\n'
                '@sub_router.post("/assign")\n'
                "def assign_role(): return {}\n"
            ),
            "fastapi/src/api/extra.py": (
                "from fastapi import APIRouter\n"
                "router = APIRouter()\n"
                '@router.get("/ping")\n'
                "def ping(): return {}\n"
            ),
            "vue3/src/client.ts": (
                "fetch('/api/v1/users');\n"
                "fetch(`/api/v1/users/${uid}`);\n"
                "fetch('/api/v1/users/me/prefs', { method: 'PATCH' });\n"
                "fetch('/api/v1/admin/roles/assign', { method: 'POST' });\n"
                "fetch('/api/v1/extra/ping');\n"
                "fetch('/api/v1/re/ok');\n"
                "fetch('/api/v1/direct/item');\n"
            ),
        },
    )
    assert mod.main(tmp_path) == 0

    cycle_repo = tmp_path / "cycle_repo"
    _write_files(
        cycle_repo,
        {
            "fastapi/src/api/cycle.py": (
                "from fastapi import APIRouter\n"
                "r1 = APIRouter()\n"
                "r2 = APIRouter()\n"
                "r1.include_router(r2)\n"
                "r2.include_router(r1)\n"
                '@r1.get("/api/v1/loop")\n'
                "def loop(): return {}\n"
            ),
            "vue3/src/loop.ts": "fetch('/api/v1/loop');\n",
        },
    )
    assert mod.main(cycle_repo) == 0


def test_api_multi_method_api_route_and_add_api_route(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    mod = _load_mod("api_multi_method", "verify_no_orphan_api_endpoints.py")
    _write_files(
        tmp_path,
        {
            "fastapi/src/main.py": (
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "app.add_api_route(dyn_path, dyn_fn)\n"
                'app.add_api_route("/api/v1/plain", plain_fn)\n'
                'app.add_api_route("/api/v1/direct", fn, methods=["GET", "PATCH"])\n'
            ),
            "fastapi/src/api/v1/multi.py": (
                "from fastapi import APIRouter\n"
                "def dec(): return lambda f: f\n"
                "router = APIRouter()\n"
                "bad_router = APIRouter(prefix=123)\n"
                "@dec()\n"
                '@router.api_route("/items", methods=["GET", "POST"], tags=["m"])\n'
                "def items(): return {}\n"
                '@router.api_route("/pair", methods=("PUT", "DELETE"))\n'
                "def pair(): return {}\n"
                '@router.api_route("/single", methods="POST")\n'
                "def single(): return {}\n"
                '@router.api_route("/kw", name="kw_route")\n'
                "def kw_route(): return {}\n"
                '@router.api_route("/default")\n'
                "def default_route(): return {}\n"
            ),
            "vue3/src/api.ts": (
                "fetch('/api/v1/plain');\n"
                "fetch('/api/v1/direct');\n"
                "fetch('/api/v1/direct', { method: 'PATCH' });\n"
                "fetch('/api/v1/items');\n"
                "fetch('/api/v1/pair', { method: 'PUT' });\n"
                "fetch('/api/v1/pair', { method: 'DELETE' });\n"
                "fetch('/api/v1/single', { method: 'POST' });\n"
                "fetch('/api/v1/kw');\n"
                "fetch('/api/v1/default');\n"
            ),
        },
    )
    assert mod.main(tmp_path) == 1
    out = capsys.readouterr().out
    assert "[POST] /api/v1/items" in out

    (tmp_path / "vue3" / "src" / "api.ts").write_text(
        (tmp_path / "vue3" / "src" / "api.ts").read_text(encoding="utf-8")
        + "fetch('/api/v1/items', { method: 'POST' });\n",
        encoding="utf-8",
    )
    assert mod.main(tmp_path) == 0


def test_api_fetch_variants_and_helper_edge_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _load_mod("api_fetch_edges", "verify_no_orphan_api_endpoints.py")
    _write_files(
        tmp_path,
        {
            "react-frontend/src/api.ts": (
                "fetch('/api/v1/items');\n"
                "fetch(`/api/v1/items/${itemId}`);\n"
                "await fetch('/api/v1/items', "
                "{ headers: { 'X-Opt': 'a)b' }, method: 'POST' });\n"
                "window.fetch('/api/v1/items/1', { method: 'delete' });\n"
                "globalThis.fetch('https://external.example/skip');\n"
                "store.fetch('/api/v1/non-native');\n"
                "refetch('/api/v1/non-native');\n"
            ),
            "node-backend/src/items.ts": (
                "router.get('relative/skip', skipHandler);\n"
                "router.get('/api/v1/items', listItems);\n"
                "router.get('/api/v1/items/:id', getItem);\n"
                "router.post('/api/v1/items', createItem);\n"
                "router.delete('/api/v1/items/:id', deleteItem);\n"
            ),
        },
    )
    assert mod.main(tmp_path) == 0
    assert mod.cli_main([str(tmp_path)]) == 0
    assert mod._find_matching_paren("(unclosed", 0) == len("(unclosed")
    assert mod._expr_to_parts(ast.Constant(value=1)) == []
    bare_call = ast.parse("dec()").body[0]
    assert isinstance(bare_call, ast.Expr) and isinstance(bare_call.value, ast.Call)
    assert mod._extract_call_verbs(bare_call.value) == []
    chain = {f"m{i}": {"r": (f"m{i + 1}", "r")} for i in range(6)}
    assert mod._chase_reexports(("m0", "r"), chain) == ("m4", "r")
    assert mod._match_mod_suffix("", {"a"}) is None
    assert mod._parse_code_safe("def broken(:\n", tmp_path / "broken.py") is None

    sample_py = tmp_path / "sample.py"
    sample_py.write_text("x = 1\n", encoding="utf-8")
    code = sample_py.read_text(encoding="utf-8")
    assert mod._parse_code_safe(code, sample_py) is not None

    only_tests = tmp_path / "only_tests"
    _write_files(only_tests, {"fastapi/src/test_only.py": "x = 1\n"})
    assert (
        mod._extract_fastapi_routes_from_src(only_tests / "fastapi" / "src", only_tests)
        == []
    )

    unreadable_repo = tmp_path / "unreadable_src"
    bad_py = unreadable_repo / "fastapi" / "src" / "main.py"
    _write_files(unreadable_repo, {"fastapi/src/main.py": "x = 1\n"})
    orig_read = Path.read_text
    monkeypatch.setattr(
        Path,
        "read_text",
        lambda self, *a, **kw: (
            (_ for _ in ()).throw(OSError("denied"))
            if self == bad_py
            else orig_read(self, *a, **kw)
        ),
    )
    assert (
        mod._extract_fastapi_routes_from_src(
            unreadable_repo / "fastapi" / "src", unreadable_repo
        )
        == []
    )


def test_ui_jsx_compound_suffixes_and_exclusions(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    mod = _load_mod("ui_jsx", "verify_zero_orphan_vue_components.py")
    hooks_and_entries = tmp_path / "hooks_only"
    _write_files(
        hooks_and_entries,
        {
            "react-frontend/src/main.tsx": "export {};\n",
            "react-frontend/src/main.jsx": "export {};\n",
            "react-frontend/src/index.tsx": "export {};\n",
            "react-frontend/src/index.jsx": "export {};\n",
            "react-frontend/src/vite-env.d.ts": "/// <reference types='vite' />\n",
            "react-frontend/src/types/env.d.ts": "export type X = string;\n",
            "react-frontend/src/hooks/useAuth.tsx": "export const useAuth = () => 1;\n",
            "react-frontend/src/hooks/useSock.jsx": "export const useSock = () => 1;\n",
        },
    )
    assert mod.cli_main([str(hooks_and_entries), "--exit-skipped-code", "17"]) == 17
    assert "0 componentes UI" in capsys.readouterr().out

    jsx_repo = tmp_path / "jsx_repo"
    _write_files(
        jsx_repo,
        {
            "react-frontend/src/components/Button.jsx": "export const Button = 1;\n",
            "react-frontend/src/components/Button.unit.jsx": "import './Button.jsx';\n",
            "react-frontend/src/components/Modal.jsx": "export const Modal = 1;\n",
            "react-frontend/tests/Modal.spec.jsx": (
                "import Modal from '../src/components/Modal.jsx';\n"
            ),
            "react-frontend/src/components/Alert.tsx": "export const Alert = 1;\n",
            "react-frontend/tests/Alert.test.jsx": (
                "import Alert from '../src/components/Alert.tsx';\n"
            ),
            "vue3/src/components/Banner.vue": "<template><div /></template>\n",
            "vue3/src/components/Banner.test.vue": (
                "<script setup>import Banner from './Banner.vue';</script>\n"
            ),
            "vue3/src/components/MyComp.view.vue": "<template><div /></template>\n",
            "vue3/tests/MyComp.view.unit.ts": (
                "import MyComp from '../src/components/MyComp.view.vue';\n"
            ),
            "vue3/tests/setup.ts": "export {};\n",
            "react-frontend/src/components/UserCard.tsx": (
                "export const UserCard = 1;\n"
            ),
        },
    )
    assert mod._strip_compound_suffix("MyComp.unit.tsx") == "MyComp"
    assert mod._strip_compound_suffix("MyComp.spec.jsx") == "MyComp"
    assert mod._strip_compound_suffix("Foo.test.vue") == "Foo"
    assert mod._strip_compound_suffix("README.md") == "README"
    assert mod.main(jsx_repo) == 1
    out = capsys.readouterr().out
    assert "UserCard.tsx" in out
    assert "Banner.test.vue" not in out

    _write_files(
        jsx_repo,
        {"react-frontend/tests/UserCard.unit.jsx": "render(<UserCard />);\n"},
    )
    assert mod.main(jsx_repo) == 0


def test_ui_comment_stripping_rejects_comment_only_and_accepts_real_usage(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    mod = _load_mod("ui_comments", "verify_zero_orphan_vue_components.py")
    _write_files(
        tmp_path,
        {
            "vue3/src/components/GhostPanel.vue": "<template><section /></template>\n",
            "vue3/src/components/Button.tsx": "export const Button = () => null;\n",
            "vue3/src/components/PanelA.vue": "<template><div /></template>\n",
            "vue3/src/components/PanelB.jsx": "export const PanelB = () => null;\n",
            "vue3/src/components/PanelC.tsx": "export const PanelC = () => null;\n",
            "vue3/src/components/PanelD.vue": "<template><div /></template>\n",
            "vue3/src/components/PanelE.vue": "<template><div /></template>\n",
            "vue3/src/components/PanelF.tsx": "export const PanelF = () => null;\n",
            "vue3/src/components/PanelG.tsx": "export const PanelG = () => null;\n",
            "vue3/tests/suite.unit.ts": (
                "// GhostPanel is tested in our dreams\n"
                "/* <GhostPanel /> import GhostPanel from './GhostPanel.vue';"
                " mount(GhostPanel); */\n"
                'const label = " GhostPanel ";\n'
                "import { ButtonGroup } from './ButtonGroup';\n"
                "import { PanelA } from '../src/components';\n"
                "const loadB = () => import('../src/components/PanelB.jsx');\n"
                "const el = <PanelC size='sm' />;\n"
                "mount(PanelD);\n"
                "shallowMount(PanelE);\n"
                "render(<PanelF />);\n"
                "React.createElement(PanelG, null);\n"
            ),
        },
    )
    assert mod.main(tmp_path) == 1
    out = capsys.readouterr().out
    assert "GhostPanel.vue" in out
    assert "Button.tsx" in out
    for covered in (
        "PanelA",
        "PanelB",
        "PanelC",
        "PanelD",
        "PanelE",
        "PanelF",
        "PanelG",
    ):
        assert covered not in out


def test_wave3_ui_and_api_isolation_subrouters_and_regex_escape(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Cubre [26], [27], M041, M066 y L017 para UI/API orphans."""
    ui_mod = _load_mod("ui_wave3", "verify_zero_orphan_vue_components.py")
    api_mod = _load_mod("api_wave3", "verify_no_orphan_api_endpoints.py")

    # 1. [27] + M066 + L017: import type NO cubre, literal entre statements NO cubre,
    #    vue3 NO cubre a react-frontend y test/ singular SÍ se escanea
    ui_ws = tmp_path / "ui_ws"
    _write_files(
        ui_ws,
        {
            "vue3/src/components/Card.vue": "<template><div/></template>\n",
            "vue3/test/Card.unit.ts": (
                "import Card from '../src/components/Card.vue';\n"
            ),
            "react-frontend/src/components/Card.tsx": "export const Card = 1;\n",
            "react-frontend/src/components/TypeOnly.tsx": (
                "export type P = {};\nexport const TypeOnly = 1;\n"
            ),
            "react-frontend/src/components/CrossStmt.tsx": (
                "export const CrossStmt = 1;\n"
            ),
            "react-frontend/tests/other.unit.ts": (
                "import type { P } from '../src/components/TypeOnly.tsx';\n"
                "import { describe } from 'vitest';\n"
                "const fake = \"from '../src/components/CrossStmt.tsx'\";\n"
            ),
        },
    )
    assert ui_mod.main(ui_ws) == 1
    ui_out = capsys.readouterr().out
    assert "Card.vue" not in ui_out
    assert "react-frontend/src/components/Card.tsx" in ui_out
    assert "TypeOnly.tsx" in ui_out
    assert "CrossStmt.tsx" in ui_out

    # 2. [26]: directorio ancestro 'v1' fuera de backend_src no prefija /api/v1
    v1_host = tmp_path / "v1" / "proj"
    _write_files(
        v1_host,
        {
            "fastapi/src/main.py": (
                "from fastapi import APIRouter\n"
                "router = APIRouter()\n"
                '@router.get("/api/v2/health.json")\n'
                "def health_json(): return {}\n"
            ),
            "vue3/src/api.ts": "globalThis.fetch('/api/v2/health.json');\n",
        },
    )
    assert api_mod.main(v1_host) == 0

    # Verificar que '.' en .json quedó escapado (healthXjson falla)
    _write_files(
        v1_host,
        {"vue3/src/api.ts": "globalThis.fetch('/api/v2/healthXjson');\n"},
    )
    assert api_mod.main(v1_host) == 1
    capsys.readouterr()

    # 3. M041 + M066: sub-routers Node intra/cross-file y globalThis.fetch('/api/v2')
    node_ws = tmp_path / "node_sub_ws"
    _write_files(
        node_ws,
        {
            "node-backend/src/routes/users.ts": (
                "import { Router } from 'express';\n"
                "const router = Router();\n"
                "router.get('/', listUsers);\n"
                "router.get('/:id', getUser);\n"
                "export default router;\n"
            ),
            "node-backend/src/app.ts": (
                "import express, { Router } from 'express';\n"
                "import usersRouter from './routes/users';\n"
                "const app = express();\n"
                "const subRouter = Router();\n"
                "subRouter.post('/ping', pingFn);\n"
                "app.use('/api/v2/users', usersRouter);\n"
                "app.use('/api/v3', subRouter);\n"
            ),
            "react-frontend/src/client.ts": (
                "globalThis.fetch('/api/v2/users');\n"
                "globalThis.fetch(`/api/v2/users/${uid}`);\n"
                "await fetch('/api/v3/ping', { method: 'POST' });\n"
            ),
        },
    )
    assert api_mod.main(node_ws) == 0

    # 4. Root UI fallback + stack/root tests y Node import/use variantes
    root_ui = tmp_path / "root_ui_ws"
    _write_files(
        root_ui,
        {
            "src/components/RootCard.vue": "<template><div /></template>\n",
            "tests/RootCard.unit.ts": (
                "import RootCard from '../src/components/RootCard.vue';\n"
                "void RootCard;\n"
            ),
        },
    )
    assert ui_mod.main(root_ui) == 0

    hybrid_ui = tmp_path / "hybrid_ui_ws"
    _write_files(
        hybrid_ui,
        {
            "vue3/src/components/SharedWidget.vue": "<template><div /></template>\n",
            "tests/SharedWidget.unit.ts": (
                "import SharedWidget from 'SharedWidget';\nvoid SharedWidget;\n"
            ),
        },
    )
    assert ui_mod.main(hybrid_ui) == 0

    edge_node = tmp_path / "edge_node_ws"
    _write_files(
        edge_node,
        {
            "node-backend/src/routes/named.ts": (
                "import { Router } from 'express';\n"
                "export const namedRouter = Router();\n"
                "namedRouter.get('/n', listNamed);\n"
            ),
            "node-backend/src/routes/cjs.js": (
                "const { Router } = require('express');\n"
                "const cjsRouter = Router();\n"
                "cjsRouter.get('/c', listCjs);\n"
                "module.exports = cjsRouter;\n"
            ),
            "node-backend/src/routes/inline.ts": (
                "import { Router } from 'express';\n"
                "const inlineRouter = Router();\n"
                "inlineRouter.get('/in', listInline);\n"
                "export default inlineRouter;\n"
            ),
            "node-backend/src/app.ts": (
                "import express from 'express';\n"
                "import { namedRouter as nr } from './routes/named';\n"
                "import missingR from './routes/missing';\n"
                "const cjsRouter = require('./routes/cjs');\n"
                "const app = express();\n"
                "app.use('/api/v1/named', nr);\n"
                "app.use('/api/v1/cjs', cjsRouter);\n"
                "app.use('/api/v1/inline', require('./routes/inline'));\n"
                "app.use('/api/v1/unknown', completelyUnknownIdent);\n"
                "app.use('/api/v1/raw', fnMiddleware);\n"
            ),
            "react-frontend/src/api.ts": (
                "fetch('/api/v1/named/n');\n"
                "fetch('/api/v1/cjs/c');\n"
                "fetch('/api/v1/inline/in');\n"
            ),
        },
    )
    assert api_mod.main(edge_node) == 0
    direct_routes = api_mod._extract_node_file_routes(
        edge_node / "node-backend/src/routes/named.ts", edge_node
    )
    assert len(direct_routes) == 1
    assert api_mod._expand_node_mount("missing.ts", "/api", None, {}, {}, set()) == []


def test_ui_root_pages_fallback_detects_orphan_and_clears_with_unit_test(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Valida que src/pages/ active deteccion UI cuando faltan components/ y views/."""
    ui_mod = _load_mod("ui_pages", "verify_zero_orphan_vue_components.py")
    pages_ws = tmp_path / "root_pages_ws"
    _write_files(
        pages_ws,
        {
            "src/pages/HomePage.tsx": "export const HomePage = () => <main />;\n",
        },
    )
    assert ui_mod.main(pages_ws) == 1
    out = capsys.readouterr().out
    assert "HomePage.tsx" in out

    _write_files(
        pages_ws,
        {
            "tests/HomePage.unit.tsx": (
                "import { HomePage } from '../src/pages/HomePage';\n"
                "render(<HomePage />);\n"
            ),
        },
    )
    assert ui_mod.main(pages_ws) == 0


def test_api_orphans_ignores_tox_nox_and_mutants_directories(tmp_path: Path) -> None:
    """Garantiza que .tox, .nox y mutants no contaminen el inventario de endpoints."""
    api_mod = _load_mod("api_tox_ignore", "verify_no_orphan_api_endpoints.py")
    ws = tmp_path / "tox_ws"
    _write_files(
        ws,
        {
            "fastapi/src/api/ping.py": (
                "from fastapi import APIRouter\n"
                "router = APIRouter()\n"
                "@router.get('/api/v1/ping')\n"
                "def ping(): return {'ok': True}\n"
            ),
            "vue3/src/api/ping.ts": "export const p = () => fetch('/api/v1/ping');\n",
            "fastapi/.tox/py312/lib/python3.12/site-packages/fastapi/example.py": (
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "@app.get('/items/{item_id}')\n"
                "def read_item(item_id: int): return {'id': item_id}\n"
            ),
            "fastapi/mutants/src/api/orphan_mutant.py": (
                "from fastapi import APIRouter\n"
                "router = APIRouter()\n"
                "@router.get('/api/v1/mutant-only')\n"
                "def mut_ep(): return {}\n"
            ),
        },
    )
    assert api_mod.main(ws) == 0


def test_laravel_and_symfony_php_routes_and_yaml_parity(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Valida rutas PHP Laravel (api.php, grupos, apiResource) y Symfony (#[Route])."""
    api_mod = _load_mod("api_php_fw", "verify_no_orphan_api_endpoints.py")
    fw_mod = _load_mod("fw_php_direct", "_api_parity_frameworks.py")

    php_ws = tmp_path / "php_ws"
    _write_files(
        php_ws,
        {
            "composer.json": '{"require": {"laravel/framework": "^11.0"}}\n',
            "routes/web.php": (
                "<?php\n"
                "Route::get('/login', [AuthController::class, 'show']);\n"
                "Route::get('/api/v2/web-hook', fn () => []);\n"
            ),
            "routes/api.php": (
                "<?php\n"
                "# Comentario PHP que no es atributo\n"
                "/* Route::get('/ignored-comment', fn () => []); */\n"
                "Route::prefix('v1')->group(function () {\n"
                "    Route::get('/ping', [PingController::class, 'index']);\n"
                "    Route::any('/echo', [PingController::class, 'echo']);\n"
                "    Route::match(['put', 'patch'], '/sync', [SyncC::class, 'run']);\n"
                "    Route::group(['prefix' => 'admin'], function () {\n"
                "        Route::apiResource('orders', OrderController::class)\n"
                "            ->only(['index', 'update']);\n"
                "        Route::resource('notes', NoteController::class)\n"
                "            ->except(['index', 'store', 'show', 'update']);\n"
                "    });\n"
                "});\n"
                "Route::prefix('v2')->group(base_path('routes/v2.php'));\n"
                "Route::get('/internal-only', fn () => []); // api-parity-ignore\n"
            ),
            "src/Controller/CatalogController.php": (
                "<?php\n"
                "use Symfony\\Component\\Routing\\Attribute\\Route;\n"
                "#[Route('/api/v1/catalog')]\n"
                "final readonly class CatalogController {\n"
                "    #[Route('/{id}', methods: ['GET'])]\n"
                "    public function show(string $id) {}\n"
                "    #[Route(path: '/items', methods: 'POST|PUT')]\n"
                "    public function save() {}\n"
                "    #[Route(path: ['en' => '/localized'])]\n"
                "    public function loc() {}\n"
                "}\n"
                "#[Route('/api/v1/invokable', methods: ['POST'])]\n"
                "class InvokableAction {\n"
                "    public function __invoke() {}\n"
                "}\n"
            ),
            "config/routes.yaml": (
                "# Rutas YAML Symfony\n"
                "home_page:\n"
                "  path: /welcome\n"
                "  controller: App\\Controller\\HomeController::index\n"
                "api_yaml_status:\n"
                "  path: /api/v1/yaml-status\n"
                "  controller: App\\Controller\\StatusController::check\n"
                "  methods: [GET, POST]\n"
                "incomplete_block:\n"
                "  no_colon_line\n"
                "  path: /api/v1/no-controller\n"
            ),
            "frontend/src/api.ts": (
                "fetch('/api/v2/web-hook');\n"
                "fetch('/api/v1/ping');\n"
                "fetch('/api/v1/echo', { method: 'POST' });\n"
                "fetch('/api/v1/sync', { method: 'PUT' });\n"
                "fetch('/api/v1/sync', { method: 'PATCH' });\n"
                "fetch('/api/v1/admin/orders');\n"
                "fetch('/api/v1/admin/orders/42', { method: 'PATCH' });\n"
                "fetch('/api/v1/admin/notes/7', { method: 'DELETE' });\n"
                "fetch('/api/v1/catalog/99');\n"
                "fetch('/api/v1/catalog/items', { method: 'POST' });\n"
                "fetch('/api/v1/catalog/items', { method: 'PUT' });\n"
                "fetch('/api/v1/catalog/localized');\n"
                "fetch('/api/v1/invokable', { method: 'POST' });\n"
                "fetch('/api/v1/yaml-status');\n"
                "fetch('/api/v1/yaml-status', { method: 'POST' });\n"
            ),
        },
    )
    assert api_mod.main(php_ws) == 0
    assert "✔ [API Parity]" in capsys.readouterr().out

    assert fw_mod.join_url_paths("", "") == "/"
    assert fw_mod.join_url_paths("", "users") == "/users"
    assert fw_mod.join_url_paths("api/v1", "/") == "/api/v1"
    assert (
        fw_mod._find_matching_delim("(abc", 0, fw_mod._PAREN_SCAN_RE, ("(", ")")) == 4
    )
    assert list(fw_mod._iter_filtered_files([tmp_path / "missing_dir"], (".py",))) == []
    assert fw_mod._collect_laravel_group_spans("Route::prefix('x')->group(fn)") == []
    assert fw_mod._extract_symfony_raw_path("name: 'only_name'") is None
    assert fw_mod._extract_symfony_routes_from_cleaned("<?php $x = 1;", "a.php") == []
    assert (
        len(
            fw_mod._extract_symfony_routes_from_cleaned(
                "#[Route('/api/v1/free')]\nfunction f() {}\n", "f.php"
            )
        )
        == 1
    )
    assert fw_mod._parse_symfony_yaml_verbs("") == ["GET"]
    assert fw_mod._sveltekit_route_segments(("app", "+server.ts")) is None


def test_django_and_drf_urls_router_viewsets_and_actions_parity(
    tmp_path: Path,
) -> None:
    """Valida Django urls.py, include, DRF DefaultRouter, ViewSets y @action."""
    api_mod = _load_mod("api_django_fw", "verify_no_orphan_api_endpoints.py")
    dj_ws = tmp_path / "django_ws"
    _write_files(
        dj_ws,
        {
            "manage.py": "#!/usr/bin/env python3\n",
            "config/urls.py": (
                "from django.contrib import admin\n"
                "from django.urls import include, path, re_path\n"
                "import billing.views as bv\n"
                "urlpatterns = [\n"
                "    path('admin/', admin.site.urls),\n"
                "    path('api/v1/', include('billing.urls')),\n"
                "    re_path(\n"
                "        r'^api/v1/files/(?P<slug>[\\w-]+)/<path:rest>$',\n"
                "        bv.file_proxy,\n"
                "    ),\n"
                "]\n"
            ),
            "billing/__init__.py": "",
            "billing/broken.py": "def broken(:\n",
            "billing/views.py": (
                "from django.views.decorators.http import (\n"
                "    require_GET, require_POST, require_http_methods,\n"
                ")\n"
                "from rest_framework.decorators import action, api_view\n"
                "from rest_framework.generics import ListCreateAPIView\n"
                "from rest_framework.mixins import ListModelMixin\n"
                "from rest_framework.views import APIView\n"
                "from rest_framework.viewsets import (\n"
                "    GenericViewSet, ModelViewSet, ReadOnlyModelViewSet,\n"
                ")\n"
                "@api_view(['GET', 'POST'])\n"
                "def ping_fbv(request): return None\n"
                "@require_POST\n"
                "def file_proxy(request, slug, rest): return None\n"
                "@require_GET\n"
                "def legacy_get(request): return None\n"
                "@require_http_methods(['DELETE'])\n"
                "def purge_cache(request): return None\n"
                "class InvoiceViewSet(ModelViewSet):\n"
                "    @action(detail=True, methods=['post'], url_path='approve')\n"
                "    def approve_invoice(self, request, pk=None): return None\n"
                "    @action(detail=False)\n"
                "    def summary_stats(self, request): return None\n"
                "class AuditLogViewSet(ReadOnlyModelViewSet):\n"
                "    pass\n"
                "class PartialOnlyViewSet(ListModelMixin, GenericViewSet):\n"
                "    def partial_update(self, request, pk=None): return None\n"
                "class PutOnlyViewSet(GenericViewSet):\n"
                "    def update(self, request, pk=None): return None\n"
                "class DirectReportView(APIView):\n"
                "    def get(self, request): return None\n"
                "    def put(self, request): return None\n"
                "class CustomerListCreate(ListCreateAPIView):\n"
                "    pass\n"
                "class ListOnlyVS(ListModelMixin, GenericViewSet):\n"
                "    pass\n"
                "class UpdMixinVS(GenericViewSet):\n"
                "    def update(self, r): pass\n"
                "    def partial_update(self, r): pass\n"
                "def plain_helper(): return 1\n"
                "@api_view(DYN_VERBS)\n"
                "def dyn_fbv(request): return None\n"
                "class SubBaseClass(pkg[0]):\n"
                "    pass\n"
                "class NonApiPlainClass:\n"
                "    pass\n"
            ),
            "billing/sub_urls.py": (
                "from django.urls import path\n"
                "urlpatterns = []\n"
            ),
            "billing/urls.py": (
                "from django.urls import include, path\n"
                "from rest_framework.routers import DefaultRouter\n"
                "from . import sub_urls, views\n"
                "from .views import CustomerListCreate, DirectReportView, ping_fbv\n"
                "router = DefaultRouter()\n"
                "router.register('invoices', views.InvoiceViewSet)\n"
                "router.register('audits', views.AuditLogViewSet)\n"
                "router.register('ghost', UnknownViewSet)\n"
                "extra_router = DefaultRouter()\n"
                "extra_router.register('partials', views.PartialOnlyViewSet)\n"
                "extra_router.register('puts', views.PutOnlyViewSet)\n"
                "extra_router.register('listonly', views.ListOnlyVS)\n"
                "extra_router.register('updmix', views.UpdMixinVS)\n"
                "urlpatterns = [\n"
                "    path('', include(router.urls)),\n"
                "    path('tup/', include((router.urls, 'billing'))),\n"
                "    path('sub/', include(sub_urls.urls)),\n"
                "    path('adm/', include(site.urls)),\n"
                "    path('notu/', include(views.other)),\n"
                "    path('emptyinc/', include()),\n"
                "    path('numinc/', include(123)),\n"
                "    path(DYN_PATH, ping_fbv),\n"
                "    path('dynfbv/', views.dyn_fbv),\n"
                "    path('callable/', make_view()()),\n"
                "    path('nondict/', views.AuditLogViewSet.as_view(123)),\n"
                "    path('ping/', ping_fbv),\n"
                "    path('legacy/', views.legacy_get),\n"
                "    path('cache/', views.purge_cache),\n"
                "    path('reports/<int:pk>/', DirectReportView.as_view()),\n"
                "    path('customers/', CustomerListCreate.as_view()),\n"
                "    path(\n"
                "        'mapped/',\n"
                "        views.AuditLogViewSet.as_view({'get': 'list'}),\n"
                "    ),\n"
                "] + extra_router.urls\n"
            ),
            "frontend/src/client.ts": (
                "fetch('/api/v1/files/q1/2026/inv.pdf', { method: 'POST' });\n"
                "fetch('/api/v1/invoices');\n"
                "fetch('/api/v1/invoices', { method: 'POST' });\n"
                "fetch('/api/v1/invoices/10');\n"
                "fetch('/api/v1/invoices/10', { method: 'PUT' });\n"
                "fetch('/api/v1/invoices/10', { method: 'DELETE' });\n"
                "fetch('/api/v1/invoices/10/approve', { method: 'POST' });\n"
                "fetch('/api/v1/invoices/summary-stats');\n"
                "fetch('/api/v1/audits');\n"
                "fetch('/api/v1/audits/1');\n"
                "fetch('/api/v1/partials');\n"
                "fetch('/api/v1/partials/5', { method: 'PATCH' });\n"
                "fetch('/api/v1/puts/5', { method: 'PUT' });\n"
                "fetch('/api/v1/listonly');\n"
                "fetch('/api/v1/updmix/5', { method: 'PATCH' });\n"
                "fetch('/api/v1/tup/invoices');\n"
                "fetch('/api/v1/tup/invoices', { method: 'POST' });\n"
                "fetch('/api/v1/tup/invoices/1');\n"
                "fetch('/api/v1/tup/invoices/1', { method: 'PUT' });\n"
                "fetch('/api/v1/tup/invoices/1', { method: 'DELETE' });\n"
                "fetch('/api/v1/tup/invoices/1/approve', { method: 'POST' });\n"
                "fetch('/api/v1/tup/invoices/summary-stats');\n"
                "fetch('/api/v1/tup/audits');\n"
                "fetch('/api/v1/tup/audits/1');\n"
                "fetch('/api/v1/dynfbv');\n"
                "fetch('/api/v1/callable');\n"
                "fetch('/api/v1/nondict');\n"
                "fetch('/api/v1/ping');\n"
                "fetch('/api/v1/ping', { method: 'POST' });\n"
                "fetch('/api/v1/legacy');\n"
                "fetch('/api/v1/cache', { method: 'DELETE' });\n"
                "fetch('/api/v1/reports/3');\n"
                "fetch('/api/v1/reports/3', { method: 'PUT' });\n"
                "fetch('/api/v1/customers');\n"
                "fetch('/api/v1/customers', { method: 'POST' });\n"
                "fetch('/api/v1/mapped');\n"
            ),
        },
    )
    assert api_mod.main(dj_ws) == 0


def test_nextjs_app_router_sveltekit_and_angular_api_and_ui_parity(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Valida Next.js App Router, SvelteKit (+server/+page) y Angular UI/HttpClient."""
    api_mod = _load_mod("api_fs_js", "verify_no_orphan_api_endpoints.py")
    ui_mod = _load_mod("ui_fs_js", "verify_zero_orphan_vue_components.py")

    # 1. Full-stack Next.js App Router + Angular HttpClient<T> generic calls
    next_ws = tmp_path / "next_ws"
    _write_files(
        next_ws,
        {
            "package.json": '{"dependencies": {"next": "15.0.0"}}\n',
            "next.config.mjs": "export default {};\n",
            "app/layout.tsx": "export default function Layout() { return null; }\n",
            "app/loading.tsx": "export default function Loading() { return null; }\n",
            "app/error.tsx": "'use client'; export default function Err() {}\n",
            "app/not-found.tsx": "export default function NotFound() {}\n",
            "app/(marketing)/orders/page.tsx": (
                "export default function OrdersPage() {\n"
                "  fetch('/api/v1/orders/42');\n"
                "  fetch('/api/v1/files/a/b/c');\n"
                "  fetch('/api/v1/tags');\n"
                "  return <main />;\n"
                "}\n"
            ),
            "app/(marketing)/orders/page.test.tsx": "render(<OrdersPage />);\n",
            "app/(marketing)/billing/page.tsx": (
                "export default function BillingPage() { return <section />; }\n"
            ),
            "app/api/v1/(core)/@slot/orders/[id]/route.ts": (
                "// export function POST() {}\n"
                "export async function GET() { return Response.json({}); }\n"
                "const PUT = async () => Response.json({});\n"
                "export { PUT };\n"
            ),
            "app/api/v1/files/[...slug]/route.ts": (
                "export const GET = async () => Response.json({});\n"
            ),
            "app/api/v1/tags/[[tag]]/route.ts": (
                "export function GET() { return Response.json({}); }\n"
            ),
            "src/app/users/user-list.component.ts": (
                "export class UserListComponent {\n"
                "  save(httpClient: any) {\n"
                "    httpClient.put<Record<string, () => void>>(\n"
                "      '/api/v1/orders/42',\n"
                "      {}\n"
                "    );\n"
                "  }\n"
                "}\n"
            ),
        },
    )
    assert api_mod.main(next_ws) == 0
    # UI Orphans: orders/page.test.tsx NO cubre billing/page.tsx ni user-list.component
    assert ui_mod.main(next_ws) == 1
    ui_out = capsys.readouterr().out
    assert "billing/page.tsx" in ui_out
    assert "user-list.component.ts" in ui_out
    assert "orders/page.tsx" not in ui_out
    assert "layout.tsx" not in ui_out

    _write_files(
        next_ws,
        {
            "tests/BillingPage.unit.tsx": (
                "import Page from '../app/(marketing)/billing/page';\nvoid Page;\n"
            ),
            "tests/users.spec.ts": "TestBed.createComponent(UserListComponent);\n",
        },
    )
    assert ui_mod.main(next_ws) == 0

    # 2. SvelteKit (+server.ts, +page.svelte, +layout.svelte, event.fetch)
    sv_ws = tmp_path / "svelte_ws"
    _write_files(
        sv_ws,
        {
            "package.json": '{"devDependencies": {"@sveltejs/kit": "^2.0.0"}}\n',
            "svelte.config.js": "export default {};\n",
            "src/routes/+layout.svelte": "<slot />\n",
            "src/routes/+error.svelte": "<p>Error</p>\n",
            "src/routes/tasks/+page.svelte": (
                "<script lang='ts'>\n"
                "  event.fetch('/api/v1/tasks/abc', { method: 'PATCH' });\n"
                "  fetch('/api/v1/tasks/abc', { method: 'POST' });\n"
                "</script>\n"
            ),
            "src/routes/tasks/+page.test.ts": "import './+page.svelte';\n",
            "src/lib/Counter.svelte": "<button>0</button>\n",
            "src/lib/Counter.spec.svelte": "<script>import './Counter.svelte'</script>",
            "src/routes/api/v1/tasks/[id=uuid]/+server.ts": (
                "export const PATCH = async () => new Response();\n"
                "export function fallback() { return new Response(); }\n"
            ),
        },
    )
    assert api_mod.main(sv_ws) == 0
    assert ui_mod.main(sv_ws) == 0

    # 3. Laravel app/Http sin package.json NO dispara falsos positivos en UI Orphans
    laravel_only = tmp_path / "laravel_app_only"
    _write_files(
        laravel_only,
        {"app/Http/Controllers/UserController.php": "<?php class UserController {}\n"},
    )
    assert ui_mod.main(laravel_only, exit_skipped_code=20) == 20

    # 4. Root angular.json + frontend/app/page.tsx (root index page segment)
    ng_root = tmp_path / "ng_root_cfg"
    _write_files(
        ng_root,
        {
            "angular.json": '{"version": 1}\n',
            "src/root-shell.component.ts": "export class RootShellComponent {}\n",
            "src/root-shell.component.spec.ts": "export {};\n",
        },
    )
    assert ui_mod.main(ng_root) == 0

    fe_app = tmp_path / "fe_app_ws"
    _write_files(
        fe_app,
        {
            "frontend/package.json": '{"dependencies": {"next": "15.0.0"}}\n',
            "frontend/app/(rootgrp)/page.tsx": "export default function P() {}\n",
            "frontend/tests/IndexPage.unit.tsx": "export {};\n",
        },
    )
    assert ui_mod.main(fe_app) == 0

    py_src_only = tmp_path / "py_src_only"
    _write_files(py_src_only, {"src/domain_service.py": "x = 1\n"})
    assert ui_mod.main(py_src_only, exit_skipped_code=20) == 20


def test_adversarial_laravel_fluent_chains_destructured_exports_and_dynamic_pages(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Cubre Laravel fluido, /api-keys, apiResources, export const {GET} y [id]/page."""
    api_mod = _load_mod("api_adv_fw", "verify_no_orphan_api_endpoints.py")
    ui_mod = _load_mod("ui_adv_fw", "verify_zero_orphan_vue_components.py")
    fw_mod = _load_mod("fw_adv_direct", "_api_parity_frameworks.py")

    # 1. Laravel fluent chains without prefix bleed + /api-keys + plural apiResources
    lv_ws = tmp_path / "lv_fluent_ws"
    _write_files(
        lv_ws,
        {
            "composer.json": '{"require": {"laravel/framework": "^11.0"}}\n',
            "routes/api.php": (
                "<?php\n"
                "Route::get('/api', fn () => []);\n"
                "Route::get('/api-keys', fn () => []);\n"
                "Route::prefix('v1')->post('/single', fn () => []);\n"
                "Route::middleware('auth:sanctum')->group(function () {\n"
                "    Route::get('/me', fn () => []);\n"
                "});\n"
                "Route::middleware('api')->match(['put'], '/hook', fn () => []);\n"
                "Route::middleware('api')->apiResource('tickets', T::class)"
                "->only(['index']);\n"
                "Route::prefix('v2')->apiResources(['invoices' => InvoiceC::class]);\n"
            ),
            "frontend/src/client.ts": (
                "fetch('/api');\n"
                "fetch('/api/api-keys');\n"
                "httpClient.request<unknown>('POST', '/api/v1/single');\n"
                "httpClient.request('GET', '/api/me');\n"
                "httpClient.request('PUT', '/api/hook');\n"
                "httpClient.request('GET', '/api/tickets');\n"
                "fetch('/api/v2/invoices');\n"
                "fetch('/api/v2/invoices', { method: 'POST' });\n"
                "fetch('/api/v2/invoices/1');\n"
                "fetch('/api/v2/invoices/1', { method: 'PUT' });\n"
                "fetch('/api/v2/invoices/1', { method: 'DELETE' });\n"
                "httpClient.request(dynamicReq);\n"
                "httpClient.request('OPTIONS', '/api/me');\n"
                "httpClient.request('GET', '/external-non-api');\n"
                "httpClient.request<Unclosed('GET', '/api/me');\n"
            ),
        },
    )
    assert api_mod.main(lv_ws) == 0

    # 2. Next.js Auth.js destructured export const { GET, POST } & dynamic [id]/page
    nx_adv = tmp_path / "nx_adv_ws"
    _write_files(
        nx_adv,
        {
            "package.json": '{"dependencies": {"next": "15.1.0", "react": "19.0.0"}}\n',
            "app/api/auth/[...nextauth]/route.ts": (
                "export type { Ignored } from './types';\n"
                "export { type LocalOnly, , handler as PUT } from './h';\n"
                "export const { rawGet: GET, POST } = handlers;\n"
            ),
            "app/orders/[id]/page.tsx": (
                "export default function OrderDetail() {\n"
                "  fetch('/api/auth/signin');\n"
                "  fetch('/api/auth/callback', { method: 'POST' });\n"
                "  fetch('/api/auth/session', { method: 'PUT' });\n"
                "  return <main />;\n"
                "}\n"
            ),
            "app/users/[id]/page.tsx": (
                "export default function UserDetail() { return <main />; }\n"
            ),
            "tests/orders-detail.test.tsx": (
                "import Page from '../app/orders/[id]/page';\nvoid Page;\n"
            ),
        },
    )
    assert api_mod.main(nx_adv) == 0
    # orders/[id]/page NO debe enmascarar a users/[id]/page
    assert ui_mod.main(nx_adv) == 1
    out = capsys.readouterr().out
    assert "users/[id]/page.tsx" in out
    assert "orders/[id]/page.tsx" not in out

    _write_files(nx_adv, {"tests/UsersIdPage.unit.tsx": "export {};\n"})
    assert ui_mod.main(nx_adv) == 0
    assert ui_mod._resolve_route_import_prefix("page.tsx") == "app"
    assert ui_mod._resolve_route_import_prefix("app/(grp)/page.tsx") == r"app/\(grp\)"
    assert fw_mod._laravel_stmt_prefix(0, "", []) == ""


def test_react_frontend_app_router_and_python_django_marker_parity(
    tmp_path: Path,
) -> None:
    """Audita Next.js react-frontend/app/ sin src/ y marcador python/manage.py."""
    api_mod = _load_mod("api_rf_app_dj", "verify_no_orphan_api_endpoints.py")

    rf_next = tmp_path / "rf_next_app_only"
    _write_files(
        rf_next,
        {
            "react-frontend/package.json": '{"dependencies": {"next": "15.1.0"}}\n',
            "react-frontend/app/api/v1/orders/route.ts": (
                "export async function GET() { return Response.json([]); }\n"
            ),
            "react-frontend/app/orders/page.tsx": (
                "export default function Orders() {\n"
                "  fetch('/api/v1/orders');\n"
                "  return null;\n"
                "}\n"
            ),
        },
    )
    assert api_mod.main(rf_next, exit_skipped_code=20) == 0

    py_dj = tmp_path / "py_django_marker"
    _write_files(
        py_dj,
        {
            "python/manage.py": "#!/usr/bin/env python3\n",
            "react-frontend/src/api.ts": (
                "export const load = () => fetch('/api/v1/missing');\n"
            ),
        },
    )
    assert api_mod.main(py_dj, exit_skipped_code=20) == 1


def test_flask_blueprint_route_and_add_url_rule_parity(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Hito 38: Valida Blueprint, register_blueprint, @route(methods) y add_url_rule."""
    api_mod = _load_mod("api_flask_h38", "verify_no_orphan_api_endpoints.py")

    proj = tmp_path / "flask_app"
    _write_files(
        proj,
        {
            "backend/src/orders.py": (
                "from flask import Blueprint\n"
                "orders_bp = Blueprint('orders', __name__, url_prefix='/orders')\n"
                "@orders_bp.route('/<int:order_id>', methods=['GET', 'DELETE'])\n"
                "def order_detail(order_id: int):\n"
                "    return {'id': order_id}\n"
                "@orders_bp.post('/create')\n"
                "def create_order():\n"
                "    return {'ok': True}\n"
            ),
            "backend/src/app.py": (
                "from flask import Flask\n"
                "from orders import orders_bp\n"
                "app = Flask(__name__)\n"
                "app.register_blueprint(orders_bp, url_prefix='/api/v1')\n"
                "@app.route('/api/v1/files/<path:filepath>')\n"
                "def get_file(filepath: str):\n"
                "    return filepath\n"
                "def list_tags():\n"
                "    return []\n"
                "app.add_url_rule(\n"
                "    '/api/v1/tags', view_func=list_tags, methods=['GET']\n"
                ")\n"
                "DYNAMIC_PATH = '/ignored'\n"
                "@app.route(DYNAMIC_PATH)\n"
                "def dyn_route():\n"
                "    return ''\n"
            ),
            "frontend/src/client.ts": (
                "export const load = () => {\n"
                "  fetch('/api/v1/orders/42');\n"
                "  fetch('/api/v1/orders/42', { method: 'DELETE' });\n"
                "  fetch('/api/v1/orders/create', { method: 'POST' });\n"
                "  fetch('/api/v1/files/docs/2026/a.pdf');\n"
                "  fetch('/api/v1/tags');\n"
                "};\n"
            ),
        },
    )
    assert api_mod.main(proj, exit_skipped_code=20) == 0

    _write_files(
        proj,
        {
            "backend/src/extra.py": (
                "from flask import Blueprint\n"
                "extra_bp = Blueprint('extra', __name__, url_prefix='/api/v1')\n"
                "@extra_bp.route('/orphan-flask', methods=['POST'])\n"
                "def orphan_flask():\n"
                "    return {}\n"
            ),
        },
    )
    assert api_mod.main(proj, exit_skipped_code=20) == 1
    out = capsys.readouterr().out
    assert "/api/v1/orphan-flask" in out


def test_hito39_nestjs_koa_hono_and_nuxt_nitro_api_parity(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Hito 39: Valida NestJS, Koa, Hono HTTP/OpenAPI, Nuxt Nitro y $fetch/useFetch."""
    api_mod = _load_mod("api_h39_fw", "verify_no_orphan_api_endpoints.py")
    web_mod = _load_mod("web_h39_direct", "_api_parity_web_frameworks.py")

    proj = tmp_path / "h39_poly_ws"
    _write_files(
        proj,
        {
            "nuxt.config.ts": "export default defineNuxtConfig({});\n",
            "backend/src/main.ts": (
                "app.setGlobalPrefix('api');\n"
                "import ordersApp from './orders';\n"
                "import pkg from 'hono';\n"
                "app.route('/api/v1/orders', ordersApp);\n"
                "const localSub = new Hono();\n"
                "app.route('/api/v1/local', localSub);\n"
                "localSub.get('/ping', (c) => c.text('ok'));\n"
            ),
            "backend/src/users.controller.ts": (
                "@Controller({ path: 'users', version: '1' })\n"
                "export class UsersController {\n"
                "  @Get(':id')\n"
                "  show() { return {}; }\n"
                "  @Version(['2'])\n"
                "  @UseGuards(AuthGuard)\n"
                "  @Post('create')\n"
                "  create() { return {}; }\n"
                "}\n"
                "@Controller()\n"
                "export class RootController {\n"
                "  @Get('health-nest')\n"
                "  health() { return {}; }\n"
                "}\n"
                "@Controller('plain')\n"
                "export class PlainController {\n"
                "  @Delete('item')\n"
                "  del() { return {}; }\n"
                "}\n"
            ),
            "backend/src/koa_routes.ts": (
                "import Router from '@koa/router';\n"
                "const kr = new Router({ prefix: '/api/v1/koa' });\n"
                "kr.get('/items', listKoa).post('/items', createKoa);\n"
                "const kr2 = new KoaRouter();\n"
                "kr2.prefix('/api/v1/koa2');\n"
                "kr2.put('/sync', syncKoa);\n"
                "kr2.get('not-a-path', ignoredFn);\n"
            ),
            "backend/src/orders.ts": (
                "import { OpenAPIHono, createRoute } from '@hono/zod-openapi';\n"
                "const ordersApp = new OpenAPIHono();\n"
                "const base = ordersApp.basePath('/api/v1/hono');\n"
                "const listRoute = createRoute({\n"
                "  method: 'get',\n"
                "  path: '/catalog',\n"
                "});\n"
                "base.openapi(listRoute, (c) => c.json([]));\n"
                "base.openapi(createRoute({ method: 'post', path: '/buy' }), fn);\n"
                "base.openapi(unknownRef, fn);\n"
                "base.openapi(createRoute(), fn);\n"
                "ordersApp.get('/list', (c) => c.json([]));\n"
                "app.basePath('/api/v1/inline').get('/fast', fn);\n"
                "export default ordersApp;\n"
            ),
            "server/api/tasks/index.get.ts": (
                "export default defineEventHandler(() => []);\n"
            ),
            "server/api/tasks/[id].post.ts": (
                "export default eventHandler(() => ({ ok: true }));\n"
            ),
            "server/api/files/[...slug].ts": (
                "export default defineEventHandler(() => ({ wild: true }));\n"
            ),
            "server/api/helper_not_handler.ts": "export const helper = 1;\n",
            "server/routes/healthz.ts": (
                "export default defineEventHandler(() => 'ok');\n"
            ),
            "pages/index.vue": (
                "<script setup lang='ts'>\n"
                "await $fetch('/api/v1/users/42');\n"
                "await $fetch('/api/v2/users/create', { method: 'POST' });\n"
                "await useFetch('/api/health-nest');\n"
                "await $fetch('/api/plain/item', { method: 'DELETE' });\n"
                "await useLazyFetch('/api/v1/koa/items');\n"
                "await $fetch('/api/v1/koa/items', { method: 'POST' });\n"
                "await $fetch('/api/v1/koa2/sync', { method: 'PUT' });\n"
                "await $fetch('/api/v1/local/ping');\n"
                "await $fetch('/api/v1/orders/list');\n"
                "await $fetch('/api/v1/hono/catalog');\n"
                "await $fetch('/api/v1/hono/buy', { method: 'POST' });\n"
                "await $fetch('/api/v1/inline/fast');\n"
                "await useFetch('/api/tasks');\n"
                "await $fetch('/api/tasks/9', { method: 'POST' });\n"
                "await $fetch('/api/files/a/b/c.pdf', { method: 'PATCH' });\n"
                "await $fetch('/healthz');\n"
                "</script>\n"
            ),
        },
    )
    assert api_mod.main(proj, exit_skipped_code=20) == 0
    assert "✔ [API Parity]" in capsys.readouterr().out

    # Cobertura de borde para helpers directos de _api_parity_web_frameworks
    assert web_mod._find_brace_end("{unclosed", 0) == 9
    assert web_mod._parse_nitro_file_route(("index.get.ts",), "/api") == (
        "GET",
        "/api",
    )
    assert web_mod.extract_nestjs_routes_from_scope([tmp_path / "missing"], proj) == []
    assert (
        web_mod.extract_koa_hono_routes_from_scope([tmp_path / "missing"], proj) == []
    )
    assert web_mod._resolve_node_import_file(proj / "a.ts", "./nope", {}) is None
    assert web_mod._parse_inline_create_route("createRoute()") is None
    assert web_mod._parse_inline_create_route("createRoute({ foo: 1 })") is None


def test_hito39_nuxt_gate4_ui_exempts_app_error_layouts_and_scans_root_pages(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Hito 39: Gate 4 Nuxt exime app/error/layouts/*.vue y escanea pages/components."""
    ui_mod = _load_mod("ui_nuxt_h39", "verify_zero_orphan_vue_components.py")
    nuxt_ws = tmp_path / "nuxt_ui_ws"
    _write_files(
        nuxt_ws,
        {
            "nuxt.config.ts": "export default defineNuxtConfig({});\n",
            "app.vue": "<template><NuxtPage /></template>\n",
            "error.vue": "<template><div>Error</div></template>\n",
            "layouts/default.vue": "<template><slot /></template>\n",
            "pages/Dashboard.vue": "<template><h1>Dash</h1></template>\n",
            "components/OrphanBanner.vue": "<template><aside /></template>\n",
        },
    )
    assert ui_mod.main(nuxt_ws) == 1
    out = capsys.readouterr().out
    assert "OrphanBanner.vue" in out
    assert "app.vue" not in out
    assert "error.vue" not in out
    assert "default.vue" not in out

    _write_files(
        nuxt_ws,
        {
            "tests/Dashboard.unit.ts": (
                "import Dashboard from '../pages/Dashboard.vue';\n"
                "import OrphanBanner from '../components/OrphanBanner.vue';\n"
                "void Dashboard;\n"
                "void OrphanBanner;\n"
            ),
        },
    )
    assert ui_mod.main(nuxt_ws) == 0


def test_fastify_parity_register_auto_prefix_inline_and_multiline_route(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Fastify parity: register multi-hop, autoPrefix, inline, .route({}) y anti-FP."""
    api_mod = _load_mod("api_fastify_parity", "verify_no_orphan_api_endpoints.py")
    web_mod = _load_mod("web_fastify_direct", "_api_parity_web_frameworks.py")

    proj = tmp_path / "fastify_ws"
    _write_files(
        proj,
        {
            "node-backend/src/server.ts": (
                "import Fastify from 'fastify';\n"
                "import ordersPlugin from './plugins/orders';\n"
                "import { autoPlugin } from './plugins/auto';\n"
                "const srv = Fastify();\n"
                "srv.register(ordersPlugin, { prefix: '/api/v1' });\n"
                "srv.register(autoPlugin);\n"
                "srv.register(async (scoped) => {\n"
                "  scoped.get('/inline', async () => []);\n"
                "  scoped.get('/files/*', async () => 'ok');\n"
                "}, { prefix: '/api/v1/catalog' });\n"
                "srv.route({\n"
                "  method: ['GET', 'POST', 'HEAD'],\n"
                "  url: '/api/v1/orders/:id',\n"
                "  handler: async () => ({ ok: true }),\n"
                "});\n"
                "srv.route({ method: 'GET', url: 'relative-ignore' });\n"
                "unknownObj.route({ method: 'GET', url: '/api/v1/unknown' });\n"
                "unknownObj.get('/api/v1/unknown-sh', () => null);\n"
                "srv.route({ method: 'DELETE', url: '/api/v1/drop' });"
                " // api-parity-ignore\n"
            ),
            "node-backend/src/plugins/orders.ts": (
                "import type { FastifyInstance } from 'fastify';\n"
                "import billingPlugin from './billing';\n"
                "export default async function ordersPlugin("
                "instance: FastifyInstance) {\n"
                "  instance.get('/orders', async () => []);\n"
                "  instance.register(billingPlugin, { prefix: '/billing' });\n"
                "}\n"
            ),
            "node-backend/src/plugins/billing.js": (
                "export default async function billingPlugin(f) {\n"
                "  f.post<{ Body: { ok: boolean } }>('/charge', async () => ({}));\n"
                "}\n"
            ),
            "node-backend/src/plugins/auto.ts": (
                "import type { FastifyInstance } from 'fastify';\n"
                "export const autoPrefix = '/api/v1/auto';\n"
                "export async function autoPlugin(fastify: FastifyInstance) {\n"
                "  fastify.get('/status', async () => ({ ok: true }));\n"
                "  fastify.get('*', async () => ({ ok: true }));\n"
                "}\n"
            ),
            "node-backend/tests/orders.unit.ts": (
                "import Fastify from 'fastify';\n"
                "const app = Fastify();\n"
                "await app.inject({ method: 'DELETE', url: '/api/v1/fake-only' });\n"
            ),
            "react-frontend/src/api.ts": (
                "export async function load() {\n"
                "  await fetch('/api/v1/orders');\n"
                "  await fetch('/api/v1/billing/charge', { method: 'POST' });\n"
                "  await fetch('/api/v1/auto/status');\n"
                "  await fetch('/api/v1/auto/any/sub');\n"
                "  await fetch('/api/v1/catalog/inline');\n"
                "  await fetch('/api/v1/catalog/files/a/b.png');\n"
                "  await fetch('/api/v1/orders/42');\n"
                "  await fetch('/api/v1/orders/42', { method: 'POST' });\n"
                "}\n"
            ),
        },
    )
    assert api_mod.main(proj, exit_skipped_code=20) == 0
    assert "✔ [API Parity]" in capsys.readouterr().out

    # Disambiguation: Fastify .route({ ... }) must NOT trigger is_koa_or_hono_code
    assert (
        web_mod.is_koa_or_hono_code("fastify.route({ method: 'GET', url: '/x' });")
        is False
    )
    assert web_mod.is_koa_or_hono_code("app.route('/api/v1', subApp);") is True
    assert web_mod.extract_fastify_routes_from_scope([tmp_path / "missing"], proj) == []
    assert web_mod._find_delim_end("('escaped \\' )')", 0, "(", ")") == 15
    assert web_mod._find_delim_end("(unclosed", 0, "(", ")") == 8
    assert web_mod._join_distinct_prefix("/api", "/api/v1") == "/api/v1"
    assert web_mod._parse_fastify_obj_verbs("{ method: 'OPTIONS' }") == []
    cyc_prefs, _ = web_mod._propagate_fastify_mounts(
        [("a.ts", "b.ts", "/b"), ("b.ts", "a.ts", "/a")]
    )
    assert "a.ts" in cyc_prefs and "b.ts" in cyc_prefs

    # Negative: adding an unconsumed Fastify route must fail Gate 5
    srv_file = proj / "node-backend/src/server.ts"
    srv_file.write_text(
        srv_file.read_text(encoding="utf-8")
        + "\n\n\nsrv.get('/api/v1/orphan-fastify', async () => ({}));\n",
        encoding="utf-8",
    )
    assert api_mod.main(proj, exit_skipped_code=20) == 1
    assert "/api/v1/orphan-fastify" in capsys.readouterr().out






