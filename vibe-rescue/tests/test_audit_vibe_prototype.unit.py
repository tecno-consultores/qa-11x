# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Pruebas unitarias trimodales para audit_vibe_prototype.py (QA-11X)."""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import sys
from pathlib import Path

import pytest

_VIBE_DIR = Path(__file__).resolve().parents[1]
if str(_VIBE_DIR) not in sys.path:
    sys.path.insert(0, str(_VIBE_DIR))

import _vibe_rules as vr  # noqa: E402
import audit_vibe_prototype as auditor  # noqa: E402
from _vibe_rules import (  # noqa: E402
    TEST_FILE_RE,
    find_line,
    is_env_file_ignored,
    is_test_path,
)


def test_virgin_empty_project_requires_rescue(tmp_path: Path) -> None:
    """Fixture Virgen: directorio vacio falla VIBE-QA-005 con --enforce."""
    virgin = tmp_path / "virgin_app"
    virgin.mkdir()

    report = auditor.audit_prototype(virgin)
    assert report["verdict"] == "RESCUE_REQUIRED"
    assert [item["rule_id"] for item in report["findings"]] == ["VIBE-QA-005"]
    assert auditor.main(["--target", str(virgin), "--enforce"]) == 1


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("auth.unit.py", True),
        ("card.unit.ts", True),
        ("table.unit.tsx", True),
        ("repo.int.py", True),
        ("checkout.e2e.ts", True),
        ("InvoiceControllerTest.php", True),
        ("limpieza.bats", True),
        ("api.feature", True),
        ("test_core.py", True),
        ("core_test.py", True),
        ("contest.php", False),
        ("latest.ts", False),
    ],
)
def test_extended_test_file_patterns(filename: str, expected: bool) -> None:
    """Valida deteccion ampliada de pruebas evitando falsos positivos PHP."""
    assert bool(TEST_FILE_RE.search(filename)) is expected


def _write_nominal_sql_and_docker(clean: Path) -> None:
    (clean / "sql").mkdir(parents=True, exist_ok=True)
    sql_body = (
        "/* bloque multi-linea\n"
        "   CREATE TABLE comment_only (id INT);\n"
        "   WITH CHECK (true) */\n"
        "CREATE TABLE public.orders (id UUID PRIMARY KEY);\n"
        "ALTER TABLE orders ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;\n"
        'CREATE TABLE IF NOT EXISTS "audit_events" (id UUID PRIMARY KEY);\n'
        "ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;\n"
        "ALTER TABLE ONLY public.audit_events FORCE ROW LEVEL SECURITY;\n"
    )
    (clean / "sql" / "schema.sql").write_text(sql_body, encoding="utf-8")
    docker_body = (
        "FROM --platform=linux/amd64 node:22-alpine@sha256:abc123 AS builder\n"
        "USER root\n"
        "FROM builder AS runtime\n"
        "USER 1001\n"
        "FROM scratch AS empty_stage\n"
        "USER 1001\n"
    )
    (clean / "Dockerfile").write_text(docker_body, encoding="utf-8")


def test_nominal_multistage_rls_and_self_audit_pass(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Fixture Nominal: multi-etapa valida, comentario multi-linea y auto-auditoria."""
    clean = tmp_path / "nominal_app"
    (clean / "src").mkdir(parents=True)
    (clean / "tests").mkdir(parents=True)
    (clean / ".gitignore").write_text(".env\n", encoding="utf-8")
    (clean / ".env").write_text(
        "DATABASE_URL=postgres://user:pw@db/app\n",
        encoding="utf-8",
    )
    (clean / "tsconfig.json").write_text('{"compilerOptions":{"strict":true}}\n')
    (clean / "src" / "routes.ts").write_text(
        "app.post('/items', (req) => req.headers['Idempotency-Key']);\n",
        encoding="utf-8",
    )
    (clean / "billing.unit.tsx").write_text(
        "export const ok = true;\n",
        encoding="utf-8",
    )
    _write_nominal_sql_and_docker(clean)

    assert auditor.main(["--target", str(clean), "--enforce"]) == 0
    out = capsys.readouterr().out.strip()
    assert "ENTERPRISE_READY" in out

    toolkit_copy = tmp_path / "vibe_toolkit"
    (toolkit_copy / "templates").mkdir(parents=True)
    (toolkit_copy / "tests").mkdir(parents=True)
    for rel_file in (
        "audit_vibe_prototype.py",
        "_vibe_parsers.py",
        "_vibe_rules.py",
        "_vibe_v319_rules.py",
        "templates/rls_hardening.sql",
        "tests/test_audit_vibe_prototype.unit.py",
    ):
        shutil.copy2(_VIBE_DIR / rel_file, toolkit_copy / rel_file)

    self_report = auditor.audit_prototype(toolkit_copy)
    assert self_report["verdict"] == "ENTERPRISE_READY"
    assert self_report["score"] == 100
    assert self_report["findings"] == []

    # En un repo consumidor bootstrappeado con código legacy sucio en src/,
    # la auto-auditoría aislada sigue en 100 mientras el repo completo falla.
    (toolkit_copy / "src").mkdir()
    (toolkit_copy / "src" / "legacy.ts").write_text(
        "export const leaky: any = 1;\n", encoding="utf-8"
    )
    dirty_consumer_report = auditor.audit_prototype(toolkit_copy)
    assert dirty_consumer_report["verdict"] == "RESCUE_REQUIRED"


def _create_degraded_sql_and_docker(degraded: Path) -> None:
    (degraded / "sql").mkdir(parents=True, exist_ok=True)
    sql_body = (
        "/* line 1 comment\n"
        "   line 2 comment\n"
        "   line 3 comment */\n"
        "CREATE TABLE protected_tbl (id UUID PRIMARY KEY);\n"
        "ALTER TABLE protected_tbl ENABLE ROW LEVEL SECURITY;\n"
        "ALTER TABLE protected_tbl FORCE ROW LEVEL SECURITY;\n"
        "CREATE TABLE exposed_tbl (id UUID PRIMARY KEY);\n"
        "CREATE POLICY bad ON exposed_tbl USING (true);\n"
        "ALTER ROLE r WITH BYPASSRLS;\n"
    )
    (degraded / "sql" / "migration.sql").write_text(sql_body, encoding="utf-8")
    docker_body = (
        "FROM python\n"
        "USER 1001\n"
        "FROM localhost:5000/worker\n"
        "FROM alpine:3.21@sha256:abcdef01 AS final_stage\n"
    )
    (degraded / "Dockerfile").write_text(docker_body, encoding="utf-8")
    (degraded / "Dockerfile.rootend").write_text(
        "FROM alpine:3.21@sha256:abcdef01\nUSER 1001\nUSER root\n",
        encoding="utf-8",
    )


def _create_degraded_app_code(degraded: Path, raw_secret: str) -> None:
    (degraded / "src").mkdir(parents=True, exist_ok=True)
    (degraded / ".env").write_text(
        f"VITE_SERVICE_ROLE_SECRET={raw_secret}\nAPI_SECRET={raw_secret}\n",
        encoding="utf-8",
    )
    padding = "\n".join(f"const x{i} = {i};" for i in range(12))
    (degraded / "src" / "client.tsx").write_text(
        f"const tok = '{raw_secret}';\n"
        "const cfg = import.meta.env.VITE_PUBLIC_SERVICE_ROLE;\n"
        "const db = supabaseAdmin;\n"
        "const v:" + " any = 1;\n"
        "await page.waitFor" + "Timeout(100);\n"
        f"{padding}\n",
        encoding="utf-8",
    )
    (degraded / "src" / "api.py").write_text(
        "@app.post('/pay')\ndef pay():\n    return {'ok': True}\n",
        encoding="utf-8",
    )
    (degraded / "tsconfig.json").write_text('{"compilerOptions":{"strict":false}}\n')


def test_degraded_per_table_sql_line_preservation_and_docker_rules(
    tmp_path: Path,
) -> None:
    """Fixture Degradada: RLS por tabla, preservacion \\n en SQL y Dockerfile."""
    degraded = tmp_path / "degraded_app"
    degraded.mkdir()
    raw_secret = "sk-" + "proj-" + ("z" * 24)
    _create_degraded_sql_and_docker(degraded)
    _create_degraded_app_code(degraded, raw_secret)

    report = auditor.audit_prototype(degraded, max_lines=10)
    assert report["verdict"] == "RESCUE_REQUIRED"
    assert raw_secret not in json.dumps(report)

    sql_rls_findings = [
        f
        for f in report["findings"]
        if f["file"] == "sql/migration.sql" and "exposed_tbl" in f["message"]
    ]
    assert len(sql_rls_findings) == 1
    assert sql_rls_findings[0]["line"] == 7

    docker_lines = {
        (f["file"], f["line"], f["message"])
        for f in report["findings"]
        if f["file"].startswith("Dockerfile")
    }
    assert any(f == "Dockerfile" and ln == 1 for f, ln, _ in docker_lines)
    assert any(f == "Dockerfile" and ln == 3 for f, ln, _ in docker_lines)
    assert any(f == "Dockerfile" and ln == 4 for f, ln, _ in docker_lines)
    assert any(f == "Dockerfile.rootend" and ln == 3 for f, ln, _ in docker_lines)


def test_remediation_redaction_and_cli_boundaries(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verifica emision idempotente, redaccion y contencion de rutas."""
    jwt_sample = "Bearer eyJhbGciOiJI.abc1234567.sig9999999"
    assert "REDACTED_SECRET" in auditor.redact_secrets(jwt_sample)
    app = tmp_path / "cli_app"
    (app / "tests").mkdir(parents=True)
    (app / "tests" / "ok.unit.py").write_text("assert True\n", encoding="utf-8")
    (app / "Dockerfile.empty").write_text("RUN echo hi\n", encoding="utf-8")

    code = auditor.main(
        [
            "--target",
            ".",
            "--workspace-root",
            str(app),
            "--no-dry-run",
            "--emit-remediation",
            "qa11x-rescue",
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["remediation"]["written_files"]) == 3
    re_emit_args = [
        "--target",
        str(app),
        "--no-dry-run",
        "--emit-remediation",
        "qa11x-rescue",
    ]
    assert auditor.main(re_emit_args) == 0
    _ = capsys.readouterr()

    assert auditor.main(["--target", "%2e%2e/etc"]) == 2
    assert auditor.main(["--target", str(app), "--max-lines", "0"]) == 2
    assert auditor.main(["--target", str(tmp_path / "nope")]) == 2
    _ = capsys.readouterr()

    with pytest.raises(ValueError, match="Path traversal"):
        auditor.resolve_contained_path("../outside", allowed_roots=(app,))
    with pytest.raises(ValueError, match="fuera"):
        auditor.resolve_contained_path("/etc/hosts", allowed_roots=(app,))


def test_vibe_rules_edge_cases_and_script_dir_reload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cubre find_line default, comentarios .env, Dockerfile latest/flags y sys.path."""
    assert find_line(["clean line"], re.compile("missing"), default=7) == 7

    edge_app = tmp_path / "edge_app"
    (edge_app / "tests").mkdir(parents=True)
    (edge_app / "tests" / "ok.unit.py").write_text("assert True\n", encoding="utf-8")
    (edge_app / ".gitignore").write_text(".env\n", encoding="utf-8")
    (edge_app / ".env").write_text(
        "# comentario\n\nAPP_ENV=development\n", encoding="utf-8"
    )
    (edge_app / "Dockerfile").write_text(
        "FROM --platform=linux/amd64\nFROM node:latest\nUSER 1001\n",
        encoding="utf-8",
    )

    rep = auditor.audit_prototype(edge_app)
    assert rep["verdict"] == "RESCUE_REQUIRED"
    assert any(
        f["rule_id"] == "VIBE-QA-005" and f["line"] == 2
        for f in rep["findings"]
    )

    monkeypatch.setattr(
        sys,
        "path",
        [p for p in sys.path if not p or Path(p).resolve() != _VIBE_DIR],
    )
    spec = importlib.util.spec_from_file_location(
        "audit_vibe_prototype_isolated", _VIBE_DIR / "audit_vibe_prototype.py"
    )
    assert spec is not None and spec.loader is not None
    isolated = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(isolated)
    assert str(_VIBE_DIR) in sys.path
    assert isolated.DEFAULT_MAX_LINES == auditor.DEFAULT_MAX_LINES


def test_gitignore_per_env_file_and_extended_secret_patterns(
    tmp_path: Path,
) -> None:
    """Valida cobertura .gitignore por nombre especifico y llaves AIza/github_pat."""
    app = tmp_path / "env_app"
    (app / "src").mkdir(parents=True)
    (app / "tests").mkdir(parents=True)
    (app / "tests" / "ok.unit.py").write_text("assert True\n", encoding="utf-8")
    (app / ".gitignore").write_text(".env\n.env.local\n", encoding="utf-8")
    (app / ".env").write_text(
        "API_SECRET=super_secret_value_01\n",  # qa-secret-fixture-ok
        encoding="utf-8",
    )
    (app / ".env.local").write_text(
        "API_SECRET=super_local_secret_02\n",  # qa-secret-fixture-ok
        encoding="utf-8",
    )
    (app / ".env.production").write_text(
        "API_SECRET=super_prod_secret_03\n",  # qa-secret-fixture-ok
        encoding="utf-8",
    )

    g_key = "AIza" + "SyDummyTokenForUnitTest12345"
    gh_pat = "github_pat_" + "11ABCDEFG0123456789_xyz"
    (app / "src" / "keys.ts").write_text(
        f"export const g = '{g_key}';\nexport const p = '{gh_pat}';\n",
        encoding="utf-8",
    )

    report = auditor.audit_prototype(app)
    assert report["verdict"] == "RESCUE_REQUIRED"
    env_files = {
        item["file"] for item in report["findings"] if item["file"].startswith(".env")
    }
    assert env_files == {".env.production"}
    key_findings = [
        item for item in report["findings"] if item["file"] == "src/keys.ts"
    ]
    assert len(key_findings) == 2
    assert g_key not in json.dumps(report)
    assert gh_pat not in json.dumps(report)

    (app / ".gitignore").write_text(".env*\n!.env.local\n", encoding="utf-8")
    negated_report = auditor.audit_prototype(app)
    neg_env_files = {
        item["file"]
        for item in negated_report["findings"]
        if item["file"].startswith(".env")
    }
    assert neg_env_files == {".env.local"}

    rls_sql = (_VIBE_DIR / "templates" / "rls_hardening.sql").read_text(
        encoding="utf-8"
    )
    assert "v_supplied_hash <> v_expected_hash" in rls_sql
    assert "RAISE EXCEPTION 'WORM hash validation error" in rls_sql
    assert "WORM semantic audit error" in rls_sql
    assert "SECURITY DEFINER" in rls_sql
    assert (
        "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.audit_log_worm"
        in rls_sql
    )
    assert "WORM tenant isolation error" in rls_sql
    assert "p_resource_display_name must be human-readable" in rls_sql
    assert "pg_catalog.jsonb_build_array" in rls_sql
    assert "idx_tenant_records_tenant_id" in rls_sql
    assert "idx_audit_log_worm_tenant_seq" in rls_sql


def test_gitignore_star_env_and_dot_env_wildcard_for_root_env(
    tmp_path: Path,
) -> None:
    """Valida is_env_file_ignored en _vibe_rules.py (.env, /*.env, negaciones)."""
    assert is_env_file_ignored(".env", ".env", frozenset({"*.env"})) is True
    assert is_env_file_ignored(".env", ".env", frozenset({".env.*"})) is False
    assert is_env_file_ignored("sub/.env", ".env", ("/.env",)) is False
    assert is_env_file_ignored(".env", ".env", ("/.env",)) is True
    assert is_env_file_ignored(".env", ".env", ("/.env*", "!.env.local")) is True
    assert (
        is_env_file_ignored(".env.local", ".env.local", (".env*", "!/.env.local"))
        is False
    )
    assert (
        is_env_file_ignored(
            "sub/.env.local", ".env.local", (".env*", "!/.env.local")
        )
        is True
    )
    assert (
        is_env_file_ignored(".env.local", ".env.local", {".env*", "!.env.local"})
        is False
    )
    assert is_env_file_ignored(".env.prod", ".env.prod", {".env*"}) is True
    assert is_test_path(Path("tests/.gitkeep")) is False

    app = tmp_path / "star_env_app"
    (app / "tests").mkdir(parents=True)
    (app / "tests" / "ok.unit.py").write_text("assert True\n", encoding="utf-8")
    (app / ".gitignore").write_text("*.env\n", encoding="utf-8")
    (app / ".env").write_text(
        "API_SECRET=super_secret_value_01\n",  # qa-secret-fixture-ok
        encoding="utf-8",
    )
    ignored_rep = auditor.audit_prototype(app)
    assert not any(f["file"] == ".env" for f in ignored_rep["findings"])

    (app / ".gitignore").write_text(".env.*\n", encoding="utf-8")
    exposed_rep = auditor.audit_prototype(app)
    assert any(f["file"] == ".env" for f in exposed_rep["findings"])


def test_rls_no_force_disable_order_gitkeep_and_emit_dot_guard(
    tmp_path: Path,
) -> None:
    """Verifica [98] NO FORCE/DISABLE RLS, M190 .gitkeep y L097 --emit-remediation ."""
    rls_neg = tmp_path / "rls_neg_app"
    (rls_neg / "sql").mkdir(parents=True)
    (rls_neg / "tests").mkdir(parents=True)
    (rls_neg / "tests" / ".gitkeep").write_text("", encoding="utf-8")
    (rls_neg / "sql" / "bad.sql").write_text(
        "CREATE TABLE wallets (id UUID PRIMARY KEY);\n"
        "ALTER TABLE wallets ENABLE ROW LEVEL SECURITY;\n"
        "ALTER TABLE wallets FORCE ROW LEVEL SECURITY;\n"
        "ALTER TABLE wallets NO FORCE ROW LEVEL SECURITY;\n"
        "CREATE TABLE disabled_tbl (id UUID PRIMARY KEY);\n"
        "ALTER TABLE disabled_tbl ENABLE ROW LEVEL SECURITY;\n"
        "ALTER TABLE disabled_tbl FORCE ROW LEVEL SECURITY;\n"
        "ALTER TABLE disabled_tbl DISABLE ROW LEVEL SECURITY;\n",
        encoding="utf-8",
    )
    (rls_neg / ".gitignore").write_text("/.env\n!/.env.local\n", encoding="utf-8")
    (rls_neg / "sub").mkdir()
    (rls_neg / "sub" / ".env").write_text(
        "DB_SECRET=exposed_sub_env_secret\n",  # qa-secret-fixture-ok
        encoding="utf-8",
    )
    (rls_neg / ".env.local").write_text(
        "LOCAL_SECRET=exposed_negated_local_01\n",  # qa-secret-fixture-ok
        encoding="utf-8",
    )
    rep = auditor.audit_prototype(rls_neg)
    msgs = [f["message"] for f in rep["findings"]]
    assert any("wallets" in m for m in msgs)
    assert any("disabled_tbl" in m for m in msgs)
    assert any("Cero archivos de prueba" in m for m in msgs)
    flagged_env = {f["file"] for f in rep["findings"] if ".env" in f["file"]}
    assert flagged_env == {"sub/.env", ".env.local"}

    assert auditor.main(["--target", str(rls_neg), "--emit-remediation", "."]) == 2


def test_remediation_rejects_dangling_and_ancestor_symlinks(tmp_path: Path) -> None:
    """Rechaza symlinks colgantes y ancestros symlink en emit_dir."""
    outside = tmp_path / "outside"
    outside.mkdir()
    ws = tmp_path / "ws"
    (ws / "tests").mkdir(parents=True)
    (ws / "tests" / "ok.unit.py").write_text("assert True\n", encoding="utf-8")

    # 1. Symlink colgante en archivo destino de remediacion
    emit = ws / "rescue_out"
    emit.mkdir()
    pwned = outside / "pwned.sql"
    (emit / "rls_hardening.sql").symlink_to(pwned)

    with pytest.raises(ValueError, match="Symlink rechazado"):
        auditor.audit_prototype(ws, dry_run=False, emit_dir=emit)
    assert not pwned.exists()

    # 2. Ancestro symlink en emit_dir apuntando fuera de target_dir
    sym_dir = ws / "sym_dir"
    sym_dir.symlink_to(outside)
    with pytest.raises(ValueError, match="fuera de target_dir"):
        auditor.audit_prototype(
            ws, dry_run=False, emit_dir=sym_dir / "escaped_rescue"
        )
    assert not (outside / "escaped_rescue").exists()

    # 3. Ancestro symlink interno dentro de target_dir
    real_sub = ws / "real_sub"
    real_sub.mkdir()
    internal_sym = ws / "internal_sym"
    internal_sym.symlink_to(real_sub)
    with pytest.raises(ValueError, match="Symlink rechazado"):
        auditor.audit_prototype(
            ws, dry_run=False, emit_dir=internal_sym / "nested_out"
        )
    assert not (real_sub / "nested_out").exists()


def test_angular_and_sveltekit_client_secret_and_cache_dirs(tmp_path: Path) -> None:
    """Detecta NG_APP_*/PUBLIC_* y supabaseAdmin en .svelte ignorando caches SSR."""
    app = tmp_path / "ng_svelte_app"
    (app / "src" / "routes").mkdir(parents=True)
    (app / ".svelte-kit").mkdir(parents=True)
    (app / ".angular").mkdir(parents=True)
    (app / "tests").mkdir(parents=True)
    (app / "tests" / "ok.unit.py").write_text("assert True\n", encoding="utf-8")
    (app / "src" / "env.ts").write_text(
        "export const k = process.env.NG_APP_PRIVATE_KEY;\n",
        encoding="utf-8",
    )
    (app / "src" / "routes" / "+page.svelte").write_text(
        "<script>\n"
        "  const s = import.meta.env.PUBLIC_SERVICE_ROLE_KEY;\n"
        "  supabaseAdmin.from('items');\n"
        "</script>\n",
        encoding="utf-8",
    )
    (app / ".svelte-kit" / "generated.ts").write_text(
        "export const ignored = process.env.NG_APP_SECRET_KEY;\n",
        encoding="utf-8",
    )
    (app / ".angular" / "cache.ts").write_text(
        "export const ignored = process.env.PUBLIC_API_KEY;\n",
        encoding="utf-8",
    )

    rep = auditor.audit_prototype(app)
    assert rep["verdict"] == "RESCUE_REQUIRED"
    assert any(
        f["rule_id"] == "VIBE-SEC-001"
        and f["file"] == "src/env.ts"
        and "NG_APP_PRIVATE_KEY" in f["message"]
        for f in rep["findings"]
    )
    assert any(
        f["rule_id"] == "VIBE-SEC-001"
        and f["file"] == "src/routes/+page.svelte"
        and "PUBLIC_SERVICE_ROLE_KEY" in f["message"]
        for f in rep["findings"]
    )
    assert any(
        f["rule_id"] == "VIBE-RLS-002" and f["file"] == "src/routes/+page.svelte"
        for f in rep["findings"]
    )
    assert not any(
        f["file"].startswith((".svelte-kit/", ".angular/")) for f in rep["findings"]
    )


def test_angular_component_svelte_runes_and_sveltekit_const_post(
    tmp_path: Path,
) -> None:
    """Detecta VIBE-RLS-002 en *.component.ts/*.svelte.ts y POST en +server.ts."""
    app = tmp_path / "ng_svelte_runes"
    (app / "src" / "app" / "users").mkdir(parents=True)
    (app / "src" / "lib").mkdir(parents=True)
    (app / "src" / "routes" / "api" / "orders").mkdir(parents=True)
    (app / "tests").mkdir(parents=True)
    (app / "tests" / "ok.unit.py").write_text("assert True\n", encoding="utf-8")
    (app / "src" / "app" / "users" / "users.component.ts").write_text(
        'export class UsersComponent { run() { return supabaseAdmin.from("u"); } }\n',
        encoding="utf-8",
    )
    (app / "src" / "lib" / "session.svelte.ts").write_text(
        'export const key = "service_role";\n',
        encoding="utf-8",
    )
    (app / "src" / "routes" / "api" / "orders" / "+server.ts").write_text(
        "export const POST: RequestHandler = async ({ request }) => "
        "new Response(request.url);\n",
        encoding="utf-8",
    )
    (app / "src" / "lib" / "methods.ts").write_text(
        'export const POST = "POST";\n',
        encoding="utf-8",
    )

    rep = auditor.audit_prototype(app)
    findings = rep["findings"]
    assert any(
        f["rule_id"] == "VIBE-RLS-002"
        and f["file"] == "src/app/users/users.component.ts"
        for f in findings
    )
    assert any(
        f["rule_id"] == "VIBE-RLS-002" and f["file"] == "src/lib/session.svelte.ts"
        for f in findings
    )
    assert any(
        f["rule_id"] == "VIBE-TYPE-003"
        and f["file"] == "src/routes/api/orders/+server.ts"
        for f in findings
    )
    assert not any(
        f["rule_id"] == "VIBE-TYPE-003" and f["file"] == "src/lib/methods.ts"
        for f in findings
    )


def test_hito39_nuxt_public_secret_and_nestjs_post_idempotency(
    tmp_path: Path,
) -> None:
    """Hito 39: Valida NUXT_PUBLIC_SECRET (VIBE-SEC-001) y NestJS @Post (TYPE-003)."""
    app = tmp_path / "nuxt_nest_vibe"
    (app / "pages").mkdir(parents=True)
    (app / "src" / "orders").mkdir(parents=True)
    (app / "tests").mkdir(parents=True)
    (app / "tests" / "ok.unit.py").write_text("assert True\n", encoding="utf-8")
    (app / "pages" / "index.vue").write_text(
        "<script setup lang='ts'>\n"
        "const k = process.env.NUXT_PUBLIC_SECRET_KEY;\n"
        "</script>\n",
        encoding="utf-8",
    )
    (app / "src" / "orders" / "orders.controller.ts").write_text(
        "@Controller('orders')\n"
        "export class OrdersController {\n"
        "  @Post('create')\n"
        "  create() { return { ok: true }; }\n"
        "}\n",
        encoding="utf-8",
    )
    rep = auditor.audit_prototype(app)
    findings = rep["findings"]
    assert any(
        f["rule_id"] == "VIBE-SEC-001"
        and f["file"] == "pages/index.vue"
        and "NUXT_PUBLIC_SECRET_KEY" in f["message"]
        for f in findings
    )
    assert any(
        f["rule_id"] == "VIBE-TYPE-003"
        and f["file"] == "src/orders/orders.controller.ts"
        for f in findings
    )


def test_fastify_mutating_routes_vibe_type_003(tmp_path: Path) -> None:
    """Fastify parity: shorthand con genericos y .route() multilinea (TYPE-003)."""
    app = tmp_path / "fastify_vibe"
    (app / "src").mkdir(parents=True)
    (app / "tests").mkdir(parents=True)
    (app / "tests" / "ok.unit.ts").write_text(
        "export const ok = true;\n", encoding="utf-8"
    )
    (app / "src" / "shorthand.ts").write_text(
        "export async function ordersPlugin(instance: FastifyInstance) {\n"
        "  instance.post<{ Body: { amt: number } }>('/pay', async () => ({}));\n"
        "}\n",
        encoding="utf-8",
    )
    (app / "src" / "declarative.ts").write_text(
        "const fastify = Fastify();\n"
        "fastify.route({\n"
        "  method: 'POST',\n"
        "  url: '/charge',\n"
        "  handler: async () => ({}),\n"
        "});\n",
        encoding="utf-8",
    )
    (app / "src" / "safe.ts").write_text(
        "const fastify = Fastify();\n"
        "fastify.post('/safe', async (req) => req.headers['idempotency-key']);\n",
        encoding="utf-8",
    )
    rep = auditor.audit_prototype(app)
    findings = [f for f in rep["findings"] if f["rule_id"] == "VIBE-TYPE-003"]
    assert any(f["file"] == "src/shorthand.ts" and f["line"] == 2 for f in findings)
    assert any(f["file"] == "src/declarative.ts" and f["line"] == 2 for f in findings)
    assert not any(f["file"] == "src/safe.ts" for f in findings)


def test_v319_pg17_views_rsc_webhooks_and_supply_chain_rules(tmp_path: Path) -> None:
    """REQ-005/REQ-006/REQ-007: PG17 views, RSC actions, webhooks y lockfiles."""
    app = tmp_path / "v319_vibe"
    (app / "sql").mkdir(parents=True)
    (app / "src" / "actions").mkdir(parents=True)
    (app / "src" / "webhooks").mkdir(parents=True)
    (app / "tests").mkdir(parents=True)
    (app / "tests" / "ok.unit.ts").write_text("export const ok = true;\n", "utf-8")

    # PG17 views: unsafe vs security_invoker vs MATERIALIZED vs qa-11x-ignore
    (app / "sql" / "views.sql").write_text(
        "CREATE TABLE orders (id UUID PRIMARY KEY, tenant_id UUID NOT NULL);\n"
        "ALTER TABLE orders ENABLE ROW LEVEL SECURITY;\n"
        "ALTER TABLE orders FORCE ROW LEVEL SECURITY;\n"
        "CREATE VIEW public.v_unsafe_orders AS SELECT * FROM orders;\n"
        "CREATE VIEW public.v_safe_orders WITH (security_invoker = true) AS\n"
        "  SELECT * FROM orders;\n"
        "CREATE MATERIALIZED VIEW public.mv_totals AS SELECT count(*) FROM orders;\n"
        "-- qa-11x-ignore QA-PG17-RLS: vista agregada publica\n"
        "CREATE VIEW public.v_ignored AS SELECT 1;\n",
        encoding="utf-8",
    )

    # React Server Actions: unsafe private vs pre-auth login vs hardened private
    (app / "src" / "actions" / "unsafe.ts").write_text(
        "'use server';\n"
        "export async function deleteInvoice(id: string) {\n"
        "  return db.invoices.delete(id);\n"
        "}\n",
        encoding="utf-8",
    )
    (app / "src" / "actions" / "login.ts").write_text(
        "'use server';\n"
        "import { z } from 'zod';\n"
        "const S = z.object({ email: z.string().email() });\n"
        "export async function loginAction(raw: unknown) {\n"
        "  const input = S.safeParse(raw);\n"
        "  return input.success;\n"
        "}\n",
        encoding="utf-8",
    )
    (app / "src" / "actions" / "safe.ts").write_text(
        "'use server';\n"
        "import { z } from 'zod';\n"
        "const S = z.object({ id: z.string().uuid() });\n"
        "export async function archiveOrder(raw: unknown) {\n"
        "  const session = await getServerSession();\n"
        "  if (!session) throw new Error('401');\n"
        "  return S.parse(raw);\n"
        "}\n",
        encoding="utf-8",
    )

    # Webhooks: unsigned vs signed
    (app / "src" / "webhooks" / "stripe.ts").write_text(
        "app.post('/webhooks/stripe', async (req, res) => {\n"
        "  const event = req.body;\n"
        "  await processEvent(event);\n"
        "  return res.json({ ok: true });\n"
        "});\n",
        encoding="utf-8",
    )
    (app / "src" / "webhooks" / "signed.ts").write_text(
        "app.post('/webhooks/github', async (req, res) => {\n"
        "  const sig = req.headers['x-hub-signature-256'];\n"
        "  if (!crypto.timingSafeEqual(expected, Buffer.from(sig))) return 401;\n"
        "  return res.json({ ok: true });\n"
        "});\n",
        encoding="utf-8",
    )

    # Supply chain: missing lockfile + wildcard dependency + pinned + non-string dep
    (app / "package.json").write_text(
        json.dumps(
            {
                "name": "vibe-demo",
                "dependencies": {
                    "zod": "latest",
                    "lodash": "*",
                    "react": "^19.0.0",
                    "weird": 123,
                },
            }
        ),
        encoding="utf-8",
    )
    (app / "pyproject.toml").write_text('[project]\nname = "demo"\n', encoding="utf-8")

    rep = auditor.audit_prototype(app)
    findings = rep["findings"]
    assert any(
        f["rule_id"] == "VIBE-RLS-002"
        and "v_unsafe_orders" in f["message"]
        and "security_invoker" in f["message"]
        for f in findings
    )
    assert not any(
        f["rule_id"] == "VIBE-RLS-002"
        and any(k in f["message"] for k in ("v_safe_orders", "mv_totals", "v_ignored"))
        for f in findings
    )
    assert any(
        f["rule_id"] == "VIBE-TYPE-003" and f["file"] == "src/actions/unsafe.ts"
        for f in findings
    )
    assert not any(
        f["rule_id"] == "VIBE-TYPE-003"
        and f["file"] in {"src/actions/login.ts", "src/actions/safe.ts"}
        for f in findings
    )
    assert any(
        f["rule_id"] == "VIBE-SEC-001" and f["file"] == "src/webhooks/stripe.ts"
        for f in findings
    )
    assert not any(
        f["rule_id"] == "VIBE-SEC-001" and f["file"] == "src/webhooks/signed.ts"
        for f in findings
    )
    qa005 = [f for f in findings if f["rule_id"] == "VIBE-QA-005"]
    assert any("lockfile" in f["message"].lower() for f in qa005)
    assert any("pyproject.toml" in f["file"] for f in qa005)
    assert any("latest" in f["message"] or "*" in f["message"] for f in qa005)
    assert not any("react" in f["message"] for f in qa005)

    # Edge cases: malformed package.json, non-dict package.json, unreadable SQL path
    from _vibe_v319_rules import detect_workspace_has_rls_v319

    assert detect_workspace_has_rls_v319([app / "does_not_exist.sql"]) is False
    bad_pkg_app = tmp_path / "bad_pkg_app"
    bad_pkg_app.mkdir()
    (bad_pkg_app / "package.json").write_text("{broken-json", encoding="utf-8")
    auditor.audit_prototype(bad_pkg_app)
    (bad_pkg_app / "package.json").write_text("[]", encoding="utf-8")
    auditor.audit_prototype(bad_pkg_app)

    rls_sql = (_VIBE_DIR / "templates" / "rls_hardening.sql").read_text(
        encoding="utf-8"
    )
    assert "c.relkind IN ('r', 'p')" in rls_sql


def test_ola1b_vibe_parity_sql_lexer_hmac_monorepo_docker_and_rls_hardening(
    tmp_path: Path,
) -> None:
    """R-013/RX-03/B-029/B-032/B-036/B-037: paridad TS-Python y rls_hardening."""
    app = tmp_path / "ola1b_vibe"
    (app / "sql").mkdir(parents=True)
    (app / "src" / "actions").mkdir(parents=True)
    (app / "src" / "components").mkdir(parents=True)
    (app / "src" / "webhooks").mkdir(parents=True)
    (app / "src" / "routes").mkdir(parents=True)
    (app / "packages" / "web").mkdir(parents=True)
    (app / "tests").mkdir(parents=True)
    (app / "tests" / "ok.unit.ts").write_text("export const ok = true;\n", "utf-8")

    # B-029 + R-013 + RX-03 + B-036: single-pass SQL comments, cross-file RLS,
    # bare qa-11x-ignore rejected, >400 char view header parsed
    long_cols = ", ".join(f"col_{i}" for i in range(60))
    (app / "sql" / "001_schema.sql").write_text(
        "CREATE TABLE orders (id UUID PRIMARY KEY, tenant_id UUID NOT NULL);\n"
        "-- /* line comment trapping block start\n"
        "CREATE TABLE bypassed_tbl (id UUID PRIMARY KEY);\n"
        "-- */ line comment end\n"
        "-- qa-11x-ignore\n"
        "CREATE VIEW v_bare_ignore AS SELECT id FROM orders;\n"
        f"CREATE VIEW v_long_hdr ({long_cols}) AS SELECT id FROM orders;\n",
        encoding="utf-8",
    )
    (app / "sql" / "002_rls.sql").write_text(
        "ALTER TABLE orders ENABLE ROW LEVEL SECURITY;\n"
        "ALTER TABLE orders FORCE ROW LEVEL SECURITY;\n",
        encoding="utf-8",
    )

    # B-029: untracked .env with JWT + sk_live_ under non-sensitive key name
    jwt_a, jwt_b, jwt_c = (
        "eyJhbGciOiJIUzI1NiJ9",
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
        "sig_value_123456",
    )
    jwt_tok = f"{jwt_a}.{jwt_b}.{jwt_c}"
    stripe_live = "sk_live_" + "1234567890abcdef1234"
    (app / ".env").write_text(
        f"CUSTOM_VAL={jwt_tok}\nSTRIPE_LIVE={stripe_live}\n",
        encoding="utf-8",
    )

    # B-032: Dockerfile pinned only by tag (no @sha256:) MUST fail VIBE-QA-005
    (app / "Dockerfile").write_text(
        "FROM python:3.15-slim\nUSER 1001\n",
        encoding="utf-8",
    )

    # RX-03 + B-036: destructured Server Action passes; export default unsafe fails
    (app / "src" / "actions" / "destructured.ts").write_text(
        "'use server';\n"
        "import { type } from 'arktype';\n"
        "const S = type({ id: 'string' });\n"
        "export async function upd(\n"
        "  { id }: { id: string }\n"
        "): Promise<{ ok: boolean }> {\n"
        "  const s = await verifySession();\n"
        "  const r = S({ id });\n"
        "  if (r instanceof type.errors) throw new Error('400');\n"
        "  return { ok: Boolean(s) };\n"
        "}\n",
        encoding="utf-8",
    )
    (app / "src" / "actions" / "default_bad.ts").write_text(
        "'use server';\n"
        "export default async function (x: string) {\n"
        "  return cookies();\n"
        "}\n",
        encoding="utf-8",
    )

    # B-036: UI WebhookBadge anti-FP + non-constant createHmac !== flagged
    (app / "src" / "components" / "WebhookBadge.ts").write_text(
        "export const WebhookBadge = (s: string) => `status:${s}`;\n",
        encoding="utf-8",
    )
    (app / "src" / "webhooks" / "weak_hmac.ts").write_text(
        "import { createHmac } from 'node:crypto';\n"
        "app.post('/webhooks/pay', (req, res) => {\n"
        "  const k = req.headers['Idempotency-Key'];\n"
        "  const h = createHmac('sha256', sec).update(body).digest('hex');\n"
        "  if (h !== req.headers['x-sig']) return 401;\n"
        "  return res.json({ k });\n"
        "});\n",
        encoding="utf-8",
    )

    # R-013: Fastify method array
    (app / "src" / "routes" / "arr.ts").write_text(
        "fastify.route({\n"
        "  method: ['GET', 'POST'],\n"
        "  url: '/x',\n"
        "  handler: async () => 1,\n"
        "});\n",
        encoding="utf-8",
    )

    # B-036: monorepo lockfile + optionalDependencies checked + peerDependencies exempt
    (app / "package.json").write_text(
        json.dumps(
            {
                "name": "root",
                "peerDependencies": {"react": "*"},
                "optionalDependencies": {"optbad": "latest"},
            }
        ),
        encoding="utf-8",
    )
    (app / "packages" / "web" / "package.json").write_text(
        json.dumps({"name": "web", "dependencies": {"subbad": "*"}}),
        encoding="utf-8",
    )

    rep = auditor.audit_prototype(app, dry_run=False, emit_dir=app / "qa11x-rescue")
    findings = rep["findings"]
    assert not any("CREATE TABLE 'orders'" in f["message"] for f in findings)
    assert any("CREATE TABLE 'bypassed_tbl'" in f["message"] for f in findings)
    assert any("CREATE VIEW 'v_bare_ignore'" in f["message"] for f in findings)
    assert any("CREATE VIEW 'v_long_hdr'" in f["message"] for f in findings)
    assert any(
        f["rule_id"] == "VIBE-QA-005"
        and f["file"] == "Dockerfile"
        and "@sha256" in f["message"]
        for f in findings
    )
    assert not any(f["file"].endswith("destructured.ts") for f in findings)
    assert any(
        f["rule_id"] == "VIBE-TYPE-003" and f["file"].endswith("default_bad.ts")
        for f in findings
    )
    assert not any(f["file"].endswith("WebhookBadge.ts") for f in findings)
    assert any(
        f["rule_id"] == "VIBE-SEC-001" and f["file"].endswith("weak_hmac.ts")
        for f in findings
    )
    assert any(
        f["rule_id"] == "VIBE-TYPE-003" and f["file"].endswith("arr.ts")
        for f in findings
    )
    assert len([f for f in findings if f["file"] == ".env"]) >= 2
    assert not any("'react'" in f["message"] for f in findings)
    assert any("'optbad'" in f["message"] for f in findings)
    assert any(
        f["file"] == "packages/web/package.json" and "'subbad'" in f["message"]
        for f in findings
    )
    # B-032: 4-field evidence + Not checked: in report & RESCUE_PLAN.md
    assert "not_checked" in rep
    assert all("minimal_fix" in f and "skip_impact" in f for f in findings)
    plan_md = (app / "qa11x-rescue" / "RESCUE_PLAN.md").read_text(encoding="utf-8")
    assert "## Not checked:" in plan_md
    assert "**Fix mínimo:**" in plan_md

    # B-037 approved: rls_hardening.sql hardening assertions
    rls_sql = (_VIBE_DIR / "templates" / "rls_hardening.sql").read_text("utf-8")
    assert "TO CURRENT_USER" not in rls_sql
    assert "app_worm_writer" in rls_sql
    assert "UNIQUE (tenant_id, id)" in rls_sql
    assert "p_created_at TIMESTAMPTZ DEFAULT clock_timestamp()" in rls_sql
    assert "regexp_replace" in rls_sql
    assert "[1-8][0-9a-f]{3}" in rls_sql
    assert "pgcrypto" in rls_sql
    assert rls_sql.count("DROP FUNCTION IF EXISTS") == 1


def test_vibe_parsers_and_v319_edge_branch_coverage(tmp_path: Path) -> None:
    """Cubre lexer SQL, Server Actions avanzadas, view ignores y Not checked:."""
    import _vibe_parsers as vp
    import _vibe_v319_rules as v319

    # SQL single-pass lexer: escaped quotes, unclosed quote, $tag$, nested /* */
    sql_sample = (
        "SELECT 'it''s -- ok', $fn$/* keep */$fn$, $bad, $$raw$$;\n"
        "/* outer /* inner */ still comment\n*/ SELECT 1;\n"
        "SELECT 'unclosed"
    )
    stripped = vp.strip_sql_comments_single_pass(sql_sample)
    assert "'it''s -- ok'" in stripped
    assert "$fn$/* keep */$fn$" in stripped
    assert "still comment" not in stripped
    assert vp._read_dollar_tag("$", 0) is None
    assert vp._consume_sql_dollar("$fn$unclosed", 0) == ("$fn$unclosed", 12)

    # Top-level block comment + inline use server + generic/const/object return
    assert vp.has_top_level_use_server(["/* c\n */", "// note", "'use server';"])
    assert not vp.has_top_level_use_server(["/* c */", "const x = 1;"])
    hdr = vp.extract_action_header
    assert hdr("export function <T>(x: T) {}", allow_non_exported=False) is None
    assert (
        hdr("export const fn: Fn = async <T>(x: T) => 1;", allow_non_exported=False)
        is not None
    )
    assert hdr("export const a => 1;", allow_non_exported=False) is None
    assert hdr("export const 123 = 1;", allow_non_exported=False) is None
    assert hdr("export default const x = () => 1;", allow_non_exported=False) is None
    assert vp._find_paren_after_generic("fn<T", 2) == -1
    assert vp._skip_js_str("'a\\'b'", 0) == 6
    assert vp._skip_js_str("'unclosed", 0) == 9
    assert vp._skip_balanced("(a 'b')", 0, ("(", ")")) == 7
    assert vp._skip_balanced("(unclosed", 0, ("(", ")")) == 9
    assert vp._find_body_brace("(): { ok: boolean } { return { ok: true }; }", 2) == 20
    assert vp._find_body_brace("() => 42;", 2) == -1
    assert vp.slice_action_body(
        ["export const f = (x: string) => x;"], 0, 17
    ).endswith(";")
    assert vp.is_direct_inline_use_server("const x = 1;") is False
    assert (
        vp.is_direct_inline_use_server("function f() {\n  // c\n  'use server';\n}")
        is True
    )
    assert vp.is_direct_inline_use_server("function f() {\n  return 1;\n}") is False

    # View ignore: expired date, invalid date, non-matching rule, missing colon
    assert v319._is_expired_reason("expires=2020-01-01 legacy") is True
    assert v319._is_expired_reason("expires=9999-99-99 bad date") is False
    assert v319._is_valid_view_ignore_line("-- qa-11x-ignore no-colon") is False
    assert (
        v319._is_valid_view_ignore_line("-- qa-11x-ignore OTHER: long reason 123456")
        is False
    )
    assert v319._extract_view_name("CREATE TABLE x") == "view"

    # Inline 'use server', .py/.d.ts webhook skip, monorepo pyproject, not_checked
    edge_dir = tmp_path / "edge_app"
    (edge_dir / "node_modules").mkdir(parents=True)
    (edge_dir / "node_modules" / "skip.ts").write_text(
        "export const x: any = 1;\n", "utf-8"
    )
    (edge_dir / "src").mkdir(parents=True)
    (edge_dir / "src" / "types").mkdir(parents=True)
    (edge_dir / "tests").mkdir(parents=True)
    (edge_dir / "tests" / "ok.unit.ts").write_text("export const ok = true;\n", "utf-8")
    (edge_dir / "README.txt").write_text("non-scannable\n", "utf-8")
    (edge_dir / "src" / "inline.tsx").write_text(
        "export function Page() {\n"
        "  async function saveInline(raw: unknown) {\n"
        "    'use server';\n"
        "    return raw;\n"
        "  }\n"
        "  return saveInline;\n"
        "}\n",
        "utf-8",
    )
    (edge_dir / "src" / "types" / "webhook.d.ts").write_text(
        "export type W = string;\n", "utf-8"
    )
    (edge_dir / "src" / "tenant_orm.py").write_text(
        "q = 'app.current_tenant_id'\n", "utf-8"
    )
    (edge_dir / "sub_py").mkdir()
    (edge_dir / "sub_py" / "pyproject.toml").write_text(
        '[project]\nname="s"\n', "utf-8"
    )
    (edge_dir / "uv.lock").write_text("version = 1\n", "utf-8")
    (edge_dir / "sym_skip.ts").symlink_to(edge_dir / "README.txt")
    (edge_dir / ".gitignore").write_text("apps/*/.env\n", "utf-8")
    assert is_env_file_ignored("apps/web/.env", ".env", ("apps/*/.env",)) is True

    rep = auditor.audit_prototype(edge_dir, dry_run=True)
    assert any("saveInline" in f["message"] for f in rep["findings"])
    assert not any("Page" in f["message"] for f in rep["findings"])
    assert not any("webhook.d.ts" in f["file"] for f in rep["findings"])
    assert not any("pyproject.toml" in f["file"] for f in rep["findings"])
    assert any("ignored directory" in item for item in rep["not_checked"])
    assert any("symbolic link" in item for item in rep["not_checked"])
    assert any("non-code/binary" in item for item in rep["not_checked"])
    empty_plan = vp.build_rescue_plan_md(
        edge_dir, (100, "ENTERPRISE_READY", "rls.sql"), [], ()
    )
    assert empty_plan.endswith("- Ninguna exclusion de alcance registrada.\n")
    assert (
        v319.detect_workspace_has_rls_v319([edge_dir / "src" / "tenant_orm.py"])
        is True
    )

    # atomic write cleanup on error
    with pytest.raises(OSError):
        vp.write_atomic_new_file(edge_dir / "tests", "cannot replace dir")


def test_vibe_parsers_and_v319_diff_edges(tmp_path: Path) -> None:
    """Cubre bordes de _vibe_parsers, _vibe_rules, _vibe_v319_rules y RLS global."""
    import _vibe_parsers as vp
    import _vibe_v319_rules as v319

    assert vp.strip_sql_comments_single_pass("SELECT $1 FROM t;") == "SELECT $1 FROM t;"
    assert vp.has_top_level_use_server(["/*", " * blk", " */", "'use server';"]) is True
    assert vp.has_top_level_use_server(["// only comment"]) is False
    hdr = vp.extract_action_header(
        "export async function fn <T> (x: T) {", allow_non_exported=False
    )
    assert hdr is not None
    decl = "export async function decl(x: string): void;"
    assert vp.slice_action_body([decl], 0, decl.index("(")).endswith(";")
    assert vp.is_direct_inline_use_server("{\n  // comment only\n") is False
    assert (
        vp.extract_action_header("const broken => {}", allow_non_exported=True) is None
    )
    inline_src = (
        "async function saveItem({ id }: { id: string }): Promise<{ ok: boolean }> {\n"
        "  'use server';\n"
        "  return { ok: Boolean(id) };\n"
        "}\n"
        "export const typedAct: (x: string) => Promise<void> = async (x) => {\n"
        "  'use server';\n"
        "  void x;\n"
        "};\n"
    )
    rsc_findings: list[auditor.AuditFinding] = []
    v319.scan_use_server_actions_v319(
        "app/inline.ts",
        inline_src,
        inline_src.splitlines(),
        vr._make_emitter(rsc_findings),
    )
    assert any("saveItem" in f.message for f in rsc_findings)
    assert any("typedAct" in f.message for f in rsc_findings)

    sql_findings: list[auditor.AuditFinding] = []
    vr.scan_sql_file("s.sql", "CREATE TABLE solo (id INT);", sql_findings)
    assert any("solo" in f.message for f in sql_findings)
    assert v319._extract_view_name("CREATE VIEW IF NOT EXISTS v_safe") == "v_safe"
    v319_findings: list[auditor.AuditFinding] = []
    v319.scan_workspace_lockfiles_v319(
        tmp_path / "missing_manifests", vr._make_emitter(v319_findings)
    )
    assert v319_findings == []
    assert auditor._precollect_global_rls([tmp_path / "missing.sql"]) == (set(), set())





