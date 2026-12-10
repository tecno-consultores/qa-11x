# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Pruebas unitarias Ola 1B.5 para R-033, R-034 y superficies activas R-036."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parents[1]
VERIFY_DOCS_PATH = REPO_ROOT / ".agents" / "scripts" / "verify_docs_invariants.py"


def _load_verify_docs() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "verify_docs_invariants_ola1b5", VERIFY_DOCS_PATH
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_r033_keydb_acl_avoids_literal_env_interpolation() -> None:
    """KeyDB --aclfile no interpola ${ENV_VAR}; usar envsubst tmpfs o hashes #sha256."""
    text = (
        REPO_ROOT / ".agents" / "skills" / "docker-trivy-keydb-hardening" / "SKILL.md"
    ).read_text(encoding="utf-8")
    assert ">${KEYDB_APP_PASSWORD}" not in text
    assert ">${KEYDB_HC_PASSWORD}" not in text
    assert "user default off" in text
    assert "envsubst" in text or "sha256" in text.lower()


def test_r033_security_ref_02_ssrf_lockout_and_sec16_hardening() -> None:
    """Pattern 04 fija IP/no redirects, Pattern 15 usa Lua+dummy, SEC-16 cerrado."""
    text = (
        REPO_ROOT
        / ".agents"
        / "skills"
        / "qa-11x-architect"
        / "references"
        / "02-security-disa-owasp-22.md"
    ).read_text(encoding="utf-8")

    # Pattern 04: no devolver url_str sin fijar IP y bloquear redirects
    assert "follow_redirects=False" in text
    assert "pinned_ip" in text or "resolved_ip" in text

    # Pattern 15: dummy Argon2id en lockout + ventana fija Lua (no pipe.expire)
    assert "pipe.expire(fail_key, 900)" not in text
    assert "Account temporarily locked (15m window)." not in text
    assert "redis.call('TTL', KEYS[1])" in text

    # Addendum SEC-16: fail-closed sin default "same-origin" ni otp_valid booleano
    assert 'request.headers.get("sec-fetch-site", "same-origin")' not in text
    assert "otp_valid: bool" not in text
    assert "verify_otp" in text


def test_r033_docs_04_bilingual_php_lockout_session_lua_and_csrf_order() -> None:
    """docs/04.{md,es.md} corrigen lockout PHP Lua, Patrón 14 atómico y Patrón 8."""
    for rel in (
        "docs/04_GUIA_DESARROLLO_SEGURO_Y_MITIGACION_DE_VULNERABILIDADES.md",
        "docs/04_GUIA_DESARROLLO_SEGURO_Y_MITIGACION_DE_VULNERABILIDADES.es.md",
    ):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        # PHP Pattern 15: sin expire(900) reiniciando ventana
        bad_php = "$keydb->multi()->incr($failKey)->expire($failKey, 900)->exec();"
        assert bad_php not in text
        assert "ATOMIC_INCR_EXPIRE_LUA" in text
        # Python Pattern 14: uso real de ABSOLUTE_SESSION_LIFETIME_SEC + Lua + TTL SET
        assert text.count("ABSOLUTE_SESSION_LIFETIME_SEC") >= 3
        assert "_ATOMIC_CREATE_SESSION_LUA" in text
        assert "EXPIRE" in text and "user_sessions:" in text
        # Python Pattern 8: orden explícito de middleware previo a CSRF
        assert "add_middleware(CSRFProtectionMiddleware)" in text


def test_r034_skills_cross_reference_consistency() -> None:
    """Alinea .NET RLS, _in_tx_audit_hashes, idempotencia user_id y 03/04 lockfiles."""
    dotnet = (
        REPO_ROOT
        / ".agents"
        / "skills"
        / "qa-11x-architect"
        / "references"
        / "11-stack-dotnet.md"
    ).read_text(encoding="utf-8")
    assert "app.current_tenant_id" in dotnet
    assert "app_runtime_user" in dotnet
    assert "TransactionStartedAsync" in dotnet
    assert "DbConnectionInterceptor.ConnectionOpenedAsync" not in dotnet
    assert "`app_user`" not in dotnet

    hardener = (
        REPO_ROOT / ".agents" / "skills" / "qa-11x-devsecops-hardener" / "SKILL.md"
    ).read_text(encoding="utf-8")
    assert "_in_tx_audit_hashes" in hardener
    assert "after_transaction_end" in hardener
    assert "_in_tx_audit_hash`" not in hardener

    tactical = (
        REPO_ROOT / ".agents" / "skills" / "tactical-patterns-11x" / "SKILL.md"
    ).read_text(encoding="utf-8")
    assert "(tenant_id, user_id, idempotency_key)" in tactical
    assert len(tactical.encode("utf-8")) <= 2560

    node_ref = (
        REPO_ROOT
        / ".agents"
        / "skills"
        / "qa-11x-architect"
        / "references"
        / "04-stack-node-vue-react.md"
    ).read_text(encoding="utf-8")
    assert "include: ['src/**/*.{ts,tsx,vue,js,jsx}']" in node_ref
    assert "pnpm install --silent" not in node_ref

    py_ref = (
        REPO_ROOT
        / ".agents"
        / "skills"
        / "qa-11x-architect"
        / "references"
        / "03-stack-python-fastapi.md"
    ).read_text(encoding="utf-8")
    assert "uv sync --all-extras -q" not in py_ref
    assert "-e PYTHONPATH=/app " not in py_ref
    assert "-e PYTHONPATH=/app/src" in py_ref


def test_r036_active_surfaces_and_devsecops_v319_rules() -> None:
    """Superficies activas migran a OWASP ASVS 5.0 / MASVS v2.1 / 45 reglas."""
    hardener = (
        REPO_ROOT / ".agents" / "skills" / "qa-11x-devsecops-hardener" / "SKILL.md"
    ).read_text(encoding="utf-8")
    stig_ref = (
        REPO_ROOT
        / ".agents"
        / "skills"
        / "qa-11x-devsecops-hardener"
        / "references"
        / "stig_rls_vault.md"
    ).read_text(encoding="utf-8")
    for text in (hardener, stig_ref):
        for token in (
            "OWASP ASVS 5.0",
            "MASVS v2.1",
            "SEC-17",
            "SEC-CI-INJECT-01",
            "SEC-CI-PR-TARGET-01",
            "SEC-CI-ARTIPACKED-01",
            "SEC-RSC-01",
            "SEC-MOB-01",
            "user default off",
        ):
            assert token in text, f"Falta '{token}' en devsecops-hardener"
        assert "OWASP v4.2" not in text
    assert "39 native 11X invariants" not in hardener
    assert "45 native 11X invariants" in hardener

    plugin_json = (REPO_ROOT / ".claude-plugin" / "plugin.json").read_text(
        encoding="utf-8"
    )
    assert "OWASP ASVS 5.0" in plugin_json
    assert "OWASP v4.2" not in plugin_json


def test_r036_verify_docs_invariants_guard_detects_regressions(tmp_path: Path) -> None:
    """verify_docs_invariants detecta regresiones R-036 en superficies activas."""
    mod = _load_verify_docs()
    assert hasattr(mod, "check_active_security_standard_parity")
    assert mod.check_active_security_standard_parity(REPO_ROOT) == []

    # Repo sintético con regresiones activas
    skill = tmp_path / ".agents" / "skills" / "qa-11x-devsecops-hardener" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text(
        "Enforces OWASP v4.2 with 39 native 11X invariants and SEC-01..16.\n",
        encoding="utf-8",
    )
    plugin = tmp_path / ".claude-plugin" / "plugin.json"
    plugin.parent.mkdir(parents=True)
    plugin.write_text('{"description": "OWASP v4.2"}\n', encoding="utf-8")
    tpl = tmp_path / "mcp-server" / "src" / "services" / "governanceTemplates.ts"
    tpl.parent.mkdir(parents=True)
    tpl.write_text("const x = 'OWASP v4.2 SEC-01..16';\n", encoding="utf-8")

    errors = mod.check_active_security_standard_parity(tmp_path)
    assert any("SKILL.md" in err and "OWASP" in err for err in errors)
    assert any("SKILL.md" in err and "39 native" in err for err in errors)
    assert any("plugin.json" in err for err in errors)
    assert any(
        "governanceTemplates.ts" in err and "SEC-01..16" in err for err in errors
    )
