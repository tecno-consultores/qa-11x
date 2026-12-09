# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Reglas v3.19 (vistas PG17, RSC, Webhooks HMAC, lockfiles) para Vibe-Rescue."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

SQL_MULTI_TENANT_RE = re.compile(
    r"\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b|\btenant_id\b|app\.current_tenant",
    re.IGNORECASE,
)
SQL_CREATE_VIEW_RE = re.compile(
    r"\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:(MATERIALIZED|TEMP|TEMPORARY)\s+)?VIEW\s+"
    r"(?:IF\s+NOT\s+EXISTS\s+)?"
    r'("?[A-Za-z_]\w*"?(?:\s*\.\s*"?[A-Za-z_]\w*"?)?)([\s\S]{0,400}?)\bAS\b',
    re.IGNORECASE,
)
SQL_SECURITY_INVOKER_RE = re.compile(
    r"\bWITH\s*\([^)]{0,200}\bsecurity_invoker\s*=\s*(?:true|on|1)\b",
    re.IGNORECASE,
)
USE_SERVER_RE = re.compile(
    r"^\s*['\"]use server['\"]\s*;?\s*(?://.*)?$", re.MULTILINE
)
EXPORT_FN_RE = re.compile(
    r"^\s*export\s+(?:(?:async\s+)?function\s+([A-Za-z_$]\w*)\s*\("
    r"|const\s+([A-Za-z_$]\w*)\s*=\s*(?:async\s*)?\()"
)
PREAUTH_ACTION_RE = re.compile(
    r"^(?:login|signIn|signUp|register|logout|forgotPassword|resetPassword)",
    re.IGNORECASE,
)
SCHEMA_CALL_MARKERS = (
    ".parse(", ".safeParse(", ".safeParseAsync(", ".parseAsync(",
    "v.parse(", "v.safeParse(",
)
SCHEMA_LIB_MARKERS = (
    "zod", "valibot", "arktype", "superstruct", *SCHEMA_CALL_MARKERS
)
SESSION_GUARD_MARKERS = (
    "auth(", "getServerSession", "getUser(", "verifySession",
    "requireRole", "requireSession", "cookies(",
)
WEBHOOK_ROUTE_RE = re.compile(r"['\"`][^'\"`\r\n]{0,80}/webhooks?\b", re.IGNORECASE)
WEBHOOK_PROVIDER_RE = re.compile(r"\b(?:stripe|svix|clerk)\b", re.IGNORECASE)
HMAC_VERIFY_MARKERS = (
    "constructEvent", "webhooks.verify", "timingSafeEqual",
    "createHmac", "hmac.compare_digest", "hmac.new", "verifyWebhook",
)
JS_LOCKFILES = (
    "pnpm-lock.yaml", "package-lock.json", "yarn.lock", "bun.lock", "bun.lockb",
)
PY_LOCKFILES = ("uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock")

EmitFindingFn = Callable[[str, tuple[str, int], str, str | None], None]


def _has_view_ignore_marker(raw_lines: Sequence[str], line_no: int) -> bool:
    cur = raw_lines[line_no - 1].lower() if 0 < line_no <= len(raw_lines) else ""
    prev = raw_lines[line_no - 2].lower() if line_no > 1 else ""
    return "qa-11x-ignore" in cur or "qa-11x-ignore" in prev


def _is_exempt_sql_view(
    match: re.Match[str], raw_lines: Sequence[str], line_no: int
) -> bool:
    mod = (match.group(1) or "").upper()
    if mod in {"MATERIALIZED", "TEMP", "TEMPORARY"}:
        return True
    return bool(SQL_SECURITY_INVOKER_RE.search(match.group(3) or "")) or (
        _has_view_ignore_marker(raw_lines, line_no)
    )


def scan_sql_views_v319(
    rel: str,
    raw_text: str,
    cleaned: str,
    emit: EmitFindingFn,
    *,
    workspace_has_rls: bool = False,
) -> None:
    """Detecta CREATE [OR REPLACE] VIEW sin WITH (security_invoker = true|on)."""
    if not workspace_has_rls and not SQL_MULTI_TENANT_RE.search(cleaned):
        return
    raw_lines = raw_text.splitlines()
    for match in SQL_CREATE_VIEW_RE.finditer(cleaned):
        line_no = cleaned[: match.start()].count("\n") + 1
        if _is_exempt_sql_view(match, raw_lines, line_no):
            continue
        view_name = match.group(2).strip()
        emit(
            "VIBE-RLS-002",
            (rel, line_no),
            (
                f"CREATE VIEW '{view_name}' sin WITH (security_invoker = true) "
                "en esquema multi-tenant"
            ),
            "HIGH",
        )


def _slice_action_body(lines: Sequence[str], start_idx: int) -> str:
    chunk: list[str] = []
    depth, opened = 0, False
    for line in lines[start_idx : start_idx + 80]:
        chunk.append(line)
        opens = line.count("{")
        if opens:
            opened = True
        depth += opens - line.count("}")
        if opened and depth <= 0:
            break
    return "\n".join(chunk)


def _audit_single_server_action(
    rel: str, action_ctx: tuple[int, str, str, bool], emit: EmitFindingFn
) -> None:
    line_no, fn_name, body, file_has_schema = action_ctx
    if not (file_has_schema and any(m in body for m in SCHEMA_CALL_MARKERS)):
        emit(
            "VIBE-TYPE-003",
            (rel, line_no),
            (
                f"Server Action '{fn_name}' ('use server') "
                "sin validacion Zod/esquema (SEC-RSC-01)"
            ),
            None,
        )
    has_session = any(m in body for m in SESSION_GUARD_MARKERS)
    if not PREAUTH_ACTION_RE.match(fn_name) and not has_session:
        emit(
            "VIBE-TYPE-003",
            (rel, line_no),
            (
                f"Server Action privada '{fn_name}' ('use server') "
                "sin guardia de sesion/rol (SEC-RSC-01)"
            ),
            None,
        )


def scan_use_server_actions_v319(
    rel: str, text: str, lines: Sequence[str], emit: EmitFindingFn
) -> None:
    """Audita Server Actions ('use server') en paridad con SEC-RSC-01."""
    if not USE_SERVER_RE.search(text):
        return
    file_has_schema = any(m in text for m in SCHEMA_LIB_MARKERS)
    for idx, line in enumerate(lines):
        match = EXPORT_FN_RE.match(line)
        if not match:
            continue
        fn_name = match.group(1) or match.group(2) or ""
        body = _slice_action_body(lines, idx)
        _audit_single_server_action(
            rel, (idx + 1, fn_name, body, file_has_schema), emit
        )


def scan_webhook_hmac_v319(
    rel: str, text: str, lines: Sequence[str], emit: EmitFindingFn
) -> None:
    """Detecta handlers webhook sin verificacion criptografica de firma HMAC."""
    is_wh_path = "webhook" in rel.lower()
    has_wh_route = bool(WEBHOOK_ROUTE_RE.search(text))
    has_provider = bool(WEBHOOK_PROVIDER_RE.search(text)) and (
        is_wh_path or "webhook" in text.lower()
    )
    if not (is_wh_path or has_wh_route or has_provider):
        return
    has_verify = any(m in text for m in HMAC_VERIFY_MARKERS) or (
        "Webhook(" in text and ".verify(" in text
    )
    if has_verify:
        return
    line_no = next(
        (i for i, ln in enumerate(lines, 1) if WEBHOOK_ROUTE_RE.search(ln)), 1
    )
    emit(
        "VIBE-SEC-001",
        (rel, line_no),
        (
            "Handler webhook sin verificacion criptografica de firma HMAC "
            "(constructEvent/webhooks.verify/timingSafeEqual/createHmac)"
        ),
        None,
    )


def _check_wildcard_dep_map(
    deps: dict[str, Any], lines: Sequence[str], emit: EmitFindingFn
) -> None:
    for pkg_name, ver in deps.items():
        if not isinstance(ver, str):
            continue
        if ver.strip().lower() not in {"*", "latest", ""}:
            continue
        line_no = next(
            (i for i, ln in enumerate(lines, 1) if f'"{pkg_name}"' in ln), 1
        )
        emit(
            "VIBE-QA-005",
            ("package.json", line_no),
            (
                f"Dependencia no fijada '{pkg_name}': '{ver}' "
                "(* o latest prohibido; anti-slopsquatting)"
            ),
            None,
        )


def _scan_pkg_json_deps(pkg_path: Path, emit: EmitFindingFn) -> None:
    try:
        raw = pkg_path.read_text(encoding="utf-8", errors="replace")
        parsed = json.loads(raw)
    except (OSError, json.JSONDecodeError):
        return
    if not isinstance(parsed, dict):
        return
    lines = raw.splitlines()
    for section in ("dependencies", "devDependencies"):
        deps = parsed.get(section)
        if isinstance(deps, dict):
            _check_wildcard_dep_map(deps, lines, emit)


def scan_workspace_lockfiles_v319(target_dir: Path, emit: EmitFindingFn) -> None:
    """Detecta ausencia de lockfile y rangos */latest (anti-slopsquatting)."""
    pkg_path = target_dir / "package.json"
    if pkg_path.is_file() and not pkg_path.is_symlink():
        _scan_pkg_json_deps(pkg_path, emit)
        if not any((target_dir / lf).is_file() for lf in JS_LOCKFILES):
            emit(
                "VIBE-QA-005",
                ("package.json", 1),
                (
                    "Ausencia de lockfile (pnpm-lock.yaml/package-lock.json/"
                    "yarn.lock/bun.lock) en proyecto JS/TS (anti-slopsquatting)"
                ),
                None,
            )
    py_path = target_dir / "pyproject.toml"
    if py_path.is_file() and not py_path.is_symlink() and not any(
        (target_dir / lf).is_file() for lf in PY_LOCKFILES
    ):
        emit(
            "VIBE-QA-005",
            ("pyproject.toml", 1),
            (
                "Ausencia de lockfile Python (uv.lock/poetry.lock/pdm.lock) "
                "en proyecto con pyproject.toml (anti-slopsquatting)"
            ),
            None,
        )


DOCKER_FROM_LINE_RE = re.compile(r"^\s*FROM\s+(.+)$", re.IGNORECASE)
DOCKER_FROM_LATEST_RE = re.compile(r":latest(?:@|$)", re.IGNORECASE)
DOCKER_USER_LINE_RE = re.compile(r"^\s*USER\s+(\S+)", re.IGNORECASE)
DOCKER_ROOT_VALUE_RE = re.compile(r"^(?:root|0(?::0)?)$", re.IGNORECASE)


def _parse_from_spec(line: str) -> tuple[str, str | None] | None:
    match = DOCKER_FROM_LINE_RE.match(line)
    if not match:
        return None
    tokens = [t for t in match.group(1).split() if not t.startswith("--")]
    if not tokens:
        return None
    alias = tokens[2] if len(tokens) >= 3 and tokens[1].lower() == "as" else None
    return tokens[0], alias


def _is_unpinned_image(image_ref: str, stage_aliases: set[str]) -> bool:
    lower = image_ref.lower()
    if lower == "scratch" or lower in stage_aliases or image_ref.startswith("$"):
        return False
    if DOCKER_FROM_LATEST_RE.search(lower):
        return True
    last_segment = image_ref.rsplit("/", maxsplit=1)[-1]
    return "@" not in image_ref and ":" not in last_segment


def _extract_last_stage(lines: Sequence[str]) -> tuple[int, list[tuple[int, str]]]:
    from_lines = [
        idx
        for idx, line in enumerate(lines, start=1)
        if DOCKER_FROM_LINE_RE.match(line)
    ]
    start_line = from_lines[-1] if from_lines else 1
    return start_line, list(enumerate(lines[start_line - 1 :], start=start_line))


def _check_dockerfile_from_images(
    rel: str, lines: Sequence[str], emit: EmitFindingFn
) -> None:
    stage_aliases: set[str] = set()
    for idx, line in enumerate(lines, start=1):
        spec = _parse_from_spec(line)
        if spec is None:
            continue
        image_ref, alias = spec
        if _is_unpinned_image(image_ref, stage_aliases):
            emit(
                "VIBE-QA-005",
                (rel, idx),
                "Dockerfile usa etiqueta mutable :latest o imagen sin etiqueta",
                None,
            )
        if alias is not None:
            stage_aliases.add(alias.lower())


def scan_dockerfile_v319(
    rel: str, lines: Sequence[str], emit: EmitFindingFn
) -> None:
    """Audita imagenes no fijadas y directiva USER no-root en Dockerfiles."""
    _check_dockerfile_from_images(rel, lines, emit)
    stage_line, stage_lines = _extract_last_stage(lines)
    users = [
        (idx, match.group(1))
        for idx, line in stage_lines
        if (match := DOCKER_USER_LINE_RE.match(line)) is not None
    ]
    if not users or DOCKER_ROOT_VALUE_RE.match(users[-1][1]):
        target_line = users[-1][0] if users else stage_line
        emit(
            "VIBE-QA-005",
            (rel, target_line),
            "Dockerfile ejecuta como root o carece de directiva USER no-root",
            None,
        )


def detect_workspace_has_rls_v319(files: Sequence[Path]) -> bool:
    """Indica si el workspace contiene marcadores SQL multi-tenant/RLS."""
    for fpath in files:
        if fpath.suffix != ".sql":
            continue
        try:
            content = fpath.read_text(encoding="utf-8", errors="replace")
            if SQL_MULTI_TENANT_RE.search(content):
                return True
        except OSError:
            continue
    return False
