# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Reglas v3.19 (PG17 views, RSC, HMAC, lockfiles, Docker) para Vibe-Rescue."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from _vibe_parsers import (
    USE_SERVER_DIRECTIVES,
    extract_action_header,
    has_top_level_use_server,
    is_direct_inline_use_server,
    slice_action_body,
    strip_directive_line,
    strip_sql_comments_single_pass,
)

EmitFindingFn = Callable[[str, tuple[str, int], str, str | None], None]

SQL_MULTI_TENANT_RE = re.compile(
    r"\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b|\btenant_id\b|app\.current_tenant",
    re.IGNORECASE,
)
SQL_CREATE_KW_RE = re.compile(r"\bCREATE\b", re.IGNORECASE)
SQL_VIEW_KW_RE = re.compile(r"\bVIEW\b", re.IGNORECASE)
SQL_AS_KW_RE = re.compile(r"\bAS\b", re.IGNORECASE)
SQL_EXCLUDED_VIEW_RE = re.compile(
    r"\b(?:MATERIALIZED|TEMP|TEMPORARY)\s+VIEW\b", re.IGNORECASE
)
SQL_SECURITY_INVOKER_RE = re.compile(
    r"\bsecurity_invoker\s*=\s*(?:true|on|1)\b", re.IGNORECASE
)
VIEW_IGNORE_RULES = frozenset({"VIBE-RLS-002", "QA-PG17-RLS"})
EXPIRES_RE = re.compile(r"\bexpires\s*=\s*(\d{4}-\d{2}-\d{2})\b", re.IGNORECASE)

JS_TS_EXTS = frozenset({".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs", ".cjs"})
PREAUTH_ACTION_RE = re.compile(
    r"^(?:login|signIn|signUp|register|logout|forgotPassword|resetPassword)",
    re.IGNORECASE,
)
SCHEMA_CALL_MARKERS = (
    ".parse(", ".safeParse(", ".safeParseAsync(", ".parseAsync(",
    "v.parse(", "v.safeParse(", "type.errors", ".assert(",
    "assert(", "validate(", "mask(",
)
SCHEMA_LIB_MARKERS = (
    "zod", "valibot", "arktype", "superstruct", *SCHEMA_CALL_MARKERS
)
SESSION_GUARD_MARKERS = (
    "auth(", "getServerSession", "getUser(", "verifySession",
    "requireRole", "requireSession",
)

WEBHOOK_ROUTE_RE = re.compile(r"['\"`][^'\"`\r\n]{0,80}/webhooks?\b", re.IGNORECASE)
WEBHOOK_PROVIDER_RE = re.compile(r"\b(?:stripe|svix|clerk)\b", re.IGNORECASE)
NON_HANDLER_PATH_RE = re.compile(
    r"(?:^|/)(?:types|interfaces|models|schemas|dto)/", re.IGNORECASE
)
SERVER_HANDLER_RES = (
    re.compile(r"\b(?:app|router|fastify|server|instance)\.(?:post|put|patch|route)\s*\("),
    re.compile(r"\bexport\s+async\s+function\s+POST\b"),
    re.compile(r"\bexport\s+function\s+POST\b"),
    re.compile(r"\bexport\s+const\s+POST\b"),
    re.compile(r"\breq(?:uest)?\.headers\b", re.IGNORECASE),
    re.compile(r"\bstripe\.events\b", re.IGNORECASE),
    re.compile(r"@(?:app|router)\.post\b", re.IGNORECASE),
)
HMAC_VERIFY_MARKERS = (
    "constructEvent", "webhooks.verify", "timingSafeEqual",
    "hmac.compare_digest", "hash_equals", "verifyWebhook",
)
JS_LOCKFILES = (
    "pnpm-lock.yaml", "package-lock.json", "yarn.lock", "bun.lock", "bun.lockb",
)
PY_LOCKFILES = ("uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock")

DOCKER_FROM_LINE_RE = re.compile(r"^\s*FROM\s+(.+)$", re.IGNORECASE)
DOCKER_FROM_LATEST_RE = re.compile(r":latest(?:@|$)", re.IGNORECASE)
DOCKER_USER_LINE_RE = re.compile(r"^\s*USER\s+(\S+)", re.IGNORECASE)
DOCKER_ROOT_VALUE_RE = re.compile(r"^(?:root|0(?::0)?)$", re.IGNORECASE)


def _is_expired_reason(reason: str) -> bool:
    match = EXPIRES_RE.search(reason)
    if not match:
        return False
    try:
        exp_date = datetime.strptime(match.group(1), "%Y-%m-%d").replace(tzinfo=UTC)
    except ValueError:
        return False
    return datetime.now(tz=UTC).date() > exp_date.date()


def _is_valid_view_ignore_line(line_text: str) -> bool:
    idx = line_text.lower().find("qa-11x-ignore")
    if idx == -1:
        return False
    tail = line_text[idx + len("qa-11x-ignore") :]
    colon = tail.find(":")
    if colon == -1:
        return False
    rules = {r.strip().upper() for r in tail[:colon].split(",") if r.strip()}
    reason = tail[colon + 1 :].strip().removesuffix("*/").strip()
    if len(reason) < 12 or not (rules & VIEW_IGNORE_RULES):
        return False
    return not _is_expired_reason(reason)


def _has_view_ignore_marker(raw_lines: Sequence[str], line_no: int) -> bool:
    cur = raw_lines[line_no - 1] if 0 < line_no <= len(raw_lines) else ""
    if _is_valid_view_ignore_line(cur):
        return True
    prev = raw_lines[line_no - 2].strip() if line_no > 1 else ""
    is_comment = prev.startswith("--") or (
        prev.startswith("/*") and prev.endswith("*/")
    )
    return is_comment and _is_valid_view_ignore_line(prev)


def _extract_view_name(header: str) -> str:
    vm = SQL_VIEW_KW_RE.search(header)
    if not vm:
        return "view"
    words = header[vm.end() :].strip().split()
    idx = 0
    for kw in ("IF", "NOT", "EXISTS"):
        if idx < len(words) and words[idx].upper() == kw:
            idx += 1
    raw = words[idx] if idx < len(words) else "view"
    return raw.split("(")[0].strip() or "view"


def _inspect_sql_view_stmt(
    stmt: str,
    offset: int,
    cleaned: str,
    ctx: tuple[str, Sequence[str], EmitFindingFn],
) -> None:
    rel, raw_lines, emit = ctx
    cm, am = SQL_CREATE_KW_RE.search(stmt), SQL_AS_KW_RE.search(stmt)
    if not (cm and am and cm.start() < am.start()):
        return
    header = stmt[cm.start() : am.start()]
    if not SQL_VIEW_KW_RE.search(header) or SQL_EXCLUDED_VIEW_RE.search(header):
        return
    line_no = cleaned[: offset + cm.start()].count("\n") + 1
    if SQL_SECURITY_INVOKER_RE.search(header) or _has_view_ignore_marker(
        raw_lines, line_no
    ):
        return
    view_name = _extract_view_name(header)
    emit(
        "VIBE-RLS-002",
        (rel, line_no),
        f"CREATE VIEW '{view_name}' sin WITH (security_invoker = true) multi-tenant",
        "HIGH",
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
    offset = 0
    for stmt in cleaned.split(";"):
        _inspect_sql_view_stmt(stmt, offset, cleaned, (rel, raw_lines, emit))
        offset += len(stmt) + 1


def _audit_single_server_action(
    rel: str, action_ctx: tuple[int, str, str, bool], emit: EmitFindingFn
) -> None:
    line_no, fn_name, body, file_has_schema = action_ctx
    clean_body = re.sub(r"\bJSON\.parse\s*\(", "", body)
    if not (file_has_schema and any(m in clean_body for m in SCHEMA_CALL_MARKERS)):
        emit(
            "VIBE-TYPE-003",
            (rel, line_no),
            f"Server Action '{fn_name}' ('use server') "
            "sin validacion esquema (SEC-RSC-01)",
            None,
        )
    if not PREAUTH_ACTION_RE.match(fn_name) and not any(
        m in body for m in SESSION_GUARD_MARKERS
    ):
        emit(
            "VIBE-TYPE-003",
            (rel, line_no),
            f"Server Action privada '{fn_name}' ('use server') "
            "sin guardia sesion (SEC-RSC-01)",
            None,
        )


def _has_any_use_server(lines: Sequence[str]) -> bool:
    return any(strip_directive_line(ln) in USE_SERVER_DIRECTIVES for ln in lines)


def _scan_server_action_lines(
    rel: str,
    lines: Sequence[str],
    flags: tuple[bool, bool],
    emit: EmitFindingFn,
) -> None:
    top_level, file_has_schema = flags
    for idx, line in enumerate(lines):
        hdr = extract_action_header(line, allow_non_exported=not top_level)
        if hdr is None:
            continue
        body = slice_action_body(lines, idx, hdr[1])
        if top_level or is_direct_inline_use_server(body):
            _audit_single_server_action(
                rel, (idx + 1, hdr[0], body, file_has_schema), emit
            )


def scan_use_server_actions_v319(
    rel: str, text: str, lines: Sequence[str], emit: EmitFindingFn
) -> None:
    """Audita Server Actions ('use server') en paridad con SEC-RSC-01."""
    if Path(rel).suffix.lower() not in JS_TS_EXTS:
        return
    top_level = has_top_level_use_server(lines)
    if not top_level and not _has_any_use_server(lines):
        return
    clean_full = re.sub(r"\bJSON\.parse\s*\(", "", text)
    file_has_schema = any(m in clean_full for m in SCHEMA_LIB_MARKERS)
    _scan_server_action_lines(rel, lines, (top_level, file_has_schema), emit)


def _strip_comments_for_hmac(text: str) -> str:
    cleaned = re.sub(r"/\*[\s\S]*?\*/", " ", text)
    cleaned = re.sub(r"(^|\s)//[^\n]*", r"\1", cleaned)
    return re.sub(r"(^|\s)#[^\n]*", r"\1", cleaned)


def _has_server_handler_signal(text: str) -> bool:
    return any(pat.search(text) for pat in SERVER_HANDLER_RES)


def _is_webhook_handler_code(rel: str, clean: str) -> tuple[bool, bool]:
    is_wh_path = "webhook" in rel.lower()
    has_route = bool(WEBHOOK_ROUTE_RE.search(clean))
    has_provider = bool(WEBHOOK_PROVIDER_RE.search(clean)) and (
        is_wh_path or "webhook" in clean.lower()
    )
    is_handler = (
        has_route
        or has_provider
        or (is_wh_path and _has_server_handler_signal(clean))
    )
    return is_handler, has_route


def scan_webhook_hmac_v319(
    rel: str,
    text: str,
    lines: Sequence[str],
    emit: EmitFindingFn,
    *,
    is_client: bool = False,
) -> None:
    """Detecta handlers webhook sin verificacion HMAC en tiempo constante."""
    if rel.endswith(".d.ts") or NON_HANDLER_PATH_RE.search(rel):
        return
    if is_client and not _has_server_handler_signal(text):
        return
    clean = _strip_comments_for_hmac(text)
    is_handler, _ = _is_webhook_handler_code(rel, clean)
    if not is_handler:
        return
    has_verify = any(m in clean for m in HMAC_VERIFY_MARKERS) or (
        "Webhook(" in clean and ".verify(" in clean
    )
    if has_verify:
        return
    line_no = next(
        (i for i, ln in enumerate(lines, 1) if WEBHOOK_ROUTE_RE.search(ln)), 1
    )
    emit(
        "VIBE-SEC-001",
        (rel, line_no),
        "Handler webhook sin verificacion criptografica HMAC tiempo constante "
        "(constructEvent/webhooks.verify/timingSafeEqual/hmac.compare_digest)",
        None,
    )


def _check_wildcard_dep_map(
    rel_pkg: str, deps: dict[str, Any], lines: Sequence[str], emit: EmitFindingFn
) -> None:
    for pkg_name, ver in deps.items():
        if not isinstance(ver, str) or ver.strip().lower() not in {"*", "latest", ""}:
            continue
        line_no = next(
            (i for i, ln in enumerate(lines, 1) if f'"{pkg_name}"' in ln), 1
        )
        emit(
            "VIBE-QA-005",
            (rel_pkg, line_no),
            f"Dependencia no fijada '{pkg_name}': '{ver}' (* o latest prohibido)",
            None,
        )


def _scan_pkg_json_deps(
    pkg_path: Path, rel_pkg: str, emit: EmitFindingFn
) -> None:
    try:
        raw = pkg_path.read_text(encoding="utf-8", errors="replace")
        parsed = json.loads(raw)
    except (OSError, json.JSONDecodeError):
        return
    if not isinstance(parsed, dict):
        return
    lines = raw.splitlines()
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = parsed.get(section)
        if isinstance(deps, dict):
            _check_wildcard_dep_map(rel_pkg, deps, lines, emit)


def _has_lockfile_up_to_root(
    manifest_dir: Path, target_dir: Path, lockfiles: Sequence[str]
) -> bool:
    cur, root = manifest_dir.resolve(), target_dir.resolve()
    while True:
        if any((cur / lf).is_file() for lf in lockfiles):
            return True
        if cur == root or cur.parent == cur or not cur.parent.is_relative_to(root):
            return False
        cur = cur.parent


def _inspect_manifest_lockfile(
    fpath: Path, rel: str, target_dir: Path, emit: EmitFindingFn
) -> None:
    if fpath.name == "package.json":
        _scan_pkg_json_deps(fpath, rel, emit)
        if not _has_lockfile_up_to_root(fpath.parent, target_dir, JS_LOCKFILES):
            emit(
                "VIBE-QA-005",
                (rel, 1),
                "Ausencia de lockfile JS/TS (anti-slopsquatting)",
                None,
            )
    elif fpath.name == "pyproject.toml" and not _has_lockfile_up_to_root(
        fpath.parent, target_dir, PY_LOCKFILES
    ):
        emit(
            "VIBE-QA-005",
            (rel, 1),
            "Ausencia de lockfile Python (uv.lock/poetry.lock/pdm.lock)",
            None,
        )


def scan_workspace_lockfiles_v319(
    target_dir: Path,
    emit: EmitFindingFn,
    project_files: Sequence[Path] | None = None,
) -> None:
    """Detecta ausencia de lockfile y rangos */latest en todo el monorepo."""
    files = (
        project_files
        if project_files is not None
        else [target_dir / "package.json", target_dir / "pyproject.toml"]
    )
    for fpath in files:
        if not fpath.is_file() or fpath.is_symlink():
            continue
        rel = fpath.relative_to(target_dir).as_posix()
        _inspect_manifest_lockfile(fpath, rel, target_dir, emit)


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
    return "@sha256:" not in lower


def _check_docker_from_lines(
    rel: str, lines: Sequence[str], emit: EmitFindingFn
) -> None:
    aliases: set[str] = set()
    for idx, line in enumerate(lines, 1):
        spec = _parse_from_spec(line)
        if spec is None:
            continue
        if _is_unpinned_image(spec[0], aliases):
            emit(
                "VIBE-QA-005",
                (rel, idx),
                "Dockerfile usa etiqueta mutable :latest o sin digest @sha256",
                None,
            )
        if spec[1] is not None:
            aliases.add(spec[1].lower())


def _extract_last_stage(lines: Sequence[str]) -> tuple[int, list[tuple[int, str]]]:
    from_lines = [
        idx for idx, line in enumerate(lines, 1) if DOCKER_FROM_LINE_RE.match(line)
    ]
    start = from_lines[-1] if from_lines else 1
    return start, list(enumerate(lines[start - 1 :], start=start))


def scan_dockerfile_v319(
    rel: str, lines: Sequence[str], emit: EmitFindingFn
) -> None:
    """Audita imagenes no fijadas con @sha256: y directiva USER no-root."""
    _check_docker_from_lines(rel, lines, emit)
    stage_line, stage_lines = _extract_last_stage(lines)
    users = [
        (idx, m.group(1))
        for idx, ln in stage_lines
        if (m := DOCKER_USER_LINE_RE.match(ln)) is not None
    ]
    if not users or DOCKER_ROOT_VALUE_RE.match(users[-1][1]):
        emit(
            "VIBE-QA-005",
            (rel, users[-1][0] if users else stage_line),
            "Dockerfile ejecuta como root o carece de directiva USER no-root",
            None,
        )


def _file_has_rls_marker(fpath: Path) -> bool:
    if fpath.suffix not in {".sql", ".py", ".ts", ".js", ".php"}:
        return False
    try:
        raw = fpath.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    if fpath.suffix == ".sql":
        return bool(SQL_MULTI_TENANT_RE.search(strip_sql_comments_single_pass(raw)))
    return "app.current_tenant" in raw


def detect_workspace_has_rls_v319(files: Sequence[Path]) -> bool:
    """Indica si el workspace contiene marcadores SQL/ORM multi-tenant/RLS."""
    return any(_file_has_rls_marker(fpath) for fpath in files)
