# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Parsers SQL/RSC y formateo de reportes 4-campos para Vibe-Rescue (CC <= 5)."""

from __future__ import annotations

import os
import re
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

MINIMAL_FIX_BY_RULE = {
    "VIBE-SEC-001": "Mover secretos a Vault AES-256-GCM y asegurar .env en .gitignore.",
    "VIBE-RLS-002": "Habilitar ENABLE+FORCE RLS con tenant_id y rol NOBYPASSRLS.",
    "VIBE-TYPE-003": "Activar strict:true, validar con Zod/Pydantic y Idempotency-Key.",
    "VIBE-ARCH-004": "Dividir modulos >500L en capas cohesivas con CC <= 5.",
    "VIBE-QA-005": "Agregar pruebas en Docker no-root (@sha256:) >=95% cobertura.",
}
SKIP_IMPACT_BY_RULE = {
    "VIBE-SEC-001": "Exposicion directa de credenciales privilegiadas en produccion.",
    "VIBE-RLS-002": "Fuga cross-tenant (IDOR) o escalada de privilegios en PG.",
    "VIBE-TYPE-003": "Payloads sin validar, mass assignment y doble mutacion.",
    "VIBE-ARCH-004": "Deuda estructural elevada y regresiones en cadena.",
    "VIBE-QA-005": "Regresiones silenciosas, contenedores root o suites flaky.",
}


@dataclass
class ScanCoverageStats:
    """Contadores de exclusiones para seccion auditable Not checked:."""

    ignored_dir_count: int = 0
    skipped_non_scannable_count: int = 0
    symlink_skipped_count: int = 0
    sql_file_count: int = 0


def write_atomic_new_file(path: Path, content: str) -> None:
    """Escribe un archivo nuevo de forma atomica (O_CREAT|O_EXCL + os.replace)."""
    tmp_name = f".{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    tmp_path = path.parent / tmp_name
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise

USE_SERVER_DIRECTIVES = frozenset({
    "'use server'", "'use server';", '"use server"', '"use server";',
})
IDENT_RE = re.compile(r"^[A-Za-z_$]\w*")
_CLOSE_BY_OPEN = {"<": ">", "(": ")", "[": "]"}


class FindingLike(Protocol):
    """Contrato estructural minimo para formateo 4-campos de hallazgos."""

    @property
    def rule_id(self) -> str: ...
    @property
    def stage(self) -> str: ...
    @property
    def severity(self) -> str: ...
    @property
    def file(self) -> str: ...
    @property
    def line(self) -> int: ...
    @property
    def message(self) -> str: ...
    @property
    def minimal_fix(self) -> str: ...
    @property
    def skip_impact(self) -> str: ...


class StatsLike(Protocol):
    """Contrato estructural minimo para contadores Not checked:."""

    ignored_dir_count: int
    skipped_non_scannable_count: int
    symlink_skipped_count: int
    sql_file_count: int


def _consume_sql_quote(text: str, start: int, quote: str) -> tuple[str, int]:
    idx = start + 1
    while idx < len(text):
        if text[idx] == quote:
            if idx + 1 < len(text) and text[idx + 1] == quote:
                idx += 2
                continue
            return text[start : idx + 1], idx + 1
        idx += 1
    return text[start:], len(text)


def _read_dollar_tag(text: str, start: int) -> str | None:
    if start + 1 >= len(text):
        return None
    if text[start + 1] == "$":
        return "$$"
    if not (text[start + 1].isalpha() or text[start + 1] == "_"):
        return None
    idx = start + 2
    while idx < len(text) and (text[idx].isalnum() or text[idx] == "_"):
        idx += 1
    return text[start : idx + 1] if idx < len(text) and text[idx] == "$" else None


def _consume_sql_dollar(text: str, start: int) -> tuple[str, int] | None:
    tag = _read_dollar_tag(text, start)
    if tag is None:
        return None
    close_idx = text.find(tag, start + len(tag))
    end = len(text) if close_idx == -1 else close_idx + len(tag)
    return text[start:end], end


def _consume_sql_block_comment(text: str, start: int) -> tuple[str, int]:
    depth, idx, out = 1, start + 2, ["  "]
    while idx < len(text) and depth > 0:
        pair = text[idx : idx + 2]
        if pair == "/*":
            depth, idx = depth + 1, idx + 2
            out.append("  ")
        elif pair == "*/":
            depth, idx = depth - 1, idx + 2
            out.append("  ")
        else:
            out.append("\n" if text[idx] == "\n" else " ")
            idx += 1
    return "".join(out), idx


def _consume_sql_comment_or_char(text: str, idx: int) -> tuple[str, int]:
    pair = text[idx : idx + 2]
    if pair == "--":
        nl = text.find("\n", idx + 2)
        end = len(text) if nl == -1 else nl
        return " " * (end - idx), end
    if pair == "/*":
        return _consume_sql_block_comment(text, idx)
    return text[idx], idx + 1


def _consume_sql_token(text: str, idx: int) -> tuple[str, int]:
    ch = text[idx]
    if ch in {"'", '"'}:
        return _consume_sql_quote(text, idx, ch)
    if ch == "$":
        seg = _consume_sql_dollar(text, idx)
        if seg is not None:
            return seg
    return _consume_sql_comment_or_char(text, idx)


def strip_sql_comments_single_pass(text: str) -> str:
    """Elimina comentarios SQL en una sola pasada preservando saltos de linea."""
    out: list[str] = []
    idx = 0
    while idx < len(text):
        seg, idx = _consume_sql_token(text, idx)
        out.append(seg)
    return "".join(out)


def strip_directive_line(line: str) -> str:
    """Elimina comentario // de linea para validar directiva 'use server'."""
    idx = line.find("//")
    return (line if idx == -1 else line[:idx]).strip()


def has_top_level_use_server(lines: Sequence[str]) -> bool:
    """True si la primera sentencia ejecutable del archivo es 'use server'."""
    in_block = False
    for line in lines:
        s = line.strip()
        if not s or (not in_block and s.startswith("//")):
            continue
        if in_block:
            in_block = "*/" not in s
            continue
        if s.startswith("/*"):
            in_block = "*/" not in s
            continue
        return strip_directive_line(line) in USE_SERVER_DIRECTIVES
    return False


def _consume_kw(rest: str, kw: str) -> str | None:
    if not rest.startswith(kw):
        return None
    after = rest[len(kw) :]
    return after.lstrip() if after and after[0].isspace() else None


def _find_paren_after_generic(line: str, pos: int) -> int:
    idx = pos
    while idx < len(line) and line[idx].isspace():
        idx += 1
    if idx < len(line) and line[idx] == "<":
        close = line.find(">", idx + 1)
        if close == -1:
            return -1
        idx = close + 1
        while idx < len(line) and line[idx].isspace():
            idx += 1
    return idx if idx < len(line) and line[idx] == "(" else -1


def _parse_fn_decl_hdr(
    line: str, rest: str, is_default: bool
) -> tuple[str, int] | None:
    after_fn = _consume_kw(rest, "function")
    if after_fn is None:
        return None
    offset = len(line) - len(after_fn)
    m = IDENT_RE.match(after_fn)
    if m:
        col = _find_paren_after_generic(line, offset + m.end())
        return (m.group(0), col) if col != -1 else None
    if not is_default:
        return None
    col = _find_paren_after_generic(line, offset)
    return ("default", col) if col != -1 else None


_ASSIGN_SKIP_DELIMS: dict[str, str] = {"(": ")", "<": ">", "[": "]", "{": "}"}


def _is_plain_assign_eq(line: str, idx: int) -> bool:
    return line[idx] == "=" and (idx + 1 >= len(line) or line[idx + 1] != ">")


def _find_const_assign_eq(line: str, from_idx: int) -> int:
    idx = from_idx
    while idx < len(line):
        ch = line[idx]
        closer = _ASSIGN_SKIP_DELIMS.get(ch)
        if closer is not None:
            idx = _skip_balanced(line, idx, (ch, closer))
        elif _is_plain_assign_eq(line, idx):
            return idx
        else:
            idx += 1
    return -1


def _parse_const_arrow_hdr(line: str, rest: str) -> tuple[str, int] | None:
    after_const = _consume_kw(rest, "const")
    if after_const is None:
        return None
    m = IDENT_RE.match(after_const)
    if not m:
        return None
    eq = _find_const_assign_eq(line, len(line) - len(after_const) + m.end())
    if eq == -1:
        return None
    rhs = line[eq + 1 :].lstrip()
    after_async = _consume_kw(rhs, "async")
    rhs = after_async if after_async is not None else rhs
    col = _find_paren_after_generic(line, len(line) - len(rhs))
    return (m.group(0), col) if col != -1 else None


def extract_action_header(
    line: str, *, allow_non_exported: bool
) -> tuple[str, int] | None:
    """Extrae (nombre, col_parentesis) de Server Action JS/TS o None."""
    rest = line.lstrip()
    after_exp = _consume_kw(rest, "export")
    if after_exp is None and not allow_non_exported:
        return None
    rest = after_exp if after_exp is not None else rest
    after_def = _consume_kw(rest, "default")
    is_def = after_def is not None
    rest = after_def if after_def is not None else rest
    after_async = _consume_kw(rest, "async")
    rest = after_async if after_async is not None else rest
    fn_hdr = _parse_fn_decl_hdr(line, rest, is_def)
    if fn_hdr is not None:
        return fn_hdr
    return None if is_def else _parse_const_arrow_hdr(line, rest)


def _skip_js_str(text: str, start: int) -> int:
    q, idx = text[start], start + 1
    while idx < len(text):
        if text[idx] == "\\":
            idx += 2
            continue
        if text[idx] == q:
            return idx + 1
        idx += 1
    return len(text)


def _skip_balanced(text: str, open_idx: int, pair: tuple[str, str]) -> int:
    open_ch, close_ch = pair
    depth, idx = 0, open_idx
    while idx < len(text):
        ch = text[idx]
        if ch in {"'", '"', "`"}:
            idx = _skip_js_str(text, idx)
            continue
        depth += (1 if ch == open_ch else 0) - (1 if ch == close_ch else 0)
        if depth == 0:
            return idx + 1
        idx += 1
    return len(text)


def _next_non_ws(text: str, start: int) -> str:
    idx = start
    while idx < len(text) and text[idx].isspace():
        idx += 1
    return text[idx] if idx < len(text) else ""


def _step_body_brace(text: str, idx: int, saw_colon: bool) -> tuple[int, bool, int]:
    ch = text[idx]
    if ch in _CLOSE_BY_OPEN:
        return _skip_balanced(text, idx, (ch, _CLOSE_BY_OPEN[ch])), saw_colon, -2
    if ch == ":":
        return idx + 1, True, -2
    if ch == "{":
        after = _skip_balanced(text, idx, ("{", "}"))
        if saw_colon and _next_non_ws(text, after) in {"{", "|", "&", "=", "["}:
            return after, saw_colon, -2
        return idx, saw_colon, idx
    return idx + 1, saw_colon, -2


def _find_body_brace(text: str, start_idx: int) -> int:
    idx, saw_colon = start_idx, False
    while idx < len(text):
        if text[idx : idx + 2] == "=>":
            return (
                text.find("{", idx + 2)
                if _next_non_ws(text, idx + 2) == "{"
                else -1
            )
        idx, saw_colon, found = _step_body_brace(text, idx, saw_colon)
        if found != -2:
            return found
    return -1


def slice_action_body(lines: Sequence[str], start_idx: int, paren_col: int) -> str:
    """Recorta el cuerpo de una Server Action saltando params y tipo de retorno."""
    chunk = "\n".join(lines[start_idx : start_idx + 80])
    after_params = _skip_balanced(chunk, paren_col, ("(", ")"))
    brace_idx = _find_body_brace(chunk, after_params)
    if brace_idx == -1:
        semi = chunk.find(";", after_params)
        return chunk if semi == -1 else chunk[: semi + 1]
    return chunk[brace_idx : _skip_balanced(chunk, brace_idx, ("{", "}"))]


def is_direct_inline_use_server(body: str) -> bool:
    """True si la primera sentencia dentro de { ... } es 'use server'."""
    open_brace = body.find("{")
    if open_brace == -1:
        return False
    for line in body[open_brace + 1 :].splitlines():
        s = line.strip()
        if not s or s.startswith("//"):
            continue
        return strip_directive_line(line) in USE_SERVER_DIRECTIVES
    return False


def build_not_checked_items(stats: StatsLike, dry_run: bool) -> list[str]:
    """Construye lista auditable de verificaciones omitidas (Not checked:)."""
    candidates = (
        (dry_run, "Runtime DB/RLS policy execution (dry_run=True static audit only)"),
        (
            stats.sql_file_count == 0,
            "PostgreSQL RLS DDL verification (no .sql files found)",
        ),
        (
            stats.skipped_non_scannable_count > 0,
            f"{stats.skipped_non_scannable_count} non-code/binary file(s) skipped",
        ),
        (
            stats.ignored_dir_count > 0,
            f"{stats.ignored_dir_count} ignored directory subtree(s) excluded",
        ),
        (
            stats.symlink_skipped_count > 0,
            f"{stats.symlink_skipped_count} symbolic link(s) skipped (SEC-PATH-01)",
        ),
    )
    return [label for active, label in candidates if active]


def build_rescue_plan_md(
    target_dir: Path,
    meta: tuple[int, str, str],
    findings: Sequence[FindingLike],
    not_checked: Sequence[str] = (),
) -> str:
    """Formatea RESCUE_PLAN.md con evidencia 4-campos y seccion Not checked:."""
    score, verdict, rls_template_rel = meta
    lines = [
        "# Plan de Rescate Vibe-to-Enterprise (QA-11X)",
        "",
        f"- **Objetivo:** `{target_dir.name}`",
        f"- **Puntaje:** `{score}/100` (`{verdict}`)",
        f"- **Plantilla RLS:** `{rls_template_rel}`",
        "",
        "## Hallazgos Priorizados",
    ]
    if not findings:
        lines.append("- Sin hallazgos criticos o altos.")
    for item in findings:
        lines.extend((
            f"- [{item.severity}] `{item.rule_id}` ({item.stage}) "
            f"`{item.file}:{item.line}` — {item.message}",
            f"  - **Ubicación:** `{item.file}:{item.line}`",
            f"  - **Problema concreto:** {item.message}",
            f"  - **Fix mínimo:** {item.minimal_fix}",
            f"  - **Si se omite:** {item.skip_impact}",
        ))
    lines.extend(("", "## Not checked:"))
    if not not_checked:
        lines.append("- Ninguna exclusion de alcance registrada.")
    else:
        lines.extend(f"- {entry}" for entry in not_checked)
    return "\n".join(lines) + "\n"
