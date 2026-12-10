#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Auditor estatico Zero-LLM del protocolo Vibe-to-Enterprise (QA-11X)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from _vibe_parsers import (  # noqa: E402
    ScanCoverageStats,
    build_not_checked_items,
    build_rescue_plan_md,
    write_atomic_new_file,
)
from _vibe_rules import (  # noqa: E402
    CODE_EXTENSIONS,
    DEFAULT_ENV_KEYS,
    DEFAULT_MAX_LINES,
    IGNORED_DIRS,
    RLS_TEMPLATE_REL,
    UNSAFE_PATH_TOKENS,
    AuditFinding,
    ScanContext,
    add_finding,
    apply_sql_rls_from_text,
    is_test_path,
    redact_secrets,
    scan_code_file,
    scan_env_file,
    scan_source_secrets,
    scan_sql_file,
    scan_tsconfig_or_docker,
    strip_sql_comments,
)
from _vibe_v319_rules import (  # noqa: E402
    detect_workspace_has_rls_v319,
    scan_workspace_lockfiles_v319,
)

__all__ = [
    "AuditFinding",
    "DEFAULT_ENV_KEYS",
    "DEFAULT_MAX_LINES",
    "RLS_TEMPLATE_REL",
    "RemediationOutcome",
    "audit_prototype",
    "emit_remediation_bundle",
    "format_report_text",
    "main",
    "redact_secrets",
    "resolve_contained_path",
]


@dataclass(frozen=True)
class RemediationOutcome:
    """Resultado de la emision del paquete de remediacion."""

    written_files: tuple[str, ...]
    skipped_existing: tuple[str, ...]


def _assert_safe_raw_path(raw_path: str) -> Path:
    stripped = raw_path.strip()
    lowered = stripped.lower()
    if not stripped or any(tok in lowered for tok in UNSAFE_PATH_TOKENS):
        raise ValueError(f"Ruta insegura o vacia detectada: {raw_path!r}")
    candidate = Path(stripped)
    if ".." in candidate.parts:
        raise ValueError(f"Path traversal detectado: {raw_path!r}")
    return candidate


def resolve_contained_path(
    raw_path: str,
    allowed_roots: Sequence[Path] | None = None,
    base_dir: Path | None = None,
) -> Path:
    """Resuelve una ruta validando contencion estricta en raices permitidas."""
    candidate = _assert_safe_raw_path(raw_path)
    roots = (
        tuple(r.resolve() for r in allowed_roots)
        if allowed_roots is not None
        else (Path.cwd().resolve(), Path(tempfile.gettempdir()).resolve())
    )
    anchor = base_dir.resolve() if base_dir is not None else roots[0]
    resolved = (
        candidate.resolve()
        if candidate.is_absolute()
        else (anchor / candidate).resolve()
    )
    if not any(resolved.is_relative_to(root) for root in roots):
        raise ValueError(f"Ruta fuera de directorio permitido: {resolved}")
    return resolved


def _filter_walk_dirs(
    root_path: Path,
    dirs: list[str],
    excluded_dir: Path | None,
    stats: ScanCoverageStats | None,
) -> list[str]:
    kept: list[str] = []
    for d in sorted(dirs):
        if d in IGNORED_DIRS:
            if stats is not None:
                stats.ignored_dir_count += 1
            continue
        if excluded_dir is None or (root_path / d).resolve() != excluded_dir:
            kept.append(d)
    return kept


def _collect_project_files(
    target_dir: Path,
    excluded_dir: Path | None = None,
    stats: ScanCoverageStats | None = None,
) -> list[Path]:
    collected: list[Path] = []
    for root, dirs, files in os.walk(target_dir, followlinks=False):
        root_path = Path(root)
        dirs[:] = _filter_walk_dirs(root_path, dirs, excluded_dir, stats)
        for fname in sorted(files):
            fpath = root_path / fname
            if fpath.is_symlink():
                if stats is not None:
                    stats.symlink_skipped_count += 1
            else:
                collected.append(fpath)
    return collected


def _read_gitignore_patterns(target_dir: Path) -> tuple[str, ...]:
    gitignore = target_dir / ".gitignore"
    if not gitignore.is_file() or gitignore.is_symlink():
        return ()
    lines = gitignore.read_text(encoding="utf-8", errors="replace").splitlines()
    return tuple(
        line.strip()
        for line in lines
        if line.strip() and not line.lstrip().startswith("#")
    )


def _is_env_target(fname: str) -> bool:
    return fname == ".env" or (
        fname.startswith(".env.") and not fname.endswith(".example")
    )


def _is_scannable_file(fpath: Path) -> bool:
    name = fpath.name
    if _is_env_target(name) or fpath.suffix in (".sql", *CODE_EXTENSIONS):
        return True
    if name.startswith("tsconfig") and name.endswith(".json"):
        return True
    return name == "Dockerfile" or name.startswith("Dockerfile.")


def _scan_decoded_file(
    fpath: Path, rel_path: Path, has_test: bool, ctx: ScanContext
) -> None:
    rel = rel_path.as_posix()
    text = fpath.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    if _is_env_target(fpath.name):
        scan_env_file(rel, lines, ctx)
        return
    if fpath.suffix == ".sql":
        scan_sql_file(
            rel,
            text,
            ctx.findings,
            workspace_has_rls=ctx.workspace_has_rls,
            global_rls=(ctx.rls_enabled, ctx.rls_forced),
        )
        return
    if fpath.suffix in CODE_EXTENSIONS:
        if not has_test:
            scan_source_secrets(rel, lines, ctx.findings)
        scan_code_file(rel_path, text, ctx.max_lines, ctx.findings)
        return
    scan_tsconfig_or_docker(rel, fpath.name, text, ctx.findings)


def _process_single_file(fpath: Path, ctx: ScanContext) -> None:
    rel_path = fpath.relative_to(ctx.target_dir)
    if fpath.suffix == ".sql":
        ctx.stats.sql_file_count += 1
    has_test = is_test_path(rel_path)
    ctx.has_any_test = ctx.has_any_test or has_test
    if _is_scannable_file(fpath):
        _scan_decoded_file(fpath, rel_path, has_test, ctx)
    else:
        ctx.stats.skipped_non_scannable_count += 1


def _load_rls_template() -> str:
    local_template = (
        Path(__file__).resolve().parent / "templates" / "rls_hardening.sql"
    )
    return local_template.read_text(encoding="utf-8")


def _walk_check_no_symlink_ancestors(
    candidate_abs: Path, stop_paths: set[Path]
) -> None:
    for cur in (candidate_abs, *candidate_abs.parents):
        if cur in stop_paths:
            return
        if cur.is_symlink():
            raise ValueError(
                f"Symlink rechazado por seguridad en directorio de remediacion: {cur}"
            )


def _assert_no_symlink_in_emit_ancestors(target_dir: Path, out_dir: Path) -> Path:
    target_real = target_dir.resolve()
    candidate = out_dir if out_dir.is_absolute() else target_real / out_dir
    resolved = candidate.resolve()
    if resolved == target_real or not resolved.is_relative_to(target_real):
        raise ValueError(f"Directorio de remediacion fuera de target_dir: {out_dir}")
    stop_paths = {Path(os.path.abspath(target_dir)), target_real}
    _walk_check_no_symlink_ancestors(Path(os.path.abspath(candidate)), stop_paths)
    return resolved


def _write_if_absent(
    path: Path,
    content: str,
    outcome_written: list[str],
    skipped: list[str],
) -> None:
    if path.is_symlink():
        raise ValueError(
            f"Symlink rechazado por seguridad en destino de remediacion: {path}"
        )
    if path.exists():
        skipped.append(path.as_posix())
        return
    write_atomic_new_file(path, content)
    outcome_written.append(path.as_posix())


def _compute_summary(
    findings: Sequence[AuditFinding],
) -> tuple[dict[str, int], int, str]:
    counts = {
        "critical": sum(1 for f in findings if f.severity == "CRITICAL"),
        "high": sum(1 for f in findings if f.severity == "HIGH"),
        "medium": sum(1 for f in findings if f.severity == "MEDIUM"),
    }
    penalty = counts["critical"] * 25 + counts["high"] * 12 + counts["medium"] * 5
    score = max(0, 100 - penalty)
    is_ready = counts["critical"] == 0 and counts["high"] == 0 and score >= 90
    verdict = "ENTERPRISE_READY" if is_ready else "RESCUE_REQUIRED"
    return counts, score, verdict


def emit_remediation_bundle(
    target_dir: Path,
    out_dir: Path,
    findings: Sequence[AuditFinding],
    env_keys: Sequence[str] = (),
    *,
    not_checked: Sequence[str] = (),
) -> RemediationOutcome:
    """Emite rls_hardening.sql, .env.example y RESCUE_PLAN.md sin sobrescribir."""
    safe_out_dir = _assert_no_symlink_in_emit_ancestors(target_dir, out_dir)
    safe_out_dir.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    skipped: list[str] = []
    _, score, verdict = _compute_summary(findings)

    _write_if_absent(
        safe_out_dir / "rls_hardening.sql",
        _load_rls_template(),
        written,
        skipped,
    )
    keys = sorted(set(env_keys)) if env_keys else list(DEFAULT_ENV_KEYS)
    env_example = "".join(f"{key}=<CHANGE_ME_IN_VAULT>\n" for key in keys)
    _write_if_absent(safe_out_dir / ".env.example", env_example, written, skipped)
    plan_md = build_rescue_plan_md(
        target_dir, (score, verdict, RLS_TEMPLATE_REL), findings, not_checked
    )
    _write_if_absent(safe_out_dir / "RESCUE_PLAN.md", plan_md, written, skipped)
    return RemediationOutcome(tuple(written), tuple(skipped))


def _precollect_global_rls(files: Sequence[Path]) -> tuple[set[str], set[str]]:
    enabled: set[str] = set()
    forced: set[str] = set()
    for fpath in sorted(files):
        if fpath.suffix != ".sql":
            continue
        try:
            cleaned = strip_sql_comments(
                fpath.read_text(encoding="utf-8", errors="replace")
            )
        except OSError:
            continue
        apply_sql_rls_from_text(cleaned, enabled, forced)
    return enabled, forced


def _scan_directory_tree(
    target_dir: Path,
    max_lines: int,
    emit_dir: Path | None,
) -> tuple[list[AuditFinding], set[str], ScanCoverageStats]:
    stats = ScanCoverageStats()
    project_files = _collect_project_files(target_dir, emit_dir, stats)
    rls_enabled, rls_forced = _precollect_global_rls(project_files)
    ctx = ScanContext(
        target_dir=target_dir,
        max_lines=max_lines,
        gitignore_patterns=_read_gitignore_patterns(target_dir),
        workspace_has_rls=detect_workspace_has_rls_v319(project_files),
        rls_enabled=rls_enabled,
        rls_forced=rls_forced,
        stats=stats,
    )
    for fpath in project_files:
        _process_single_file(fpath, ctx)
    scan_workspace_lockfiles_v319(
        target_dir,
        lambda rid, loc, msg, sev: add_finding(
            ctx.findings, rid, loc, msg, severity=sev
        ),
        project_files,
    )

    if not ctx.has_any_test:
        add_finding(
            ctx.findings,
            "VIBE-QA-005",
            (".", 1),
            "Cero archivos de prueba; exigir >= 95% cobertura en Docker no-root",
        )
    return ctx.findings, ctx.env_keys, ctx.stats


def audit_prototype(
    target_dir: Path,
    *,
    max_lines: int = DEFAULT_MAX_LINES,
    dry_run: bool = True,
    emit_dir: Path | None = None,
) -> dict[str, Any]:
    """Audita un prototipo vibe-coded bajo las 5 etapas Vibe-to-Enterprise."""
    if not target_dir.is_dir():
        raise ValueError(f"El directorio objetivo no existe: {target_dir}")
    if max_lines <= 0:
        raise ValueError(f"max_lines debe ser positivo: {max_lines}")
    eff_emit = emit_dir or (None if dry_run else target_dir / "qa11x-rescue")
    if eff_emit is not None:
        eff_emit = _assert_no_symlink_in_emit_ancestors(target_dir, eff_emit)
    findings, env_keys, stats = _scan_directory_tree(target_dir, max_lines, eff_emit)
    not_checked = build_not_checked_items(stats, dry_run)
    counts, score, verdict = _compute_summary(findings)
    remediation = (
        emit_remediation_bundle(
            target_dir, eff_emit, findings, sorted(env_keys), not_checked=not_checked
        )
        if eff_emit is not None and not dry_run
        else RemediationOutcome((), ())
    )
    return {
        "target": target_dir.as_posix(),
        "dry_run": dry_run,
        "score": score,
        "verdict": verdict,
        "counts": counts,
        "rls_template": RLS_TEMPLATE_REL,
        "findings": [asdict(f) for f in findings],
        "not_checked": not_checked,
        "remediation": {
            "written_files": list(remediation.written_files),
            "skipped_existing": list(remediation.skipped_existing),
        },
    }


def format_report_text(report: dict[str, Any]) -> str:
    """Formatea salida Pass-Quiet (1 linea) o Fail-Verbose por etapas."""
    if report["verdict"] == "ENTERPRISE_READY":
        return (
            f"✅ [VIBE-RESCUE] ENTERPRISE_READY "
            f"(score={report['score']}/100, critical=0, high=0)"
        )
    counts = report["counts"]
    lines = [
        f"❌ [VIBE-RESCUE] RESCUE_REQUIRED (score={report['score']}/100, "
        f"critical={counts['critical']}, high={counts['high']}, "
        f"medium={counts['medium']})",
        f"   Template RLS: {report['rls_template']}",
    ]
    for item in report["findings"]:
        lines.append(
            f"   - [{item['severity']}] {item['rule_id']} ({item['stage']}) "
            f"{item['file']}:{item['line']} -> {item['message']}"
        )
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Auditor determinista Vibe-to-Enterprise (QA-11X)"
    )
    parser.add_argument("--target", default=".", help="Directorio a auditar")
    parser.add_argument("--workspace-root", default=None, help="Raiz permitida")
    parser.add_argument("--json", action="store_true", help="Salida JSON")
    parser.add_argument(
        "--dry-run",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Modo seguro sin escritura (default: True)",
    )
    parser.add_argument(
        "--emit-remediation", default=None, help="Subdirectorio de remediacion"
    )
    parser.add_argument(
        "--max-lines", type=int, default=DEFAULT_MAX_LINES, help="Max lineas/modulo"
    )
    parser.add_argument(
        "--enforce", action="store_true", help="Exit 1 si RESCUE_REQUIRED"
    )
    return parser


def _resolve_cli_paths(ns: argparse.Namespace) -> tuple[Path, Path | None]:
    ws_root = Path(ns.workspace_root).resolve() if ns.workspace_root else None
    allowed = (ws_root,) if ws_root is not None else None
    target_dir = resolve_contained_path(
        ns.target,
        allowed_roots=allowed,
        base_dir=ws_root,
    )
    if ns.emit_remediation is None:
        return target_dir, None
    emit_dir = resolve_contained_path(
        ns.emit_remediation,
        allowed_roots=(target_dir,),
        base_dir=target_dir,
    )
    if emit_dir == target_dir:
        raise ValueError(
            "El argumento --emit-remediation debe apuntar a un subdirectorio "
            "hijo de --target, nunca a la raiz."
        )
    return target_dir, emit_dir


def main(argv: Sequence[str] | None = None) -> int:
    """Punto de entrada CLI no interactivo."""
    parser = _build_parser()
    ns = parser.parse_args(list(argv) if argv is not None else None)
    try:
        target_dir, emit_dir = _resolve_cli_paths(ns)
        report = audit_prototype(
            target_dir,
            max_lines=ns.max_lines,
            dry_run=ns.dry_run,
            emit_dir=emit_dir,
        )
    except ValueError as exc:
        print(f"❌ [VIBE-RESCUE] ERROR: {redact_secrets(str(exc))}", file=sys.stderr)
        return 2

    output = (
        json.dumps(report, indent=2, ensure_ascii=False)
        if ns.json
        else format_report_text(report)
    )
    print(output)
    if ns.enforce and report["verdict"] == "RESCUE_REQUIRED":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
