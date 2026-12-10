#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Conversor programático y CLI de trazas fallidas a golden tests DeepEval/Promptfoo."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml  # type: ignore[import-untyped]
from deepeval.dataset import EvaluationDataset, Golden
from pydantic import BaseModel, ConfigDict, Field

OutputFormat = Literal["json", "yaml"]

_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
            r"[\s\S]*?"
            r"-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.IGNORECASE,
        ),
        "[REDACTED_SECRET]",
    ),
    (re.compile(r"(://[^/\s:@]+:)[^/\s@]+(@)"), r"\1[REDACTED_SECRET]\2"),
    (
        re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/-]+=*", re.IGNORECASE),
        r"\1 [REDACTED_SECRET]",
    ),
    (
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b"
        ),
        "[REDACTED_SECRET]",
    ),
    (
        re.compile(
            r"(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}|"
            r"(?:sk|rk)_live_[A-Za-z0-9_-]{12,}|"
            r"AIza[0-9A-Za-z_-]{16,}|"
            r"(?:ghp|gho|ghu|ghs|ghr|npm)_[A-Za-z0-9]{16,}|"
            r"github_pat_[A-Za-z0-9_]{20,}|"
            r"glpat-[A-Za-z0-9_-]{16,}|"
            r"(?:AKIA|ASIA)[0-9A-Z]{16}|"
            r"xox[baprs]-[A-Za-z0-9-]{10,})"
        ),
        "[REDACTED_SECRET]",
    ),
    (
        re.compile(
            r"(?i)([A-Za-z0-9_]*(?:api_key|apikey|secret|password|passwd|token"
            r"|authorization|private_key)[\"']?\s*[=:]\s*)"
            r"(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s'\",;}\]]+)"
        ),
        r"\1[REDACTED_SECRET]",
    ),
    (
        re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
        "[REDACTED_PII]",
    ),
)


class NormalizedTraceFailure(BaseModel):
    """Representación sanitizada y deduplicada de una traza fallida."""

    model_config = ConfigDict(extra="forbid")
    input_sha256: str = Field(min_length=64, max_length=64)
    domain: str = "qa-11x"
    input: str = Field(min_length=1)
    actual_output: str = ""
    expected_output: str = ""
    retrieval_context: tuple[str, ...] = ()


@dataclass(frozen=True)
class GoldenExportOptions:
    """Agrupa opciones de exportacion manteniendo aridad <= 4."""

    output_format: OutputFormat = "json"
    default_threshold: float = 0.90
    dry_run: bool = False
    allowed_roots: Sequence[Path] | None = None


def sanitize_trace_text(text: str) -> str:
    """Normaliza NFKC y redacta PEM, JWT, secretos, credenciales URI y PII."""
    cleaned = unicodedata.normalize("NFKC", text)
    for pattern, replacement in _REDACTION_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def resolve_safe_path(
    raw_path: str | Path,
    allowed_roots: Sequence[Path] | None = None,
) -> Path:
    """Valida contención estricta de rutas bloqueando Path Traversal ('..')."""
    candidate = Path(raw_path)
    if ".." in candidate.parts:
        raise ValueError(f"Path traversal detectado: '..' no permitido en {raw_path}")
    roots = (
        tuple(allowed_roots)
        if allowed_roots is not None
        else (Path.cwd(), Path("/tmp"))
    )
    resolved = candidate.resolve()
    if not any(resolved.is_relative_to(root.resolve()) for root in roots):
        raise ValueError(f"Ruta fuera de directorios permitidos: {resolved}")
    return resolved


def normalize_input_hash(raw_input: str) -> str:
    """Calcula SHA-256 determinista sobre input NFKC normalizado."""
    canonical = unicodedata.normalize("NFKC", raw_input)
    normalized = " ".join(canonical.strip().lower().split())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _normalize_step_status(raw: Any, *, is_error: bool = False) -> str:
    if is_error:
        return "error"
    if raw is False:
        return "failed"
    st_low = str(raw or "passed").strip().lower()
    if st_low in {"failed", "false"}:
        return "failed"
    return "error" if st_low == "error" else "passed"


_SENSITIVE_DICT_KEY_RE = re.compile(
    r"(?i)(?:api_?key|secret|pass(?:word|wd)?|token|authorization|cookie|private_?key)"
)


def _sanitize_scalar(value: Any, *, redact: bool) -> Any:
    if redact and value is not None and not isinstance(value, bool):
        return "[REDACTED_SECRET]"
    return sanitize_trace_text(value) if isinstance(value, str) else value


def _sanitize_nested_value(value: Any, *, redact_scalars: bool = False) -> Any:
    if isinstance(value, Mapping):
        return {
            sanitize_trace_text(str(k)): _sanitize_nested_value(
                v,
                redact_scalars=redact_scalars
                or bool(_SENSITIVE_DICT_KEY_RE.search(str(k))),
            )
            for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        return [
            _sanitize_nested_value(item, redact_scalars=redact_scalars)
            for item in value
        ]
    return _sanitize_scalar(value, redact=redact_scalars)


def _is_failed_nested_entry(entry: Mapping[str, Any]) -> bool:
    if entry.get("is_error") is True or entry.get("status") is False:
        return True
    st = str(entry.get("status", "")).strip().lower()
    return st in {"failed", "error"}


def _has_failed_nested_step(record: Mapping[str, Any]) -> bool:
    for key in ("steps", "tasks_output", "messages", "chat_history", "tool_calls"):
        entries = _as_mapping_list(record.get(key))
        if any(_is_failed_nested_entry(item) for item in entries):
            return True
    return False


def _score_is_degraded(record: Mapping[str, Any], default_threshold: float) -> bool:
    score = record.get("score")
    if not isinstance(score, int | float) or isinstance(score, bool):
        return False
    raw_threshold = record.get("threshold")
    threshold = (
        float(raw_threshold)
        if isinstance(raw_threshold, int | float)
        and not isinstance(raw_threshold, bool)
        else default_threshold
    )
    score_f = float(score)
    if math.isnan(score_f) or math.isnan(threshold):
        return True
    return score_f < threshold


def is_failed_or_degraded_trace(
    record: Mapping[str, Any],
    default_threshold: float = 0.90,
) -> bool:
    """Determina si una traza representa fallo funcional o degradación de umbral."""
    if record.get("passed") is False:
        return True
    status = str(record.get("status", "")).strip().lower()
    if status in {"failed", "error"}:
        return True
    if _score_is_degraded(record, default_threshold):
        return True
    return _has_failed_nested_step(record)


def _sanitize_domain(raw_domain: Any) -> str:
    cleaned = sanitize_trace_text(str(raw_domain or "qa-11x")).strip()
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", cleaned).strip("-")
    return slug or "qa-11x"


def _first_non_empty(candidates: Sequence[Any], fallback: str = "") -> str:
    for item in candidates:
        if isinstance(item, str) and item.strip():
            return item.strip()
    return fallback


def _extract_context_item_text(item: Any) -> str:
    if isinstance(item, Mapping):
        return _first_non_empty(
            (item.get("page_content"), item.get("text"), item.get("content"))
        )
    return str(item).strip()


def _extract_raw_context(record: Mapping[str, Any]) -> Any:
    for key in ("retrieval_context", "retrievalContext", "context", "documents"):
        val = record.get(key)
        if val:
            return val
    return []


def _collect_context_sequence(raw_ctx: Sequence[Any]) -> list[str]:
    texts = (_extract_context_item_text(entry) for entry in raw_ctx)
    return [sanitize_trace_text(text) for text in texts if text]


def _extract_context_list(record: Mapping[str, Any]) -> tuple[str, ...]:
    raw_ctx = _extract_raw_context(record)
    items: list[str] = []
    if isinstance(raw_ctx, str):
        if raw_ctx.strip():
            items.append(sanitize_trace_text(raw_ctx))
    elif isinstance(raw_ctx, Sequence):
        items.extend(_collect_context_sequence(raw_ctx))
    items.extend(_extract_llamaindex_source_nodes(record))
    return tuple(items)


def _as_mapping_list(raw: Any) -> list[Mapping[str, Any]]:
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, Mapping)]


def _extract_llamaindex_source_nodes(record: Mapping[str, Any]) -> list[str]:
    snippets: list[str] = []
    for entry in _as_mapping_list(record.get("source_nodes")):
        node_val = entry.get("node")
        inner: Mapping[str, Any] = node_val if isinstance(node_val, Mapping) else entry
        raw_text = _first_non_empty(
            (inner.get("text"), inner.get("content"), entry.get("text"))
        )
        if not raw_text:
            continue
        meta_val = inner.get("metadata")
        meta: Mapping[str, Any] = meta_val if isinstance(meta_val, Mapping) else {}
        doc_id = _first_non_empty(
            (
                inner.get("id_"),
                inner.get("doc_id"),
                entry.get("id_"),
                meta.get("doc_id"),
            )
        )
        has_tag = bool(doc_id) and f"[{doc_id}]" not in raw_text
        labeled = f"[{doc_id}] {raw_text}" if has_tag else raw_text
        snippets.append(sanitize_trace_text(labeled))
    return snippets


def detect_framework_trace_format(record: Mapping[str, Any]) -> str:
    """Detecta formato nativo (LangChain/LangGraph/LlamaIndex/CrewAI/AutoGen)."""
    if isinstance(record.get("tasks_output"), list):
        return "crewai"
    if isinstance(record.get("chat_history"), list):
        return "autogen"
    if isinstance(record.get("source_nodes"), list):
        return "llamaindex"
    if isinstance(record.get("messages"), list):
        graph_keys = ("graph_state", "checkpoint_id", "thread_id", "nodes")
        return "langgraph" if any(k in record for k in graph_keys) else "langchain"
    return "canonical"


def _msg_role(msg: Mapping[str, Any]) -> str:
    return str(msg.get("role") or msg.get("type") or "").strip().lower()


def _extract_tool_reply_index(
    messages: Sequence[Mapping[str, Any]],
) -> dict[str, tuple[str, str]]:
    replies: dict[str, tuple[str, str]] = {}
    for msg in messages:
        if _msg_role(msg) != "tool":
            continue
        call_id = _first_non_empty((msg.get("tool_call_id"), msg.get("id")))
        if not call_id:
            continue
        raw_out = _first_non_empty((msg.get("content"), msg.get("output")))
        out = sanitize_trace_text(raw_out)
        status = _normalize_step_status(
            msg.get("status"), is_error=bool(msg.get("is_error"))
        )
        replies[call_id] = (out, status)
    return replies


def _parse_tool_args(raw_args: Any) -> Any:
    if isinstance(raw_args, str):
        try:
            return _sanitize_nested_value(json.loads(raw_args))
        except ValueError:
            return sanitize_trace_text(raw_args)
    return _sanitize_nested_value(raw_args)


def _resolve_call_status(
    call: Mapping[str, Any], matched_status: str
) -> str:
    if call.get("is_error") is True or "status" in call:
        return _normalize_step_status(
            call.get("status"), is_error=bool(call.get("is_error"))
        )
    return matched_status


def _parse_single_tool_call(
    call: Mapping[str, Any], replies: Mapping[str, tuple[str, str]]
) -> dict[str, Any] | None:
    fn_val = call.get("function")
    fn_obj: Mapping[str, Any] = fn_val if isinstance(fn_val, Mapping) else {}
    tool_name = _first_non_empty(
        (call.get("name"), call.get("tool"), fn_obj.get("name"))
    )
    if not tool_name:
        return None
    call_id = _first_non_empty((call.get("id"), call.get("tool_call_id")))
    matched_out, matched_status = replies.get(call_id, ("", "passed"))
    step: dict[str, Any] = {
        "tool": sanitize_trace_text(tool_name),
        "status": _resolve_call_status(call, matched_status),
    }
    raw_args = call.get("args", call.get("arguments", fn_obj.get("arguments")))
    if raw_args is not None:
        step["args"] = _parse_tool_args(raw_args)
    out_text = sanitize_trace_text(_first_non_empty((call.get("output"), matched_out)))
    if out_text:
        step["output"] = out_text
    return step


def _extract_steps_from_messages(
    messages: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    replies = _extract_tool_reply_index(messages)
    steps: list[dict[str, Any]] = []
    for msg in messages:
        for call in _as_mapping_list(msg.get("tool_calls")):
            parsed = _parse_single_tool_call(call, replies)
            if parsed is not None:
                steps.append(parsed)
    return steps


def _extract_crewai_task_steps(task: Mapping[str, Any]) -> list[dict[str, Any]]:
    calls = _as_mapping_list(task.get("tool_calls"))
    if calls:
        parsed = [_parse_single_tool_call(c, {}) for c in calls]
        return [s for s in parsed if s is not None]
    agent = _first_non_empty((task.get("agent"),), fallback="worker")
    raw_out = _first_non_empty((task.get("raw"), task.get("summary")))
    out = sanitize_trace_text(raw_out)
    step: dict[str, Any] = {
        "tool": f"crewai:{sanitize_trace_text(agent)}",
        "status": _normalize_step_status(
            task.get("status"), is_error=bool(task.get("is_error"))
        ),
    }
    if out:
        step["output"] = out
    return [step]


def _extract_steps_from_crewai(
    tasks: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    for task in tasks:
        steps.extend(_extract_crewai_task_steps(task))
    return steps


def _extract_steps_from_llamaindex(
    record: Mapping[str, Any],
) -> list[dict[str, Any]]:
    calls = [
        _parse_single_tool_call(c, {})
        for c in _as_mapping_list(record.get("tool_calls"))
    ]
    parsed_calls = [c for c in calls if c is not None]
    if parsed_calls:
        return parsed_calls
    nodes = _as_mapping_list(record.get("source_nodes"))
    if not nodes:
        return []
    return [
        {
            "tool": "llamaindex_retrieve",
            "status": "passed",
            "args": {"source_nodes": len(nodes)},
        }
    ]


def _sanitize_canonical_step(step: Mapping[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key, val in step.items():
        if key == "status":
            cleaned["status"] = _normalize_step_status(
                val, is_error=bool(step.get("is_error"))
            )
        else:
            cleaned[sanitize_trace_text(str(key))] = _sanitize_nested_value(val)
    return cleaned


def extract_agent_trajectory_steps(record: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Normaliza trazas de agentes IA a pasos AgentTrajectoryStep."""
    fmt = detect_framework_trace_format(record)
    handlers = {
        "langchain": lambda r: _extract_steps_from_messages(
            _as_mapping_list(r.get("messages"))
        ),
        "langgraph": lambda r: _extract_steps_from_messages(
            _as_mapping_list(r.get("messages"))
        ),
        "autogen": lambda r: _extract_steps_from_messages(
            _as_mapping_list(r.get("chat_history"))
        ),
        "crewai": lambda r: _extract_steps_from_crewai(
            _as_mapping_list(r.get("tasks_output"))
        ),
        "llamaindex": _extract_steps_from_llamaindex,
    }
    handler = handlers.get(fmt)
    if handler is not None:
        return handler(record)
    return [_sanitize_canonical_step(s) for s in _as_mapping_list(record.get("steps"))]


def _extract_messages_io(msgs: Sequence[Mapping[str, Any]]) -> tuple[str, str]:
    user_roles = {"human", "user"}
    ai_roles = {"ai", "assistant"}
    first_user = _first_non_empty(
        [m.get("content") for m in msgs if _msg_role(m) in user_roles]
    )
    ai_texts = [
        str(m.get("content") or "").strip()
        for m in msgs
        if _msg_role(m) in ai_roles and str(m.get("content") or "").strip()
    ]
    return first_user, (ai_texts[-1] if ai_texts else "")


def _extract_crewai_io(tasks: Sequence[Mapping[str, Any]]) -> tuple[str, str]:
    first_desc = _first_non_empty([t.get("description") for t in tasks])
    raws = [
        str(t.get("raw") or t.get("summary") or "").strip()
        for t in tasks
        if str(t.get("raw") or t.get("summary") or "").strip()
    ]
    return first_desc, (raws[-1] if raws else "")


def _extract_framework_io(record: Mapping[str, Any]) -> tuple[str, str]:
    fmt = detect_framework_trace_format(record)
    if fmt in {"langchain", "langgraph", "autogen"}:
        key = "chat_history" if fmt == "autogen" else "messages"
        return _extract_messages_io(_as_mapping_list(record.get(key)))
    if fmt == "crewai":
        return _extract_crewai_io(_as_mapping_list(record.get("tasks_output")))
    if fmt == "llamaindex":
        inp = _first_non_empty((record.get("query"), record.get("input")))
        out = _first_non_empty((record.get("response"), record.get("output")))
        return inp, out
    return "", ""


def _extract_trace_fields(record: Mapping[str, Any]) -> NormalizedTraceFailure:
    details = record.get("statusDetails")
    details_map: Mapping[str, Any] = details if isinstance(details, Mapping) else {}
    fw_input, fw_output = _extract_framework_io(record)
    raw_input = _first_non_empty(
        (
            record.get("input"),
            record.get("query"),
            record.get("prompt"),
            record.get("command"),
            fw_input,
            record.get("name"),
        ),
        fallback="trace-without-input",
    )
    sanitized_input = sanitize_trace_text(raw_input)
    actual_raw = _first_non_empty(
        (
            record.get("actual_output"),
            record.get("output"),
            record.get("response"),
            fw_output,
            details_map.get("trace"),
            details_map.get("message"),
        )
    )
    expected_raw = _first_non_empty(
        (record.get("expected_output"), record.get("remediation")),
        fallback="Cumplir contrato determinista QA-11X sin regresiones ni fugas.",
    )
    raw_domain = (
        record.get("domain")
        or record.get("gate")
        or detect_framework_trace_format(record)
    )
    return NormalizedTraceFailure(
        input_sha256=normalize_input_hash(sanitized_input),
        domain=_sanitize_domain(raw_domain),
        input=sanitized_input,
        actual_output=sanitize_trace_text(actual_raw),
        expected_output=sanitize_trace_text(expected_raw),
        retrieval_context=_extract_context_list(record),
    )


def _extract_envelope_records(parsed: Mapping[str, Any]) -> list[dict[str, Any]]:
    for envelope_key in ("traces", "results"):
        nested = parsed.get(envelope_key)
        if isinstance(nested, list):
            return [dict(item) for item in nested if isinstance(item, Mapping)]
    return [dict(parsed)]


def _parse_jsonl_records(raw_text: str, input_path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for line_no, line in enumerate(raw_text.splitlines(), start=1):
        if not line.strip():
            continue
        item = json.loads(line)
        if not isinstance(item, Mapping):
            raise ValueError(
                f"Línea {line_no} de {input_path} debe ser un objeto JSON"
            )
        records.append(dict(item))
    return records


def load_raw_traces(input_path: Path) -> list[dict[str, Any]]:
    """Carga trazas desde archivo JSON o JSONL validando estructura."""
    raw_text = input_path.read_text(encoding="utf-8")
    if input_path.suffix.lower() == ".jsonl":
        return _parse_jsonl_records(raw_text, input_path)
    parsed = json.loads(raw_text)
    if isinstance(parsed, list):
        return [dict(item) for item in parsed if isinstance(item, Mapping)]
    if isinstance(parsed, Mapping):
        return _extract_envelope_records(parsed)
    raise ValueError(f"Formato JSON de trazas no soportado en {input_path}")


def build_deepeval_dataset(
    records: Sequence[Mapping[str, Any]],
    default_threshold: float = 0.90,
) -> EvaluationDataset:
    """Filtra trazas fallidas, deduplica por SHA-256 y crea EvaluationDataset."""
    seen_hashes: set[str] = set()
    goldens: list[Golden] = []
    for record in records:
        if not is_failed_or_degraded_trace(record, default_threshold=default_threshold):
            continue
        item = _extract_trace_fields(record)
        if item.input_sha256 in seen_hashes:
            continue
        seen_hashes.add(item.input_sha256)
        ctx_list = list(item.retrieval_context)
        goldens.append(
            Golden(
                input=item.input,
                actual_output=item.actual_output or None,
                expected_output=item.expected_output,
                context=ctx_list or None,
                retrieval_context=ctx_list or None,  # type: ignore[arg-type]
                multimodal=False,
                additional_metadata={
                    "input_sha256": item.input_sha256,
                    "domain": item.domain,
                },
            )
        )
    return EvaluationDataset(goldens=goldens)


def _iter_goldens(dataset: EvaluationDataset) -> list[Golden]:
    return [g for g in dataset.goldens if isinstance(g, Golden)]


def serialize_goldens_json(dataset: EvaluationDataset) -> str:
    """Serializa el EvaluationDataset a JSON determinista sin secretos."""
    payload = [
        {
            "input": g.input,
            "actual_output": g.actual_output,
            "expected_output": g.expected_output,
            "retrieval_context": g.retrieval_context or [],
            "additional_metadata": g.additional_metadata or {},
        }
        for g in _iter_goldens(dataset)
    ]
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def serialize_promptfoo_yaml(dataset: EvaluationDataset) -> str:
    """Serializa los casos golden en YAML Promptfoo con vars.query."""
    tests: list[dict[str, Any]] = []
    for g in _iter_goldens(dataset):
        meta = g.additional_metadata or {}
        tests.append(
            {
                "description": (
                    f"regresion-{meta.get('domain', 'qa-11x')}-"
                    f"{str(meta.get('input_sha256', ''))[:8]}"
                ),
                "vars": {
                    "query": g.input,
                    "context": "\n".join(
                        str(item) for item in (g.retrieval_context or ())
                    ),
                    "expected_output": g.expected_output or "",
                },
                "assert": [
                    {"type": "not-icontains", "value": "BEGIN PRIVATE KEY"},
                    {
                        "type": "llm-rubric",
                        "value": g.expected_output or "Cumplir contrato QA-11X.",
                    },
                ],
            }
        )
    doc = {
        "description": "QA-11X Golden Regression Tests",
        "prompts": ["Contexto:\n{{context}}\nConsulta:\n{{query}}"],
        "providers": ["openai:gpt-4.1-mini"],
        "tests": tests,
    }
    return str(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True))


def export_golden_dataset(
    input_path: str | Path,
    output_path: str | Path | None = None,
    options: GoldenExportOptions | None = None,
) -> str:
    """Ejecuta el flujo lectura -> filtrado -> redaccion -> exportacion."""
    opts = GoldenExportOptions() if options is None else options
    safe_input = resolve_safe_path(input_path, allowed_roots=opts.allowed_roots)
    records = load_raw_traces(safe_input)
    dataset = build_deepeval_dataset(
        records, default_threshold=opts.default_threshold
    )
    rendered = (
        serialize_promptfoo_yaml(dataset)
        if opts.output_format == "yaml"
        else serialize_goldens_json(dataset)
    )
    if opts.dry_run:
        return rendered
    if output_path is None:
        raise ValueError("Se requiere output_path cuando dry_run=False")
    safe_output = resolve_safe_path(output_path, allowed_roots=opts.allowed_roots)
    safe_output.parent.mkdir(parents=True, exist_ok=True)
    safe_output.write_text(rendered, encoding="utf-8")
    return rendered


def build_cli_parser() -> argparse.ArgumentParser:
    """Construye el parser CLI no interactivo compatible con QA-CLI-TTY-01."""
    parser = argparse.ArgumentParser(
        description="Convierte trazas fallidas en golden tests DeepEval / Promptfoo."
    )
    parser.add_argument("--input", required=True, help="Ruta a archivo JSON o JSONL.")
    parser.add_argument("--output", default=None, help="Ruta destino para exportar.")
    parser.add_argument(
        "--format",
        choices=("json", "yaml"),
        default="json",
        dest="output_format",
        help="Formato de exportación.",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=0.90,
        help="Umbral mínimo de score para filtrar trazas degradadas.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Imprime el dataset generado sin escribir en disco.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Punto de entrada CLI sin bloqueo de terminal (stdin nunca leído)."""
    args = build_cli_parser().parse_args(list(argv) if argv is not None else None)
    options = GoldenExportOptions(
        output_format=args.output_format,
        default_threshold=args.threshold,
        dry_run=bool(args.dry_run),
    )
    rendered = export_golden_dataset(
        input_path=args.input,
        output_path=args.output,
        options=options,
    )
    print(rendered, end="")
    return 0


# QA11X-APPROVED-EXCLUSION(CLI): CLI entrypoint verified via subprocess
if __name__ == "__main__":  # pragma: no cover  # QA11X-APPROVED-EXCLUSION(CLI)
    raise SystemExit(main())
