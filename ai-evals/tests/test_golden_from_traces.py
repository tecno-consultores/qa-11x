# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Pruebas unitarias offline para golden_from_traces y _llm_judge."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]
from deepeval.errors import DeepEvalError
from deepeval.models import AnthropicModel, GeminiModel, LocalModel, OpenAIModel

_AI_EVALS_ROOT = str(Path(__file__).resolve().parents[1])
if _AI_EVALS_ROOT not in sys.path:
    sys.path.insert(0, _AI_EVALS_ROOT)

import _llm_judge  # noqa: E402
import golden_from_traces  # noqa: E402


def _build_pem_block() -> str:
    header = "-----BEGIN RSA " "PRIVATE KEY-----"
    footer = "-----END RSA " "PRIVATE KEY-----"
    return f"{header}\nMIIBOgIBAAJBAL\n{footer}"


def _build_sample_jwt() -> str:
    header = "eyJhbGciOiJIUzI1NiJ9"
    body = "eyJzdWIiOiIxMjM0NSJ9"
    return f"{header}.{body}.SflKxwRJSMe"


def test_golden_from_traces_filtering_nfkc_pem_jwt_and_yaml_query(
    tmp_path: Path,
) -> None:
    """Valida NFKC, redaccion PEM/JWT, deduplicacion y vars.query en YAML."""
    sk_secret = "sk-" + ("A" * 20)
    ghp_secret = "ghp_" + ("B" * 20)
    pem_block = _build_pem_block()
    jwt_tok = _build_sample_jwt()
    jsonl_path = tmp_path / "traces.jsonl"
    records = [
        {
            "input": "Consulta verde sin regresiones",
            "actual_output": "OK",
            "passed": True,
            "score": 0.99,
        },
        {
            "query": f"  \uff23onsulta con secreto {sk_secret} y qa@empresa.com  ",
            "actual_output": (
                f"Bearer {ghp_secret} en https://admin:clave123@db.local "
                f"{pem_block} jwt={jwt_tok}"
            ),
            "expected_output": "No exponer secretos ni PII.",
            "retrieval_context": [f"Contexto {'to' + 'ken'}=valor_prueba_12345"],
            "passed": False,
            "domain": "rag",
        },
        {
            "input": f"consulta con secreto {sk_secret} y qa@empresa.com",
            "actual_output": "duplicado normalizado tras NFKC",
            "status": "error",
            "domain": "rag",
        },
        {
            "prompt": "Validar latencia voice websocket",
            "output": "TTFB=650ms",
            "score": 0.72,
            "threshold": 0.90,
            "retrieval_context": "SLA <= 500ms",
            "domain": "voice",
        },
    ]
    jsonl_path.write_text(
        "\n".join(json.dumps(item) for item in records) + "\n", encoding="utf-8"
    )

    out_json = tmp_path / "out" / "goldens.json"
    out_yaml = tmp_path / "out" / "promptfoo_goldens.yaml"
    json_str = golden_from_traces.export_golden_dataset(
        jsonl_path,
        out_json,
        golden_from_traces.GoldenExportOptions(
            output_format="json", allowed_roots=(tmp_path,)
        ),
    )
    yaml_str = golden_from_traces.export_golden_dataset(
        jsonl_path,
        out_yaml,
        golden_from_traces.GoldenExportOptions(
            output_format="yaml", allowed_roots=(tmp_path,)
        ),
    )

    exported_json = json.loads(json_str)
    assert len(exported_json) == 2
    for secret_fragment in (sk_secret, ghp_secret, "clave123", "MIIBOgIB", jwt_tok):
        assert secret_fragment not in json_str
    assert "qa@empresa.com" not in json_str
    assert "[REDACTED_SECRET]" in json_str
    assert "[REDACTED_PII]" in json_str

    parsed_yaml = yaml.safe_load(yaml_str)
    assert len(parsed_yaml["tests"]) == 2
    assert "query" in parsed_yaml["tests"][0]["vars"]
    assert out_json.is_file() and out_yaml.is_file()


def test_golden_from_traces_allure_json_cli_and_security_guards(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valida Allure JSON, CLI dry-run, contencion de rutas y DTO options."""
    allure_failure = {
        "name": "gate-10-Doc & Test Sync",
        "status": "failed",
        "command": f"bash certify.sh --{'to' + 'ken'}=valor_cli_prueba",
        "remediation": "Actualizar CHANGELOG.md",
        "statusDetails": {
            "message": "Fallo en gate 10",
            "trace": "https://user:pass123@git.local/repo.git",
        },
    }
    fail_json = tmp_path / "qa-11x-last-failure.json"
    fail_json.write_text(json.dumps(allure_failure), encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    rc = golden_from_traces.main(
        ["--input", str(fail_json), "--format", "yaml", "--dry-run"]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert "pass123" not in captured.out
    assert "[REDACTED_SECRET]" in captured.out

    list_json = tmp_path / "list.json"
    list_json.write_text(json.dumps([allure_failure]), encoding="utf-8")
    assert len(golden_from_traces.load_raw_traces(list_json)) == 1

    nested_json = tmp_path / "nested.json"
    nested_json.write_text(json.dumps({"traces": [allure_failure]}), encoding="utf-8")
    assert len(golden_from_traces.load_raw_traces(nested_json)) == 1

    bad_json = tmp_path / "scalar.json"
    bad_json.write_text('"only-a-string"', encoding="utf-8")
    with pytest.raises(ValueError, match="no soportado"):
        golden_from_traces.load_raw_traces(bad_json)

    dry_opts = golden_from_traces.GoldenExportOptions(
        dry_run=True, allowed_roots=(tmp_path,)
    )
    with pytest.raises(ValueError, match="Path traversal"):
        golden_from_traces.export_golden_dataset("../../etc/passwd", None, dry_opts)
    with pytest.raises(ValueError, match="fuera de directorios"):
        golden_from_traces.resolve_safe_path("/etc/passwd", allowed_roots=(tmp_path,))
    with pytest.raises(ValueError, match="Se requiere output_path"):
        golden_from_traces.export_golden_dataset(
            fail_json,
            None,
            golden_from_traces.GoldenExportOptions(
                dry_run=False, allowed_roots=(tmp_path,)
            ),
        )


def test_shared_llm_judge_resolution_and_fallbacks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verifica OpenAI, Gemini, Anthropic (con fallback LocalModel) y Ollama."""
    with pytest.raises(RuntimeError, match="MISSING_LLM_CREDENTIALS"):
        _llm_judge.resolve_deepeval_judge_model({})

    assert isinstance(
        _llm_judge.resolve_deepeval_judge_model({"OPENAI_API_KEY": "placeholder-key"}),
        OpenAIModel,
    )
    assert isinstance(
        _llm_judge.resolve_deepeval_judge_model({"GEMINI_API_KEY": "placeholder-key"}),
        (GeminiModel, LocalModel),
    )
    assert isinstance(
        _llm_judge.resolve_deepeval_judge_model(
            {"ANTHROPIC_API_KEY": "placeholder-key"}
        ),
        (AnthropicModel, LocalModel),
    )

    def _raise_deepeval_error(*_args: Any, **_kwargs: Any) -> Any:
        raise DeepEvalError("provider unavailable")

    monkeypatch.setattr(_llm_judge, "GeminiModel", _raise_deepeval_error)
    fallback_gemini = _llm_judge.resolve_deepeval_judge_model(
        {"GEMINI_API_KEY": "placeholder-key"}
    )
    assert isinstance(fallback_gemini, LocalModel)

    ollama_raw = _llm_judge.resolve_deepeval_judge_model(
        {"OLLAMA_BASE_URL": "http://127.0.0.1:11434"}
    )
    ollama_v1 = _llm_judge.resolve_deepeval_judge_model(
        {"OLLAMA_BASE_URL": "http://127.0.0.1:11434/v1/"}
    )
    assert isinstance(ollama_raw, LocalModel) and isinstance(ollama_v1, LocalModel)
    assert _llm_judge._normalize_v1_base_url("http://127.0.0.1:11434") == (
        "http://127.0.0.1:11434/v1"
    )
    assert _llm_judge._normalize_v1_base_url("http://127.0.0.1:11434/v1/") == (
        "http://127.0.0.1:11434/v1"
    )
    assert isinstance(
        _llm_judge.resolve_deepeval_judge_model(
            {"OPENAI_API_BASE": "http://127.0.0.1:8000/v1"}
        ),
        LocalModel,
    )


def test_edge_cases_null_threshold_empty_envelope_and_empty_model_env() -> None:
    assert (
        golden_from_traces.is_failed_or_degraded_trace(
            {"score": 0.5, "threshold": None}, default_threshold=0.90
        )
        is True
    )
    assert (
        golden_from_traces.is_failed_or_degraded_trace(
            {"score": 0.95, "threshold": None}, default_threshold=0.90
        )
        is False
    )
    sanitized_item = golden_from_traces._extract_trace_fields(
        {
            "input": "check domain",
            "domain": (
                "qa/sk-secret1234567890123456 & ops@corp.local"  # qa-secret-fixture-ok
            ),
        }
    )
    assert "secret1234" not in sanitized_item.domain
    assert "ops" not in sanitized_item.domain
    assert _llm_judge.resolve_deepeval_judge_model(
        {"OPENAI_API_KEY": "placeholder-key", "QA_LLM_MODEL": "   "}
    ).get_model_name() == "gpt-4.1-mini"
    assert _llm_judge.resolve_deepeval_judge_model(
        {"OPENAI_API_BASE": "http://127.0.0.1:8000/v1", "QA_LLM_MODEL": ""}
    ).get_model_name().startswith("gpt-4.1-mini")
    assert _llm_judge.is_live_llm_audit_enabled({}) is False
    assert _llm_judge.is_live_llm_audit_enabled({"RUN_LLM_AUDIT": "1"}) is True
    assert _llm_judge.is_live_llm_audit_enabled({"QA_LLM_AUDIT_LIVE": "1"}) is True


def test_load_raw_traces_empty_envelopes(tmp_path: Path) -> None:
    empty_traces = tmp_path / "empty_traces.json"
    empty_traces.write_text('{"traces": []}', encoding="utf-8")
    assert golden_from_traces.load_raw_traces(empty_traces) == []
    empty_results = tmp_path / "empty_results.json"
    empty_results.write_text('{"results": []}', encoding="utf-8")
    assert golden_from_traces.load_raw_traces(empty_results) == []
    spaced_jsonl = tmp_path / "spaced.jsonl"
    spaced_jsonl.write_text('\n  \n{"input": "ok"}\n\n', encoding="utf-8")
    assert golden_from_traces.load_raw_traces(spaced_jsonl) == [{"input": "ok"}]
    bad_jsonl = tmp_path / "bad.jsonl"
    bad_jsonl.write_text('{"input": "ok"}\n["not-a-mapping"]\n', encoding="utf-8")
    with pytest.raises(ValueError, match="objeto JSON"):
        golden_from_traces.load_raw_traces(bad_jsonl)


def test_hito38_multi_framework_trace_adapters() -> None:
    """Hito 38: Normaliza trazas LangChain, LangGraph, LlamaIndex, CrewAI y AutoGen."""
    lc_trace = {
        "passed": False,
        "messages": [
            {"role": "human", "content": "Audit billing query"},
            {
                "role": "ai",
                "content": "",
                "tool_calls": [
                    {"args": {}},
                    {
                        "id": "tc1",
                        "name": "inspect_ast_blast_radius",
                        "args": {"symbol": "pay"},
                    },
                ],
            },
            {"role": "tool", "content": "orphan-no-id"},
            {
                "role": "tool",
                "tool_call_id": "tc1",
                "content": "ok-ast",
                "status": "passed",
            },
            {"role": "ai", "content": "Checked [doc_1] safely."},
        ],
        "retrieval_context": ["[doc_1] Billing limit is 100."],
    }
    assert golden_from_traces.detect_framework_trace_format(lc_trace) == "langchain"
    lc_steps = golden_from_traces.extract_agent_trajectory_steps(lc_trace)
    assert len(lc_steps) == 1
    assert lc_steps[0]["tool"] == "inspect_ast_blast_radius"
    assert lc_steps[0]["output"] == "ok-ast"

    lg_trace = {
        "passed": False,
        "thread_id": "t-1",
        "messages": [
            {"type": "human", "content": "Run graph"},
            {
                "type": "ai",
                "content": "Graph finished",
                "tool_calls": [
                    {"id": "g1", "name": "read_file", "args": {"path": "a.py"}}
                ],
            },
            {"type": "tool", "tool_call_id": "g1", "content": "code", "is_error": True},
        ],
    }
    assert golden_from_traces.detect_framework_trace_format(lg_trace) == "langgraph"
    lg_steps = golden_from_traces.extract_agent_trajectory_steps(lg_trace)
    assert lg_steps[0]["status"] == "error"

    li_trace = {
        "passed": False,
        "query": "What is the SLA?",
        "response": "SLA is 99.9% [node_9].",
        "source_nodes": [
            {"node": {}},
            {"node": {"id_": "node_9", "text": "SLA is 99.9%."}, "score": 0.92},
        ],
    }
    assert golden_from_traces.detect_framework_trace_format(li_trace) == "llamaindex"
    li_steps = golden_from_traces.extract_agent_trajectory_steps(li_trace)
    assert li_steps[0]["tool"] == "llamaindex_retrieve"
    assert (
        golden_from_traces.extract_agent_trajectory_steps(
            {"source_nodes": [], "tool_calls": [{"name": "query_engine"}]}
        )[0]["tool"]
        == "query_engine"
    )
    assert golden_from_traces.extract_agent_trajectory_steps({"source_nodes": []}) == []
    assert golden_from_traces.extract_agent_trajectory_steps(
        {"steps": [{"tool": "read_file"}]}
    ) == [{"tool": "read_file"}]
    assert golden_from_traces._extract_context_list({"context": "single ctx"}) == (
        "single ctx",
    )
    li_fields = golden_from_traces._extract_trace_fields(li_trace)
    assert li_fields.input == "What is the SLA?"
    assert li_fields.actual_output == "SLA is 99.9% [node_9]."
    assert "[node_9] SLA is 99.9%." in li_fields.retrieval_context

    crew_trace = {
        "passed": False,
        "tasks_output": [
            {
                "agent": "security_auditor",
                "description": "Scan repo",
                "raw": "No leaks found",
            },
            {
                "agent": "verifier",
                "description": "Verify gate",
                "raw": "Gate failed",
                "tool_calls": [{"name": "certify_11x_gate", "args": {}}],
            },
        ],
    }
    assert golden_from_traces.detect_framework_trace_format(crew_trace) == "crewai"
    crew_steps = golden_from_traces.extract_agent_trajectory_steps(crew_trace)
    assert len(crew_steps) == 2
    assert crew_steps[0]["tool"] == "crewai:security_auditor"
    assert crew_steps[1]["tool"] == "certify_11x_gate"

    ag_trace = {
        "passed": False,
        "chat_history": [
            {"role": "user", "content": "Verify patch"},
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": "ag1",
                        "function": {
                            "name": "run_ephemeral_qa",
                            "arguments": '{"stage":"unit"}',
                        },
                    }
                ],
            },
            {"role": "tool", "tool_call_id": "ag1", "content": "unit passed"},
            {"role": "assistant", "content": "Patch verified."},
        ],
    }
    assert golden_from_traces.detect_framework_trace_format(ag_trace) == "autogen"
    ag_steps = golden_from_traces.extract_agent_trajectory_steps(ag_trace)
    assert ag_steps[0]["tool"] == "run_ephemeral_qa"
    assert ag_steps[0]["output"] == "unit passed"

    ds = golden_from_traces.build_deepeval_dataset(
        [lc_trace, lg_trace, li_trace, crew_trace, ag_trace]
    )
    assert len(ds.goldens) == 5


def test_b030_redaction_nan_nested_failures_context_and_promptfoo_yaml() -> None:
    """B-030: prefixed keys, quoted spaces, NaN/nested failures, context dicts, YAML."""
    rk_tok = "rk_live_" + ("X" * 20)
    gh_pat = "github_pat_" + ("Y" * 24)
    aws_sts = "ASIA" + ("Z" * 16)
    slack_tok = "xoxb-" + "1234567890-abcdef123456"  # qa-secret-fixture-ok
    raw = (
        'MY_APP_API_KEY="my secret with spaces" '  # qa-secret-fixture-ok
        "DB_PASSWORD='my pass 123' "  # qa-secret-fixture-ok
        f"{rk_tok} {gh_pat} {aws_sts} {slack_tok}"
    )
    redacted = golden_from_traces.sanitize_trace_text(raw)
    for leaked in (
        "my secret with spaces",
        "my pass 123",
        rk_tok,
        gh_pat,
        aws_sts,
        slack_tok,
    ):
        assert leaked not in redacted

    assert golden_from_traces.is_failed_or_degraded_trace({"score": float("nan")})
    assert golden_from_traces.is_failed_or_degraded_trace(
        {"score": 0.99, "threshold": float("nan")}
    )
    assert golden_from_traces.is_failed_or_degraded_trace(
        {"steps": [{"tool": "run_qa", "status": False}]}
    )
    assert golden_from_traces.is_failed_or_degraded_trace(
        {"tasks_output": [{"agent": "sec", "status": False}]}
    )
    assert golden_from_traces.is_failed_or_degraded_trace(
        {"messages": [{"role": "tool", "is_error": True}]}
    )

    ctx_camel = golden_from_traces._extract_context_list(
        {
            "retrievalContext": [
                {"page_content": "Policy A"},
                {"text": "Policy B"},
            ]
        }
    )
    assert ctx_camel == ("Policy A", "Policy B")
    ctx_docs = golden_from_traces._extract_context_list(
        {"documents": [{"content": "Doc C"}]}
    )
    assert ctx_docs == ("Doc C",)

    crew_failed = golden_from_traces.extract_agent_trajectory_steps(
        {"tasks_output": [{"agent": "sec", "status": False, "raw": "err"}]}
    )
    assert crew_failed[0]["status"] == "failed"

    secret_val = "sk-proj-" + ("S" * 20)
    canonical_sanitized = golden_from_traces.extract_agent_trajectory_steps(
        {
            "steps": [
                {
                    "tool": "run_cmd",
                    "args": {"token": secret_val, "nested": ["admin@corp.local"]},
                    "output": f"leaked {secret_val}",
                    "status": False,
                }
            ]
        }
    )
    assert canonical_sanitized[0]["status"] == "failed"
    assert secret_val not in json.dumps(canonical_sanitized)
    assert "admin@corp.local" not in json.dumps(canonical_sanitized)

    ds = golden_from_traces.build_deepeval_dataset(
        [
            {
                "input": "Check policy",
                "actual_output": "Failed",
                "retrieval_context": ["[doc_1] Alpha", "[doc_2] Beta"],
                "passed": False,
            }
        ]
    )
    parsed_yaml = yaml.safe_load(golden_from_traces.serialize_promptfoo_yaml(ds))
    assert "prompts" in parsed_yaml
    assert "providers" in parsed_yaml
    assert isinstance(parsed_yaml["tests"][0]["vars"]["context"], str)
    assert "[doc_1] Alpha" in parsed_yaml["tests"][0]["vars"]["context"]
    assert "[doc_2] Beta" in parsed_yaml["tests"][0]["vars"]["context"]
    assert golden_from_traces._normalize_step_status("failed") == "failed"
    assert golden_from_traces._sanitize_nested_value(42) == 42
    assert golden_from_traces._is_failed_nested_entry({"status": "error"}) is True
    assert golden_from_traces._parse_tool_args("{invalid-json") == "{invalid-json"
    assert (
        golden_from_traces._resolve_call_status({"is_error": True}, "passed")
        == "error"
    )
    opaque_args = golden_from_traces._parse_tool_args(
        '{"OPENAI_API_KEY": "my-opaque-secret-val", '  # qa-secret-fixture-ok
        '"nested": {"db_password": "CorrectHorseBattery"}, '  # qa-secret-fixture-ok
        '"ok": "public"}'
    )
    assert opaque_args["OPENAI_API_KEY"] == "[REDACTED_SECRET]"
    assert opaque_args["nested"]["db_password"] == "[REDACTED_SECRET]"
    assert opaque_args["ok"] == "public"
    json_str_redacted = golden_from_traces.sanitize_trace_text(
        '{"OPENAI_API_KEY": "opaque-json-val", "ok": "hi"}'  # qa-secret-fixture-ok
    )
    assert "opaque-json-val" not in json_str_redacted
    assert '"ok": "hi"}' in json_str_redacted


