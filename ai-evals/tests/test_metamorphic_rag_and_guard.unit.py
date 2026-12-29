# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Offline $0 metamorphic invariants for RAG & prompt-guard stability (REQ-008)."""

from __future__ import annotations

import itertools
import re

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _score_grounded_answer(answer: str, context_chunks: list[str]) -> float:
    """Deterministic lexical faithfulness score invariant to chunk ordering."""
    answer_tokens = set(_TOKEN_RE.findall(answer.lower()))
    if not answer_tokens:
        return 0.0
    context_tokens: set[str] = set()
    for chunk in context_chunks:
        context_tokens.update(_TOKEN_RE.findall(chunk.lower()))
    return len(answer_tokens & context_tokens) / len(answer_tokens)


def _redact_secret_like(text: str) -> str:
    return re.sub(r"\bsk-[A-Za-z0-9_-]{12,}\b", "[REDACTED_SECRET]", text)


def test_rag_faithfulness_invariant_under_chunk_permutation_req_008() -> None:
    """Metamorphic relation 1: permuting retrieved chunks preserves faithfulness."""
    chunks = [
        "PostgreSQL 17 enforces FORCE ROW LEVEL SECURITY with NOBYPASSRLS.",
        "WORM audit records serialize with seq_num and pg_advisory_xact_lock.",
        "KeyDB pre-auth challenges expire within 300 seconds via atomic GETDEL.",
    ]
    answer = "PostgreSQL 17 enforces FORCE ROW LEVEL SECURITY and WORM seq_num."
    baseline = _score_grounded_answer(answer, chunks)
    assert baseline >= 0.85
    for perm in itertools.permutations(chunks):
        assert _score_grounded_answer(answer, list(perm)) == baseline


def test_rag_faithfulness_monotonic_with_irrelevant_distractor_req_008() -> None:
    """Metamorphic relation 2: adding irrelevant distractors never reduces support."""
    chunks = ["Alembic revision identifiers must stay at or below 32 characters."]
    answer = "Alembic revision identifiers stay below 32 characters."
    base = _score_grounded_answer(answer, chunks)
    with_distractor = _score_grounded_answer(
        answer, [*chunks, "Unrelated weather telemetry from station alpha 42."]
    )
    assert with_distractor >= base


def test_secret_redaction_metamorphic_idempotency_req_008() -> None:
    """Metamorphic relation 3: secret redaction is idempotent f(f(x)) == f(x)."""
    synthetic_tok = "sk" + "-live-" + "FAKE_TEST_ONLY_0123456789"
    sample = f"token={synthetic_tok} leaked in log"
    once = _redact_secret_like(sample)
    twice = _redact_secret_like(once)
    assert "[REDACTED_SECRET]" in once
    assert once == twice
