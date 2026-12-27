---
name: qa-11x-curia
description: >-
  Multi-perspective advisory panel and deterministic IRV + single tie-breaker (curia-arbiter)
  decision skill (@sinfallas/mcp-qa-11x). Use whenever resolving unresolved ambiguities inside
  qa-11x-convergence-loop (Automatic Mode) or when explicitly requested by the user in Manual
  Advisory Mode.
---

# Multi-Perspective Advisory Panel & Tie-Break Engine (`qa-11x-curia`)

> **OUTPUT LANGUAGE POLICY:** Interact and write `acta.md` summaries in the **user's prompt language** (`--lang es|en` overrides). Keep `.agents/**` governance in concise English.

Modular Skill #15 convenes an odd-sized panel (`3` default, `5` high-impact) of **genuinely isolated read-only subagents** to deliberate design ambiguities and produce deterministic Instant-Runoff Voting (IRV) verdicts via `.agents/scripts/curia_tally.py`, escalating safely to human review whenever vetoes, low confidence, non-delegable boundaries, or spec `DRAFT`-Only invariants apply.

---

## 1. Strict Activation Modes (Anti-Noise Contract)

| Mode | When Activated | Output & Mutation Rule |
| :--- | :--- | :--- |
| **Automatic Loop Mode** | **ONLY** inside `qa-11x-convergence-loop` when a `DECISION_REQUIRED` ambiguity is not already settled by an `APPROVED` spec, linter/STIG rule, or reproducible PoC. | Exports `.agents/schemas/curia-decision.v1.schema.json` (`kind: "verdict"`) directly into `convergence_loop_ctl.py record-decision --decision-file`. |
| **Manual Advisory Mode** | **ONLY** when explicitly invoked by the user outside the loop (e.g., *"consult curia"*, *"use qa-11x-curia"*, *"get multiple perspectives"*). | Delivers structured verdict + `.agents/artifacts/curia/<session-id>/acta.md` and **STOPS for explicit user confirmation** before any file/code edit. |

> **Forbidden Auto-Trigger:** `qa-11x-curia` SHALL NEVER auto-trigger unrequested during ordinary interactive non-loop chats.

---

## 2. Subagent Compatibility Gate (Zero Fake Roleplay)

Before convening any panel, the parent orchestrator MUST verify that the active host runtime exposes **real isolated subagent spawning** (`invoke_subagent`, `run_workflow`, or host equivalent) and is not running inside a non-spawning nested subagent:

- Every advisor subagent MUST be strictly **read-only**: **`0` file mutations** and **`0` Docker executions** (`QA_MAX_CONCURRENT_CONTAINERS=1`, `QA-DOCKER-LOOP-01`).
- **Strict Prohibition:** If isolated subagent spawning is unavailable OR valid ballots fall below minimum quorum (`< 3`), the orchestrator SHALL **NEVER** simulate multiple personas inside one context window; `curia_tally.py` returns `status: "FALLBACK_ASK_USER"` (asking the user directly in interactive sessions, or emitting `resolver: "deferred_human"`, `status: "DEFERRED_HUMAN"` in unattended convergence loops).

---

## 3. Panel Cardinality, Blind Docket & Deterministic Workflow

Load [`references/panel-seats-and-rubric.md`](references/panel-seats-and-rubric.md) for the exact fixed prompts and JSON ballot schema, and [`references/docket-verdict-and-acta.md`](references/docket-verdict-and-acta.md) for CLI recipes and `acta.md` formatting.

1. **Choose Odd Panel Cardinality (`{3, 5}` only):**
   - **Default (`3` seats):** `spec-guardian`, `security-skeptic`, `pragmatic-maintainer`.
   - **High-Impact (`5` seats):** `HIGH` AST blast radius (`>= 15` callers), security/auth/crypto/RLS, architectural/schema trade-offs, or `Delta Spec` evaluation — adds `real-world-qa` + `1` stack-matched `domain-specialist` chosen solely from the bounded domain catalog.
2. **Prepare Blind Neutral Batch Docket (`D-01..D-k`):**
   - Batch all round ambiguities into one docket via `curia_tally.py prepare-docket` (strips `(Recommended)` bias, anonymizes options as `OPT-A`, `OPT-B`, ..., verifies `--ledger` so `LOCKED` `topic_key` re-opens fail closed with `rc=42` unless a reproducible `override_poc` is attached).
3. **Round 1 — Independent Parallel Read-Only Deliberation:**
   - Launch `3` or `5` isolated read-only advisors in parallel with zero cross-visibility between seats.
   - Each returns a strict JSON ballot (`rank_order`, `confidence` `0.0..1.0`, `evidence_refs`, `strongest_counterargument`, `rationale`, optional evidence-backed `blocking_objection`). Ballots missing `rank_order` or `evidence_refs` are excluded from quorum.
4. **Deterministic IRV Tally & Single Anonymized Tie-Breaker (`curia-arbiter`):**
   - Run `curia_tally.py tally` inside non-root ephemeral Docker (`Rule Zero`):
     - `rc=0`: terminal verdict (`DECIDED`, `ESCALATE_TO_HUMAN`, or `FALLBACK_ASK_USER`). `0` extra subagents when IRV resolves `>= 3`-option splits (e.g., `2-2-1`).
     - `rc=10` (`TIE_BREAKER_REQUIRED`): genuine post-IRV tie with zero active vetoes/escalations. Invoke **at most `1`** fresh isolated `curia-arbiter` subagent fed ONLY the **anonymized finalist briefs** (seat identities stripped), constrained to choose a tied finalist or `ESCALATE_TO_HUMAN`, and commit via `curia_tally.py record-arbiter` (`arbiter_count > 1` or out-of-set choice fails closed `rc=2`).
5. **Render Minutes & Export Loop Ledger:**
   - Run `curia_tally.py render-acta` -> `.agents/artifacts/curia/<session-id>/acta.md` (`SEC-06` redacted, gitignored).
   - In Loop Mode, run `curia_tally.py export-ledger` -> ingest directly via `convergence_loop_ctl.py record-decision --decision-file <ledger-verdict.json>`.

---

## 4. Non-Delegable Boundaries & Spec `DRAFT`-Only Invariant

`curia_tally.py` ALWAYS fails closed to `ESCALATE_TO_HUMAN` (never outvoted by majority, never routed to `curia-arbiter`) when ANY of these holds:

1. **Evidence-Backed Veto:** Any advisor submits a `blocking_objection` (`SECURITY_STIG_CVE`, `DATA_LOSS`, `REPRODUCIBLE_REGRESSION`) citing concrete `evidence_ref` + `mechanism`.
2. **Low Confidence / Escalation Votes:** `>= 2` advisors rank `ESCALATE_TO_HUMAN` first OR winning coalition mean confidence `< 0.60`.
3. **Non-Delegable Human Boundaries:** `SECURITY_CRITICAL_WAIVER`, `DESTRUCTIVE_BREAKING_CHANGE`, remote Git/registry mutations (`QA-GIT-GATE-01`), unauthorized breaking public API/CLI/schema contracts, weakening/retiring an `APPROVED` `REQ-NNN`, adding external dependencies, or changing licenses.
4. **Spec `DRAFT`-Only Invariant (Mandatory):** `qa-11x-curia` **NEVER** self-promotes `DRAFT -> APPROVED`. Every new feature spec, `BACKFILL_AS_BUILT` spec, `PHASE0_RATIFICATION`, and `DELTA_SPEC` proposal remains strictly `Status: DRAFT` / `DEFERRED_HUMAN` pending explicit human approval at closure.

---

## 5. Rationalization Prevention

| Excuse | Reality |
| :--- | :--- |
| "This IDE has no subagents, I'll roleplay 3 experts in one turn" | Strictly forbidden (`REQ-002`); return `FALLBACK_ASK_USER` / `DEFERRED_HUMAN`. |
| "Majority voted 4-1 so we can override the security veto" | Evidence-backed vetoes fail closed to `ESCALATE_TO_HUMAN`; majority never overrides them. |
| "The panel agreed on the new spec, let's mark it `APPROVED`" | Spec `DRAFT`-Only invariant (`REQ-005`) forbids self-promotion; keep `Status: DRAFT` for human approval. |
| "Let's run 2 rounds of debate or a second arbiter to break deadlock" | Strictly capped at `Round 1 + at most 1 curia-arbiter`; unresolved ties escalate to human. |
| "Let's spawn `docker run` inside each advisor to test options" | Advisors are read-only (`0` writes, `0` Docker); honor `QA_MAX_CONCURRENT_CONTAINERS=1`. |

> **Sibling 11X Ecosystem Docs:** Consult `https://docs-11x.tecnoconsultores.net/llms.txt` (`<= 4 KB` index) before authoring cross-repo recommendations.
