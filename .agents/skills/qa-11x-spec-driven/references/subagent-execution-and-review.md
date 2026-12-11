# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

# Subagent Execution, Scoped Re-Review & Code Review Reception (`qa-11x-spec-driven`)

On-demand execution playbook for multi-task `FULL_11X` plans backed by an approved `REQ-NNN` spec.

---

## 1. Curated Subagent Dispatch (Zero History Dumping)

When dispatching an implementer or reviewer subagent, supply **only** these 5 items:

1. Exact `REQ-NNN` requirements and `Out of Scope` lines relevant to the task.
2. Exact target files and caller boundaries from `inspect_ast_blast_radius`.
3. Concrete verification criteria (tests, types, coverage, complexity `CC <= 5`).
4. Hard constraint: **`0` concurrent `docker run` invocations** (`QA_MAX_CONCURRENT_CONTAINERS=1`); only the coordinator runs Docker QA unless delegated sequentially via `run_ephemeral_qa`.
5. Output format: `<= 20` lines summarizing modified `file:line` paths, rulings, and unresolved blockers.

---

## 2. Two-Stage Review & Scoped Re-Review (Anti-Loop)

Review every completed task in two clean-context read-only stages (`0` Docker calls):

- **Stage A — Spec Compliance:** verify every `REQ-NNN` clause literally against `git diff` and flag omissions (`MISSING`/`PARTIAL`) or unrequested YAGNI scope (`DEVIATION`).
- **Stage B — Code Quality & Security:** check `CC <= 5`, `SonarJS <= 15`, DISA STIG/ASVS 5.0 controls, and test co-evolution (`QA-TEST-SYNC-01`).

### Convergent Fix-Loop Rules

1. **Resume the original implementer:** when Stage A or B reports `Critical` or `Important` findings, re-engage the **same implementer subagent** (it retains task context) instead of spawning an unframed fix subagent.
2. **Scope every re-review strictly to open findings:** re-reviewers verify **only** whether the previously listed findings are fixed and introduced zero direct regressions—never run unbounded fresh full-diff reviews every round.
3. **Hard round cap (`<= 2` re-review rounds):** if findings remain unresolved after `2` scoped re-review rounds, **STOP** the loop and escalate an architectural diagnosis packet to the coordinator or human operator (mirroring `BREAKER-42`).

---

## 3. Autonomous Execution Policies

### "Rulings, Not Stalls"
During an approved `FULL_11X` plan, do not pause between tasks for routine permission prompts. Resolve minor ambiguities against the approved `REQ-NNN` spec as binding authority and log each decision in `.agents/ACTIVE_TASK.md`:

```text
Ruling: <what was decided> — <why against REQ-NNN> — <rework cost if reverted>
```

**Stop and ask the human ONLY for these 4 triggers:**
1. An irreversible or destructive operation (data/file deletion outside L1 caches).
2. A security-sensitive change (auth, RLS, secrets, permissions, `--reset-state`).
3. An external side effect (`git push`, merge to shared branch, tag/package publish — `QA-GIT-GATE-01`).
4. A broken or self-contradictory spec where every path forward is guesswork.

### "Cheapen Mechanics, Never Judgment"
- Delegate mechanical, bounded, cheaply verifiable tasks (file discovery, syntax sweeps, boilerplate extraction) to fast/light models (`flash`).
- Keep **judgment calls** on the primary model or human: `BLOCKED`/`NEEDS_CONTEXT` triage, severity classification (`Critical` vs `Minor`), false-positive adjudication, and spec-conflict resolution.

---

## 4. Technical Reception of Code Review Feedback

Apply this 6-step protocol before modifying code from human or external reviewers:

1. **READ** the entire review batch without performative agreement (skip *"Great point!"* / *"You're absolutely right!"*).
2. **UNDERSTAND** each item and check whether any item in a multi-item batch is ambiguous.
3. **STOP ON AMBIGUITY:** if items `4–5` of a `1–5` batch are unclear, **ask for clarification before implementing `1–3`**, because related items frequently alter shared contracts.
4. **VERIFY** external suggestions against live code, `inspect_ast_blast_radius`, active `REQ-NNN` specs, and STIG/RLS invariants.
5. **RESPOND** with concise technical acknowledgment or evidence-backed pushback (`file:line`) when a suggestion breaks an invariant or introduces YAGNI.
6. **IMPLEMENT** verified items sequentially, running fresh Docker verification (`Rule Zero`) before claiming completion.
