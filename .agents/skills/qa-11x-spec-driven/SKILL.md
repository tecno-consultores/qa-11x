---
name: qa-11x-spec-driven
description: >-
  Spec-Driven Development (SDD/EARS) lifecycle skill (@sinfallas/mcp-qa-11x). Use whenever turning chat
  feature requests into approved REQ-NNN specifications (author), auditing implemented code and tests
  against active specs for requirement drift or YAGNI over-implementation (verify), or drafting
  Just-In-Time as-built DRAFT specs for legacy unspecced modules pending human review (backfill).
---

# Spec-Driven Lifecycle & Conformance Skill (`qa-11x-spec-driven`)

> **OUTPUT LANGUAGE POLICY:** Interact in the **user's prompt language** (unless `AGENTS.md` fixes it). Write consumer feature specs (`<specsDir>/<slug>.spec.md`) in **one single language matching the repository/user prompt** (do NOT duplicate `.es.md` mirrors in single-language consumer repos). Keep `.agents/**` governance in concise English.

This modular skill eliminates **silent requirement drift** across any AI coding agent or IDE by enforcing a 3-mode Spec-Driven Development workflow anchored deterministically in `session_flight_recorder` (`spec_path`) and verified mechanically by `.agents/scripts/verify_spec_conformance.py` and `certify_11x_gate`.

---

## 1. Proportional Triage & Canonical Path

- **Default Location:** `docs/specs/features/<slug>.spec.md` (overrideable via `"specsDir"` in `.qa-11x.json`; cleanly isolated from historical ADRs such as `docs/specs/01..18_*.md`).
- **3-Path Proportionality:**
  - **`DOCS_ONLY`:** No feature spec required.
  - **`MICRO_CHANGE` (`<= 3` files, `0` new routes/models/business-rule changes):** Inline 3-line acceptance criteria only (no `.spec.md` file required).
  - **`FULL_11X` (`> 3` files, new API/UI/ORM, security, or behavioral business rules):** Author and obtain explicit human approval on `<specsDir>/<slug>.spec.md` **before writing production code**, and register `spec_path` in `session_flight_recorder`.
  - When a `FULL_11X` code change omits `spec_path`, `verify_spec_conformance.py` and `certify_11x_gate` emit warning `SPEC-MISSING-01` (or hard-block when `.qa-11x.json` sets `"requireFeatureSpecs": true`).

---

## 2. Mode 1 — `author` (Chat Request -> Forward Feature Spec)

Use whenever the user requests a new feature, endpoint, workflow, or non-trivial behavioral change in chat.

1. **Disambiguate Once Before Drafting:** Inspect affected files via `inspect_ast_blast_radius` (`40–80L` reads). If requirements have material ambiguity (data shape, error handling, edge rules, permissions), ask **one** concise round of closed multiple-choice questions with a recommended option.
2. **Draft `<specsDir>/<slug>.spec.md` Using [`references/spec-template-and-matrix.md`](references/spec-template-and-matrix.md):**
   - Set metadata headers: `Spec-ID`, `Status: DRAFT`, `Origin: FORWARD`, `Scope` (target directories/files), `Updated`.
   - Express every requirement with a unique immutable `REQ-NNN` ID and `[MUST]` / `[SHOULD]` priority in **EARS syntax** (`Ubiquitous`, `Event-driven`, `State-driven`, `Optional`, and **mandatory `Unwanted: IF ... THEN`** for every mutation, validation, or external I/O boundary).
   - Replace unmeasurable adverbs/predicates (*fast*, *scalable*, *efficient*, *be secure*, *rápido*, *escalable*, *eficiente*, *ser seguro*) with concrete numeric thresholds or verifiable security controls (`p95 <= 250ms`, `<= 12 KB`, `timeout >= 180s`, `HttpOnly + SameSite=Strict`).
   - Declare an explicit **`## 2. Out of Scope (Anti-YAGNI)`** section naming excluded behaviors.
   - Pre-populate **`## 4. Conformance Matrix`** with every `REQ-NNN` initially set to `PENDING`.
3. **Mandatory Human Approval Gate (`DRAFT -> APPROVED`):**
   - Present a compact summary of the `REQ-NNN` list and `Out of Scope` items to the user.
   - **STOP before writing production code** until the user explicitly confirms the spec (or requests edits).
   - Once approved, flip `Status: DRAFT` to `Status: APPROVED` and anchor the task in Flight Recorder:
     ```json
     {
       "action": "save",
       "task_id": "<TASK-ID>",
       "active_step": "IMPLEMENT",
       "spec_path": "docs/specs/features/<slug>.spec.md",
       "intent_140chars": "<concise intent <= 140 chars>"
     }
     ```
4. **Brownfield Changes (`Delta Specs`):** When modifying an already `APPROVED` feature spec, add temporary `ADDED`, `MODIFIED`, and `REMOVED` delta blocks, obtain approval, permanently retire removed `REQ-NNN` IDs (`RETIRED`, never reused), and fold accepted deltas cleanly into the baseline before closing (leaving zero `DELTA_PENDING` markers).

---

## 3. Mode 2 — `verify` (Spec <-> Code & Tests Conformance Audit)

Use **before** running `certify_11x_gate` / `certify_task_completion.sh` on any task with an active `spec_path` (or on demand to audit an existing `APPROVED` spec against its codebase).

1. **Clean-Context Anti-Bias Check (`0` Docker):**
   - When the host IDE supports read-only subagents, delegate Stage A (`Spec Compliance`) to a fresh read-only subagent (`research`, strictly **`0` `docker run` calls**). For multi-task subagent execution, scoped re-review (`<= 2` rounds), *"Rulings, not stalls"*, and external Code Review reception, load [`references/subagent-execution-and-review.md`](references/subagent-execution-and-review.md).
   - On single-agent IDEs without subagents, execute a dedicated post-implementation read-only pass comparing each `REQ-NNN` literally against `git diff` and the cited target files.
2. **Bidirectional Drift Detection:**
   - **Under-implementation (Omissions):** Flag missing `REQ-NNN` clauses, omitted `IF...THEN` error paths, relaxed validations, or altered defaults (`MISSING` / `PARTIAL`).
   - **Over-implementation (Silent Drift / YAGNI):** Flag undocumented endpoints, extra fields, altered status codes, or unrequested behaviors outside `Scope` (`DEVIATION`). Either revert the drift or ask the user to approve a `Delta Spec` (`DELTA-APPROVED`).
3. **Populate Verifiable Evidence in the Conformance Matrix:**
   - Every `REQ-NNN` row marked `PASS` MUST cite:
     - **Implementation:** real workspace-relative `path/to/file.ext:L<line>` within actual file bounds.
     - **Verification Test:** real workspace-relative `path/to/test.ext:L<line>` whose file **literally contains the token `REQ-NNN`** (in a test name, comment, or BDD tag `@REQ-NNN`).
4. **Deterministic Gate Execution (Rule Zero):**
   - Run `.agents/scripts/verify_spec_conformance.py` inside ephemeral Docker (automatically executed by Gate 9 of `certify_task_completion.sh` and `certify_11x_gate`).
   - Zero `MUST` requirements may remain `PENDING`, `MISSING`, `PARTIAL`, or unapproved `DEVIATION`.

---

## 4. Mode 3 — `backfill` (Just-In-Time As-Built Drafting for Legacy Modules)

Use **only Just-In-Time** when modifying an unspecced legacy module or when `audit_test_pyramid_gaps` reports modules in `spec_coverage.unspecced_modules`.

1. **Strict Anti-Hallucination & Anti-Bug-Certification Guardrails:**
   - **NEVER** run repo-wide big-bang spec generation unless the user explicitly asks for it.
   - **NEVER** auto-approve a backfill spec (`Status: APPROVED` is **STRICTLY FORBIDDEN** during `backfill`).
   - Always set **`Origin: BACKFILL_AS_BUILT`** and **`Status: DRAFT`**.
2. **Bounded AST-First Extraction:**
   - Query `inspect_ast_blast_radius` / `graphify-out/GRAPH_REPORT.md` (or reuse existing `analyze_ecosystem_specs` artifacts if present) and read only targeted `40–80L` windows of routes, services, schemas, and tests.
   - Tag any inferred business rule not explicit in code with `[INFERRED]` (strict cap **`<= 20%`** of requirements).
3. **Human Ratification Boundary:**
   - Inform the user explicitly that a `BACKFILL_AS_BUILT` draft reflects **current code behavior (including any latent defects)** and must be reviewed and manually promoted to `Status: APPROVED` before certifying code changes against it.
   - Pure `DOCS_ONLY` commits saving a `DRAFT` spec for pull-request review emit `DRAFT_PENDING_HUMAN_REVIEW` without blocking; attempting to certify production code against a `DRAFT` spec **always blocks**.

---

## 5. Non-Negotiable Quality Checklist

- [ ] Path confined inside `<specsDir>/` (no `..`, no symlinks, `SEC-PATH-01`).
- [ ] Every `REQ-NNN` ID is unique, uses EARS syntax (`SHALL`/`DEBE`/`IF...THEN`), and has zero unmeasurable adverbs without numeric bounds.
- [ ] `Status: APPROVED` obtained from human before coding (`FORWARD`) or before certifying code (`BACKFILL_AS_BUILT`).
- [ ] Every `PASS` row cites an existing `Implementation` `file:line` and an existing `Verification Test` `file:line` containing the literal `REQ-NNN` identifier.
- [ ] Zero unresolved `DELTA_PENDING` markers prior to `certify_11x_gate` and local commit (`QA-GIT-GATE-01`).

---

## 6. Rationalization Prevention (SDD Discipline)

| Excuse | Reality |
| :--- | :--- |
| "I already know what SDD means, let's code directly" | Knowing the concept != following the contract; author & get approval on `REQ-NNN` first. |
| "This `FULL_11X` feature is clear enough without `Out of Scope`" | Omitted boundaries invite silent YAGNI drift; always declare `Out of Scope`. |
| "Backfill spec matches current code so I can mark `APPROVED`" | As-built code can contain bugs; `BACKFILL_AS_BUILT` stays `DRAFT` until human review. |
| "Tests pass, so every matrix row is `PASS`" | Each `PASS` row requires real `file:line` pointers and a literal `REQ-NNN` token in tests. |

> **Sibling 11X Ecosystem Docs:** When authoring or verifying specs against sibling Tecno Consultores projects (`QA-11X`, `Ops-11X`, `mygit`, frozen `QA↔Ops` contracts), consult `https://docs-11x.tecnoconsultores.net/llms.txt` (`<= 4 KB` index; portal `https://docs-11x.tecnoconsultores.net/`, ES `/es/`) first.
