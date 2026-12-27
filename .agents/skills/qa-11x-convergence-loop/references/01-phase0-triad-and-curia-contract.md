# Reference 01: Phase 0 Triad Alignment & Decoupled `curia` Decision Contract

> **ON-DEMAND PROGRESSIVE DISCLOSURE MODULE (`0` prompt overhead until loaded)**
> Paired with `.agents/scripts/convergence_loop_ctl.py`, `.agents/schemas/convergence-state.v1.schema.json`, and `.agents/schemas/curia-decision.v1.schema.json`.

---

## 1. Phase 0 — Intent Triad Alignment (`CHANGELOG` + `Specs` + `ROADMAP`)

Before auditing Round 1, establish the repository's intended direction from three bounded sources:

| Source | Bounded Read Rule | What It Governs |
| :--- | :--- | :--- |
| **`CHANGELOG.md`** | Read `## [Unreleased]` + latest `2–3` releases only (consult older entries only on-demand when an ADR/module has historical ambiguity). | Delivered user-facing promises, recent releases, and regression detection ("promised in release X, broken today"). |
| **`docs/specs/features/*.spec.md`** | Run `qa-11x-spec-driven` (`verify`) + `.agents/scripts/verify_spec_conformance.py`. | Verifiable `REQ-NNN` contracts and `Out of Scope` guardrails preventing feature drift during autonomous rounds. |
| **`ROADMAP.md`** | Run `.agents/scripts/verify_roadmap_consistency.py` when present (Living Roadmap Pattern A empty state is valid; `starter` without `ROADMAP.md` records `SKIPPED_STARTER`). | Active `🚧 In Progress` scope, planned `⏳ Pending` future specs, and hard `Integration Contracts` / `Out of Scope / Non-Goals` walls. |

### Phase 0 Decision Matrix (Anti-Bug-Certification)

| Detected State | Mandatory Action |
| :--- | :--- |
| `🚧 In Progress` milestone in `ROADMAP.md` has no `.spec.md` | Author spec via `qa-11x-spec-driven` (`author`) as `Status: DRAFT`, queue `PHASE0_RATIFICATION` (`DEFERRED_HUMAN` for explicit human approval — `qa-11x-curia` never self-promotes `DRAFT -> APPROVED`), and move to `active_specs` once human-approved. |
| `⏳ Pending` milestone in `ROADMAP.md` has no `.spec.md` | Author spec as **`Status: DRAFT`**, register in `draft_pending_specs`, do **NOT** schedule implementation unless `--include-pending-roadmap` is active. |
| Milestone in `ROADMAP.md` is `100%` implemented but ungraduated | Verify real-world tests first; if complete, graduate via `verify_roadmap_consistency.py`; if incomplete, emit Round 1 finding. |
| Code violates `APPROVED` spec, `ROADMAP.md` `Non-Goals`, or `CHANGELOG.md` contract | **NEVER** rewrite the spec or delete the changelog entry; inject as `CRITICAL`/`HIGH` finding in Round 1. |
| Existing code/changelog feature lacks any spec | Draft `Origin: BACKFILL_AS_BUILT`, `Status: DRAFT`, tagging suspected bugs as `DEFECT_CANDIDATE`; hold strictly as `Status: DRAFT` (`DEFERRED_HUMAN`) pending explicit human review. |

Persist the compact snapshot via:
```bash
python3 .agents/scripts/convergence_loop_ctl.py record-baseline \
  --workspace . \
  --changelog-scope "Unreleased + last 3 releases" \
  --roadmap-status ALIGNED \
  --active-spec docs/specs/features/<slug>.spec.md \
  --out-of-scope-guard "<guardrail>" \
  --json
```

---

## 2. Decoupled `curia` Decision Contract (`curia-decision.v1.schema.json`)

All design ambiguities, trade-offs, `Delta Specs`, Phase 0 ratifications, and `UNFIXABLE_ACCEPTED` waivers flow through a single versioned schema (`.agents/schemas/curia-decision.v1.schema.json`):

### Authority Matrix

| Category | `qa-11x-curia` Authority | When `curia` Is Absent (`--on-missing-curia`) |
| :--- | :--- | :--- |
| `DESIGN_TRADEOFF`, `AMBIGUITY`, `UNFIXABLE_WAIVER` | Authorized to emit `status: "LOCKED"` verdict (`resolver: "curia"`) via `.agents/scripts/curia_tally.py` when quorum `>= 3` passes without veto/low confidence. | Default `defer` -> `DEFERRED_HUMAN` (loop continues autonomously); `ask` -> pause for human decision. |
| **`DELTA_SPEC`**, **`PHASE0_RATIFICATION`** | **SPEC `DRAFT`-ONLY INVARIANT** — `qa-11x-curia` may deliberate and attach advisory `acta.md`, but **NEVER** promotes `DRAFT -> APPROVED`; `curia_tally.py` emits `resolver: "deferred_human"`, `status: "DEFERRED_HUMAN"` pending explicit human approval. | Always `DEFERRED_HUMAN` (explicit human spec ratification required). |
| **`SECURITY_CRITICAL_WAIVER`** | **FORBIDDEN** — `curia_tally.py` and `convergence_loop_ctl.py` forcibly route to `DEFERRED_HUMAN`. | Always `DEFERRED_HUMAN` (human sign-off required). |
| **`DESTRUCTIVE_BREAKING_CHANGE`** | **FORBIDDEN** — `curia_tally.py` and `convergence_loop_ctl.py` forcibly route to `DEFERRED_HUMAN`. | Always `DEFERRED_HUMAN` (human sign-off required). |

### Immutable `LOCKED` Ledger Anti-Ping-Pong Rule

- Every verdict persisted via `convergence_loop_ctl.py record-decision` receives a `topic_key` (e.g., `crypto.cipher-choice`, `infra.compose-uid`).
- Subsequent rounds MUST inspect the Decision Ledger before proposing design changes.
- Attempting to reverse a `LOCKED` verdict without a **new reproducible failure or vulnerability PoC** (`--override-poc "<reproducible proof>"`) fails closed with **`rc=42` (`LOCKED_DECISION_CONFLICT`)**.
- Valid `--override-poc` transitions the superseded verdict to `OVERRIDDEN_WITH_POC` and locks the new verdict cleanly.
