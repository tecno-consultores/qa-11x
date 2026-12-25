# Reference: Feature Spec Template, EARS Syntax & Conformance Matrix (`qa-11x-spec-driven`)

> **ON-DEMAND PROGRESSIVE DISCLOSURE MODULE (`0` prompt overhead until loaded)**
> Canonical Markdown contract parsed deterministically by `.agents/scripts/verify_spec_conformance.py` and `mcp-server/src/tools/certifySpecConformance.ts`.

---

## 1. Canonical Feature Spec Template (`<specsDir>/<slug>.spec.md`)

```markdown
# Feature Spec: <Concise Feature Title>

- **Spec-ID:** SPEC-<UPPER-SLUG>
- **Status:** DRAFT
- **Origin:** FORWARD
- **Scope:** `src/<module>/`, `src/api/<router>.py`
- **Updated:** YYYY-MM-DD

## 1. Requirements (EARS)

- **REQ-001** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL persist all monetary amounts as `Decimal` in UTC without float coercion.
- **REQ-002** `[MUST]` (`Event-driven`): WHEN a client sends `POST /api/v1/orders` with a valid payload and `Idempotency-Key`, THE SYSTEM SHALL create the order in `<= 250ms` (p95) and return HTTP `201`.
- **REQ-003** `[MUST]` (`State-driven`): WHILE an order is in `PENDING` state, THE SYSTEM SHALL allow cancellation and emit an immutable audit record.
- **REQ-004** `[SHOULD]` (`Optional`): WHERE tenant feature `bulk_export` is enabled, THE SYSTEM SHALL expose CSV export capped at `10000` rows.
- **REQ-005** `[MUST]` (`Unwanted`): IF `Idempotency-Key` is reused with a different payload hash THEN THE SYSTEM SHALL reject the request with HTTP `409 Conflict` without mutating state.

## 2. Out of Scope (Anti-YAGNI)

- Multi-currency FX conversion (deferred to a separate spec).
- Scheduled background reconciliation retries.

## 3. Contracts & Behavioral Invariants

- **Inputs / Outputs:** Request/response DTO fields, status codes, and persistence side effects.
- **Security & Isolation:** Required RBAC roles, tenant RLS boundary, and secret/PII handling.

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-002 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-003 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-004 | SHOULD | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-005 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
```

---

## 2. Allowed Field Values & Mechanical Validation Rules

| Field | Allowed Values | Enforcement Rule |
| :--- | :--- | :--- |
| `Status` | `DRAFT` \| `APPROVED` \| `SUPERSEDED` | `DRAFT` blocks certification whenever production code is modified or linked via `spec_path` with code changes; pure `DOCS_ONLY` `DRAFT` commits pass with `DRAFT_PENDING_HUMAN_REVIEW` warning. |
| `Origin` | `FORWARD` \| `BACKFILL_AS_BUILT` | `BACKFILL_AS_BUILT` specs MUST start as `DRAFT` and require human review before promotion to `APPROVED`. |
| `Scope` | Comma-separated workspace-relative paths/dirs | Used by `audit_test_pyramid_gaps` (`spec_coverage`) to map covered modules vs. unspecced modules. |
| `Priority` | `MUST` \| `SHOULD` | Every `MUST` row MUST be `PASS` (or `DEVIATION` with `DELTA-APPROVED` note) before certification. |
| `Status` (row) | `PENDING` \| `PASS` \| `PARTIAL` \| `MISSING` \| `DEVIATION` \| `RETIRED` | `RETIRED` IDs are permanently retired and may never be reused. `PASS` requires real `file:L<line>` pointers on disk + literal `REQ-NNN` token inside the cited test file. |

---

## 3. Test Traceability Tagging Examples (Polyglot — All 16 Stacks)

Any literal occurrence of `REQ-NNN` inside the cited test file satisfies mechanical traceability:

- **Python / Pytest:** `def test_req_005_rejects_idempotency_conflict():  # REQ-005`
- **TypeScript / Vitest / Playwright:** `it('REQ-002: creates order within latency budget', () => { ... })`
- **Karate BDD (`.feature`):** `@REQ-002` tag above `Scenario:`
- **Go / Rust / Java / C# / PHP / Dart / BATS / HCL IaC:** `// REQ-002` or `# REQ-002` comment or test method description containing `REQ-002`.

---

## 4. Brownfield `Delta Specs` Protocol

When updating an `APPROVED` feature spec mid-evolution:
1. Propose explicit `ADDED`, `MODIFIED`, and `REMOVED` items in chat and get user approval.
2. Never reuse a `REMOVED` ID — set its row status to `RETIRED` and assign a new `REQ-NNN` for replacement behavior.
3. Fold accepted deltas into Sections `1..4` in the same local commit and remove any temporary `DELTA_PENDING` markers before calling `certify_11x_gate`.
