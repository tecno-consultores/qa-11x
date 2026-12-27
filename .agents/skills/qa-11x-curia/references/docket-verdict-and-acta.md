# Reference 02: Blind Docket, Deterministic Tally CLI, `acta.md` & Loop Handoff

> **ON-DEMAND PROGRESSIVE DISCLOSURE MODULE (`0` prompt overhead until loaded)**
> Paired with `.agents/scripts/curia_tally.py`, `.agents/schemas/curia-verdict.v1.schema.json`, and `.agents/schemas/curia-decision.v1.schema.json`.

---

## 1. Ephemeral Paths & Security Hygiene

- **Session State (`0600`, gitignored):** `.agents/.cache/curia/<session-id>/{docket,ballots,verdict,ledger-verdict}.json`
- **Human-Readable Minutes (gitignored, `SEC-06` redacted):** `.agents/artifacts/curia/<session-id>/acta.md`
- **Path Safety (`SEC-PATH-01`):** Every `--workspace`, `--input`, `--ballots`, `--arbiter-ballot`, `--ledger`, and `--output` path MUST remain inside the workspace with zero symlinks or `..` traversal (`rc=2` on violation).
- **Duplicate JSON Keys:** Rejected fail-closed (`rc=2`) across all JSON inputs.

---

## 2. Deterministic CLI Workflow (Rule Zero — Ephemeral Docker)

Run all `curia_tally.py` commands inside non-root ephemeral Docker (`sinfallas/base-python-uv:3.15`, `--rm --restart=no --network none --cap-drop=ALL`):

```bash
# 1. Prepare blind neutral docket (accepts DecisionRequest or batch D-01..D-k)
python3 .agents/scripts/curia_tally.py prepare-docket \
  --workspace /app \
  --session-id curia-r1-01 \
  --mode loop \
  --panel-size 3 \
  --ledger .agents/.cache/convergence_state.json \
  --input .agents/.cache/curia/request.json

# 2. Tally Round 1 parallel read-only advisor ballots (deterministic IRV)
python3 .agents/scripts/curia_tally.py tally \
  --workspace /app \
  --session-id curia-r1-01 \
  --ledger .agents/.cache/convergence_state.json \
  --ballots .agents/.cache/curia/curia-r1-01/raw-ballots.json

# 3. ONLY if tally exited 10 (TIE_BREAKER_REQUIRED): invoke 1 isolated curia-arbiter
#    using verdict.anonymized_briefs, then record arbiter ballot (max 1 per dilemma)
python3 .agents/scripts/curia_tally.py record-arbiter \
  --workspace /app \
  --session-id curia-r1-01 \
  --arbiter-ballot .agents/.cache/curia/curia-r1-01/arbiter-ballot.json

# 4. Render SEC-06-redacted Markdown minutes
python3 .agents/scripts/curia_tally.py render-acta \
  --workspace /app \
  --session-id curia-r1-01

# 5. Export frozen curia-decision.v1.schema.json (kind="verdict") and ingest into loop
python3 .agents/scripts/curia_tally.py export-ledger \
  --workspace /app \
  --session-id curia-r1-01

python3 .agents/scripts/convergence_loop_ctl.py record-decision \
  --workspace /app \
  --decision-file .agents/.cache/curia/curia-r1-01/ledger-verdict.json
```

---

## 3. Deterministic Exit Codes

| Exit Code | Meaning | Required Orchestrator Action |
| :---: | :--- | :--- |
| **`0`** | Terminal verdict (`DECIDED`, `ESCALATE_TO_HUMAN`, `FALLBACK_ASK_USER`) or utility command OK. | Proceed to `render-acta` and (in Loop Mode) `export-ledger` -> `convergence_loop_ctl.py record-decision --decision-file`. In Manual Mode, present `acta.md` and wait for user confirmation. |
| **`10`** | `TIE_BREAKER_REQUIRED` (genuine post-IRV tie, zero vetoes/escalations). | Invoke **at most `1`** isolated read-only `curia-arbiter` with `verdict.anonymized_briefs` only (never pass seat identities), then run `record-arbiter`. |
| **`2`** | CLI/schema validation failure, duplicate JSON keys, symlink/traversal (`SEC-PATH-01`), even `panel_size`, out-of-set `Arbiter` choice, or `arbiter_count > 1`. | Fix invalid input or abort safely; never bypass validation. |
| **`42`** | `LOCKED_DECISION_CONFLICT` — docket attempted to reopen a `LOCKED` `topic_key` without a reproducible `override_poc`. | Honor the existing `LOCKED` Decision Ledger entry or supply a verified reproducible failure/vulnerability `override_poc`. |
