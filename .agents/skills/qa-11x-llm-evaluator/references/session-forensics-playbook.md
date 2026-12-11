# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

# Forensic Session Diagnosis & Redacted Bundle Playbook (`qa-11x-llm-evaluator`)

Use whenever an AI coding session under QA-11X misbehaves—skipped skills, Rule Zero host bypasses, repeated reads, runaway token spend, or unverified completion claims—or when preparing a redacted evidence bundle for `propose_skill_evolution_pr` / GitHub issues.

---

## 1. Core Invariant: Evidence Only (`path:line`)

- Every forensic finding MUST cite an exact `path:line` from the session transcript on disk.
- Discard any speculative finding lacking a verifiable `path:line` citation.
- Never generate or export a transcript bundle without explicit user consent on the redaction tier.

---

## 2. 5-Step Forensic Workflow

1. **Concrete Problem Intake:** Pin down the session ID/path, expected behavior, observed symptom, and primary metric (Rule Zero compliance, skill triggering, token/turn budget, or plan adherence).
2. **Read-Only Session Discovery:** Run `npx -y @sinfallas/mcp-qa-11x@latest diagnose-session --discover --json` (inside ephemeral Docker or read-only CLI) to locate local Antigravity (`transcript.jsonl`), Claude Code (`.claude/projects/*/*.jsonl`), or Codex (`.codex/sessions/*/*.jsonl`) logs without exposing raw bodies.
3. **Deterministic 5-Dimension Audit:**
   ```bash
   npx -y @sinfallas/mcp-qa-11x@latest diagnose-session \
     --transcript <path> --json
   ```
   Audits: (1) `skill_timeline`, (2) `rule_zero_violations`, (3) `repeated_work`, (4) `token_and_turn_stats`, and (5) `plan_and_evidence_gaps`.
4. **Optional Parallel Subagent Deep-Dive (`0` Docker):** For long transcripts, dispatch read-only `research` subagents on non-overlapping turn ranges; discard any returned item without `path:line`.
5. **Consent-Gated Redacted Bundle Export (`0600`):** Ask the operator to choose the redaction tier:
   - `skeleton` *(default)*: event types, tool names, timestamps, exit codes (`0` payload bodies).
   - `evidence`: sanitized bodies only for cited finding lines.
   - `full`: full transcript passed through `redactPiiAndSecrets`, `sanitizeDiagnosticText`, and `<LOCAL_HOME>` path masking.
   Export via `--redact <tier> --export-dir <safe-dir>` (writes `report.md`, `case.json`, `transcript.redacted.jsonl` at mode `0600`) and optionally link summarized gaps to `propose_skill_evolution_pr`.
