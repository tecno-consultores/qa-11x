# Reference 02: 8 Forensic Audit Axes & Real-World Behavioral Proof Matrix

> **ON-DEMAND PROGRESSIVE DISCLOSURE MODULE (`0` prompt overhead until loaded)**
> Eliminates false confidence from `>= 95%` mocked coverage by requiring real-world observable verification per functional element.

---

## 1. The 8 Mandatory Forensic Audit Axes (100% Repository Scan)

Every fresh-context round inspects **all tracked files** (source code, tests, scripts, packaging, Dockerfiles, Compose, systemd, CI/CD, schemas, specs, docs) across 8 structured axes:

1. **`inconsistency`:** Version mismatches, diverging flags/defaults/exit codes across modules, config keys named differently in writer vs reader.
2. **`abnormality`:** Unexpected side effects, silent error swallowing, race conditions, unsafe file modes, non-portable syscalls, hidden global mutation.
3. **`error`:** Confirmed functional, runtime, packaging, or security defects verified by code trace or isolated read-only PoC.
4. **`contradiction`:** Direct conflicts between code, tests, specs (`REQ-NNN`), `ROADMAP.md`, `CHANGELOG.md`, `README.md`, `SECURITY.md`, or CALM architecture.
5. **`orphan`:** Dead code, unreferenced scripts/services/blueprints/fixtures, unused flags, stale ADR remnants, unlinked docs/assets.
6. **`improvement`:** Concrete maintainability, complexity (`CC <= 5`), resilience, or UX hardening opportunities (strictly bounded against YAGNI; remediated only in the final bounded `LOW` wave).
7. **`omission`:** Missing validations, missing schemas, missing error handlers, missing cleanups, missing bilingual mirrors, omitted CI checks.
8. **`real_behavior_gap`:** Any functional element lacking a test that proves real-world observable behavior (including shallow tests that only check mocks, substring greps, or `exit 0`).

---

## 2. Real-World Behavioral Proof Matrix (Anti-Shallow-Test Standard)

A functional element is **NOT** covered if its test merely mocks the core mechanism or asserts `ok`/`exit 0` without checking real effects:

| Functional Element | Shallow Test (REJECT as `REAL_BEHAVIOR_GAP`) | Required Real-World Behavioral Proof |
| :--- | :--- | :--- |
| **UI button / modal / form / chart / timer** | JSDOM click checking only a mock handler call; `setTimeout` stubbed without state verification. | Real browser Playwright test verifying DOM state, API request/response, rendered chart/data, timeout expiration, and error state (`Anti-JSDOM`). |
| **CLI command / flag / exit code** | Calling internal Python/TS helper directly while skipping `argv` parsing and exit-code mapping. | Subprocess execution against a real temp fixture asserting exact `returncode`, JSON/stdout schema, stderr, and filesystem side effects. |
| **Shell script / hook / installer** | Only `shellcheck` or `grep` over script text; stubbing every binary with `exit 0`. | BATS test running the actual script in isolated temp dir asserting real exit codes, file modes (`0600`/`0755`), output files, and failure rollback. |
| **Docker Compose / Dockerfile / systemd / syslog** | Static YAML substring check (`.read_text()`); never testing permissions, UIDs, or config syntax. | `docker compose config` validation, non-root UID bind/volume permission checks, real image tool availability in `healthcheck`, `syslog`/log delivery verification, and `systemd-analyze` / `sshd -t` where applicable. |
| **API endpoint / DB / Auth / Cache** | Mocking `MockDbSession` or Redis in an integration test; testing only happy-path `200 OK`. | Ephemeral real DB/KeyDB container test asserting persisted rows, RLS tenant isolation, fail-closed `401`/`403`, idempotency, and cross-module Anti-Silo propagation. |
| **Timeouts / Retries / Heavy Transfers** | Asserting a constant equals `180` without testing actual timeout handling. | Simulated slow/stalled peer asserting timeout trigger, cancellation cleanup (e.g., `0-byte` purge), and error classification. |
| **Packaging (`.deb`, `pyproject.toml`, npm, Helm, IaC)** | Checking version string match only. | Real build/template/validate command (`helm template`, `tofu validate`/`test`, `dpkg`/metadata build check, frozen lockfile install) inside ephemeral Docker. |

### Closure Enforcement Rule
- When a remediator claims a finding is `FIXED`, the next round's fresh-context auditor MUST verify that the new/updated test satisfies the **Required Real-World Behavioral Proof** column above.
- If the test only mocks the failing behavior or asserts a hardcoded pass, the auditor keeps the finding **`OPEN`** under axis `real_behavior_gap`.
