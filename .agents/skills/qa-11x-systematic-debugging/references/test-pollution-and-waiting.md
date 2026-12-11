# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

# Test-Pollution Bisection (Docker Rule Zero), Condition-Based Waiting & Defense-in-Depth

On-demand diagnostic toolkit for `qa-11x-systematic-debugging` Phase 2 (Differential & Contract Pattern Analysis).

---

## 1. Binary Bisection of Test Polluters Inside Ephemeral Docker (`Rule Zero`)

When a test suite leaves behind unwanted files, stray caches, or mutated workspace state, isolate the exact offending test file in `O(log N)` runs using `.agents/scripts/find_test_polluter.py` **strictly inside a non-root container** (never on the host OS):

```bash
docker run --rm --restart=no --network none --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  -u "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
  -v "$(pwd):/app" -w /app sinfallas/base-python-uv:3.15 \
  python3 .agents/scripts/find_test_polluter.py \
    --artifact ".unexpected-state.json" \
    --glob "tests/test_*.py" \
    --cmd-template "pytest -q {tests}" \
    --clean-between-runs --json
```

- **Fail-fast pre-check:** aborts immediately if `--artifact` already exists before executing any test.
- **Security (`SEC-PATH-01`):** rejects `..`, absolute paths, null bytes, or symlink escapes outside `--root`, and always executes `--cmd-template` with `shell=False`.
- **Linear fallback:** pass `--linear` if pollution requires cumulative order-dependent execution across sequential files.

---

## 2. Condition-Based Waiting (Zero `sleep()` / `waitForTimeout()` Bandaids)

Replace arbitrary fixed delays with deterministic polling over an observable state predicate and an explicit diagnostic timeout:

- **Python / Asyncio:**
  ```python
  async def wait_until(predicate: Callable[[], bool], *, timeout_s: float = 5.0) -> None:
      deadline = time.monotonic() + timeout_s
      while time.monotonic() < deadline:
          if predicate():
              return
          await asyncio.sleep(0.02)
      raise AssertionError(f"Condition not met within {timeout_s}s")
  ```
- **TypeScript / Vitest:** use `vi.waitFor(() => expect(state).toBe('READY'), { timeout: 3000 })`.
- **Playwright E2E:** wait on ARIA/locator state (`await expect(page.getByRole('status')).toHaveText('Saved')`) or `page.waitForResponse(...)`—never `page.waitForTimeout(...)`.

---

## 3. Defense-in-Depth (4-Layer Root-Cause Hardening)

After isolating a data-corruption or invariant bug, close the defect across all applicable layers so a single regression cannot bypass protection:

1. **Entry boundary validation:** reject malformed inputs with strict Pydantic (`extra="forbid"`) or Zod (`.strict()`) schemas.
2. **Domain / business invariant guard:** validate preconditions inside the core service/entity before mutating state.
3. **Persistence / environment guard:** enforce database constraints (`CHECK`, `NOT NULL`, PostgreSQL 17 `FORCE ROW LEVEL SECURITY` + `security_invoker`) and path confinement (`SEC-PATH-01`).
4. **Structured forensic telemetry:** emit sanitized diagnostic context (`file:line`, entity ID, invariant name, zero raw secrets/PII) so future regressions localize on the first failure.
