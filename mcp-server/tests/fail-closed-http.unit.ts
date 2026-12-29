// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { auditSecurityStigOwasp } from '../src/tools/security-auditor.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeFile(root: string, relPath: string, content: string): void {
  const full = path.join(root, relPath);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf8');
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('REQ-001 & REQ-004: SEC-FAIL-CLOSED-HTTP static rule #47 (fail-closed HTTP 401/403 & timeout fallbacks)', () => {
  it('REQ-001: flags error-code-only PERMISSION_DENIED rethrow before reactive fallback in TypeScript', async () => {
    const dir = makeTempDir('qa11x-fc-ts-');
    writeFile(
      dir,
      'src/services/snapshotPlan.ts',
      [
        'export async function planSnapshot(client: { post: (u: string) => Promise<void> }) {',
        '  try {',
        '    await client.post("/nodes/pve1/qemu/100/snapshot");',
        '    return { supported: true };',
        '  } catch (err: unknown) {',
        '    const e = err as { code?: string };',
        '    if (e.code === "PERMISSION_DENIED") {',
        '      throw err;',
        '    }',
        '    return { supported: false, reason: "dir/raw storage fallback" };',
        '  }',
        '}',
      ].join('\n')
    );

    const res = await auditSecurityStigOwasp(dir);
    const hits = res.findings.filter((f) => f.rule_id === 'SEC-FAIL-CLOSED-HTTP');
    expect(hits).toHaveLength(1);
    expect(hits[0]?.severity).toBe('HIGH');
    expect(hits[0]?.confidence).toBe('MEDIUM');
    expect(hits[0]?.stig_owasp_ref).toContain('APSC-DV-002310');
    expect(hits[0]?.remediation).toMatch(/401.*403|40\[13\]/);
    expect(hits[0]?.remediation).toMatch(/UPID_TIMEOUT|timeout/i);
    expect(res.passed).toBe(false);
  });

  it('REQ-001: flags partial HTTP guard checking only 403 while omitting 401', async () => {
    const dir = makeTempDir('qa11x-fc-partial-');
    writeFile(
      dir,
      'src/services/partialGuard.ts',
      [
        'export async function probe(client: { get: () => Promise<void> }) {',
        '  try {',
        '    await client.get();',
        '    return true;',
        '  } catch (err: unknown) {',
        '    const e = err as { code?: string; status?: number };',
        '    if (e.code === "PERMISSION_DENIED" || e.status === 403) {',
        '      throw err;',
        '    }',
        '    return false;',
        '  }',
        '}',
      ].join('\n')
    );

    const res = await auditSecurityStigOwasp(dir);
    const hits = res.findings.filter((f) => f.rule_id === 'SEC-FAIL-CLOSED-HTTP');
    expect(hits).toHaveLength(1);
  });

  it('REQ-001: flags error-code-only fail-closed auth helper omitting wrapped HTTP 401/403 checks', async () => {
    const dir = makeTempDir('qa11x-fc-helper-');
    writeFile(
      dir,
      'src/services/authGuard.ts',
      [
        'export function isFatalAuthError(err: { code?: string }): boolean {',
        '  return err.code === "PERMISSION_DENIED" || err.code === "UNAUTHORIZED";',
        '}',
      ].join('\n')
    );

    const res = await auditSecurityStigOwasp(dir);
    const hits = res.findings.filter((f) => f.rule_id === 'SEC-FAIL-CLOSED-HTTP');
    expect(hits).toHaveLength(1);
    expect(hits[0]?.file).toBe('src/services/authGuard.ts');
  });

  it('REQ-001: flags TRANSPORT_ERROR fallback branch omitting HTTP 401/403 exclusion', async () => {
    const dir = makeTempDir('qa11x-fc-transport-');
    writeFile(
      dir,
      'src/services/transportFallback.ts',
      [
        'export async function fetchStorageCap(client: { get: () => Promise<string> }) {',
        '  try {',
        '    return await client.get();',
        '  } catch (err: unknown) {',
        '    const e = err as { code?: string };',
        '    if (e.code === "TRANSPORT_ERROR") {',
        '      return "unsupported";',
        '    }',
        '    throw err;',
        '  }',
        '}',
      ].join('\n')
    );

    const res = await auditSecurityStigOwasp(dir);
    const hits = res.findings.filter((f) => f.rule_id === 'SEC-FAIL-CLOSED-HTTP');
    expect(hits).toHaveLength(1);
    expect(hits[0]?.message).toContain('TRANSPORT_ERROR');
  });

  it('REQ-001: flags error-code-only except fallback in Python', async () => {
    const dir = makeTempDir('qa11x-fc-py-');
    writeFile(
      dir,
      'src/services/snapshot_client.py',
      [
        'def plan_snapshot(client):',
        '    try:',
        '        return client.create_snapshot()',
        '    except Exception as err:',
        '        if getattr(err, "code", None) in ("PERMISSION_DENIED", "FORBIDDEN"):',
        '            raise',
        '        return {"snapshot_supported": False}',
      ].join('\n')
    );

    const res = await auditSecurityStigOwasp(dir);
    const hits = res.findings.filter((f) => f.rule_id === 'SEC-FAIL-CLOSED-HTTP');
    expect(hits).toHaveLength(1);
    expect(hits[0]?.file).toBe('src/services/snapshot_client.py');
  });

  it('REQ-001: passes when guard enforces wrapped HTTP 401/403 patterns and timeout errors (TS & Python)', async () => {
    const dir = makeTempDir('qa11x-fc-safe-');
    writeFile(
      dir,
      'src/services/safeSnapshotPlan.ts',
      [
        'const HTTP_AUTH_STATUS_RE = /\\bHTTP\\s*40[13]\\b/i;',
        'export async function planSnapshot(client: { post: () => Promise<void> }) {',
        '  try {',
        '    await client.post();',
        '    return { supported: true };',
        '  } catch (err: unknown) {',
        '    const e = err as { code?: string; status?: number; message?: string };',
        '    if (',
        '      e.code === "PERMISSION_DENIED" ||',
        '      e.code === "UPID_TIMEOUT" ||',
        '      e.status === 401 ||',
        '      e.status === 403 ||',
        '      HTTP_AUTH_STATUS_RE.test(e.message ?? "")',
        '    ) {',
        '      throw err;',
        '    }',
        '    return { supported: false };',
        '  }',
        '}',
      ].join('\n')
    );
    writeFile(
      dir,
      'src/services/safe_client.py',
      [
        'import re',
        'HTTP_AUTH_RE = re.compile(r"\\bHTTP\\s+40[13]\\b", re.IGNORECASE)',
        'def plan_snapshot(client):',
        '    try:',
        '        return client.create_snapshot()',
        '    except Exception as err:',
        '        if getattr(err, "code", None) in ("PERMISSION_DENIED", "UPID_TIMEOUT"):',
        '            raise',
        '        if getattr(err, "status_code", None) in (401, 403) or HTTP_AUTH_RE.search(str(err)):',
        '            raise',
        '        return {"snapshot_supported": False}',
      ].join('\n')
    );
    writeFile(
      dir,
      'src/services/delegatedFallback.ts',
      [
        'function isWrappedHttpAuthError(err: { status?: number; message?: string }): boolean {',
        '  return err.status === 401 || err.status === 403 || /\\bHTTP\\s*40[13]\\b/i.test(err.message ?? "");',
        '}',
        'export async function probe(client: { get: () => Promise<void> }) {',
        '  try {',
        '    await client.get();',
        '    return true;',
        '  } catch (err: unknown) {',
        '    const e = err as { code?: string; status?: number; message?: string };',
        '    if (e.code === "PERMISSION_DENIED" || isWrappedHttpAuthError(e)) {',
        '      throw err;',
        '    }',
        '    return false;',
        '  }',
        '}',
      ].join('\n')
    );

    const res = await auditSecurityStigOwasp(dir);
    expect(res.findings.filter((f) => f.rule_id === 'SEC-FAIL-CLOSED-HTTP')).toHaveLength(0);
  });

  it('REQ-001: deduplicates multi-line symbolic guards, covers Python blank/outer lines, non-auth helpers, and guarded TRANSPORT_ERROR', async () => {
    const dir = makeTempDir('qa11x-fc-edge-');
    writeFile(
      dir,
      'src/services/multiLineCatch.ts',
      [
        'export async function multi(fn: () => Promise<void>) {',
        '  try {',
        '    await fn();',
        '  } catch (err: unknown) {',
        '    const e = err as { code?: string };',
        '    if (',
        '      e.code === "PERMISSION_DENIED" ||',
        '      e.code === "UNAUTHORIZED"',
        '    ) {',
        '      throw err;',
        '    }',
        '    // swallow without throwing',
        '  }',
        '}',
      ].join('\n')
    );
    writeFile(
      dir,
      'src/services/py_with_blank.py',
      [
        'def probe_py(client):',
        '    try:',
        '        return client.call()',
        '    except Exception as err:',
        '        if getattr(err, "code", None) == "PERMISSION_DENIED":',
        '            raise',
        '',
        '        return None',
        '    return "done"',
      ].join('\n')
    );
    writeFile(
      dir,
      'src/services/nonAuthFormatter.ts',
      [
        'export function formatUiLabel(err: { code?: string }): string {',
        '  if (err.code === "PERMISSION_DENIED") return "Access denied";',
        '  return "Unknown";',
        '}',
        'export function isAuthSafeHelper(err: { code?: string; status?: number }): boolean {',
        '  return err.code === "PERMISSION_DENIED" || err.status === 401 || err.status === 403;',
        '}',
        'export async function guardedTransport(fn: () => Promise<string>) {',
        '  try {',
        '    return await fn();',
        '  } catch (err: unknown) {',
        '    const e = err as { code?: string; status?: number };',
        '    if (e.status === 401 || e.status === 403) throw err;',
        '    if (e.code === "TRANSPORT_ERROR") return "cached";',
        '    throw err;',
        '  }',
        '}',
        'export async function rethrowTransport(fn: () => Promise<string>) {',
        '  try {',
        '    return await fn();',
        '  } catch (err: unknown) {',
        '    const e = err as { code?: string };',
        '    if (e.code === "TRANSPORT_ERROR") throw err;',
        '    throw err;',
        '  }',
        '}',
      ].join('\n')
    );
    writeFile(
      dir,
      'src/services/nonCatchTransport.ts',
      [
        'export function isTransportOnly(err: { code?: string }): boolean {',
        '  return err.code === "TRANSPORT_ERROR";',
        '}',
      ].join('\n')
    );
    writeFile(
      dir,
      'src/services/arrowAndInlineCatch.ts',
      [
        'export const isFatalAuthArrow = (err: { code?: string }): boolean =>',
        '  err.code === "PERMISSION_DENIED";',
        'export function inlineSwallow(fn: () => void): void {',
        '  try { fn(); } catch (e: unknown) { if ((e as { code?: string }).code === "PERMISSION_DENIED") throw e; }',
        '}',
      ].join('\n')
    );

    const res = await auditSecurityStigOwasp(dir);
    const hits = res.findings.filter((f) => f.rule_id === 'SEC-FAIL-CLOSED-HTTP');
    expect(hits).toHaveLength(4);
    expect(hits.map((h) => h.file).sort((a, b) => a.localeCompare(b))).toEqual([
      'src/services/arrowAndInlineCatch.ts',
      'src/services/arrowAndInlineCatch.ts',
      'src/services/multiLineCatch.ts',
      'src/services/py_with_blank.py',
    ]);
  });

  it('REQ-001: ignores HTTP error-to-status mappers, unconditional rethrows, test files, and inline suppressions', async () => {
    const dir = makeTempDir('qa11x-fc-exempt-');
    writeFile(
      dir,
      'src/controllers/errorMapper.ts',
      [
        'export function handleController(err: { code?: string }, res: { status: (c: number) => { json: (b: unknown) => unknown } }) {',
        '  try {',
        '    throw err;',
        '  } catch (caught: unknown) {',
        '    const e = caught as { code?: string };',
        '    if (e.code === "PERMISSION_DENIED") {',
        '      return res.status(403).json({ error: "forbidden" });',
        '    }',
        '    throw caught;',
        '  }',
        '}',
      ].join('\n')
    );
    writeFile(
      dir,
      'src/services/unconditionalRethrow.ts',
      [
        'export async function runStrict(fn: () => Promise<void>, log: (m: string) => void) {',
        '  try {',
        '    await fn();',
        '  } catch (err: unknown) {',
        '    const e = err as { code?: string };',
        '    if (e.code === "PERMISSION_DENIED") {',
        '      log("audit-denied");',
        '      throw err;',
        '    }',
        '    throw err;',
        '  }',
        '}',
      ].join('\n')
    );
    writeFile(
      dir,
      'tests/snapshot.unit.ts',
      [
        'export function mockFallback(err: { code?: string }) {',
        '  try { throw err; } catch (e: any) {',
        '    if (e.code === "PERMISSION_DENIED") throw e;',
        '    return false;',
        '  }',
        '}',
      ].join('\n')
    );
    writeFile(
      dir,
      'src/services/suppressedFallback.ts',
      [
        'export async function suppressed(fn: () => Promise<void>) {',
        '  try {',
        '    await fn();',
        '    return true;',
        '  } catch (err: unknown) {',
        '    const e = err as { code?: string };',
        '    // qa-11x-ignore SEC-FAIL-CLOSED-HTTP: local offline probe has no HTTP layer ticket=QA-47 expires=2027-02-01',
        '    if (e.code === "PERMISSION_DENIED") {',
        '      throw err;',
        '    }',
        '    return false;',
        '  }',
        '}',
      ].join('\n')
    );
    writeFile(
      dir,
      'src/services/pragmaExempt.ts',
      [
        '// sec-fail-closed-http-ok: local non-HTTP IPC adapter',
        'export async function ipcProbe(fn: () => Promise<void>) {',
        '  try {',
        '    await fn();',
        '    return true;',
        '  } catch (err: unknown) {',
        '    const e = err as { code?: string };',
        '    if (e.code === "PERMISSION_DENIED") throw err;',
        '    return false;',
        '  }',
        '}',
      ].join('\n')
    );

    const res = await auditSecurityStigOwasp(dir, {
      referenceDate: new Date('2026-12-25T00:00:00Z'),
    });
    // v3.29 REQ-003: SEC-FAIL-CLOSED-HTTP is non-suppressible (QA-IGNORE-FORBIDDEN) and ad-hoc sec-fail-closed-http-ok pragma is ignored.
    expect(res.findings.filter((f) => f.rule_id === 'SEC-FAIL-CLOSED-HTTP')).toHaveLength(2);
    expect(res.findings.some((f) => f.rule_id === 'QA-IGNORE-FORBIDDEN')).toBe(true);
    expect(
      (res.suppressed_findings ?? []).some((s) => s.rule_id === 'SEC-FAIL-CLOSED-HTTP')
    ).toBe(false);
  });

  it('REQ-001: flags error-code-only Go auth helper/method while passing Go guards covering HTTP 401 and 403', async () => {
    const dir = makeTempDir('qa11x-fc-go-');
    writeFile(
      dir,
      'pkg/client/auth_guard.go',
      [
        'package client',
        'type ApiErr struct { Code string; Status int }',
        'func isFatalAuthError(err *ApiErr) bool {',
        '  return err.Code == "PERMISSION_DENIED"',
        '}',
        'type Svc struct{}',
        'func (s *Svc) isAuthRethrow(err *ApiErr) bool {',
        '  return err.Code == "UNAUTHORIZED"',
        '}',
        'func isSafeAuthError(err *ApiErr) bool {',
        '  return err.Code == "PERMISSION_DENIED" || err.Status == 401 || err.Status == 403',
        '}',
      ].join('\n')
    );

    const res = await auditSecurityStigOwasp(dir);
    const hits = res.findings.filter((f) => f.rule_id === 'SEC-FAIL-CLOSED-HTTP');
    expect(hits).toHaveLength(2);
    expect(hits.every((h) => h.file === 'pkg/client/auth_guard.go')).toBe(true);
  });

  it('REQ-001: prevents same-file helper suffix bypass (const e / probe()), local-var false positives, and supports hoisted 40[13] regex constants', async () => {
    const dir = makeTempDir('qa11x-fc-mixed-');
    writeFile(
      dir,
      'src/services/mixedFile.ts',
      [
        'const HTTP_AUTH_STATUS_RE = /\\bHTTP\\s*40[13]\\b/i;',
        'export async function guardedFn(fn: () => Promise<void>) {',
        '  try {',
        '    await fn();',
        '  } catch (err: unknown) {',
        '    const e = err as { code?: string; status?: number };',
        '    if (e.code === "PERMISSION_DENIED" || e.status === 401 || e.status === 403) throw err;',
        '    return false;',
        '  }',
        '}',
        'export async function vulnerableSiblingCatch(fn: () => Promise<void>, probe: () => boolean) {',
        '  try {',
        '    await fn();',
        '    return true;',
        '  } catch (err: unknown) {',
        '    const e = err as { code?: string };',
        '    if (e.code === "PERMISSION_DENIED") throw err;',
        '    return probe();',
        '  }',
        '}',
        'export async function hoistedRegexGuard(fn: () => Promise<void>) {',
        '  try {',
        '    await fn();',
        '    return true;',
        '  } catch (err: unknown) {',
        '    const e = err as { code?: string; message?: string };',
        '    if (e.code === "PERMISSION_DENIED" || HTTP_AUTH_STATUS_RE.test(e.message ?? "")) throw err;',
        '    return false;',
        '  }',
        '}',
        'export function formatErrorLabel(err: { code?: string }): string {',
        '  const fallbackLabel = "Access denied";',
        '  if (err.code === "PERMISSION_DENIED") return fallbackLabel;',
        '  return "Unknown";',
        '}',
        'function authHelper(err: { status?: number }): boolean {',
        '  return err.status === 401 || err.status === 403;',
        '}',
        'export async function suffixMismatchCatch(fn: () => Promise<void>, myauthHelper: () => boolean) {',
        '  try {',
        '    await fn();',
        '    return true;',
        '  } catch (err: unknown) {',
        '    const e = err as { code?: string };',
        '    if (e.code === "PERMISSION_DENIED") throw err;',
        '    return myauthHelper();',
        '  }',
        '}',
      ].join('\n')
    );

    const res = await auditSecurityStigOwasp(dir);
    const hits = res.findings.filter((f) => f.rule_id === 'SEC-FAIL-CLOSED-HTTP');
    expect(hits).toHaveLength(2);
    expect(hits.map((h) => h.line)).toEqual([17, 45]);
  });

  it('REQ-004: produces zero SEC-FAIL-CLOSED-HTTP false positives across qa-testing-blueprints', async () => {
    const mcpSrcRoot = path.resolve(process.cwd(), 'src');
    const inDocker = fs.existsSync('/.dockerenv');
    const candidateRoots = [
      mcpSrcRoot,
      ...['fastapi', 'python', 'node-backend', 'vue3', 'react-frontend', 'php', 'dotnet', 'java', 'go', 'flutter', 'rust', 'vibe-rescue', '.agents', 'hooks'].flatMap((sub) =>
        inDocker
          ? [path.resolve(process.cwd(), '..', sub), path.resolve('/', sub)]
          : [path.resolve(process.cwd(), '..', sub)]
      ),
    ].filter((candidate, idx, arr) => arr.indexOf(candidate) === idx && fs.existsSync(candidate));

    expect(candidateRoots.length).toBeGreaterThanOrEqual(1);
    const prevRoots = process.env.QA11X_WORKSPACE_ROOTS;
    process.env.QA11X_WORKSPACE_ROOTS = candidateRoots.join(path.delimiter);
    try {
      for (const scanRoot of candidateRoots) {
        const res = await auditSecurityStigOwasp(scanRoot, {
          ingestExternalSarif: false,
          includeExamples: true,
        });
        expect(
          res.findings.filter((f) => f.rule_id === 'SEC-FAIL-CLOSED-HTTP'),
          `unexpected SEC-FAIL-CLOSED-HTTP in ${scanRoot}`
        ).toHaveLength(0);
      }
    } finally {
      if (prevRoots === undefined) {
        delete process.env.QA11X_WORKSPACE_ROOTS;
      } else {
        process.env.QA11X_WORKSPACE_ROOTS = prevRoots;
      }
    }
  }, 30_000);
});
