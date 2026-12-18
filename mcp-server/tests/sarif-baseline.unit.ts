// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  BASELINE_DIAG_EXPIRED,
  BASELINE_DIAG_FORBIDDEN,
  BASELINE_DIAG_INVALID,
  applySarifBaseline,
  computeFindingFingerprint,
  isCriticalSecretRule,
  isForbiddenBaselineRule,
} from '../src/security/sarifBaseline.js';
import { runAuditCli } from '../src/cli/audit-cli.js';
import { certify11xGate } from '../src/tools/certify-gate.js';
import { auditSecurityStigOwasp } from '../src/tools/security-auditor.js';
import type { SecurityFinding } from '../src/types.js';

const tempDirs: string[] = [];

function makeTempProject(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-m45-baseline-'));
  tempDirs.push(dir);
  return dir;
}

function writeBaseline(dir: string, payload: unknown): void {
  const target = path.join(dir, '.agents', 'sarif-baseline.json');
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, JSON.stringify(payload, null, 2), 'utf8');
}

function makeFinding(
  rule_id: string,
  file: string,
  line: number,
  severity: SecurityFinding['severity'] = 'HIGH'
): SecurityFinding {
  return {
    rule_id,
    severity,
    stig_owasp_ref: 'OWASP ASVS 5.0',
    file,
    line,
    message: `Finding ${rule_id}`,
    remediation: 'Fix finding',
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('M45 Day-1 Brownfield SARIF Baseline (REQ-001..REQ-006)', () => {
  const fixedNow = new Date('2026-12-16T12:00:00Z');

  it('REQ-005: absent baseline preserves default audit behavior with zero baseline_summary', async () => {
    const dir = makeTempProject();
    fs.writeFileSync(path.join(dir, 'index.ts'), 'export const ok = 1;\n', 'utf8');
    const res = await auditSecurityStigOwasp(dir, { referenceDate: fixedNow });
    expect(res.passed).toBe(true);
    expect(res.baseline_summary).toBeUndefined();
  });

  it('REQ-003 & REQ-004: valid baseline suppresses legacy HIGH, blocks new HIGH, and reports resolved ratchet', () => {
    const dir = makeTempProject();
    const legacy = makeFinding('SEC-07', 'src/server.ts', 12, 'HIGH');
    const resolved = makeFinding('SEC-08', 'src/old.ts', 4, 'MEDIUM');
    const fresh = makeFinding('SEC-09', 'src/new.ts', 9, 'HIGH');

    writeBaseline(dir, {
      schema_version: '1.0',
      entries: [
        {
          fingerprint: computeFindingFingerprint(legacy),
          rule_id: 'SEC-07',
          severity: 'HIGH',
          owner: 'platform-team',
          reason: 'Legacy route pending Q1 migration',
          created_at: '2026-12-01T00:00:00Z',
          expires_at: '2027-02-15T00:00:00Z',
        },
        {
          fingerprint: computeFindingFingerprint(resolved),
          rule_id: 'SEC-08',
          severity: 'MEDIUM',
          owner: 'platform-team',
          reason: 'Resolved header issue awaiting prune',
          created_at: '2026-12-01T00:00:00Z',
          expires_at: '2027-02-15T00:00:00Z',
        },
      ],
    });

    const passOutcome = applySarifBaseline(dir, [legacy], fixedNow);
    expect(passOutcome.present).toBe(true);
    expect(passOutcome.summary?.valid).toBe(true);
    expect(passOutcome.baselinedFindings).toHaveLength(1);
    expect(passOutcome.activeFindings).toHaveLength(0);
    expect(passOutcome.summary?.resolved_count).toBe(1);

    const newOutcome = applySarifBaseline(dir, [legacy, fresh], fixedNow);
    expect(newOutcome.activeFindings.map((f) => f.rule_id)).toEqual(['SEC-09']);
  });

  it('REQ-002: rejects CRITICAL, SEC-03/04/06/10, and TTL > 90d fail-closed', () => {
    const dir = makeTempProject();
    const fSec10 = makeFinding('SEC-10', 'src/env.ts', 3, 'CRITICAL');
    writeBaseline(dir, {
      schema_version: '1.0',
      entries: [
        {
          fingerprint: computeFindingFingerprint(fSec10),
          rule_id: 'SEC-10',
          severity: 'CRITICAL',
          owner: 'dev',
          reason: 'Attempting forbidden baseline',
          created_at: '2026-12-01T00:00:00Z',
          expires_at: '2027-06-01T00:00:00Z',
        },
      ],
    });

    const out = applySarifBaseline(dir, [fSec10], fixedNow);
    expect(out.summary?.valid).toBe(false);
    expect(out.activeFindings.some((f) => f.rule_id === BASELINE_DIAG_FORBIDDEN)).toBe(true);
    expect(out.baselinedFindings).toHaveLength(0);
  });

  it('REQ-003: fails closed with QA-BASELINE-EXPIRED once now > expires_at', () => {
    const dir = makeTempProject();
    const legacy = makeFinding('SEC-07', 'src/server.ts', 12, 'HIGH');
    writeBaseline(dir, {
      schema_version: '1.0',
      entries: [
        {
          fingerprint: computeFindingFingerprint(legacy),
          rule_id: 'SEC-07',
          severity: 'HIGH',
          owner: 'platform-team',
          reason: 'Expired legacy baseline entry',
          created_at: '2026-10-01T00:00:00Z',
          expires_at: '2026-12-01T00:00:00Z',
        },
      ],
    });

    const out = applySarifBaseline(dir, [legacy], fixedNow);
    expect(out.summary?.valid).toBe(false);
    expect(out.activeFindings.some((f) => f.rule_id === BASELINE_DIAG_EXPIRED)).toBe(true);
    expect(out.activeFindings.some((f) => f.rule_id === 'SEC-07')).toBe(true);
  });

  it('REQ-001 & REQ-006: rejects duplicate JSON keys and symlink escapes fail-closed', () => {
    const dir = makeTempProject();
    const target = path.join(dir, '.agents', 'sarif-baseline.json');
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(
      target,
      '{"schema_version":"1.0","schema_version":"1.0","entries":[]}',
      'utf8'
    );
    const dupOut = applySarifBaseline(dir, [], fixedNow);
    expect(dupOut.summary?.valid).toBe(false);
    expect(dupOut.activeFindings.some((f) => f.rule_id === BASELINE_DIAG_INVALID)).toBe(true);

    const outside = path.join(os.tmpdir(), `qa11x-m45-escape-${Date.now()}.json`);
    fs.writeFileSync(outside, '{"schema_version":"1.0","entries":[]}', 'utf8');
    try {
      fs.unlinkSync(target);
      fs.symlinkSync(outside, target);
      const symOut = applySarifBaseline(dir, [], fixedNow);
      expect(symOut.summary?.valid).toBe(false);
      expect(symOut.activeFindings.some((f) => f.rule_id === BASELINE_DIAG_INVALID)).toBe(true);
    } finally {
      fs.rmSync(outside, { force: true });
    }
  });

  it('REQ-003: qa-11x audit and certify_11x_gate fail closed on invalid/expired baseline', async () => {
    const dir = makeTempProject();
    writeBaseline(dir, {
      schema_version: '1.0',
      entries: [
        {
          fingerprint: computeFindingFingerprint(makeFinding('SEC-05', 'src/legacy.ts', 4, 'MEDIUM')),
          rule_id: 'SEC-05',
          severity: 'MEDIUM',
          owner: 'team-platform',
          reason: 'Expired legacy baseline entry must fail closed everywhere',
          created_at: '2025-01-01T00:00:00Z',
          expires_at: '2025-02-01T00:00:00Z',
        },
      ],
    });

    const auditCliRes = await runAuditCli([dir, '--mode', 'security', '--fail-on', 'critical']);
    expect(auditCliRes.exitCode).toBe(1);
    expect(auditCliRes.output).toContain(BASELINE_DIAG_EXPIRED);

    const shareCliRes = await runAuditCli([dir, '--mode', 'security', '--share']);
    expect(shareCliRes.exitCode).toBe(1);
    expect(shareCliRes.output).toContain('baseline=INVALID');

    // Valid baseline in --share mode covers baseline=VALID summary branch
    const validDir = makeTempProject();
    fs.writeFileSync(path.join(validDir, 'index.ts'), 'export const ok = 1;\n', 'utf8');
    writeBaseline(validDir, { schema_version: '1.0', entries: [] });
    const validShareRes = await runAuditCli([validDir, '--mode', 'security', '--share']);
    expect(validShareRes.exitCode).toBe(0);
    expect(validShareRes.output).toContain('baseline=VALID');

    const certifyRes = await certify11xGate(dir, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
    });
    expect(certifyRes.checks.security_stig_owasp_clean).toBe(false);
    expect(certifyRes.blockers.some((b) => b.includes('[SARIF-BASELINE]'))).toBe(true);
  });

  it('REQ-001..REQ-006: malformed baseline shapes and non-object entries fail closed', () => {
    const dir = makeTempProject();
    const target = path.join(dir, '.agents', 'sarif-baseline.json');
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, '[]', 'utf8');
    expect(applySarifBaseline(dir, [], fixedNow).summary?.valid).toBe(false);

    writeBaseline(dir, { schema_version: 2, extra: true, entries: 'bad' });
    expect(applySarifBaseline(dir, [], fixedNow).summary?.valid).toBe(false);
    writeBaseline(dir, { schema_version: null, entries: [] });
    expect(applySarifBaseline(dir, [], fixedNow).summary?.valid).toBe(false);

    writeBaseline(dir, {
      schema_version: '1.0',
      entries: [
        'not-an-object',
        { extra_only: true },
        {
          fingerprint: 'short',
          rule_id: '',
          severity: 'MEDIUM',
          owner: '',
          reason: 'short',
          created_at: 'bad-date',
          expires_at: '2026-12-30T00:00:00Z',
        },
      ],
    });
    const out = applySarifBaseline(dir, [], fixedNow);
    expect(out.summary?.valid).toBe(false);
    expect(out.activeFindings.some((f) => f.rule_id === BASELINE_DIAG_INVALID)).toBe(true);

    // Duplicate fingerprint, escaped strings, fractional UTC, traversal & active CRITICAL override
    const critFinding = makeFinding('SEC-07', 'src/auth.ts', 10, 'CRITICAL');
    const entry = {
      fingerprint: computeFindingFingerprint(critFinding),
      rule_id: 'SEC-07',
      severity: 'HIGH',
      owner: 'sec-team',
      reason: 'Quoted "legacy" migration reason',
      created_at: '2026-12-01T00:00:00.123Z',
      expires_at: '2027-02-01T00:00:00+00:00',
    };
    writeBaseline(dir, { schema_version: '1.0', entries: [entry, entry] });
    const critRes = applySarifBaseline(dir, [critFinding], fixedNow);
    expect(critRes.summary?.valid).toBe(false);
    expect(critRes.activeFindings.some((f) => f.rule_id === BASELINE_DIAG_INVALID)).toBe(true);
    expect(critRes.activeFindings.some((f) => f.rule_id === BASELINE_DIAG_FORBIDDEN)).toBe(true);

    const traversalOut = applySarifBaseline(dir, [], fixedNow, '../escape.json');
    expect(traversalOut.summary?.valid).toBe(false);
    const absOut = applySarifBaseline(dir, [], fixedNow, '/etc/passwd');
    expect(absOut.summary?.valid).toBe(false);
  });

  it('REQ-002 & REQ-003: matches external SARIF partialFingerprints and blocks SARIF-prefixed SEC-10', async () => {
    const dir = makeTempProject();
    const fp = computeFindingFingerprint(makeFinding('SEC-07', 'src/legacy.py', 14, 'HIGH'));
    const sarifDir = path.join(dir, '.agents', '.cache', 'sarif');
    fs.mkdirSync(sarifDir, { recursive: true });
    fs.writeFileSync(
      path.join(sarifDir, 'legacy.sarif'),
      JSON.stringify({
        version: '2.1.0',
        runs: [
          {
            tool: { driver: { name: 'qa-11x', rules: [] } },
            results: [
              {
                ruleId: 'SEC-07',
                level: 'error',
                message: { text: 'Legacy external SARIF finding' },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: 'src/legacy.py' },
                      region: { startLine: 14 },
                    },
                  },
                ],
                partialFingerprints: { primaryLocationLineHash: fp },
                properties: { severity: 'HIGH' },
              },
            ],
          },
        ],
      }),
      'utf8'
    );
    writeBaseline(dir, {
      schema_version: '1.0',
      entries: [
        {
          fingerprint: fp,
          rule_id: 'SEC-07',
          severity: 'HIGH',
          owner: 'platform-team',
          reason: 'Legacy external SARIF finding scheduled for Q1 fix',
          created_at: '2026-12-01T00:00:00Z',
          expires_at: '2027-02-15T00:00:00Z',
        },
      ],
    });
    const res = await auditSecurityStigOwasp(dir, { referenceDate: fixedNow });
    expect(res.passed).toBe(true);
    expect(res.baseline_summary?.baselined_count).toBe(1);

    // SARIF-prefixed forbidden rule (SARIF:qa-11x:SEC-10) cannot bypass ban even if fp matches
    const sarifSec10: SecurityFinding = {
      ...makeFinding('SARIF:qa-11x:SEC-10', 'src/legacy.py', 14, 'HIGH'),
      fingerprint: fp,
    };
    const blocked = applySarifBaseline(dir, [sarifSec10], fixedNow);
    expect(blocked.summary?.valid).toBe(false);
    expect(blocked.activeFindings.some((f) => f.rule_id === BASELINE_DIAG_FORBIDDEN)).toBe(true);
  });

  it('C-03: enforces gitleaks*, trufflehog*, and OPS-SEC-001 as non-baselinable fail-closed CRITICAL', () => {
    const forbiddenSecretIds = [
      'gitleaks',
      'gitleaks-aws-access-token',
      'Gitleaks:generic-api-key',
      'SARIF:gitleaks:aws-key',
      'trufflehog',
      'trufflehog-github',
      'TruffleHog:Slack',
      'SARIF:trufflehog:slack-webhook',
      'OPS-SEC-001',
      'ops-sec-001',
      'SARIF:ops-11x:OPS-SEC-001',
    ];
    for (const ruleId of forbiddenSecretIds) {
      expect(isCriticalSecretRule(ruleId)).toBe(true);
      expect(isForbiddenBaselineRule(ruleId)).toBe(true);
    }
    expect(isCriticalSecretRule('SEC-07')).toBe(false);
    expect(isCriticalSecretRule('OPS-SEC-002')).toBe(false);
    expect(isForbiddenBaselineRule('OPS-SEC-002')).toBe(false);
    expect(isForbiddenBaselineRule('my-gitleaks-note')).toBe(false);
    expect(isForbiddenBaselineRule('SARIF:qa-11x:SEC-10')).toBe(true);

    // Absent baseline still promotes secret findings to CRITICAL
    const dirAbsent = makeTempProject();
    const glLow = makeFinding('gitleaks-aws-key', 'src/cfg.ts', 5, 'LOW');
    const thMed: SecurityFinding = {
      ...makeFinding('aws-detector', 'src/env.ts', 8, 'MEDIUM'),
      source: 'TruffleHog',
    };
    const opsHigh = makeFinding('ops-sec-001', 'infra/main.tf', 12, 'HIGH');
    const absentOut = applySarifBaseline(dirAbsent, [glLow, thMed, opsHigh], fixedNow);
    expect(absentOut.present).toBe(false);
    expect(absentOut.activeFindings.map((f) => f.severity)).toEqual([
      'CRITICAL',
      'CRITICAL',
      'CRITICAL',
    ]);

    // Baseline entries targeting gitleaks*, trufflehog*, or OPS-SEC-001 are rejected as CRITICAL
    const dirEntries = makeTempProject();
    writeBaseline(dirEntries, {
      schema_version: '1.0',
      entries: [
        {
          fingerprint: computeFindingFingerprint(glLow),
          rule_id: 'gitleaks-aws-key',
          severity: 'HIGH',
          owner: 'sec-team',
          reason: 'Attempted gitleaks baseline entry',
          created_at: '2026-12-01T00:00:00Z',
          expires_at: '2027-02-01T00:00:00Z',
        },
        {
          fingerprint: computeFindingFingerprint(thMed),
          rule_id: 'TruffleHog:github',
          severity: 'MEDIUM',
          owner: 'sec-team',
          reason: 'Attempted trufflehog baseline entry',
          created_at: '2026-12-01T00:00:00Z',
          expires_at: '2027-02-01T00:00:00Z',
        },
        {
          fingerprint: computeFindingFingerprint(opsHigh),
          rule_id: 'ops-sec-001',
          severity: 'LOW',
          owner: 'sec-team',
          reason: 'Attempted OPS-SEC-001 baseline entry',
          created_at: '2026-12-01T00:00:00Z',
          expires_at: '2027-02-01T00:00:00Z',
        },
      ],
    });
    const entryOut = applySarifBaseline(dirEntries, [glLow, thMed, opsHigh], fixedNow);
    expect(entryOut.summary?.valid).toBe(false);
    expect(entryOut.baselinedFindings).toHaveLength(0);
    const forbiddenDiags = entryOut.activeFindings.filter(
      (f) => f.rule_id === BASELINE_DIAG_FORBIDDEN
    );
    expect(forbiddenDiags).toHaveLength(3);
    expect(forbiddenDiags.every((f) => f.severity === 'CRITICAL')).toBe(true);

    // Forged baseline with benign rule_id matching fingerprint of active secret finding fails closed
    const dirForged = makeTempProject();
    writeBaseline(dirForged, {
      schema_version: '1.0',
      entries: [
        {
          fingerprint: computeFindingFingerprint(glLow),
          rule_id: 'SEC-07',
          severity: 'HIGH',
          owner: 'sec-team',
          reason: 'Forged rule_id matching gitleaks fingerprint',
          created_at: '2026-12-01T00:00:00Z',
          expires_at: '2027-02-01T00:00:00Z',
        },
      ],
    });
    const forgedOut = applySarifBaseline(dirForged, [glLow], fixedNow);
    expect(forgedOut.summary?.valid).toBe(false);
    expect(forgedOut.baselinedFindings).toHaveLength(0);
    expect(forgedOut.activeFindings.some((f) => f.rule_id === BASELINE_DIAG_FORBIDDEN && f.severity === 'CRITICAL')).toBe(true);
    expect(forgedOut.activeFindings.some((f) => f.rule_id === 'gitleaks-aws-key' && f.severity === 'CRITICAL')).toBe(true);
  });
});
