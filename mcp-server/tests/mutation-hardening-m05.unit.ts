// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  BASELINE_DIAG_EXPIRED,
  BASELINE_DIAG_FORBIDDEN,
  BASELINE_DIAG_INVALID,
  applySarifBaseline,
  computeFindingFingerprint,
} from '../src/security/sarifBaseline.js';
import { certify11xGate } from '../src/tools/certify-gate.js';
import {
  findDuplicateKeysInText,
  isDeploymentEnvTemplate,
  isJsoncFile,
  stripJsoncCommentsAndTrailingCommas,
} from '../src/tools/certify/jsonAndExamples.js';
import { ALL_GATE_CHECK_KEYS, buildSkippedRemediations } from '../src/tools/certify/shared.js';
import { isAuditorSelfDefinition } from '../src/tools/security-auditor/shared.js';
import { ingestExternalSarifReports } from '../src/utils/sarifIngester.js';
import type { SecurityFinding } from '../src/types.js';

function writeRel(root: string, rel: string, content: string): string {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf-8');
  return full;
}

describe('M-05 L08 Mutation Hardening: sarifBaseline, sarifIngester & certify-gate security', () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-m05-mut-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('kills sarifBaseline mutants: secret rules, JSON primitives/arrays, schema boundaries & diagnostics', () => {
    const mkFinding = (overrides: Partial<SecurityFinding>): SecurityFinding => ({
      rule_id: 'CUSTOM-01',
      stig_owasp_ref: 'ASVS-5.0-V1',
      severity: 'HIGH',
      file: 'src/app.ts',
      line: 10,
      message: 'msg',
      remediation: 'fix',
      fingerprint: 'a'.repeat(64),
      ...overrides,
    });

    // Missing baseline -> promotes secret rules (whitespace/segment normalized) to CRITICAL, keeps active: true
    const gitleaksFinding = mkFinding({ rule_id: '  gitleaks-generic-api-key  ', severity: 'MEDIUM' });
    const truffleFinding = mkFinding({ rule_id: ' :: trufflehog-aws :: ', severity: 'LOW' });
    const opsSecFinding = mkFinding({ rule_id: '  ops-sec-001  ', severity: 'HIGH' });
    const normalFinding = mkFinding({ rule_id: 'CUSTOM-NONSECRET', severity: 'MEDIUM' });
    const missing = applySarifBaseline(tmpDir, [gitleaksFinding, truffleFinding, opsSecFinding, normalFinding]);
    expect(missing.present).toBe(false);
    expect(missing.activeFindings[0]?.severity).toBe('CRITICAL');
    expect(missing.activeFindings[1]?.severity).toBe('CRITICAL');
    expect(missing.activeFindings[2]?.severity).toBe('CRITICAL');
    expect(missing.activeFindings[3]?.severity).toBe('MEDIUM');

    // Non-object roots (array, primitive, null) -> invalid baseline (HIGH diagnostic, valid: false)
    for (const badRoot of ['[]', '42', 'null', '"str"']) {
      writeRel(tmpDir, '.agents/sarif-baseline.json', badRoot);
      const res = applySarifBaseline(tmpDir, [normalFinding]);
      expect(res.present).toBe(true);
      expect(res.summary?.valid).toBe(false);
      const diag = res.activeFindings.find((f) => f.rule_id === BASELINE_DIAG_INVALID);
      expect(diag?.severity).toBe('HIGH');
    }

    // Duplicate key nested after primitives & arrays -> strict duplicate key rejection
    writeRel(
      tmpDir,
      '.agents/sarif-baseline.json',
      '{\n  "schema_version": "1.0",\n  "flags": [true, false, 123, null],\n  "entries": [{"a": 1, "a": 2}]\n}\n'
    );
    const dupRes = applySarifBaseline(tmpDir, [normalFinding]);
    expect(dupRes.summary?.valid).toBe(false);
    expect(dupRes.activeFindings.some((f) => f.rule_id === BASELINE_DIAG_INVALID && f.severity === 'HIGH')).toBe(true);

    // Schema field validation boundaries: bad fingerprint, blank rule_id/owner, reason length 7 vs 8, numeric/bool types
    const now = new Date('2026-12-18T12:00:00Z');
    const created = '2026-12-01T00:00:00Z';
    const future = '2027-01-15T00:00:00Z';
    const past = '2026-12-10T00:00:00Z';
    const fpValid = 'd'.repeat(64);
    const fpSecret = 'b'.repeat(64);
    writeRel(
      tmpDir,
      '.agents/sarif-baseline.json',
      JSON.stringify({
        schema_version: '1.0',
        entries: [
          {
            fingerprint: 12345,
            rule_id: '   ',
            severity: 99,
            owner: '   ',
            reason: '  1234567  ',
            created_at: created,
            expires_at: future,
          },
          {
            fingerprint: fpSecret,
            rule_id: '  gitleaks-token  ',
            severity: '  high  ',
            owner: 'sec-team',
            reason: '12345678',
            created_at: created,
            expires_at: future,
          },
          {
            fingerprint: 'c'.repeat(64),
            rule_id: 'CUSTOM-01',
            severity: true,
            owner: 'dev-team',
            reason: '12345678',
            created_at: created,
            expires_at: past,
          },
          {
            fingerprint: 'e'.repeat(64),
            rule_id: 'CUSTOM-EXPIRED',
            severity: '  medium  ',
            owner: 'dev-team',
            reason: '12345678',
            created_at: created,
            expires_at: past,
          },
          {
            fingerprint: fpValid,
            rule_id: 'CUSTOM-02',
            severity: '  medium  ',
            owner: 'dev-team',
            reason: '12345678',
            created_at: created,
            expires_at: future,
          },
        ],
      })
    );
    const secretLow = mkFinding({
      rule_id: '  gitleaks-token  ',
      severity: 'MEDIUM',
      fingerprint: fpSecret,
    });
    const suppressable = mkFinding({
      rule_id: 'CUSTOM-02',
      severity: 'MEDIUM',
      fingerprint: fpValid,
    });
    const applied = applySarifBaseline(tmpDir, [secretLow, suppressable], now);
    expect(applied.present).toBe(true);
    expect(applied.summary?.baselined_count).toBe(1);
    expect(applied.baselinedFindings).toHaveLength(1);
    const invalidDiag = applied.activeFindings.find((f) => f.rule_id === BASELINE_DIAG_INVALID);
    expect(invalidDiag?.severity).toBe('HIGH');
    expect(invalidDiag?.message).toContain('fingerprint must be 64-hex');
    expect(invalidDiag?.message).toContain('rule_id must be non-empty');
    expect(invalidDiag?.message).toContain('owner must be non-empty');
    expect(invalidDiag?.message).toContain('reason must be >= 8 chars');

    const forbiddenDiag = applied.activeFindings.find((f) => f.rule_id === BASELINE_DIAG_FORBIDDEN);
    expect(forbiddenDiag?.severity).toBe('CRITICAL');

    const expiredDiag = applied.activeFindings.find((f) => f.rule_id === BASELINE_DIAG_EXPIRED);
    expect(expiredDiag?.severity).toBe('HIGH');

    const activeSecret = applied.activeFindings.find((f) => f.fingerprint === fpSecret);
    expect(activeSecret?.severity).toBe('CRITICAL');

    // Fingerprint computation fallback when absent/invalid
    const derived = computeFindingFingerprint(mkFinding({ fingerprint: 'short' }));
    expect(derived).toMatch(/^[0-9a-f]{64}$/);
  });

  it('kills sarifIngester mutants: CVSS boundaries, tags, levels, tool names, URIs, suppressions & sorting', () => {
    const sarifDir = path.join(tmpDir, '.agents', '.cache', 'sarif');
    fs.mkdirSync(sarifDir, { recursive: true });
    writeRel(tmpDir, 'src/app.ts', 'const x = 1;\n');
    writeRel(tmpDir, '.agents/.cache/sarif/notes.txt', 'ignored non-sarif');

    const makeSarif = (toolName: string, rules: unknown[], results: unknown[]): string =>
      JSON.stringify({
        version: '2.1.0',
        runs: [{ tool: { driver: { name: toolName, rules } }, results }],
      });

    writeRel(
      tmpDir,
      '.agents/.cache/sarif/b-second.sarif',
      makeSarif(
        '  Semgrep OSS  ',
        [
          { id: '   ' },
          null,
          { id: 'R-HELP', help: { text: 'Use help text' }, shortDescription: { text: 'Short desc' } },
          { id: 'R-SHORT', shortDescription: { text: 'Only short desc' } },
        ],
        [
          {
            ruleId: 'R-HELP',
            level: '  warning  ',
            kind: '  FAIL  ',
            message: { text: 'cvss 9.0 exact' },
            properties: { 'security-severity': ' 9.0 ' },
            locations: [{ physicalLocation: { artifactLocation: { uri: '  src/app.ts  ' }, region: { startLine: 1 } } }],
            suppressions: [null, { status: '  rejected  ' }],
          },
          {
            ruleId: 'R-SHORT',
            level: '   ',
            kind: '   ',
            message: { text: 'cvss 7.0 exact' },
            properties: { 'security-severity': 7.0 },
            locations: [{ physicalLocation: { artifactLocation: { uri: 'src/app.ts' }, region: { startLine: 0 } } }],
            suppressions: [],
          },
          {
            ruleId: 'R-MED',
            message: { text: 'cvss 4.0 exact' },
            properties: { 'security-severity': 4.0 },
            locations: [],
          },
          {
            ruleId: 'R-LOW',
            message: { text: 'cvss 3.9 exact' },
            properties: { 'security-severity': '3.9' },
            locations: 'not-an-array',
          },
          {
            ruleId: 'R-TAG',
            message: { text: 'tag severity with whitespace & non-matching first tag' },
            properties: {
              'security-severity': '   ',
              tags: ['category:security', '  severity:high  '],
            },
            locations: [{ physicalLocation: { artifactLocation: { uri: 'src/app.ts' }, region: { startLine: 5 } } }],
          },
          {
            ruleId: 'R-PROP-SEV',
            message: { text: 'padded properties.severity' },
            properties: { severity: '  critical  ' },
            locations: [{ physicalLocation: { artifactLocation: { uri: 'src/app.ts' }, region: { startLine: 2 } } }],
          },
          {
            ruleId: 'R-PASS-SKIP',
            kind: '  pass  ',
            message: { text: 'must skip non-fail kind' },
          },
          {
            ruleId: 'R-SUPP-ACCEPTED',
            message: { text: 'must skip accepted suppression' },
            suppressions: [{ status: '  accepted  ' }],
          },
          {
            ruleId: 'R-SUPP-DEFAULT',
            message: { text: 'must skip default accepted suppression' },
            suppressions: [{}],
          },
          {
            ruleId: 'R-BAD-URI-NUL',
            message: { text: 'nul byte uri' },
            locations: [{ physicalLocation: { artifactLocation: { uri: 'src/\0evil.ts' } } }],
          },
          {
            ruleId: 'R-BAD-URI-DOT',
            message: { text: 'dot uri' },
            locations: [{ physicalLocation: { artifactLocation: { uri: '.' } } }],
          },
          {
            ruleId: 'R-BAD-URI-UP',
            message: { text: 'dotdot uri' },
            locations: [{ physicalLocation: { artifactLocation: { uri: '..' } } }],
          },
          {
            ruleId: 'R-BAD-URI-BLANK',
            message: { text: 'blank uri' },
            locations: [{ physicalLocation: { artifactLocation: { uri: '   ' } } }],
          },
        ]
      )
    );

    writeRel(
      tmpDir,
      '.agents/.cache/sarif/a-first.sarif',
      JSON.stringify({
        version: '2.1.0',
        runs: [
          {
            tool: { driver: { name: 'Trivy Scanner' } },
            results: [{ ruleId: 'TR-1', level: 'note', message: { text: 'trivy note' } }],
          },
          {
            tool: { driver: { name: 'GitHub CodeQL' } },
            results: [{ ruleId: 'CQ-1', level: 'warning', message: { text: 'codeql warn' } }],
          },
          {
            tool: { driver: { name: 'Bandit Python' } },
            results: [{ ruleId: 'BD-1', level: 'error', message: { text: 'bandit err' } }],
          },
          {
            tool: { driver: { name: '  Custom  Tool!! ' } },
            results: [{ ruleId: 'CT-1', level: 'warning', message: { text: 'custom tool' } }],
          },
          {
            tool: { driver: { name: '   ' } },
            results: [{ ruleId: 'EX-1', level: 'warning', message: { text: 'fallback external' } }],
          },
          {
            tool: {},
            results: [{ ruleId: 'ND-1', message: { text: 'missing driver' } }],
          },
        ],
      })
    );

    const ingested = ingestExternalSarifReports(tmpDir);
    expect(ingested.files_ingested).toEqual([
      '.agents/.cache/sarif/a-first.sarif',
      '.agents/.cache/sarif/b-second.sarif',
    ]);

    const byRule = new Map(ingested.findings.map((f) => [f.rule_id, f]));
    expect(byRule.get('SARIF:semgrep:R-HELP')?.severity).toBe('CRITICAL');
    expect(byRule.get('SARIF:semgrep:R-HELP')?.remediation).toBe('Use help text');
    expect(byRule.get('SARIF:semgrep:R-HELP')?.line).toBe(1);
    expect(byRule.get('SARIF:semgrep:R-HELP')?.file).toBe('src/app.ts');

    expect(byRule.get('SARIF:semgrep:R-SHORT')?.severity).toBe('HIGH');
    expect(byRule.get('SARIF:semgrep:R-SHORT')?.remediation).toBe('Only short desc');
    expect(byRule.get('SARIF:semgrep:R-SHORT')?.line).toBe(1);

    expect(byRule.get('SARIF:semgrep:R-MED')?.severity).toBe('MEDIUM');
    expect(byRule.get('SARIF:semgrep:R-LOW')?.severity).toBe('LOW');
    expect(byRule.get('SARIF:semgrep:R-TAG')?.severity).toBe('HIGH');
    expect(byRule.get('SARIF:semgrep:R-TAG')?.line).toBe(5);
    expect(byRule.get('SARIF:semgrep:R-PROP-SEV')?.severity).toBe('CRITICAL');

    expect(byRule.has('SARIF:semgrep:R-PASS-SKIP')).toBe(false);
    expect(byRule.has('SARIF:semgrep:R-SUPP-ACCEPTED')).toBe(false);
    expect(byRule.has('SARIF:semgrep:R-SUPP-DEFAULT')).toBe(false);

    for (const badRule of ['R-BAD-URI-NUL', 'R-BAD-URI-DOT', 'R-BAD-URI-UP', 'R-BAD-URI-BLANK']) {
      expect(byRule.get(`SARIF:semgrep:${badRule}`)?.file).toBe('unknown');
    }

    expect(byRule.get('SARIF:trivy:TR-1')?.severity).toBe('LOW');
    expect(byRule.get('SARIF:codeql:CQ-1')?.severity).toBe('MEDIUM');
    expect(byRule.get('SARIF:bandit:BD-1')?.severity).toBe('HIGH');
    expect(byRule.has('SARIF:custom-tool:CT-1')).toBe(true);
    expect(byRule.has('SARIF:a-first:EX-1')).toBe(true);
    expect(byRule.has('SARIF:a-first:ND-1')).toBe(true);

    // Symlinked sarif dir -> skipped, empty findings
    const symProj = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-m05-sym-'));
    try {
      fs.mkdirSync(path.join(symProj, '.agents', '.cache'), { recursive: true });
      fs.symlinkSync(sarifDir, path.join(symProj, '.agents', '.cache', 'sarif'));
      const symRes = ingestExternalSarifReports(symProj);
      expect(symRes.files_ingested).toEqual([]);
      expect(symRes.findings).toEqual([]);
      expect(symRes.skipped_files).toEqual(['.agents/.cache/sarif']);
    } finally {
      fs.rmSync(symProj, { recursive: true, force: true });
    }
  });

  it('kills certify-gate JSON/JSONC integrity & unmerged example mutants', async () => {
    writeRel(
      tmpDir,
      'complex-ok.json',
      '{\n  "key\\"1"   : "val\\"1",\n  "outer": "inner",\n  "inner": [{"outer": 1}, {"outer": 2}],\n  "nested": {"x": 1},\n  "x": [1, 2, {"y": "z"}]\n}\n'
    );
    writeRel(
      tmpDir,
      'tsconfig.custom.json',
      '{\n  /* block comment */\n  "compilerOptions": {\n    "paths": ["a\\"b", "c", ],\n    "strict": true,\n  },\n} // eof comment without newline'
    );
    writeRel(tmpDir, '.vscode/settings.json', '{\n  "editor.tabSize": 2,\n}\n');
    const okGate = await certify11xGate(tmpDir, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
    });
    expect(okGate.check_statuses?.json_integrity).toBe('PASSED');
    expect(okGate.check_statuses?.zero_unmerged_examples).toBe('PASSED');

    writeRel(tmpDir, 'dup-escaped.json', '{"k\\"1"   : 1, "k\\"1": 2}\n');
    const dupGate = await certify11xGate(tmpDir, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
    });
    expect(dupGate.check_statuses?.json_integrity).toBe('FAILED');
    expect(dupGate.blockers.some((b) => b.includes('dup-escaped.json'))).toBe(true);
    fs.unlinkSync(path.join(tmpDir, 'dup-escaped.json'));

    writeRel(tmpDir, 'Makefile.example', 'all:\n\t@true\n');
    const exGate = await certify11xGate(tmpDir, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
    });
    expect(exGate.check_statuses?.zero_unmerged_examples).toBe('FAILED');
  });

  it('verifies modular certify sub-module exports, self-definition guard, and missing-dir contract', async () => {
    expect(isDeploymentEnvTemplate('.env.example')).toBe(true);
    expect(isDeploymentEnvTemplate('prod.env.example')).toBe(true);
    expect(isDeploymentEnvTemplate('Makefile.example')).toBe(false);
    expect(isJsoncFile('tsconfig.build.json')).toBe(true);
    expect(isJsoncFile('sub/.vscode/tasks.json')).toBe(true);
    expect(isJsoncFile('package.json')).toBe(false);
    expect(findDuplicateKeysInText('{"a":1,"b":2}')).toEqual([]);
    expect(findDuplicateKeysInText('{"a":1,"a":2}')).toEqual(['a']);
    expect(JSON.parse(stripJsoncCommentsAndTrailingCommas('{"a":1,/*c*/}\n'))).toEqual({ a: 1 });
    expect(buildSkippedRemediations([])).toBeUndefined();
    expect(buildSkippedRemediations(['unknown_key'])).toBeUndefined();
    expect(buildSkippedRemediations(['orm_alembic_parity'])?.orm_alembic_parity).toContain('SQLAlchemy');

    expect(isAuditorSelfDefinition('mcp-server/src/tools/certify/astTopology.ts')).toBe(true);
    expect(isAuditorSelfDefinition('mcp-server/src/tools/other/userApp.ts')).toBe(false);

    const missing = await certify11xGate(path.join(tmpDir, 'absent-workspace'));
    expect(missing.gate_passed).toBe(false);
    expect(missing.effective_tier).toBe('standard');
    expect(missing.tier_confirmed_by_user).toBe(false);
    expect(missing.skipped_checks).toEqual([...ALL_GATE_CHECK_KEYS]);
    expect(missing.blockers).toHaveLength(1);
  });
});
