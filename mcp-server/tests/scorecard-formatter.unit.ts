// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  buildShieldsBadgeMarkdown,
  computeAuditHealthScore,
  computeCertifyHealthScore,
  computeSecurityScore,
  formatScorecardOutput,
  readPrVerdictShortSha,
  shouldUseAnsiColor,
} from '../src/cli/scorecardFormatter.js';

describe('scorecardFormatter (WS2 CLI Scorecard & Badge)', () => {
  let tmpRoot: string;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-scorecard-'));
  });

  afterEach(() => {
    delete process.env['NO_COLOR'];
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it('computes deterministic security, audit, and certify health scores', () => {
    expect(computeSecurityScore({ CRITICAL: 0, HIGH: 0, MEDIUM: 0 })).toBe(100);
    expect(computeSecurityScore({ CRITICAL: 1, HIGH: 1, MEDIUM: 2 })).toBe(40);
    expect(computeSecurityScore({ CRITICAL: 5, HIGH: 5, MEDIUM: 5 })).toBe(0);

    expect(computeAuditHealthScore({})).toBe(100);
    expect(
      computeAuditHealthScore({
        security: {
          project_path: tmpRoot,
          total_files_scanned: 4,
          findings_count: { CRITICAL: 0, HIGH: 1, MEDIUM: 1, LOW: 0 },
          findings: [],
          compliance_status: 'FAIL',
        } as never,
        pyramid: {
          pyramid_score_pct: 80,
        } as never,
        vibe: {
          score: 70,
        } as never,
        calm: {
          valid: false,
          violations: [{ code: 'C1' }, { code: 'C2' }],
        } as never,
        calm_status: 'FAILED',
      })
    ).toBe(73); // (80 + 80 + 70 + 60) / 4 = 72.5 -> 73

    expect(
      computeAuditHealthScore({
        calm: { valid: true, violations: [] } as never,
        calm_status: 'PASSED',
      })
    ).toBe(100);

    expect(
      computeAuditHealthScore({
        calm: { valid: false, violations: [{ code: 'C1' }] } as never,
        calm_status: 'SKIPPED',
      })
    ).toBe(100);

    expect(computeCertifyHealthScore({ exitCode: 0, strict: false })).toBe(100);
    expect(computeCertifyHealthScore({ exitCode: 1, strict: false })).toBe(0);
    expect(
      computeCertifyHealthScore({
        checkStatuses: { a: 'PASSED', b: 'PASSED', c: 'SKIPPED', d: 'OTHER' },
        exitCode: 0,
        strict: false,
      })
    ).toBe(100);
    expect(
      computeCertifyHealthScore({
        checkStatuses: { a: 'PASSED', b: 'PASSED', c: 'SKIPPED' },
        exitCode: 20,
        strict: true,
      })
    ).toBe(59);
    expect(
      computeCertifyHealthScore({
        checkStatuses: { a: 'PASSED', b: 'FAILED' },
        exitCode: 1,
        strict: false,
      })
    ).toBe(50);
  });

  it('reads PR verdict SHA-256 safely and ignores symlinks or corrupt JSON', () => {
    expect(readPrVerdictShortSha(tmpRoot)).toBeUndefined();

    const artifactsDir = path.join(tmpRoot, '.agents', 'artifacts');
    fs.mkdirSync(artifactsDir, { recursive: true });
    expect(readPrVerdictShortSha(tmpRoot)).toBeUndefined();
    const attestationFile = path.join(artifactsDir, 'pr_verdict_attestation.json');
    fs.writeFileSync(
      attestationFile,
      JSON.stringify({ attestation_sha256: 'ABCDEF1234567890fedcba' }),
      'utf8'
    );
    expect(readPrVerdictShortSha(tmpRoot)).toBe('abcdef123456');

    fs.writeFileSync(attestationFile, '{corrupt', 'utf8');
    expect(readPrVerdictShortSha(tmpRoot)).toBeUndefined();

    fs.writeFileSync(attestationFile, JSON.stringify({ attestation_sha256: 'short' }), 'utf8');
    expect(readPrVerdictShortSha(tmpRoot)).toBeUndefined();

    const targetFile = path.join(tmpRoot, 'outside.json');
    fs.writeFileSync(
      targetFile,
      JSON.stringify({ attestation_sha256: '1234567890abcdef123456' }),
      'utf8'
    );
    fs.unlinkSync(attestationFile);
    fs.symlinkSync(targetFile, attestationFile);
    expect(readPrVerdictShortSha(tmpRoot)).toBeUndefined();
  });

  it('builds honest badges, respects NO_COLOR/TTY, and renders bilingual scorecards', () => {
    expect(
      buildShieldsBadgeMarkdown({
        tier: 'starter',
        score: 98,
        passed: true,
        command: 'certify',
      })
    ).toBe(
      '[![QA-11X](https://img.shields.io/badge/QA--11X-Starter%20Certified%20(98%2F100)-brightgreen)](https://github.com/tecno-consultores/qa-11x)'
    );

    expect(
      buildShieldsBadgeMarkdown({
        tier: 'enterprise',
        score: 88,
        passed: true,
        command: 'audit',
      })
    ).toContain('Enterprise%20Passed%20(88%2F100)-0db7ed');

    expect(
      buildShieldsBadgeMarkdown({
        tier: 'standard',
        score: 75,
        passed: false,
        command: 'audit',
      })
    ).toContain('Standard%20Score%2075%2F100-yellow');

    expect(
      buildShieldsBadgeMarkdown({
        tier: 'standard',
        score: 40,
        passed: false,
        command: 'certify',
      })
    ).toContain('Standard%20Score%2040%2F100-red');

    expect(shouldUseAnsiColor({ isStdoutTty: true, noColor: false })).toBe(true);
    expect(shouldUseAnsiColor({ isStdoutTty: true, noColor: true })).toBe(false);
    process.env['NO_COLOR'] = '1';
    expect(shouldUseAnsiColor({ isStdoutTty: true })).toBe(false);
    delete process.env['NO_COLOR'];
    expect(shouldUseAnsiColor({ isStdoutTty: false })).toBe(false);
    expect(typeof shouldUseAnsiColor()).toBe('boolean');

    const badgeOnly = formatScorecardOutput({
      command: 'audit',
      tier: 'standard',
      score: 100,
      passed: true,
      exitCode: 0,
      metricsLines: ['Security: scanned=1 | CRITICAL=0 HIGH=0 MEDIUM=0'],
      lang: 'en',
      useColor: true,
      mode: 'badge',
    });
    expect(badgeOnly.startsWith('[![QA-11X](')).toBe(true);
    expect(badgeOnly).not.toContain('\u001b[');

    const shareColored = formatScorecardOutput({
      command: 'certify',
      tier: 'enterprise',
      score: 95,
      passed: true,
      exitCode: 0,
      metricsLines: ['Checks: passed=11 failed=0 skipped=0'],
      verdictSha: 'abcdef123456',
      lang: 'en',
      useColor: true,
      mode: 'share',
    });
    expect(shareColored).toContain('\u001b[');
    expect(shareColored).toContain('QA-11X Agentic Health Scorecard');
    expect(shareColored).toContain('PR Verdict SHA-256: abcdef123456');

    const sharePlainEs = formatScorecardOutput({
      command: 'audit',
      tier: 'standard',
      score: 40,
      passed: false,
      exitCode: 1,
      metricsLines: ['Security: scanned=2 | CRITICAL=1 HIGH=1 MEDIUM=2'],
      lang: 'es',
      useColor: false,
      mode: 'share',
    });
    expect(sharePlainEs).not.toContain('\u001b[');
    expect(sharePlainEs).toContain('QA-11X Tarjeta de Salud Agéntica');
    expect(sharePlainEs).toContain('Estado: FALLIDO (exit 1)');
    expect(sharePlainEs).toContain('PR Verdict SHA-256: n/a');

    const sharePassEs = formatScorecardOutput({
      command: 'certify',
      tier: 'standard',
      score: 100,
      passed: true,
      exitCode: 0,
      metricsLines: ['Checks: passed=11 failed=0 skipped=0'],
      lang: 'es',
      useColor: false,
      mode: 'share',
    });
    expect(sharePassEs).toContain('Estado: APROBADO (exit 0)');
  });
});
