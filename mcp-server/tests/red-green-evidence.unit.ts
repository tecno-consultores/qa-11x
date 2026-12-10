// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import type { execFileSync } from 'node:child_process';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  QA_EVIDENCE_REL_PATH,
  checkRedGreenEvidenceForDirtyCode,
  recordQaStageEvidence,
  recordRedPhaseEvidence,
} from '../src/services/qa-evidence.js';
import { buildQa11xConfigV3Payload, readQa11xConfig } from '../src/services/qa11xConfig.js';
import { certify11xGate } from '../src/tools/certify-gate.js';
import { runCertifyCli } from '../src/cli/certify-cli.js';
import { registerQaGovernanceTools } from '../src/server/coreToolsRegistry.js';
import { GitHubFetcher } from '../src/services/github-fetcher.js';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { CertifyGateInputSchema } from '../src/types.js';

interface EvidenceFileShape {
  version: number;
  stages: Record<string, { fingerprint: string; recorded_at: string }>;
  red_verified?: Record<
    string,
    { fingerprint: string; recorded_at: string; failed_count: number; head_sha?: string }
  >;
}

function createMockGitSync(
  statusOutput: string,
  headSha: string | null = 'commit-aaa111'
): typeof execFileSync {
  return ((cmd: string, args?: readonly string[]) => {
    const isGit = path.basename(cmd) === 'git';
    if (isGit && args?.includes('status')) {
      return statusOutput;
    }
    if (isGit && args?.[0] === 'rev-parse') {
      if (headSha === null) {
        throw new Error('ambiguous argument HEAD');
      }
      return `${headSha}\n`;
    }
    return '';
  }) as unknown as typeof execFileSync;
}

function readEvidenceJson(projectDir: string): EvidenceFileShape {
  return JSON.parse(
    fs.readFileSync(path.join(projectDir, QA_EVIDENCE_REL_PATH), 'utf8')
  ) as EvidenceFileShape;
}

function writeEvidenceJson(projectDir: string, doc: EvidenceFileShape): void {
  const target = path.join(projectDir, QA_EVIDENCE_REL_PATH);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, JSON.stringify(doc, null, 2), 'utf8');
}

function setupCompliantGitProject(dir: string): void {
  fs.mkdirSync(path.join(dir, '.git'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'graphify-out'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'src', 'app.ts'), 'export const value = 1;\n', 'utf8');
  fs.writeFileSync(path.join(dir, 'TESTING.md'), '# Testing\nCoverage >= 95%\n', 'utf8');
  fs.writeFileSync(path.join(dir, 'CHANGELOG.md'), '# Changelog\n\n## [Unreleased]\n- Update\n', 'utf8');
  fs.writeFileSync(path.join(dir, 'SECURITY.md'), '# Security\n', 'utf8');
  fs.writeFileSync(path.join(dir, '.npmrc'), 'ignore-scripts=true\n', 'utf8');
  fs.writeFileSync(
    path.join(dir, 'graphify-out', 'graph.json'),
    JSON.stringify({ nodes: [{ id: 'src/app.ts', source_file: 'src/app.ts' }], links: [] }),
    'utf8'
  );
}

describe('Cryptographic RED->GREEN Evidence Gate (.agents/.qa-evidence.json)', () => {
  let tmpDir: string;
  let homeDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-red-green-'));
    homeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-red-green-home-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
    fs.rmSync(homeDir, { recursive: true, force: true });
  });

  it('recordRedPhaseEvidence persists head_sha (including UNBORN_HEAD fallback), fingerprint, and failed_count', () => {
    setupCompliantGitProject(tmpDir);
    const dirtyGit = createMockGitSync(' M src/app.ts\n', 'sha-head-1');

    recordRedPhaseEvidence(tmpDir, 'unit', 2, dirtyGit);
    const stamped = readEvidenceJson(tmpDir);
    expect(stamped.red_verified?.unit?.head_sha).toBe('sha-head-1');
    expect(stamped.red_verified?.unit?.failed_count).toBe(2);
    expect(stamped.red_verified?.unit?.fingerprint).toMatch(/^[0-9a-f]{64}$/);

    const unbornGit = createMockGitSync(' M src/app.ts\n', null);
    recordRedPhaseEvidence(tmpDir, 'integration', 1, unbornGit);
    const unbornStamped = readEvidenceJson(tmpDir);
    expect(unbornStamped.red_verified?.integration?.head_sha).toBe('UNBORN_HEAD');
  });

  it('checkRedGreenEvidenceForDirtyCode returns SKIPPED for non-git, clean trees, and docs-only trees', () => {
    expect(checkRedGreenEvidenceForDirtyCode(tmpDir).status).toBe('SKIPPED');

    setupCompliantGitProject(tmpDir);
    const cleanGit = createMockGitSync('', 'sha-clean');
    expect(checkRedGreenEvidenceForDirtyCode(tmpDir, cleanGit)).toEqual({
      passed: false,
      status: 'SKIPPED',
      blockers: [],
    });

    const docsOnlyGit = createMockGitSync(' M README.md\n', 'sha-docs');
    expect(checkRedGreenEvidenceForDirtyCode(tmpDir, docsOnlyGit).status).toBe('SKIPPED');
  });

  it('checkRedGreenEvidenceForDirtyCode rejects missing, stale-HEAD, legacy, zero-failure, and non-transitioned stamps', () => {
    setupCompliantGitProject(tmpDir);
    const dirtyGit = createMockGitSync(' M src/app.ts\n', 'sha-current');

    // 1. Missing .qa-evidence.json
    const missingRes = checkRedGreenEvidenceForDirtyCode(tmpDir, dirtyGit);
    expect(missingRes.status).toBe('FAILED');
    expect(missingRes.blockers[0]).toContain('expect_red=true');

    // 2. Stale RED stamp from a previous commit
    const prevCommitGit = createMockGitSync(' M src/app.ts\n', 'sha-previous');
    recordRedPhaseEvidence(tmpDir, 'unit', 1, prevCommitGit);
    fs.writeFileSync(path.join(tmpDir, 'src', 'app.ts'), 'export const value = 2;\n', 'utf8');
    recordQaStageEvidence(tmpDir, 'unit', 'PASSED', dirtyGit);
    const staleHeadRes = checkRedGreenEvidenceForDirtyCode(tmpDir, dirtyGit);
    expect(staleHeadRes.status).toBe('FAILED');
    expect(staleHeadRes.blockers[0]).toContain('obsoleto');

    // 3. Legacy RED stamp missing head_sha
    const legacyDoc = readEvidenceJson(tmpDir);
    delete legacyDoc.red_verified?.unit?.head_sha;
    writeEvidenceJson(tmpDir, legacyDoc);
    const legacyRes = checkRedGreenEvidenceForDirtyCode(tmpDir, dirtyGit);
    expect(legacyRes.status).toBe('FAILED');
    expect(legacyRes.blockers[0]).toContain('obsoleto');

    // 4. RED stamp with failed_count <= 0
    writeEvidenceJson(tmpDir, {
      version: 1,
      stages: legacyDoc.stages,
      red_verified: {
        unit: {
          fingerprint: 'CLEAN_HEAD',
          recorded_at: '2026-11-30T10:00:00.000Z',
          failed_count: 0,
          head_sha: 'sha-current',
        },
      },
    });
    expect(checkRedGreenEvidenceForDirtyCode(tmpDir, dirtyGit).status).toBe('FAILED');

    // 5. RED on current HEAD with missing GREEN stage
    writeEvidenceJson(tmpDir, { version: 1, stages: {} });
    recordRedPhaseEvidence(tmpDir, 'unit', 1, dirtyGit);
    const noGreenRes = checkRedGreenEvidenceForDirtyCode(tmpDir, dirtyGit);
    expect(noGreenRes.status).toBe('FAILED');
    expect(noGreenRes.blockers[0]).toContain('GREEN');

    // 6. GREEN has same fingerprint as RED (no code change between RED and GREEN)
    recordQaStageEvidence(tmpDir, 'unit', 'PASSED', dirtyGit);
    const sameFpRes = checkRedGreenEvidenceForDirtyCode(tmpDir, dirtyGit);
    expect(sameFpRes.status).toBe('FAILED');
    expect(sameFpRes.blockers[0]).toContain('cambio');

    // 7. Code edited after GREEN -> GREEN fingerprint stale
    fs.writeFileSync(path.join(tmpDir, 'src', 'app.ts'), 'export const value = 3;\n', 'utf8');
    const staleGreenRes = checkRedGreenEvidenceForDirtyCode(tmpDir, dirtyGit);
    expect(staleGreenRes.status).toBe('FAILED');
    expect(staleGreenRes.blockers[0]).toContain('GREEN');

    // 8. Inverted timestamp (GREEN recorded before RED)
    recordQaStageEvidence(tmpDir, 'unit', 'PASSED', dirtyGit);
    const invDoc = readEvidenceJson(tmpDir);
    if (invDoc.red_verified?.unit && invDoc.stages.unit) {
      invDoc.red_verified.unit.recorded_at = '2026-11-30T12:00:00.000Z';
      invDoc.stages.unit.recorded_at = '2026-11-30T11:59:59.000Z';
    }
    writeEvidenceJson(tmpDir, invDoc);
    const invertedRes = checkRedGreenEvidenceForDirtyCode(tmpDir, dirtyGit);
    expect(invertedRes.status).toBe('FAILED');
    expect(invertedRes.blockers[0]).toContain('posterior');

    // 9. Invalid timestamp (NaN) and non-string timestamp
    if (invDoc.stages.unit) {
      invDoc.stages.unit.recorded_at = 'not-a-timestamp';
    }
    writeEvidenceJson(tmpDir, invDoc);
    expect(checkRedGreenEvidenceForDirtyCode(tmpDir, dirtyGit).status).toBe('FAILED');

    // 10. Malformed empty red fingerprint & non-string recorded_at & array red_verified rejected
    const malformedTarget = path.join(tmpDir, QA_EVIDENCE_REL_PATH);
    fs.writeFileSync(
      malformedTarget,
      JSON.stringify({
        version: 1,
        stages: invDoc.stages,
        red_verified: {
          unit: { fingerprint: '', recorded_at: 12345, failed_count: 1, head_sha: 'sha-current' },
        },
      }),
      'utf8'
    );
    expect(checkRedGreenEvidenceForDirtyCode(tmpDir, dirtyGit).status).toBe('FAILED');

    fs.writeFileSync(
      malformedTarget,
      JSON.stringify({ version: 1, stages: invDoc.stages, red_verified: ['bad'] }),
      'utf8'
    );
    expect(checkRedGreenEvidenceForDirtyCode(tmpDir, dirtyGit).status).toBe('FAILED');

    // 11. Invalid / prototype-polluting stage names ignored by recordRedPhaseEvidence
    recordRedPhaseEvidence(tmpDir, '__proto__', 1, dirtyGit);
    recordRedPhaseEvidence(tmpDir, 'constructor', 1, dirtyGit);
    recordRedPhaseEvidence(tmpDir, 'unknown-stage', 1, dirtyGit);
    const afterBadStages = JSON.parse(fs.readFileSync(malformedTarget, 'utf8')) as Record<string, unknown>;
    expect(afterBadStages.red_verified).toEqual(['bad']);

    // 12. Same-millisecond timestamp equality passes cleanly
    writeEvidenceJson(tmpDir, { version: 1, stages: {} });
    recordRedPhaseEvidence(tmpDir, 'unit', 1, dirtyGit);
    fs.writeFileSync(path.join(tmpDir, 'src', 'app.ts'), 'export const value = 4;\n', 'utf8');
    recordQaStageEvidence(tmpDir, 'unit', 'PASSED', dirtyGit);
    const sameMsDoc = readEvidenceJson(tmpDir);
    const exactIso = '2026-11-30T15:00:00.000Z';
    if (sameMsDoc.red_verified?.unit && sameMsDoc.stages.unit) {
      sameMsDoc.red_verified.unit.recorded_at = exactIso;
      sameMsDoc.stages.unit.recorded_at = exactIso;
    }
    writeEvidenceJson(tmpDir, sameMsDoc);
    expect(checkRedGreenEvidenceForDirtyCode(tmpDir, dirtyGit).status).toBe('PASSED');

    // 13. Symlink .agents/.qa-evidence.json is refused safely on recordRedPhaseEvidence (R-051) and fails closed on checkRedGreenEvidenceForDirtyCode
    const outsideFile = path.join(homeDir, 'outside.json');
    fs.writeFileSync(outsideFile, '{}', 'utf8');
    fs.rmSync(malformedTarget, { force: true });
    fs.symlinkSync(outsideFile, malformedTarget);
    expect(() => recordRedPhaseEvidence(tmpDir, 'unit', 1, dirtyGit)).not.toThrow();
    expect(fs.readFileSync(outsideFile, 'utf8')).toBe('{}');
    expect(() => checkRedGreenEvidenceForDirtyCode(tmpDir, dirtyGit)).toThrow(/symlink/i);
    fs.rmSync(malformedTarget, { force: true });
  });

  it('verifies nominal RED->GREEN transitions, CLEAN_HEAD->fix, ci/all fan-out, and integration stage isolation', () => {
    setupCompliantGitProject(tmpDir);
    const dirtyGit = createMockGitSync(' M src/app.ts\n', 'sha-nominal');

    // Nominal unit RED (FP1) -> fix -> unit GREEN (FP2)
    recordRedPhaseEvidence(tmpDir, 'unit', 1, dirtyGit);
    fs.writeFileSync(path.join(tmpDir, 'src', 'app.ts'), 'export const value = 42;\n', 'utf8');
    recordQaStageEvidence(tmpDir, 'unit', 'PASSED', dirtyGit);
    expect(checkRedGreenEvidenceForDirtyCode(tmpDir, dirtyGit)).toEqual({
      passed: true,
      status: 'PASSED',
      blockers: [],
    });

    // CLEAN_HEAD RED -> fix -> ci/all GREEN
    writeEvidenceJson(tmpDir, { version: 1, stages: {} });
    const cleanGit = createMockGitSync('', 'sha-nominal');
    recordRedPhaseEvidence(tmpDir, 'unit', 1, cleanGit);
    expect(readEvidenceJson(tmpDir).red_verified?.unit?.fingerprint).toBe('CLEAN_HEAD');
    fs.writeFileSync(path.join(tmpDir, 'src', 'app.ts'), 'export const value = 99;\n', 'utf8');
    recordQaStageEvidence(tmpDir, 'ci', 'PASSED', dirtyGit);
    expect(checkRedGreenEvidenceForDirtyCode(tmpDir, dirtyGit).status).toBe('PASSED');

    // Stage isolation: integration RED is NOT satisfied by unit GREEN alone, but IS satisfied by integration or all GREEN
    writeEvidenceJson(tmpDir, { version: 1, stages: {} });
    recordRedPhaseEvidence(tmpDir, 'integration', 1, dirtyGit);
    fs.writeFileSync(path.join(tmpDir, 'src', 'app.ts'), 'export const value = 100;\n', 'utf8');
    recordQaStageEvidence(tmpDir, 'unit', 'PASSED', dirtyGit);
    expect(checkRedGreenEvidenceForDirtyCode(tmpDir, dirtyGit).status).toBe('FAILED');

    recordQaStageEvidence(tmpDir, 'all', 'PASSED', dirtyGit);
    expect(checkRedGreenEvidenceForDirtyCode(tmpDir, dirtyGit).status).toBe('PASSED');
  });

  it('reads and preserves requireRedGreenEvidence in qa11xConfig v3 without altering legacy configs', () => {
    expect(readQa11xConfig(tmpDir).requireRedGreenEvidence).toBe(false);

    fs.writeFileSync(
      path.join(tmpDir, '.qa-11x.json'),
      JSON.stringify({ schemaVersion: 3, tier: 'standard', requireRedGreenEvidence: true }),
      'utf8'
    );
    const loadedTrue = readQa11xConfig(tmpDir);
    expect(loadedTrue.requireRedGreenEvidence).toBe(true);

    const preserved = buildQa11xConfigV3Payload({
      tier: 'standard',
      tierConfirmedByUser: true,
      lang: 'auto',
      stacks: ['node-backend'],
      existingRaw: loadedTrue.raw,
    });
    expect(preserved.canonical.requireRedGreenEvidence).toBe(true);

    const overridden = buildQa11xConfigV3Payload({
      tier: 'standard',
      tierConfirmedByUser: true,
      lang: 'auto',
      stacks: ['node-backend'],
      requireRedGreenEvidence: false,
      existingRaw: loadedTrue.raw,
    });
    expect(overridden.canonical.requireRedGreenEvidence).toBe(false);

    const forced = buildQa11xConfigV3Payload({
      tier: 'standard',
      tierConfirmedByUser: true,
      lang: 'auto',
      stacks: ['node-backend'],
      existingRaw: loadedTrue.raw,
      force: true,
    });
    expect(forced.canonical.requireRedGreenEvidence).toBeUndefined();
    expect(forced.serialized).not.toContain('requireRedGreenEvidence');
  });

  it('enforces opt-in precedence in certify11xGate without breaking --strict defaults', async () => {
    setupCompliantGitProject(tmpDir);
    const dirtyGit = createMockGitSync(' M src/app.ts\n', 'sha-gate');
    recordQaStageEvidence(tmpDir, 'lint', 'PASSED', dirtyGit);
    recordQaStageEvidence(tmpDir, 'unit', 'PASSED', dirtyGit);

    // 1. Default (opt-out): red_green_evidence_verified absent from checks and check_statuses
    const defaultGate = await certify11xGate(tmpDir, { execFileSyncFn: dirtyGit });
    expect(defaultGate.gate_passed).toBe(true);
    expect(defaultGate.checks.red_green_evidence_verified).toBeUndefined();
    expect(defaultGate.check_statuses?.red_green_evidence_verified).toBeUndefined();

    // 2. Enabled in .qa-11x.json -> blocks dirty tree without RED->GREEN
    fs.writeFileSync(
      path.join(tmpDir, '.qa-11x.json'),
      JSON.stringify({ schemaVersion: 3, tier: 'standard', requireRedGreenEvidence: true }),
      'utf8'
    );
    const blockedByConfig = await certify11xGate(tmpDir, { execFileSyncFn: dirtyGit });
    expect(blockedByConfig.gate_passed).toBe(false);
    expect(blockedByConfig.checks.red_green_evidence_verified).toBe(false);
    expect(blockedByConfig.check_statuses?.red_green_evidence_verified).toBe('FAILED');

    // 3. Explicit option false overrides .qa-11x.json true
    const overrideFalse = await certify11xGate(tmpDir, {
      requireRedGreenEvidence: false,
      execFileSyncFn: dirtyGit,
    });
    expect(overrideFalse.gate_passed).toBe(true);
    expect(overrideFalse.checks.red_green_evidence_verified).toBeUndefined();

    // 4. Clean tree + strict when enabled -> SKIPPED + STRICT_SKIPPED_CHECK with remediation
    const cleanGit = createMockGitSync('', 'sha-gate');
    const cleanStrict = await certify11xGate(tmpDir, { strict: true, execFileSyncFn: cleanGit });
    expect(cleanStrict.check_statuses?.red_green_evidence_verified).toBe('SKIPPED');
    expect(cleanStrict.blockers).toContain('STRICT_SKIPPED_CHECK: red_green_evidence_verified');
    expect(cleanStrict.skipped_remediations?.red_green_evidence_verified).toContain('expect_red=true');

    // 5. Starter tier -> SKIPPED even when opted in
    fs.writeFileSync(
      path.join(tmpDir, '.qa-11x.json'),
      JSON.stringify({ schemaVersion: 3, tier: 'starter', requireRedGreenEvidence: true }),
      'utf8'
    );
    const starterRes = await certify11xGate(tmpDir, { execFileSyncFn: dirtyGit });
    expect(starterRes.check_statuses?.red_green_evidence_verified).toBe('SKIPPED');

    // 6. Standard tier + explicit true overrides .qa-11x.json false and passes after RED->fix->GREEN
    fs.writeFileSync(
      path.join(tmpDir, '.qa-11x.json'),
      JSON.stringify({ schemaVersion: 3, tier: 'standard', requireRedGreenEvidence: false }),
      'utf8'
    );
    recordRedPhaseEvidence(tmpDir, 'unit', 1, dirtyGit);
    fs.writeFileSync(path.join(tmpDir, 'src', 'app.ts'), 'export const value = 777;\n', 'utf8');
    recordQaStageEvidence(tmpDir, 'lint', 'PASSED', dirtyGit);
    recordQaStageEvidence(tmpDir, 'unit', 'PASSED', dirtyGit);
    const passedOptIn = await certify11xGate(tmpDir, {
      requireRedGreenEvidence: true,
      execFileSyncFn: dirtyGit,
    });
    expect(passedOptIn.gate_passed).toBe(true);
    expect(passedOptIn.checks.red_green_evidence_verified).toBe(true);
    expect(passedOptIn.check_statuses?.red_green_evidence_verified).toBe('PASSED');
  });

  it('validates CertifyGateInputSchema and certify CLI --require-red-green-evidence flags and help', async () => {
    const omitted = CertifyGateInputSchema.parse({ project_path: tmpDir });
    expect(omitted.require_red_green_evidence).toBeUndefined();
    expect(
      CertifyGateInputSchema.parse({ project_path: tmpDir, require_red_green_evidence: true })
        .require_red_green_evidence
    ).toBe(true);
    expect(
      CertifyGateInputSchema.parse({ project_path: tmpDir, require_red_green_evidence: false })
        .require_red_green_evidence
    ).toBe(false);
    expect(() =>
      CertifyGateInputSchema.parse({ project_path: tmpDir, require_red_green_evidence: 'yes' })
    ).toThrow();

    const helpEn = await runCertifyCli(['--help', '--lang', 'en'], { cwd: tmpDir, homeDir });
    expect(helpEn.exitCode).toBe(0);
    expect(helpEn.output).toContain('--require-red-green-evidence');
    expect(helpEn.output).toContain('--no-require-red-green-evidence');

    const helpEs = await runCertifyCli(['--help', '--lang', 'es'], { cwd: tmpDir, homeDir });
    expect(helpEs.exitCode).toBe(0);
    expect(helpEs.output).toContain('--require-red-green-evidence');
    expect(helpEs.output).toContain('--no-require-red-green-evidence');

    // CLI flag parsing on clean project: --require-red-green-evidence surfaces check, --no-require-red-green-evidence suppresses config true
    setupCompliantGitProject(tmpDir);
    fs.writeFileSync(
      path.join(tmpDir, '.qa-11x.json'),
      JSON.stringify({ schemaVersion: 3, tier: 'standard', requireRedGreenEvidence: true }),
      'utf8'
    );
    const cliOptOut = await runCertifyCli(
      [tmpDir, '--no-require-red-green-evidence', '--offline', '--json'],
      { cwd: tmpDir, homeDir }
    );
    const optOutParsed = JSON.parse(cliOptOut.output) as {
      certify: { check_statuses?: Record<string, string> };
    };
    expect(optOutParsed.certify.check_statuses?.red_green_evidence_verified).toBeUndefined();

    const cliOptIn = await runCertifyCli(
      [tmpDir, '--require-red-green-evidence', '--offline', '--json'],
      { cwd: tmpDir, homeDir }
    );
    const optInParsed = JSON.parse(cliOptIn.output) as {
      certify: { check_statuses?: Record<string, string> };
    };
    expect(optInParsed.certify.check_statuses?.red_green_evidence_verified).toBeDefined();

    // --strict alone does NOT enable opt-in red_green_evidence_verified when config is false
    fs.writeFileSync(
      path.join(tmpDir, '.qa-11x.json'),
      JSON.stringify({ schemaVersion: 3, tier: 'standard', requireRedGreenEvidence: false }),
      'utf8'
    );
    const cliStrictOnly = await runCertifyCli([tmpDir, '--strict', '--offline', '--json'], {
      cwd: tmpDir,
      homeDir,
    });
    const strictParsed = JSON.parse(cliStrictOnly.output) as {
      certify: { check_statuses?: Record<string, string> };
    };
    expect(strictParsed.certify.check_statuses?.red_green_evidence_verified).toBeUndefined();

    // MCP registry handler forwards require_red_green_evidence into certify11xGate
    const handlers = new Map<
      string,
      (args: Record<string, unknown>, extra: { signal?: AbortSignal }) => Promise<{
        content: Array<{ text: string }>;
      }>
    >();
    const stubServer = {
      registerTool(
        name: string,
        _meta: unknown,
        handler: (args: Record<string, unknown>, extra: { signal?: AbortSignal }) => Promise<{
          content: Array<{ text: string }>;
        }>
      ): void {
        handlers.set(name, handler);
      },
    } as unknown as McpServer;
    registerQaGovernanceTools(
      stubServer,
      new GitHubFetcher({
        localOverridePath: tmpDir,
        fetchFn: () => Promise.resolve(new Response('{}')),
      })
    );
    const certifyHandler = handlers.get('certify_11x_gate');
    expect(certifyHandler).toBeDefined();
    const mcpRes = await certifyHandler!(
      {
        project_path: tmpDir,
        require_lint_evidence: false,
        require_unit_evidence: false,
        require_red_green_evidence: true,
        strict: false,
        allow_unmerged_examples: false,
      },
      {}
    );
    const mcpParsed = JSON.parse(mcpRes.content[0]?.text ?? '{}') as {
      check_statuses?: Record<string, string>;
    };
    expect(mcpParsed.check_statuses?.red_green_evidence_verified).toBeDefined();
  });
});
