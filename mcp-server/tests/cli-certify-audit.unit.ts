// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AUDIT_HELP_TEXT, runAuditCli } from '../src/cli/audit-cli.js';
import { CERTIFY_HELP_TEXT, runCertifyCli } from '../src/cli/certify-cli.js';
import { runCli } from '../src/cli.js';
import { GitHubFetcher, MCP_SERVER_VERSION } from '../src/services/github-fetcher.js';
import {
  buildSarifLog,
  computeSarifPrimaryLocationLineHash,
  normalizeArtifactUri,
  normalizeSarifSeverity,
  severityToSarifLevel,
} from '../src/utils/sarifFormatter.js';

function writeFile(targetPath: string, content: string): void {
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  fs.writeFileSync(targetPath, content, 'utf8');
}

function buildValidCalmDoc(): Record<string, unknown> {
  const requiredControls = [
    'prompt-injection-guard',
    'rule-zero-ephemeral-docker',
    'postgres-rls-isolation',
    'worm-hmac-audit-chain',
    'vault-aes-256-gcm',
    'git-closure-human-gate',
    'cli-tty-anti-hang-guard',
  ];
  return {
    $schema: 'https://calm.finos.org/release/1.2/meta/calm.json',
    nodes: [
      { 'unique-id': 'qa-11x-ai-ide-host', 'node-type': 'actor', name: 'IDE', description: 'Host' },
      { 'unique-id': 'mcp-qa-11x-server', 'node-type': 'service', name: 'MCP', description: 'Server' },
      { 'unique-id': 'ephemeral-docker-runners', 'node-type': 'system', name: 'Docker', description: 'Rule Zero' },
      { 'unique-id': 'postgres17-rls-store', 'node-type': 'database', name: 'PG17', description: 'RLS' },
      { 'unique-id': 'keydb-state-cache', 'node-type': 'database', name: 'KeyDB', description: 'Cache' },
      { 'unique-id': 'governance-certification-gate', 'node-type': 'service', name: 'Gate', description: '10/10' },
    ],
    relationships: [
      { 'unique-id': 'r1', 'relationship-type': { connects: { source: { node: 'qa-11x-ai-ide-host' }, destination: { node: 'mcp-qa-11x-server' } } } },
      { 'unique-id': 'r2', 'relationship-type': { connects: { source: { node: 'mcp-qa-11x-server' }, destination: { node: 'ephemeral-docker-runners' } } } },
      { 'unique-id': 'r3', 'relationship-type': { connects: { source: { node: 'ephemeral-docker-runners' }, destination: { node: 'postgres17-rls-store' } } } },
      { 'unique-id': 'r4', 'relationship-type': { connects: { source: { node: 'ephemeral-docker-runners' }, destination: { node: 'keydb-state-cache' } } } },
      { 'unique-id': 'r5', 'relationship-type': { connects: { source: { node: 'mcp-qa-11x-server' }, destination: { node: 'governance-certification-gate' } } } },
    ],
    controls: Object.fromEntries(
      requiredControls.map((id, idx) => [
        id,
        {
          description: `Control ${id}`,
          nodes: ['mcp-qa-11x-server'],
          requirements: [
            {
              'requirement-url': 'https://calm.finos.org/release/1.2/meta/control-requirement.json',
              config: { 'control-id': `QA-${idx + 1}`, name: id, description: `Desc ${id}` },
            },
          ],
        },
      ])
    ),
  };
}

function seedCleanCertifyProject(projDir: string, withGraph = true): void {
  writeFile(path.join(projDir, 'TESTING.md'), '# Testing\n');
  writeFile(path.join(projDir, 'CHANGELOG.md'), '# Changelog\n\n## [Unreleased]\n- Initial.\n');
  writeFile(path.join(projDir, 'SECURITY.md'), '# Security\n');
  if (withGraph) {
    writeFile(path.join(projDir, 'graphify-out', 'graph.json'), '{"directed":true,"nodes":[],"links":[]}');
  }
}

describe('SARIF Formatter, Certify & Audit CLI Subcommands (QA-11X)', () => {
  let tmpRoot: string;
  let homeDir: string;
  let projDir: string;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-cli-cert-aud-'));
    homeDir = path.join(tmpRoot, 'home');
    projDir = path.join(tmpRoot, 'project');
    fs.mkdirSync(homeDir, { recursive: true });
    fs.mkdirSync(projDir, { recursive: true });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  describe('sarifFormatter', () => {
    it('maps all 5 severities, deduplicates rules, redacts secrets, normalizes URIs, and falls back line to 1', () => {
      expect(severityToSarifLevel('CRITICAL')).toBe('error');
      expect(severityToSarifLevel('HIGH')).toBe('error');
      expect(severityToSarifLevel('MEDIUM')).toBe('warning');
      expect(severityToSarifLevel('LOW')).toBe('note');
      expect(severityToSarifLevel('INFO')).toBe('note');

      const syntheticOpenAi = ['sk', 'proj', 'dummyabcdefghijklmnopqrstuvwxyz1234'].join('-');
      const syntheticGhToken = ['ghp', 'dummy1234567890abcdef1234567890'].join('_');
      const sarif = buildSarifLog([
        {
          ruleId: 'SEC-10',
          severity: 'CRITICAL',
          message: `Leak ${syntheticOpenAi}`,
          file: './src\\auth\\vault.ts',
          line: 42.9,
          remediation: `Remove token ${syntheticGhToken}`,
        },
        {
          ruleId: 'SEC-10',
          severity: 'HIGH',
          message: 'Second occurrence without remediation',
          file: '   ',
          line: 0,
        },
        {
          ruleId: 'INFO-01',
          severity: 'INFO',
          message: 'Informational note',
          file: 'README.md',
        },
      ]);

      expect(sarif.$schema).toBe('https://json.schemastore.org/sarif-2.1.0.json');
      expect(sarif.version).toBe('2.1.0');
      const run = (sarif.runs as Array<Record<string, unknown>>)[0] as {
        tool: { driver: { name: string; version: string; rules: Array<Record<string, unknown>> } };
        results: Array<Record<string, unknown>>;
      };
      expect(run.tool.driver.name).toBe('@sinfallas/mcp-qa-11x');
      expect(run.tool.driver.version).toBe(MCP_SERVER_VERSION);
      expect(run.tool.driver.rules).toHaveLength(2);
      expect(run.results).toHaveLength(3);

      const first = run.results[0] as {
        message: { text: string };
        locations: Array<{ physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number } } }>;
        properties: { remediation?: string };
      };
      expect(first.message.text).toContain('[REDACTED_SECRET]');
      expect(first.message.text).not.toContain('abcdefghijklmnopqrstuvwxyz1234');
      expect(first.properties.remediation).toContain('[REDACTED_SECRET]');
      expect(first.locations[0]?.physicalLocation.artifactLocation.uri).toBe('src/auth/vault.ts');
      expect(first.locations[0]?.physicalLocation.region.startLine).toBe(42);

      const second = run.results[1] as {
        locations: Array<{ physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number } } }>;
        properties?: { remediation?: string };
      };
      expect(second.locations[0]?.physicalLocation.artifactLocation.uri).toBe('.');
      expect(second.locations[0]?.physicalLocation.region.startLine).toBe(1);
      expect(second.properties?.remediation).toBeUndefined();

      // Rule remediation upgrades when first occurrence lacks remediation and second provides it + space/hash encoding in URI
      const upgradedRule = buildSarifLog([
        { ruleId: 'R-UP', severity: 'MEDIUM', message: 'first without rem', file: 'dir with space/a#1.ts', line: 2 },
        { ruleId: 'R-UP', severity: 'HIGH', message: 'second with rem', file: './a.ts', line: 3, remediation: 'Fix R-UP' },
      ]);
      const upRun = (upgradedRule.runs as Array<{
        tool: { driver: { rules: Array<{ defaultConfiguration?: { level?: string }; help?: { text?: string } }> } };
        results: Array<{ locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }> }>;
      }>)[0];
      expect(upRun?.tool.driver.rules[0]?.defaultConfiguration?.level).toBe('error');
      expect(upRun?.tool.driver.rules[0]?.help?.text).toBe('Fix R-UP');
      expect(upRun?.results[0]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe('dir%20with%20space/a%231.ts');
      expect(upRun?.results[1]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe('a.ts');

      const custom = buildSarifLog(
        [{ ruleId: 'R1', severity: 'LOW', message: 'msg', file: 'a.ts', line: -5 }],
        { toolName: 'custom-tool', toolVersion: '1.2.3', informationUri: 'https://example.org' }
      );
      const customDriver = ((custom.runs as Array<{ tool: { driver: Record<string, unknown> } }>)[0])?.tool.driver;
      expect(customDriver?.name).toBe('custom-tool');
      expect(customDriver?.version).toBe('1.2.3');
      expect(customDriver?.informationUri).toBe('https://example.org');
    });

    it('REQ-004 & REQ-005: emits deterministic partialFingerprints.primaryLocationLineHash, zero source snippets, and SEC-06 redaction', () => {
      // Virgin: empty findings list
      const virgin = buildSarifLog([]);
      const virginRuns = virgin.runs as Array<{ results: unknown[] }>;
      expect(virgin.version).toBe('2.1.0');
      expect(virginRuns[0]?.results).toEqual([]);

      // Nominal: deterministic 64-hex SHA-256 of "${ruleId}|${uri}|${startLine}"
      const fakeSecret = ['sk', 'proj', 'dummy9876543210fedcba9876543210'].join('-');
      const nominal = buildSarifLog([
        {
          ruleId: 'SEC-10',
          severity: 'CRITICAL',
          message: `Hardcoded secret ${fakeSecret}`,
          file: './src\\auth\\vault.ts',
          line: 42,
        },
        {
          ruleId: 'SEC-06',
          severity: 'HIGH',
          message: 'Unsafe template sink',
          file: 'dir with space/view#1.vue',
          line: 7,
        },
      ]);
      const nominalRepeat = buildSarifLog([
        {
          ruleId: 'SEC-10',
          severity: 'CRITICAL',
          message: `Hardcoded secret ${fakeSecret}`,
          file: 'src/auth/vault.ts',
          line: 42,
        },
      ]);

      const runs = nominal.runs as Array<{
        results: Array<{
          partialFingerprints?: { primaryLocationLineHash?: string };
          locations: Array<{ physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number } } }>;
        }>;
      }>;
      const repeatRuns = nominalRepeat.runs as typeof runs;

      const expectedHash0 = createHash('sha256').update('SEC-10|src/auth/vault.ts|42', 'utf8').digest('hex');
      const expectedHash1 = computeSarifPrimaryLocationLineHash('SEC-06', 'dir%20with%20space/view%231.vue', 7);
      const actualHash0 = runs[0]?.results[0]?.partialFingerprints?.primaryLocationLineHash;
      const actualHash1 = runs[0]?.results[1]?.partialFingerprints?.primaryLocationLineHash;

      expect(actualHash0).toBe(expectedHash0);
      expect(actualHash0).toMatch(/^[0-9a-f]{64}$/);
      expect(repeatRuns[0]?.results[0]?.partialFingerprints?.primaryLocationLineHash).toBe(expectedHash0);
      expect(actualHash1).toBe(expectedHash1);
      expect(actualHash1).not.toBe(actualHash0);

      // Degraded / SEC-06 guard: zero source-code region fields & secret redaction
      const serialized = JSON.stringify(nominal);
      expect(serialized).not.toContain('"snippet"');
      expect(serialized).not.toContain('"contextRegion"');
      expect(serialized).not.toContain('"contents"');
      expect(serialized).not.toContain('"rendered"');
      expect(serialized).not.toContain('dummy9876543210fedcba9876543210');
      expect(serialized).toContain('[REDACTED_SECRET]');
    });

    it('C-03: never emits INFO (maps INFO->LOW) and keeps clean relative POSIX URIs without corrupting slashes', () => {
      expect(normalizeSarifSeverity('CRITICAL')).toBe('CRITICAL');
      expect(normalizeSarifSeverity('HIGH')).toBe('HIGH');
      expect(normalizeSarifSeverity('MEDIUM')).toBe('MEDIUM');
      expect(normalizeSarifSeverity('LOW')).toBe('LOW');
      expect(normalizeSarifSeverity('INFO')).toBe('LOW');

      expect(normalizeArtifactUri('src/auth/vault.ts')).toBe('src/auth/vault.ts');
      expect(normalizeArtifactUri('file:///src//auth/./vault.ts')).toBe('src/auth/vault.ts');
      expect(normalizeArtifactUri('src/nested/../auth/vault.ts')).toBe('src/auth/vault.ts');
      expect(normalizeArtifactUri('../../etc/passwd')).toBe('etc/passwd');
      expect(normalizeArtifactUri('dir with space/a#1.ts')).toBe('dir%20with%20space/a%231.ts');
      expect(normalizeArtifactUri('.')).toBe('.');

      const sarif = buildSarifLog([
        {
          ruleId: 'INFO-01',
          severity: 'INFO',
          message: 'Informational signal',
          file: 'file:///src//docs/readme.md',
          line: 1,
        },
        {
          ruleId: 'UPGRADE-01',
          severity: 'INFO',
          message: 'Low initially',
          file: 'src/api/handler.ts',
          line: 2,
        },
        {
          ruleId: 'UPGRADE-01',
          severity: 'CRITICAL',
          message: 'Upgraded to CRITICAL',
          file: 'src/api/handler.ts',
          line: 3,
        },
      ]);
      const serialized = JSON.stringify(sarif);
      expect(serialized).not.toContain('"severity":"INFO"');
      expect(serialized).not.toContain('%2F');

      const run = (sarif.runs as Array<{
        tool: { driver: { rules: Array<{ id: string; defaultConfiguration: { level: string }; properties: Record<string, string> }> } };
        results: Array<{
          ruleId: string;
          level: string;
          locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }>;
          properties: Record<string, string>;
        }>;
      }>)[0];
      expect(run?.tool.driver.rules[0]?.defaultConfiguration.level).toBe('note');
      expect(run?.tool.driver.rules[0]?.properties.severity).toBe('LOW');
      expect(run?.tool.driver.rules[0]?.properties['security-severity']).toBe('2.0');
      expect(run?.results[0]?.level).toBe('note');
      expect(run?.results[0]?.properties.severity).toBe('LOW');
      expect(run?.results[0]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe('src/docs/readme.md');
      expect(run?.tool.driver.rules[1]?.properties.severity).toBe('CRITICAL');
      expect(run?.tool.driver.rules[1]?.defaultConfiguration.level).toBe('error');
    });
  });

  describe('certify subcommand', () => {
    it('returns help and rejects invalid options/positionals cleanly', async () => {
      expect((await runCertifyCli(['--help'])).output).toBe(CERTIFY_HELP_TEXT);
      expect((await runCertifyCli(['-h'])).exitCode).toBe(0);

      const badFlag = await runCertifyCli(['--bad-flag'], { cwd: projDir, homeDir });
      expect(badFlag.exitCode).toBe(1);
      expect(badFlag.isError).toBe(true);
      expect(badFlag.output).toContain('❌ [certify]');

      const extraPos = await runCertifyCli([projDir, tmpRoot], { cwd: projDir, homeDir });
      expect(extraPos.exitCode).toBe(1);
      expect(extraPos.isError).toBe(true);

      const extraPosEn = await runCertifyCli([projDir, tmpRoot, '--lang', 'en'], { cwd: projDir, homeDir });
      expect(extraPosEn.exitCode).toBe(1);
      expect(extraPosEn.output).toContain('Unexpected positional argument');

      const missingJunit = await runCertifyCli(['--junit-xml'], { cwd: projDir, homeDir });
      expect(missingJunit.exitCode).toBe(1);
      expect(missingJunit.isError).toBe(true);
    });

    it('returns exitCode=1 on hard blockers, exitCode=20 on --strict skipped checks, and exitCode=0 when clean', async () => {
      // Missing TESTING.md & CHANGELOG.md -> hard blocker exitCode=1 (isolated cache -> no update notice)
      const cleanFetcher = new GitHubFetcher({ cacheDir: path.join(tmpRoot, 'cert-clean-cache') });
      const hardFail = await runCertifyCli(['-p', projDir, '--offline'], {
        cwd: tmpRoot,
        homeDir,
        fetcher: cleanFetcher,
      });
      expect(hardFail.exitCode).toBe(1);
      expect(hardFail.output).toContain('❌ [Fail-Verbose]');
      expect(hardFail.output).toContain('- blocker:');
      expect(hardFail.output).not.toContain('Actualización:');

      // Seed docs WITHOUT graphify-out -> ast_topology_clean is SKIPPED -> --strict exits 20 with remediations & counts
      seedCleanCertifyProject(projDir, false);
      const onlineFetcher = new GitHubFetcher({ cacheDir: path.join(tmpRoot, 'cert-online-cache') });
      const failFetchSpy = vi.fn<typeof fetch>().mockResolvedValue(
        new Response(JSON.stringify({ version: '99.0.0' }), { status: 200 })
      );
      const strictFail = await runCertifyCli(
        [projDir, '--strict', '--allow-unmerged-examples'],
        { cwd: projDir, homeDir, fetcher: onlineFetcher, fetchFn: failFetchSpy }
      );
      expect(strictFail.exitCode).toBe(20);
      expect(strictFail.output).toContain('STRICT_SKIPPED_CHECK:');
      expect(strictFail.output).toContain('passed=');
      expect(strictFail.output).toContain('failed=');
      expect(strictFail.output).toContain('skipped=');
      expect(strictFail.output).toContain('↳ remediación:');
      expect(strictFail.output).toContain('Actualización:');

      const strictFailEn = await runCertifyCli(
        [projDir, '--strict', '--allow-unmerged-examples', '--lang', 'en'],
        { cwd: projDir, homeDir, fetcher: onlineFetcher, fetchFn: failFetchSpy }
      );
      expect(strictFailEn.exitCode).toBe(20);
      expect(strictFailEn.output).toContain('↳ remediation:');
      expect(strictFailEn.output).toContain('Update:');

      // Seed graphify-out -> clean pass exitCode=0 + update notice when online mock returns 99.0.0
      seedCleanCertifyProject(projDir, true);
      const fetchSpy = vi.fn<typeof fetch>().mockResolvedValue(
        new Response(JSON.stringify({ version: '99.0.0' }), { status: 200 })
      );
      const cleanPass = await runCertifyCli(
        [projDir, '--require-lint-evidence', '--allow-unmerged-examples'],
        { cwd: projDir, homeDir, fetcher: onlineFetcher, fetchFn: fetchSpy }
      );
      expect(cleanPass.exitCode).toBe(0);
      expect(cleanPass.output).toContain('✔ [Pass-Quiet]');
      expect(cleanPass.output).toContain('passed=');
      expect(cleanPass.output).toContain('Actualización:');

      const jsonPass = await runCertifyCli(
        [projDir, '--allow-unmerged-examples', '--offline', '--json'],
        { cwd: projDir, homeDir }
      );
      expect(jsonPass.exitCode).toBe(0);
      const jsonPassBody = JSON.parse(jsonPass.output) as {
        exit_code: number;
        certify: { gate_passed: boolean; check_statuses: Record<string, string> };
      };
      expect(jsonPassBody.exit_code).toBe(0);
      expect(jsonPassBody.certify.gate_passed).toBe(true);
      expect(jsonPassBody.certify.check_statuses.lint_evidence_verified).toBe('SKIPPED');

      // Git repo without lint evidence fails when --require-lint-evidence is enabled
      const gitProj = path.join(tmpRoot, 'git-lint-proj');
      fs.mkdirSync(gitProj, { recursive: true });
      seedCleanCertifyProject(gitProj, true);
      const gitBin =
        ['/usr/bin/git', '/bin/git', '/usr/local/bin/git'].find((p) => fs.existsSync(p)) ??
        '/usr/bin/git';
      execFileSync(gitBin, ['init', '-b', 'main'], { cwd: gitProj, stdio: 'pipe' });
      execFileSync(gitBin, ['config', 'user.email', 'qa@example.invalid'], { cwd: gitProj, stdio: 'pipe' });
      execFileSync(gitBin, ['config', 'user.name', 'QA'], { cwd: gitProj, stdio: 'pipe' });
      execFileSync(gitBin, ['add', '.'], { cwd: gitProj, stdio: 'pipe' });
      execFileSync(gitBin, ['commit', '-m', 'init'], { cwd: gitProj, stdio: 'pipe' });
      writeFile(path.join(gitProj, 'src', 'dirty.ts'), 'export const dirty = 1;\n');
      const missingLintRes = await runCertifyCli(
        [gitProj, '--require-lint-evidence', '--allow-unmerged-examples', '--offline'],
        { cwd: gitProj, homeDir }
      );
      expect(missingLintRes.exitCode).toBe(1);
      expect(missingLintRes.output).toContain('run_ephemeral_qa(stage="lint")');
    });

    it('evaluates --release-gate (NO_GO -> exitCode=30 and GO -> exitCode=0) and cli.ts routing', async () => {
      seedCleanCertifyProject(projDir, true);
      writeFile(
        path.join(projDir, 'reports', 'fail.xml'),
        '<testsuite name="s" tests="1" failures="1" errors="0" skipped="0"><testcase name="t1"><failure message="boom"/></testcase></testsuite>'
      );
      writeFile(
        path.join(projDir, 'reports', 'pass.xml'),
        '<testsuite name="s" tests="1" failures="0" errors="0" skipped="0"><testcase name="t1"/></testsuite>'
      );

      const noGoWithoutJunit = await runCertifyCli(
        [projDir, '--allow-unmerged-examples', '--release-gate', '--offline'],
        { homeDir }
      );
      expect(noGoWithoutJunit.exitCode).toBe(30);
      expect(noGoWithoutJunit.output).toContain('ZERO_TESTS_EXECUTED');

      const noGoRes = await runCertifyCli(
        [projDir, '--allow-unmerged-examples', '--release-gate', '--junit-xml', 'reports/fail.xml', '--offline'],
        { cwd: projDir, homeDir }
      );
      expect(noGoRes.exitCode).toBe(30);
      expect(noGoRes.output).toContain('release_gate:');

      const goRes = await runCertifyCli(
        [projDir, '--allow-unmerged-examples', '--release-gate', '--junit-xml', 'reports/pass.xml', '--offline', '--json'],
        { cwd: projDir, homeDir }
      );
      expect(goRes.exitCode).toBe(0);
      const goJson = JSON.parse(goRes.output) as { exit_code: number; release_gate?: { decision: string } };
      expect(goJson.exit_code).toBe(0);
      expect(goJson.release_gate?.decision).toBe('GO');

      const goText = await runCertifyCli(
        [projDir, '--allow-unmerged-examples', '--release-gate', '--junit-xml', 'reports/pass.xml', '--offline'],
        { cwd: projDir, homeDir }
      );
      expect(goText.exitCode).toBe(0);
      expect(goText.output).toContain('release=GO');

      const logs: string[] = [];
      const cliRes = await runCli(
        ['certify', projDir, '--allow-unmerged-examples', '--offline', '--json'],
        { cwd: projDir, homeDir, log: (m) => logs.push(m) }
      );
      expect(cliRes.exitCode).toBe(0);
      expect(cliRes.command).toBe('certify');
      expect(JSON.parse(logs[0] ?? '{}')).toMatchObject({ exit_code: 0 });
    });
  });

  describe('audit subcommand', () => {
    it('returns help and rejects invalid modes, formats, fail-on levels, max-findings, and unknown flags', async () => {
      expect((await runAuditCli(['--help'])).output).toBe(AUDIT_HELP_TEXT);
      expect((await runAuditCli(['-h'])).exitCode).toBe(0);

      for (const badArgs of [
        ['--mode', 'unknown'],
        ['--format', 'xml'],
        ['--fail-on', 'low'],
        ['--max-findings', '0'],
        ['--max-findings', 'abc'],
        ['--unknown-flag'],
        [projDir, tmpRoot],
      ]) {
        const res = await runAuditCli(badArgs, { cwd: projDir });
        expect(res.exitCode).toBe(1);
        expect(res.isError).toBe(true);
        expect(res.output).toContain('❌ [audit]');
      }
    });

    it('runs security mode with --include-examples, --max-findings, --sarif, and all --fail-on levels', async () => {
      writeFile(path.join(projDir, 'src', 'app.py'), 'from fastapi import FastAPI\napp = FastAPI()\n');
      const medOnlyCrit = await runAuditCli(
        ['-p', projDir, '--mode', 'security', '--fail-on', 'critical'],
        { cwd: tmpRoot }
      );
      expect(medOnlyCrit.exitCode).toBe(0);
      const medOnlyHigh = await runAuditCli(
        ['-p', projDir, '--mode', 'security', '--fail-on', 'high'],
        { cwd: tmpRoot }
      );
      expect(medOnlyHigh.exitCode).toBe(0);
      const medFail = await runAuditCli(
        ['-p', projDir, '--mode', 'security', '--fail-on', 'medium'],
        { cwd: tmpRoot }
      );
      expect(medFail.exitCode).toBe(1);

      // Add HIGH + CRITICAL + .example finding
      writeFile(path.join(projDir, 'src', 'dom.ts'), 'export function render(el: HTMLElement, h: string) { el.innerHTML = h; }\n');
      writeFile(path.join(projDir, 'src', 'loader.py'), 'import pickle\ndef load(b): return pickle.loads(b)\n');
      writeFile(path.join(projDir, 'src', 'bad.py.example'), 'import os\nos.system("id")\n');

      const highFail = await runAuditCli(
        [projDir, '-m', 'security', '--fail-on', 'high', '-f', 'json'],
        { cwd: tmpRoot }
      );
      expect(highFail.exitCode).toBe(1);
      const withoutEx = JSON.parse(highFail.output) as {
        security: { findings: Array<{ file: string }> };
      };
      expect(withoutEx.security.findings.some((f) => f.file.endsWith('.example'))).toBe(false);

      const withExSarif = await runAuditCli(
        [projDir, '--mode', 'security', '--include-examples', '--max-findings', '2', '--fail-on', 'none', '--sarif'],
        { cwd: tmpRoot }
      );
      expect(withExSarif.exitCode).toBe(0);
      const sarif = JSON.parse(withExSarif.output) as {
        $schema: string;
        version: string;
        runs: Array<{ results: unknown[] }>;
      };
      expect(sarif.$schema).toBe('https://json.schemastore.org/sarif-2.1.0.json');
      expect(sarif.version).toBe('2.1.0');
      expect(sarif.runs[0]?.results).toHaveLength(2);

      const critFail = await runAuditCli(
        [projDir, '--mode', 'security', '--fail-on', 'critical'],
        { cwd: tmpRoot }
      );
      expect(critFail.exitCode).toBe(1);
    });

    it('runs pyramid, vibe, calm (valid vs invalid), and all (SKIPPED vs evaluated) modes', async () => {
      // Seed pyramid, vibe, and security gaps without CALM file first
      writeFile(path.join(projDir, 'package.json'), JSON.stringify({ dependencies: { vue: '^3.5.0' } }));
      writeFile(path.join(projDir, 'vue3', 'src', 'views', 'DashView.vue'), '<template><div/></template>\n');
      writeFile(path.join(projDir, 'fastapi', 'pyproject.toml'), '[project]\ndependencies = ["fastapi"]\n');
      writeFile(
        path.join(projDir, 'fastapi', 'src', 'routes.py'),
        'from fastapi import APIRouter\nrouter = APIRouter()\n@router.get("/items")\ndef list_items(): return []\n'
      );
      writeFile(path.join(projDir, 'src', 'orphan.ts'), 'export const bad: any = 1;\n');

      const allSkipped = await runAuditCli([projDir, '--mode', 'all', '--fail-on', 'none'], { cwd: tmpRoot });
      expect(allSkipped.exitCode).toBe(0);
      expect(allSkipped.output).toContain('security:');
      expect(allSkipped.output).toContain('pyramid:');
      expect(allSkipped.output).toContain('vibe:');
      expect(allSkipped.output).toContain('calm: status=SKIPPED | violations=0');

      const pyramidSarif = await runAuditCli(
        [projDir, '--mode', 'pyramid', '--fail-on', 'any', '--sarif'],
        { cwd: tmpRoot }
      );
      expect(pyramidSarif.exitCode).toBe(1);
      expect(pyramidSarif.output).toContain('PYRAMID-');

      const vibeJson = await runAuditCli(
        [projDir, '--mode=vibe', '--fail-on=medium', '--json'],
        { cwd: tmpRoot }
      );
      expect(vibeJson.exitCode).toBe(1);
      expect(vibeJson.output).toContain('VIBE-TYPE-003');

      const vibeCapped = await runAuditCli(
        [projDir, '-m=vibe', '--max-findings=1', '--fail-on=none', '--json'],
        { cwd: tmpRoot }
      );
      expect(vibeCapped.exitCode).toBe(0);
      expect((JSON.parse(vibeCapped.output) as { vibe: { findings: unknown[] } }).vibe.findings).toHaveLength(1);

      // CALM failing path with multiple violations capped by --max-findings
      writeFile(path.join(projDir, 'architecture', 'broken.calm.json'), JSON.stringify({ nodes: [], relationships: [], controls: {} }));
      const calmCapped = await runAuditCli(
        [projDir, '--mode=calm', '--architecture-path=architecture/broken.calm.json', '--max-findings', '2', '--fail-on', 'none', '--json'],
        { cwd: tmpRoot }
      );
      expect(calmCapped.exitCode).toBe(0);
      expect((JSON.parse(calmCapped.output) as { calm: { violations: unknown[] } }).calm.violations).toHaveLength(2);

      // CALM missing file SARIF path
      const calmFail = await runAuditCli(
        [projDir, '--mode', 'calm', '--architecture-path', 'architecture/missing.calm.json', '--sarif', '--fail-on', 'none'],
        { cwd: tmpRoot }
      );
      expect(calmFail.exitCode).toBe(0);
      expect(calmFail.output).toContain('CALM-FILE_NOT_FOUND');

      // Seed valid CALM architecture and re-run --mode all
      writeFile(
        path.join(projDir, 'architecture', 'qa-11x.calm.json'),
        JSON.stringify(buildValidCalmDoc(), null, 2)
      );
      const calmOk = await runAuditCli([projDir, '--mode', 'calm'], { cwd: tmpRoot });
      expect(calmOk.exitCode).toBe(0);
      expect(calmOk.output).toContain('calm: status=PASSED');

      const allWithCalm = await runAuditCli(
        [projDir, '--mode', 'all', '--fail-on', 'none', '--json'],
        { cwd: tmpRoot }
      );
      expect(allWithCalm.exitCode).toBe(0);
      expect((JSON.parse(allWithCalm.output) as { calm_status: string }).calm_status).toBe('PASSED');

      // Clean directory with --fail-on any passes with exitCode=0
      const emptyWs = path.join(tmpRoot, 'empty-ws');
      fs.mkdirSync(emptyWs, { recursive: true });
      const logs: string[] = [];
      const cliAudit = await runCli(
        ['audit', emptyWs, '--mode', 'security', '--fail-on', 'any', '--json'],
        { cwd: emptyWs, log: (m) => logs.push(m) }
      );
      expect(cliAudit.exitCode).toBe(0);
      expect(cliAudit.command).toBe('audit');
      expect(JSON.parse(logs[0] ?? '{}')).toMatchObject({ exit_code: 0 });

      const flagProjectAllCalm = await runAuditCli(
        [
          '--project-path',
          emptyWs,
          '--mode',
          'all',
          '--architecture-path',
          'architecture/missing.calm.json',
          '--fail-on',
          'none',
          '--json',
        ],
        { cwd: tmpRoot }
      );
      expect(flagProjectAllCalm.exitCode).toBe(0);
      expect((JSON.parse(flagProjectAllCalm.output) as { calm_status: string }).calm_status).toBe('FAILED');

      const dirFlagSecurityRes = await runAuditCli(
        ['--dir', emptyWs, '--mode', 'security', '--fail-on', 'medium'],
        { cwd: tmpRoot }
      );
      expect(dirFlagSecurityRes.exitCode).toBe(0);

      const dirFlagRes = await runAuditCli(
        ['--dir', emptyWs, '--mode', 'vibe', '--fail-on', 'medium'],
        { cwd: tmpRoot }
      );
      expect(dirFlagRes.exitCode).toBe(1);

      const dirProjMediumRes = await runAuditCli(
        ['--dir', projDir, '--mode', 'vibe', '--fail-on', 'medium', '--json'],
        { cwd: tmpRoot }
      );
      expect(dirProjMediumRes.exitCode).toBe(1);

      // didYouMean suggestions and --lang en|es coherence in audit
      const modeTypoEs = await runAuditCli(['--mode', 'sec'], { cwd: projDir });
      expect(modeTypoEs.exitCode).toBe(1);
      expect(modeTypoEs.output).toContain("¿Quisiste decir 'security'?");
      expect(modeTypoEs.output).toContain('security, pyramid, vibe, calm, all');

      const modeTypoEn = await runAuditCli(['--mode', 'sec', '--lang', 'en'], { cwd: projDir });
      expect(modeTypoEn.exitCode).toBe(1);
      expect(modeTypoEn.output).toContain("Did you mean 'security'?");
      expect(modeTypoEn.output).toContain('Valid values:');

      const flagTypoAudit = await runAuditCli(['--formt', 'json', '--lang', 'en'], { cwd: projDir });
      expect(flagTypoAudit.exitCode).toBe(1);
      expect(flagTypoAudit.output).toContain("Did you mean '--format'?");

      const eqFlagTypoAudit = await runAuditCli(['--mod=security', '--lang', 'en'], { cwd: projDir });
      expect(eqFlagTypoAudit.exitCode).toBe(1);
      expect(eqFlagTypoAudit.output).toContain("Did you mean '--mode'?");

      const missingJunitEn = await runCertifyCli(['--junit-xml', '--lang', 'en'], {
        cwd: projDir,
        homeDir,
      });
      expect(missingJunitEn.exitCode).toBe(1);
      expect(missingJunitEn.output).toContain('Flag --junit-xml requires a valid value.');

      const badLangCert = await runCertifyCli(['--lang', 'eng'], { cwd: projDir, homeDir });
      expect(badLangCert.exitCode).toBe(1);
      expect(badLangCert.output).toContain("¿Quisiste decir 'en'?");

      const enPassAudit = await runAuditCli(['--dir', emptyWs, '--mode', 'security', '--lang', 'en'], {
        cwd: tmpRoot,
      });
      expect(enPassAudit.exitCode).toBe(0);
      expect(enPassAudit.output).toContain('PASSED');

      const badMaxEn = await runAuditCli(['--max-findings', '0', '--lang', 'en'], { cwd: projDir });
      expect(badMaxEn.exitCode).toBe(1);
      expect(badMaxEn.output).toContain('must be a positive integer');

      const extraPosAuditEn = await runAuditCli([projDir, tmpRoot, '--lang', 'en'], { cwd: projDir });
      expect(extraPosAuditEn.exitCode).toBe(1);
      expect(extraPosAuditEn.output).toContain('Unexpected positional argument');

      // --strict-ignore-triggers emits QA-IGNORE-NO-TRIGGER in CLI security audit
      const strictDir = path.join(tmpRoot, 'strict-ignore-ws');
      writeFile(
        path.join(strictDir, 'src', 'schema.sql'),
        'CREATE TABLE t (id UUID PRIMARY KEY, tenant_id UUID NOT NULL);\nALTER TABLE t ENABLE ROW LEVEL SECURITY;\nCREATE VIEW v AS SELECT id FROM t; -- qa-11x-ignore QA-PG17-RLS: legacy view without ticket ref\n'
      );
      const strictCli = await runAuditCli(
        [strictDir, '--mode', 'security', '--strict-ignore-triggers', '--fail-on', 'none', '--json'],
        { cwd: tmpRoot }
      );
      expect(strictCli.exitCode).toBe(0);
      expect(strictCli.output).toContain('QA-IGNORE-NO-TRIGGER');
    });

    it('supports --share and --badge on audit and certify while preserving Pass-Quiet by default', async () => {
      seedCleanCertifyProject(projDir);
      writeFile(
        path.join(projDir, '.agents', 'artifacts', 'pr_verdict_attestation.json'),
        JSON.stringify({ attestation_sha256: 'deadbeefcafe1234567890abcdef' })
      );

      // Default Pass-Quiet remains untouched even when stdout is TTY
      const defaultAuditTty = await runAuditCli([projDir, '--mode', 'security', '--lang', 'en'], {
        cwd: tmpRoot,
        isStdoutTty: true,
        noColor: false,
      });
      expect(defaultAuditTty.exitCode).toBe(0);
      expect(defaultAuditTty.output).toContain('✔ [audit] PASSED');
      expect(defaultAuditTty.output).not.toContain('Agentic Health Scorecard');

      const auditShareColored = await runAuditCli(
        [projDir, '--mode', 'all', '--fail-on', 'none', '--share', '--lang', 'en'],
        { cwd: tmpRoot, isStdoutTty: true, noColor: false }
      );
      expect(auditShareColored.exitCode).toBe(0);
      expect(auditShareColored.output).toContain('QA-11X Agentic Health Scorecard');
      expect(auditShareColored.output).toContain('PR Verdict SHA-256: deadbeefcafe');
      expect(auditShareColored.output).toContain('img.shields.io/badge/QA--11X-');
      expect(auditShareColored.output).toContain('\u001b[');

      const auditBadge = await runAuditCli(
        [projDir, '--mode', 'security', '--badge', '--lang', 'es'],
        { cwd: tmpRoot, isStdoutTty: false }
      );
      expect(auditBadge.exitCode).toBe(0);
      expect(auditBadge.output.startsWith('[![QA-11X](')).toBe(true);
      expect(auditBadge.output).not.toContain('\n');

      const auditShareJsonErr = await runAuditCli([projDir, '--share', '--json', '--lang', 'en'], {
        cwd: tmpRoot,
      });
      expect(auditShareJsonErr.exitCode).toBe(1);
      expect(auditShareJsonErr.output).toContain('Cannot combine --share or --badge with --json or --sarif.');

      const auditBadgeSarifErrEs = await runAuditCli([projDir, '--badge', '--sarif', '--lang', 'es'], {
        cwd: tmpRoot,
      });
      expect(auditBadgeSarifErrEs.exitCode).toBe(1);
      expect(auditBadgeSarifErrEs.output).toContain('No se puede combinar --share o --badge con --json o --sarif.');

      const certShareLogs: string[] = [];
      const certShareCli = await runCli(
        [
          'certify',
          projDir,
          '--no-require-lint-evidence',
          '--no-require-unit-evidence',
          '--share',
          '--lang',
          'en',
        ],
        {
          cwd: tmpRoot,
          homeDir,
          isStdoutTty: false,
          noColor: true,
          log: (m) => certShareLogs.push(m),
        }
      );
      expect(certShareCli.exitCode).toBe(0);
      expect(certShareLogs[0]).toContain('QA-11X Agentic Health Scorecard');
      expect(certShareLogs[0]).toContain('PR Verdict SHA-256: deadbeefcafe');
      expect(certShareLogs[0]).not.toContain('\u001b[');

      const certBadgeCli = await runCertifyCli(
        [projDir, '--no-require-lint-evidence', '--no-require-unit-evidence', '--badge', '--lang', 'es'],
        { cwd: tmpRoot, homeDir }
      );
      expect(certBadgeCli.exitCode).toBe(0);
      expect(certBadgeCli.output).toContain('img.shields.io/badge/QA--11X-');

      const certConflictEn = await runCertifyCli([projDir, '--share', '--json', '--lang', 'en'], {
        cwd: tmpRoot,
        homeDir,
      });
      expect(certConflictEn.exitCode).toBe(1);
      expect(certConflictEn.output).toContain('Cannot combine --share or --badge with --json.');

      const certConflictEs = await runCertifyCli([projDir, '--badge', '--json', '--lang', 'es'], {
        cwd: tmpRoot,
        homeDir,
      });
      expect(certConflictEs.exitCode).toBe(1);
      expect(certConflictEs.output).toContain('No se puede combinar --share o --badge con --json.');

      // Ensure --release-gate metrics and audit cli forwarding via runCli also render cleanly
      const auditRunCliLogs: string[] = [];
      const auditRunCli = await runCli(
        ['audit', projDir, '--mode', 'security', '--badge', '--lang', 'en'],
        { cwd: tmpRoot, isStdoutTty: false, log: (m) => auditRunCliLogs.push(m) }
      );
      expect(auditRunCli.exitCode).toBe(0);
      expect(auditRunCliLogs[0]).toContain('img.shields.io/badge/QA--11X-');

      writeFile(
        path.join(projDir, 'reports', 'junit.xml'),
        '<testsuite tests="2" failures="0" errors="0"></testsuite>'
      );
      const certReleaseShare = await runCertifyCli(
        [
          projDir,
          '--no-require-lint-evidence',
          '--no-require-unit-evidence',
          '--release-gate',
          '--junit-xml',
          'reports/junit.xml',
          '--share',
          '--lang',
          'en',
        ],
        { cwd: tmpRoot, homeDir, isStdoutTty: false }
      );
      expect(certReleaseShare.exitCode).toBe(0);
      expect(certReleaseShare.output).toContain('Release Gate: GO');
    });
  });
});
