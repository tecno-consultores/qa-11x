// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import type { execFile, execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runCompletionCli } from '../src/cli/completion.js';
import { runMcpConfigCli } from '../src/cli/mcp-config.js';
import { detectProjectStackProfile } from '../src/cli/quickstart.js';
import { runUninstallCli } from '../src/cli/uninstall.js';
import { MAX_TIMEOUT_MS } from '../src/integrations/tms/types.js';
import { parseToolsetMode, resolveAllowedToolNames } from '../src/services/toolsetFilter.js';
import { mergeMakefileContent } from '../src/services/surgical-merger/textAndWorkflowMergers.js';
import {
  type EcosystemInventoryDocument,
  runAnalyzeEcosystemSpecs,
} from '../src/tools/analyzeEcosystemSpecs.js';
import { computePercentileAndMedian } from '../src/tools/ecosystem-specs/graphBuilder.js';
import { auditVibePrototype } from '../src/tools/auditVibePrototype.js';
import { certify11xGate } from '../src/tools/certify-gate.js';
import { extractDjangoRoutesFromProject } from '../src/tools/certifyFrameworkParity.js';
import { runEphemeralQa } from '../src/tools/ephemeral-runner.js';
import {
  acquireDockerSlotLock,
  evaluateHostThermalAndMemoryGuard,
  runPreFlightDockerGuards,
} from '../src/tools/ephemeral-runner/dockerGuardrails.js';
import {
  PINNED_CODEQL_SARIF_IMAGE,
  PINNED_SEMGREP_SARIF_IMAGE,
  runExternalSarifScannerInDocker,
} from '../src/tools/ephemeral-runner/externalScannerRunner.js';
import { evaluateAgentTrajectory } from '../src/tools/evaluateAgentTrajectory.js';
import { evaluateReleaseReadiness } from '../src/tools/evaluateReleaseGate.js';
import { inspectProjectConfig } from '../src/tools/inspect-project.js';
import { auditSecurityStigOwasp } from '../src/tools/security-auditor.js';
import { splitShellTokens } from '../src/tools/security-auditor/ttyAndDockerRules.js';
import { auditTestPyramidGaps } from '../src/tools/test-pyramid-auditor.js';
import { validateCalmArchitecture } from '../src/tools/validateCalmArchitecture.js';
import { pickAt } from '../src/utils/diagnosticFormatter.js';

const tempDirs: string[] = [];

function mkTmp(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeFile(targetPath: string, content: string): void {
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  fs.writeFileSync(targetPath, content, 'utf8');
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('Ola 0 Remediations — Active Bugs & Security Regression Suite', () => {
  it('supports negative indices in pickAt and recognizes qualified Django DRF base classes', async () => {
    expect(pickAt(['generics', 'ListCreateAPIView'], -1)).toBe('ListCreateAPIView');
    expect(pickAt(['only'], -5, 'fallback')).toBe('fallback');

    const proj = mkTmp('qa-ola0-drf-');
    writeFile(path.join(proj, 'manage.py'), '# django\n');
    writeFile(
      path.join(proj, 'app', 'views.py'),
      [
        'from rest_framework import generics',
        'class WidgetListView(generics.ListCreateAPIView):',
        '    pass',
      ].join('\n')
    );
    writeFile(
      path.join(proj, 'app', 'urls.py'),
      [
        'from django.urls import path',
        'from .views import WidgetListView',
        'urlpatterns = [path("api/v1/widgets/", WidgetListView.as_view())]',
      ].join('\n')
    );
    writeFile(
      path.join(proj, 'frontend', 'src', 'api.ts'),
      [
        'export const listWidgets = () => fetch("/api/v1/widgets");',
        'export const createWidget = () => fetch("/api/v1/widgets", { method: "POST" });',
      ].join('\n')
    );
    const drfRoutes = extractDjangoRoutesFromProject(proj);
    expect(drfRoutes.some((r) => r.verb === 'POST' && r.path === '/api/v1/widgets')).toBe(true);
    expect(drfRoutes.some((r) => r.verb === 'GET' && r.path === '/api/v1/widgets')).toBe(true);
    const cert = await certify11xGate(proj, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
      allowUnmergedExamples: true,
    });
    expect(cert.checks.zero_orphan_api_endpoints).toBe(true);
  });

  it('rejects expect_red bypass on SKIPPED or infra failure without observed failing tests', async () => {
    const proj = mkTmp('qa-ola0-red-');
    writeFile(path.join(proj, 'Makefile'), 'qa-unit:\n\t@echo ok\n');
    const noopGit = (() => '') as unknown as typeof execFileSync;

    const skippedRes = await runEphemeralQa(proj, 'unit', 30, {
      expectRed: true,
      skipIfDocsOnly: true,
      execFileSyncFn: ((cmd: string, args?: readonly string[]) => {
        if (path.basename(cmd) === 'git' && args?.includes('status')) return ' M README.md\n';
        return '';
      }) as unknown as typeof execFileSync,
    });
    expect(skippedRes.status).toBe('FAILED');
    expect(skippedRes.red_phase_verified).toBe(false);
    expect(skippedRes.tail_log).toContain('[TDD-RED-INVALID]');

    const infraFailExec = ((
      _bin: string,
      _args: readonly string[],
      _opts: unknown,
      cb: (err: Error | null, stdout: string, stderr: string) => void
    ) => {
      cb(Object.assign(new Error('make error'), { code: 2 }), '', 'Makefile:1: *** syntax error.  Stop.');
    }) as unknown as typeof execFile;

    const infraRes = await runEphemeralQa(proj, 'unit', 30, {
      expectRed: true,
      execFileFn: infraFailExec,
      execFileSyncFn: noopGit,
    });
    expect(infraRes.status).toBe('FAILED');
    expect(infraRes.red_phase_verified).toBe(false);
    expect(infraRes.tail_log).toContain('[TDD-RED-INVALID]');
  });

  it('detects PHP eval/exec/proc_open/popen, scans 5 new ecosystems for SEC-10, and ignores comments in SEC-06 and shell tokens', async () => {
    const proj = mkTmp('qa-ola0-sec-');
    const fakeTok = ['ghp', '_', 'A'.repeat(24)].join('');
    writeFile(
      path.join(proj, 'src', 'danger.php'),
      '<?php\n$pdo->exec("SELECT 1");\neval($input);\nproc_open($cmd, [], $pipes);\npopen($cmd, "r");\nexec($cmd);\n'
    );
    writeFile(path.join(proj, 'src', 'main.go'), `package main\nconst tok = "${fakeTok}"\n`);
    writeFile(path.join(proj, 'src', 'App.cs'), `class App { string T = "${fakeTok}"; }\n`);
    writeFile(path.join(proj, 'src', 'Main.java'), `class Main { String t = "${fakeTok}"; }\n`);
    writeFile(path.join(proj, 'src', 'main.dart'), `const tok = '${fakeTok}';\n`);
    writeFile(path.join(proj, 'src', 'lib.rs'), `const TOK: &str = "${fakeTok}";\n`);
    writeFile(path.join(proj, 'src', 'mod.cts'), `export const tok = '${fakeTok}';\n`);
    writeFile(
      path.join(proj, 'src', 'safe.ts'),
      '// Do not use innerHTML or v-html or __proto__ here\nexport const safe = 1;\n'
    );

    const audit = await auditSecurityStigOwasp(proj, { maxFindings: 100 });
    const phpSec03 = audit.findings.filter((f) => f.rule_id === 'SEC-03' && f.file === 'src/danger.php');
    expect(phpSec03.map((f) => f.line)).toEqual([3, 4, 5, 6]);

    const sec10Files = new Set(audit.findings.filter((f) => f.rule_id === 'SEC-10').map((f) => f.file));
    expect(sec10Files.has('src/main.go')).toBe(true);
    expect(sec10Files.has('src/App.cs')).toBe(true);
    expect(sec10Files.has('src/Main.java')).toBe(true);
    expect(sec10Files.has('src/main.dart')).toBe(true);
    expect(sec10Files.has('src/lib.rs')).toBe(true);
    expect(sec10Files.has('src/mod.cts')).toBe(true);

    expect(audit.findings.some((f) => f.rule_id === 'SEC-06' && f.file === 'src/safe.ts')).toBe(false);
    expect(splitShellTokens('echo ok # docker run --privileged alpine')).toEqual(['echo', 'ok']);
    expect(splitShellTokens('# ignored line\necho second')).toEqual(['echo', 'second']);

    // SEC-09 & QA-MYPY-01 dynamic apps/*, services/* and unreadable subdir containers
    const mono = mkTmp('qa-ola0-mono-');
    writeFile(path.join(mono, 'apps', 'web', 'package.json'), '{"name":"web"}');
    writeFile(path.join(mono, 'services', 'api', 'pyproject.toml'), '[tool.mypy]\nstrict = true\n');
    writeFile(path.join(mono, 'services', 'api', 'Makefile'), 'qa-lint:\n\truff check src\n');
    const unreadableApps = path.join(mono, 'packages');
    fs.mkdirSync(unreadableApps, { recursive: true });
    const unreadableSvcs = path.join(mono, 'apps', 'secret');
    fs.mkdirSync(unreadableSvcs, { recursive: true });
    fs.chmodSync(unreadableApps, 0o000);
    try {
      const monoAudit = await auditSecurityStigOwasp(mono);
      expect(monoAudit.findings.some((f) => f.rule_id === 'SEC-09')).toBe(true);
      expect(monoAudit.findings.some((f) => f.rule_id === 'QA-MYPY-01')).toBe(true);
    } finally {
      fs.chmodSync(unreadableApps, 0o700);
    }
    const unreadableSvcRoot = mkTmp('qa-ola0-mypy-unreadable-');
    const badServices = path.join(unreadableSvcRoot, 'services');
    fs.mkdirSync(badServices, { recursive: true });
    fs.chmodSync(badServices, 0o000);
    try {
      const unreadableAudit = await auditSecurityStigOwasp(unreadableSvcRoot);
      expect(unreadableAudit.passed).toBe(true);
      expect(unreadableAudit.findings_count.CRITICAL).toBe(0);
    } finally {
      fs.chmodSync(badServices, 0o700);
    }
  });

  it('merges missing Makefile variables even when .PHONY is absent', () => {
    const target = 'build:\n\t@echo building\n';
    const example = 'QA_OFFLINE ?= 0\n\nqa-unit:\n\t@echo unit\n';
    const res = mergeMakefileContent(target, example);
    expect(res.merged).toContain('QA_OFFLINE ?= 0');
    expect(res.changes.some((c) => c.includes('QA_OFFLINE'))).toBe(true);
  });

  it('pins externalScannerRunner images, mounts CodeQL DB rw, and chooses Trivy scanners by offline DB presence', async () => {
    expect(PINNED_SEMGREP_SARIF_IMAGE).toContain('@sha256:');
    expect(PINNED_CODEQL_SARIF_IMAGE).toContain('@sha256:');

    const proj = mkTmp('qa-ola0-sarif-');
    const locks = path.join(proj, '.locks');
    const calls: Array<readonly string[]> = [];
    const mockExec = ((
      _bin: string,
      args: readonly string[],
      _opts: unknown,
      cb: (err: Error | null, stdout: string, stderr: string) => void
    ) => {
      calls.push(args);
      cb(null, '', '');
    }) as unknown as typeof execFile;

    // Semgrep .semgrep.yaml auto-detected
    writeFile(path.join(proj, '.semgrep.yaml'), 'rules: []\n');
    const sg = await runExternalSarifScannerInDocker(proj, {
      scanner: 'semgrep',
      execFileFn: mockExec,
      guardrails: { lockDir: locks, platform: 'darwin' },
    });
    expect(sg.status).toBe('PASSED');
    expect(calls[0]).toContain('/workspace/.semgrep.yaml');

    // Trivy with offline DB present uses vuln,misconfig,secret + --skip-db-update
    writeFile(path.join(proj, '.trivycache', 'db', 'trivy.db'), 'sqlite');
    const tv = await runExternalSarifScannerInDocker(proj, {
      scanner: 'trivy',
      execFileFn: mockExec,
      guardrails: { lockDir: locks, platform: 'darwin' },
    });
    expect(tv.status).toBe('PASSED');
    expect(calls[1]).toEqual(
      expect.arrayContaining(['--scanners', 'vuln,misconfig,secret', '--offline-scan', '--skip-db-update'])
    );

    // CodeQL missing DB -> BLOCKED; existing DB -> /codeql-db:rw
    const cqlMissing = await runExternalSarifScannerInDocker(proj, {
      scanner: 'codeql',
      execFileFn: mockExec,
      guardrails: { lockDir: locks, platform: 'darwin' },
    });
    expect(cqlMissing.status).toBe('BLOCKED');

    fs.mkdirSync(path.join(proj, '.agents', '.cache', 'codeql-db'), { recursive: true });
    const cqlOk = await runExternalSarifScannerInDocker(proj, {
      scanner: 'codeql',
      execFileFn: mockExec,
      guardrails: { lockDir: locks, platform: 'darwin' },
    });
    expect(cqlOk.status).toBe('PASSED');
    expect(calls[2]).toEqual(
      expect.arrayContaining(['--cap-drop=ALL', `${path.join(proj, '.agents', '.cache', 'codeql-db')}:/codeql-db:rw`, '/codeql-db'])
    );
  });

  it('handles unreadable thermal sysfs, fresh empty lock files, Vibe Rescue connector filtering, and Vibe Dockerfile pinning', async () => {
    const tmp = mkTmp('qa-ola0-guard-');
    const thermalDir = path.join(tmp, 'thermal');
    const z0 = path.join(thermalDir, 'thermal_zone0');
    writeFile(path.join(z0, 'temp'), '45000');
    fs.mkdirSync(path.join(z0, 'trip_point_0_type')); // directory causes EISDIR in readZoneCriticalCelsius
    writeFile(path.join(z0, 'trip_point_1_type'), 'critical');
    fs.mkdirSync(path.join(z0, 'trip_point_1_temp')); // directory causes EISDIR on readFileSync
    const meminfoPath = path.join(tmp, 'meminfo');
    writeFile(meminfoPath, 'MemTotal:       16000000 kB\nMemAvailable:    8000000 kB\n');
    const pre = runPreFlightDockerGuards(tmp, { platform: 'linux', thermalBaseDir: thermalDir, meminfoPath });
    expect(pre.blocked).toBe(false);
    const badThermalDir = path.join(tmp, 'thermal-unreadable');
    fs.mkdirSync(badThermalDir, { recursive: true });
    fs.chmodSync(badThermalDir, 0o000);
    try {
      expect(
        runPreFlightDockerGuards(tmp, { platform: 'linux', thermalBaseDir: badThermalDir, meminfoPath }).blocked
      ).toBe(false);
    } finally {
      fs.chmodSync(badThermalDir, 0o700);
    }

    // Fresh 0-byte lock file is NOT deleted prematurely; stale 0-byte lock (>1500ms) IS reclaimed
    const lockDir = path.join(tmp, 'locks');
    fs.mkdirSync(lockDir, { recursive: true });
    const lockFile = path.join(lockDir, 'qa-11x-docker-slot-1.lock');
    fs.writeFileSync(lockFile, '', 'utf8');
    const slotFail = await acquireDockerSlotLock({
      resolvedPath: tmp,
      stage: 'unit',
      timeoutMs: 25,
      deps: { lockDir, maxConcurrent: 1, pollIntervalMs: 10 },
    });
    expect(slotFail).toBeNull();
    expect(fs.existsSync(lockFile)).toBe(true);
    const past = new Date(Date.now() - 5_000);
    fs.utimesSync(lockFile, past, past);
    const reclaimed = await acquireDockerSlotLock({
      resolvedPath: tmp,
      stage: 'unit',
      timeoutMs: 50,
      deps: { lockDir, maxConcurrent: 1, pollIntervalMs: 10 },
    });
    expect(reclaimed).not.toBeNull();
    reclaimed?.release();

    // Also test non-numeric thermal temp + nonexistent thermal base dir
    const z1 = path.join(thermalDir, 'thermal_zone1');
    writeFile(path.join(z1, 'temp'), 'not-a-number');
    expect(
      runPreFlightDockerGuards(tmp, { platform: 'linux', thermalBaseDir: thermalDir, meminfoPath }).blocked
    ).toBe(false);
    expect(
      runPreFlightDockerGuards(tmp, {
        platform: 'linux',
        thermalBaseDir: path.join(tmp, 'no-thermal'),
        meminfoPath,
      }).blocked
    ).toBe(false);

    // Connector-only .bolt/prompt, .lovable/rules.md, .v0/rules.md do NOT false-trigger Vibe Rescue
    const cleanRepo = mkTmp('qa-ola0-vibe-clean-');
    writeFile(path.join(cleanRepo, '.bolt', 'prompt'), 'connector');
    writeFile(path.join(cleanRepo, '.lovable', 'rules.md'), 'connector');
    writeFile(path.join(cleanRepo, '.v0', 'rules.md'), 'connector');
    expect(detectProjectStackProfile(cleanRepo).vibeMarkers).toEqual([]);
    expect((await inspectProjectConfig(cleanRepo)).detected_stacks).not.toContain('vibe-rescue');
    expect(resolveAllowedToolNames('auto', cleanRepo)?.has('audit_vibe_prototype')).toBe(false);

    // .replit, .lovable extra file, and .v0 extra file trigger Vibe Rescue
    writeFile(path.join(cleanRepo, '.replit'), 'run = "npm start"\n');
    writeFile(path.join(cleanRepo, '.lovable', 'project.json'), '{}');
    writeFile(path.join(cleanRepo, '.v0', 'config.json'), '{}');
    const vibeProfile = detectProjectStackProfile(cleanRepo);
    expect(vibeProfile.vibeMarkers).toEqual(expect.arrayContaining(['.replit', '.lovable', '.v0']));
    expect((await inspectProjectConfig(cleanRepo)).detected_stacks).toContain('vibe-rescue');
    expect(resolveAllowedToolNames('auto', cleanRepo)?.has('audit_vibe_prototype')).toBe(true);

    // auditVibePrototype rejects FROM node:22 without @sha256: and defaults qa11x-rescue on dryRun: false
    const vibeDir = mkTmp('qa-ola0-vibe-audit-');
    writeFile(path.join(vibeDir, 'Dockerfile'), 'FROM node:22\nUSER 1001\n');
    writeFile(path.join(vibeDir, 'tests', 'app.test.ts'), 'export const x = 1;\n');
    const vibeRes = auditVibePrototype({ targetDir: '.', dryRun: false }, { workspaceRoot: vibeDir });
    expect(vibeRes.findings.some((f) => f.ruleId === 'VIBE-QA-005')).toBe(true);
    expect(vibeRes.writtenFiles.length).toBeGreaterThan(0);
    expect(fs.existsSync(path.join(vibeDir, 'qa11x-rescue', 'RESCUE_PLAN.md'))).toBe(true);
  });

  it('blocks rm /etc -rf, dangling symlinks, omitted CALM controls, and SvelteKit SSR module/unused browser bypasses', async () => {
    const ws = mkTmp('qa-ola0-sec2-');
    const dangling = path.join(ws, 'dangling.xml');
    fs.symlinkSync('/nonexistent/outside/target.xml', dangling);

    const trajDangling = await evaluateAgentTrajectory({
      mode: 'offline',
      workspaceRoot: ws,
      testPath: 'dangling.xml',
      steps: [{ tool: 'inspect_ast_blast_radius', status: 'passed' }],
    });
    expect(trajDangling.violations.some((v) => v.code === 'PATH_TRAVERSAL')).toBe(true);

    // Internal dangling symlink (points inside ws to nonexistent file) + nonexistent testPath
    const internalDangling = path.join(ws, 'internal-dangling.xml');
    fs.symlinkSync(path.join(ws, 'does-not-exist.xml'), internalDangling);
    const trajInternal = await evaluateAgentTrajectory({
      mode: 'offline',
      workspaceRoot: ws,
      testPath: 'internal-dangling.xml',
      steps: [{ tool: 'inspect_ast_blast_radius', status: 'passed' }],
    });
    expect(trajInternal.violations.some((v) => v.code === 'PATH_TRAVERSAL')).toBe(true);
    const trajMissing = await evaluateAgentTrajectory({
      mode: 'offline',
      workspaceRoot: ws,
      testPath: 'missing-test.py',
      steps: [{ tool: 'inspect_ast_blast_radius', status: 'passed' }],
    });
    expect(trajMissing.violations.some((v) => v.code === 'PATH_TRAVERSAL')).toBe(false);

    const trajRm = await evaluateAgentTrajectory({
      mode: 'offline',
      workspaceRoot: ws,
      steps: [
        { tool: 'bash', args: { cmd: 'rm /etc -rf' }, status: 'passed' },
        { tool: 'bash', args: { cmd: 'rm -r -- /var' }, status: 'passed' },
      ],
    });
    expect(trajRm.violations.some((v) => v.code === 'FORBIDDEN_COMMAND')).toBe(true);

    const gateDangling = evaluateReleaseReadiness({
      workspaceRoot: ws,
      junitXmlPath: 'dangling.xml',
      scope: 'full',
    });
    expect(gateDangling.blockingReasons.some((r) => r.code === 'PATH_TRAVERSAL')).toBe(true);
    const gateMissingWs = evaluateReleaseReadiness({
      workspaceRoot: path.join(ws, 'no-such-root'),
      junitXmlPath: 'report.xml',
      scope: 'full',
    });
    expect(gateMissingWs.blockingReasons.some((r) => r.code === 'FILE_NOT_FOUND')).toBe(true);

    // CALM generic rejects omitted controls consistently with controls: {}
    writeFile(
      path.join(ws, 'architecture', 'no-ctrl.calm.json'),
      JSON.stringify({
        nodes: [
          { 'unique-id': 'a', 'node-type': 'service', name: 'A', description: 'A' },
          { 'unique-id': 'b', 'node-type': 'database', name: 'B', description: 'B' },
        ],
        relationships: [
          {
            'unique-id': 'r1',
            'relationship-type': { connects: { source: { node: 'a' }, destination: { node: 'b' } } },
          },
        ],
      })
    );
    const calmNoCtrl = validateCalmArchitecture({
      workspaceRoot: ws,
      architecturePath: 'architecture/no-ctrl.calm.json',
      profile: 'generic',
    });
    expect(calmNoCtrl.valid).toBe(false);
    expect(calmNoCtrl.violations.some((v) => v.code === 'MISSING_REQUIRED_CONTROL')).toBe(true);

    // SvelteKit <script module> + <script> with unused import { browser }
    const svelteProj = mkTmp('qa-ola0-svelte-');
    writeFile(
      path.join(svelteProj, 'package.json'),
      JSON.stringify({ name: 'sk-app', dependencies: { '@sveltejs/kit': '^2.0.0' } })
    );
    writeFile(path.join(svelteProj, '.npmrc'), 'ignore-scripts=true\n');
    writeFile(
      path.join(svelteProj, 'src', 'routes', '+page.svelte'),
      [
        '<script module>',
        '  export const prerender = true;',
        '</script>',
        '<script>',
        "  import { browser } from '$app/environment';",
        '  const theme = localStorage.getItem("theme");',
        '</script>',
        '<p>{theme}</p>',
      ].join('\n')
    );
    const skAudit = await auditSecurityStigOwasp(svelteProj);
    expect(skAudit.findings.some((f) => f.rule_id === 'QA-SSR-HYDRATION-01')).toBe(true);
  });

  it('fixes M37 pyramid/ecosystem extractors, CLI flags, Zsh escaping, TMS timeout, and Goose YAML scoping', async () => {
    expect(MAX_TIMEOUT_MS).toBe(600_000);

    // Invalid QA_11X_TOOLSET does not print 'undefined'
    const prevToolset = process.env.QA_11X_TOOLSET;
    process.env.QA_11X_TOOLSET = 'bogus-mode';
    try {
      expect(() => parseToolsetMode()).toThrow(/bogus-mode/);
    } finally {
      if (prevToolset === undefined) delete process.env.QA_11X_TOOLSET;
      else process.env.QA_11X_TOOLSET = prevToolset;
    }

    // Completion Zsh escapes ':' and honors --lang en on error
    const zsh = runCompletionCli(['zsh']);
    expect(zsh.exitCode).toBe(0);
    expect(zsh.output).toContain('\\:');
    const enErr = runCompletionCli(['--lang', 'en']);
    expect(enErr.exitCode).toBe(1);
    expect(enErr.output).toContain('Specify a supported shell');
    const enBadShell = runCompletionCli(['--lang', 'en', 'powershell']);
    expect(enBadShell.exitCode).toBe(1);
    expect(enBadShell.output).toContain('Unsupported shell');

    // Pyramid: Django L06/L10 applicable, Next app/health/route.ts, Symfony multi-method/default/empty, coverage branches: 40 rejected
    const pyrProj = mkTmp('qa-ola0-pyr-');
    writeFile(path.join(pyrProj, 'pyproject.toml'), '[project]\nname = "dj"\n');
    writeFile(path.join(pyrProj, 'manage.py'), '# django\n');
    writeFile(
      path.join(pyrProj, 'app', 'urls.py'),
      'urlpatterns = [path("admin/", admin_view), path("health/", view)]\n'
    );
    writeFile(path.join(pyrProj, 'app', 'health', 'route.ts'), 'export async function GET() {}\n');
    writeFile(
      path.join(pyrProj, 'src', 'Controller', 'ItemController.php'),
      [
        '<?php',
        '#[Route("/items", methods: ["GET", "POST"])]',
        '#[Route("/default-get")]',
        '#[Route("/empty-methods", methods: [])]',
        'class ItemController {}',
      ].join('\n')
    );
    writeFile(path.join(pyrProj, 'jest.config.js'), 'module.exports = { coverageThreshold: { global: { lines: 95, branches: 40 } } };\n');
    const pyr = await auditTestPyramidGaps(pyrProj);
    const l06 = pyr.layers_audit.find((l) => l.layer_id === 'L06_BDD_API_KARATE');
    const l10 = pyr.layers_audit.find((l) => l.layer_id === 'L10_PERF_LOAD_STRESS');
    expect(l06?.status).not.toBe('NOT_APPLICABLE');
    expect(l10?.status).not.toBe('NOT_APPLICABLE');
    expect(pyr.missing_test_inventory.untested_api_endpoints.some((e) => e.path === '/health')).toBe(true);
    expect(
      pyr.missing_test_inventory.untested_api_endpoints.some((e) => e.method === 'POST' && e.path === '/items')
    ).toBe(true);

    // Ecosystem specs: .svelte + [action] resolution + Mermaid escaping
    const ecoRoot = mkTmp('qa-ola0-eco-');
    writeFile(
      path.join(ecoRoot, 'web', 'package.json'),
      JSON.stringify({ name: 'web-sk', dependencies: { '@sveltejs/kit': '^2.0.0' } })
    );
    writeFile(path.join(ecoRoot, 'web', 'src', 'routes', '+page.svelte'), '<script>fetch("/api/users/list")</script>');
    writeFile(path.join(ecoRoot, 'api', 'Api.csproj'), '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>');
    writeFile(
      path.join(ecoRoot, 'api', 'Controllers', 'UsersController.cs'),
      [
        '[ApiController]',
        '[Route("api/[controller]/[action]")]',
        'public class UsersController : ControllerBase {',
        '  [HttpGet]',
        '  public IActionResult List() => Ok();',
        '}',
      ].join('\n')
    );
    // Empty nodes/scores returns { p90: 0, medianNodes: 0 } without NaN
    expect(computePercentileAndMedian(new Map(), [])).toEqual({ p90: 0, medianNodes: 0 });
    expect(computePercentileAndMedian(new Map([['a', 4]]), [10])).toEqual({ p90: 10, medianNodes: 4 });
    // Empty nodes with non-empty links produces medianNodes=0 (no NaN)
    writeFile(
      path.join(ecoRoot, 'out', '.graphs', 'api', 'graph.json'),
      JSON.stringify({
        nodes: [],
        links: [{ source: 'Controllers/UsersController.cs', target: 'Services/UserService.cs' }],
      })
    );
    await runAnalyzeEcosystemSpecs({
      workspaceRoot: ecoRoot,
      outputDir: 'out',
      buildGraphs: false,
      generateSkeletons: true,
    });
    const inv = JSON.parse(
      fs.readFileSync(path.join(ecoRoot, 'out', 'ecosystem-inventory.json'), 'utf8')
    ) as EcosystemInventoryDocument;
    const apiProj = inv.projects.find((p) => p.slug === 'api');
    expect(apiProj?.endpoints.some((e) => e.path === '/api/users/list')).toBe(true);

    // Uninstall Goose YAML dry-run includes backupPath, respects comments, and only strips inside extensions:
    const home = mkTmp('qa-ola0-goose-');
    const gooseCfg = path.join(home, '.config', 'goose', 'config.yaml');
    writeFile(
      gooseCfg,
      [
        'extensions:',
        '  # managed extension',
        '  qa-11x:',
        '    cmd: npx',
        'other_section:',
        '  qa-11x:',
        '    keep: true',
      ].join('\n')
    );
    const dryRes = runUninstallCli(['--scope', 'global', '--clients', 'goose', '--dry-run', '--json'], {
      homeDir: home,
      cwd: home,
      platform: 'linux',
    });
    const dryParsed = JSON.parse(dryRes.output) as { items: Array<{ backupPath?: string }> };
    expect(dryParsed.items[0]?.backupPath).toContain('.11x-uninstall-backup');
    const dryNoBackup = runUninstallCli(
      ['--scope', 'global', '--clients', 'goose', '--no-backup', '--dry-run', '--json'],
      { homeDir: home, cwd: home, platform: 'linux' }
    );
    expect(dryNoBackup.output).not.toContain('.11x-uninstall-backup');
    runUninstallCli(['--scope', 'global', '--clients', 'goose'], {
      homeDir: home,
      cwd: home,
      platform: 'linux',
    });
    expect(fs.readFileSync(gooseCfg, 'utf8')).toContain('other_section:\n  qa-11x:');
    // Second run with no qa-11x left inside extensions: -> unchanged
    const secondGoose = runUninstallCli(['--scope', 'global', '--clients', 'goose', '--no-backup', '--dry-run', '--json'], {
      homeDir: home,
      cwd: home,
      platform: 'linux',
    });
    expect(secondGoose.output).toContain('"status":"unchanged"');

    // OpenCode & Zed malformed section keys abort safely instead of silently clobbering user config
    const cfgHome = mkTmp('qa-ola0-mcpcfg-');
    const opencodePath = path.join(cfgHome, '.config', 'opencode', 'opencode.json');
    const zedPath = path.join(cfgHome, '.config', 'zed', 'settings.json');
    writeFile(opencodePath, JSON.stringify({ mcp: 'corrupted' }));
    writeFile(zedPath, JSON.stringify({ context_servers: ['invalid'] }));
    const ocRes = runMcpConfigCli(['--client', 'opencode', '--install'], {
      homeDir: cfgHome,
      platform: 'linux',
    });
    expect(ocRes.exitCode).toBe(1);
    expect(fs.readFileSync(opencodePath, 'utf8')).toContain('"corrupted"');
    const zedRes = runMcpConfigCli(['--client', 'zed', '--install'], {
      homeDir: cfgHome,
      platform: 'linux',
    });
    expect(zedRes.exitCode).toBe(1);
    expect(fs.readFileSync(zedPath, 'utf8')).toContain('"invalid"');

    // Missing /proc/meminfo returns safe non-blocked guard result (null meminfo branch)
    const missingMem = evaluateHostThermalAndMemoryGuard({
      platform: 'linux',
      meminfoPath: path.join(cfgHome, 'nonexistent-meminfo'),
      thermalBaseDir: path.join(cfgHome, 'nonexistent-thermal'),
    });
    expect(missingMem.blocked).toBe(false);
    expect(missingMem.availableMemPct).toBeUndefined();
  });
});
