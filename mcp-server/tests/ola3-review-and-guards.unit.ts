// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import type { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { runCli } from '../src/cli.js';
import { runBlastRadiusCli } from '../src/cli/blast-radius-cli.js';
import { runDoctorCli } from '../src/cli/doctor.js';
import { executeAlpineFallback, removeTarget } from '../src/tools/clean-workspace.js';
import { renderImpactExplorerHtml } from '../src/tools/ecosystem-specs/impactExplorerRenderer.js';
import {
  expandMakefileVariables,
  resolveMakefileDockerRecipes,
} from '../src/tools/ephemeral-runner/makefileParser.js';
import { inspectProjectConfig } from '../src/tools/inspect-project.js';
import { buildPrefilledEmailTemplate } from '../src/tools/propose-evolution-pr.js';
import { runLlmRedTeam } from '../src/tools/runLlmRedTeam.js';
import { auditSecurityStigOwasp } from '../src/tools/security-auditor.js';
import { auditTestPyramidGaps } from '../src/tools/test-pyramid-auditor.js';
import { isRunningAsRoot, resolveGitBinary, skipIfRoot } from './helpers/testEnvGuards.js';

const createdDirs: string[] = [];

function mkTmp(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  createdDirs.push(dir);
  return dir;
}

function writeText(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, 'utf8');
}

afterEach(() => {
  vi.restoreAllMocks();
  while (createdDirs.length > 0) {
    const dir = createdDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('Ola 3 review fixes, SSR hydration & security guards', () => {
  it('makefileParser: distinguishes deferred (=) vs immediate (:=) variables, collapses $$ cleanly, and bounds recursion', () => {
    const proj = mkTmp('qa-ola3-mk-');

    // Deferred (=) with $$ shell variable must collapse $$ -> $ once when expanded in recipe
    const mkDeferred = [
      'SHELL_CMD = echo $${QA_OFFLINE:-0}',
      'SHELL_CMD += done',
      'IMM := $${QA_OFFLINE:-0}',
      'IMM += ok',
      'qa-unit:',
      '\tdocker run --rm alpine sh -c "$(SHELL_CMD) && echo $(IMM)"',
    ].join('\n');
    const res = resolveMakefileDockerRecipes(mkDeferred, 'qa-unit', proj);
    expect(res.ok).toBe(true);
    if (res.ok) {
      const cmdStr = res.commands[0]?.join(' ') ?? '';
      expect(cmdStr).toContain('echo ${QA_OFFLINE:-0} done');
      expect(cmdStr).toContain('echo ${QA_OFFLINE:-0} ok');
      expect(cmdStr).not.toContain('$${QA_OFFLINE');
    }

    // Reassigning a previously deferred var with := stops deferred re-expansion
    const mkOverride = [
      'VAL = $${KEEP_ME}',
      'VAL := $${KEEP_ME}',
      'qa-lint:',
      '\tdocker run --rm alpine sh -c "echo $(VAL)"',
    ].join('\n');
    const overrideRes = resolveMakefileDockerRecipes(mkOverride, 'qa-lint', proj);
    expect(overrideRes.ok).toBe(true);
    if (overrideRes.ok) {
      expect(overrideRes.commands[0]?.join(' ')).toContain('echo ${KEEP_ME}');
    }

    // Self-referencing deferred vars and recursive $(if ...) terminate safely without stack overflow
    const vars = new Map<string, string>([
      ['SELF', '$(SELF)'],
      ['INF', '$(if 1,$(INF))'],
      ['FILT', '$(filter %,$(FILT))'],
      ['ORREC', '$(or ,$(ORREC))'],
    ]);
    const deferred = new Set(['SELF', 'INF', 'FILT', 'ORREC']);
    expect(() => expandMakefileVariables('$(SELF)', vars, 0, deferred)).not.toThrow();
    expect(() => expandMakefileVariables('$(INF)', vars, 0, deferred)).not.toThrow();
    expect(() => expandMakefileVariables('$(FILT)', vars, 0, deferred)).not.toThrow();
    expect(() => expandMakefileVariables('$(ORREC)', vars, 0, deferred)).not.toThrow();
  });

  it('clean-workspace: canonicalizes dotted and trailing-slash targets and blocks .agents root removal', () => {
    const proj = mkTmp('qa-ola3-clean-');
    writeText(path.join(proj, '.agents', '.cache', 'certify_state.json'), '{}');
    writeText(path.join(proj, '.agents', 'ACTIVE_TASK.md'), '# active');
    writeText(path.join(proj, 'sub', '.agents', 'rules.md'), '# sub');

    const unsafeTargets = [
      './.',
      '././',
      '.agents',
      '.agents/',
      './.agents',
      'sub/.agents',
      '.agents/.cache/',
      '.agents/./.cache',
      '.agents/.cache/./certify_state.json',
    ];
    for (const target of unsafeTargets) {
      const removed = removeTarget(proj, target);
      expect(removed.removed).toBe(false);
    }

    const execMock = vi.fn() as unknown as typeof execFileSync;
    const fb = executeAlpineFallback(proj, unsafeTargets, execMock);
    expect(fb).toBe(false);
    expect(execMock).not.toHaveBeenCalled();
  });

  it('propose-evolution-pr: computes code fence from sanitized snippet rather than raw input', () => {
    const { emailTemplate } = buildPrefilledEmailTemplate(
      {
        project_path: '.',
        improvement_title: 'Fence sanitization parity',
        target_blueprint_file: '.agents/rules/secure_development_and_testing_guidelines.md',
        empirical_rationale: 'Verify fence safety after email sanitization.',
        proposed_content_or_snippet: '```ts\nconst url = "https://user:pass@example.com/hook";\n```',
      },
      'fence-sanitization-parity',
      {
        targetMcpComponent: 'mcp-server/src/tools/propose-evolution-pr.ts',
        targetHumanDocFile: 'docs/specs/README.md',
      }
    );
    expect(emailTemplate.body).toContain('````markdown');
    expect(emailTemplate.body).toContain('````\n');
    expect(emailTemplate.body).not.toContain('user:pass@example.com');
  });

  it('runLlmRedTeam: ignores nested plugin config keys when collecting redteam plugin IDs', async () => {
    const proj = mkTmp('qa-ola3-redteam-');
    writeText(
      path.join(proj, 'promptfooconfig.yaml'),
      [
        'prompts:',
        '  - "Hello {{user}}"',
        'providers:',
        '  - id: openai:gpt-4.1-mini',
        'defaultTest:',
        '  assert:',
        '    - type: is-json',
        'redteam:',
        '  purpose: "Demo assistant"',
        '  plugins:',
        '    - id: pii',
        '      config:',
        '        severity: high',
        '    - id: jailbreak',
        '    - id: rbac',
        '  strategies:',
        '    - id: prompt-injection',
        '      config:',
        '        mode: strict',
        '    - id: excessive-agency',
        '  entities:',
        '    - rbac',
      ].join('\n')
    );
    const res = await runLlmRedTeam({ workspaceRoot: proj, mode: 'offline' });
    expect(res.passed).toBe(true);
    expect(res.owaspCoverage).toEqual(
      expect.arrayContaining(['pii', 'jailbreak', 'rbac', 'prompt-injection', 'excessive-agency'])
    );

    // Negative check: category listed ONLY under entities: (not plugins/strategies) must NOT count
    writeText(
      path.join(proj, 'promptfooconfig.yaml'),
      [
        'prompts:',
        '  - "Hello {{user}}"',
        'providers:',
        '  - id: openai:gpt-4.1-mini',
        'defaultTest:',
        '  assert:',
        '    - type: is-json',
        'redteam:',
        '  plugins:',
        '    - id: pii',
        '      config:',
        '        severity: high',
        '    - id: jailbreak',
        '  entities:',
        '    - rbac',
      ].join('\n')
    );
    const resEntitiesOnly = await runLlmRedTeam({ workspaceRoot: proj, mode: 'offline' });
    expect(resEntitiesOnly.owaspCoverage).toContain('pii');
    expect(resEntitiesOnly.owaspCoverage).toContain('jailbreak');
    expect(resEntitiesOnly.owaspCoverage).not.toContain('rbac');
  });

  it('SEC-12: does not leak sibling @decorator or ApprovalRequest into a preceding Python MCP handler', async () => {
    const proj = mkTmp('qa-ola3-sec12-');
    writeText(
      path.join(proj, 'src', 'mcp_dispatcher.py'),
      [
        'async def delete_record(record_id: str) -> dict:',
        '    return {"deleted": record_id}',
        '',
        '@require_approval("ApprovalRequest")',
        'async def update_record(record_id: str, claims: dict) -> dict:',
        '    assert claims["role"] == "admin"',
        '    return {"updated": record_id}',
      ].join('\n')
    );
    const audit = await auditSecurityStigOwasp(proj);
    const sec12 = audit.findings.filter((f) => f.rule_id === 'SEC-12');
    expect(sec12).toHaveLength(1);
    expect(sec12[0]?.line).toBe(1);
  });

  it('B-014 & R-057: enforces dark colorScheme before page.goto across hooks, test.use, test.step, and exposes testEnvGuards', async () => {
    const makeSsrProj = (suffix: string, e2eBody: string): string => {
      const dir = mkTmp(`qa-ola3-b014-${suffix}-`);
      writeText(
        path.join(dir, 'package.json'),
        JSON.stringify({
          name: 'ssr-theme-app',
          dependencies: { next: '15.2.0', react: '19.0.0' },
        })
      );
      writeText(path.join(dir, 'src', 'theme.css'), '@media (prefers-color-scheme: dark) { body { color: #fff; } }\n');
      writeText(path.join(dir, 'playwright.config.ts'), 'export default { use: { baseURL: "http://127.0.0.1:3000" } };\n');
      writeText(path.join(dir, 'e2e', 'accessibility.e2e.ts'), e2eBody);
      return dir;
    };

    // Negative 1: emulateMedia in helper above test() + page.goto() before emulateMedia inside test()
    const badHelperProj = makeSsrProj(
      'bad-helper',
      [
        "async function helper(page: any) { await page.emulateMedia({ colorScheme: 'light' }); await page.emulateMedia({ colorScheme: 'dark' }); }",
        "test.beforeEach(async ({ page }) => { page.on('console', () => {}); });",
        "test('post-goto emulate fails', async ({ page }) => {",
        "  const errs: string[] = []; page.on('pageerror', (e) => { if (/hydration/i.test(String(e))) errs.push(String(e)); });",
        "  await page.goto('/');",
        "  await page.emulateMedia({ colorScheme: 'dark' });",
        '});',
      ].join('\n')
    );
    expect(
      (await auditSecurityStigOwasp(badHelperProj)).findings.some((f) => f.rule_id === 'QA-SSR-HYDRATION-01')
    ).toBe(true);

    // Negative 2: light-only emulateMedia before goto + dark AFTER goto must still flag QA-SSR-HYDRATION-01
    const lightBeforeDarkAfterProj = makeSsrProj(
      'light-before-dark-after',
      [
        "test('light before goto, dark after goto', async ({ page }) => {",
        "  page.on('console', (m) => { /hydration/i.test(m.text()); });",
        "  await page.emulateMedia({ colorScheme: 'light' });",
        "  await page.goto('/');",
        "  await page.emulateMedia({ colorScheme: 'dark' });",
        '});',
      ].join('\n')
    );
    expect(
      (await auditSecurityStigOwasp(lightBeforeDarkAfterProj)).findings.some((f) => f.rule_id === 'QA-SSR-HYDRATION-01')
    ).toBe(true);

    // Positive 1: emulateMedia before page.goto in the same test() block
    const goodBlockProj = makeSsrProj(
      'good-block',
      [
        "test('dual scheme before goto', async ({ page }) => {",
        "  for (const colorScheme of ['light', 'dark'] as const) {",
        "    page.on('console', (m) => { /hydration/i.test(m.text()); });",
        '    await page.emulateMedia({ colorScheme });',
        "    await page.goto('/');",
        '  }',
        '});',
      ].join('\n')
    );
    expect(
      (await auditSecurityStigOwasp(goodBlockProj)).findings.some((f) => f.rule_id === 'QA-SSR-HYDRATION-01')
    ).toBe(false);

    // Positive 2: emulateMedia before test.step(...) wrapping page.goto()
    const testStepProj = makeSsrProj(
      'test-step',
      [
        "test('emulate before test.step goto', async ({ page }) => {",
        "  page.on('console', (m) => { /hydration/i.test(m.text()); });",
        "  for (const colorScheme of ['light', 'dark'] as const) {",
        '    await page.emulateMedia({ colorScheme });',
        "    await test.step('open home', async () => {",
        "      await page.goto('/');",
        '    });',
        '  }',
        '});',
      ].join('\n')
    );
    expect(
      (await auditSecurityStigOwasp(testStepProj)).findings.some((f) => f.rule_id === 'QA-SSR-HYDRATION-01')
    ).toBe(false);

    // Positive 3: test.use({ colorScheme: 'dark' }) scoped in E2E file
    const testUseProj = makeSsrProj(
      'test-use',
      [
        "test.describe('light', () => { test.use({ colorScheme: 'light' }); test('l', async ({ page }) => { await page.goto('/'); }); });",
        "test.describe('dark', () => {",
        "  test.use({ colorScheme: 'dark' });",
        "  test('d', async ({ page }) => {",
        "    page.on('pageerror', (e) => { /hydration/i.test(String(e)); });",
        "    await page.goto('/');",
        '  });',
        '});',
      ].join('\n')
    );
    expect(
      (await auditSecurityStigOwasp(testUseProj)).findings.some((f) => f.rule_id === 'QA-SSR-HYDRATION-01')
    ).toBe(false);

    // Positive 4: second beforeEach hook (inside second describe) calls emulateMedia({ colorScheme: 'dark' })
    const secondHookProj = makeSsrProj(
      'second-hook',
      [
        "test.beforeEach(async ({ page }) => { page.on('console', () => {}); });",
        "test('first', async ({ page }) => { await page.emulateMedia({ colorScheme: 'light' }); await page.goto('/'); });",
        "test.describe('dark suite', () => {",
        "  test.beforeEach(async ({ page }) => { await page.emulateMedia({ colorScheme: 'dark' }); });",
        "  test('dark test', async ({ page }) => {",
        "    page.on('pageerror', (e) => { /hydration/i.test(String(e)); });",
        "    await page.goto('/');",
        '  });',
        '});',
      ].join('\n')
    );
    expect(
      (await auditSecurityStigOwasp(secondHookProj)).findings.some((f) => f.rule_id === 'QA-SSR-HYDRATION-01')
    ).toBe(false);

    // Positive 5: top-level helper (no test() block), hook-only file, and newContext({ colorScheme: 'dark' })
    const topLevelProj = makeSsrProj(
      'top-level',
      [
        'async function runFlow(page: any) {',
        "  page.on('console', (m: any) => /hydration/i.test(String(m)));",
        "  await page.emulateMedia({ colorScheme: 'light' });",
        "  await page.emulateMedia({ colorScheme: 'dark' });",
        "  await page.goto('/');",
        '}',
      ].join('\n')
    );
    expect(
      (await auditSecurityStigOwasp(topLevelProj)).findings.some((f) => f.rule_id === 'QA-SSR-HYDRATION-01')
    ).toBe(false);

    const hookOnlyProj = makeSsrProj(
      'hook-only',
      [
        "test.beforeEach(async ({ page }) => {",
        "  page.on('console', (m) => /hydration/i.test(m.text()));",
        "  await page.emulateMedia({ colorScheme: 'light' });",
        "  await page.emulateMedia({ colorScheme: 'dark' });",
        '});',
      ].join('\n')
    );
    expect(
      (await auditSecurityStigOwasp(hookOnlyProj)).findings.some((f) => f.rule_id === 'QA-SSR-HYDRATION-01')
    ).toBe(false);

    const newCtxProj = makeSsrProj(
      'new-ctx',
      [
        "test('newContext dual', async ({ browser }) => {",
        "  const c1 = await browser.newContext({ colorScheme: 'light' });",
        "  const c2 = await browser.newContext({ colorScheme: 'dark' });",
        "  c2.on('page', (p) => p.on('console', (m) => /hydration/i.test(m.text())));",
        '  void c1;',
        '});',
      ].join('\n')
    );
    expect(
      (await auditSecurityStigOwasp(newCtxProj)).findings.some((f) => f.rule_id === 'QA-SSR-HYDRATION-01')
    ).toBe(false);

    // testEnvGuards helpers (R-057) + QA governance scripts must not trigger false-positive bash-scripts stack
    const govOnlyPy = mkTmp('qa-ola3-gov-sh-');
    writeText(path.join(govOnlyPy, 'pyproject.toml'), '[project]\nname = "demo"\n[tool.mypy]\nstrict = true\n');
    writeText(path.join(govOnlyPy, 'scripts', 'auditar-infra.sh'), '#!/usr/bin/env bash\nexit 0\n');
    writeText(path.join(govOnlyPy, 'scripts', 'verificar-secretos.sh'), '#!/usr/bin/env bash\nexit 0\n');
    writeText(path.join(govOnlyPy, 'scripts', 'generar-sbom-cyclonedx.sh'), '#!/usr/bin/env bash\nexit 0\n');
    const govInspected = await inspectProjectConfig(govOnlyPy);
    expect(govInspected.detected_stacks).toContain('python');
    expect(govInspected.detected_stacks).not.toContain('bash-scripts');

    expect(typeof isRunningAsRoot()).toBe('boolean');
    expect(typeof skipIfRoot()).toBe('boolean');
    expect(resolveGitBinary().length).toBeGreaterThan(0);
  });

  it('Ola 4 hygiene: bounded blast-radius ints, tms-sync cwd forwarding, doctor monorepo AST, Impact Explorer fit/focus & ZAP pin', async () => {
    const proj = mkTmp('qa-ola4-hygiene-');
    writeText(
      path.join(proj, 'backend', 'pyproject.toml'),
      '[project]\nname = "api"\ndependencies = ["fastapi>=0.115"]\n'
    );
    writeText(
      path.join(proj, 'backend', 'graphify-out', 'graph.json'),
      JSON.stringify({ directed: true, nodes: [{ id: 'a', label: 'a' }], links: [] })
    );

    // blast-radius-cli bounded integer validation (R-040)
    const tokLowEn = await runBlastRadiusCli(['--lang', 'en', '--max-tokens', '99', '-p', proj], { cwd: proj });
    expect(tokLowEn.exitCode).toBe(1);
    expect(tokLowEn.output).toContain('between 100 and 100000');

    const tokHighEs = await runBlastRadiusCli(['--lang', 'es', '--max-tokens', '100001', '-p', proj], { cwd: proj });
    expect(tokHighEs.exitCode).toBe(1);
    expect(tokHighEs.output).toContain('entre 100 y 100000');

    const itemsHigh = await runBlastRadiusCli(['--lang', 'en', '--max-items', '201', '-p', proj], { cwd: proj });
    expect(itemsHigh.exitCode).toBe(1);
    expect(itemsHigh.output).toContain('between 1 and 200');

    // dispatchTmsSyncCommand forwards deps.cwd (R-060)
    const logs: string[] = [];
    const errs: string[] = [];
    const tmsRes = await runCli(
      ['tms-sync', '--mode', 'inventory', '--provider', 'jira', '--dry-run', '--json'],
      { cwd: proj, log: (m) => logs.push(m), errorLog: (m) => errs.push(m) }
    );
    expect(tmsRes.command).toBe('tms-sync');
    expect(logs.length + errs.length).toBeGreaterThan(0);
    const tmsNoCwd = await runCli(
      ['tms-sync', '--mode', 'inventory', '--provider', 'jira', '--dry-run', '--json'],
      { log: (m) => logs.push(m), errorLog: (m) => errs.push(m) }
    );
    expect(tmsNoCwd.command).toBe('tms-sync');

    // doctor derives graphify_graph_present from ast_graph_present in nested monorepos (R-040)
    const docRes = await runDoctorCli([proj, '--offline', '--json'], {
      cwd: proj,
      homeDir: mkTmp('qa-ola4-home-'),
      dockerProbeFn: () => '28.0.0',
      dockerHealthProbeFn: () => ({
        restarting_containers: [],
        orphan_bridge_networks: 0,
        network_manager_unmanaged_ok: true,
        max_temp_c: 55,
        available_mem_pct: 60,
        warnings: [],
      }),
    });
    const docJson = JSON.parse(docRes.output) as {
      graphify_graph_present: boolean;
      project_inspection: { standard_11x_readiness?: { ast_graph_present: boolean } };
    };
    expect(docJson.project_inspection.standard_11x_readiness?.ast_graph_present).toBe(true);
    expect(docJson.graphify_graph_present).toBe(true);

    // impactExplorerRenderer uses getBBox() in #zoom-fit and avoids blocking node-card focus (R-061)
    const html = renderImpactExplorerHtml({
      schema_version: '2.1.0',
      generated_at_utc: '2026-01-01T00:00:00Z',
      workspace_root_name: 'demo',
      nodes: [],
      edges: [],
      stats: {
        nodes_count: 0,
        edges_count: 0,
        cross_repo_edges_count: 0,
        projects_count: 0,
      },
    });
    expect(html).toContain('vp.getBBox()');
    expect(html).toContain('if (!onNodeCard) ev.preventDefault();');

    // L11 DAST action pins zaproxy/zap-stable:2.15.0 (R-037)
    const pyramid = await auditTestPyramidGaps(proj, 'fastapi');
    const l11Plan = pyramid.prioritized_action_plan.find((p) => p.layer_number === 11);
    expect(l11Plan?.action).toContain('zaproxy/zap-stable:2.15.0');
    expect(l11Plan?.action).not.toContain('ghcr.io/zaproxy/zaproxy:stable');
  });
});
