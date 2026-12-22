// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import type { execFile, execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { runCli } from '../src/cli.js';
import { runAuditCli } from '../src/cli/audit-cli.js';
import { runCompletionCli } from '../src/cli/completion.js';
import { probeDockerHostHealth } from '../src/cli/dockerHealthProbe.js';
import { runDoctorCli } from '../src/cli/doctor.js';
import { mapAgentsAction } from '../src/cli/quickstart.js';
import {
  assertNoSymlinkSegmentsFromRoot,
  consolidateLooseBackups,
} from '../src/cli/reconcile/repoHygiene.js';
import { reconcileAgentsGovernance } from '../src/cli/reconcile-agents.js';
import { runUninstallCli } from '../src/cli/uninstall.js';
import { executeTmsSync, runTmsSyncCli } from '../src/integrations/tmsSyncCli.js';
import { parseCoverage, parseLinterAndComplexity, parseQaOutput } from '../src/parsers/output-parsers.js';
import { BlueprintResources } from '../src/resources/blueprint-resources.js';
import { readMobileAppiumBlueprint } from '../src/resources/stackBlueprints.js';
import { registerExtensionResources } from '../src/server/resourcesRegistry.js';
import { TOOL_ANNOTATIONS } from '../src/server/toolResults.js';
import { resolveAllowedToolNames } from '../src/services/toolsetFilter.js';
import { detectProjectSpdxLicense } from '../src/services/agents-connector.js';
import { GitHubFetcher } from '../src/services/github-fetcher.js';
import { extractProjectGovernanceMetadata } from '../src/services/governanceTemplates.js';
import {
  CERTIFY_STATE_REL_PATH,
  checkLintEvidenceForDirtyCode,
  checkRedGreenEvidenceForDirtyCode,
  recordQaStageFindingsState,
} from '../src/services/qa-evidence.js';
import { SurgicalMerger } from '../src/services/surgical-merger.js';
import { runAnalyzeEcosystemSpecs } from '../src/tools/analyzeEcosystemSpecs.js';
import { inspectAstBlastRadius } from '../src/tools/blast-radius.js';
import { certify11xGate } from '../src/tools/certify-gate.js';
import { executeAlpineFallback } from '../src/tools/clean-workspace.js';
import { resolveComposeDirectFallback } from '../src/tools/ephemeral-runner/composeFallback.js';
import { tryAcquireDockerSlotLockSync } from '../src/tools/ephemeral-runner/dockerGuardrails.js';
import { runExternalSarifScannerInDocker } from '../src/tools/ephemeral-runner/externalScannerRunner.js';
import { resolveMakefileDockerRecipes } from '../src/tools/ephemeral-runner/makefileParser.js';
import { inspectProjectConfig } from '../src/tools/inspect-project.js';
import { proposeSkillEvolutionPr } from '../src/tools/propose-evolution-pr.js';
import { runLlmRedTeam } from '../src/tools/runLlmRedTeam.js';
import { auditSecurityStigOwasp } from '../src/tools/security-auditor.js';
import { splitShellTokens } from '../src/tools/security-auditor/ttyAndDockerRules.js';
import { assertSafeTargetPath, runSessionFlightRecorder } from '../src/tools/sessionFlightRecorder.js';
import { auditTestPyramidGaps } from '../src/tools/test-pyramid-auditor.js';
import { evaluateSpecCoverage } from '../src/tools/test-pyramid/specCoverage.js';
import {
  buildSemanticDiffBundle,
  collapseLargeHunk,
  matchesGlobPattern,
} from '../src/utils/diff-bundle.js';
import { collectGitArchSignals } from '../src/utils/git-signals.js';
import { hasAnyQa11xMcpConfig } from '../src/utils/ideConfigPaths.js';
import { skipIfRoot } from './helpers/testEnvGuards.js';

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
  vi.unstubAllEnvs();
  while (createdDirs.length > 0) {
    const dir = createdDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('Ola 3 Task 3.1 Core MCP Remediations (R-004..R-051, RX-04, B-041, BX-03)', () => {
  it('R-004: guards protected/root targets and enforces slot lock & cgroups in executeAlpineFallback', () => {
    const proj = mkTmp('qa-ola3-r004-');
    const calls: string[][] = [];
    const mockExec = ((_bin: string, args?: readonly string[]) => {
      calls.push([...(args ?? [])]);
      return '';
    }) as unknown as typeof execFileSync;

    // Only unsafe targets -> docker never invoked, returns false
    const skippedRes = executeAlpineFallback(
      proj,
      ['.', './', '.agents/.cache', '.agents/.cache/certify_state.json'],
      mockExec,
      { lockDir: path.join(proj, '.locks'), platform: 'darwin' }
    );
    expect(skippedRes).toBe(false);
    expect(calls).toHaveLength(0);

    // Safe target alongside protected target -> only safe target passed with resource limits
    writeText(path.join(proj, '.pytest_cache', 'data'), 'x');
    const mixedRes = executeAlpineFallback(
      proj,
      ['.agents/.cache', '.pytest_cache'],
      mockExec,
      { lockDir: path.join(proj, '.locks'), platform: 'darwin' }
    );
    expect(mixedRes).toBe(true);
    const runCall = calls.find((a) => a[0] === 'run');
    expect(runCall).toBeDefined();
    expect(runCall).toContain('--cpus=1.0');
    expect(runCall).toContain('--memory=256m');
    expect(runCall).toContain('--pids-limit=64');
    expect(runCall?.some((a) => a.includes('.agents/.cache'))).toBe(false);
    expect(runCall?.some((a) => a.includes('.pytest_cache'))).toBe(true);
  });

  it('R-008: validates scanner allowlist, purges stale SARIF, checks rulesPath existence, and marks findings FAILED', async () => {
    const proj = mkTmp('qa-ola3-r008-');
    const sarifDir = path.join(proj, '.agents', '.cache', 'sarif');
    writeText(
      path.join(sarifDir, 'semgrep.sarif'),
      JSON.stringify({ version: '2.1.0', runs: [{ results: [{ ruleId: 'STALE-1', message: { text: 'stale' } }] }] })
    );

    const invalidScannerRes = await runExternalSarifScannerInDocker(proj, {
      scanner: 'unknown-scanner' as 'semgrep',
      guardrails: { enabled: false },
    });
    expect(invalidScannerRes.status).toBe('BLOCKED');
    expect(invalidScannerRes.summary).toContain('no permitido');

    const capturedDockerArgs: string[][] = [];
    const mockFailExec = ((
      _bin: string,
      args: readonly string[],
      _opts: unknown,
      cb: (err: Error | null, stdout: string, stderr: string) => void
    ) => {
      capturedDockerArgs.push([...args]);
      cb(Object.assign(new Error('scanner crash'), { code: 2 }), '', 'boom');
    }) as unknown as typeof execFile;

    const missingRulesRes = await runExternalSarifScannerInDocker(proj, {
      scanner: 'semgrep',
      rulesRelDir: 'does-not-exist-rules',
      execFileFn: mockFailExec,
      guardrails: { enabled: false },
    });
    expect(missingRulesRes.status).toBe('BLOCKED');
    expect(capturedDockerArgs).toHaveLength(0);

    writeText(path.join(proj, '.semgrep.yml'), 'rules: []\n');
    const stalePurgeRes = await runExternalSarifScannerInDocker(proj, {
      scanner: 'semgrep',
      execFileFn: mockFailExec,
      guardrails: { enabled: false },
    });
    expect(stalePurgeRes.status).toBe('FAILED');
    expect(stalePurgeRes.findings_count).toBe(0);
    expect(capturedDockerArgs[0]).toContain('--error');
    expect(capturedDockerArgs[0]?.some((a) => a.includes(':/rules:ro'))).toBe(false);

    const mockFindingsExec = ((
      _bin: string,
      args: readonly string[],
      _opts: unknown,
      cb: (err: Error | null, stdout: string, stderr: string) => void
    ) => {
      capturedDockerArgs.push([...args]);
      writeText(
        path.join(sarifDir, 'trivy.sarif'),
        JSON.stringify({
          version: '2.1.0',
          runs: [
            {
              tool: { driver: { name: 'trivy' } },
              results: [
                {
                  ruleId: 'CVE-2026-0001',
                  level: 'error',
                  message: { text: 'vuln' },
                  locations: [{ physicalLocation: { artifactLocation: { uri: 'package.json' } } }],
                },
              ],
            },
          ],
        })
      );
      cb(null, '', '');
    }) as unknown as typeof execFile;

    writeText(path.join(proj, '.trivycache', 'db', 'trivy.db'), 'sqlite');
    const trivyRes = await runExternalSarifScannerInDocker(proj, {
      scanner: 'trivy',
      execFileFn: mockFindingsExec,
      guardrails: { enabled: false },
    });
    expect(trivyRes.status).toBe('FAILED');
    expect(trivyRes.findings_count).toBe(1);
    expect(capturedDockerArgs[1]).toContain('--exit-code');
    expect(capturedDockerArgs[1]).toContain('--read-only');
  });

  it('RX-04: removes readOnlyHint=true on mutating inspect_ast_blast_radius annotation', () => {
    expect(TOOL_ANNOTATIONS.inspect_ast_blast_radius?.readOnlyHint).toBe(false);
    expect(TOOL_ANNOTATIONS.inspect_ast_blast_radius?.destructiveHint).toBe(false);
  });

  it('R-041: filters non-API env keys accurately and computes improvementOpportunities prior to truncation', async () => {
    const root = mkTmp('qa-ola3-r041-');
    writeText(
      path.join(root, 'api', 'package.json'),
      JSON.stringify({ name: 'api', dependencies: { express: '^4.19.2' } })
    );
    writeText(
      path.join(root, 'api', 'src', 'orders.ts'),
      'import express from "express";\nconst app = express();\napp.post("/api/v1/orders", (_req, res) => res.json({}));\n'
    );
    writeText(
      path.join(root, 'web', 'package.json'),
      JSON.stringify({ name: 'web', dependencies: { react: '^19.0.0' } })
    );
    writeText(
      path.join(root, 'web', '.env.example'),
      [
        'SENTRY_API_URL=https://sentry.example.com',
        'OAUTH_SERVER_URL=https://auth.example.com',
        'DOCS_API_URL=https://docs.example.com',
        'VITE_API_BASE_URL=https://billing.internal/api/v1',
      ].join('\n') + '\n'
    );
    writeText(
      path.join(root, 'web', 'src', 'client.ts'),
      [
        'export const fetchAll = async () => {',
        '  await fetch("/api/v1/orders");',
        '  await fetch("/api/v1/extra-1");',
        '  await fetch("/api/v1/extra-2");',
        '};',
      ].join('\n') + '\n'
    );
    writeText(
      path.join(root, 'mobile', 'package.json'),
      JSON.stringify({ name: 'mobile', dependencies: { 'react-native': '^0.76.0' } })
    );
    writeText(
      path.join(root, 'mobile', 'src', 'orders.ts'),
      'export const createOrder = async () => fetch("/api/v1/orders", { method: "POST" });\n'
    );

    const eco = await runAnalyzeEcosystemSpecs({
      workspaceRoot: root,
      outputDir: 'analysis-out',
      buildGraphs: false,
      maxFindingsPerCategory: 1,
      generateSkeletons: false,
      generateOpenApi: 'never',
      generateImpactExplorer: false,
    });
    const inv = JSON.parse(fs.readFileSync(path.join(root, eco.inventory_path), 'utf8')) as {
      findings: { ENV_CONFIG_DRIFT: Array<{ env_key?: string }> };
      improvement_opportunities: Array<{ id: string }>;
    };
    const driftKeys = inv.findings.ENV_CONFIG_DRIFT.map((d) => d.env_key ?? '');
    expect(driftKeys).not.toContain('SENTRY_API_URL');
    expect(driftKeys).not.toContain('OAUTH_SERVER_URL');
    expect(driftKeys).not.toContain('DOCS_API_URL');
    expect(inv.improvement_opportunities.some((o) => o.id === 'IMP-02')).toBe(true);
  });

  it('R-042 & BX-03: supports hybrid fallback fall-through, karatelabs profile/user, profiler root, PHP parity, and GNU Make semantics', () => {
    const proj = mkTmp('qa-ola3-r042-');
    writeText(path.join(proj, 'package.json'), JSON.stringify({ name: 'hybrid', scripts: { lint: 'eslint .' } }));
    writeText(path.join(proj, 'pyproject.toml'), '[project]\nname = "api"\n');
    writeText(path.join(proj, 'alembic.ini'), '[alembic]\nscript_location = migrations\n');
    writeText(
      path.join(proj, 'docker-compose.qa.yml'),
      [
        'services:',
        '  api:',
        '    image: sinfallas/base-python-uv:3.15',
        '  qa-backend:',
        '    image: sinfallas/base-python-uv:3.15',
        '  karatelabs:',
        '    image: sinfallas/karatelabs:2.1.4',
        '    profiles:',
        '      - karate',
        '  profiler:',
        '    image: sinfallas/base-python-uv:3.15',
        '    user: "0:0"',
      ].join('\n') + '\n'
    );

    const migSteps = resolveComposeDirectFallback(proj, 'migration');
    expect(migSteps?.some((cmd) => cmd.some((a) => a.includes('alembic')))).toBe(true);

    const bddSteps = resolveComposeDirectFallback(proj, 'bdd');
    const karateCmd = bddSteps?.find((cmd) => cmd.includes('karatelabs'));
    expect(karateCmd).toContain('--profile');
    expect(karateCmd).toContain('karate');
    expect(karateCmd).toContain('-u');
    expect(karateCmd).toContain('HOME=/tmp');

    const profileSteps = resolveComposeDirectFallback(proj, 'profile');
    const upStep = profileSteps?.find((cmd) => cmd.includes('up'));
    const profStep = profileSteps?.find((cmd) => cmd.includes('profiler'));
    expect(upStep).toContain('--wait');
    expect(profStep).not.toContain('-u');

    const phpProj = mkTmp('qa-ola3-bx03-php-');
    writeText(path.join(phpProj, 'composer.json'), JSON.stringify({ name: 'acme/php' }));
    writeText(
      path.join(phpProj, 'docker-compose.qa.yml'),
      'services:\n  qa-php:\n    image: sinfallas/base-php-composer:8.5\n'
    );
    const phpParity = resolveComposeDirectFallback(phpProj, 'parity');
    expect(phpParity?.some((cmd) => cmd.includes('qa-php'))).toBe(true);

    // makefileParser: deferred `=`, concatenated deps, `-x` X_OK, and `$(MAKE) -C`
    const mkProj = mkTmp('qa-ola3-mk-');
    writeText(path.join(mkProj, 'nonexec.sh'), '#!/bin/sh\necho hi\n');
    fs.chmodSync(path.join(mkProj, 'nonexec.sh'), 0o600);
    writeText(
      path.join(mkProj, 'sub', 'Makefile'),
      'qa-sub:\n\tdocker run --rm alpine:3.21 echo sub-ok\n'
    );
    const makefileText = [
      'IMG = $(LATER_IMG)',
      'LATER_IMG := alpine:3.21',
      'qa-a:',
      '\tdocker run --rm $(IMG) echo dep-a',
      'qa-b:',
      '\tdocker run --rm $(IMG) echo dep-b',
      'qa-unit: qa-a',
      'qa-unit: qa-b',
      '\tif [ -x nonexec.sh ]; then docker run --rm $(IMG) echo bad; fi',
      '\tif [ -f sub/Makefile ]; then $(MAKE) -C sub qa-sub; fi',
    ].join('\n') + '\n';
    writeText(path.join(mkProj, 'Makefile'), makefileText);
    const parsed = resolveMakefileDockerRecipes(makefileText, 'qa-unit', mkProj);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      const flatArgs = parsed.commands.map((cmd) => cmd.join(' ')).join('\n');
      expect(flatArgs).toContain('dep-a');
      expect(flatArgs).toContain('dep-b');
      expect(flatArgs).toContain('sub-ok');
      expect(flatArgs).not.toContain('echo bad');
    }
  });

  it('R-043: runs iterative AST cycle detection on deep chains, checks root Node src/ NestJS multiline @Controller, and expands blast-radius extensions', async () => {
    const proj = mkTmp('qa-ola3-r043-');
    const nodes: Array<{ id: string; label: string; source_file: string }> = [];
    const links: Array<{ source: string; target: string; relation: string }> = [];
    for (let i = 0; i < 10500; i += 1) {
      nodes.push({ id: `n${i}`, label: `fn${i}`, source_file: `src/f${i % 10}.ts` });
      if (i > 0) {
        links.push({ source: `n${i - 1}`, target: `n${i}`, relation: 'calls' });
      }
    }
    writeText(path.join(proj, 'graphify-out', 'graph.json'), JSON.stringify({ directed: true, nodes, links }));
    writeText(
      path.join(proj, 'package.json'),
      JSON.stringify({ name: 'nest-standalone', dependencies: { '@nestjs/common': '^11.0.0' } })
    );
    writeText(
      path.join(proj, 'src', 'orders.controller.ts'),
      [
        '@Controller(',
        "  'orders'",
        ')',
        "@Version('2')",
        'export class OrdersController {',
        "  @Get(':id')",
        '  findOne() { return {}; }',
        '}',
      ].join('\n') + '\n'
    );
    writeText(path.join(proj, 'TESTING.md'), '# Testing\n');
    writeText(path.join(proj, 'CHANGELOG.md'), '# Changelog\n\n## [Unreleased]\n');
    writeText(path.join(proj, 'SECURITY.md'), '# Security\n');

    const cert = await certify11xGate(proj, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
      allowUnmergedExamples: true,
    });
    expect(cert.checks.ast_topology_clean).toBe(true);
    expect(cert.checks.zero_orphan_api_endpoints).toBe(false);

    // Blast-radius regex fallback covers polyglot extensions (.go)
    const goProj = mkTmp('qa-ola3-r043-go-');
    writeText(path.join(goProj, 'pkg', 'tax.go'), 'package pkg\nfunc ComputeVat() int { return 21 }\n');
    writeText(path.join(goProj, 'cmd', 'main.go'), 'package main\nfunc main() { _ = ComputeVat() }\n');
    writeText(path.join(goProj, 'pkg', 'tax_test.go'), 'package pkg\nfunc TestVat() { _ = ComputeVat() }\n');
    const blast = await inspectAstBlastRadius(goProj, 'ComputeVat');
    expect(blast.dependent_files).toContain('cmd/main.go');
    expect(blast.suggested_tests_to_run).toContain('pkg/tax_test.go');
  });

  it('R-044: preserves pending steps across ActiveTask compaction without marking them completed', async () => {
    const proj = mkTmp('qa-ola3-r044-');
    const plannedSteps = Array.from({ length: 12 }, (_, idx) => `Pending task item ${idx + 1}`);
    const saved = await runSessionFlightRecorder({
      project_path: proj,
      action: 'save',
      task_id: 'TASK-R044',
      active_step: 'Step 1',
      intent_140chars: 'Verify compaction preserves pending status',
      planned_steps: plannedSteps,
    });
    expect(saved.status).toBe('PASSED');
    const activeMd = fs.readFileSync(path.join(proj, '.agents', 'ACTIVE_TASK.md'), 'utf8');
    expect(activeMd).not.toMatch(/- \[x\].*compactad/i);
    fs.rmSync(path.join(proj, '.agents', '.cache', 'session_checkpoint.json'), { force: true });
    const recovered = await runSessionFlightRecorder({ project_path: proj, action: 'recover' });
    expect(recovered.status).toBe('PASSED');
    expect(recovered.checkpoint?.completed_steps).toEqual([]);
    expect((recovered.checkpoint?.planned_steps.length ?? 0)).toBeGreaterThan(0);
  });

  it('R-045: sanitizes proposal human doc summary & slug and fixes Promptfoo YAML parser subSection & inline arrays', async () => {
    const proj = mkTmp('qa-ola3-r045-');
    const ghTok1 = ['ghp', '_1234567890123456789012345'].join('');
    const ghTok2 = ['ghp', '_9876543210987654321098765'].join('');
    const propRes = await proposeSkillEvolutionPr({
      project_path: proj,
      dry_run: false,
      prefer_offline_fallback: true,
      target_blueprint_file: '.agents/rules/secure_development_and_testing_guidelines.md',
      improvement_title: `Fix leak for /home/alice/secret token ${ghTok1}`,
      empirical_rationale: 'Missing redaction',
      proposed_content_or_snippet: '```md\nrule\n```',
      proposed_human_doc_summary: `Avoid leaking contact admin@corp.example and ${ghTok2}`,
    });
    expect(propRes.local_proposal_file).toBeTruthy();
    const mdContent = fs.readFileSync(propRes.local_proposal_file, 'utf8');
    expect(mdContent).not.toContain(ghTok2);
    expect(mdContent).not.toContain('admin@corp.example');
    expect(propRes.local_proposal_file).not.toContain('alice');

    const llmProj = mkTmp('qa-ola3-r045-llm-');
    writeText(
      path.join(llmProj, 'promptfooconfig.yaml'),
      [
        "prompts: ['file://prompts/main.txt']",
        'providers:',
        '  - id: openai:gpt-4.1-mini',
        'redteam:',
        '  plugins:',
        '    - prompt-injection',
        '  entities:',
        '    - pii',
        '    - jailbreak',
      ].join('\n') + '\n'
    );
    const rt = await runLlmRedTeam({ workspaceRoot: llmProj, mode: 'offline' });
    expect(rt.violations.some((v) => v.code === 'MISSING_PROMPTS_SECTION')).toBe(false);
    expect(rt.owaspCoverage).toContain('prompt-injection');
    expect(rt.owaspCoverage).not.toContain('pii');
    expect(rt.owaspCoverage).not.toContain('jailbreak');
  });

  it('R-046 & B-014 (MCP): tightens static security rules (SEC-03/07/09/10/11, UI-11X-01/03, PG17, MYPY, SSR-HYDRATION)', async () => {
    const proj = mkTmp('qa-ola3-r046-');
    writeText(path.join(proj, '.npmrc'), '# ignore-scripts=true\n');
    writeText(
      path.join(proj, 'package.json'),
      JSON.stringify({ name: 'sec-test', dependencies: { next: '^15.0.0' } })
    );
    writeText(path.join(proj, 'next.config.mjs'), 'export default {};\n');
    writeText(path.join(proj, 'playwright.config.ts'), 'export default { testDir: "./e2e" };\n');
    writeText(path.join(proj, 'src', 'theme.css'), '@media (prefers-color-scheme: dark) { body { color: #fff; } }\n');
    writeText(
      path.join(proj, 'src', 'runner.mjs'),
      ['import { exec', 'Sync } from "node:child_process"; exec', 'Sync("ls " + userInput);\n'].join('')
    );
    writeText(path.join(proj, 'src', 'api.py'), 'from fastapi import FastAPI\napp = FastAPI(docs_url=None)\n');
    writeText(
      path.join(proj, 'src', 'token.ts'),
      ['export const secret', '_key = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc+/==";\n'].join('')
    );
    writeText(path.join(proj, 'src', 'Button.tsx'), 'export const B = () => <div className="prefixed-btn" />;\n');
    writeText(
      path.join(proj, 'tests', 'integration', 'sample.spec.ts'),
      ['const write', 'AuditLog = jest', '.fn(() => 1);\nwrite', 'AuditLog();\n'].join('')
    );
    writeText(path.join(proj, '_routes.json'), JSON.stringify({ version: 1, include: ['/*'] }));
    writeText(path.join(proj, 'Makefile'), 'qa-lint:\n\t# mypy --strict src\n\t@echo done\n');
    writeText(
      path.join(proj, 'migrations', '001_fn.sql'),
      'CREATE FUNCTION demo(view text) RETURNS text LANGUAGE plpgsql AS $$ BEGIN RETURN view; END; $$;\n'
    );
    writeText(
      path.join(proj, 'e2e', 'a11y.e2e.ts'),
      [
        "test('hydration order', async ({ page }) => {",
        "  page.on('console', (m) => /hydration/i.test(m.text()));",
        "  await page.goto('/');",
        "  await page.emulateMedia({ colorScheme: 'light' });",
        "  await page.emulateMedia({ colorScheme: 'dark' });",
        '});',
      ].join('\n') + '\n'
    );

    const sec = await auditSecurityStigOwasp(proj);
    const ruleIds = new Set(sec.findings.map((f) => f.rule_id));
    expect(ruleIds.has('SEC-09')).toBe(true);
    expect(ruleIds.has('SEC-03')).toBe(true);
    expect(ruleIds.has('SEC-07')).toBe(true);
    expect(ruleIds.has('SEC-10')).toBe(true);
    expect(ruleIds.has('SEC-11')).toBe(true);
    expect(ruleIds.has('UI-11X-03')).toBe(true);
    expect(ruleIds.has('QA-SSR-HYDRATION-01')).toBe(true);
    expect(ruleIds.has('UI-11X-01')).toBe(false);
    expect(ruleIds.has('QA-PG17-RLS')).toBe(false);
  });

  it('R-047 & B-041: discovers monorepo apps/*, combines strict flags with AND, checks Wave 3 SPDX, and fixes specCoverage', async () => {
    const proj = mkTmp('qa-ola3-r047-');
    writeText(path.join(proj, 'apps', 'web', 'package.json'), JSON.stringify({ name: 'web', dependencies: { react: '^19.0.0' } }));
    writeText(path.join(proj, 'apps', 'web', 'tsconfig.json'), JSON.stringify({ compilerOptions: { strict: true } }));
    writeText(path.join(proj, 'packages', 'loose', 'package.json'), JSON.stringify({ name: 'loose' }));
    writeText(path.join(proj, 'packages', 'loose', 'tsconfig.json'), JSON.stringify({ compilerOptions: { strict: false } }));
    writeText(path.join(proj, 'services', 'api', 'pyproject.toml'), '[project]\nname = "api"\n');

    const inspected = await inspectProjectConfig(proj);
    expect(inspected.detected_stacks).toContain('react-frontend');
    expect(inspected.detected_stacks).toContain('python');
    expect(inspected.strict_flags.tsconfig_strict).toBe(false);

    const rustProj = mkTmp('qa-ola3-b041-rs-');
    writeText(path.join(rustProj, 'Cargo.toml'), '[package]\nname = "demo"\nlicense = "Apache-2.0"\n');
    expect(detectProjectSpdxLicense(rustProj)).toBe('Apache-2.0');

    const javaProj = mkTmp('qa-ola3-b041-java-');
    writeText(path.join(javaProj, 'pom.xml'), '<project><licenses><license><name>BSD-3-Clause</name></license></licenses></project>\n');
    expect(detectProjectSpdxLicense(javaProj)).toBe('BSD-3-Clause');

    const dotnetProj = mkTmp('qa-ola3-b041-cs-');
    writeText(path.join(dotnetProj, 'App.csproj'), '<Project><PropertyGroup><PackageLicenseExpression>ISC</PackageLicenseExpression></PropertyGroup></Project>\n');
    expect(detectProjectSpdxLicense(dotnetProj)).toBe('ISC');

    const specProj = mkTmp('qa-ola3-spec-');
    writeText(path.join(specProj, '.qa-11x.json'), JSON.stringify({ specsDir: 'docs/specs/' }));
    writeText(path.join(specProj, 'docs', 'specs', '01_billing.md'), '# Spec\nstatus: APPROVED\n- REQ-001: src/billing/calc.ts\n');
    writeText(path.join(specProj, 'src', 'billing', 'calc.ts'), 'export const calc = 1;\n');
    writeText(path.join(specProj, 'src', 'billing', 'invoice.ts'), 'export const inv = 2;\n');
    const cov = evaluateSpecCoverage(specProj, ['docs/specs/01_billing.md', 'src/billing/calc.ts', 'src/billing/invoice.ts']);
    expect(cov.specs_dir).toBe('docs/specs');
    expect(cov.unspecced_modules).toContain('src/billing');
  });

  it('R-048: flags unpinned package specs, localizes dockerHealthProbe EN, scopes completion flags, and displays LOW counts in audit', async () => {
    const home = mkTmp('qa-ola3-r048-home-');
    const proj = mkTmp('qa-ola3-r048-proj-');
    writeText(
      path.join(home, '.cursor', 'mcp.json'),
      JSON.stringify({
        mcpServers: {
          'qa-11x': { command: 'npx', args: ['-y', '@sinfallas/mcp-qa-11x@^3.19.0'] },
        },
      })
    );
    const docRes = await runDoctorCli(['--offline', '--json'], {
      cwd: proj,
      homeDir: home,
      dockerProbeFn: () => '27.5.1',
    });
    const parsedDoc = JSON.parse(docRes.output) as { ide_config_warnings: string[] };
    expect(parsedDoc.ide_config_warnings.some((w) => w.includes('@^3.19.0'))).toBe(true);

    const healthEn = probeDockerHostHealth({
      lang: 'en',
      platform: 'linux',
      execFileSyncFn: ((_cmd: string, args?: readonly string[]) => {
        if (args?.includes('ps')) return 'bad-ctr|Restarting (1) 5s ago';
        return '';
      }) as unknown as typeof execFileSync,
    });
    expect(healthEn.warnings.some((w) => /CrashLoop|restart/i.test(w))).toBe(true);

    const bashComp = runCompletionCli(['bash']).output;
    expect(bashComp).toContain('--format');
    expect(bashComp).toContain('--force');

    writeText(path.join(proj, 'src', 'app.ts'), 'export const ok = 1;\n');
    const auditOut = await runAuditCli([proj, '--mode', 'security', '--fail-on', 'none'], { cwd: proj });
    expect(auditOut.output).toContain('LOW=0');
  });

  it('R-049: guards inverted bridge markers, scopes *.bak consolidation, and cleans legacy markers on uninstall', async () => {
    const proj = mkTmp('qa-ola3-r049-');
    writeText(
      path.join(proj, '.cursor', 'rules', 'qa-11x.mdc'),
      '<!-- QA_11X_BRIDGE_END -->\ncustom user body\n<!-- QA_11X_BRIDGE_START -->\n'
    );
    const reconRes = await reconcileAgentsGovernance({ projectPath: proj, dryRun: false });
    expect(reconRes.dry_run).toBe(false);
    // Inverted markers must not corrupt or slice away user body
    const afterBridge = fs.readFileSync(path.join(proj, '.cursor', 'rules', 'qa-11x.mdc'), 'utf8');
    expect(afterBridge).toContain('custom user body');

    writeText(path.join(proj, 'src', 'important.bak'), 'keep me');
    writeText(path.join(proj, '.agents', 'stale.bak'), 'move me');
    const moved = consolidateLooseBackups(proj, false, path.join(proj, '.agents', 'backups'));
    expect(fs.existsSync(path.join(proj, 'src', 'important.bak'))).toBe(true);
    expect(moved.consolidatedBackups.some((p) => p.includes('stale.bak'))).toBe(true);

    const home = mkTmp('qa-ola3-r049-home-');
    const unProj = mkTmp('qa-ola3-r049-un-');
    writeText(
      path.join(unProj, '.cursor', 'rules', 'qa-11x.mdc'),
      '<!-- QA_11X_MCP_CONNECTOR_START -->\nlegacy\n<!-- QA_11X_MCP_CONNECTOR_END -->\n'
    );
    const unRes = runUninstallCli(['--scope', 'project', '-p', unProj, '--no-backup', '--json'], {
      cwd: unProj,
      homeDir: home,
    });
    expect(unRes.exitCode).toBe(0);
    expect(fs.existsSync(path.join(unProj, '.cursor', 'rules', 'qa-11x.mdc'))).toBe(false);
  });

  it('R-050: parameterizes coverage threshold, hardens parsers/mergers/symlinks, and scans polyglot TMS suffixes', async () => {
    const cov80 = parseCoverage(
      'All files | 85.0 | 82.0 | 85.0 | 85.0 |\n [id].vue | 85.0 | 82.0 | 85.0 | 85.0 | 12-18,...\n',
      80.0
    );
    expect(cov80.passed).toBe(true);
    expect(cov80.uncovered_files).toHaveLength(1);
    expect(cov80.uncovered_files[0]?.file).toBe('[id].vue');

    const falsePhp = parseCoverage('Migration finished. Total: 100% completed.\n');
    expect(falsePhp.detected).toBe(false);

    const eslintRoot = parseLinterAndComplexity('index.mts\n  1:1  error  bad rule  no-undef\n');
    expect(eslintRoot).toHaveLength(1);

    const mutParsed = parseQaOutput(
      'Mutation score: 60.00% (4 survived)\n',
      '',
      'mutation',
      { exitCode: 0, mutationThreshold: 80.0 }
    );
    expect(mutParsed.status).toBe('FAILED');

    const merger = new SurgicalMerger();
    const mkRes = merger.mergeMakefile('CC ::= gcc\n', 'CC ::= clang\nqa-new:\n\techo ok\n');
    expect(mkRes.merged).toContain('CC ::= gcc');
    expect(mkRes.merged).toContain('qa-new:');

    const pkgRes = merger.mergePackageJson(
      JSON.stringify({ scripts: { msg: 'echo "eslint ok"', lint: 'eslint src > lint.log' } }),
      JSON.stringify({ scripts: { lint: 'eslint .' } })
    );
    const parsedPkg = JSON.parse(pkgRes.merged) as { scripts: Record<string, string> };
    expect(parsedPkg.scripts.msg).toBe('echo "eslint ok"');
    expect(parsedPkg.scripts.lint).toBe('eslint src --max-warnings 0 > lint.log');

    const symProj = mkTmp('qa-ola3-r050-sym-');
    const outside = path.join(mkTmp('qa-ola3-r050-out-'), 'target.txt');
    writeText(outside, 'secret');
    fs.symlinkSync(outside, path.join(symProj, 'Makefile'));
    await expect(
      merger.mergeFiles(
        symProj,
        [{ path: 'Makefile', target_name: 'Makefile', merge_strategy: 'overwrite', content: 'all:\n\techo 1\n', sha256_verified: true }],
        { createBackup: true }
      )
    ).rejects.toThrow(/SYMLINK/i);
    expect(fs.existsSync(path.join(symProj, 'Makefile.11x-backup'))).toBe(false);

    const tmsProj = mkTmp('qa-ola3-r050-tms-');
    writeText(path.join(tmsProj, 'svc_test.go'), '// @TC-GO-1\n');
    writeText(path.join(tmsProj, 'lib_test.rs'), '// @TC-RS-1\n');
    writeText(path.join(tmsProj, 'OrderTests.cs'), '// @TC-CS-1\n');
    writeText(path.join(tmsProj, 'AppTest.java'), '// @TC-JV-1\n');
    writeText(path.join(tmsProj, 'ui_test.dart'), '// @TC-DT-1\n');
    const parsedTms = await executeTmsSync({
      mode: 'inventory',
      provider: 'github-issues',
      workspaceRoot: tmsProj,
      targetDir: '.',
      requiredKeys: ['TC-GO-1', 'TC-RS-1', 'TC-CS-1', 'TC-JV-1', 'TC-DT-1', 'TC-MISS-1'],
    });
    expect(parsedTms.inventory?.totalTestFiles).toBe(5);
    expect(parsedTms.message).toContain('requisitos_sin_cubrir=1');
  });

  it('R-051: writes certify_state v2 atomically, hardens diff-bundle/git-signals/TOML/TMS timeout/IDE comments', async () => {
    const proj = mkTmp('qa-ola3-r051-');
    recordQaStageFindingsState(proj, 'unit', [
      { layer: 'unit', stack: 'node', file: 'a.ts', rule: 'SEC-01', message: 'fail' },
    ]);
    const stateDoc = JSON.parse(fs.readFileSync(path.join(proj, CERTIFY_STATE_REL_PATH), 'utf8')) as {
      version: number;
    };
    expect(stateDoc.version).toBe(2);

    const pyProj = mkTmp('qa-ola3-r051-py-');
    writeText(
      path.join(pyProj, 'pyproject.toml'),
      '[tool.other]\nname = "wrong"\n[project]\nname = "real-app" # inline comment\n'
    );
    const meta = extractProjectGovernanceMetadata({
      projectPath: pyProj,
      tier: 'standard',
      lang: 'en',
      stacks: ['python'],
      dryRun: true,
    });
    expect(meta.projectName).toBe('real-app');

    const nanTimeout = await runTmsSyncCli(['--mode', 'inventory', '--provider', 'jira', '--timeout-ms', 'NaN']);
    expect(nanTimeout.exitCode).toBe(1);
    const negTimeout = await runTmsSyncCli(['--mode', 'inventory', '--provider', 'jira', '--timeout-ms', '-10']);
    expect(negTimeout.exitCode).toBe(1);

    const ideHome = mkTmp('qa-ola3-r051-ide-');
    writeText(path.join(ideHome, '.codex', 'config.toml'), '# [mcp_servers.qa-11x]\n# command = "npx"\n');
    expect(hasAnyQa11xMcpConfig(ideHome, 'linux')).toBe(false);

    expect(matchesGlobPattern('a/b/c/d/e/file.go', 'a/**/c/**/file.go')).toBe(true);
    expect(matchesGlobPattern('a/b/c/d/e/f', 'a/**/x/**/y')).toBe(false);
    const diffProj = mkTmp('qa-ola3-r051-diff-');
    writeText(path.join(diffProj, 'data', 'graph.json'), '{not-a-graphify-file');
    const mockGitDiff = ((
      _cmd: string,
      args: readonly string[],
      _opts: unknown,
      cb: (err: Error | null, res: { stdout: string; stderr: string }) => void
    ) => {
      if (args.includes('diff')) {
        cb(null, {
          stdout: 'diff --git a/src/app.go b/src/app.go\n@@ -1,0 +1,2 @@\n+func Run() {}\n+var x = 1\n',
          stderr: '',
        });
        return;
      }
      cb(null, { stdout: '', stderr: '' });
    }) as unknown as typeof execFile;
    const bundle = await buildSemanticDiffBundle(diffProj, 'HEAD~1', 4000, { execFileFn: mockGitDiff });
    expect(bundle.files).toHaveLength(1);

    const sigProj = mkTmp('qa-ola3-r051-sig-');
    const mockGitLog = ((
      _cmd: string,
      args: readonly string[],
      _opts: unknown,
      cb: (err: Error | null, res: { stdout: string; stderr: string }) => void
    ) => {
      if (args.includes('--show-toplevel')) {
        cb(null, { stdout: `${sigProj}\n`, stderr: '' });
        return;
      }
      if (args.includes('log')) {
        cb(null, {
          stdout: [
            '\x1eaaa111\x1faaa111\x1f2026-12-01\x1falice@acme.io\x1ffeat: one',
            '1\t0\tsrc/a.ts',
            '\x1ebbb222\x1fbbb222\x1f2026-12-02\x1fbob@acme.io\x1ffeat: two',
            '1\t0\tsrc/a.ts',
            '\x1eccc333\x1fccc333\x1f2026-12-03\x1falice@acme.io\x1ffeat: three',
            '1\t0\tsrc/a.ts',
            '\x1eddd444\x1fddd444\x1f2026-12-04\x1fbob@acme.io\x1ffeat: four',
            '1\t0\tsrc/a.ts',
          ].join('\n'),
          stderr: '',
        });
        return;
      }
      cb(null, { stdout: '', stderr: '' });
    }) as unknown as typeof execFile;
    const signals = await collectGitArchSignals(sigProj, { execFileFn: mockGitLog });
    expect(signals.commits_analyzed).toBe(4);
    expect(signals.bus_factor_alerts).toEqual([]);
  });

  it('covers Task 3.1 delta edge branches across CLI, parsers, security, mergers, and diff-bundle', async () => {
    const proj = mkTmp('qa-ola3-edges-');
    const home = mkTmp('qa-ola3-edges-home-');

    // cli.ts positional rejection on install-skill (EN & ES)
    const posEn = await runCli(['install-skill', 'extra-dir', '--lang', 'en'], { cwd: proj, errorLog: () => {} });
    expect(posEn.exitCode).toBe(1);
    const posEs = await runCli(['install-skill', 'extra-dir', '--lang', 'es'], { cwd: proj, errorLog: () => {} });
    expect(posEs.exitCode).toBe(1);

    // doctor.ts semver variants: bare unpinned, prerelease valid, double-plus invalid
    writeText(
      path.join(home, '.cursor', 'mcp.json'),
      JSON.stringify({ mcpServers: { 'qa-11x': { command: 'npx', args: ['-y', '@sinfallas/mcp-qa-11x'] } } })
    );
    writeText(
      path.join(home, '.claude.json'),
      JSON.stringify({ mcpServers: { 'qa-11x': { command: 'npx', args: ['-y', '@sinfallas/mcp-qa-11x@3.19.0-rc.1'] } } })
    );
    writeText(
      path.join(home, '.codeium', 'windsurf', 'mcp_config.json'),
      JSON.stringify({ mcpServers: { 'qa-11x': { command: 'npx', args: ['-y', '@sinfallas/mcp-qa-11x@3.19.0+a+b'] } } })
    );
    const docVar = await runDoctorCli(['--offline', '--json'], {
      cwd: proj,
      homeDir: home,
      dockerProbeFn: () => '27.5.1',
    });
    const parsedDocVar = JSON.parse(docVar.output) as { ide_config_warnings: string[] };
    expect(parsedDocVar.ide_config_warnings.length).toBeGreaterThanOrEqual(2);

    // quickstart.ts mapAgentsAction unchanged -> preserved + idempotent run
    expect(mapAgentsAction('unchanged')).toBe('preserved');
    expect(mapAgentsAction('dry_run')).toBe('planned');
    expect(() => assertSafeTargetPath(proj, '../escape.json')).toThrow(/fuera del workspace/);
    writeText(path.join(proj, 'package.json'), JSON.stringify({ name: 'qs-idem' }));
    await runCli(['quickstart', proj, '--tier', 'starter', '--lang', 'en', '--ci', 'none', '--json'], { cwd: proj, log: () => {} });
    const qsSecond = await runCli(['quickstart', proj, '--tier', 'starter', '--lang', 'en', '--ci', 'none', '--json'], { cwd: proj, log: () => {} });
    expect(qsSecond.exitCode).toBe(0);

    // repoHygiene.ts assertNoSymlinkSegmentsFromRoot rejects escape
    expect(() => assertNoSymlinkSegmentsFromRoot(proj, path.dirname(proj), 'escape')).toThrow(/fuera de la raíz/);

    // output-parsers.ts PHP coverage context with & without Total line
    const phpHit = parseCoverage('Code Coverage Report\nTotal: 96.5%\n');
    expect(phpHit.detected).toBe(true);
    expect(phpHit.percent).toBe(96.5);
    const phpNoTotal = parseCoverage('Code Coverage Report\nNo summary here\n');
    expect(phpNoTotal.detected).toBe(false);

    // toolsetFilter.ts unreadable .bolt dir caught gracefully (when non-root)
    const boltDir = path.join(proj, '.bolt');
    fs.mkdirSync(boltDir, { recursive: true });
    if (!skipIfRoot()) {
      fs.chmodSync(boltDir, 0o000);
      try {
        expect(resolveAllowedToolNames('auto', proj)).not.toBeNull();
      } finally {
        fs.chmodSync(boltDir, 0o700);
      }
    }

    // dockerGuardrails.ts disabled sync slot lock returns noop release handle
    const noopSlot = tryAcquireDockerSlotLockSync({ resolvedPath: proj, stage: 'unit', deps: { enabled: false } });
    expect(noopSlot?.lockPath).toBe('');
    noopSlot?.release();

    // resourcesRegistry.ts fallback to embedded mobile-appium & vibe-rescue when remote resource fails
    const isolatedCache = mkTmp('qa-ola3-iso-cache-');
    expect(readMobileAppiumBlueprint(isolatedCache, 'en', { localOverridePath: isolatedCache, cacheDir: isolatedCache }).text).toContain('Appium');
    const mcpSrv = new McpServer({ name: 'test-ext', version: '1.0.0' });
    const fakeFetcher = new GitHubFetcher({ cacheDir: isolatedCache, localOverridePath: isolatedCache });
    const failingRes = new BlueprintResources(fakeFetcher);
    vi.spyOn(failingRes, 'getStackReadmeResource').mockRejectedValue(new Error('offline'));
    registerExtensionResources(mcpSrv, failingRes, fakeFetcher);
    const [clientTx, serverTx] = InMemoryTransport.createLinkedPair();
    await mcpSrv.connect(serverTx);
    const mcpClient = new Client({ name: 'test-client', version: '1.0.0' });
    await mcpClient.connect(clientTx);
    const mobRead = await mcpClient.readResource({ uri: 'blueprint://mobile-appium/readme' });
    const vibeRead = await mcpClient.readResource({ uri: 'blueprint://vibe-rescue/readme' });
    expect(mobRead.contents.length).toBeGreaterThan(0);
    expect(vibeRead.contents.length).toBeGreaterThan(0);
    await mcpClient.close();
    await mcpSrv.close();

    // agents-connector.ts Cargo.toml without license returns MIT fallback
    const rsNoLic = mkTmp('qa-ola3-nolic-');
    writeText(path.join(rsNoLic, 'Cargo.toml'), '[package]\nname = "nolic"\n');
    expect(detectProjectSpdxLicense(rsNoLic)).toBe('MIT');

    // governanceTemplates.ts unquoted TOML field with inline comment
    const pyUnq = mkTmp('qa-ola3-unq-');
    writeText(path.join(pyUnq, 'pyproject.toml'), '[project]\nname = unquoted-app # trailing\n');
    expect(
      extractProjectGovernanceMetadata({ projectPath: pyUnq, tier: 'standard', lang: 'en', stacks: ['python'], dryRun: true }).projectName
    ).toBe('unquoted-app');

    // jsonAndToolchainMergers.ts blank/comment in minimumReleaseAgeExclude & non-object JSON
    const merger = new SurgicalMerger();
    const wsMerged = merger.mergePnpmWorkspaceYaml(
      'allowBuilds:\n  esbuild: true\n',
      'minimumReleaseAge: 1440\nminimumReleaseAgeExclude:\n  # comment\n  - "@sinfallas/*"\n\notherKey: 1\n'
    );
    expect(wsMerged.merged).toContain('minimumReleaseAgeExclude:');
    const badPkg = merger.mergePackageJson('["not-an-object"]', '{"scripts":{"lint":"eslint ."}}');
    expect(badPkg.merged).toBe('["not-an-object"]');
    const echoPkg = merger.mergePackageJson(
      JSON.stringify({ scripts: { lint: 'echo "eslint ok"' } }),
      JSON.stringify({ scripts: { lint: 'eslint .' } })
    );
    expect(JSON.parse(echoPkg.merged)).toMatchObject({ scripts: { lint: 'echo "eslint ok"' } });
    const badEslint = merger.mergeEslintrcJson('["bad"]', '{"rules":{}}');
    expect(badEslint.changes).toEqual([]);

    // composeFallback.ts inline profiles: [integration] & empty profiles block
    const compProj = mkTmp('qa-ola3-comp-');
    writeText(
      path.join(compProj, 'docker-compose.qa.yml'),
      'services:\n  karatelabs:\n    profiles: [integration]\n'
    );
    const inlineKarate = resolveComposeDirectFallback(compProj, 'bdd');
    expect(inlineKarate?.[0]).toContain('integration');
    writeText(
      path.join(compProj, 'docker-compose.qa.yml'),
      'services:\n  karatelabs:\n    profiles:\n    image: sinfallas/karatelabs:2.1.4\n'
    );
    const emptyProfKarate = resolveComposeDirectFallback(compProj, 'bdd');
    expect(emptyProfKarate?.[0]).not.toContain('--profile');

    // security-auditor: SQL $$...$$ + escaped quotes + CREATE VIEW, Spring YAML multi-line include, FastAPI custom openapi_url, Compose top-level volumes:, escaped \" in shell tokens
    const secProj = mkTmp('qa-ola3-sec-edge-');
    writeText(
      path.join(secProj, 'migrations', '002_views.sql'),
      "ALTER TABLE items ENABLE ROW LEVEL SECURITY;\nSELECT 'a''b;c', $bad tag$;\nCREATE FUNCTION fn() RETURNS text AS $body$ SELECT 1; $body$ LANGUAGE sql;\nCREATE VIEW v_open AS SELECT id FROM items;\n"
    );
    writeText(
      path.join(secProj, 'application.yml'),
      'management:\n  endpoints:\n    web:\n      exposure:\n        include:\n          # risky\n          - env\nserver:\n  port: 8080\n'
    );
    writeText(path.join(secProj, 'src', 'app.py'), 'from fastapi import FastAPI\napp = FastAPI(openapi_url="/custom.json")\n');
    writeText(
      path.join(secProj, 'docker-compose.qa.yml'),
      'services:\n  web:\n    image: node:26\n    command: wrangler dev\n    read_only: true\nvolumes:\n  data:\n'
    );
    const secEdge = await auditSecurityStigOwasp(secProj);
    expect(secEdge.findings.some((f) => f.rule_id === 'QA-PG17-RLS')).toBe(true);
    expect(secEdge.findings.some((f) => f.rule_id === 'SEC-07')).toBe(true);
    expect(splitShellTokens('echo "hello \\"world\\""')).toContain('hello "world"');

    // test-pyramid-auditor stackFilter path filtering across monorepo stacks
    const pyrProj = mkTmp('qa-ola3-pyr-');
    writeText(path.join(pyrProj, 'fastapi', 'src', 'routes.py'), '@router.get("/api/v1/a")\ndef a(): pass\n');
    writeText(path.join(pyrProj, 'node-backend', 'src', 'routes.ts'), 'app.get("/api/v1/b", () => {});\n');
    const pyrRes = await auditTestPyramidGaps(pyrProj, 'fastapi');
    expect(pyrRes.missing_test_inventory.untested_api_endpoints.every((e) => !e.source_file.startsWith('node-backend/'))).toBe(true);

    // certifyWebFrameworksParity nested parens & unclosed @Controller(
    const nestProj = mkTmp('qa-ola3-nest-edge-');
    writeText(path.join(nestProj, 'package.json'), JSON.stringify({ name: 'nest', dependencies: { '@nestjs/common': '^11.0.0' } }));
    writeText(
      path.join(nestProj, 'src', 'nested.controller.ts'),
      "@Controller(buildPath('items'))\nexport class C { @Get() list() {} }\n@Controller(\n  'unclosed'\n"
    );
    const nestCert = await certify11xGate(nestProj, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
      allowUnmergedExamples: true,
    });
    expect(nestCert.checks.zero_orphan_api_endpoints).toBe(false);

    // diff-bundle Java/C# method signature + symlink graph.json catch + providerHttp invalid JSON
    const diffEdgeProj = mkTmp('qa-ola3-diff-edge-');
    const outsideGraph = path.join(mkTmp('qa-ola3-out-graph-'), 'graph.json');
    writeText(outsideGraph, '{"nodes":[],"links":[]}');
    fs.mkdirSync(path.join(diffEdgeProj, 'graphify-out'), { recursive: true });
    fs.symlinkSync(outsideGraph, path.join(diffEdgeProj, 'graphify-out', 'graph.json'));
    const mockJavaDiff = ((
      _cmd: string,
      args: readonly string[],
      _opts: unknown,
      cb: (err: Error | null, res: { stdout: string; stderr: string }) => void
    ) => {
      if (args.includes('diff')) {
        cb(null, {
          stdout: [
            'diff --git a/src/Service.java b/src/Service.java',
            '@@ -1,0 +1,3 @@',
            '+public String compute(int x) {',
            '+  return String.valueOf(x);',
            '+}',
          ].join('\n'),
          stderr: '',
        });
        return;
      }
      cb(null, { stdout: '', stderr: '' });
    }) as unknown as typeof execFile;
    const javaBundle = await buildSemanticDiffBundle(diffEdgeProj, 'HEAD~1', 4000, { execFileFn: mockJavaDiff });
    expect(javaBundle.files).toHaveLength(1);
    expect(matchesGlobPattern('a/b/c/d/e/f', 'a/**')).toBe(true);
    expect(matchesGlobPattern('a/a/a/a/b', '**/a/**/a/**/c')).toBe(false);

    // collapseLargeHunk exercises hasMethodSignatureParens in middle slice across Java/C#/Rust methods
    const longJavaHunk = [
      '@@ -1,0 +1,130 @@',
      ...Array.from({ length: 60 }, (_, idx) => `+  int pre${idx} = ${idx};`),
      '+public String compute(int x) {',
      '+public String noParensHere',
      '+public String unclosed(int x',
      '+public void arrowMethod() => run()',
      '+public void typedMethod(): void',
      '+public void whereMethod() where T: Clone',
      '+public void emptyTail()',
      '+pub(crate) fn rustFn(x: i32) {',
      ...Array.from({ length: 60 }, (_, idx) => `+  int post${idx} = ${idx};`),
    ].join('\n');
    const collapsed = collapseLargeHunk(longJavaHunk);
    expect(collapsed.collapsed).toBe(true);
    expect(collapsed.text).toContain('public String compute(int x)');
    expect(collapsed.text).toContain('pub(crate) fn rustFn(x: i32)');

    // Extra branch depth for global >= 95%: qa-evidence gitError, scalar promptfoo prompts, Django migration, Cargo/pom/TOML variants
    const gitErrProj = mkTmp('qa-ola3-giterr-');
    fs.mkdirSync(path.join(gitErrProj, '.git'), { recursive: true });
    const throwingGit = (() => {
      throw new Error('git status exploded');
    }) as unknown as typeof execFileSync;
    expect(checkLintEvidenceForDirtyCode(gitErrProj, throwingGit).status).toBe('FAILED');
    expect(checkRedGreenEvidenceForDirtyCode(gitErrProj, throwingGit).status).toBe('FAILED');

    const scalarLlmProj = mkTmp('qa-ola3-scalar-llm-');
    writeText(
      path.join(scalarLlmProj, 'promptfooconfig.yaml'),
      "prompts: 'file://single.txt'\nproviders:\n  - id: openai:gpt-4.1-mini\nredteam:\n  strategies:\n    - jailbreak\n  purpose: demo\n"
    );
    const scalarRt = await runLlmRedTeam({ workspaceRoot: scalarLlmProj, mode: 'offline' });
    expect(scalarRt.owaspCoverage).toContain('jailbreak');

    const djangoProj = mkTmp('qa-ola3-django-');
    writeText(path.join(djangoProj, 'pyproject.toml'), '[tool.poetry]\nname = "dj-app"\n[[tool.mypy.overrides]]\n[bad\n[x] trailing\n');
    writeText(path.join(djangoProj, 'manage.py'), '#!/usr/bin/env python\n');
    writeText(path.join(djangoProj, 'docker-compose.qa.yml'), 'services:\n  qa-backend:\n    image: sinfallas/base-python-uv:3.15\n  profiler:\n    image: sinfallas/base-python-uv:3.15\n');
    expect(resolveComposeDirectFallback(djangoProj, 'migration')?.[0]?.join(' ')).toContain('makemigrations');
    expect(resolveComposeDirectFallback(djangoProj, 'profile')).toHaveLength(1);
    expect(
      extractProjectGovernanceMetadata({ projectPath: djangoProj, tier: 'standard', lang: 'en', stacks: ['python'], dryRun: true }).projectName
    ).toBe('dj-app');

    const pomBad = mkTmp('qa-ola3-pombad-');
    writeText(path.join(pomBad, 'pom.xml'), '<project><licenses></project>\n');
    expect(detectProjectSpdxLicense(pomBad)).toBe('MIT');
    const rsSingle = mkTmp('qa-ola3-rssingle-');
    writeText(path.join(rsSingle, 'Cargo.toml'), "[package]\nlicense = 'BSD-2-Clause'\n");
    expect(detectProjectSpdxLicense(rsSingle)).toBe('BSD-2-Clause');

    // providerHttp invalid JSON on pull-stories throws TmsSecurityError
    await expect(
      executeTmsSync(
        {
          mode: 'pull-stories',
          provider: 'github-issues',
          workspaceRoot: proj,
          repo: 'acme/demo',
          issueKey: 'GH-42',
          dryRun: false,
        },
        {
          env: { GITHUB_TOKEN: ['ghp', '_123456789012345678901234567890123456'].join('') },
          lookupHost: () => Promise.resolve([{ address: ['140', '82', '121', '6'].join('.'), family: 4 }]),
          fetchPort: () =>
            Promise.resolve({
              ok: true,
              status: 200,
              text: () => Promise.resolve('{invalid-json'),
            }),
        }
      )
    ).rejects.toThrow(/JSON/);
  });

  it('CON-01 & CON-13: flags world/group-readable .env via SEC-10 and fails closed on unpinned scanner images or missing Trivy DB', async () => {
    const proj = mkTmp('qa-ola1a-hardening-');
    const envPath = path.join(proj, '.env');
    writeText(envPath, 'SAMPLE_KEY=placeholder\n');
    fs.chmodSync(envPath, 0o640);

    const auditBad = await auditSecurityStigOwasp(proj);
    expect(auditBad.findings.some((f) => f.rule_id === 'SEC-10' && f.file === '.env')).toBe(true);

    fs.chmodSync(envPath, 0o600);
    const auditGood = await auditSecurityStigOwasp(proj);
    expect(auditGood.findings.some((f) => f.rule_id === 'SEC-10' && f.file === '.env')).toBe(false);

    await expect(
      runExternalSarifScannerInDocker(proj, {
        scanner: 'trivy',
        image: 'aquasec/trivy:0.59.0',
        guardrails: { enabled: false },
      })
    ).rejects.toThrow(/@sha256/);

    const noDbRes = await runExternalSarifScannerInDocker(proj, {
      scanner: 'trivy',
      guardrails: { enabled: false },
    });
    expect(noDbRes.status).toBe('BLOCKED');
    expect(noDbRes.summary).toContain('TRIVY_OFFLINE_DB_MISSING');
  });
});
