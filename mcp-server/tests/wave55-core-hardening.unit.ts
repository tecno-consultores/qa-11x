// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
// Wave 5.5 Step 22 (H-01, H-02, H-03): Pure Thin-Repo, Boundaries Parity, ORM src-layout, DOCS_ONLY CALM & Fleet Lock

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { detectGovernanceFiles } from '../src/services/governanceDetector.js';
import { isUpstreamBlueprintsRepo } from '../src/services/projectContextDetector.js';
import { inspectProjectConfig } from '../src/tools/inspect-project.js';
import {
  evaluateStandard11xReadiness,
  hasAnalyzableRuntimeAppCode,
  isPureThinRepoConsumer,
} from '../src/tools/standardReadiness.js';
import {
  auditTestPyramidGaps,
  evaluateLayer04OrmParity,
  evaluateLayer05ContractFuzzing,
  evaluateLayer06BddApiKarate,
  evaluateLayer10PerfLoad,
  evaluateLayer11DastZap,
  findUntestedUiViews,
} from '../src/tools/test-pyramid-auditor.js';
import {
  evaluateDeclarativeBoundaryEdge,
  loadProjectBoundaryRules,
  validateBoundaryRuleCoverage,
} from '../src/tools/certifyHelpers.js';
import { certify11xGate } from '../src/tools/certify-gate.js';
import { auditSecurityStigOwasp } from '../src/tools/security-auditor.js';
import { verifyProjectAgainstFleetLock } from '../src/cli/fleetLockCheck.js';
import { CANONICAL_IGNORED_DIRS } from '../src/utils/ignoredDirs.js';

function writeFile(root: string, rel: string, content: string): void {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf-8');
}

const DIGEST_PY = 'sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7';
const DIGEST_PG = 'sha256:d3244e8ce3f165ee3c93d9c4a4b1d0fe48b3a89e2287b717fdcbbde92d405065';
const DIGEST_REDIS = 'sha256:6537505c42355ca1f571276bddf83f5b750f760f07b2a185a676481791e388ac';
const DIGEST_DRIFT = 'sha256:1111111111111111111111111111111111111111111111111111111111111111';
const MANIFEST_SHA = 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

describe('Wave 5.5 Step 22 (H-01, H-02, H-03) Core Hardening', () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-wave55-core-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('H-01: recognizes EN/ES Pattern A Living Roadmaps as present_compatible and keeps freeform as present_legacy', () => {
    const enDir = path.join(tmpDir, 'pattern-a-en');
    writeFile(
      enDir,
      'ROADMAP.md',
      [
        '# Living Roadmap',
        '> **LIVING ROADMAP POLICY (Pattern A):** tracks only active and planned items.',
        '## Active & Planned Milestones',
        '_All milestones delivered._',
      ].join('\n')
    );
    const enAssess = detectGovernanceFiles(enDir, {
      effectiveTier: 'enterprise',
      detectedStacks: ['python'],
      files: ['ROADMAP.md'],
      governanceDocs: {},
    });
    expect(enAssess.find((g) => g.id === 'ROADMAP.md')?.state).toBe('present_compatible');

    const snapshotDir = path.join(tmpDir, 'pattern-a-snapshot');
    writeFile(snapshotDir, 'ROADMAP.md', '# Ecosystem Roadmap\n## Current Status Snapshot\n- Wave 5.5\n');
    const snapAssess = detectGovernanceFiles(snapshotDir, {
      effectiveTier: 'enterprise',
      detectedStacks: ['bash-scripts'],
      files: ['ROADMAP.md'],
      governanceDocs: {},
    });
    expect(snapAssess.find((g) => g.id === 'ROADMAP.md')?.state).toBe('present_compatible');

    const esDir = path.join(tmpDir, 'pattern-a-es');
    writeFile(
      esDir,
      'ROADMAP.md',
      '# Hoja de Ruta Viva (Patrón A)\n## Hitos Activos y Planificados\nSin pendientes.\n'
    );
    const esAssess = detectGovernanceFiles(esDir, {
      effectiveTier: 'standard',
      detectedStacks: ['vue3'],
      files: ['ROADMAP.md'],
      governanceDocs: {},
    });
    expect(esAssess.find((g) => g.id === 'ROADMAP.md')?.state).toBe('present_compatible');

    // Negative: Pattern A string without Markdown heading stays present_legacy
    const noHeadingDir = path.join(tmpDir, 'no-heading-roadmap');
    writeFile(noHeadingDir, 'ROADMAP.md', 'Just notes mentioning Pattern A without heading\n');
    const legacyAssess = detectGovernanceFiles(noHeadingDir, {
      effectiveTier: 'standard',
      detectedStacks: ['python'],
      files: ['ROADMAP.md'],
      governanceDocs: {},
    });
    expect(legacyAssess.find((g) => g.id === 'ROADMAP.md')?.state).toBe('present_legacy');
  });

  it('H-01: supports Pure Thin-Repo consumers without local .agents/scripts and flags duplicated Core scripts', async () => {
    const thinRepo = path.join(tmpDir, 'pure-thin-consumer');
    writeFile(
      thinRepo,
      '.qa-11x.json',
      JSON.stringify({ schemaVersion: 3, tier: 'standard', tierConfirmedByUser: true, stacks: ['fastapi'] })
    );
    writeFile(
      thinRepo,
      'AGENTS.md',
      '# Governance\nUses `@sinfallas/mcp-qa-11x` global MCP without local duplication.\n'
    );
    writeFile(thinRepo, 'TESTING.md', '# Testing\n');
    writeFile(thinRepo, 'CHANGELOG.md', '# Changelog\n\n## [Unreleased]\n- ok\n');
    writeFile(thinRepo, 'SECURITY.md', '# Security\n');
    writeFile(thinRepo, 'docker-compose.qa.yml', 'services:\n  postgres:\n    image: postgres:17\n');
    writeFile(thinRepo, 'Makefile', 'qa-unit:\n\t@true\n');
    writeFile(thinRepo, 'lefthook.yml', 'pre-commit: {}\n');
    writeFile(thinRepo, 'src/models.py', 'class User: pass\n');
    writeFile(thinRepo, 'alembic/versions/001_init.py', '# mig\n');
    writeFile(thinRepo, 'tests/api.spec.py', '# contract\n');
    writeFile(thinRepo, '.agents/scripts/custom_project_helper.py', '# custom domain script\n');

    expect(isPureThinRepoConsumer(thinRepo)).toBe(true);
    const insp = await inspectProjectConfig(thinRepo, tmpDir, { allowNetworkCheck: false });
    expect(insp.missing_11x_files).toEqual([]);
    const docsPillar = insp.standard_11x_readiness?.pillars.find(
      (p) => p.id === 'documentation_traceability'
    );
    expect(docsPillar?.status).toBe('PRESENT');
    expect(docsPillar?.missing_items).toEqual([]);
    expect(insp.standard_11x_readiness?.has_local_governance_duplication).toBe(false);

    // L04 and L05 succeed in Pure Thin-Repo mode without duplicating .agents/scripts/
    const l04 = evaluateLayer04OrmParity(
      thinRepo,
      ['src/models.py', 'alembic/versions/001_init.py', 'docker-compose.qa.yml'],
      ['fastapi']
    );
    expect(l04.status).toBe('COVERED');
    const l05 = evaluateLayer05ContractFuzzing(thinRepo, ['tests/api.spec.py'], ['fastapi']);
    expect(l05.status).toBe('COVERED');

    // Negative: duplicating a Core script under .agents/scripts/ triggers local governance duplication
    writeFile(thinRepo, '.agents/scripts/verify_topological_health.py', '# duplicated core script\n');
    const dupReadiness = evaluateStandard11xReadiness(thinRepo, ['fastapi'], ['src/models.py']);
    expect(dupReadiness.has_local_governance_duplication).toBe(true);
    const govPillar = dupReadiness.pillars.find((p) => p.id === 'thin_repo_governance');
    expect(govPillar?.status).toBe('PARTIAL');
    expect(govPillar?.missing_items.some((m) => m.includes('duplicadas'))).toBe(true);

    // Upstream blueprints monorepo (manifest.json + mcp-server/src/tools/) is NEVER flagged for duplication
    const upstreamRepo = path.join(tmpDir, 'upstream-monorepo');
    writeFile(upstreamRepo, 'manifest.json', '{"blueprint_version":"3.23.1"}\n');
    writeFile(upstreamRepo, 'mcp-server/src/tools/certify-gate.ts', 'export {};\n');
    writeFile(upstreamRepo, '.agents/scripts/certify_task_completion.sh', '#!/usr/bin/env bash\n');
    writeFile(upstreamRepo, '.agents/rules/mandatory_qa_pyramid_and_doc_sync.md', '# rule\n');
    expect(isUpstreamBlueprintsRepo(upstreamRepo)).toBe(true);
    expect(isPureThinRepoConsumer(upstreamRepo)).toBe(false);
    const upReadiness = evaluateStandard11xReadiness(upstreamRepo, ['node-backend'], []);
    expect(upReadiness.has_local_governance_duplication).toBe(false);
  });

  it('H-01: excludes .agents/ and scenarios/ from stack autodetection and honors explicit .qa-11x.json.stacks', async () => {
    // 1. Website-like repo with .agents/scripts/*.py and scenarios/* polyglot fixtures -> detects only vue3
    const siteDir = path.join(tmpDir, 'website-no-false-stacks');
    writeFile(siteDir, 'package.json', JSON.stringify({ dependencies: { vue: '^3.5.0' } }));
    writeFile(siteDir, '.agents/scripts/verify_docs_invariants.py', 'print("ok")\n');
    writeFile(siteDir, 'scenarios/01-java/pom.xml', '<project/>\n');
    writeFile(siteDir, 'scenarios/02-rust/Cargo.toml', '[package]\nname="x"\n');
    writeFile(siteDir, 'scenarios/03-python/pyproject.toml', '[project]\nname="y"\n');
    const siteAudit = await inspectProjectConfig(siteDir, tmpDir, { allowNetworkCheck: false });
    expect(siteAudit.detected_stacks).toEqual(['vue3']);

    // 2. Explicit .qa-11x.json.stacks overrides autodetection cleanly
    const labDir = path.join(tmpDir, 'lab-explicit-stacks');
    writeFile(
      labDir,
      '.qa-11x.json',
      JSON.stringify({
        schemaVersion: 3,
        tier: 'enterprise',
        tierConfirmedByUser: true,
        stacks: ['node-backend', 'bash-scripts'],
      })
    );
    writeFile(labDir, 'composer.json', '{"name":"fixture/php"}');
    writeFile(labDir, 'extra.py', 'x = 1\n');
    const labAudit = await inspectProjectConfig(labDir, tmpDir, { allowNetworkCheck: false });
    expect(labAudit.detected_stacks).toEqual(['node-backend', 'bash-scripts']);
    expect(labAudit.missing_11x_files).not.toContain('phpstan.neon');

    // 3. Explicit empty stacks with tierConfirmedByUser=true (pure DOCS_ONLY control plane)
    const docsDir = path.join(tmpDir, 'docs-explicit-empty');
    writeFile(
      docsDir,
      '.qa-11x.json',
      JSON.stringify({
        schemaVersion: 3,
        tier: 'enterprise',
        tierConfirmedByUser: true,
        stacks: [],
      })
    );
    writeFile(docsDir, 'README.md', '# Control Plane\n');
    const docsAudit = await inspectProjectConfig(docsDir, tmpDir, { allowNetworkCheck: false });
    expect(docsAudit.detected_stacks).toEqual([]);
  });

  it('H-01: resolves Vue views via router routes/stems/unit/E2E and suppresses L06/L10/L11 on pure CLI repos', async () => {
    const vueDir = path.join(tmpDir, 'vue-router-app');
    writeFile(vueDir, 'src/views/HomeView.vue', '<template><main>Home</main></template>\n');
    writeFile(vueDir, 'src/views/ArchitectureView.vue', '<template><main>Arch</main></template>\n');
    writeFile(vueDir, 'src/views/StackDetailView.vue', '<template><main>Stack</main></template>\n');
    writeFile(vueDir, 'src/views/XMLStatus_Page.vue', '<template><main>XML</main></template>\n');
    writeFile(vueDir, 'src/views/UntestedView.vue', '<template><main>Untested</main></template>\n');
    writeFile(
      vueDir,
      'src/router/index.ts',
      [
        "import HomeView from '../views/HomeView.vue';",
        "import { helperFn } from '../utils/index.ts';",
        "import { StackDetailView as StackPage, XMLStatus_Page } from '../views/index';",
        'void helperFn;',
        'export const routes = [',
        "  { path: '/', component: HomeView },",
        "  { path: '/home-alias', component: HomeView },",
        "  { path: '/:catchAll', component: HomeView },",
        "  { path: 'relative-home', component: HomeView },",
        "  { path: '/orphan-no-component', redirect: '/' },",
        '  {',
        "    path: '/architecture',",
        "    component: () => import('../views/ArchitectureView.vue'),",
        '  },',
        '  {',
        '    component: StackPage,',
        "    path: '/stacks/:slug',",
        '  },',
        '  {',
        "    path: '/xml-status',",
        '    component: XMLStatus_Page,',
        '  },',
        "  { path: '/untested', component: () => import('../views/UntestedView.vue') },",
        '];',
      ].join('\n')
    );
    writeFile(vueDir, 'tests/home.unit.ts', 'expect(true).toBe(true);\n');
    writeFile(
      vueDir,
      'tests/views.unit.ts',
      "import { ArchitectureView, XMLStatus_Page } from '../src/views';\n// UntestedView\nvoid [ArchitectureView, XMLStatus_Page];\n"
    );
    writeFile(
      vueDir,
      'tests/router.unit.ts',
      "import { routes } from '../src/router';\nvoid routes;\nconst target = '/stacks/python';\nvoid target;\n"
    );
    writeFile(
      vueDir,
      'e2e/navigation.e2e.ts',
      [
        '// UntestedView',
        "const noise = 'superxml-statusx';",
        "const partialRoute = '/xml-status-extra';",
        'void [noise, partialRoute];',
        "await page.goto('https://qa-11x.example.com/');",
        "await page.goto('http://localhost:4173/architecture?tab=1');",
        "await page.goto('/stacks/fastapi');",
        "await page.goto('/xml-status');",
      ].join('\n')
    );
    writeFile(
      vueDir,
      'test/ui_business_flow.feature',
      [
        'Feature: Website Navigation',
        "  Scenario: Home\n    Given url '/'",
        "  Scenario: Architecture\n    Given path '/architecture'",
        "  Scenario: Stack detail\n    Given path '/stacks/fastapi'",
        "  Scenario: XML status\n    Given path '/xml-status'",
      ].join('\n')
    );

    const vueFiles = [
      'src/views/HomeView.vue',
      'src/views/ArchitectureView.vue',
      'src/views/StackDetailView.vue',
      'src/views/XMLStatus_Page.vue',
      'src/views/UntestedView.vue',
      'src/router/index.ts',
      'tests/home.unit.ts',
      'tests/views.unit.ts',
      'tests/router.unit.ts',
      'e2e/navigation.e2e.ts',
      'test/ui_business_flow.feature',
    ];
    const untested = findUntestedUiViews(vueDir, vueFiles);
    expect(untested.map((v) => v.view_file)).toEqual(['src/views/UntestedView.vue']);
    expect(untested[0]?.present_in_unit_test).toBe(false);
    expect(untested[0]?.present_in_bdd_feature).toBe(false);
    expect(untested[0]?.present_in_e2e_spec).toBe(false);
    // Also exercise empty E2E/BDD corpus path in hasRoutePathToken
    const noE2eUntested = findUntestedUiViews(vueDir, [
      'src/views/HomeView.vue',
      'src/router/index.ts',
    ]);
    expect(noE2eUntested).toHaveLength(1);
    expect(noE2eUntested[0]?.present_in_e2e_spec).toBe(false);

    // Hit hasRoutePathToken needle.length <= 1 ('/:slug') and partial-boundary loop ('/arch' vs '/architecture')
    const edgeDir = path.join(tmpDir, 'vue-route-edges');
    writeFile(edgeDir, 'src/views/CatchAllOnlyView.vue', '<template><main>404</main></template>\n');
    writeFile(edgeDir, 'src/views/ArchShortView.vue', '<template><main>Arch</main></template>\n');
    writeFile(
      edgeDir,
      'src/router/index.ts',
      [
        "import CatchAllOnlyView from '../views/CatchAllOnlyView.vue';",
        "import ArchShortView from '../views/ArchShortView.vue';",
        'export const routes = [',
        "  { path: '/:slug', component: CatchAllOnlyView },",
        "  { path: '/arch', component: ArchShortView },",
        '];',
      ].join('\n')
    );
    writeFile(edgeDir, 'e2e/edge.e2e.ts', "await page.goto('/architecture');\n");
    const edgeUntested = findUntestedUiViews(edgeDir, [
      'src/views/CatchAllOnlyView.vue',
      'src/views/ArchShortView.vue',
      'src/router/index.ts',
      'e2e/edge.e2e.ts',
    ]);
    expect(edgeUntested).toHaveLength(2);
    expect(edgeUntested.every((v) => !v.present_in_e2e_spec)).toBe(true);

    // Pure Python stdlib CLI -> L06, L10, L11 all NOT_APPLICABLE
    const pyCli = path.join(tmpDir, 'py-cli-repo');
    writeFile(pyCli, 'pyproject.toml', '[project]\nname = "cli"\ndependencies = []\n');
    writeFile(pyCli, 'src/cli/main.py', 'def main() -> int:\n    return 0\n');
    expect(evaluateLayer06BddApiKarate(pyCli, ['pyproject.toml', 'src/cli/main.py'], ['python'], []).status).toBe(
      'NOT_APPLICABLE'
    );
    expect(evaluateLayer10PerfLoad(pyCli, ['pyproject.toml', 'src/cli/main.py'], ['python']).status).toBe(
      'NOT_APPLICABLE'
    );
    expect(evaluateLayer11DastZap(pyCli, ['pyproject.toml', 'src/cli/main.py'], ['python']).status).toBe(
      'NOT_APPLICABLE'
    );

    // Pure Node/TS CLI (MCP stdio / tooling, no HTTP web framework) -> L06, L10, L11 NOT_APPLICABLE
    const nodeCli = path.join(tmpDir, 'node-cli-repo');
    writeFile(
      nodeCli,
      'package.json',
      JSON.stringify({
        name: 'qa-cli',
        dependencies: { '@modelcontextprotocol/sdk': '^1.0.0', zod: '^4.0.0' },
        devDependencies: { typescript: '^5.8.0', vitest: '^4.0.0' },
      })
    );
    writeFile(nodeCli, 'src/cli.ts', 'export const run = () => 0;\n');
    const cliPyramid = await auditTestPyramidGaps(nodeCli);
    expect(cliPyramid.layers_audit.find((l) => l.layer_id === 'L06_BDD_API_KARATE')?.status).toBe(
      'NOT_APPLICABLE'
    );
    expect(cliPyramid.layers_audit.find((l) => l.layer_id === 'L10_PERF_LOAD_STRESS')?.status).toBe(
      'NOT_APPLICABLE'
    );
    expect(cliPyramid.layers_audit.find((l) => l.layer_id === 'L11_DAST_OWASP_ZAP_OSHP')?.status).toBe(
      'NOT_APPLICABLE'
    );

    // HTTP-backed Express node-backend and Flask Python STILL keep L06/L10/L11 applicable
    const expressApp = path.join(tmpDir, 'express-http-app');
    writeFile(expressApp, 'package.json', JSON.stringify({ dependencies: { express: '^4.19.0' } }));
    expect(evaluateLayer06BddApiKarate(expressApp, ['package.json'], ['node-backend'], []).status).toBe('MISSING');
    expect(evaluateLayer10PerfLoad(expressApp, ['package.json'], ['node-backend']).status).toBe('MISSING');
    expect(evaluateLayer11DastZap(expressApp, ['package.json'], ['node-backend']).status).toBe('MISSING');

    const flaskApp = path.join(tmpDir, 'flask-web-app');
    writeFile(flaskApp, 'pyproject.toml', '[project]\ndependencies = ["flask>=3.0"]\n');
    expect(evaluateLayer06BddApiKarate(flaskApp, ['pyproject.toml'], ['python'], []).status).toBe('MISSING');
    expect(evaluateLayer11DastZap(flaskApp, ['pyproject.toml'], ['python']).status).toBe('MISSING');
  });

  it('H-02: enforces strict fail-closed boundaries.json parity (legacy from/to + zero-node layers) in TS', async () => {
    const bDir = path.join(tmpDir, 'bounds-parity');

    // Legacy from/to inside forbidden.rules -> rejected fail-closed
    writeFile(
      bDir,
      '.agents/boundaries.json',
      JSON.stringify({
        rules_sets: [{ kind: 'forbidden', rules: [{ from: 'src/a', to: ['src/b'] }] }],
      })
    );
    expect(loadProjectBoundaryRules(bDir).error).toContain('legacy');

    // Unknown key on layers / independence / forbidden -> rejected
    writeFile(
      bDir,
      '.agents/boundaries.json',
      JSON.stringify({ rules_sets: [{ kind: 'layers', layers: ['a', 'b'], from: 'x' }] })
    );
    expect(loadProjectBoundaryRules(bDir).error).toContain('legacy');

    // Invalid root / shared / forbidden items -> rejected
    writeFile(
      bDir,
      '.agents/boundaries.json',
      JSON.stringify({ rules_sets: [{ kind: 'layers', root: 123, layers: ['a', 'b'] }] })
    );
    expect(loadProjectBoundaryRules(bDir).error).toContain("'root'");

    writeFile(
      bDir,
      '.agents/boundaries.json',
      JSON.stringify({ rules_sets: [{ kind: 'independence', modules: ['a', 'b'], shared: 'not-arr' }] })
    );
    expect(loadProjectBoundaryRules(bDir).error).toContain("'shared'");

    writeFile(
      bDir,
      '.agents/boundaries.json',
      JSON.stringify({ rules_sets: [{ kind: 'forbidden', rules: ['bad-item'] }] })
    );
    expect(loadProjectBoundaryRules(bDir).error).toContain('objeto JSON');

    writeFile(
      bDir,
      '.agents/boundaries.json',
      JSON.stringify({ rules_sets: [{ kind: 'forbidden', rules: [{ source: '  ', forbidden: ['x'] }] }] })
    );
    expect(loadProjectBoundaryRules(bDir).error).toContain("'source'");

    writeFile(
      bDir,
      '.agents/boundaries.json',
      JSON.stringify({ rules_sets: [{ kind: 'forbidden', rules: [{ source: 'src/a', forbidden: [] }] }] })
    );
    expect(loadProjectBoundaryRules(bDir).error).toContain("'forbidden'");

    writeFile(
      bDir,
      '.agents/boundaries.json',
      JSON.stringify({ rules_sets: [{ kind: 'forbidden', rules: 'bad' }] })
    );
    expect(loadProjectBoundaryRules(bDir).error).toContain("arreglo 'rules'");

    // Valid root + shared on layers & independence accepted and respected during edge evaluation
    writeFile(
      bDir,
      '.agents/boundaries.json',
      JSON.stringify({
        rules_sets: [
          { kind: 'layers', root: 'src', layers: ['api', 'domain'], shared: ['src/shared'] },
          { kind: 'independence', root: 'src/mods', modules: ['a', 'b'], shared: ['src/shared'] },
          { kind: 'forbidden', root: 'src', rules: [{ source: 'domain', forbidden: ['api'] }] },
        ],
      })
    );
    const validBounds = loadProjectBoundaryRules(bDir);
    expect(validBounds.error).toBeUndefined();
    expect(
      evaluateDeclarativeBoundaryEdge(validBounds.rules, 'src/domain/u.ts', 'src/shared/log.ts', 'g.json')
    ).toEqual([]);
    expect(
      evaluateDeclarativeBoundaryEdge(validBounds.rules, 'src/mods/a/x.ts', 'src/shared/log.ts', 'g.json')
    ).toEqual([]);

    // Zero-node layer / module / forbidden source -> fail-closed blocker in BOTH validateBoundaryRuleCoverage & certify11xGate
    const zeroNodeBlockers = validateBoundaryRuleCoverage(
      [
        { kind: 'layers', root: 'src', layers: ['api', 'ghost_layer'] },
        { kind: 'independence', root: 'src', modules: ['mod_a', 'ghost_mod'] },
        { kind: 'forbidden', rules: [{ source: 'src/ghost_src', forbidden: ['src/api'] }] },
      ],
      ['src/api/routes.ts', 'src/mod_a/a.ts'],
      'graphify-out/graph.json'
    );
    expect(zeroNodeBlockers.some((b) => b.includes('src/ghost_layer') && b.includes('0 nodos'))).toBe(true);
    expect(zeroNodeBlockers.some((b) => b.includes('src/ghost_mod') && b.includes('0 nodos'))).toBe(true);
    expect(zeroNodeBlockers.some((b) => b.includes('src/ghost_src') && b.includes('0 nodos'))).toBe(true);
    expect(
      validateBoundaryRuleCoverage([{ kind: 'layers', layers: [] }, { kind: 'independence', modules: [] }], [], 'g.json')
    ).toHaveLength(2);

    // End-to-end certify11xGate blocks zero-node layer (no PASSED false positive!)
    const gateDir = path.join(tmpDir, 'gate-zero-node');
    writeFile(gateDir, 'TESTING.md', '# T\n');
    writeFile(gateDir, 'CHANGELOG.md', '## [Unreleased]\n- ok\n');
    writeFile(gateDir, 'SECURITY.md', '# S\n');
    writeFile(
      gateDir,
      '.agents/boundaries.json',
      JSON.stringify({ rules_sets: [{ kind: 'layers', root: 'src', layers: ['api', 'ghost'] }] })
    );
    writeFile(
      gateDir,
      'graphify-out/graph.json',
      JSON.stringify({ nodes: [{ id: 'n1', source_file: 'src/api/routes.ts' }], links: [] })
    );
    const gateZero = await certify11xGate(gateDir, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
      updateOptions: { allowNetworkCheck: false },
    });
    expect(gateZero.gate_passed).toBe(false);
    expect(gateZero.check_statuses?.ast_topology_clean).toBe('FAILED');
    expect(gateZero.blockers.some((b) => b.includes('src/ghost') && b.includes('0 nodos'))).toBe(true);
  });

  it('H-02: detects src-layout ORM models, exempts DOCS_ONLY control-plane from CALM, and java compose has 0 SEC-10', async () => {
    // 1. src-layout ORM detection: backend/src/hub/db/models.py without alembic -> FAILED, with backend/alembic/env.py -> PASSED
    const hubDir = path.join(tmpDir, 'hub-src-layout');
    writeFile(hubDir, 'TESTING.md', '# T\n');
    writeFile(hubDir, 'CHANGELOG.md', '## [Unreleased]\n- ok\n');
    writeFile(hubDir, 'SECURITY.md', '# S\n');
    writeFile(
      hubDir,
      'backend/src/hub/db/models.py',
      'from sqlalchemy.orm import DeclarativeBase\nclass Tenant(DeclarativeBase):\n    __tablename__ = "tenants"\n'
    );
    writeFile(
      hubDir,
      'graphify-out/graph.json',
      JSON.stringify({ nodes: [{ id: 'm1', source_file: 'backend/src/hub/db/models.py' }], links: [] })
    );
    const ormMissing = await certify11xGate(hubDir, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
      updateOptions: { allowNetworkCheck: false },
    });
    expect(ormMissing.check_statuses?.orm_alembic_parity).toBe('FAILED');

    writeFile(hubDir, 'backend/alembic/env.py', '# alembic env\n');
    const ormOk = await certify11xGate(hubDir, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
      updateOptions: { allowNetworkCheck: false },
    });
    expect(ormOk.check_statuses?.orm_alembic_parity).toBe('PASSED');

    // 2. Pure DOCS_ONLY control-plane repo in enterprise tier -> exempt from mandatory CALM blocking
    const ecoDir = path.join(tmpDir, 'ecosystem-docs-only');
    writeFile(
      ecoDir,
      '.qa-11x.json',
      JSON.stringify({
        schemaVersion: 3,
        tier: 'enterprise',
        tierConfirmedByUser: true,
        stacks: ['bash-scripts'],
        governanceDocs: { 'architecture/calm.json': 'declined' },
      })
    );
    writeFile(ecoDir, 'TESTING.md', '# Testing\n');
    writeFile(ecoDir, 'CHANGELOG.md', '## [Unreleased]\n- docs\n');
    writeFile(ecoDir, 'SECURITY.md', '# Security\n');
    writeFile(ecoDir, 'ROADMAP.md', '# Roadmap\n> LIVING ROADMAP POLICY (Pattern A)\n');
    expect(hasAnalyzableRuntimeAppCode(ecoDir)).toBe(false);
    const ecoGate = await certify11xGate(ecoDir, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
      updateOptions: { allowNetworkCheck: false },
    });
    expect(ecoGate.blockers.some((b) => b.includes('CALM'))).toBe(false);
    expect(ecoGate.gate_passed).toBe(true);

    // Negative: enterprise repo WITH runtime code + declined CALM MUST STILL BLOCK
    const appDeclinedDir = path.join(tmpDir, 'enterprise-app-declined-calm');
    writeFile(
      appDeclinedDir,
      '.qa-11x.json',
      JSON.stringify({
        schemaVersion: 3,
        tier: 'enterprise',
        tierConfirmedByUser: true,
        stacks: [],
        governanceDocs: { 'architecture/calm.json': 'declined' },
      })
    );
    writeFile(appDeclinedDir, 'src/app.ts', 'export const app = 1;\n');
    writeFile(appDeclinedDir, 'TESTING.md', '# T\n');
    writeFile(appDeclinedDir, 'CHANGELOG.md', '## [Unreleased]\n- ok\n');
    writeFile(appDeclinedDir, 'SECURITY.md', '# S\n');
    writeFile(
      appDeclinedDir,
      'graphify-out/graph.json',
      JSON.stringify({ nodes: [{ id: 'a', source_file: 'src/app.ts' }], links: [] })
    );
    expect(hasAnalyzableRuntimeAppCode(appDeclinedDir)).toBe(true);
    const appBlocked = await certify11xGate(appDeclinedDir, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
      updateOptions: { allowNetworkCheck: false },
    });
    expect(appBlocked.gate_passed).toBe(false);
    expect(appBlocked.blockers.some((b) => b.includes('FINOS CALM'))).toBe(true);

    // 3. Live java/docker-compose.qa.yml emits 0 SEC-10 CRITICAL findings
    const repoRoot = path.resolve(import.meta.dirname, '..', '..');
    const javaComposeContent = fs.readFileSync(
      path.join(repoRoot, 'java', 'docker-compose.qa.yml'),
      'utf-8'
    );
    const javaAuditDir = path.join(tmpDir, 'java-sec10-check');
    writeFile(javaAuditDir, 'docker-compose.qa.yml', javaComposeContent);
    const secAudit = await auditSecurityStigOwasp(javaAuditDir);
    expect(secAudit.findings.filter((f) => f.rule_id === 'SEC-10')).toEqual([]);
  });

  it('H-03: scans subdirectories, skips ignored dirs, and parses official images + tagless @sha256 pins', () => {
    const lockFile = path.join(tmpDir, 'fleet.lock.json');
    fs.writeFileSync(
      lockFile,
      JSON.stringify({
        schema_version: '1.0',
        manifest_sha256: MANIFEST_SHA,
        images: [
          {
            id: 'py-3.15',
            repo: 'sinfallas/base-python-uv',
            tag: '3.15',
            digest: DIGEST_PY,
            certified: true,
          },
          {
            id: 'pg-17',
            repo: 'postgres',
            tag: '17',
            digest: DIGEST_PG,
            certified: true,
          },
          {
            id: 'redis-7',
            repo: 'docker.io/library/redis',
            tag: '7-alpine',
            digest: DIGEST_REDIS,
            certified: true,
          },
        ],
      }),
      'utf-8'
    );

    const projDir = path.join(tmpDir, 'fleet-sub');
    writeFile(
      projDir,
      'scripts/run-qa.sh',
      [
        '#!/usr/bin/env bash',
        `IMG="\${QA_IMG:-sinfallas/base-python-uv@${DIGEST_PY}}"`,
        '# noise tokens exercising port/invalid-tag/invalid-repo/unknown-tagless guards',
        'echo "localhost:5000/custom/app:1.0 foo:bad!tag ..bad/img:1.0 unknownorg/ghost@sha256:0000000000000000000000000000000000000000000000000000000000000000"',
      ].join('\n')
    );
    writeFile(
      projDir,
      '.github/workflows/ci.yml',
      `jobs:\n  qa:\n    container: postgres:17@${DIGEST_PG}\n`
    );
    writeFile(
      projDir,
      'lefthook.yml',
      `pre-commit:\n  commands:\n    db:\n      run: docker run redis@${DIGEST_REDIS}\n`
    );
    writeFile(
      projDir,
      'blueprints/stack/docker-compose.qa.yml',
      `services:\n  db:\n    hostname: postgres\n    image: docker.io/library/postgres:17@${DIGEST_PG}\n`
    );
    writeFile(
      projDir,
      'services/api/Dockerfile.prod',
      `FROM sinfallas/base-python-uv:3.15@${DIGEST_PY}\n`
    );
    // Ignored directories with drifted/unpinned images MUST NOT be scanned
    writeFile(projDir, 'scenarios/01-bad/docker-compose.qa.yml', 'image: postgres:17\n');
    writeFile(projDir, 'node_modules/pkg/Dockerfile', 'FROM postgres:17\n');
    writeFile(projDir, 'dist/Dockerfile', 'FROM postgres:17\n');

    const okRes = verifyProjectAgainstFleetLock(projDir, lockFile, tmpDir);
    expect(okRes.status).toBe('PASSED');
    expect(okRes.scanned_files).toBe(5);
    expect(okRes.matched_count).toBe(5);
    expect(okRes.drifted).toEqual([]);
    expect(okRes.unpinned).toEqual([]);

    // Negative: drifted tagless official image + unpinned official image -> FAILED
    writeFile(
      projDir,
      'services/worker/docker-compose.worker.yml',
      `services:\n  cache:\n    image: redis@${DIGEST_DRIFT}\n  db:\n    image: postgres:17\n`
    );
    const failRes = verifyProjectAgainstFleetLock(projDir, lockFile, tmpDir);
    expect(failRes.status).toBe('FAILED');
    expect(failRes.drifted).toHaveLength(1);
    expect(failRes.drifted[0]?.file).toBe('services/worker/docker-compose.worker.yml');
    expect(failRes.unpinned).toHaveLength(1);
    expect(failRes.unpinned[0]?.image_ref).toBe('postgres:17');
  });

  it('M-02: all docker-compose.qa.yml have 0 docker.sock and chaos overlays are isolated & hardened', async () => {
    const mcpRoot = path.resolve(import.meta.dirname, '..');
    const repoRoot = path.resolve(mcpRoot, '..');
    const qaComposeTargets: Array<{ label: string; absPath: string; optionalInContainer?: boolean }> = [
      { label: 'docker-compose.qa.yml', absPath: path.join(repoRoot, 'docker-compose.qa.yml'), optionalInContainer: true },
      { label: 'mcp-server/docker-compose.qa.yml', absPath: path.join(mcpRoot, 'docker-compose.qa.yml') },
      { label: 'mcp-server/example/docker-compose.qa.yml', absPath: path.join(mcpRoot, 'example', 'docker-compose.qa.yml') },
      ...[
        'ai-evals',
        'bash-scripts',
        'dotnet',
        'fastapi',
        'flutter',
        'go',
        'java',
        'mobile-appium',
        'node-backend',
        'php',
        'python',
        'react-frontend',
        'rust',
        'vibe-rescue',
        'vue3',
      ].map((stack) => ({
        label: `${stack}/docker-compose.qa.yml`,
        absPath: path.join(repoRoot, stack, 'docker-compose.qa.yml'),
      })),
    ];
    let checked = 0;
    for (const target of qaComposeTargets) {
      if (target.optionalInContainer && !fs.existsSync(target.absPath)) {
        continue;
      }
      const content = fs.readFileSync(target.absPath, 'utf-8');
      expect(content, target.label).not.toContain('/var/run/docker.sock');
      expect(content, target.label).not.toMatch(/^ {2}pumba:\s*$/m);
      checked += 1;
    }
    expect(checked).toBeGreaterThanOrEqual(17);
    for (const stack of ['fastapi', 'node-backend', 'php']) {
      const overlay = fs.readFileSync(
        path.join(repoRoot, stack, 'docker-compose.chaos.yml.example'),
        'utf-8'
      );
      expect(overlay, stack).toContain('chaos-proxy:');
      expect(overlay, stack).toContain('sinfallas/base-python-uv:3.15@sha256:');
      expect(overlay, stack).toContain('socketless_chaos_proxy.py');
      expect(overlay, stack).toContain('profiles:\n      - chaos');
      expect(overlay, stack).toContain('read_only: true');
      expect(overlay, stack).not.toContain('/var/run/docker.sock');
      expect(overlay, stack).not.toContain('docker-socket-proxy');

      const auditDir = path.join(tmpDir, `m02-${stack}`);
      writeFile(
        auditDir,
        'docker-compose.qa.yml',
        fs.readFileSync(path.join(repoRoot, stack, 'docker-compose.qa.yml'), 'utf-8')
      );
      const sec = await auditSecurityStigOwasp(auditDir);
      expect(sec.findings.filter((f) => f.rule_id === 'QA-DOCKER-LOOP-01')).toEqual([]);
    }
  });

  it('M-04: stryker.conf.json.example blueprints emit StrykerOutput/mutation.html and preserve CANONICAL_IGNORED_DIRS veto', async () => {
    const repoRoot = path.resolve(import.meta.dirname, '..', '..');
    expect(CANONICAL_IGNORED_DIRS.has('StrykerOutput')).toBe(true);
    expect(CANONICAL_IGNORED_DIRS.has('reports')).toBe(false);

    for (const stack of ['node-backend', 'vue3', 'react-frontend']) {
      const raw = fs.readFileSync(
        path.join(repoRoot, stack, 'stryker.conf.json.example'),
        'utf-8'
      );
      expect(raw, stack).not.toContain('reports/mutation');
      const parsed = JSON.parse(raw) as {
        htmlReporter?: { fileName?: string };
        ignorePatterns?: string[];
      };
      expect(parsed.htmlReporter?.fileName, stack).toBe('StrykerOutput/mutation.html');
      expect(parsed.ignorePatterns, stack).toContain('StrykerOutput');

      const auditDir = path.join(tmpDir, `m04-${stack}`);
      writeFile(auditDir, 'stryker.conf.json', raw);
      const sec = await auditSecurityStigOwasp(auditDir);
      expect(sec.findings.filter((f) => f.rule_id === 'QA-STRYKER-CFG-01'), stack).toEqual([]);
    }
  });
});
