// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { parseCliArgs } from '../src/cli.js';
import { runCertifyCli } from '../src/cli/certify-cli.js';
import { runMcpConfigCli } from '../src/cli/mcp-config.js';
import { cleanGlobalMcpClients } from '../src/cli/uninstall/mcpClientsCleaner.js';
import { parseJunitXmlReport } from '../src/integrations/tms/inventoryAndJunit.js';
import {
  CONNECTOR_END_MARKER,
  CONNECTOR_START_MARKER,
  detectConnectorLang,
  replaceDelimitedSection,
} from '../src/services/agents-connector.js';
import { detectGovernanceFiles } from '../src/services/governanceDetector.js';
import { writeQa11xConfig } from '../src/services/qa11xConfig.js';
import { SurgicalMerger } from '../src/services/surgical-merger.js';
import {
  DECISION_GO,
  DECISION_NO_GO,
  evaluateReleaseReadiness,
} from '../src/tools/evaluateReleaseGate.js';
import { initOrAppendAgentsMd } from '../src/tools/initOrAppendAgentsMd.js';
import { detectCompanionMcps } from '../src/utils/companionMcpDetector.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('Ola 1B.3a — Release Gate (R-015), TMS JUnit (R-026), CLI/IDEs (R-025), Governance (R-023)', () => {
  it('R-015: honors minPassRatePct < 100, reports N/A when telemetry omitted, rejects enforce === dryRun, keeps strict anti-DOCTYPE', () => {
    const nineOfTenXml = `
      <testsuite tests="10" failures="1" errors="0" skipped="0">
        ${Array.from({ length: 9 }, (_, i) => `<testcase name="pass-${i}" />`).join('')}
        <testcase name="fail-0"><failure message="flaky" /></testcase>
      </testsuite>`;
    const allowedRelaxed = evaluateReleaseReadiness({
      junitXmlContent: nineOfTenXml,
      minPassRatePct: 90,
      enforce: true,
    });
    expect(allowedRelaxed.decision).toBe(DECISION_GO);
    expect(allowedRelaxed.summary).toContain('p95=N/A');
    expect(allowedRelaxed.summary).toContain('err=N/A');
    expect(allowedRelaxed.summary).not.toContain('p95=0ms');

    const conflictEnforceDry = evaluateReleaseReadiness({
      junitXmlContent: '<testsuite tests="1"><testcase name="ok" /></testsuite>',
      enforce: true,
      dryRun: true,
    });
    expect(conflictEnforceDry.decision).toBe(DECISION_NO_GO);
    expect(conflictEnforceDry.hasSecurityOrParseError).toBe(true);
    expect(conflictEnforceDry.blockingReasons[0]?.code).toBe('INVALID_INPUT');

    const conflictFalseFalse = evaluateReleaseReadiness({
      junitXmlContent: '<testsuite tests="1"><testcase name="ok" /></testsuite>',
      enforce: false,
      dryRun: false,
    });
    expect(conflictFalseFalse.hasSecurityOrParseError).toBe(true);
    expect(conflictFalseFalse.blockingReasons[0]?.code).toBe('INVALID_INPUT');
  });

  it('R-026: parseJunitXmlReport tolerates <?php and <!-- inside CDATA, decodes numeric entities, and keeps <skipped> body', () => {
    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<!-- outer comment -->
<testsuite name="php-suite" tests="2">
  <testcase classname="AppTest" name="handles_php_trace @QA-101">
    <failure message="Error &#39;quoted&#39; &#x21;"><![CDATA[<?php echo "<!-- unclosed comment in trace";]]></failure>
  </testcase>
  <testcase classname="AppTest" name="skips_gracefully @QA-102">
    <skipped message="Env missing">Requires live key&#10;line2</skipped>
  </testcase>
</testsuite>`;
    const parsed = parseJunitXmlReport(xml, {});
    expect(parsed.total).toBe(2);
    expect(parsed.failed).toBe(1);
    expect(parsed.skipped).toBe(1);
    expect(parsed.cases[0]?.detail).toContain("Error 'quoted' !");
    expect(parsed.cases[0]?.detail).toContain('<?php');
    expect(parsed.cases[1]?.detail).toContain('Requires live key');
  });

  it('R-025: certify --strict respects --no-require-* flags, QA_OUTPUT_LANG empty/POSIX works, OpenCode/Kilo JSONC/Goose YAML & companionMcpDetector hardened', async () => {
    const proj = makeTempDir('qa11x-r025-certify-');
    fs.writeFileSync(path.join(proj, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0' }));
    const res = await runCertifyCli(
      [proj, '--strict', '--no-require-lint-evidence', '--no-require-unit-evidence', '--offline', '--json'],
      { cwd: proj }
    );
    const parsed = JSON.parse(res.output) as {
      certify: { blockers: string[]; check_statuses?: Record<string, string> };
    };
    const lintStatus = parsed.certify.check_statuses?.lint_evidence_fresh;
    const unitStatus = parsed.certify.check_statuses?.unit_evidence_fresh;
    expect(lintStatus).not.toBe('FAILED');
    expect(unitStatus).not.toBe('FAILED');

    const prevLang = process.env.QA_OUTPUT_LANG;
    try {
      process.env.QA_OUTPUT_LANG = '';
      expect(parseCliArgs(['init-agents', '--project-path', proj]).lang).toBe('auto');
      process.env.QA_OUTPUT_LANG = 'en_US.UTF-8';
      expect(parseCliArgs(['init-agents', '--project-path', proj]).lang).toBe('en');
      process.env.QA_OUTPUT_LANG = 'es_VE.UTF-8';
      expect(parseCliArgs(['init-agents', '--project-path', proj]).lang).toBe('es');
      process.env.QA_OUTPUT_LANG = 'C.UTF-8';
      expect(parseCliArgs(['init-agents', '--project-path', proj]).lang).toBe('auto');
    } finally {
      if (prevLang === undefined) delete process.env.QA_OUTPUT_LANG;
      else process.env.QA_OUTPUT_LANG = prevLang;
    }

    // OpenCode legacy mcp.servers['qa-11x'] cleanup on install & uninstall
    const home = makeTempDir('qa11x-r025-home-');
    const opencodePath = path.join(home, '.config', 'opencode', 'opencode.json');
    fs.mkdirSync(path.dirname(opencodePath), { recursive: true });
    fs.writeFileSync(
      opencodePath,
      JSON.stringify({ mcp: { servers: { 'qa-11x': { command: ['npx'] }, other: { command: ['x'] } } } }, null, 2)
    );
    const ocInstall = runMcpConfigCli(['--client', 'opencode', '--install'], { homeDir: home, platform: 'linux' });
    expect(ocInstall.exitCode).toBe(0);
    const ocAfterInstall = JSON.parse(fs.readFileSync(opencodePath, 'utf8')) as {
      mcp: { 'qa-11x'?: unknown; servers?: Record<string, unknown> };
    };
    expect(ocAfterInstall.mcp['qa-11x']).toBeDefined();
    expect(ocAfterInstall.mcp.servers?.['qa-11x']).toBeUndefined();
    expect(ocAfterInstall.mcp.servers?.other).toBeDefined();

    // Put legacy back and test uninstall cleans BOTH mcp['qa-11x'] and mcp.servers['qa-11x']
    fs.writeFileSync(
      opencodePath,
      JSON.stringify({ mcp: { 'qa-11x': { type: 'local' }, servers: { 'qa-11x': { command: ['npx'] } } } }, null, 2)
    );
    cleanGlobalMcpClients('opencode', { homeDir: home, platform: 'linux', dryRun: false, noBackup: true, lang: 'en' });
    const ocAfterClean = JSON.parse(fs.readFileSync(opencodePath, 'utf8')) as {
      mcp: { 'qa-11x'?: unknown; servers?: Record<string, unknown> };
    };
    expect(ocAfterClean.mcp['qa-11x']).toBeUndefined();
    expect(ocAfterClean.mcp.servers?.['qa-11x']).toBeUndefined();

    // Kilo JSONC with comments
    const kiloPath = path.join(
      home,
      '.config',
      'Code',
      'User',
      'globalStorage',
      'kilocode.kilo-code',
      'settings',
      'mcp_settings.json'
    );
    fs.mkdirSync(path.dirname(kiloPath), { recursive: true });
    fs.writeFileSync(
      kiloPath,
      '{\n  // user comment\n  "mcpServers": {\n    /* block */ "existing": { "command": "node" },\n  },\n}\n'
    );
    const kiloInstall = runMcpConfigCli(['--client', 'kilo-code', '--install'], { homeDir: home, platform: 'linux' });
    expect(kiloInstall.exitCode).toBe(0);
    const kiloParsed = JSON.parse(fs.readFileSync(kiloPath, 'utf8')) as {
      mcpServers: Record<string, unknown>;
    };
    expect(kiloParsed.mcpServers['qa-11x']).toBeDefined();

    // Goose YAML extensions: {} and bounded top-level section
    const goosePath = path.join(home, '.config', 'goose', 'config.yaml');
    fs.mkdirSync(path.dirname(goosePath), { recursive: true });
    fs.writeFileSync(goosePath, 'provider: openai\nextensions: {}\nother_section:\n  qa-11x:\n    keep: true\n');
    const gooseInstall = runMcpConfigCli(['--client', 'goose', '--install'], { homeDir: home, platform: 'linux' });
    expect(gooseInstall.exitCode).toBe(0);
    const gooseAfter = fs.readFileSync(goosePath, 'utf8');
    expect(gooseAfter).not.toContain('extensions: {}');
    expect(gooseAfter).toContain('other_section:\n  qa-11x:\n    keep: true');

    // companionMcpDetector: symlink safety + no FP on non-MCP prose in JSON
    const outsideDir = makeTempDir('qa11x-r025-outside-');
    const outsideFile = path.join(outsideDir, 'evil.json');
    fs.writeFileSync(outsideFile, '{"mcpServers":{"playwright":{"command":"npx"}}}');
    const symHome = makeTempDir('qa11x-r025-symhome-');
    fs.mkdirSync(path.join(symHome, '.cursor'), { recursive: true });
    fs.symlinkSync(outsideFile, path.join(symHome, '.cursor', 'mcp.json'));
    const proseCfg = path.join(symHome, '.gemini', 'settings.json');
    fs.mkdirSync(path.dirname(proseCfg), { recursive: true });
    fs.writeFileSync(proseCfg, JSON.stringify({ theme: 'playwright-dark', mcpServers: {} }));
    const companion = detectCompanionMcps(symHome, 'linux');
    expect(companion.detected_any).toBe(false);
  });

  it('R-023: initOrAppendAgentsMd validates before writing, preserves vibePrototypeDetected, sanitizes orphan markers, preserves stack & resolves docs/adrs', async () => {
    const proj = makeTempDir('qa11x-r023-atomic-');
    await expect(
      initOrAppendAgentsMd({
        projectPath: proj,
        dryRun: false,
        tier: 'invalid-tier',
      })
    ).rejects.toThrow(/Invalid tier/);
    expect(fs.existsSync(path.join(proj, 'AGENTS.md'))).toBe(false);

    // vibePrototypeDetected preserved across writeQa11xConfig updates
    const cfgDir = makeTempDir('qa11x-r023-cfg-');
    writeQa11xConfig(cfgDir, {
      tier: 'standard',
      tierConfirmedByUser: true,
      lang: 'auto',
      stacks: ['node-backend'],
      vibePrototypeDetected: true,
    });
    const raw1 = JSON.parse(fs.readFileSync(path.join(cfgDir, '.qa-11x.json'), 'utf8')) as Record<string, unknown>;
    writeQa11xConfig(cfgDir, {
      tier: 'enterprise',
      tierConfirmedByUser: true,
      lang: 'en',
      stacks: ['node-backend'],
      existingRaw: raw1,
    });
    const raw2 = JSON.parse(fs.readFileSync(path.join(cfgDir, '.qa-11x.json'), 'utf8')) as Record<string, unknown>;
    expect(raw2.vibePrototypeDetected).toBe(true);

    // detectConnectorLang scoped to delimited block + orphan marker sanitized
    const proseWithEsOutside = `# Project\nNote: lang: es in user prose.\n\n${CONNECTOR_START_MARKER}\nFollow AGENTS.md (lang: \`en\`).\n${CONNECTOR_END_MARKER}\n`;
    expect(detectConnectorLang(proseWithEsOutside)).toBe('en');

    const orphanEnd = `User notes\n${CONNECTOR_END_MARKER}\nMore notes\n`;
    const replacedOrphan = replaceDelimitedSection(orphanEnd, {
      startMarker: CONNECTOR_START_MARKER,
      endMarker: CONNECTOR_END_MARKER,
      block: `${CONNECTOR_START_MARKER}\nNEW\n${CONNECTOR_END_MARKER}`,
      emptyDocument: `${CONNECTOR_START_MARKER}\nNEW\n${CONNECTOR_END_MARKER}\n`,
      appendSeparator: '\n\n',
    });
    expect(replacedOrphan.finalContent).toContain('User notes');
    expect(replacedOrphan.finalContent).toContain('More notes');
    expect(replacedOrphan.finalContent.split(CONNECTOR_END_MARKER)).toHaveLength(2);

    // SurgicalMerger preserves stack when AGENTS.md is in bundle
    const mergeDir = makeTempDir('qa11x-r023-merge-');
    const merger = new SurgicalMerger();
    await merger.mergeFiles(
      mergeDir,
      [
        {
          path: 'AGENTS.md',
          target_name: 'AGENTS.md',
          content: '# placeholder',
          merge_strategy: 'surgical_merge',
          sha256_verified: true,
        },
      ],
      { dryRun: false, stack: 'fastapi' }
    );
    expect(fs.readFileSync(path.join(mergeDir, 'AGENTS.md'), 'utf8')).toContain('fastapi');

    // governanceDetector recognizes docs/adrs/ without infinite offer loop
    const adrDir = makeTempDir('qa11x-r023-adr-');
    fs.mkdirSync(path.join(adrDir, 'docs', 'adrs'), { recursive: true });
    fs.writeFileSync(
      path.join(adrDir, 'docs', 'adrs', '0001-init.md'),
      '# 0001. Init\n\n## Context\nSystem baseline.\n\n## Decision\nUse ADRs.\n'
    );
    const gov = detectGovernanceFiles(adrDir, {
      effectiveTier: 'enterprise',
      detectedStacks: ['node-backend'],
      files: ['docs/adrs/0001-init.md'],
      governanceDocs: {},
    });
    const adrEntry = gov.find((f) => f.id === 'docs/adr/0001-record-architecture-decisions.md');
    expect(adrEntry?.state).toBe('present_compatible');
    expect(adrEntry?.path).toBe('docs/adrs/0001-init.md');
  });
});
