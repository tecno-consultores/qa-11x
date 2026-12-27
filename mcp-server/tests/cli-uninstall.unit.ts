// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { runCli } from '../src/cli.js';
import { UNINSTALL_HELP_TEXT, runUninstallCli } from '../src/cli/uninstall.js';
import type { UninstallResult } from '../src/cli/uninstall/types.js';
import {
  AIDER_BRIDGE_END,
  AIDER_BRIDGE_START,
  BRIDGE_END_MARKER,
  BRIDGE_START_MARKER,
  CANONICAL_GLOBAL_SKILL_DIRS,
  CONNECTOR_END_MARKER,
  CONNECTOR_START_MARKER,
  buildGlobalConnectorBlock,
  buildThinConnectorBlock,
  removeDelimitedSection,
} from '../src/services/agents-connector.js';
import { VERSION_STAMP_FILENAME } from '../src/services/version-manager.js';
import { CURSOR_MDC_HEADER } from '../src/tools/initOrAppendAgentsMd.js';

describe('CLI uninstall subcommand & removeDelimitedSection (Wave 3)', () => {
  let tmpRoot: string;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-uninstall-unit-'));
  });

  afterEach(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it('removeDelimitedSection strips delimited blocks and preceding --- divider while preserving user text', () => {
    const block = buildThinConnectorBlock('demo', ['node-backend'], 'en');
    const doc = `# Custom Header\n\nKeep me.\n\n---\n\n${block}\n\n## Footer\n`;
    const res = removeDelimitedSection(doc, {
      startMarker: CONNECTOR_START_MARKER,
      endMarker: CONNECTOR_END_MARKER,
    });
    expect(res.removed).toBe(true);
    expect(res.remainingEmpty).toBe(false);
    expect(res.content).toBe('# Custom Header\n\nKeep me.\n\n## Footer\n');

    const onlyDivider = `---\n${block}\n`;
    const resEmpty = removeDelimitedSection(onlyDivider, {
      startMarker: CONNECTOR_START_MARKER,
      endMarker: CONNECTOR_END_MARKER,
    });
    expect(resEmpty.removed).toBe(true);
    expect(resEmpty.remainingEmpty).toBe(true);
    expect(resEmpty.content).toBe('');

    const untouched = removeDelimitedSection('# Plain file\n', {
      startMarker: CONNECTOR_START_MARKER,
      endMarker: CONNECTOR_END_MARKER,
    });
    expect(untouched.removed).toBe(false);
    expect(untouched.remainingEmpty).toBe(false);
  });

  it('handles help, unknown flags, invalid scope/clients, and runCli dispatch', async () => {
    const helpOut = runUninstallCli(['--help', '--lang', 'en']);
    expect(helpOut.exitCode).toBe(0);
    expect(helpOut.output).toBe(UNINSTALL_HELP_TEXT);

    const badScope = runUninstallCli(['--scope', 'invalid', '--lang', 'en']);
    expect(badScope.exitCode).toBe(1);
    expect(badScope.output).toContain('--scope');

    const badClient = runUninstallCli(['--clients', 'not-a-client', '--lang', 'es']);
    expect(badClient.exitCode).toBe(1);
    expect(badClient.output).toContain('Cliente MCP no soportado');

    const badFlag = runUninstallCli(['--dryrun', '--lang', 'en']);
    expect(badFlag.exitCode).toBe(1);
    expect(badFlag.output).toContain('--dry-run');

    const badPos = runUninstallCli(['extra-arg', '--lang', 'en']);
    expect(badPos.exitCode).toBe(1);
    expect(badPos.output).toContain('Unexpected positional argument');

    const logs: string[] = [];
    const cliRes = await runCli(['uninstall', '--dry-run', '--project-path', tmpRoot, '--lang', 'en'], {
      cwd: tmpRoot,
      homeDir: tmpRoot,
      log: (m) => logs.push(m),
      errorLog: (m) => logs.push(m),
    });
    expect(cliRes.exitCode).toBe(0);
    expect(logs.join('\n')).toContain('[uninstall] [dry-run]');
  });

  it('performs non-destructive dry-run and surgical project/global cleanup while preserving user content', () => {
    const projectDir = path.join(tmpRoot, 'proj');
    const homeDir = path.join(tmpRoot, 'home');
    fs.mkdirSync(path.join(projectDir, '.cursor', 'rules'), { recursive: true });
    fs.mkdirSync(path.join(projectDir, '.roo', 'rules'), { recursive: true });
    fs.mkdirSync(path.join(projectDir, '.github'), { recursive: true });

    const agentsBlock = buildThinConnectorBlock('proj', ['python'], 'en');
    fs.writeFileSync(path.join(projectDir, 'AGENTS.md'), `# Team Rules\n\n---\n\n${agentsBlock}\n`, 'utf-8');
    fs.writeFileSync(
      path.join(projectDir, '.cursor', 'rules', 'qa-11x.mdc'),
      `${CURSOR_MDC_HEADER}\n\n${BRIDGE_START_MARKER}\nBridge\n${BRIDGE_END_MARKER}\n`,
      'utf-8'
    );
    fs.writeFileSync(
      path.join(projectDir, '.roo', 'rules', 'qa-11x.md'),
      `${BRIDGE_START_MARKER}\nRoo Bridge\n${BRIDGE_END_MARKER}\n`,
      'utf-8'
    );
    fs.writeFileSync(
      path.join(projectDir, '.windsurfrules'),
      `Custom Windsurf rule\n\n${BRIDGE_START_MARKER}\nWindsurf Bridge\n${BRIDGE_END_MARKER}\n`,
      'utf-8'
    );
    fs.writeFileSync(
      path.join(projectDir, '.aider.conf.yml'),
      `model: sonnet\n${AIDER_BRIDGE_START}\nread:\n  - AGENTS.md\n${AIDER_BRIDGE_END}\n`,
      'utf-8'
    );
    fs.writeFileSync(path.join(projectDir, 'CLAUDE.md'), '# Only user content\n', 'utf-8');
    fs.writeFileSync(path.join(projectDir, 'CHANGELOG.md'), '# Unreleased\n', 'utf-8');

    // Home connectors + skills + MCP configs (JSON, malformed JSON, TOML, YAML, CLI)
    const claudeSkills = path.join(homeDir, '.claude', 'skills');
    const antigravitySkills = path.join(homeDir, '.gemini', 'antigravity', 'skills');
    fs.mkdirSync(path.join(claudeSkills, 'qa-11x-architect'), { recursive: true });
    fs.mkdirSync(path.join(claudeSkills, 'my-custom-skill'), { recursive: true });
    fs.writeFileSync(path.join(claudeSkills, 'my-custom-skill', 'SKILL.md'), '# custom\n', 'utf-8');
    fs.writeFileSync(path.join(claudeSkills, VERSION_STAMP_FILENAME), '{"blueprint_version":"3.12.0"}', 'utf-8');
    fs.mkdirSync(path.join(antigravitySkills, 'tactical-patterns-11x'), { recursive: true });
    fs.writeFileSync(path.join(antigravitySkills, VERSION_STAMP_FILENAME), '{"blueprint_version":"3.12.0"}', 'utf-8');

    fs.writeFileSync(
      path.join(homeDir, '.gemini', 'GEMINI.md'),
      `# Personal Gemini\n\n---\n\n${buildGlobalConnectorBlock('en')}\n`,
      'utf-8'
    );
    fs.writeFileSync(
      path.join(homeDir, '.claude', 'CLAUDE.md'),
      '# User Claude without markers\n',
      'utf-8'
    );

    // JSON valid + fallback + malformed + opencode + zed
    fs.writeFileSync(
      path.join(homeDir, '.gemini', 'antigravity', 'mcp_config.json'),
      `\uFEFF${JSON.stringify({ mcpServers: { 'qa-11x': { command: 'npx' }, other: { command: 'uvx' } } }, null, 2)}`,
      'utf-8'
    );
    fs.mkdirSync(path.join(homeDir, '.cursor'), { recursive: true });
    fs.writeFileSync(path.join(homeDir, '.cursor', 'mcp.json'), '{ malformed json', 'utf-8');

    fs.mkdirSync(path.join(homeDir, '.config', 'opencode'), { recursive: true });
    fs.writeFileSync(
      path.join(homeDir, '.config', 'opencode', 'opencode.json'),
      JSON.stringify({ mcp: { 'qa-11x': { type: 'local' }, keep: { type: 'local' } } }),
      'utf-8'
    );
    fs.mkdirSync(path.join(homeDir, '.config', 'zed'), { recursive: true });
    fs.writeFileSync(
      path.join(homeDir, '.config', 'zed', 'settings.json'),
      JSON.stringify({ context_servers: { 'qa-11x': { command: 'npx' } } }),
      'utf-8'
    );

    // Codex TOML
    fs.mkdirSync(path.join(homeDir, '.codex'), { recursive: true });
    fs.writeFileSync(
      path.join(homeDir, '.codex', 'config.toml'),
      'model = "gpt-5"\n\n[mcp_servers.qa-11x]\ncommand = "npx"\n\n[mcp_servers.other]\ncommand = "node"\n',
      'utf-8'
    );

    // Continue YAML + Goose YAML + Hermes YAML notice
    fs.mkdirSync(path.join(homeDir, '.continue', 'mcpServers'), { recursive: true });
    fs.writeFileSync(path.join(homeDir, '.continue', 'mcpServers', 'qa-11x.yaml'), 'name: qa-11x\n', 'utf-8');
    fs.mkdirSync(path.join(homeDir, '.config', 'goose'), { recursive: true });
    fs.writeFileSync(
      path.join(homeDir, '.config', 'goose', 'config.yaml'),
      'extensions:\n  qa-11x:\n    cmd: npx\n  fetch:\n    cmd: uvx\n',
      'utf-8'
    );
    fs.mkdirSync(path.join(homeDir, '.hermes'), { recursive: true });
    fs.writeFileSync(path.join(homeDir, '.hermes', 'config.yaml'), 'mcp_servers:\n  qa-11x:\n    cmd: npx\n', 'utf-8');

    // 1. Dry-run leaves disk untouched
    const dryRes = runUninstallCli(
      ['--scope', 'all', '-p', projectDir, '--agents', 'all', '--clients', 'all', '--dry-run', '--json'],
      { cwd: projectDir, homeDir, platform: 'linux' }
    );
    expect(dryRes.exitCode).toBe(0);
    const dryJson = JSON.parse(dryRes.output) as UninstallResult;
    expect(dryJson.dry_run).toBe(true);
    expect(dryJson.removed_count).toBeGreaterThan(0);
    expect(fs.existsSync(path.join(projectDir, '.cursor', 'rules', 'qa-11x.mdc'))).toBe(true);
    expect(fs.existsSync(path.join(claudeSkills, 'qa-11x-architect'))).toBe(true);

    // 2. Real uninstall
    const run1 = runUninstallCli(
      ['--scope', 'all', '-p', projectDir, '--agents', 'all', '--clients', 'all', '--json', '--lang', 'en'],
      { cwd: projectDir, homeDir, platform: 'linux' }
    );
    expect(run1.exitCode).toBe(0);
    const json1 = JSON.parse(run1.output) as UninstallResult;
    expect(json1.removed_count).toBeGreaterThanOrEqual(10);
    expect(json1.warnings.some((w) => w.includes('malformed JSON'))).toBe(true);
    expect(json1.manual_commands).toContain('claude mcp remove qa-11x');
    expect(json1.manual_commands).toContain('gemini extensions uninstall qa-11x');
    expect(json1.manual_commands.some((m) => m.includes('config.yaml'))).toBe(true);

    // Verify project files
    expect(fs.readFileSync(path.join(projectDir, 'AGENTS.md'), 'utf-8')).toBe('# Team Rules\n');
    expect(fs.readFileSync(path.join(projectDir, '.windsurfrules'), 'utf-8')).toBe('Custom Windsurf rule\n');
    expect(fs.readFileSync(path.join(projectDir, '.aider.conf.yml'), 'utf-8')).toBe('model: sonnet\n');
    expect(fs.existsSync(path.join(projectDir, '.cursor', 'rules', 'qa-11x.mdc'))).toBe(false);
    expect(fs.existsSync(path.join(projectDir, '.roo', 'rules', 'qa-11x.md'))).toBe(false);
    expect(fs.existsSync(path.join(projectDir, 'CHANGELOG.md'))).toBe(true);

    // Verify global skills & stamps
    expect(fs.existsSync(path.join(claudeSkills, 'qa-11x-architect'))).toBe(false);
    expect(fs.existsSync(path.join(claudeSkills, 'my-custom-skill', 'SKILL.md'))).toBe(true);
    expect(fs.existsSync(path.join(claudeSkills, VERSION_STAMP_FILENAME))).toBe(false);
    expect(fs.existsSync(path.join(antigravitySkills, 'tactical-patterns-11x'))).toBe(false);
    expect(fs.existsSync(path.join(antigravitySkills, VERSION_STAMP_FILENAME))).toBe(false);
    expect(fs.readFileSync(path.join(homeDir, '.gemini', 'GEMINI.md'), 'utf-8')).toBe('# Personal Gemini\n');

    // Verify MCP JSON/TOML/YAML + backups 0o600 + malformed preserved
    const agParsed = JSON.parse(
      fs.readFileSync(path.join(homeDir, '.gemini', 'antigravity', 'mcp_config.json'), 'utf-8')
    ) as { mcpServers: Record<string, unknown> };
    expect(agParsed.mcpServers['qa-11x']).toBeUndefined();
    expect(agParsed.mcpServers.other).toBeDefined();
    const backupStat = fs.statSync(path.join(homeDir, '.gemini', 'antigravity', 'mcp_config.json.11x-uninstall-backup'));
    expect(backupStat.mode & 0o777).toBe(0o600);
    expect(fs.readFileSync(path.join(homeDir, '.cursor', 'mcp.json'), 'utf-8')).toBe('{ malformed json');

    const codexToml = fs.readFileSync(path.join(homeDir, '.codex', 'config.toml'), 'utf-8');
    expect(codexToml).not.toContain('[mcp_servers.qa-11x]');
    expect(codexToml).toContain('[mcp_servers.other]');

    expect(fs.existsSync(path.join(homeDir, '.continue', 'mcpServers', 'qa-11x.yaml'))).toBe(false);
    const gooseYaml = fs.readFileSync(path.join(homeDir, '.config', 'goose', 'config.yaml'), 'utf-8');
    expect(gooseYaml).not.toContain('qa-11x');
    expect(gooseYaml).toContain('fetch:');

    // 3. Idempotency: second run removes 0 items
    const run2 = runUninstallCli(
      ['--scope', 'all', '-p', projectDir, '--agents', 'auto', '--clients', 'auto', '--no-backup', '--json'],
      { cwd: projectDir, homeDir, platform: 'linux' }
    );
    expect(run2.exitCode).toBe(0);
    const json2 = JSON.parse(run2.output) as UninstallResult;
    expect(json2.removed_count).toBe(0);
  });

  it('blocks SEC-PATH-01 symlink escape on global skill directory', () => {
    const outsideDir = path.join(tmpRoot, 'outside-secret');
    const homeDir = path.join(tmpRoot, 'home-sym');
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.claude'), { recursive: true });
    fs.symlinkSync(outsideDir, path.join(homeDir, '.claude', 'skills'));

    const res = runUninstallCli(['--scope', 'global', '--clients', 'cursor'], {
      cwd: tmpRoot,
      homeDir,
    });
    expect(res.exitCode).toBe(1);
    expect(res.output).toContain('symlink');
    expect(CANONICAL_GLOBAL_SKILL_DIRS.size).toBe(15); // REQ-006 REQ-007
  });

  it('covers unchanged, not_found, non-object JSON, explicit --clients, and Spanish malformed JSON warnings', () => {
    const homeDir = path.join(tmpRoot, 'home-edge');
    fs.mkdirSync(path.join(homeDir, '.cursor'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.codex'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.config', 'goose'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.trae'), { recursive: true });

    fs.writeFileSync(path.join(homeDir, '.cursor', 'mcp.json'), '[]', 'utf-8');
    fs.writeFileSync(path.join(homeDir, '.codex', 'config.toml'), 'model = "gpt-5"\n', 'utf-8');
    fs.writeFileSync(path.join(homeDir, '.config', 'goose', 'config.yaml'), 'extensions:\n  fetch:\n    cmd: uvx\n', 'utf-8');
    fs.writeFileSync(path.join(homeDir, '.trae', 'mcp.json'), '{bad', 'utf-8');

    const resEs = runUninstallCli(
      ['--scope', 'global', '--clients', 'cursor,codex,goose,trae,windsurf', '--lang', 'es'],
      { cwd: tmpRoot, homeDir, platform: 'linux' }
    );
    expect(resEs.exitCode).toBe(0);
    expect(resEs.output).toContain('removidos=0');
    expect(resEs.output).toContain('Configuración JSON malformada omitida');
  });

  it('achieves full branch coverage for text output, aliases, unclosed markers, no-backup, and custom Cursor rule preservation', () => {
    const projectDir = path.join(tmpRoot, 'proj-cov');
    const homeDir = path.join(tmpRoot, 'home-cov');
    fs.mkdirSync(path.join(projectDir, '.cursor', 'rules'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.cursor'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.codex'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.continue', 'mcpServers'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.config', 'goose'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.hermes'), { recursive: true });

    // Custom user content in .cursor/rules/qa-11x.mdc must survive without deleting the file
    fs.writeFileSync(
      path.join(projectDir, '.cursor', 'rules', 'qa-11x.mdc'),
      `${CURSOR_MDC_HEADER}\n\n# Custom Cursor rule\n\n${BRIDGE_START_MARKER}\nBridge\n${BRIDGE_END_MARKER}\n`,
      'utf-8'
    );
    // Unclosed marker must remain untouched
    const unclosed = removeDelimitedSection(`${BRIDGE_START_MARKER}\nunclosed`, {
      startMarker: BRIDGE_START_MARKER,
      endMarker: BRIDGE_END_MARKER,
    });
    expect(unclosed.removed).toBe(false);

    // Spanish CLI error messages in parseArgs
    expect(runUninstallCli(['--clients', 'bogus']).exitCode).toBe(1);
    expect(runUninstallCli(['pos-arg']).exitCode).toBe(1);

    // MCP configs with --no-backup + Goose missing extensions + Hermes with & without qa-11x
    fs.writeFileSync(
      path.join(homeDir, '.cursor', 'mcp.json'),
      JSON.stringify({ mcpServers: { 'qa-11x': { command: 'npx' } } }),
      'utf-8'
    );
    fs.writeFileSync(
      path.join(homeDir, '.codex', 'config.toml'),
      '[mcp_servers.qa-11x]\ncommand = "npx"\n',
      'utf-8'
    );
    fs.writeFileSync(path.join(homeDir, '.continue', 'mcpServers', 'qa-11x.yaml'), 'name: qa-11x\n', 'utf-8');
    fs.writeFileSync(path.join(homeDir, '.config', 'goose', 'config.yaml'), 'model: gpt-5\n', 'utf-8');
    fs.writeFileSync(path.join(homeDir, '.hermes', 'config.yaml'), 'other: true\n', 'utf-8');

    // Text mode with short flag aliases (-p -> --dir, -a, -c, -l)
    const runTxt = runUninstallCli(
      ['--scope', 'all', '--dir', projectDir, '-a', 'cursor', '-c', 'cursor,codex,continue,goose,hermes,vscode', '-l', 'en', '--no-backup'],
      { cwd: tmpRoot, homeDir, platform: 'linux' }
    );
    expect(runTxt.exitCode).toBe(0);
    expect(runTxt.output).toContain('[cleaned] project-bridge:');
    expect(runTxt.output).toContain('code --remove-mcp qa-11x');
    expect(fs.existsSync(path.join(projectDir, '.cursor', 'rules', 'qa-11x.mdc'))).toBe(true);
    expect(fs.readFileSync(path.join(projectDir, '.cursor', 'rules', 'qa-11x.mdc'), 'utf-8')).toContain('# Custom Cursor rule');

    // Spanish Hermes notice when qa-11x is present + Goose with qa-11x & --no-backup + backup dry-run
    fs.writeFileSync(
      path.join(homeDir, '.config', 'goose', 'config.yaml'),
      'extensions:\n  qa-11x:\n    cmd: npx\n',
      'utf-8'
    );
    fs.writeFileSync(path.join(homeDir, '.hermes', 'config.yaml'), 'mcp_servers:\n  qa-11x:\n    cmd: npx\n', 'utf-8');
    const runHermesEs = runUninstallCli(
      ['--scope', 'global', '--clients', 'goose,hermes', '--lang', 'es', '--no-backup'],
      { cwd: tmpRoot, homeDir, platform: 'linux' }
    );
    expect(runHermesEs.exitCode).toBe(0);
    expect(runHermesEs.output).toContain('manualmente para remover');

    // Text output with backup enabled (prints backup=... in formatUninstallText)
    fs.writeFileSync(
      path.join(homeDir, '.cursor', 'mcp.json'),
      JSON.stringify({ mcpServers: { 'qa-11x': { command: 'npx' } } }),
      'utf-8'
    );
    const runBackupTxt = runUninstallCli(
      ['--scope', 'global', '--clients', 'cursor', '--lang', 'en'],
      { cwd: tmpRoot, homeDir, platform: 'linux' }
    );
    expect(runBackupTxt.exitCode).toBe(0);
    expect(runBackupTxt.output).toContain('(backup=');

    // Final branch closures: English --clients error, non-Cursor bridge preservation, Codex at EOF, missing files, read-only atomic error
    expect(runUninstallCli(['--clients', 'bogus', '--lang', 'en']).exitCode).toBe(1);

    const rooCustomDir = path.join(projectDir, '.roo', 'rules');
    fs.mkdirSync(rooCustomDir, { recursive: true });
    fs.writeFileSync(
      path.join(rooCustomDir, 'qa-11x.md'),
      `# Custom Roo note\n\n${BRIDGE_START_MARKER}\nBridge\n${BRIDGE_END_MARKER}\n`,
      'utf-8'
    );
    const rooRes = runUninstallCli(['--scope', 'project', '-p', projectDir, '--agents', 'roo-code'], {
      cwd: projectDir,
    });
    expect(rooRes.exitCode).toBe(0);
    expect(fs.readFileSync(path.join(rooCustomDir, 'qa-11x.md'), 'utf-8')).toBe('# Custom Roo note\n');

    fs.writeFileSync(
      path.join(homeDir, '.codex', 'config.toml'),
      'model = "gpt-5"\n\n\n[mcp_servers.qa-11x]\ncommand = "npx"\n',
      'utf-8'
    );
    const codexEof = runUninstallCli(['--scope', 'global', '--clients', 'codex'], { homeDir });
    expect(codexEof.exitCode).toBe(0);
    expect(fs.readFileSync(path.join(homeDir, '.codex', 'config.toml'), 'utf-8')).toBe('model = "gpt-5"\n');

    const freshHome = path.join(tmpRoot, 'fresh-home-missing');
    fs.mkdirSync(freshHome, { recursive: true });
    const missingClients = runUninstallCli(['--scope', 'global', '--clients', 'codex,goose,hermes', '--json'], {
      homeDir: freshHome,
      platform: 'linux',
    });
    expect(missingClients.exitCode).toBe(0);

    const roHome = path.join(tmpRoot, 'ro-home');
    const roCursorDir = path.join(roHome, '.cursor');
    fs.mkdirSync(roCursorDir, { recursive: true });
    fs.writeFileSync(
      path.join(roCursorDir, 'mcp.json'),
      JSON.stringify({ mcpServers: { 'qa-11x': { command: 'npx' } } }),
      'utf-8'
    );
    fs.chmodSync(roCursorDir, 0o500);
    try {
      const roRes = runUninstallCli(['--scope', 'global', '--clients', 'cursor', '--no-backup'], {
        homeDir: roHome,
      });
      expect(roRes.exitCode).toBe(1);
    } finally {
      fs.chmodSync(roCursorDir, 0o700);
    }
  });
});
