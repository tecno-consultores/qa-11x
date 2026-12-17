// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const childProcessMockState: {
  dockerBehavior: 'pass-through' | 'version' | 'empty' | 'throw';
  dockerVersionText: string;
} = vi.hoisted(() => ({
  dockerBehavior: 'pass-through',
  dockerVersionText: '27.4.0\n',
}));

vi.mock('node:child_process', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:child_process')>();
  return {
    ...actual,
    execFileSync: ((file: string, args?: readonly string[], options?: unknown) => {
      if (file === 'docker' && childProcessMockState.dockerBehavior !== 'pass-through') {
        if (childProcessMockState.dockerBehavior === 'throw') {
          throw new Error('docker ENOENT');
        }
        if (childProcessMockState.dockerBehavior === 'empty') {
          return '   \n';
        }
        return childProcessMockState.dockerVersionText;
      }
      return actual.execFileSync(file, args as string[], options as never);
    }) as typeof actual.execFileSync,
  };
});

import {
  extractValidatedLangFlag,
  formatCliJson,
  formatInvalidChoiceError,
  formatUnknownOptionError,
  hasHelpFlag,
  matchFlagValue,
  readNextFlagValue,
  resolveCliProjectPath,
  suggestClosestToken,
} from '../src/cli/cliArgHelpers.js';
import { AUDIT_HELP_TEXT } from '../src/cli/audit-cli.js';
import {
  DOCTOR_HELP_TEXT,
  type DoctorReport,
  runDoctorCli,
} from '../src/cli/doctor.js';
import { runInstallSkillCli } from '../src/cli/install-skill.js';
import {
  UPGRADE_HELP_TEXT,
  type UpgradeReport,
  runUpgradeCli,
} from '../src/cli/upgrade.js';
import { parseCliArgs, runCli } from '../src/cli.js';
import { dispatchCliArgs } from '../src/index.js';
import { GitHubFetcher, MCP_SERVER_VERSION } from '../src/services/github-fetcher.js';
import { readVersionStampData, writeVersionStamp } from '../src/services/version-manager.js';

function writeFile(targetPath: string, content: string): void {
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  fs.writeFileSync(targetPath, content, 'utf8');
}

interface SeedNpxPackageOptions {
  homeDir: string;
  hashDir: string;
  pkgJsonContent: string | null;
  extraPkgDeps?: Record<string, string> | null;
  withBin?: boolean;
}

function seedNpxPackage(options: SeedNpxPackageOptions): string {
  const { homeDir, hashDir, pkgJsonContent, extraPkgDeps = null, withBin = false } = options;
  const hashPath = path.join(homeDir, '.npm', '_npx', hashDir);
  writeFile(
    path.join(hashPath, 'node_modules', '@sinfallas', 'mcp-qa-11x', 'package.json'),
    JSON.stringify({ name: '@sinfallas/mcp-qa-11x', version: '3.0.0' })
  );
  if (pkgJsonContent !== null) {
    writeFile(path.join(hashPath, 'package.json'), pkgJsonContent);
  }
  if (extraPkgDeps) {
    for (const depName of Object.keys(extraPkgDeps)) {
      if (depName !== '@sinfallas/mcp-qa-11x') {
        const parts = depName.split('/');
        writeFile(
          path.join(hashPath, 'node_modules', ...parts, 'package.json'),
          JSON.stringify({ name: depName, version: '1.0.0' })
        );
      }
    }
  }
  if (withBin) {
    writeFile(path.join(hashPath, 'node_modules', '.bin', 'mcp-qa-11x'), '#!/usr/bin/env node\n');
  }
  return hashPath;
}

describe('CLI Arg Helpers, Doctor & Upgrade Subcommands (QA-11X)', () => {
  let tmpRoot: string;
  let homeDir: string;
  let projDir: string;
  let prevHome: string | undefined;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-cli-doc-upg-'));
    homeDir = path.join(tmpRoot, 'home');
    projDir = path.join(tmpRoot, 'project');
    fs.mkdirSync(homeDir, { recursive: true });
    fs.mkdirSync(projDir, { recursive: true });
    prevHome = process.env.HOME;
    childProcessMockState.dockerBehavior = 'pass-through';
  });

  afterEach(() => {
    childProcessMockState.dockerBehavior = 'pass-through';
    if (prevHome === undefined) {
      delete process.env.HOME;
    } else {
      process.env.HOME = prevHome;
    }
    vi.restoreAllMocks();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  describe('cliArgHelpers', () => {
    it('detects help flags, reads flag values safely, resolves paths, and redacts JSON secrets', () => {
      expect(hasHelpFlag(['--help'])).toBe(true);
      expect(hasHelpFlag(['-h'])).toBe(true);
      expect(hasHelpFlag(['--json'])).toBe(false);

      expect(readNextFlagValue(['-p', projDir], 0, '-p')).toBe(projDir);
      expect(() => readNextFlagValue(['-p'], 0, '-p')).toThrow(/requiere un valor/);
      expect(() => readNextFlagValue(['-p', ''], 0, '-p')).toThrow(/requiere un valor/);
      expect(() => readNextFlagValue(['-p', '--json'], 0, '-p')).toThrow(/requiere un valor/);

      const expectedProj = fs.realpathSync(projDir);
      expect(resolveCliProjectPath(undefined, projDir)).toBe(expectedProj);
      expect(resolveCliProjectPath('   ', projDir)).toBe(expectedProj);
      expect(resolveCliProjectPath('.', projDir)).toBe(expectedProj);
      expect(resolveCliProjectPath(projDir, tmpRoot)).toBe(expectedProj);

      const nested = path.join(projDir, 'sub');
      fs.mkdirSync(nested, { recursive: true });
      expect(resolveCliProjectPath('sub', projDir)).toBe(fs.realpathSync(nested));
      expect(() => resolveCliProjectPath('../escape', projDir)).toThrow();

      const syntheticToken = ['sk', 'proj', 'dummyabcdefghijklmnopqrstuvwxyz1234'].join('-');
      const serialized = formatCliJson({
        ok: true,
        apiKey: syntheticToken,
        colored: '\u001b[31mFAIL\u001b[0m',
      });
      expect(serialized).toContain('[REDACTED_SECRET]');
      expect(serialized).not.toContain('abcdefghijklmnopqrstuvwxyz1234');
      expect(serialized).not.toContain('\n');
      expect(serialized).not.toContain('\u001b[');
      expect(serialized).toContain('"colored":"FAIL"');

      const shortEq = matchFlagValue(['-t=workspace', '-a=cursor', '-l=en'], 0, new Set(['-t', '-a', '-l']));
      expect(shortEq).toEqual({ flag: '-t', value: 'workspace', consumed: 0 });
      const longEq = matchFlagValue(['--target=claude'], 0, new Set(['--target']));
      expect(longEq).toEqual({ flag: '--target', value: 'claude', consumed: 0 });
      expect(matchFlagValue(['--unknown=x'], 0, new Set(['--target']))).toBeNull();
      expect(matchFlagValue(['--target'], 5, new Set(['--target']))).toBeNull();
      expect(() => matchFlagValue(['-t='], 0, new Set(['-t']))).toThrow(/requiere un valor/);

      // extractValidatedLangFlag priority: --lang > QA_OUTPUT_LANG > LC_ALL/LANG > default
      expect(extractValidatedLangFlag(['--lang', 'en', '--json'], { env: { LANG: 'es_ES.UTF-8' } })).toEqual({
        cleanArgs: ['--json'],
        explicitLang: 'en',
        resolvedLang: 'en',
      });
      expect(extractValidatedLangFlag(['--lang', 'auto'], { env: { QA_OUTPUT_LANG: 'es' } }).resolvedLang).toBe('es');
      expect(extractValidatedLangFlag([], { env: { LC_ALL: 'es_VE.UTF-8' } }).resolvedLang).toBe('es');
      expect(extractValidatedLangFlag([], { env: { LANG: 'en_US.UTF-8' }, defaultLang: 'es' }).resolvedLang).toBe('en');
      expect(extractValidatedLangFlag([], { env: { LANG: 'fr_FR.UTF-8' } }).resolvedLang).toBe('en');
      expect(extractValidatedLangFlag([], { env: {} }).resolvedLang).toBe('en');

      // suggestClosestToken (Levenshtein <= 2 + prefix fallback) & bilingual formatters
      expect(suggestClosestToken('sec', ['security', 'pyramid', 'vibe', 'calm', 'all'])).toBe('security');
      expect(suggestClosestToken('x', ['security', 'pyramid'])).toBeNull();
      expect(suggestClosestToken('doctr', ['doctor', 'upgrade', 'audit'])).toBe('doctor');
      expect(suggestClosestToken('   ', ['doctor'])).toBeNull();
      expect(suggestClosestToken('zzzzzz', ['doctor', 'audit'])).toBeNull();
      expect(suggestClosestToken('fr', ['en', 'es', 'auto'])).toBeNull();
      expect(suggestClosestToken('-z', ['-l', '-h', '-p'])).toBeNull();
      expect(suggestClosestToken('--', ['--json', '--help'])).toBeNull();
      expect(
        formatInvalidChoiceError({ label: '--mode', value: 'sec', allowed: ['security', 'vibe'], lang: 'en' })
      ).toContain("Did you mean 'security'?");
      expect(
        formatInvalidChoiceError({ label: '--mode', value: 'sec', allowed: ['security', 'vibe'], lang: 'es' })
      ).toContain("¿Quisiste decir 'security'?");
      expect(formatUnknownOptionError('doctor', '--verbos', ['--verbose', '--json'], 'en')).toContain(
        "Did you mean '--verbose'?"
      );
      expect(formatUnknownOptionError('doctor', '--verbos', ['--verbose', '--json'], 'es')).toContain(
        "¿Quisiste decir '--verbose'?"
      );
      expect(formatUnknownOptionError('doctor', '--zzzz', ['--verbose'], 'en')).not.toContain(
        'Did you mean'
      );
      expect(formatUnknownOptionError('doctor', '--zzzz', ['--verbose'], 'es')).not.toContain(
        'Quisiste decir'
      );
      expect(
        formatInvalidChoiceError({ label: '--mode', value: 'zzzz', allowed: ['security'], lang: 'en' })
      ).not.toContain('Did you mean');
      expect(
        formatInvalidChoiceError({ label: '--mode', value: 'zzzz', allowed: ['security'], lang: 'es' })
      ).not.toContain('Quisiste decir');
      expect(() => extractValidatedLangFlag(['--lang'])).toThrow(/Flag --lang requires a valid value/);
    });
  });

  describe('doctor subcommand & status alias', () => {
    it('returns DOCTOR_HELP_TEXT on --help and -h with exitCode 0', async () => {
      const resHelp = await runDoctorCli(['--help']);
      expect(resHelp.exitCode).toBe(0);
      expect(resHelp.output).toBe(DOCTOR_HELP_TEXT);

      const resShort = await runDoctorCli(['-h']);
      expect(resShort.exitCode).toBe(0);
      expect(resShort.output).toBe(DOCTOR_HELP_TEXT);
    });

    it('rejects unknown flags, missing flag values, and unexpected second positionals', async () => {
      const unknown = await runDoctorCli(['--invalid-flag'], { cwd: projDir, homeDir });
      expect(unknown.exitCode).toBe(1);
      expect(unknown.isError).toBe(true);
      expect(unknown.output).toContain('❌ [doctor]');

      const extraPos = await runDoctorCli([projDir, tmpRoot], { cwd: projDir, homeDir });
      expect(extraPos.exitCode).toBe(1);
      expect(extraPos.isError).toBe(true);

      const missingVal = await runDoctorCli(['-p'], { cwd: projDir, homeDir });
      expect(missingVal.exitCode).toBe(1);
      expect(missingVal.isError).toBe(true);
    });

    it('detects all binary_origin variants (npx-cache POSIX/Windows, local-workspace, global-bin)', async () => {
      const npxPosix = await runDoctorCli(['--offline', '--json'], {
        cwd: projDir,
        homeDir,
        entryScriptPath: '/tmp/home/.npm/_npx/h1/node_modules/@sinfallas/mcp-qa-11x/dist/index.js',
        dockerProbeFn: () => null,
      });
      expect((JSON.parse(npxPosix.output) as DoctorReport).binary_origin).toBe('npx-cache');

      const npxWin = await runDoctorCli(['--offline', '--json'], {
        cwd: projDir,
        homeDir,
        entryScriptPath: 'C:\\Users\\dev\\.npm\\_npx\\h1\\index.js',
        dockerProbeFn: () => null,
      });
      expect((JSON.parse(npxWin.output) as DoctorReport).binary_origin).toBe('npx-cache');

      const emptyEntry = await runDoctorCli(['--offline', '--json'], {
        cwd: projDir,
        homeDir,
        entryScriptPath: '',
        dockerProbeFn: () => null,
      });
      expect((JSON.parse(emptyEntry.output) as DoctorReport).binary_origin).toBe('local-workspace');

      const localExact = await runDoctorCli(['--offline', '--json'], {
        cwd: projDir,
        homeDir,
        entryScriptPath: fs.realpathSync(projDir),
        dockerProbeFn: () => null,
      });
      expect((JSON.parse(localExact.output) as DoctorReport).binary_origin).toBe('local-workspace');

      const localNested = await runDoctorCli(['--offline', '--json'], {
        cwd: projDir,
        homeDir,
        entryScriptPath: path.join(fs.realpathSync(projDir), 'dist', 'index.js'),
        dockerProbeFn: () => null,
      });
      expect((JSON.parse(localNested.output) as DoctorReport).binary_origin).toBe('local-workspace');

      const nodeModulesLocal = await runDoctorCli(['--offline', '--json'], {
        cwd: projDir,
        homeDir,
        entryScriptPath: path.join(fs.realpathSync(projDir), 'node_modules', '@sinfallas', 'mcp-qa-11x', 'dist', 'index.js'),
        dockerProbeFn: () => null,
      });
      expect((JSON.parse(nodeModulesLocal.output) as DoctorReport).binary_origin).toBe('global-bin');

      const outsideBin = await runDoctorCli(['--offline', '--json'], {
        cwd: projDir,
        homeDir,
        entryScriptPath: '/opt/npm-global/bin/mcp-qa-11x',
        dockerProbeFn: () => null,
      });
      expect((JSON.parse(outsideBin.output) as DoctorReport).binary_origin).toBe('global-bin');
    });

    it('audits multiple _npx caches, global skills, IDE configs (JSON/TOML/unreadable), Graphify & update notice', async () => {
      // Seed _npx edge cases: stray file, unrelated hash, valid version, empty version, corrupt JSON
      writeFile(path.join(homeDir, '.npm', '_npx', 'stray-file.txt'), 'ignore');
      writeFile(
        path.join(homeDir, '.npm', '_npx', 'other-only', 'node_modules', 'other', 'package.json'),
        '{"version":"1.0.0"}'
      );
      seedNpxPackage({
        homeDir,
        hashDir: 'hash-a',
        pkgJsonContent: JSON.stringify({ dependencies: { '@sinfallas/mcp-qa-11x': '^3.0.0' } }),
      });
      writeFile(
        path.join(homeDir, '.npm', '_npx', 'hash-b', 'node_modules', '@sinfallas', 'mcp-qa-11x', 'package.json'),
        '{"version":""}'
      );
      writeFile(
        path.join(homeDir, '.npm', '_npx', 'hash-c', 'node_modules', '@sinfallas', 'mcp-qa-11x', 'package.json'),
        '{corrupt'
      );

      // Seed global skills (stamped & unstamped)
      const geminiSkills = path.join(homeDir, '.gemini', 'config', 'skills');
      writeFile(path.join(geminiSkills, 'qa-11x-architect', 'SKILL.md'), '# skill');
      writeVersionStamp(geminiSkills, '3.0.0', '3.0.0');
      const claudeSkills = path.join(homeDir, '.claude', 'skills');
      writeFile(path.join(claudeSkills, 'qa-11x-architect', 'SKILL.md'), '# skill');

      // Seed IDE MCP configs (including fallback antigravity + hermes config.yaml + claude-desktop)
      writeFile(path.join(homeDir, '.gemini', 'config', 'mcp_config.json'), '{"mcpServers":{"qa-11x":{}}}');
      writeFile(path.join(homeDir, '.codex', 'config.toml'), '[mcp_servers.qa-11x]\ncommand="npx"\n');
      writeFile(path.join(homeDir, '.cursor', 'mcp.json'), '{"mcpServers":{"other":{}}}');
      writeFile(path.join(homeDir, '.hermes', 'config.yaml'), 'mcp:\n  qa-11x:\n    command: npx\n');
      writeFile(path.join(homeDir, '.config', 'Claude', 'claude_desktop_config.json'), '{"mcpServers":{"qa-11x":{}}}');
      // Directory at .claude.json triggers readFileSync catch path safely across all UIDs
      fs.mkdirSync(path.join(homeDir, '.claude.json'), { recursive: true });

      // Seed project files (pyproject + graphify)
      writeFile(path.join(projDir, 'pyproject.toml'), '[project]\nname = "sample"\n');
      writeFile(path.join(projDir, 'graphify-out', 'graph.json'), '{"nodes":[],"links":[]}');

      const mockFetch = vi.fn<typeof fetch>().mockResolvedValue(
        new Response(JSON.stringify({ version: '99.0.0' }), { status: 200 })
      );

      const jsonRes = await runDoctorCli([`-p=${projDir}`, '--json'], {
        cwd: tmpRoot,
        homeDir,
        platform: 'linux',
        fetchFn: mockFetch,
        dockerProbeFn: () => '27.3.1',
        execPath: '/usr/local/bin/node',
        entryScriptPath: path.join(projDir, 'dist', 'index.js'),
      });
      expect(jsonRes.exitCode).toBe(0);
      const parsed = JSON.parse(jsonRes.output) as DoctorReport;
      expect(parsed.mcp_version).toBe(MCP_SERVER_VERSION);
      expect(parsed.npx_cache.multiple_npx_caches).toBe(true);
      expect(parsed.npx_cache.entries).toHaveLength(3);
      expect(parsed.npx_cache.entries.some((e) => e.version === 'unknown')).toBe(true);
      expect(parsed.global_skills).toHaveLength(2);
      expect(parsed.ide_mcp_configs.find((c) => c.client === 'antigravity')?.has_qa_11x).toBe(true);
      expect(parsed.ide_mcp_configs.find((c) => c.client === 'hermes')?.has_qa_11x).toBe(true);
      expect(parsed.ide_mcp_configs.find((c) => c.client === 'claude-desktop')?.has_qa_11x).toBe(true);
      expect(parsed.ide_mcp_configs.find((c) => c.client === 'codex')?.has_qa_11x).toBe(true);

      // Canonical antigravity (.gemini/antigravity/mcp_config.json) + darwin claude-desktop + hermes mcp.json
      const darwinHome = path.join(tmpRoot, 'home-darwin');
      writeFile(path.join(darwinHome, '.gemini', 'antigravity', 'mcp_config.json'), '{"mcpServers":{"qa-11x":{}}}');
      writeFile(path.join(darwinHome, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'), '{"mcpServers":{"qa-11x":{}}}');
      writeFile(path.join(darwinHome, '.hermes', 'mcp.json'), '{"mcpServers":{"qa-11x":{}}}');
      const darwinDoc = JSON.parse(
        (await runDoctorCli([projDir, '--offline', '--json'], { cwd: projDir, homeDir: darwinHome, platform: 'darwin', dockerProbeFn: () => null })).output
      ) as DoctorReport;
      expect(darwinDoc.ide_mcp_configs.find((c) => c.client === 'antigravity')?.path).toContain('.gemini/antigravity/mcp_config.json');
      expect(darwinDoc.ide_mcp_configs.find((c) => c.client === 'claude-desktop')?.has_qa_11x).toBe(true);
      expect(darwinDoc.ide_mcp_configs.find((c) => c.client === 'hermes')?.path).toContain('.hermes/mcp.json');
      expect(parsed.ide_mcp_configs.find((c) => c.client === 'cursor')).toMatchObject({
        exists: true,
        has_qa_11x: false,
      });
      expect(parsed.ide_mcp_configs.find((c) => c.client === 'claude-code')).toMatchObject({
        exists: true,
        has_qa_11x: false,
      });
      expect(parsed.ide_mcp_configs.find((c) => c.client === 'windsurf')?.exists).toBe(false);
      expect(parsed.docker_version).toBe('27.3.1');
      expect(parsed.graphify_graph_present).toBe(true);

      const textRes = await runDoctorCli([projDir], {
        cwd: tmpRoot,
        homeDir,
        fetchFn: mockFetch,
        dockerProbeFn: () => '27.3.1',
      });
      expect(textRes.exitCode).toBe(0);
      expect(textRes.output).toContain('múltiples cachés detectados');
      expect(textRes.output).toContain('sin estampa');
      expect(textRes.output).toContain('qa-11x activo');
      expect(textRes.output).toContain('sin qa-11x');
      expect(textRes.output).toContain('IDEs no detectados; usa --verbose');
      expect(textRes.output).toContain('Graphify AST: presente');
      expect(textRes.output).toContain('Actualización:');
      expect(textRes.output).toContain('Siguientes pasos:');
      expect(textRes.output).toContain('upgrade --cache-only');

      const verboseRes = await runDoctorCli([projDir, '--verbose'], {
        cwd: tmpRoot,
        homeDir,
        fetchFn: mockFetch,
        dockerProbeFn: () => '27.3.1',
      });
      expect(verboseRes.exitCode).toBe(0);
      expect(verboseRes.output).toContain('no encontrado');
      expect(verboseRes.output).not.toContain('usa --verbose');

      const enDoctorRes = await runDoctorCli([projDir, '--lang', 'en'], {
        cwd: tmpRoot,
        homeDir,
        fetchFn: mockFetch,
        dockerProbeFn: () => '27.3.1',
      });
      expect(enDoctorRes.exitCode).toBe(0);
      expect(enDoctorRes.output).toContain('Project:');
      expect(enDoctorRes.output).toContain('omitted');
      expect(enDoctorRes.output).toContain('Next steps:');
      expect(enDoctorRes.output).toContain('Update:');

      const typoDoctor = await runDoctorCli(['--verbos', '--lang', 'en'], { cwd: projDir, homeDir });
      expect(typoDoctor.exitCode).toBe(1);
      expect(typoDoctor.output).toContain("Did you mean '--verbose'?");

      const extraPosEn = await runDoctorCli([projDir, tmpRoot, '--lang', 'en'], { cwd: projDir, homeDir });
      expect(extraPosEn.exitCode).toBe(1);
      expect(extraPosEn.output).toContain('Unexpected positional argument');

      // EN global $HOME mode with Docker stopped covers EN home project line, EN Docker blocker next step & EN default tier
      const enHomeDockerDown = await runDoctorCli(['--offline', '--lang', 'en'], {
        cwd: homeDir,
        homeDir,
        dockerProbeFn: () => null,
      });
      expect(enHomeDockerDown.exitCode).toBe(1);
      expect(enHomeDockerDown.output).toContain('global $HOME mode; stacks: none');
      expect(enHomeDockerDown.output).toContain('A running Docker Engine is mandatory');
      expect(enHomeDockerDown.output).toContain('Start or install Docker Engine');

      // EN confirmed tier + no multi-cache covers confirmed label and clean multiCache branch
      const cleanEnHome = path.join(tmpRoot, 'clean-en-home');
      const cleanEnProj = path.join(tmpRoot, 'clean-en-proj');
      writeFile(path.join(cleanEnHome, '.claude', 'skills', 'qa-11x-architect', 'SKILL.md'), '# s');
      writeVersionStamp(path.join(cleanEnHome, '.claude', 'skills'), MCP_SERVER_VERSION);
      writeFile(path.join(cleanEnHome, '.cursor', 'mcp.json'), '{"mcpServers":{"qa-11x":{}}}');
      writeFile(
        path.join(cleanEnProj, '.qa-11x.json'),
        JSON.stringify({ schemaVersion: 3, tier: 'standard', tierConfirmedByUser: true, lang: 'en', stacks: [], governanceDocs: {}, ruleZeroEphemeralDocker: true })
      );
      const cleanEnDoc = await runDoctorCli([cleanEnProj, '--offline', '--lang', 'en'], {
        cwd: cleanEnProj,
        homeDir: cleanEnHome,
        dockerProbeFn: () => '27.5.1',
      });
      expect(cleanEnDoc.exitCode).toBe(0);
      expect(cleanEnDoc.output).toContain('Active tier: standard (confirmed)');
    });

    it('exercises defaultDockerProbe (success, empty output, and thrown ENOENT) and empty stacks text', async () => {
      childProcessMockState.dockerBehavior = 'version';
      childProcessMockState.dockerVersionText = '27.5.1\n';
      const okProbe = await runDoctorCli([projDir, '--offline', '--json'], { cwd: projDir, homeDir });
      expect((JSON.parse(okProbe.output) as DoctorReport).docker_version).toBe('27.5.1');

      childProcessMockState.dockerBehavior = 'empty';
      const emptyProbe = await runDoctorCli([projDir, '--offline', '--json'], { cwd: projDir, homeDir });
      expect(emptyProbe.exitCode).toBe(1);
      expect((JSON.parse(emptyProbe.output) as DoctorReport).docker_version).toBeNull();
      expect((JSON.parse(emptyProbe.output) as DoctorReport).docker_daemon_ok).toBe(false);

      childProcessMockState.dockerBehavior = 'throw';
      const throwProbe = await runDoctorCli([projDir, '--offline'], { cwd: projDir, homeDir });
      expect(throwProbe.exitCode).toBe(1);
      expect(throwProbe.output).toContain('stacks: ninguno');
      expect(throwProbe.output).toContain('NO DETECTADO (BLOQUEANTE)');
      expect(throwProbe.output).toContain('[RULE-ZERO]');
      expect(throwProbe.output).toContain('Graphify AST: ausente');
    });

    it('dispatches doctor, status alias, --version --verbose, and -v --json via cli.ts & index.ts', async () => {
      expect(parseCliArgs(['doctor', '--json'])).toMatchObject({
        command: 'doctor',
        rawForwardArgs: ['--json'],
      });

      const logs: string[] = [];
      const errs: string[] = [];
      const docRun = await runCli(['doctor', projDir, '--offline', '--json'], {
        cwd: projDir,
        homeDir,
        dockerProbeFn: () => '27.5.1',
        log: (m) => logs.push(m),
        errorLog: (m) => errs.push(m),
      });
      expect(docRun.exitCode).toBe(0);
      expect(docRun.command).toBe('doctor');
      expect(JSON.parse(logs[0] ?? '{}')).toMatchObject({
        mcp_version: MCP_SERVER_VERSION,
        docker_daemon_ok: true,
      });

      const blockedDocRun = await runCli(['doctor', projDir, '--offline', '--json'], {
        cwd: projDir,
        homeDir,
        dockerProbeFn: () => null,
        log: (m) => logs.push(m),
        errorLog: (m) => errs.push(m),
      });
      expect(blockedDocRun.exitCode).toBe(1);

      const statusRun = await runCli(['status', projDir, '--offline'], {
        cwd: projDir,
        homeDir,
        dockerProbeFn: () => '27.5.1',
        log: (m) => logs.push(m),
        errorLog: (m) => errs.push(m),
      });
      expect(statusRun.exitCode).toBe(0);
      expect(statusRun.command).toBe('doctor');

      const errRun = await runCli(['doctor', '--unknown-option'], {
        cwd: projDir,
        homeDir,
        log: (m) => logs.push(m),
        errorLog: (m) => errs.push(m),
      });
      expect(errRun.exitCode).toBe(1);
      expect(errRun.errorMessage).toContain('❌ [doctor]');
      expect(errs).toHaveLength(1);

      const prevHome = process.env.HOME;
      childProcessMockState.dockerBehavior = 'throw';
      const consoleLogSpy = vi.spyOn(console, 'log').mockImplementation(() => undefined);
      const consoleErrSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
      try {
        process.env.HOME = homeDir;
        const fetcher = new GitHubFetcher({ cacheDir: path.join(tmpRoot, 'bp-cache') });
        expect(await dispatchCliArgs(['--version', '--verbose'], fetcher)).toBe(0);
        expect(await dispatchCliArgs(['-v', '--json'], fetcher)).toBe(0);
        expect(await dispatchCliArgs(['--json', '--version'], fetcher)).toBe(0);
        expect(await dispatchCliArgs(['version'], fetcher)).toBe(0);
        expect(await dispatchCliArgs(['--version', '--bogus'], fetcher)).toBe(1);
        expect(await dispatchCliArgs(['help', 'audit'], fetcher)).toBe(0);
        expect(consoleLogSpy).toHaveBeenCalledTimes(5);
        expect(consoleLogSpy).toHaveBeenNthCalledWith(4, MCP_SERVER_VERSION);
        expect(consoleLogSpy).toHaveBeenNthCalledWith(5, AUDIT_HELP_TEXT);
        expect(consoleErrSpy).toHaveBeenCalledTimes(1);
        const jsonLogged = String(consoleLogSpy.mock.calls[2]?.[0] ?? '{}');
        expect((JSON.parse(jsonLogged) as DoctorReport).mcp_version).toBe(MCP_SERVER_VERSION);
      } finally {
        childProcessMockState.dockerBehavior = 'pass-through';
        consoleLogSpy.mockRestore();
        consoleErrSpy.mockRestore();
        if (prevHome === undefined) delete process.env.HOME;
        else process.env.HOME = prevHome;
      }

      const helpDocLogs: string[] = [];
      const helpDocErrs: string[] = [];
      const helpDocRes = await runCli(['help', 'doctor'], {
        log: (m) => helpDocLogs.push(m),
        errorLog: (m) => helpDocErrs.push(m),
      });
      expect(helpDocRes.exitCode).toBe(0);
      expect(helpDocLogs[0]).toBe(DOCTOR_HELP_TEXT);
      const helpBadRes = await runCli(['help', 'nonexistent-cmd'], {
        log: (m) => helpDocLogs.push(m),
        errorLog: (m) => helpDocErrs.push(m),
      });
      expect(helpBadRes.exitCode).toBe(1);
      expect(helpDocErrs[0]).toContain('Unknown CLI subcommand');

      const helpExtraRes = await runCli(['help', 'doctor', 'extra'], {
        log: (m) => helpDocLogs.push(m),
        errorLog: (m) => helpDocErrs.push(m),
      });
      expect(helpExtraRes.exitCode).toBe(1);
      expect(helpExtraRes.errorMessage).toContain("Unexpected argument 'extra' for 'help'");
    });

    it('supports global $HOME mode for doctor and --version --verbose while blocking explicit -p/--dir ~', async () => {
      const homeTextRes = await runDoctorCli(['--offline'], {
        cwd: homeDir,
        homeDir,
        dockerProbeFn: () => '27.5.1',
      });
      expect(homeTextRes.exitCode).toBe(0);
      expect(homeTextRes.output).toContain('modo global $HOME; stacks: ninguno');

      const homeJsonRes = await runDoctorCli(['--offline', '--json'], {
        cwd: homeDir,
        homeDir,
        dockerProbeFn: () => null,
      });
      expect(homeJsonRes.exitCode).toBe(1);
      const parsedHome = JSON.parse(homeJsonRes.output) as DoctorReport;
      expect(parsedHome.docker_daemon_ok).toBe(false);
      expect(parsedHome.project_path).toBe(fs.realpathSync(homeDir));
      expect(parsedHome.graphify_graph_present).toBe(false);
      expect(parsedHome.project_inspection.detected_stacks).toEqual([]);
      expect(parsedHome.project_inspection.missing_11x_files).toEqual([]);
      expect(parsedHome.project_inspection.update_available).toBeDefined();

      // --version --verbose invoked from $HOME delegates cleanly into verbose global $HOME mode
      const versionLogs: string[] = [];
      const versionErrs: string[] = [];
      const versionHomeRes = await runCli(['--version', '--verbose'], {
        cwd: homeDir,
        homeDir,
        dockerProbeFn: () => null,
        log: (m) => versionLogs.push(m),
        errorLog: (m) => versionErrs.push(m),
      });
      expect(versionHomeRes.exitCode).toBe(0);
      expect(versionLogs[0]).toContain('modo global $HOME; stacks: ninguno');
      expect(versionLogs[0]).toContain('no encontrado');
      expect(versionLogs[0]).not.toContain('usa --verbose');
      expect(versionErrs).toEqual([]);

      // --version --verbose --lang en forwards both --verbose and --lang to doctor
      const versionEnLogs: string[] = [];
      const versionEnRes = await runCli(['--version', '--verbose', '--lang', 'en'], {
        cwd: homeDir,
        homeDir,
        dockerProbeFn: () => '27.4.0',
        log: (m) => versionEnLogs.push(m),
        errorLog: () => undefined,
      });
      expect(versionEnRes.exitCode).toBe(0);
      expect(versionEnLogs[0]).toContain('global $HOME mode; stacks: none');
      expect(versionEnLogs[0]).toContain('not found');
      expect(versionEnLogs[0]).not.toContain('use --verbose');

      // --version --json --lang es forwards both --json and --lang to doctor
      const versionJsonLogs: string[] = [];
      const versionJsonRes = await runCli(['--version', '--json', '--lang', 'es'], {
        cwd: homeDir,
        homeDir,
        dockerProbeFn: () => '27.4.0',
        log: (m) => versionJsonLogs.push(m),
        errorLog: () => undefined,
      });
      expect(versionJsonRes.exitCode).toBe(0);
      expect((JSON.parse(versionJsonLogs[0] ?? '{}') as DoctorReport).mcp_version).toBe(MCP_SERVER_VERSION);

      // Explicit -p ~ or --dir ~ remains fail-closed under SEC-PATH-01
      const origHome = process.env.HOME;
      try {
        process.env.HOME = homeDir;

        const explicitShort = await runDoctorCli(['--offline', '-p', homeDir], {
          cwd: projDir,
          homeDir,
        });
        expect(explicitShort.exitCode).toBe(1);
        expect(explicitShort.isError).toBe(true);
        expect(explicitShort.output).toContain('SEC-PATH-01');

        const explicitDir = await runDoctorCli(['--offline', '--dir', homeDir], {
          cwd: projDir,
          homeDir,
        });
        expect(explicitDir.exitCode).toBe(1);
        expect(explicitDir.isError).toBe(true);
        expect(explicitDir.output).toContain('SEC-PATH-01');

        const cliExplicitErrs: string[] = [];
        const cliExplicitRes = await runCli(['doctor', '--dir', homeDir, '--offline'], {
          cwd: projDir,
          homeDir,
          log: () => undefined,
          errorLog: (m) => cliExplicitErrs.push(m),
        });
        expect(cliExplicitRes.exitCode).toBe(1);
        expect(cliExplicitErrs[0]).toContain('SEC-PATH-01');
      } finally {
        if (origHome === undefined) delete process.env.HOME;
        else process.env.HOME = origHome;
      }
    });
  });

  describe('upgrade subcommand & cache-clean alias', () => {
    it('returns UPGRADE_HELP_TEXT on --help and -h, and fails cleanly on invalid arguments', async () => {
      expect((await runUpgradeCli(['--help'])).output).toBe(UPGRADE_HELP_TEXT);
      expect((await runUpgradeCli(['-h'])).exitCode).toBe(0);

      const bad = await runUpgradeCli(['--bogus'], { homeDir });
      expect(bad.exitCode).toBe(1);
      expect(bad.isError).toBe(true);
      expect(bad.output).toContain('❌ [upgrade]');
    });

    it('surgically removes exclusive and shared @sinfallas/mcp-qa-11x caches while preserving neighbor packages', async () => {
      writeFile(path.join(homeDir, '.npm', '_npx', 'stray.txt'), 'keep');
      const unrelatedHash = path.join(homeDir, '.npm', '_npx', 'unrelated');
      writeFile(path.join(unrelatedHash, 'node_modules', '@playwright', 'mcp', 'package.json'), '{}');

      const exclusiveHash = seedNpxPackage({
        homeDir,
        hashDir: 'exclusive',
        pkgJsonContent: JSON.stringify({ dependencies: { '@sinfallas/mcp-qa-11x': '^3.0.0' } }),
      });
      const sharedHash = seedNpxPackage({
        homeDir,
        hashDir: 'shared',
        pkgJsonContent: JSON.stringify({
          dependencies: { '@sinfallas/mcp-qa-11x': '^3.0.0', '@playwright/mcp': '^0.0.1' },
        }),
        extraPkgDeps: { '@playwright/mcp': '^0.0.1' },
        withBin: true,
      });
      const corruptPkgHash = seedNpxPackage({
        homeDir,
        hashDir: 'corrupt-pkg',
        pkgJsonContent: '{invalid-json',
      });
      const noPkgHash = seedNpxPackage({
        homeDir,
        hashDir: 'no-pkg',
        pkgJsonContent: null,
      });
      const nullDepsHash = seedNpxPackage({
        homeDir,
        hashDir: 'null-deps',
        pkgJsonContent: JSON.stringify({ dependencies: null }),
      });
      const devDepsHash = seedNpxPackage({
        homeDir,
        hashDir: 'dev-deps',
        pkgJsonContent: JSON.stringify({
          dependencies: { '@sinfallas/mcp-qa-11x': '^3.0.0' },
          devDependencies: { eslint: '^9.0.0' },
        }),
      });
      const optDepsHash = seedNpxPackage({
        homeDir,
        hashDir: 'opt-deps',
        pkgJsonContent: JSON.stringify({
          dependencies: { '@sinfallas/mcp-qa-11x': '^3.0.0' },
          optionalDependencies: { fsevents: '^2.0.0' },
        }),
      });
      const bpCacheDir = path.join(homeDir, '.cache', 'qa-11x-blueprints');
      writeFile(path.join(bpCacheDir, 'manifest.json'), '{}');

      // Dry-run leaves everything intact
      const dryJson = await runUpgradeCli(['--dry-run', '--json'], { homeDir });
      expect(dryJson.exitCode).toBe(0);
      const dryReport = JSON.parse(dryJson.output) as UpgradeReport;
      expect(dryReport.dry_run).toBe(true);
      expect(dryReport.removed_paths).toEqual([]);
      expect(dryReport.skills_synced).toBe(false);
      expect(dryReport.targeted_paths.length).toBeGreaterThanOrEqual(6);
      expect(fs.existsSync(exclusiveHash)).toBe(true);

      const dryText = await runUpgradeCli(['--dry-run'], { homeDir });
      expect(dryText.output).toContain('DRY-RUN');
      expect(dryText.output).toContain('objetivo:');

      // Apply surgical removal with --cache-only
      const applied = await runUpgradeCli(['--cache-only', '--json'], { homeDir });
      expect(applied.exitCode).toBe(0);
      const appliedReport = JSON.parse(applied.output) as UpgradeReport;
      expect(appliedReport.cache_only).toBe(true);
      expect(appliedReport.skills_synced).toBe(false);
      expect(appliedReport.removed_paths).toEqual(appliedReport.targeted_paths);

      // Exclusive hash & blueprints cache removed completely
      expect(fs.existsSync(exclusiveHash)).toBe(false);
      expect(fs.existsSync(bpCacheDir)).toBe(false);
      // Shared hash preserved with @playwright/mcp, while mcp-qa-11x & .bin removed
      expect(fs.existsSync(sharedHash)).toBe(true);
      expect(fs.existsSync(path.join(sharedHash, 'node_modules', '@playwright', 'mcp', 'package.json'))).toBe(true);
      expect(fs.existsSync(path.join(sharedHash, 'node_modules', '@sinfallas', 'mcp-qa-11x'))).toBe(false);
      expect(fs.existsSync(path.join(sharedHash, 'node_modules', '.bin', 'mcp-qa-11x'))).toBe(false);
      // Unrelated hash & fallback hashes preserved without mcp-qa-11x
      expect(fs.existsSync(path.join(unrelatedHash, 'node_modules', '@playwright', 'mcp', 'package.json'))).toBe(true);
      expect(fs.existsSync(corruptPkgHash)).toBe(true);
      expect(fs.existsSync(path.join(corruptPkgHash, 'node_modules', '@sinfallas', 'mcp-qa-11x'))).toBe(false);
      expect(fs.existsSync(noPkgHash)).toBe(true);
      expect(fs.existsSync(nullDepsHash)).toBe(true);
      expect(fs.existsSync(devDepsHash)).toBe(true);
      expect(fs.existsSync(optDepsHash)).toBe(true);
    });

    it('executes installSkillRunner without --reconcile by default, honors explicit --reconcile, silences logs in --json mode, and handles errors', async () => {
      const installSpy = vi.fn().mockResolvedValue(undefined);
      const fetcher = new GitHubFetcher({ cacheDir: path.join(tmpRoot, 'bp-cache') });

      expect(UPGRADE_HELP_TEXT).toContain('--reconcile');

      const fullRes = await runUpgradeCli(['-t=claude'], {
        homeDir,
        fetcher,
        installSkillRunner: installSpy,
      });
      expect(fullRes.exitCode).toBe(0);
      expect(installSpy).toHaveBeenCalledWith(
        ['--target', 'claude'],
        fetcher,
        expect.objectContaining({ homeDir })
      );
      expect(fullRes.output).toContain('APLICADO');
      expect(fullRes.output).toContain('skills_synced=true');

      const reconcileRes = await runUpgradeCli(['-t', 'claude', '--reconcile'], {
        homeDir,
        fetcher,
        installSkillRunner: installSpy,
      });
      expect(reconcileRes.exitCode).toBe(0);
      expect(installSpy).toHaveBeenLastCalledWith(
        ['--target', 'claude', '--reconcile'],
        fetcher,
        expect.objectContaining({ homeDir })
      );

      // Real runInstallSkillCli with --json keeps stdout pure JSON (human logs suppressed)
      const localBp = path.join(tmpRoot, 'local-bp');
      const skillText = '# Architect Skill\n';
      const { createHash } = await import('node:crypto');
      const skillSha = createHash('sha256').update(skillText, 'utf8').digest('hex');
      writeFile(path.join(localBp, '.agents', 'skills', 'qa-11x-architect', 'SKILL.md'), skillText);
      writeFile(
        path.join(localBp, 'manifest.json'),
        JSON.stringify({
          schema_version: '1.0.0',
          blueprint_version: MCP_SERVER_VERSION,
          generated_at_utc: '2026-11-17T00:00:00Z',
          repository: 'tecno-consultores/qa-11x',
          default_branch: 'main',
          raw_base_url: 'https://example.invalid',
          stacks: {},
          common_files: [],
          agent_governance_files: [
            {
              path: '.agents/skills/qa-11x-architect/SKILL.md',
              target_name: '.agents/skills/qa-11x-architect/SKILL.md',
              merge_strategy: 'overwrite',
              sha256: skillSha,
              size_bytes: Buffer.byteLength(skillText, 'utf8'),
            },
          ],
        })
      );
      const localFetcher = new GitHubFetcher({
        cacheDir: path.join(tmpRoot, 'bp-cache-real'),
        localOverridePath: localBp,
      });
      process.env.HOME = homeDir;
      const realStdoutLogs: string[] = [];
      const origConsoleLog = console.log;
      console.log = (msg?: unknown) =>
        realStdoutLogs.push(typeof msg === 'string' ? msg : JSON.stringify(msg ?? ''));
      try {
        const cliJsonUpg = await runCli(['upgrade', '--target=claude', '--json'], {
          homeDir,
          fetcher: localFetcher,
          log: (m) => console.log(m),
        });
        expect(cliJsonUpg.exitCode).toBe(0);
      } finally {
        console.log = origConsoleLog;
      }
      expect(realStdoutLogs).toHaveLength(1);
      const parsedUpgradeStdout = JSON.parse(realStdoutLogs[0] ?? '{}') as UpgradeReport;
      expect(parsedUpgradeStdout.skills_synced).toBe(true);
      expect(fs.existsSync(path.join(homeDir, '.claude', 'skills', 'qa-11x-architect', 'SKILL.md'))).toBe(true);

      const offlineRes = await runUpgradeCli(['--target', 'all', '--offline', '--json'], {
        homeDir,
        installSkillRunner: installSpy,
      });
      expect(offlineRes.exitCode).toBe(0);
      expect((JSON.parse(offlineRes.output) as UpgradeReport).skills_synced).toBe(false);

      const failingSpy = vi.fn().mockRejectedValue('string-failure');
      const errRes = await runUpgradeCli([], { homeDir, installSkillRunner: failingSpy });
      expect(errRes.exitCode).toBe(1);
      expect(errRes.isError).toBe(true);
      expect(errRes.output).toContain('string-failure');
    });

    it('routes upgrade and cache-clean alias through cli.ts lazy loader', async () => {
      const logs: string[] = [];
      const upg = await runCli(['upgrade', '--dry-run', '--json'], {
        homeDir,
        log: (m) => logs.push(m),
      });
      expect(upg.exitCode).toBe(0);
      expect(upg.command).toBe('upgrade');
      expect((JSON.parse(logs[0] ?? '{}') as UpgradeReport).cache_only).toBe(false);

      const clean = await runCli(['cache-clean', '--dry-run', '--json'], {
        homeDir,
        log: (m) => logs.push(m),
      });
      expect(clean.exitCode).toBe(0);
      expect(clean.command).toBe('upgrade');
      expect((JSON.parse(logs[1] ?? '{}') as UpgradeReport).cache_only).toBe(true);

      const errLogs: string[] = [];
      const nonErrCatch = await runCli(['install-skill'], {
        homeDir,
        cwd: tmpRoot,
        installSkillRunner: vi.fn().mockRejectedValue('raw-string-error'),
        errorLog: (m) => errLogs.push(m),
      });
      expect(nonErrCatch.exitCode).toBe(1);
      expect(nonErrCatch.errorMessage).toBe('raw-string-error');
      expect(errLogs[0]).toContain('raw-string-error');
    });

    it('inspects 4 $HOME connectors, AGENTS.md budget, secret-safe IDE pinning, Antigravity split, and stamp drift in doctor', async () => {
      const secretToken = 'mock-secret-env-token-never-print'; // qa-secret-fixture-ok
      const diagHome = path.join(tmpRoot, 'diag-home');
      const diagProj = path.join(tmpRoot, 'diag-proj');
      fs.mkdirSync(path.join(diagHome, '.gemini', 'antigravity', 'skills', 'qa-11x-architect'), {
        recursive: true,
      });
      fs.mkdirSync(path.join(diagHome, '.gemini', 'config'), { recursive: true });
      fs.mkdirSync(path.join(diagHome, '.claude'), { recursive: true });
      fs.mkdirSync(path.join(diagProj, '.agents'), { recursive: true });

      fs.writeFileSync(
        path.join(diagHome, '.gemini', 'GEMINI.md'),
        `<!-- QA_11X_MCP_CONNECTOR_START -->\n${'x'.repeat(1600)}\n<!-- QA_11X_MCP_CONNECTOR_END -->\n`,
        'utf-8'
      );
      fs.writeFileSync(
        path.join(diagHome, '.gemini', 'antigravity', 'skills', 'qa-11x-architect', 'SKILL.md'),
        '# A\n',
        'utf-8'
      );
      fs.writeFileSync(
        path.join(diagHome, '.gemini', 'antigravity', 'mcp_config.json'),
        JSON.stringify({ mcpServers: { 'qa-11x': { command: 'npx', args: ['-y', '@sinfallas/mcp-qa-11x@latest'], env: { TOKEN: secretToken } } } }),
        'utf-8'
      );
      fs.writeFileSync(
        path.join(diagHome, '.gemini', 'config', 'mcp_config.json'),
        '{"mcpServers":{}}',
        'utf-8'
      );
      fs.writeFileSync(
        path.join(diagHome, '.claude.json'),
        JSON.stringify({
          mcpServers: {
            'other-mcp': { command: 'npx', args: [] },
            'qa-11x-null': null,
            'qa-11x-pinned': {
              command: 'npx',
              args: ['-y', `@sinfallas/mcp-qa-11x@${MCP_SERVER_VERSION}`],
            },
          },
        }),
        'utf-8'
      );
      fs.mkdirSync(path.join(diagHome, '.cursor'), { recursive: true });
      fs.writeFileSync(
        path.join(diagHome, '.cursor', 'mcp.json'),
        '{ "mcpServers": { "qa-11x": invalid_json }',
        'utf-8'
      );
      fs.writeFileSync(
        path.join(diagProj, '.agents', '.qa-11x-version'),
        JSON.stringify({ blueprint_version: '3.2.1', mcp_version: '3.1.0' }),
        'utf-8'
      );
      fs.writeFileSync(
        path.join(diagProj, 'AGENTS.md'),
        '<!-- QA_11X_MCP_CONNECTOR_START -->\n# Proj\n<!-- QA_11X_MCP_CONNECTOR_END -->\n',
        'utf-8'
      );

      const jsonDiag = await runDoctorCli([diagProj, '--offline', '--json'], {
        cwd: diagProj,
        homeDir: diagHome,
        platform: 'linux',
        dockerProbeFn: () => null,
      });
      const textDiag = await runDoctorCli([diagProj, '--offline'], {
        cwd: diagProj,
        homeDir: diagHome,
        platform: 'linux',
        dockerProbeFn: () => null,
      });

      expect(jsonDiag.output).not.toContain(secretToken);
      expect(textDiag.output).not.toContain(secretToken);
      const parsed = JSON.parse(jsonDiag.output) as DoctorReport;
      expect(parsed.global_connectors).toHaveLength(6);
      expect(parsed.global_connectors.some((c) => c.agent === 'opencode')).toBe(true);
      expect(parsed.global_connectors.some((c) => c.agent === 'zed')).toBe(true);
      expect(parsed.global_connectors.find((c) => c.agent === 'antigravity')?.exceeds_budget).toBe(true);
      expect(parsed.project_connector?.exists).toBe(true);
      expect(parsed.ide_config_warnings.some((w) => w.includes('antigravity/ y config/'))).toBe(true);
      expect(parsed.ide_config_warnings.some((w) => w.includes('@latest'))).toBe(true);
      expect(parsed.stamp_drift_warnings.some((w) => w.includes('blueprint=3.2.1 != mcp=3.1.0'))).toBe(
        true
      );
      expect(textDiag.output).toContain('Conectores globales $HOME:');
      expect(textDiag.output).toContain('⚠️>1536B');

      // English mode localizes all IDE config & stamp drift warnings without Spanglish
      const openCodePath = path.join(diagHome, '.config', 'opencode', 'opencode.json');
      fs.mkdirSync(path.dirname(openCodePath), { recursive: true });
      fs.writeFileSync(
        openCodePath,
        JSON.stringify({ mcp: { servers: { 'qa-11x': { command: ['npx', '-y', '@sinfallas/mcp-qa-11x@3.12.0'] } } } }),
        'utf-8'
      );
      const enDiag = await runDoctorCli([diagProj, '--offline', '--lang', 'en'], {
        cwd: diagProj,
        homeDir: diagHome,
        platform: 'linux',
        dockerProbeFn: () => null,
      });
      expect(enDiag.output).toContain('Detected two mcp_config.json files under ~/.gemini/');
      expect(enDiag.output).toContain('without a pinned version');
      expect(enDiag.output).toContain('legacy schema');
      expect(enDiag.output).toContain('Drift in');

      const missingProjEn = await runDoctorCli(['--project-path', '--lang', 'en'], {
        cwd: diagProj,
        homeDir: diagHome,
      });
      expect(missingProjEn.exitCode).toBe(1);
      expect(missingProjEn.output).toContain('Flag --project-path requires a valid value.');

      const badStampDir = path.join(tmpRoot, 'bad-stamp');
      fs.mkdirSync(badStampDir, { recursive: true });
      fs.writeFileSync(path.join(badStampDir, '.qa-11x-version'), '{corrupt json', 'utf-8');
      expect(readVersionStampData(badStampDir)).toBeNull();
    });

    it('forwards --include-scripts, --init-agents, and --project-path in upgrade, honors --lang en, and suggests closest subcommand/flag in cli.ts', async () => {
      const installSpy = vi.fn().mockResolvedValue(undefined);
      const fetcher = new GitHubFetcher({ cacheDir: path.join(tmpRoot, 'bp-upg-flags') });
      expect(UPGRADE_HELP_TEXT).toContain('--include-scripts');
      expect(UPGRADE_HELP_TEXT).toContain('--init-agents');
      expect(UPGRADE_HELP_TEXT).toContain('--project-path');

      const projUpgrade = await runUpgradeCli(
        ['--include-scripts', '--init-agents', '--reconcile', '-p', projDir, '--lang', 'en', '--json'],
        { homeDir, cwd: tmpRoot, fetcher, installSkillRunner: installSpy }
      );
      expect(projUpgrade.exitCode).toBe(0);
      expect(installSpy).toHaveBeenCalledWith(
        [
          '--target',
          'all',
          '--reconcile',
          '--include-scripts',
          '--init-agents',
          '--project-path',
          projDir,
          '--lang',
          'en',
        ],
        fetcher,
        expect.objectContaining({ homeDir, cwd: tmpRoot })
      );
      const report = JSON.parse(projUpgrade.output) as UpgradeReport;
      expect(report.include_scripts).toBe(true);
      expect(report.init_agents).toBe(true);
      expect(report.project_path).toBe(projDir);
      expect(report.reload_notice).toContain('Restart or reload the MCP server');

      // English & Spanish target errors with/without didYouMean, missing flag EN, =value flag typo, and dry-run traversal block
      const badTargetEn = await runUpgradeCli(['--target=claud', '--lang', 'en'], { homeDir });
      expect(badTargetEn.exitCode).toBe(1);
      expect(badTargetEn.output).toContain("Invalid --target destination: 'claud'");
      expect(badTargetEn.output).toContain("Did you mean 'claude'?");

      const badTargetEnNoHint = await runUpgradeCli(['--target=zzzz', '--lang', 'en'], { homeDir });
      expect(badTargetEnNoHint.exitCode).toBe(1);
      expect(badTargetEnNoHint.output).not.toContain('Did you mean');

      const badTargetEsHint = await runUpgradeCli(['--target=claud'], { homeDir });
      expect(badTargetEsHint.exitCode).toBe(1);
      expect(badTargetEsHint.output).toContain("¿Quisiste decir 'claude'?");

      const missingTargetEn = await runUpgradeCli(['--target', '--lang', 'en'], { homeDir });
      expect(missingTargetEn.exitCode).toBe(1);
      expect(missingTargetEn.output).toContain('Flag --target requires a valid value.');

      const eqTypoUpgrade = await runUpgradeCli(['--includ-scripts=1', '--lang', 'en'], { homeDir });
      expect(eqTypoUpgrade.exitCode).toBe(1);
      expect(eqTypoUpgrade.output).toContain("Did you mean '--include-scripts'?");

      const travUpgrade = await runUpgradeCli(
        ['--include-scripts', '--project-path', '../../../etc', '--dry-run', '--lang', 'en'],
        { homeDir, cwd: projDir }
      );
      expect(travUpgrade.exitCode).toBe(1);
      expect(travUpgrade.output).toContain('SEC-PATH-01');

      const enTextUpgrade = await runUpgradeCli(['--dry-run', '--lang', 'en'], { homeDir });
      expect(enTextUpgrade.exitCode).toBe(0);
      expect(enTextUpgrade.output).toContain('targets=');

      const enAppliedUpgrade = await runUpgradeCli(['--cache-only', '--lang', 'en'], { homeDir });
      expect(enAppliedUpgrade.exitCode).toBe(0);
      expect(enAppliedUpgrade.output).toContain('APPLIED');

      const typoUpgrade = await runUpgradeCli(['--reconcil'], { homeDir });
      expect(typoUpgrade.exitCode).toBe(1);
      expect(typoUpgrade.output).toContain("¿Quisiste decir '--reconcile'?");

      // cli.ts didYouMean for unknown subcommand & unknown flag (EN & ES)
      const errs: string[] = [];
      const typoCmdEn = await runCli(['doctr'], { cwd: projDir, errorLog: (m) => errs.push(m) });
      expect(typoCmdEn.exitCode).toBe(1);
      expect(typoCmdEn.errorMessage).toContain("Did you mean 'doctor'?");

      const typoCmdEs = await runCli(['doctr', '--lang', 'es'], { cwd: projDir, errorLog: (m) => errs.push(m) });
      expect(typoCmdEs.exitCode).toBe(1);
      expect(typoCmdEs.errorMessage).toContain("¿Quisiste decir 'doctor'?");

      const typoCmdBadLang = await runCli(['doctr', '--lang', 'invalid-lang'], {
        cwd: projDir,
        errorLog: (m) => errs.push(m),
      });
      expect(typoCmdBadLang.exitCode).toBe(1);
      expect(typoCmdBadLang.errorMessage).toContain("Did you mean 'doctor'?");

      const typoFlagQs = await runCli(['quickstart', '--dry-rn'], { cwd: projDir, errorLog: (m) => errs.push(m) });
      expect(typoFlagQs.exitCode).toBe(1);
      expect(typoFlagQs.errorMessage).toContain("Did you mean '--dry-run'?");

      const typoFlagInstall = await runCli(['install-skill', '--includ-scripts', '--lang', 'es'], {
        cwd: projDir,
        errorLog: (m) => errs.push(m),
      });
      expect(typoFlagInstall.exitCode).toBe(1);
      expect(typoFlagInstall.errorMessage).toContain("¿Quisiste decir '--include-scripts'?");

      // version accepts --lang en|es; stdio-only dispatcher rejects invalid --lang values
      expect(await dispatchCliArgs(['version', '--lang', 'en'], fetcher)).toBe(0);
      expect(await dispatchCliArgs(['--version', '-l', 'es'], fetcher)).toBe(0);
      await expect(dispatchCliArgs(['--lang', 'fr'], fetcher)).rejects.toThrow(/Invalid value for --lang/);
      await expect(dispatchCliArgs(['--lang=eng'], fetcher)).rejects.toThrow(/Did you mean 'en'/);
      await expect(dispatchCliArgs(['--lang'], fetcher)).rejects.toThrow(/requires a value|requiere un valor/);

      // runInstallSkillCli honors --lang en|es and provides didYouMean hints for targets and options
      await expect(
        runInstallSkillCli(['--target', 'cursro', '--lang', 'en'], fetcher, { cwd: projDir, homeDir })
      ).rejects.toThrow(/Invalid --target destination: 'cursro'\. Did you mean 'cursor'\?/);
      await expect(
        runInstallSkillCli(['--includ-scripts', '--lang', 'en'], fetcher, { cwd: projDir, homeDir })
      ).rejects.toThrow(/Unknown CLI option in install-skill: '--includ-scripts'\. Did you mean '--include-scripts'\?/);
      await expect(
        runInstallSkillCli(['--zzzz', '--lang', 'en'], fetcher, { cwd: projDir, homeDir })
      ).rejects.toThrow(/Unknown CLI option in install-skill: '--zzzz'\. Run with --help/);
      await expect(
        runInstallSkillCli(['--includ-scripts'], fetcher, { cwd: projDir, homeDir })
      ).rejects.toThrow(/Opción CLI desconocida en install-skill: '--includ-scripts'\. ¿Quisiste decir '--include-scripts'\?/);
      await expect(
        runInstallSkillCli(['extra-pos', '--lang', 'en'], fetcher, { cwd: projDir, homeDir })
      ).rejects.toThrow(/Unexpected positional argument in install-skill: 'extra-pos'/);
      await expect(
        runInstallSkillCli(['--lang', 'bad-lang', '--unknown'], fetcher, { cwd: projDir, homeDir })
      ).rejects.toThrow(/Opción CLI desconocida en install-skill/);
    });
  });
});
