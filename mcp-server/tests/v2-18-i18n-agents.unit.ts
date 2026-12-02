// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { runCli } from '../src/cli.js';
import { runCompletionCli } from '../src/cli/completion.js';
import { parseAgentsArg, parseLangArg, runInstallSkillCli } from '../src/cli/install-skill.js';
import {
  executeInitAgentsCli,
  initOrAppendAgentsMd,
  parseInitAgentsArgs,
} from '../src/cli/init-agents-md.js';
import {
  parseReconcileAgentsArgs,
  runReconcileAgentsCli,
} from '../src/cli/reconcile-agents.js';
import { GitHubFetcher } from '../src/services/github-fetcher.js';

describe('v2.18.0 i18n & Multi-Agent Targets (codex, windsurf, --lang auto|es|en)', () => {
  let tmpDir: string;
  let fakeHome: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-18-test-work-'));
    fakeHome = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-18-test-home-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
    fs.rmSync(fakeHome, { recursive: true, force: true });
    vi.restoreAllMocks();
  });

  describe('parseLangArg', () => {
    it('returns auto by default or when empty', () => {
      expect(parseLangArg([])).toBe('auto');
    });

    it('parses --lang and -l flags correctly', () => {
      expect(parseLangArg(['--lang', 'es'])).toBe('es');
      expect(parseLangArg(['-l', 'en'])).toBe('en');
      expect(parseLangArg(['--lang=es'])).toBe('es');
      expect(parseLangArg(['--lang=auto'])).toBe('auto');
    });

    it('throws error for unsupported language options', () => {
      expect(() => parseLangArg(['--lang', 'fr'])).toThrow("Modo de idioma no válido: 'fr'");
      expect(() => parseLangArg(['--lang=de'])).toThrow("Modo de idioma no válido: 'de'");
    });

    it('respects process.env.QA_OUTPUT_LANG when set', () => {
      const orig = process.env.QA_OUTPUT_LANG;
      try {
        process.env.QA_OUTPUT_LANG = 'es';
        expect(parseLangArg([])).toBe('es');
      } finally {
        if (orig === undefined) {
          delete process.env.QA_OUTPUT_LANG;
        } else {
          process.env.QA_OUTPUT_LANG = orig;
        }
      }
    });
  });

  describe('install-skill with codex and windsurf targets', () => {
    it('installs skills into ~/.codex/skills for --target codex', async () => {
      const origHome = process.env.HOME;
      const mockFetcher = new GitHubFetcher({ cacheDir: path.join(tmpDir, 'cache-codex') });
      vi.spyOn(mockFetcher, 'fetchManifest').mockResolvedValue({
        schema_version: '1.0.0',
        blueprint_version: '2.18.0',
        generated_at_utc: '2026-11-11T00:00:00Z',
        repository: 'tecno-consultores/qa-11x',
        default_branch: 'main',
        raw_base_url: 'https://raw.githubusercontent.com',
        stacks: {},
        common_files: [],
        agent_governance_files: [
          {
            path: '.agents/skills/qa-11x-architect/SKILL.md',
            target_name: '.agents/skills/qa-11x-architect/SKILL.md',
            merge_strategy: 'overwrite',
            sha256: 'mock-sha',
            size_bytes: 123,
          },
        ],
      });
      vi.spyOn(mockFetcher, 'fetchFileContent').mockResolvedValue('# Mock Skill Content');

      try {
        process.env.HOME = fakeHome;
        await runInstallSkillCli(['--target', 'codex'], mockFetcher);
        const codexSkill = path.join(fakeHome, '.codex', 'skills', 'qa-11x-architect', 'SKILL.md');
        expect(fs.existsSync(codexSkill)).toBe(true);
        expect(fs.readFileSync(codexSkill, 'utf-8')).toBe('# Mock Skill Content');
      } finally {
        if (origHome === undefined) {
          delete process.env.HOME;
        } else {
          process.env.HOME = origHome;
        }
      }
    });

    it('installs skills into ~/.codeium/windsurf/skills for --target windsurf', async () => {
      const origHome = process.env.HOME;
      const mockFetcher = new GitHubFetcher({ cacheDir: path.join(tmpDir, 'cache-windsurf') });
      vi.spyOn(mockFetcher, 'fetchManifest').mockResolvedValue({
        schema_version: '1.0.0',
        blueprint_version: '2.18.0',
        generated_at_utc: '2026-11-11T00:00:00Z',
        repository: 'tecno-consultores/qa-11x',
        default_branch: 'main',
        raw_base_url: 'https://raw.githubusercontent.com',
        stacks: {},
        common_files: [],
        agent_governance_files: [
          {
            path: '.agents/skills/qa-11x-architect/SKILL.md',
            target_name: '.agents/skills/qa-11x-architect/SKILL.md',
            merge_strategy: 'overwrite',
            sha256: 'mock-sha',
            size_bytes: 123,
          },
        ],
      });
      vi.spyOn(mockFetcher, 'fetchFileContent').mockResolvedValue('# Mock Skill Content Windsurf');

      try {
        process.env.HOME = fakeHome;
        await runInstallSkillCli(['--target', 'windsurf'], mockFetcher);
        const windsurfSkill = path.join(fakeHome, '.codeium', 'windsurf', 'skills', 'qa-11x-architect', 'SKILL.md');
        expect(fs.existsSync(windsurfSkill)).toBe(true);
        expect(fs.readFileSync(windsurfSkill, 'utf-8')).toBe('# Mock Skill Content Windsurf');
      } finally {
        if (origHome === undefined) {
          delete process.env.HOME;
        } else {
          process.env.HOME = origHome;
        }
      }
    });

    it('auto-detects codex and windsurf directories when present in HOME', async () => {
      const origHome = process.env.HOME;
      fs.mkdirSync(path.join(fakeHome, '.codex'), { recursive: true });
      fs.mkdirSync(path.join(fakeHome, '.codeium', 'windsurf'), { recursive: true });

      const mockFetcher = new GitHubFetcher({ cacheDir: path.join(tmpDir, 'cache-auto') });
      vi.spyOn(mockFetcher, 'fetchManifest').mockResolvedValue({
        schema_version: '1.0.0',
        blueprint_version: '2.18.0',
        generated_at_utc: '2026-11-11T00:00:00Z',
        repository: 'tecno-consultores/qa-11x',
        default_branch: 'main',
        raw_base_url: 'https://raw.githubusercontent.com',
        stacks: {},
        common_files: [],
        agent_governance_files: [
          {
            path: '.agents/skills/qa-11x-architect/SKILL.md',
            target_name: '.agents/skills/qa-11x-architect/SKILL.md',
            merge_strategy: 'overwrite',
            sha256: 'mock-sha',
            size_bytes: 123,
          },
        ],
      });
      vi.spyOn(mockFetcher, 'fetchFileContent').mockResolvedValue('# Multi-Agent Mock');

      try {
        process.env.HOME = fakeHome;
        await runInstallSkillCli(['--target', 'auto'], mockFetcher);
        expect(fs.existsSync(path.join(fakeHome, '.codex', 'skills', 'qa-11x-architect', 'SKILL.md'))).toBe(true);
        expect(fs.existsSync(path.join(fakeHome, '.codeium', 'windsurf', 'skills', 'qa-11x-architect', 'SKILL.md'))).toBe(true);
      } finally {
        if (origHome === undefined) {
          delete process.env.HOME;
        } else {
          process.env.HOME = origHome;
        }
      }
    });
  });

  describe('init_agents MCP CLI helper with lang parameter', () => {
    it('generates English policy when lang=en', async () => {
      const res = await initOrAppendAgentsMd({ projectPath: tmpDir, lang: 'en', dryRun: false });
      expect(res.content).toContain('strictly in **English**');
    });

    it('generates Spanish policy when lang=es', async () => {
      const res = await initOrAppendAgentsMd({ projectPath: tmpDir, lang: 'es', dryRun: false });
      expect(res.content).toContain('strictly in **Spanish**');
    });

    it('generates dynamic mirroring policy when lang=auto', async () => {
      const res = await initOrAppendAgentsMd({ projectPath: tmpDir, lang: 'auto', dryRun: false });
      expect(res.content).toContain("user's prompt language");
    });
  });

  describe('--lang en console localization across init-agents, install-skill, and reconcile-agents (Spanish default)', () => {
    it('localizes init-agents banner, summary, and parse errors for --lang en while keeping Spanish default', async () => {
      const enLogs: string[] = [];
      await executeInitAgentsCli(['--project-path', tmpDir, '--dry-run', '--lang', 'en'], {
        log: (m) => enLogs.push(m),
      });
      const enText = enLogs.join('\n');
      expect(enText).toContain('QA 11X AGENTS.md Connector');
      expect(enText).toContain('Target project:');
      expect(enText).toContain('Language policy (--lang): en');
      expect(enText).toContain('Dry-Run Mode (--dry-run): no changes will be written to disk.');
      expect(enText).toContain('Detected stacks: none');
      expect(enText).toContain('Target file:');
      expect(enText).toContain('Action executed: dry_run');
      expect(enText).toContain('Connection Process Completed Successfully');

      const esLogs: string[] = [];
      await executeInitAgentsCli(['--project-path', tmpDir, '--dry-run'], {
        log: (m) => esLogs.push(m),
      });
      const esText = esLogs.join('\n');
      expect(esText).toContain('Conector AGENTS.md QA 11X');
      expect(esText).toContain('Proyecto objetivo:');
      expect(esText).toContain('Stacks detectados: ninguno');
      expect(esText).toContain('Proceso de Conexión Finalizado Exitosamente');

      expect(() => parseInitAgentsArgs(['--lang', 'en', '--unknown'])).toThrow(
        "Unknown CLI option in init-agents: '--unknown'"
      );
      expect(() => parseInitAgentsArgs(['--lang', 'en', 'dir-a', 'dir-b'])).toThrow(
        "Unexpected positional argument in init-agents: 'dir-b'"
      );
      expect(() => parseInitAgentsArgs(['--lang', 'en', '-p'])).toThrow(
        "Missing required value for option '-p'"
      );
      expect(() => parseInitAgentsArgs(['--lang', 'en', '--tier', 'bogus'])).toThrow(
        "Invalid tier: 'bogus'"
      );
      expect(() => parseInitAgentsArgs(['--lang', 'en', '--bilingual-mirrors', 'maybe'])).toThrow(
        "Invalid value for --bilingual-mirrors: 'maybe'"
      );
      expect(() => parseInitAgentsArgs(['--tier', 'bogus'])).toThrow("Tier no válido: 'bogus'");
      expect(() => parseInitAgentsArgs(['--bilingual-mirrors', 'maybe'])).toThrow(
        "Valor inválido para --bilingual-mirrors: 'maybe'"
      );
      expect(() => parseInitAgentsArgs(['--lang', 'bad', '--unknown'])).toThrow(
        "Opción CLI desconocida en init-agents: '--unknown'"
      );
    });

    it('localizes install-skill console output, dry-run, scripts, custom script warning, and $HOME mode for --lang en', async () => {
      const projectDir = path.join(tmpDir, 'proj-install');
      fs.mkdirSync(path.join(projectDir, 'scripts'), { recursive: true });
      fs.writeFileSync(path.join(projectDir, 'scripts', 'limpieza.sh'), '#!/bin/sh\n# custom\n', 'utf-8');
      fs.writeFileSync(path.join(projectDir, 'AGENTS.md.bak'), 'old backup\n', 'utf-8');
      fs.mkdirSync(path.join(fakeHome, '.claude'), { recursive: true });

      const fetcher = new GitHubFetcher({ cacheDir: path.join(tmpDir, 'cache-i18n') });
      vi.spyOn(fetcher, 'fetchManifest').mockResolvedValue({
        schema_version: '1.0.0',
        blueprint_version: '3.14.0',
        generated_at_utc: '2026-12-02T00:00:00Z',
        repository: 'tecno-consultores/qa-11x',
        default_branch: 'main',
        raw_base_url: 'https://raw.githubusercontent.com',
        stacks: {},
        common_files: [
          {
            path: 'scripts/limpieza.sh',
            target_name: 'scripts/limpieza.sh',
            merge_strategy: 'overwrite_executable',
            sha256: 'sha-limp',
            size_bytes: 20,
          },
        ],
        agent_governance_files: [
          {
            path: '.agents/skills/qa-11x-architect/SKILL.md',
            target_name: '.agents/skills/qa-11x-architect/SKILL.md',
            merge_strategy: 'overwrite',
            sha256: 'sha-skill',
            size_bytes: 12,
          },
        ],
      });
      vi.spyOn(fetcher, 'fetchFileContent').mockImplementation((relPath) =>
        Promise.resolve(relPath === 'scripts/limpieza.sh' ? '#!/bin/sh\n# upstream\n' : '# Skill\n')
      );

      // English missing option value
      await expect(
        runInstallSkillCli(['--lang', 'en', '--target'], fetcher, { cwd: projectDir, homeDir: fakeHome })
      ).rejects.toThrow("Missing required value for option '--target'");

      // English dry-run plan (with connector update, scripts, init-agents, reconcile)
      const dryLogs: string[] = [];
      await runInstallSkillCli(
        [
          '--target',
          'claude',
          '--project-path',
          projectDir,
          '--dry-run',
          '--include-scripts',
          '--init-agents',
          '--reconcile',
          '--lang',
          'en',
        ],
        fetcher,
        { cwd: projectDir, homeDir: fakeHome, log: (m) => dryLogs.push(m) }
      );
      const dryText = dryLogs.join('\n');
      expect(dryText).toContain('install-skill plan (v3.14.0)');
      expect(dryText).toContain('Skill destinations (1):');
      expect(dryText).toContain('Planned skill files: 1');
      expect(dryText).toContain('Would update global connector');
      expect(dryText).toContain('Planned scripts/common files: 1');
      expect(dryText).toContain('Planned AGENTS.md');
      expect(dryText).toContain('duplicate section(s) pruned');

      // Spanish default dry-run plan preserves Spanish output
      const esDryLogs: string[] = [];
      await runInstallSkillCli(
        ['--target', 'claude', '--project-path', projectDir, '--dry-run', '--include-scripts', '--init-agents', '--reconcile'],
        fetcher,
        { cwd: projectDir, homeDir: fakeHome, log: (m) => esDryLogs.push(m) }
      );
      const esDryText = esDryLogs.join('\n');
      expect(esDryText).toContain('Plan install-skill (v3.14.0)');
      expect(esDryText).toContain('Actualizaría conector global');
      expect(esDryText).toContain('Scripts/archivos comunes planificados: 1');
      expect(esDryText).toContain('AGENTS.md planificado');
      expect(esDryText).toContain('sección(es) duplicada(s) podada(s)');

      // English real install (verified skills, custom script preservation, scripts installed, AGENTS.md, loose backup consolidation)
      const applyLogs: string[] = [];
      await runInstallSkillCli(
        [
          '--target',
          'workspace',
          '--project-path',
          projectDir,
          '--include-scripts',
          '--init-agents',
          '--reconcile',
          '--lang',
          'en',
        ],
        fetcher,
        { cwd: projectDir, homeDir: fakeHome, log: (m) => applyLogs.push(m) }
      );
      const applyText = applyLogs.join('\n');
      expect(applyText).toContain('1 files verified with SHA-256');
      expect(applyText).toContain('Skills installed successfully in:');
      expect(applyText).toContain('has local customizations and was preserved');
      expect(applyText).toContain('1 scripts and common files installed [0o755].');
      expect(applyText).toContain('Connector processed');
      expect(applyText).toContain('loose backup(s) consolidated in');

      // English $HOME global mode notice
      const homeLogs: string[] = [];
      await runInstallSkillCli(
        ['--target', 'claude', '--init-agents', '--lang', 'en'],
        fetcher,
        { cwd: fakeHome, homeDir: fakeHome, log: (m) => homeLogs.push(m) }
      );
      expect(homeLogs.join('\n')).toContain('[Global $HOME Mode] Skipping project file writes');

      // English empty skills manifest error
      const emptyFetcher = new GitHubFetcher({ cacheDir: path.join(tmpDir, 'cache-empty') });
      vi.spyOn(emptyFetcher, 'fetchManifest').mockResolvedValue({
        schema_version: '1.0.0',
        blueprint_version: '3.14.0',
        generated_at_utc: '2026-12-02T00:00:00Z',
        repository: 'tecno-consultores/qa-11x',
        default_branch: 'main',
        raw_base_url: 'https://raw.githubusercontent.com',
        stacks: {},
        common_files: [],
        agent_governance_files: [],
      });
      await expect(
        runInstallSkillCli(['--target', 'workspace', '--lang', 'en'], emptyFetcher, {
          cwd: projectDir,
          homeDir: fakeHome,
        })
      ).rejects.toThrow('No skill files found in manifest.json.');
    });

    it('localizes reconcile-agents console output and errors for --lang en while keeping Spanish default', async () => {
      const recProj = path.join(tmpDir, 'proj-reconcile');
      fs.mkdirSync(path.join(recProj, '.agents', 'rules'), { recursive: true });
      fs.mkdirSync(path.join(recProj, 'docs', 'examples'), { recursive: true });
      fs.writeFileSync(path.join(recProj, 'docs', 'examples', 'sample.md'), '# Sample\n', 'utf-8');
      fs.writeFileSync(path.join(recProj, '.agents', 'ACTIVE_TASK.md'), 'Status\n', 'utf-8');
      fs.writeFileSync(
        path.join(recProj, '.agents', 'rules', 'custom_notes.md'),
        '# Custom\n## Silo Mock Blindness\nDuplicate promoted.\n## Custom Billing Policy\nKeep ledger immutable.\n',
        'utf-8'
      );
      const gitBin = fs.existsSync('/usr/bin/git') ? '/usr/bin/git' : '/usr/local/bin/git';
      execFileSync(gitBin, ['init'], { cwd: recProj, stdio: 'ignore' });
      execFileSync(gitBin, ['config', 'user.email', 'qa@example.com'], { cwd: recProj, stdio: 'ignore' });
      execFileSync(gitBin, ['config', 'user.name', 'QA'], { cwd: recProj, stdio: 'ignore' });
      execFileSync(gitBin, ['add', '.agents/ACTIVE_TASK.md'], { cwd: recProj, stdio: 'ignore' });
      execFileSync(gitBin, ['commit', '-m', 'init'], { cwd: recProj, stdio: 'ignore' });

      const enLogs: string[] = [];
      await runReconcileAgentsCli([recProj, '--lang', 'en'], { log: (m) => enLogs.push(m) });
      const enText = enLogs.join('\n');
      expect(enText).toContain('duplicate section(s) pruned');
      expect(enText).toContain('domain section(s) preserved');
      expect(enText).toContain('Domain rules isolated at:');
      expect(enText).toContain('Backup created at:');
      expect(enText).toContain('Suggested (read-only):');

      const esLogs: string[] = [];
      await runReconcileAgentsCli([recProj, '--dry-run'], { log: (m) => esLogs.push(m) });
      expect(esLogs.join('\n')).toContain('sección(es) duplicada(s) podada(s)');
      expect(esLogs.join('\n')).toContain('Sugerido (solo lectura):');

      expect(parseReconcileAgentsArgs([recProj, '--lang', 'en']).lang).toBe('en');
      expect(() => parseReconcileAgentsArgs(['--lang', 'en', '--dir='])).toThrow(
        "Missing required value for option '--dir'"
      );
      expect(() => parseReconcileAgentsArgs(['--lang', 'en', '--dir'])).toThrow(
        "Missing required value for option '--dir'"
      );
      expect(() => parseReconcileAgentsArgs(['--lang', 'en', '   '])).toThrow(
        'Empty positional argument in reconcile-agents'
      );
      expect(() => parseReconcileAgentsArgs(['--lang', 'en', '--bogus'])).toThrow(
        "Unknown CLI option in reconcile-agents: '--bogus'"
      );
      expect(() => parseReconcileAgentsArgs(['--lang', 'en', 'a', 'b'])).toThrow(
        "Unexpected positional argument in reconcile-agents: 'b'"
      );
      expect(() =>
        parseReconcileAgentsArgs(['--lang', 'en', '--scan-workspaces', tmpDir, '--dir', recProj])
      ).toThrow('are mutually exclusive');
      await expect(
        runReconcileAgentsCli(['--scan-workspaces', path.join(tmpDir, 'missing-root'), '--lang', 'en'])
      ).rejects.toThrow('Invalid workspaces root directory');
    });

    it('localizes completion errors for --lang en / -l en and preserves Spanish defaults even under LANG=en_US.UTF-8', async () => {
      const prevLang = process.env.LANG;
      const prevQaLang = process.env.QA_OUTPUT_LANG;
      process.env.LANG = 'en_US.UTF-8';
      delete process.env.QA_OUTPUT_LANG;
      try {
        // Spanish defaults MUST remain active despite LANG=en_US.UTF-8
        const initEsLogs: string[] = [];
        await executeInitAgentsCli(['--project-path', tmpDir, '--dry-run'], {
          log: (m) => initEsLogs.push(m),
        });
        expect(initEsLogs.join('\n')).toContain('Conector AGENTS.md QA 11X');
        expect(() => parseReconcileAgentsArgs(['--bogus'])).toThrow(
          "Opción CLI desconocida en reconcile-agents: '--bogus'"
        );
        expect(runCompletionCli([]).output).toContain('Especifica un shell soportado');
        expect(runCompletionCli(['--unknown']).output).toContain("Opción desconocida en completion: '--unknown'");

        // completion --lang en and -l en localize all error paths
        expect(runCompletionCli(['-l', 'en']).output).toContain('Specify a supported shell');
        expect(runCompletionCli(['-l', 'en', 'powershell']).output).toContain("Unsupported shell: 'powershell'");
        expect(runCompletionCli(['--lang', 'en', '--unknown']).output).toContain(
          "Unknown option in completion: '--unknown'"
        );
        expect(runCompletionCli(['--lang', 'en', 'bash', 'zsh']).output).toContain(
          "Unexpected positional argument in completion: 'zsh'"
        );
        expect(runCompletionCli(['--lang', 'en', '--shell']).output).toContain(
          'Flag --shell requires a valid value.'
        );
      } finally {
        if (prevLang === undefined) {
          delete process.env.LANG;
        } else {
          process.env.LANG = prevLang;
        }
        if (prevQaLang === undefined) {
          delete process.env.QA_OUTPUT_LANG;
        } else {
          process.env.QA_OUTPUT_LANG = prevQaLang;
        }
      }
    });

    it('forwards --lang en / -l en through runCli reconcile-agents and localizes CLI error paths', async () => {
      const recProj = path.join(tmpDir, 'cli-rec-proj');
      fs.mkdirSync(recProj, { recursive: true });
      const prevQaLang = process.env.QA_OUTPUT_LANG;
      const prevRoots = process.env.QA11X_WORKSPACE_ROOTS;
      process.env.QA11X_WORKSPACE_ROOTS = tmpDir;
      delete process.env.QA_OUTPUT_LANG;
      try {
        // End-to-end runCli reconcile-agents with --lang en and -l en
        const enLogs: string[] = [];
        const enErrs: string[] = [];
        const enRes = await runCli(['reconcile-agents', '--lang', 'en', '--dry-run', recProj], {
          cwd: tmpDir,
          log: (m) => enLogs.push(m),
          errorLog: (m) => enErrs.push(m),
        });
        expect(enRes.exitCode).toBe(0);
        expect(enErrs).toEqual([]);
        expect(enLogs.join('\n')).toContain('duplicate section(s) pruned');

        const shortLogs: string[] = [];
        const shortRes = await runCli(['reconcile-agents', '-l', 'en', '--dry-run', recProj], {
          cwd: tmpDir,
          log: (m) => shortLogs.push(m),
          errorLog: () => undefined,
        });
        expect(shortRes.exitCode).toBe(0);
        expect(shortLogs.join('\n')).toContain('domain section(s) preserved');

        // Mutual exclusion via runCli: English with --lang en, Spanish by default
        const mutualEnErrs: string[] = [];
        const mutualEn = await runCli(
          ['reconcile-agents', '--lang', 'en', '--scan-workspaces', tmpDir, '--dir', recProj],
          { cwd: tmpDir, log: () => undefined, errorLog: (m) => mutualEnErrs.push(m) }
        );
        expect(mutualEn.exitCode).toBe(1);
        expect(mutualEnErrs.join('\n')).toContain('are mutually exclusive');

        const mutualEsErrs: string[] = [];
        const mutualEs = await runCli(
          ['reconcile-agents', '--scan-workspaces', tmpDir, '--dir', recProj],
          { cwd: tmpDir, log: () => undefined, errorLog: (m) => mutualEsErrs.push(m) }
        );
        expect(mutualEs.exitCode).toBe(1);
        expect(mutualEsErrs.join('\n')).toContain('son mutuamente excluyentes');

        // Invalid project directory via runCli / runReconcileAgentsCli: English with --lang en, Spanish default
        const missingDir = path.join(tmpDir, 'does-not-exist-dir');
        const invalidDirEn = await runCli(['reconcile-agents', '--lang', 'en', missingDir], {
          cwd: tmpDir,
          log: () => undefined,
          errorLog: () => undefined,
        });
        expect(invalidDirEn.exitCode).toBe(1);
        expect(invalidDirEn.errorMessage).toContain('Invalid project directory:');

        const invalidDirEs = await runCli(['reconcile-agents', missingDir], {
          cwd: tmpDir,
          log: () => undefined,
          errorLog: () => undefined,
        });
        expect(invalidDirEs.exitCode).toBe(1);
        expect(invalidDirEs.errorMessage).toContain('Directorio de proyecto inválido:');

        // parseAgentsArg with --lang en and missing --agents value
        expect(() => parseAgentsArg(['--lang', 'en', '--agents'])).toThrow(
          "Missing required value for option '--agents'."
        );
        expect(parseAgentsArg(['--agents', 'claude-code'])).toEqual(['claude-code']);

        // QA_OUTPUT_LANG=en localizes invalid --lang errors in init-agents and install-skill
        process.env.QA_OUTPUT_LANG = 'en';
        expect(() => parseInitAgentsArgs(['--lang', 'fr'])).toThrow(
          "Invalid language mode: 'fr'. Allowed values: auto, es, en."
        );
        expect(() => parseLangArg(['--lang', 'fr'])).toThrow(
          "Invalid language mode: 'fr'. Allowed values: auto, es, en."
        );
      } finally {
        if (prevQaLang === undefined) {
          delete process.env.QA_OUTPUT_LANG;
        } else {
          process.env.QA_OUTPUT_LANG = prevQaLang;
        }
        if (prevRoots === undefined) {
          delete process.env.QA11X_WORKSPACE_ROOTS;
        } else {
          process.env.QA11X_WORKSPACE_ROOTS = prevRoots;
        }
      }
    });
  });
});
