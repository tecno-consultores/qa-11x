// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { GitHubFetcher } from '../src/services/github-fetcher.js';
import { SurgicalMerger } from '../src/services/surgical-merger.js';
import { bootstrapOrMerge11x } from '../src/tools/bootstrap-merge.js';
import { WorkspacePathValidationError } from '../src/security/workspacePathValidator.js';
import { Manifest } from '../src/types.js';

function sha256(content: string): string {
  return crypto.createHash('sha256').update(content, 'utf-8').digest('hex');
}

describe('bootstrapOrMerge11x Dedicated Unit Suite', () => {
  let tmpDir: string;
  let localRepoDir: string;
  let projectDir: string;
  let fetcher: GitHubFetcher;
  let merger: SurgicalMerger;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-11x-bootstrap-merge-'));
    localRepoDir = path.join(tmpDir, 'repo');
    projectDir = path.join(tmpDir, 'target-project');
    fs.mkdirSync(localRepoDir, { recursive: true });
    fs.mkdirSync(projectDir, { recursive: true });

    const makefileContent = '# SPDX-License-Identifier: MIT\nqa-lint:\n\t@echo lint\n';

    const manifest: Manifest = {
      schema_version: '2.12.0',
      blueprint_version: '2.12.0',
      generated_at_utc: '2026-11-09T00:00:00Z',
      repository: 'tecno-consultores/qa-11x',
      default_branch: 'main',
      raw_base_url: 'https://example.com',
      stacks: {
        python: {
          description: 'Python QA Stack',
          readme: 'python/README.md',
          files: [
            {
              path: 'python/Makefile.example',
              target_name: 'Makefile',
              merge_strategy: 'surgical_merge',
              sha256: sha256(makefileContent),
              size_bytes: makefileContent.length,
            },
          ],
        },
      },
      common_files: [],
      agent_governance_files: [],
    };

    fs.writeFileSync(path.join(localRepoDir, 'manifest.json'), JSON.stringify(manifest), 'utf-8');
    fs.mkdirSync(path.join(localRepoDir, 'python'), { recursive: true });
    fs.writeFileSync(path.join(localRepoDir, 'python', 'Makefile.example'), makefileContent, 'utf-8');

    fetcher = new GitHubFetcher({
      cacheDir: path.join(tmpDir, 'cache'),
      localOverridePath: localRepoDir,
    });
    merger = new SurgicalMerger();
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('supports dryRun mode without writing files to disk', async () => {
    const res = await bootstrapOrMerge11x(projectDir, 'python', true, { fetcher, merger });
    expect(res.dry_run).toBe(true);
    expect(res.stack).toBe('python');
    expect(res.summary.created).toBe(2);
    expect(fs.existsSync(path.join(projectDir, 'Makefile'))).toBe(false);
    expect(fs.existsSync(path.join(projectDir, 'AGENTS.md'))).toBe(false);
  });

  it('writes merged files and Thin-Repo AGENTS.md connector to disk when dryRun is false', async () => {
    const res = await bootstrapOrMerge11x(projectDir, 'python', false, { fetcher, merger });
    expect(res.dry_run).toBe(false);
    expect(res.summary.created).toBe(2);
    expect(fs.existsSync(path.join(projectDir, 'Makefile'))).toBe(true);
    const agentsText = fs.readFileSync(path.join(projectDir, 'AGENTS.md'), 'utf-8');
    expect(agentsText).toContain('QA_11X_MCP_CONNECTOR_START');
    expect(agentsText).toContain('target-project');

    // Segunda ejecución: AGENTS.md ya idéntico y Makefile existente
    const secondRes = await bootstrapOrMerge11x(projectDir, 'python', false, { fetcher, merger });
    expect(secondRes.summary.created).toBe(0);
  });

  it('defaults dryRun to true when omitted (F2.4) without writing files to disk', async () => {
    const res = await bootstrapOrMerge11x(projectDir, 'python', undefined, { fetcher, merger });
    expect(res.dry_run).toBe(true);
    expect(res.summary.created).toBe(2);
    expect(fs.existsSync(path.join(projectDir, 'Makefile'))).toBe(false);
    expect(fs.existsSync(path.join(projectDir, 'AGENTS.md'))).toBe(false);
  });

  it('rejects critical system paths, traversal, and os.tmpdir() root via SEC-PATH-01 (F2.5)', async () => {
    await expect(bootstrapOrMerge11x('/etc', 'python', true, { fetcher, merger })).rejects.toThrow(
      WorkspacePathValidationError
    );
    await expect(
      bootstrapOrMerge11x('../outside', 'python', true, { fetcher, merger })
    ).rejects.toThrow(WorkspacePathValidationError);
    await expect(
      bootstrapOrMerge11x(os.tmpdir(), 'python', true, { fetcher, merger })
    ).rejects.toThrow(WorkspacePathValidationError);
  });

  it('crea respaldo .11x-backup antes de sobrescribir/fusionar cuando createBackup=true y lo omite si false', async () => {
    const makefilePath = path.join(projectDir, 'Makefile');
    const agentsPath = path.join(projectDir, 'AGENTS.md');
    fs.writeFileSync(makefilePath, 'custom-target:\n\t@echo custom\n', 'utf-8');
    fs.writeFileSync(agentsPath, '# Custom Agents Rules\n', 'utf-8');

    const resWithBackup = await bootstrapOrMerge11x(projectDir, 'python', false, {
      fetcher,
      merger,
      createBackup: true,
    });
    expect(resWithBackup.summary.merged).toBe(2);
    expect(fs.readFileSync(`${makefilePath}.11x-backup`, 'utf-8')).toBe('custom-target:\n\t@echo custom\n');
    expect(fs.readFileSync(`${agentsPath}.11x-backup`, 'utf-8')).toBe('# Custom Agents Rules\n');

    const noBackupProj = path.join(tmpDir, 'target-no-backup');
    fs.mkdirSync(noBackupProj, { recursive: true });
    fs.writeFileSync(path.join(noBackupProj, 'Makefile'), 'app:\n\t@echo app\n', 'utf-8');
    fs.writeFileSync(path.join(noBackupProj, 'AGENTS.md'), '# Existing\n', 'utf-8');
    await bootstrapOrMerge11x(noBackupProj, 'python', false, {
      fetcher,
      merger,
      createBackup: false,
    });
    expect(fs.existsSync(path.join(noBackupProj, 'Makefile.11x-backup'))).toBe(false);
    expect(fs.existsSync(path.join(noBackupProj, 'AGENTS.md.11x-backup'))).toBe(false);

    // Rechaza symlink en AGENTS.md y en AGENTS.md.11x-backup
    const symAgentsProj = path.join(tmpDir, 'sym-agents-proj');
    const externalDecoy = path.join(tmpDir, 'external-decoy.md');
    fs.mkdirSync(symAgentsProj, { recursive: true });
    fs.writeFileSync(externalDecoy, '# decoy\n', 'utf-8');
    fs.symlinkSync(externalDecoy, path.join(symAgentsProj, 'AGENTS.md'));
    await expect(
      bootstrapOrMerge11x(symAgentsProj, 'python', false, { fetcher, merger, createBackup: true })
    ).rejects.toThrow(/symlink/i);

    fs.unlinkSync(path.join(symAgentsProj, 'AGENTS.md'));
    fs.writeFileSync(path.join(symAgentsProj, 'AGENTS.md'), '# Regular\n', 'utf-8');
    fs.symlinkSync(externalDecoy, path.join(symAgentsProj, 'AGENTS.md.11x-backup'));
    await expect(
      bootstrapOrMerge11x(symAgentsProj, 'python', false, { fetcher, merger, createBackup: true })
    ).rejects.toThrow(/symlink/i);
  });

  it('valida 100% de entradas surgical_merge del manifest.json real en brownfield sin corrupción ni +x en *.py (B-001/B-034)', async () => {
    const manifestCandidates = [
      '/manifest.json',
      path.resolve(process.cwd(), '..', 'manifest.json'),
      path.resolve(process.cwd(), 'manifest.json'),
    ];
    const manifestPath = manifestCandidates.find((candidate) => fs.existsSync(candidate)) ?? null;
    expect(manifestPath).not.toBeNull();

    const realManifest = JSON.parse(fs.readFileSync(manifestPath!, 'utf-8')) as Manifest;
    const allowedStructuralBasenames = new Set([
      'package.json',
      'composer.json',
      'pyproject.toml',
      'Makefile',
      'pnpm-workspace.yaml',
      '.eslintrc.json',
      'eslint.config.mjs',
      'vitest.setup.ts',
      'lefthook.yml',
      'lefthook.yaml',
      'AGENTS.md',
    ]);

    const allEntries = [
      ...Object.values(realManifest.stacks).flatMap((stack) => stack.files),
      ...realManifest.common_files,
      ...realManifest.agent_governance_files,
    ];
    const surgicalEntries = allEntries.filter((entry) => entry.merge_strategy === 'surgical_merge');
    expect(surgicalEntries.length).toBeGreaterThan(0);

    const unsupported = surgicalEntries
      .map((entry) => `${entry.path} -> ${entry.target_name}`)
      .filter((desc) => !allowedStructuralBasenames.has(path.basename(desc.split(' -> ')[1] ?? '')));
    expect(unsupported).toEqual([]);

    const browserslistEntries = allEntries.filter(
      (entry) => path.basename(entry.target_name) === '.browserslistrc'
    );
    expect(browserslistEntries.length).toBeGreaterThanOrEqual(2);
    for (const entry of browserslistEntries) {
      expect(entry.merge_strategy).toBe('append_missing_lines');
    }

    const seedByBase: Record<string, string> = {
      'package.json': JSON.stringify({ name: 'brownfield-app', scripts: { test: 'echo ok' } }, null, 2),
      'composer.json': JSON.stringify({ name: 'acme/app', 'require-dev': {} }, null, 2),
      'pyproject.toml': '[project]\nname = "brownfield-app"\n',
      Makefile: 'app:\n\t@echo app\n',
      'pnpm-workspace.yaml': 'packages:\n  - "apps/*"\n',
      '.eslintrc.json': JSON.stringify({ root: true, rules: {} }, null, 2),
      'eslint.config.mjs': 'export default [];\n',
      'vitest.setup.ts': '// existing setup\n',
      'lefthook.yml': 'pre-commit:\n  commands:\n    echo-ok:\n      run: echo ok\n',
      'lefthook.yaml': 'pre-commit:\n  commands:\n    echo-ok:\n      run: echo ok\n',
      'AGENTS.md': '# Existing Project Rules\n',
    };
    const templateByBase: Record<string, string> = {
      'package.json': JSON.stringify({ devDependencies: { vitest: '^4.0.0' } }, null, 2),
      'composer.json': JSON.stringify({ 'require-dev': { 'phpunit/phpunit': '^12.0' } }, null, 2),
      'pyproject.toml': '[tool.mypy]\nstrict = true\n',
      Makefile: 'qa-lint:\n\t@echo lint\n',
      'pnpm-workspace.yaml': 'allowBuilds:\n  esbuild: true\n',
      '.eslintrc.json': JSON.stringify({ rules: { complexity: ['error', 5] } }, null, 2),
      'eslint.config.mjs': 'export default [{ rules: { complexity: ["error", 5] } }];\n',
      'vitest.setup.ts': 'import { expect } from "vitest";\n',
      'lefthook.yml': 'pre-push:\n  commands:\n    qa:\n      run: echo qa\n',
      'lefthook.yaml': 'pre-push:\n  commands:\n    qa:\n      run: echo qa\n',
      'AGENTS.md': '# Upstream\n',
    };

    const uniqueSurgicalBasenames = [...new Set(surgicalEntries.map((e) => path.basename(e.target_name)))];
    const gitignoreFallbackSpy = vi.spyOn(merger, 'mergeGitignoreOrNpmrc');
    for (const base of uniqueSurgicalBasenames) {
      const bfDir = fs.mkdtempSync(path.join(tmpDir, 'bf-'));
      const targetPath = path.join(bfDir, base);
      fs.writeFileSync(targetPath, seedByBase[base] ?? '', 'utf-8');
      const mergeRes = await merger.mergeFiles(
        bfDir,
        [
          {
            path: `${base}.example`,
            target_name: base,
            merge_strategy: 'surgical_merge',
            content: templateByBase[base] ?? '',
            sha256_verified: true,
          },
        ],
        { dryRun: false }
      );
      const outputText = fs.readFileSync(targetPath, 'utf-8');
      if (base !== 'Makefile') {
        expect(outputText).not.toContain('# --- Añadido por QA 11X Blueprints ---');
      }
      expect(mergeRes.applied_changes[0]?.changes.some((c) => c.startsWith('Error:'))).toBe(false);
      if (base.endsWith('.json')) {
        expect(() => JSON.parse(outputText) as unknown).not.toThrow();
      }
    }
    expect(gitignoreFallbackSpy).toHaveBeenCalledTimes(0);
    gitignoreFallbackSpy.mockRestore();

    // Fail-closed: basename desconocido pasado a surgical_merge jamás degrada a mergeGitignoreOrNpmrc
    const unknownDir = fs.mkdtempSync(path.join(tmpDir, 'bf-unknown-'));
    const tsconfigPath = path.join(unknownDir, 'tsconfig.json');
    const originalTsconfig = '{"compilerOptions":{"strict":true}}\n';
    fs.writeFileSync(tsconfigPath, originalTsconfig, 'utf-8');
    const failClosedRes = await merger.mergeFiles(
      unknownDir,
      [
        {
          path: 'node-backend/tsconfig.json.example',
          target_name: 'tsconfig.json',
          merge_strategy: 'surgical_merge',
          content: '{"compilerOptions":{"target":"ES2023"}}\n',
          sha256_verified: true,
        },
      ],
      { dryRun: false }
    );
    expect(failClosedRes.summary.skipped).toBe(1);
    expect(failClosedRes.applied_changes[0]?.changes[0]).toMatch(/^Error:/);
    expect(fs.readFileSync(tsconfigPath, 'utf-8')).toBe(originalTsconfig);

    // B-034: archivos *.py con copy_if_missing / copy_or_overwrite no deben recibir bits +x (0o111)
    const permDir = fs.mkdtempSync(path.join(tmpDir, 'bf-perms-'));
    await merger.mergeFiles(
      permDir,
      [
        {
          path: 'python/mutmut_gates.py.example',
          target_name: 'mutmut_gates.py',
          merge_strategy: 'copy_if_missing',
          content: 'def gate() -> int:\n    return 0\n',
          sha256_verified: true,
        },
        {
          path: 'ai-evals/_llm_judge.py',
          target_name: '_llm_judge.py',
          merge_strategy: 'copy_or_overwrite',
          content: 'def judge() -> bool:\n    return True\n',
          sha256_verified: true,
        },
        {
          path: 'vibe-rescue/audit_vibe_prototype.py',
          target_name: 'audit_vibe_prototype.py',
          merge_strategy: 'overwrite_executable',
          content: '#!/usr/bin/env python3\nprint("ok")\n',
          sha256_verified: true,
        },
        {
          path: 'python/limpieza.sh',
          target_name: 'limpieza.sh',
          merge_strategy: 'copy_if_missing',
          content: '#!/usr/bin/env bash\necho ok\n',
          sha256_verified: true,
        },
      ],
      { dryRun: false }
    );
    expect(fs.statSync(path.join(permDir, 'mutmut_gates.py')).mode & 0o111).toBe(0);
    expect(fs.statSync(path.join(permDir, '_llm_judge.py')).mode & 0o111).toBe(0);
    expect(fs.statSync(path.join(permDir, 'audit_vibe_prototype.py')).mode & 0o111).not.toBe(0);
    expect(fs.statSync(path.join(permDir, 'limpieza.sh')).mode & 0o111).not.toBe(0);
  });
});
