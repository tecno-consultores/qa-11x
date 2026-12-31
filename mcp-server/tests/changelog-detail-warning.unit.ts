// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { certify11xGate } from '../src/tools/certify-gate.js';
import {
  CHANGELOG_DETAIL_WARN_CODE,
  checkChangelogDetailWarning,
  evaluateChangelogDetailContent,
  extractUnreleasedSection,
  isProductiveCodeFile,
} from '../src/tools/certify/changelogDetailWarning.js';

const GIT_BIN = fs.existsSync('/usr/bin/git') ? '/usr/bin/git' : '/bin/git';

function git(cwd: string, ...args: string[]): string {
  return execFileSync(GIT_BIN, ['-C', cwd, ...args], {
    encoding: 'utf8',
    stdio: ['pipe', 'pipe', 'pipe'],
  }).trim();
}

function initGitRepoWithBaseline(dir: string, tier: 'starter' | 'standard' = 'standard'): void {
  git(dir, 'init', '-q', '-b', 'main');
  git(dir, 'config', 'user.email', 'qa@example.com');
  git(dir, 'config', 'user.name', 'QA Bot');
  fs.writeFileSync(
    path.join(dir, '.qa-11x.json'),
    JSON.stringify({ schemaVersion: 3, tier, tierConfirmedByUser: true }),
    'utf8'
  );
  if (tier === 'standard') {
    fs.writeFileSync(path.join(dir, 'TESTING.md'), '# Testing\n', 'utf8');
    fs.writeFileSync(path.join(dir, 'SECURITY.md'), '# Security\n', 'utf8');
    fs.writeFileSync(
      path.join(dir, 'CHANGELOG.md'),
      '# Changelog\n\n## [Unreleased]\n\n## [1.0.0] - 2026-12-01\n\n### Added\n- Baseline.\n',
      'utf8'
    );
  }
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
  for (const name of ['a.ts', 'b.ts', 'c.ts', 'd.ts']) {
    fs.writeFileSync(path.join(dir, 'src', name), `export const ${name[0]} = 1;\n`, 'utf8');
  }
  fs.mkdirSync(path.join(dir, 'graphify-out'), { recursive: true });
  fs.writeFileSync(
    path.join(dir, 'graphify-out', 'graph.json'),
    JSON.stringify({ nodes: [{ id: 'a', source_file: 'src/a.ts' }], links: [] }),
    'utf8'
  );
  git(dir, 'add', '-A');
  git(dir, 'commit', '-q', '-m', 'chore: initial baseline');
}

describe('REQ-005 REQ-006: [CHANGELOG-DETAIL-01] non-blocking warning parity', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-changelog-warn-'));
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('clasifica archivos productivos vs pruebas/docs/metadatos y extrae ## [Unreleased]', () => {
    expect(isProductiveCodeFile('src/auth/login.ts')).toBe(true);
    expect(isProductiveCodeFile('Dockerfile')).toBe(true);
    expect(isProductiveCodeFile('Makefile')).toBe(true);
    expect(isProductiveCodeFile('tests/auth.unit.ts')).toBe(false);
    expect(isProductiveCodeFile('docs/guide.md')).toBe(false);
    expect(isProductiveCodeFile('.agents/rules/git_closure_gate.md')).toBe(false);
    expect(isProductiveCodeFile('manifest.json')).toBe(false);
    expect(isProductiveCodeFile('')).toBe(false);

    expect(extractUnreleasedSection('# Changelog\n\n## [1.0.0]\n- Old\n')).toBe('');
    const extracted = extractUnreleasedSection(
      '# Changelog\n\n## [Unreleased]\n\n### Fixed\n- Item A (`src/a.ts`)\n\n## [1.0.0]\n- Old\n'
    );
    expect(extracted).toContain('Item A');
    expect(extracted).not.toContain('Old');
  });

  it('Virgin: omite warning en starter sin CHANGELOG.md, en <4 archivos, sin Git o ruta externa', async () => {
    // Starter without CHANGELOG.md
    const starterDir = path.join(tempDir, 'starter-proj');
    fs.mkdirSync(starterDir, { recursive: true });
    initGitRepoWithBaseline(starterDir, 'starter');
    for (const name of ['a.ts', 'b.ts', 'c.ts', 'd.ts']) {
      fs.writeFileSync(path.join(starterDir, 'src', name), `export const ${name[0]} = 2;\n`, 'utf8');
    }
    const starterRes = await certify11xGate(starterDir, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
    });
    expect(starterRes.gate_passed).toBe(true);
    expect(
      (starterRes.warnings ?? []).some((w) => w.includes(CHANGELOG_DETAIL_WARN_CODE))
    ).toBe(false);

    // < 4 code files changed -> 0 warnings
    const smallDir = path.join(tempDir, 'small-proj');
    fs.mkdirSync(smallDir, { recursive: true });
    initGitRepoWithBaseline(smallDir, 'standard');
    for (const name of ['a.ts', 'b.ts', 'c.ts']) {
      fs.writeFileSync(path.join(smallDir, 'src', name), `export const ${name[0]} = 2;\n`, 'utf8');
    }
    expect(checkChangelogDetailWarning(smallDir, path.join(smallDir, 'CHANGELOG.md'))).toEqual([]);

    // Non-git dir -> 0 warnings
    const noGitDir = path.join(tempDir, 'no-git');
    fs.mkdirSync(noGitDir, { recursive: true });
    fs.writeFileSync(path.join(noGitDir, 'CHANGELOG.md'), '## [Unreleased]\n', 'utf8');
    expect(checkChangelogDetailWarning(noGitDir, path.join(noGitDir, 'CHANGELOG.md'))).toEqual([]);

    // Parent fallback changelog outside projectPath -> 0 warnings
    expect(
      checkChangelogDetailWarning(smallDir, path.join(noGitDir, 'CHANGELOG.md'))
    ).toEqual([]);
  });

  it('Degraded + Nominal: emite [CHANGELOG-DETAIL-01] no bloqueante ante cambios >=4 sin detalle y 0 warnings con detalle técnico', async () => {
    const repo = path.join(tempDir, 'std-proj');
    fs.mkdirSync(repo, { recursive: true });
    initGitRepoWithBaseline(repo, 'standard');

    // Modify 4 code files without updating CHANGELOG.md
    for (const name of ['a.ts', 'b.ts', 'c.ts', 'd.ts']) {
      fs.writeFileSync(path.join(repo, 'src', name), `export const ${name[0]} = 10;\n`, 'utf8');
    }
    const noEntryRes = await certify11xGate(repo, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
    });
    expect(noEntryRes.gate_passed).toBe(true);
    expect(noEntryRes.check_statuses?.documentation_synced).toBe('PASSED');
    expect(
      (noEntryRes.warnings ?? []).some((w) => w.includes(CHANGELOG_DETAIL_WARN_CODE))
    ).toBe(true);

    // Update CHANGELOG.md without Keep a Changelog subsection -> warns non-blocking
    fs.writeFileSync(
      path.join(repo, 'CHANGELOG.md'),
      '# Changelog\n\n## [Unreleased]\n- Updated `src/a.ts` to fix bug.\n\n## [1.0.0] - 2026-12-01\n\n### Added\n- Baseline.\n',
      'utf8'
    );
    const noSubsecWarnings = checkChangelogDetailWarning(repo, path.join(repo, 'CHANGELOG.md'));
    expect(noSubsecWarnings).toHaveLength(1);
    expect(noSubsecWarnings[0]).toContain('Keep a Changelog');

    // Update CHANGELOG.md with ### Fixed but generic text lacking module/file refs -> warns
    fs.writeFileSync(
      path.join(repo, 'CHANGELOG.md'),
      '# Changelog\n\n## [Unreleased]\n\n### Fixed\n- Fixed several errors in the project.\n\n## [1.0.0] - 2026-12-01\n\n### Added\n- Baseline.\n',
      'utf8'
    );
    const vagueWarnings = checkChangelogDetailWarning(repo, path.join(repo, 'CHANGELOG.md'));
    expect(vagueWarnings).toHaveLength(1);
    expect(vagueWarnings[0]).toContain('referencias técnicas');

    // Nominal: rich Spanish/English Keep a Changelog block with module/file refs -> 0 warnings
    fs.writeFileSync(
      path.join(repo, 'CHANGELOG.md'),
      '# Changelog\n\n## [Unreleased]\n\n### Corregido\n- **Módulo core (`src/a.ts`, `src/b.ts`):** Se corrigió la validación de expiración y se verificó con unit tests.\n\n## [1.0.0] - 2026-12-01\n\n### Added\n- Baseline.\n',
      'utf8'
    );
    const richRes = await certify11xGate(repo, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
    });
    expect(richRes.gate_passed).toBe(true);
    expect(
      (richRes.warnings ?? []).some((w) => w.includes(CHANGELOG_DETAIL_WARN_CODE))
    ).toBe(false);

    // Clean tree fallback (HEAD~1..HEAD) with rich changelog -> 0 warnings
    git(repo, 'add', '-A');
    git(repo, 'commit', '-q', '-m', 'fix(core): harden validation across 4 modules');
    expect(checkChangelogDetailWarning(repo, path.join(repo, 'CHANGELOG.md'))).toEqual([]);
  });

  it('cubre CHANGELOG.md untracked nuevo, Buffer return en execFileSync y error de lectura seguro', () => {
    const repo = path.join(tempDir, 'untracked-cl');
    fs.mkdirSync(repo, { recursive: true });
    initGitRepoWithBaseline(repo, 'starter');
    for (const name of ['a.ts', 'b.ts', 'c.ts', 'd.ts']) {
      fs.writeFileSync(path.join(repo, 'src', name), `export const ${name[0]} = 3;\n`, 'utf8');
    }
    const clPath = path.join(repo, 'CHANGELOG.md');
    fs.writeFileSync(
      clPath,
      '# Changelog\n\n## [Unreleased]\n\n### Added\n- Added `src/a.ts` support.\n',
      'utf8'
    );
    expect(checkChangelogDetailWarning(repo, clPath)).toEqual([]);

    // Non-string Buffer output from custom execFn
    const fakeExec = ((_cmd: string, args: readonly string[]) => {
      if (args.includes('--name-only') && args.includes('HEAD')) {
        return Buffer.from('src/a.ts\nsrc/b.ts\nsrc/c.ts\nsrc/d.ts\n');
      }
      if (args.includes('-U0')) {
        return Buffer.from('+## [Unreleased]\n+### Added\n+- Added `src/a.ts` support.\n');
      }
      return Buffer.from('');
    }) as unknown as typeof execFileSync;
    expect(checkChangelogDetailWarning(repo, clPath, fakeExec)).toEqual([]);

    // Unreadable CHANGELOG.md fails open (non-blocking)
    const dirAsFile = path.join(repo, 'fake-cl-dir');
    fs.mkdirSync(dirAsFile, { recursive: true });
    expect(checkChangelogDetailWarning(repo, dirAsFile, fakeExec)).toEqual([]);

    // External CHANGELOG.md path with >= 4 changed code files returns [] safely
    const externalCl = path.join(tempDir, 'outside-changelog.md');
    fs.writeFileSync(externalCl, '# Changelog\n\n## [Unreleased]\n', 'utf8');
    expect(checkChangelogDetailWarning(repo, externalCl, fakeExec)).toEqual([]);

    // Direct evaluateChangelogDetailContent: non-KAC subsection, bare filename ref, unknown ext, comment-only
    expect(
      evaluateChangelogDetailContent(4, '### Notes\n- Updated auth.ts\n', ['- Updated auth.ts'])
    ).toHaveLength(1);
    expect(
      evaluateChangelogDetailContent(4, '### Fixed\n- Updated auth.ts directly.\n', [
        '- Updated auth.ts directly.',
      ])
    ).toEqual([]);
    expect(
      evaluateChangelogDetailContent(4, '### Fixed\n- Updated notes.xyz only.\n', [
        '- Updated notes.xyz only.',
      ])
    ).toHaveLength(1);
    expect(
      evaluateChangelogDetailContent(4, '### Fixed\n<!-- note -->\n', ['<!-- note -->'])
    ).toHaveLength(1);
  });
});
