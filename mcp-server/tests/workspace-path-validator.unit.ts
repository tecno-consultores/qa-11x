// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  WorkspacePathValidationError,
  normalizeForMatch,
  resolveSafeProjectPath,
} from '../src/security/workspacePathValidator.js';
import { validateV2ToolWorkspaceArgs } from '../src/server/v2Registry.js';
import { bootstrapOrMerge11x } from '../src/tools/bootstrap-merge.js';
import { defaultGraphifyBuilder } from '../src/tools/blast-radius.js';
import { assertNoSymlinkBetween } from '../src/tools/ecosystem-specs/projectDiscovery.js';
import { writeTextAtomicSafe } from '../src/tools/ecosystem-specs/atomicWriter.js';
import { GitHubFetcher } from '../src/services/github-fetcher.js';

describe('workspacePathValidator (F2.5 SEC-PATH-01)', () => {
  let tmpSubDir: string;
  let origVitest: string | undefined;
  let origNodeEnv: string | undefined;
  let origWorkspaceRoots: string | undefined;

  beforeEach(() => {
    tmpSubDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sec-path-val-'));
    origVitest = process.env.VITEST;
    origNodeEnv = process.env.NODE_ENV;
    origWorkspaceRoots = process.env.QA11X_WORKSPACE_ROOTS;
  });

  afterEach(() => {
    vi.restoreAllMocks();
    if (origVitest === undefined) {
      delete process.env.VITEST;
    } else {
      process.env.VITEST = origVitest;
    }
    if (origNodeEnv === undefined) {
      delete process.env.NODE_ENV;
    } else {
      process.env.NODE_ENV = origNodeEnv;
    }
    if (origWorkspaceRoots === undefined) {
      delete process.env.QA11X_WORKSPACE_ROOTS;
    } else {
      process.env.QA11X_WORKSPACE_ROOTS = origWorkspaceRoots;
    }
    fs.rmSync(tmpSubDir, { recursive: true, force: true });
  });

  it('rechaza entradas vacías, bytes NUL y segmentos de traversal .. (incluyendo NFKC y backslash)', () => {
    for (const invalid of [
      '',
      '   ',
      'proj\0evil',
      '..',
      '../outside',
      'sub/../outside',
      'sub\\..\\outside',
      'sub/..',
      '\uFF0E\uFF0E/outside',
    ]) {
      expect(() => resolveSafeProjectPath(invalid)).toThrow(WorkspacePathValidationError);
    }

    const err = new WorkspacePathValidationError('custom');
    expect(err).toBeInstanceOf(Error);
    expect(err.name).toBe('WorkspacePathValidationError');
  });

  it('permite nombres legítimos con puntos que no son segmentos ..', () => {
    const dotDir = path.join(tmpSubDir, 'my..project');
    fs.mkdirSync(dotDir, { recursive: true });
    expect(resolveSafeProjectPath(dotDir)).toBe(fs.realpathSync(dotDir));

    const hiddenDot = path.join(tmpSubDir, '..hidden');
    fs.mkdirSync(hiddenDot, { recursive: true });
    expect(resolveSafeProjectPath(hiddenDot)).toBe(fs.realpathSync(hiddenDot));
  });

  it('rechaza rutas críticas del sistema, raíz /, raíz de tmpdir y raíz $HOME', () => {
    for (const sysPath of [
      '/',
      '/etc',
      '/etc/passwd',
      '/usr/bin',
      '/var/log/syslog',
      '/bin',
      '/sbin',
      '/proc',
      '/sys',
      '/dev',
      '/boot',
      '/root',
      '/lib',
      '/lib64',
      '/System/Library',
      '/Library/Preferences',
      os.tmpdir(),
      `${os.tmpdir()}/`,
      os.homedir(),
    ]) {
      expect(() => resolveSafeProjectPath(sysPath)).toThrow(WorkspacePathValidationError);
    }
  });

  it('rechaza colisiones de prefijo como /tmp-evil y permite subdirectorios bajo tmpdir estilo macOS (/var/tmp)', () => {
    expect(() => resolveSafeProjectPath('/tmp-evil/project')).toThrow(WorkspacePathValidationError);

    vi.spyOn(os, 'tmpdir').mockReturnValue('/var/tmp');
    const resolvedMacLike = resolveSafeProjectPath('/var/tmp/macos-like-proj');
    expect(resolvedMacLike).toBe(path.join(fs.realpathSync('/var/tmp'), 'macos-like-proj'));
    expect(() => resolveSafeProjectPath('/var/tmp')).toThrow(WorkspacePathValidationError);
    expect(() => resolveSafeProjectPath('/var/log')).toThrow(WorkspacePathValidationError);
  });

  it('tolera fallos o cadena vacía de os.homedir() sin romper la validación', () => {
    vi.spyOn(os, 'homedir').mockReturnValueOnce('/home/qa-validator-home');
    expect(() => resolveSafeProjectPath('/home/qa-validator-home')).toThrow(
      WorkspacePathValidationError
    );

    vi.spyOn(os, 'homedir').mockImplementationOnce(() => {
      throw new Error('ENOENT');
    });
    expect(resolveSafeProjectPath(tmpSubDir)).toBe(fs.realpathSync(tmpSubDir));

    vi.spyOn(os, 'homedir').mockReturnValueOnce('');
    expect(resolveSafeProjectPath(tmpSubDir)).toBe(fs.realpathSync(tmpSubDir));

    // SEG-07: block sensitive $HOME subdirectories even when cwd=$HOME
    const fakeHome = path.join(tmpSubDir, 'fake-home');
    for (const sub of ['.ssh', '.aws', '.gnupg', '.kube']) {
      fs.mkdirSync(path.join(fakeHome, sub), { recursive: true });
    }
    vi.spyOn(os, 'homedir').mockReturnValue(fakeHome);
    vi.spyOn(process, 'cwd').mockReturnValue(fakeHome);
    for (const sub of ['.ssh', '.aws', '.gnupg', '.kube']) {
      expect(() => resolveSafeProjectPath(path.join(fakeHome, sub))).toThrow(
        WorkspacePathValidationError
      );
    }
  });

  it('aplica contención estricta en cwd, QA11X_WORKSPACE_ROOTS y solo tmpdir en tests', () => {
    expect(resolveSafeProjectPath(process.cwd())).toBe(fs.realpathSync(process.cwd()));

    // Padre de mcp-server (cuando cwd es mcp-server) NO está permitido sin QA11X_WORKSPACE_ROOTS
    const parentOfCwd = path.dirname(fs.realpathSync(process.cwd()));
    delete process.env.VITEST;
    process.env.NODE_ENV = 'production';
    delete process.env.QA11X_WORKSPACE_ROOTS;

    expect(() => resolveSafeProjectPath(parentOfCwd)).toThrow(WorkspacePathValidationError);
    expect(() => resolveSafeProjectPath(tmpSubDir)).toThrow(WorkspacePathValidationError);

    // [CON-13] NODE_ENV=test sin VITEST ni opt-in explícito YA NO habilita /tmp/*
    process.env.NODE_ENV = 'test';
    delete process.env.QA11X_ALLOW_TEST_TMP_ROOT;
    expect(() => resolveSafeProjectPath(tmpSubDir)).toThrow(WorkspacePathValidationError);

    // Opt-in explícito QA11X_ALLOW_TEST_TMP_ROOT=1 sí habilita subdirectorios bajo tmpdir
    process.env.QA11X_ALLOW_TEST_TMP_ROOT = '1';
    expect(resolveSafeProjectPath(tmpSubDir)).toBe(fs.realpathSync(tmpSubDir));
    delete process.env.QA11X_ALLOW_TEST_TMP_ROOT;

    // VITEST=true con NODE_ENV=production también habilita subdirectorios bajo tmpdir
    process.env.VITEST = 'true';
    process.env.NODE_ENV = 'production';
    expect(resolveSafeProjectPath(tmpSubDir)).toBe(fs.realpathSync(tmpSubDir));

    // En producción, QA11X_WORKSPACE_ROOTS habilita raíces válidas e ignora inexistentes
    delete process.env.VITEST;
    process.env.NODE_ENV = 'production';
    const nonexistentRoot = path.join(tmpSubDir, 'does-not-exist-root');
    process.env.QA11X_WORKSPACE_ROOTS = ` ${nonexistentRoot} ${path.delimiter} ${tmpSubDir} `;
    const nested = path.join(tmpSubDir, 'allowed-nested');
    fs.mkdirSync(nested, { recursive: true });
    expect(resolveSafeProjectPath(nested)).toBe(fs.realpathSync(nested));

    process.env.QA11X_WORKSPACE_ROOTS = '/';
    expect(() => resolveSafeProjectPath('/custom-workspace-leaf')).toThrow(WorkspacePathValidationError);
  });

  it('resuelve symlinks y bloquea escapes por symlink o hojas inexistentes cuando allowNonExistentLeaf=false', () => {
    const symlinkToEtc = path.join(tmpSubDir, 'link-etc');
    fs.symlinkSync('/etc', symlinkToEtc);
    expect(() => resolveSafeProjectPath(symlinkToEtc)).toThrow(WorkspacePathValidationError);
    expect(() => resolveSafeProjectPath(path.join(symlinkToEtc, 'nonexistent-leaf'))).toThrow(
      WorkspacePathValidationError
    );

    const missingLeaf = path.join(tmpSubDir, 'missing', 'leaf');
    expect(resolveSafeProjectPath(missingLeaf)).toBe(
      path.join(fs.realpathSync(tmpSubDir), 'missing', 'leaf')
    );
    expect(() => resolveSafeProjectPath(missingLeaf, { allowNonExistentLeaf: false })).toThrow(
      WorkspacePathValidationError
    );
    expect(resolveSafeProjectPath(tmpSubDir, { allowNonExistentLeaf: false })).toBe(
      fs.realpathSync(tmpSubDir)
    );
  });

  it('cubre fallback cuando fs.existsSync devuelve false hasta la raíz del sistema', () => {
    const existsSpy = vi.spyOn(fs, 'existsSync');
    existsSpy.mockReturnValue(false);
    expect(() => resolveSafeProjectPath('/unmounted/missing/path')).toThrow(
      WorkspacePathValidationError
    );

    const lockedParent = path.join(tmpSubDir, 'locked-parent');
    const lockedTmp = path.join(lockedParent, 'nested-tmp');
    const tmpLeaf = path.join(lockedParent, 'unresolvable-node');
    fs.mkdirSync(tmpLeaf, { recursive: true });
    fs.mkdirSync(lockedTmp, { recursive: true });
    const prevTmpDir = process.env.TMPDIR;
    fs.chmodSync(lockedParent, 0o600);
    process.env.TMPDIR = lockedTmp;
    try {
      expect(() => resolveSafeProjectPath(tmpLeaf)).toThrow(/No se pudo resolver de forma segura/);
    } finally {
      if (prevTmpDir === undefined) {
        delete process.env.TMPDIR;
      } else {
        process.env.TMPDIR = prevTmpDir;
      }
      fs.chmodSync(lockedParent, 0o700);
    }
  });

  it('excluye cwd "/" de raíces permitidas, tolera realpathSync fallido e indica QA11X_WORKSPACE_ROOTS en error', () => {
    delete process.env.VITEST;
    process.env.NODE_ENV = 'production';
    delete process.env.QA11X_WORKSPACE_ROOTS;

    const cwdSpy = vi.spyOn(process, 'cwd').mockReturnValue('/');
    expect(() => resolveSafeProjectPath('/opt/outside-project')).toThrow(/QA11X_WORKSPACE_ROOTS/);

    cwdSpy.mockReturnValue('/nonexistent-cwd-11x');
    expect(() => resolveSafeProjectPath('/opt/outside-project')).toThrow(
      WorkspacePathValidationError
    );
  });

  it('detecta y bloquea enlaces simbólicos colgantes fuera del límite y ciclos ELOOP', () => {
    const danglingLink = path.join(tmpSubDir, 'dangling-etc-link');
    fs.symlinkSync('/etc/nonexistent-qa11x-target', danglingLink);
    expect(() => resolveSafeProjectPath(danglingLink)).toThrow(WorkspacePathValidationError);
    expect(() => resolveSafeProjectPath(path.join(danglingLink, 'nested'))).toThrow(
      WorkspacePathValidationError
    );

    const loopA = path.join(tmpSubDir, 'loop-a');
    const loopB = path.join(tmpSubDir, 'loop-b');
    fs.symlinkSync(loopB, loopA);
    fs.symlinkSync(loopA, loopB);
    expect(() => resolveSafeProjectPath(loopA)).toThrow(/ELOOP/i);

    const prevTmpDir = process.env.TMPDIR;
    process.env.TMPDIR = loopA;
    try {
      expect(resolveSafeProjectPath(process.cwd())).toBe(fs.realpathSync(process.cwd()));
    } finally {
      if (prevTmpDir === undefined) {
        delete process.env.TMPDIR;
      } else {
        process.env.TMPDIR = prevTmpDir;
      }
    }
  });

  it('cierra las 4 brechas SEC-PATH-01 de R-005 (v2Registry, bootstrap-merge dryRun, blast-radius graphify-out, assertNoSymlinkBetween y atomicWriter)', async () => {
    const wsA = path.join(tmpSubDir, 'ws-a');
    const wsB = path.join(tmpSubDir, 'ws-b');
    fs.mkdirSync(wsA, { recursive: true });
    fs.mkdirSync(wsB, { recursive: true });

    // 1. Absolute targetDir outside workspaceRoot must throw WorkspacePathValidationError
    expect(() =>
      validateV2ToolWorkspaceArgs({ workspaceRoot: wsA, targetDir: wsB })
    ).toThrow(WorkspacePathValidationError);

    // 2. remediationSubdir and spec_path traversal must throw WorkspacePathValidationError
    expect(() =>
      validateV2ToolWorkspaceArgs({ workspaceRoot: wsA, remediationSubdir: '../../escape' })
    ).toThrow(WorkspacePathValidationError);
    expect(() =>
      validateV2ToolWorkspaceArgs({ project_path: wsA, spec_path: '../../etc/passwd.md' })
    ).toThrow(WorkspacePathValidationError);

    // 3. assertNoSymlinkBetween must fail-closed (throw) when candidateAbs escapes rootReal
    expect(() => assertNoSymlinkBetween(fs.realpathSync(wsA), fs.realpathSync(wsB))).toThrow(
      WorkspacePathValidationError
    );

    // 4. writeTextAtomicSafe must reject target outside workspaceReal
    expect(() =>
      writeTextAtomicSafe(fs.realpathSync(wsA), path.join(fs.realpathSync(wsB), 'pwn.txt'), 'x')
    ).toThrow(WorkspacePathValidationError);

    // 5. bootstrapOrMerge11x must reject symlink AGENTS.md even when dryRun=true BEFORE reading it
    const secretOutside = path.join(wsB, 'secret.txt');
    fs.writeFileSync(secretOutside, 'TOP_SECRET', 'utf8');
    fs.symlinkSync(secretOutside, path.join(wsA, 'AGENTS.md'));
    const mockBundleRoot = path.join(tmpSubDir, 'mock-blueprints');
    fs.mkdirSync(path.join(mockBundleRoot, 'python'), { recursive: true });
    const dummyMakefile = '# python makefile\n';
    fs.writeFileSync(path.join(mockBundleRoot, 'python', 'Makefile.example'), dummyMakefile, 'utf8');
    const dummySha = (await import('node:crypto'))
      .createHash('sha256')
      .update(dummyMakefile)
      .digest('hex');
    fs.writeFileSync(
      path.join(mockBundleRoot, 'manifest.json'),
      JSON.stringify({
        schema_version: '1.0.0',
        blueprint_version: '3.19.0',
        common_files: [],
        agent_governance_files: [],
        stacks: {
          python: {
            description: 'Python',
            files: [
              {
                path: 'python/Makefile.example',
                target_name: 'Makefile',
                merge_strategy: 'copy_if_missing',
                sha256: dummySha,
              },
            ],
          },
        },
      }),
      'utf8'
    );
    const fetcher = new GitHubFetcher({ localOverridePath: mockBundleRoot });
    await expect(
      bootstrapOrMerge11x(wsA, 'python', true, { fetcher })
    ).rejects.toThrow(/symlink|SEC-PATH-01/i);

    // 6. defaultGraphifyBuilder must reject symlink graphify-out before mounting RW into Docker
    const wsC = path.join(tmpSubDir, 'ws-c');
    fs.mkdirSync(wsC, { recursive: true });
    fs.symlinkSync(wsB, path.join(wsC, 'graphify-out'));
    let dockerCalled = false;
    await expect(
      defaultGraphifyBuilder(wsC, ((_cmd: string, _args: readonly string[], _opts: unknown, cb: (e: Error | null) => void) => {
        dockerCalled = true;
        cb(null);
      }) as never)
    ).rejects.toThrow(WorkspacePathValidationError);
    expect(dockerCalled).toBe(false);
  });

  it('QA-01: mata mutantes en bytes NUL, raíces / / tmpdir / home, QA11X_WORKSPACE_ROOTS y fallback HOME', () => {
    // 1. Bytes NUL rechazados explícitamente
    expect(() => resolveSafeProjectPath(`${tmpSubDir}\0bad`)).toThrow(/NUL/);

    // 2. Raíz del sistema '/' y raíz exacta de os.tmpdir() rechazadas explícitamente
    expect(() => resolveSafeProjectPath('/')).toThrow(WorkspacePathValidationError);
    expect(() => resolveSafeProjectPath(os.tmpdir())).toThrow(/temporal/);

    // 3. Raíz /etc/passwd rechazada aunque cwd sea '/'
    expect(() => resolveSafeProjectPath('/etc')).toThrow(/crítica del sistema/);

    // 4. normalizeForMatch con caseInsensitive=true y false
    expect(normalizeForMatch('C:\\Windows\\System32', true)).toBe('c:/windows/system32');
    expect(normalizeForMatch('A\\B\\C', false)).toBe('A/B/C');

    // 5. homedir() lanzando error no rompe validación de rutas válidas en tmpdir
    const homeSpy = vi.spyOn(os, 'homedir').mockImplementation(() => {
      throw new Error('no passwd entry');
    });
    expect(resolveSafeProjectPath(tmpSubDir)).toBe(fs.realpathSync(tmpSubDir));
    homeSpy.mockRestore();

    // 6. En producción sin VITEST ni NODE_ENV=test, tmpdir no está auto-permitido si cwd difiere
    delete process.env.VITEST;
    process.env.NODE_ENV = 'production';
    delete process.env.QA11X_WORKSPACE_ROOTS;
    const cwdSpy = vi.spyOn(process, 'cwd').mockReturnValue('/opt/unrelated-root');
    expect(() => resolveSafeProjectPath(tmpSubDir)).toThrow(/workspaces permitidos/);
    cwdSpy.mockRestore();
  });
});
