// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import { resolveExplicitGitRoot } from '../services/qa-evidence.js';
import { resolveSafeChildPath } from '../services/github-fetcher.js';
import type { GateCheckStatus } from '../types.js';
import { reportDebugCatchError } from '../utils/diagnosticFormatter.js';
import { CANONICAL_IGNORED_DIRS } from '../utils/ignoredDirs.js';

export interface ExecModeParityOutcome {
  readonly passed: boolean;
  readonly status: GateCheckStatus;
  readonly blockers: string[];
}

interface StagedBlobEntry {
  readonly mode: string;
  readonly relPath: string;
}

const GIT_CMD = 'git';
const UTF8 = 'utf8' as const;
const GIT_EXEC_MODE = '100755';
const GIT_NON_EXEC_MODE = '100644';
const AGENTS_PREFIX = '.agents/';
const AGENTS_SCRIPTS_PREFIX = '.agents/scripts/';
const SCRIPTS_PREFIX = 'scripts/';
const HARNESS_PREFIX = 'harness/';
const BENCHMARKS_PREFIX = 'benchmarks/';
const DOCKER_ENTRYPOINT_MARKER = 'docker-entrypoint';
const RULE_ID = 'QA-GIT-MODE-01';
const SHEBANG_HASH = 0x23;
const SHEBANG_BANG = 0x21;
const EXEC_BITS_MASK = 0o111;

const EXTRA_EXCLUDED_SEGMENTS: ReadonlyArray<string> = [
  'tests',
  'test',
  '__tests__',
  'e2e',
  'fixtures',
  'fixture',
  'example',
  'examples',
  'propuestas',
  'reports',
  'playwright-report',
  'coverage_report',
  '.bats-battery',
  'cypress',
];

const EXCLUDED_SEGMENTS: ReadonlySet<string> = new Set([
  ...CANONICAL_IGNORED_DIRS,
  ...EXTRA_EXCLUDED_SEGMENTS,
]);

const NON_OPERATIONAL_SUFFIX_RE =
  /\.(?:example|bak|orig|rej|swp|swo|swn|tmp|log|11x-backup|11x-incoming)$/i;

function normalizeRelPosix(raw: string): string {
  return raw.replace(/\\/g, '/').replace(/^\.\//, '');
}

function isExcludedPath(norm: string): boolean {
  if (norm.endsWith('~') || NON_OPERATIONAL_SUFFIX_RE.test(norm)) {
    return true;
  }
  if (norm.startsWith(AGENTS_PREFIX) && !norm.startsWith(AGENTS_SCRIPTS_PREFIX)) {
    return true;
  }
  const segments = norm.split('/').filter((seg) => seg.length > 0);
  return segments.some((seg) => EXCLUDED_SEGMENTS.has(seg));
}

function isDockerEntrypointPath(norm: string): boolean {
  return path.posix.basename(norm).includes(DOCKER_ENTRYPOINT_MARKER);
}

export function isCandidateOperationalScriptPath(relPosix: string): boolean {
  const norm = normalizeRelPosix(relPosix);
  if (!norm || norm.endsWith('/') || isExcludedPath(norm)) {
    return false;
  }
  if (isDockerEntrypointPath(norm) || norm.endsWith('.sh')) {
    return true;
  }
  const baseName = path.posix.basename(norm);
  if (baseName.startsWith('_')) {
    return false;
  }
  const inScriptsDir =
    norm.startsWith(AGENTS_SCRIPTS_PREFIX) ||
    norm.startsWith(SCRIPTS_PREFIX) ||
    norm.startsWith(HARNESS_PREFIX) ||
    norm.startsWith(BENCHMARKS_PREFIX);
  return inScriptsDir && (norm.endsWith('.py') || norm.endsWith('.mjs') || norm.endsWith('.js'));
}

export function parseLsFilesStageOutput(raw: string): StagedBlobEntry[] {
  const byPath = new Map<string, StagedBlobEntry>();
  for (const record of raw.split('\0')) {
    const tabIdx = record.indexOf('\t');
    if (tabIdx <= 0) {
      continue;
    }
    const meta = record.slice(0, tabIdx);
    const spaceIdx = meta.indexOf(' ');
    const mode = spaceIdx > 0 ? meta.slice(0, spaceIdx) : '';
    if (mode !== GIT_NON_EXEC_MODE && mode !== GIT_EXEC_MODE) {
      continue;
    }
    const relPath = normalizeRelPosix(record.slice(tabIdx + 1));
    if (relPath) {
      byPath.set(relPath, { mode, relPath });
    }
  }
  return Array.from(byPath.values()).sort((a, b) => a.relPath.localeCompare(b.relPath));
}

function fileHasShebang(absPath: string): boolean {
  let fd: number | undefined;
  try {
    fd = fs.openSync(absPath, 'r');
    const buf = Buffer.alloc(2);
    const bytesRead = fs.readSync(fd, buf, 0, 2, 0);
    return bytesRead === 2 && buf[0] === SHEBANG_HASH && buf[1] === SHEBANG_BANG;
  } catch (err: unknown) {
    reportDebugCatchError(`certifyExecModeParity.fileHasShebang(${absPath})`, err);
    return false;
  } finally {
    if (fd !== undefined) {
      fs.closeSync(fd);
    }
  }
}

function formatModeBlocker(
  relPath: string,
  gitMode: string,
  badGitMode: boolean,
  badDiskMode: boolean
): string {
  const remediation = `Fix: chmod +x "${relPath}" && git update-index --chmod=+x "${relPath}".`;
  if (badGitMode && badDiskMode) {
    return `[${RULE_ID}] Executable script without 100755 in Git index (${gitMode}) and missing +x on disk: '${relPath}'. ${remediation}`;
  }
  if (badGitMode) {
    return `[${RULE_ID}] Executable script without 100755 in Git index (${gitMode}): '${relPath}'. ${remediation}`;
  }
  return `[${RULE_ID}] Executable script missing +x permission on disk: '${relPath}'. ${remediation}`;
}

function inspectStagedScriptEntry(
  gitRoot: string,
  entry: StagedBlobEntry,
  checkDiskExec: boolean
): string | null {
  if (!isCandidateOperationalScriptPath(entry.relPath)) {
    return null;
  }
  let absPath: string;
  let stat: fs.Stats;
  try {
    absPath = resolveSafeChildPath(gitRoot, entry.relPath);
    stat = fs.lstatSync(absPath);
  } catch {
    return null;
  }
  if (!stat.isFile()) {
    return null;
  }
  if (!isDockerEntrypointPath(entry.relPath) && !fileHasShebang(absPath)) {
    return null;
  }
  const badGitMode = entry.mode !== GIT_EXEC_MODE;
  const badDiskMode = checkDiskExec && (stat.mode & EXEC_BITS_MASK) === 0;
  if (!badGitMode && !badDiskMode) {
    return null;
  }
  return formatModeBlocker(entry.relPath, entry.mode, badGitMode, badDiskMode);
}

export function checkExecutableScriptsModeParity(
  projectPath: string,
  execFileSyncFn: typeof execFileSync = execFileSync,
  platform: NodeJS.Platform = process.platform
): ExecModeParityOutcome {
  const gitRoot = resolveExplicitGitRoot(projectPath);
  if (!gitRoot) {
    return { passed: false, status: 'SKIPPED', blockers: [] };
  }

  const subRel = normalizeRelPosix(path.relative(gitRoot, path.resolve(projectPath)));
  const lsArgs = [
    '-c',
    `safe.directory=${gitRoot}`,
    '-c',
    'core.quotepath=false',
    'ls-files',
    '-z',
    '--stage',
    ...(subRel && !subRel.startsWith('..') ? ['--', subRel] : []),
  ];

  let lsOut: string;
  try {
    lsOut = String(
      execFileSyncFn(GIT_CMD, lsArgs, {
        cwd: gitRoot,
        encoding: UTF8,
        stdio: ['ignore', 'pipe', 'ignore'],
      })
    );
  } catch (err: unknown) {
    reportDebugCatchError('certifyExecModeParity.checkExecutableScriptsModeParity', err);
    return { passed: false, status: 'SKIPPED', blockers: [] };
  }

  const checkDiskExec = platform !== 'win32';
  const blockers: string[] = [];
  for (const entry of parseLsFilesStageOutput(lsOut)) {
    const blocker = inspectStagedScriptEntry(gitRoot, entry, checkDiskExec);
    if (blocker) {
      blockers.push(blocker);
    }
  }

  return {
    passed: blockers.length === 0,
    status: blockers.length === 0 ? 'PASSED' : 'FAILED',
    blockers,
  };
}
