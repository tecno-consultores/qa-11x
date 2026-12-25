// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  extractPathsFromPorcelainLine,
  resolveExplicitGitRoot,
} from '../services/qa-evidence.js';
import { resolveSafeChildPath } from '../services/github-fetcher.js';
import type { GateCheckStatus } from '../types.js';
import { reportDebugCatchError } from '../utils/diagnosticFormatter.js';
import { CANONICAL_IGNORED_DIRS } from '../utils/ignoredDirs.js';

export interface IgnoredTestsParityOutcome {
  readonly passed: boolean;
  readonly status: GateCheckStatus;
  readonly blockers: string[];
}

interface CheckIgnoreMatch {
  readonly source: string;
  readonly lineNum: number;
  readonly pattern: string;
  readonly matchedPath: string;
}

const GITIGNORE_EXEMPT_PRAGMA = 'qa-gitignore-test-ok';
const MAX_IGNORED_DIR_WALK_DEPTH = 6;
const GIT_CMD = 'git';
const UTF8 = 'utf8' as const;

const EXTRA_NON_SOURCE_IGNORED_DIRS: ReadonlyArray<string> = [
  '.agents',
  'reports',
  'playwright-report',
  'blob-report',
  'allure-results',
  'allure-report',
  'lhci-reports',
  'psi-reports',
  'coverage_report',
  'nginx-logs',
  'prometheus_data',
  'wdio-logs',
  'errorShots',
  'pacts',
  'pact',
  'propuestas',
  '.lighthouseci',
  '.lhcache',
  '.bats-battery',
  'kcov-merged',
  '.deepeval',
  '.promptfoo',
  '.allure',
  '.vite',
  '.parcel-cache',
  'storybook-static',
  'cypress',
  '.vscode',
  '.idea',
  '.antigravity',
];

const IGNORED_NON_SOURCE_DIRS: ReadonlySet<string> = new Set([
  ...CANONICAL_IGNORED_DIRS,
  ...EXTRA_NON_SOURCE_IGNORED_DIRS,
]);

const BACKUP_SUFFIX_RE = /\.(?:bak|orig|rej|swp|swo|swn|tmp|log|11x-backup|11x-incoming)$/i;
const TEST_OR_SCRIPT_EXT_RE = /\.(?:bats|feature|sh)$/i;
const TAGGED_TEST_FILE_RE = /\.(?:unit|int|spec|test|e2e)\.(?:py|ts|tsx|js|jsx|mjs|cjs|vue|svelte)$/i;
const POLYGLOT_TEST_SUFFIX_RE =
  /(?:_test\.(?:py|go|dart|rs|rego)|\.tftest\.(?:hcl|json)|Test\.php|(?:Test|Tests|IT|ITCase)\.(?:java|kt)|(?:Test|Tests)\.cs)$/;
const PREFIX_TEST_FILE_RE = /^test_[^/]+\.(?:py|php)$/;

function normalizeRelPosix(raw: string): string {
  return raw.replace(/\\/g, '/').replace(/^\.\//, '');
}

function isIgnoredNonSourceSegment(segment: string): boolean {
  return IGNORED_NON_SOURCE_DIRS.has(segment) || segment.startsWith('.wdio-');
}

function hasIgnoredNonSourceSegment(relPosix: string): boolean {
  const segments = relPosix.split('/').filter((seg) => seg.length > 0);
  return segments.some((seg) => isIgnoredNonSourceSegment(seg));
}

function isRustTestsDirFile(relPosix: string): boolean {
  return relPosix.endsWith('.rs') && (relPosix.startsWith('tests/') || relPosix.includes('/tests/'));
}

export function isCandidateTestOrScriptPath(relPosix: string): boolean {
  const norm = normalizeRelPosix(relPosix);
  if (!norm || norm.endsWith('/') || hasIgnoredNonSourceSegment(norm)) {
    return false;
  }
  if (norm.endsWith('~') || BACKUP_SUFFIX_RE.test(norm)) {
    return false;
  }
  const baseName = path.posix.basename(norm);
  return (
    TEST_OR_SCRIPT_EXT_RE.test(norm) ||
    TAGGED_TEST_FILE_RE.test(norm) ||
    POLYGLOT_TEST_SUFFIX_RE.test(norm) ||
    PREFIX_TEST_FILE_RE.test(baseName) ||
    isRustTestsDirFile(norm)
  );
}

function readDirectoryEntriesSafe(fullDir: string): fs.Dirent[] {
  try {
    return fs.readdirSync(fullDir, { withFileTypes: true });
  } catch (err: unknown) {
    reportDebugCatchError(`certifyGitignoreParity.readDirectoryEntriesSafe(${fullDir})`, err);
    return [];
  }
}

function stripTrailingSlashes(raw: string): string {
  let end = raw.length;
  while (end > 0 && raw[end - 1] === '/') {
    end -= 1;
  }
  return raw.slice(0, end);
}

function collectFilesInIgnoredDir(
  gitRoot: string,
  cleanDir: string,
  depth = 0
): string[] {
  if (depth > MAX_IGNORED_DIR_WALK_DEPTH) {
    return [];
  }
  const fullDir = path.join(gitRoot, cleanDir);
  const collected: string[] = [];
  for (const entry of readDirectoryEntriesSafe(fullDir)) {
    if (entry.isSymbolicLink() || isIgnoredNonSourceSegment(entry.name)) {
      continue;
    }
    const childRel = `${cleanDir}/${entry.name}`;
    if (entry.isDirectory()) {
      collected.push(...collectFilesInIgnoredDir(gitRoot, childRel, depth + 1));
    } else if (entry.isFile() && isCandidateTestOrScriptPath(childRel)) {
      collected.push(childRel);
    }
  }
  return collected;
}

function addIgnoredPathCandidates(
  gitRoot: string,
  rawPath: string,
  found: Set<string>
): void {
  const norm = normalizeRelPosix(rawPath);
  if (!norm || hasIgnoredNonSourceSegment(norm)) {
    return;
  }
  if (norm.endsWith('/')) {
    const cleanDir = stripTrailingSlashes(norm);
    if (!cleanDir) {
      return;
    }
    for (const nested of collectFilesInIgnoredDir(gitRoot, cleanDir)) {
      found.add(nested);
    }
    return;
  }
  if (isCandidateTestOrScriptPath(norm)) {
    found.add(norm);
  }
}

export function collectIgnoredTestCandidates(
  gitRoot: string,
  statusOutput: string
): string[] {
  const found = new Set<string>();
  for (const line of statusOutput.split(/\r?\n/)) {
    if (!line.startsWith('!! ')) {
      continue;
    }
    for (const rawPath of extractPathsFromPorcelainLine(line)) {
      addIgnoredPathCandidates(gitRoot, rawPath, found);
    }
  }
  return Array.from(found).sort((a, b) => a.localeCompare(b));
}

function isRepoGitignoreSource(sourcePath: string): boolean {
  const norm = sourcePath.replace(/\\/g, '/').trim();
  if (!norm || norm.startsWith('/') || path.isAbsolute(sourcePath) || norm.startsWith('.git/')) {
    return false;
  }
  return norm === '.gitignore' || norm.endsWith('/.gitignore');
}

function parseCheckIgnoreLine(rawLine: string): CheckIgnoreMatch | null {
  const tabIdx = rawLine.indexOf('\t');
  if (tabIdx <= 0) {
    return null;
  }
  const meta = rawLine.slice(0, tabIdx);
  const matchedPath = normalizeRelPosix(rawLine.slice(tabIdx + 1).trim());
  const firstColon = meta.indexOf(':');
  if (firstColon <= 0) {
    return null;
  }
  const secondColon = meta.indexOf(':', firstColon + 1);
  if (secondColon <= firstColon + 1) {
    return null;
  }
  const lineNum = Number.parseInt(meta.slice(firstColon + 1, secondColon), 10);
  if (!Number.isFinite(lineNum) || lineNum < 1 || !matchedPath) {
    return null;
  }
  return {
    source: meta.slice(0, firstColon),
    lineNum,
    pattern: meta.slice(secondColon + 1),
    matchedPath,
  };
}

function readGitignoreLinesCached(
  gitRoot: string,
  sourceRel: string,
  cache: Map<string, string[] | null>
): string[] | null {
  if (cache.has(sourceRel)) {
    return cache.get(sourceRel) ?? null;
  }
  try {
    const absPath = resolveSafeChildPath(gitRoot, sourceRel);
    const lines = fs.readFileSync(absPath, UTF8).split(/\r?\n/);
    cache.set(sourceRel, lines);
    return lines;
  } catch (err: unknown) {
    reportDebugCatchError(`certifyGitignoreParity.readGitignoreLinesCached(${sourceRel})`, err);
    cache.set(sourceRel, null);
    return null;
  }
}

function hasGitignoreExemptPragma(
  gitRoot: string,
  match: CheckIgnoreMatch,
  cache: Map<string, string[] | null>
): boolean {
  if (match.lineNum <= 1) {
    return false;
  }
  const lines = readGitignoreLinesCached(gitRoot, match.source, cache);
  const prevLine = lines?.[match.lineNum - 2] ?? '';
  return prevLine.includes(GITIGNORE_EXEMPT_PRAGMA);
}

function formatGitignoreBlocker(match: CheckIgnoreMatch): string {
  return (
    `[QA-GITIGNORE-TEST-01] Archivo de prueba o script silenciado por .gitignore ` +
    `(${match.source}:${match.lineNum}:${match.pattern}): '${match.matchedPath}'. ` +
    `Ancla el patrón en raíz (ej. '/${match.pattern}') o añade negación explícita (ej. '!${match.matchedPath}').`
  );
}

function formatFallbackBlockers(candidates: readonly string[]): string[] {
  return candidates.map(
    (cand) =>
      `[QA-GITIGNORE-TEST-01] Archivo de prueba o script silenciado por .gitignore: '${cand}'. ` +
      `Revisa 'git check-ignore -v ${cand}' y añade anclaje en raíz o negación explícita.`
  );
}

function runCheckIgnoreVerbose(
  gitRoot: string,
  candidates: readonly string[],
  runExec: typeof execFileSync
): { readonly kind: 'ok'; readonly output: string } | { readonly kind: 'none' } | { readonly kind: 'error' } {
  try {
    const out = runExec(
      GIT_CMD,
      ['-c', 'core.quotepath=false', 'check-ignore', '-v', '--no-index', '--stdin'],
      {
        cwd: gitRoot,
        input: `${candidates.join('\n')}\n`,
        encoding: UTF8,
        stdio: ['pipe', 'pipe', 'ignore'],
      }
    );
    return { kind: 'ok', output: String(out) };
  } catch (err: unknown) {
    if ((err as { status?: number })?.status === 1) {
      return { kind: 'none' };
    }
    reportDebugCatchError('certifyGitignoreParity.runCheckIgnoreVerbose', err);
    return { kind: 'error' };
  }
}

function resolveGitignoreBlockers(
  gitRoot: string,
  candidates: readonly string[],
  runExec: typeof execFileSync
): string[] {
  const probe = runCheckIgnoreVerbose(gitRoot, candidates, runExec);
  if (probe.kind === 'none') {
    return [];
  }
  if (probe.kind === 'error' || probe.output.trim().length === 0) {
    return formatFallbackBlockers(candidates);
  }

  const linesCache = new Map<string, string[] | null>();
  const blockers: string[] = [];
  for (const rawLine of probe.output.split(/\r?\n/)) {
    const match = parseCheckIgnoreLine(rawLine);
    if (!match || !isRepoGitignoreSource(match.source)) {
      continue;
    }
    if (hasGitignoreExemptPragma(gitRoot, match, linesCache)) {
      continue;
    }
    blockers.push(formatGitignoreBlocker(match));
  }
  return blockers;
}

export function checkIgnoredTestsParity(
  projectPath: string,
  execFileSyncFn: typeof execFileSync = execFileSync
): IgnoredTestsParityOutcome {
  const gitRoot = resolveExplicitGitRoot(projectPath);
  if (!gitRoot) {
    return { passed: false, status: 'SKIPPED', blockers: [] };
  }

  const subRel = normalizeRelPosix(path.relative(gitRoot, path.resolve(projectPath)));
  const statusArgs = [
    '-c',
    'core.quotepath=false',
    'status',
    '--ignored',
    '--porcelain',
    ...(subRel && !subRel.startsWith('..') ? ['--', subRel] : []),
  ];

  let statusOut: string;
  try {
    statusOut = String(
      execFileSyncFn(GIT_CMD, statusArgs, {
        cwd: gitRoot,
        encoding: UTF8,
        stdio: ['ignore', 'pipe', 'ignore'],
      })
    );
  } catch (err: unknown) {
    reportDebugCatchError('certifyGitignoreParity.checkIgnoredTestsParity', err);
    return { passed: false, status: 'SKIPPED', blockers: [] };
  }

  const candidates = collectIgnoredTestCandidates(gitRoot, statusOut);
  if (candidates.length === 0) {
    return { passed: true, status: 'PASSED', blockers: [] };
  }

  const blockers = resolveGitignoreBlockers(gitRoot, candidates, execFileSyncFn);
  return {
    passed: blockers.length === 0,
    status: blockers.length === 0 ? 'PASSED' : 'FAILED',
    blockers,
  };
}
