// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import { reportDebugCatchError } from '../../utils/diagnosticFormatter.js';

export const CHANGELOG_DETAIL_MIN_CODE_FILES = 4;
export const CHANGELOG_DETAIL_WARN_CODE = '[CHANGELOG-DETAIL-01]';

const GIT_BIN = 'git';
const UTF8 = 'utf8' as const;
const UNRELEASED_HEADING = '## [Unreleased]';

const NON_CODE_PREFIXES: readonly string[] = [
  '.agents/',
  'docs/',
  'graphify-out/',
  'catalogs/',
  '.github/',
];

const NON_CODE_EXACT: ReadonlySet<string> = new Set([
  'manifest.json',
  'CHANGELOG.md',
  'CHANGELOG.es.md',
  'package-lock.json',
  'pnpm-lock.yaml',
  'uv.lock',
]);

const TEST_FILE_PATTERNS: readonly RegExp[] = [
  /(?:^|\/)(?:tests?|__tests__|e2e|fixtures)\//i,
  /\.(?:unit|spec|test|e2e)\.[a-z0-9]+$/i,
  /(?:^|\/)test_[^/]+\.(?:py|php)$/i,
  /_test\.(?:py|go|dart|rs)$/i,
  /(?:Test|Tests)\.(?:php|cs|java|kt)$/,
  /\.(?:feature|bats)$/i,
];

const PROD_CODE_EXTS: ReadonlySet<string> = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.php',
  '.go',
  '.rs',
  '.java',
  '.kt',
  '.cs',
  '.dart',
  '.vue',
  '.svelte',
  '.astro',
  '.sh',
  '.bash',
  '.sql',
  '.tf',
  '.tofu',
  '.yml',
  '.yaml',
  '.toml',
  '.json',
]);

const PROD_BASENAMES: ReadonlySet<string> = new Set(['dockerfile', 'makefile']);

const KAC_SUBSECTION_NAMES: ReadonlySet<string> = new Set([
  'fixed',
  'added',
  'changed',
  'security',
  'removed',
  'deprecated',
  'breaking',
  'breaking changes',
  'corregido',
  'añadido',
  'anadido',
  'cambiado',
  'seguridad',
  'eliminado',
  'obsoleto',
  'cambios incompatibles',
]);

const BACKTICK_TOKEN_RE = /`[^`\s][^`]*`/;
const REL_PATH_TOKEN_RE = /(?:^|[\s(])[a-z0-9_.-]+\/[a-z0-9_./-]+/i;
const FILE_EXT_TOKEN_RE = /\b[a-z0-9_-]+(\.[a-z0-9]{1,8})\b/gi;

function isTestFilePath(norm: string): boolean {
  return TEST_FILE_PATTERNS.some((pattern) => pattern.test(norm));
}

function matchesSubsectionName(heading: string): boolean {
  for (const allowed of KAC_SUBSECTION_NAMES) {
    if (heading === allowed || heading.startsWith(`${allowed} `)) {
      return true;
    }
  }
  return false;
}

function hasKeepAChangelogSubsection(unreleasedSection: string): boolean {
  return unreleasedSection
    .split(/\r?\n/)
    .map((line) => line.trim())
    .some((trimmed) => trimmed.startsWith('### ') && matchesSubsectionName(trimmed.slice(4).trim().toLowerCase()));
}

function hasCodeExtToken(line: string): boolean {
  const matches = line.matchAll(FILE_EXT_TOKEN_RE);
  for (const match of matches) {
    const ext = match[1]?.toLowerCase();
    if (ext && PROD_CODE_EXTS.has(ext)) {
      return true;
    }
  }
  return false;
}

function hasTechnicalReference(line: string): boolean {
  return (
    BACKTICK_TOKEN_RE.test(line) ||
    REL_PATH_TOKEN_RE.test(line) ||
    hasCodeExtToken(line)
  );
}

function runGitReadOnly(
  projectPath: string,
  args: readonly string[],
  execFn: typeof execFileSync
): string | null {
  try {
    const out = execFn(GIT_BIN, ['-C', projectPath, '-c', 'core.quotePath=false', ...args], {
      encoding: UTF8,
      stdio: ['pipe', 'pipe', 'pipe'],
      timeout: 5_000,
    });
    return typeof out === 'string' ? out : String(out);
  } catch (err: unknown) {
    reportDebugCatchError('certifyGate.changelogDetailWarning.runGitReadOnly', err);
    return null;
  }
}

function isIgnoredNonCodePath(norm: string): boolean {
  return (
    NON_CODE_EXACT.has(norm) ||
    NON_CODE_PREFIXES.some((prefix) => norm.startsWith(prefix)) ||
    isTestFilePath(norm)
  );
}

export function isProductiveCodeFile(rawPath: string): boolean {
  const norm = rawPath.trim().replaceAll('\\', '/').replace(/^\.\//, '');
  if (!norm || isIgnoredNonCodePath(norm)) {
    return false;
  }
  const base = path.posix.basename(norm).toLowerCase();
  return PROD_BASENAMES.has(base) || PROD_CODE_EXTS.has(path.posix.extname(base));
}

function splitNonEmptyLines(raw: string | null): string[] {
  if (!raw) {
    return [];
  }
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

function collectChangedFiles(
  projectPath: string,
  execFn: typeof execFileSync
): { readonly files: string[]; readonly diffBase: string } {
  const dirtyDiff = splitNonEmptyLines(
    runGitReadOnly(projectPath, ['diff', '--name-only', 'HEAD'], execFn)
  );
  const untracked = splitNonEmptyLines(
    runGitReadOnly(projectPath, ['ls-files', '--others', '--exclude-standard'], execFn)
  );
  const dirtyMerged = [...new Set([...dirtyDiff, ...untracked])];
  if (dirtyMerged.length > 0) {
    return { files: dirtyMerged, diffBase: 'HEAD' };
  }
  const lastCommitFiles = splitNonEmptyLines(
    runGitReadOnly(projectPath, ['diff', '--name-only', 'HEAD~1..HEAD'], execFn)
  );
  return { files: lastCommitFiles, diffBase: 'HEAD~1..HEAD' };
}

export function extractUnreleasedSection(content: string): string {
  const lines = content.split(/\r?\n/);
  const startIdx = lines.findIndex((line) => line.trim() === UNRELEASED_HEADING);
  if (startIdx < 0) {
    return '';
  }
  const slice: string[] = [];
  for (let i = startIdx + 1; i < lines.length; i += 1) {
    const line = lines[i] ?? '';
    if (/^##\s+\[/.test(line)) {
      break;
    }
    slice.push(line);
  }
  return slice.join('\n');
}

function isUntrackedChangelog(
  projectPath: string,
  changelogRel: string,
  execFn: typeof execFileSync
): boolean {
  const statusOut = runGitReadOnly(
    projectPath,
    ['status', '--porcelain', '--', changelogRel],
    execFn
  );
  return statusOut !== null && /^\?\?\s/.test(statusOut);
}

function extractAddedDiffLines(diffOutput: string | null): string[] {
  if (!diffOutput) {
    return [];
  }
  return diffOutput
    .split(/\r?\n/)
    .filter((line) => line.startsWith('+') && !line.startsWith('+++'))
    .map((line) => line.slice(1).trim())
    .filter((line) => line.length > 0);
}

function filterAddedLinesInUnreleased(
  addedLines: readonly string[],
  unreleasedSection: string
): string[] {
  const sectionLines = new Set(
    unreleasedSection
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0)
  );
  return addedLines.filter((line) => sectionLines.has(line));
}

interface UnreleasedDiffQuery {
  readonly projectPath: string;
  readonly changelogRel: string;
  readonly diffBase: string;
  readonly unreleasedSection: string;
}

function collectAddedUnreleasedLines(
  query: UnreleasedDiffQuery,
  execFn: typeof execFileSync
): string[] {
  if (
    query.diffBase === 'HEAD' &&
    isUntrackedChangelog(query.projectPath, query.changelogRel, execFn)
  ) {
    return splitNonEmptyLines(query.unreleasedSection);
  }
  const diffOut = runGitReadOnly(
    query.projectPath,
    ['diff', '-U0', query.diffBase, '--', query.changelogRel],
    execFn
  );
  return filterAddedLinesInUnreleased(
    extractAddedDiffLines(diffOut),
    query.unreleasedSection
  );
}

function collectContentEntries(lines: readonly string[]): string[] {
  return lines.filter((line) => !/^#+\s/.test(line) && !/^<!--/.test(line));
}

export function evaluateChangelogDetailContent(
  codeFileCount: number,
  unreleasedSection: string,
  addedUnreleasedLines: readonly string[]
): string[] {
  const entries = collectContentEntries(addedUnreleasedLines);
  if (entries.length === 0) {
    return [
      `${CHANGELOG_DETAIL_WARN_CODE} Se modificaron ${codeFileCount} archivos de código pero CHANGELOG.md no agrega entradas bajo ## [Unreleased]; documenta causa raíz, archivos afectados, impacto y verificación.`,
    ];
  }
  if (!hasKeepAChangelogSubsection(unreleasedSection)) {
    return [
      `${CHANGELOG_DETAIL_WARN_CODE} Se modificaron ${codeFileCount} archivos de código pero ## [Unreleased] carece de subsección Keep a Changelog (### Fixed/Security/Changed/Added/Breaking Changes).`,
    ];
  }
  const hasTechRef = entries.some((line) => hasTechnicalReference(line));
  if (!hasTechRef) {
    return [
      `${CHANGELOG_DETAIL_WARN_CODE} Se modificaron ${codeFileCount} archivos de código pero las entradas añadidas en ## [Unreleased] carecen de referencias técnicas a módulos/archivos (backticks o rutas).`,
    ];
  }
  return [];
}

function resolveContainedChangelogRel(projectPath: string, changelogMd: string): string | null {
  const rel = path.relative(projectPath, changelogMd).replaceAll('\\', '/');
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    return null;
  }
  return rel;
}

function readChangelogDetailWarnings(
  query: Omit<UnreleasedDiffQuery, 'unreleasedSection'> & {
    readonly changelogMd: string;
    readonly codeFileCount: number;
  },
  execFn: typeof execFileSync
): string[] {
  try {
    const content = fs.readFileSync(query.changelogMd, UTF8);
    const unreleasedSection = extractUnreleasedSection(content);
    const addedLines = collectAddedUnreleasedLines(
      {
        projectPath: query.projectPath,
        changelogRel: query.changelogRel,
        diffBase: query.diffBase,
        unreleasedSection,
      },
      execFn
    );
    return evaluateChangelogDetailContent(query.codeFileCount, unreleasedSection, addedLines);
  } catch (err: unknown) {
    reportDebugCatchError('certifyGate.checkChangelogDetailWarning', err);
    return [];
  }
}

export function checkChangelogDetailWarning(
  projectPath: string,
  changelogMd: string,
  execFileSyncFn: typeof execFileSync = execFileSync
): string[] {
  const changelogRel = fs.existsSync(changelogMd)
    ? resolveContainedChangelogRel(projectPath, changelogMd)
    : null;
  if (!changelogRel) {
    return [];
  }
  const { files, diffBase } = collectChangedFiles(projectPath, execFileSyncFn);
  const codeFileCount = files.filter((file) => isProductiveCodeFile(file)).length;
  if (codeFileCount < CHANGELOG_DETAIL_MIN_CODE_FILES) {
    return [];
  }
  return readChangelogDetailWarnings(
    { projectPath, changelogMd, changelogRel, diffBase, codeFileCount },
    execFileSyncFn
  );
}
