// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import { resolveSafeProjectPath } from '../security/workspacePathValidator.js';
import { CleanWorkspaceResult } from '../types.js';
import { reportDebugCatchError } from '../utils/diagnosticFormatter.js';
import {
  isWorkspaceScopedContainer,
  runPreFlightDockerGuards,
  tryAcquireDockerSlotLockSync,
  type DockerGuardrailDeps,
} from './ephemeral-runner/dockerGuardrails.js';

export const ALPINE_FALLBACK_IMAGE =
  'alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab';

const TECHNICAL_CACHE_DIR_NAMES = [
  '.coverage',
  '.pytest_cache',
  '.mypy_cache',
  '.ruff_cache',
  '.hypothesis',
  '.schemathesis',
  '.tox',
  '.nox',
  '.uv',
  '.eggs',
  '.benchmarks',
  '.phpunit.cache',
  '.psalm',
  '.bats-battery',
  'mutants',
  '.mutmut-cache',
  '.trivycache',
  '.deepeval',
  '.promptfoo',
  'dist-ssr',
  '.nuxt',
  '.next',
  '.astro',
  '.react-router',
  '.tanstack',
  '.output',
  '.svelte-kit',
  '.angular',
  '.vite',
  '.vite-ssg-temp',
  '.parcel-cache',
  'storybook-static',
  '.nyc_output',
  '.stryker-tmp',
  '.clinic',
  'playwright/.cache',
  '.lighthouseci',
  '.lhcache',
  '.eslintcache',
  '.stylelintcache',
  '.pnpm-store',
  '.turbo',
  '.dart_tool',
  '.gradle',
  'obj',
  'StrykerOutput',
  'mutants.out',
  '.gocache',
  '.golangci-cache',
  '.terraform',
  '.agents/tmp',
  '.agents/.cache/tmp',
];

const BUILD_OUTPUT_DIR_NAMES = ['dist'];

const TARGET_PRESERVED_REPORT_SUBPATHS = [
  'site/jacoco',
  'pit-reports',
  'karate-reports',
] as const;

const HUMAN_REPORT_DIR_NAMES = [
  'reports',
  'htmlcov',
  'coverage',
  'coverage_report',
  'target/site/jacoco',
  'target/pit-reports',
  'target/karate-reports',
  'test/target',
  'TestResults',
  'build/reports',
  'mutation-report',
  'allure-results',
  'allure-report',
  '.allure',
  'test-results',
  'playwright-report',
  'blob-report',
  'wdio-logs',
  'errorShots',
  'lhci-reports',
  'psi-reports',
  '.agents/artifacts',
];

const DEEP_PRUNE_DIR_NAMES = [
  'prometheus_data',
  '.agents/backups',
  '.agents/proposals',
  '.agents/.qa-evidence.json',
  '.agents/.cache/coverage',
  '.agents/.cache/sarif',
];

const PROTECTED_BREAKER_REL_PATHS = new Set<string>([
  '.agents/.cache/certify_state.json',
  '.agents/.cache/session_checkpoint.json',
  '.agents/.cache/qa-11x-last-failure.json',
  '.agents/.cache/convergence_state.json',
]);

const TECHNICAL_CACHE_FILE_PATTERNS = [
  'karate.jar',
  '.phpunit.result.cache',
  '.php-cs-fixer.cache',
  '.DS_Store',
  'Thumbs.db',
  'Desktop.ini',
  'ACTIVE_TASK.md',
  '.task_scratchpad.md',
];

const HUMAN_REPORT_FILE_PATTERNS = [
  'zap-report.html',
  'zap-report.json',
  'chaos-report.html',
  'chaos-report.json',
  'psi-report.json',
  'profile.svg',
  'sbom.cyclonedx.json',
  'cbom.cyclonedx.json',
  'coverage.xml',
  'junit.xml',
  'mutmut-stats.json',
  'infection.log',
  'infection-summary.log',
  'infection-report.json',
  'release-readiness.json',
  'release-readiness.md',
  'promptfoo-output.json',
  'promptfoo-output.html',
  'deepeval-results.json',
  'qa-11x-last-failure.json',
];

const MCP_SERVER_DIR_NAME = 'mcp-server';

const SCAN_SUBDIRS = [
  'backend',
  'frontend',
  'fastapi',
  'vue3',
  'react-frontend',
  'node-backend',
  'python',
  'php',
  'bash-scripts',
  'ai-evals',
  'mobile-appium',
  'vibe-rescue',
  'dotnet',
  'java',
  'go',
  'flutter',
  'rust',
  MCP_SERVER_DIR_NAME,
];

function isContainedRealPath(rootReal: string, candidateReal: string): boolean {
  const rel = path.relative(rootReal, candidateReal);
  return rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
}

function hasSymlinkAncestorSegment(baseDir: string, relPath: string): boolean {
  const baseReal = fs.existsSync(baseDir) ? fs.realpathSync(baseDir) : path.resolve(baseDir);
  const parts = relPath.split(/[\\/]/).filter(Boolean);
  if (parts.length <= 1) {
    return false;
  }
  let cur = baseReal;
  for (const segment of parts.slice(0, -1)) {
    cur = path.join(cur, segment);
    const stat = fs.lstatSync(cur, { throwIfNoEntry: false });
    if (stat === undefined) {
      return false;
    }
    if (stat.isSymbolicLink()) {
      return true;
    }
  }
  const parentReal = fs.existsSync(cur) ? fs.realpathSync(cur) : path.resolve(cur);
  return !isContainedRealPath(baseReal, parentReal);
}

function entryExistsNoFollow(targetPath: string): fs.Stats | undefined {
  return fs.lstatSync(targetPath, { throwIfNoEntry: false });
}

function collectExistingEntries(baseDir: string, names: readonly string[]): string[] {
  const found: string[] = [];
  for (const name of names) {
    if (hasSymlinkAncestorSegment(baseDir, name)) continue;
    const fullPath = path.join(baseDir, name);
    if (entryExistsNoFollow(fullPath) !== undefined) {
      found.push(path.relative(baseDir, fullPath));
    }
  }
  return found;
}

function collectNonPreservedSiteEntries(targetDir: string): string[] {
  const siteDir = path.join(targetDir, 'site');
  const siteStat = entryExistsNoFollow(siteDir);
  if (!siteStat || siteStat.isSymbolicLink() || !siteStat.isDirectory()) return [];
  const entries = fs.readdirSync(siteDir, { withFileTypes: true });
  return entries
    .filter((entry) => entry.name !== 'jacoco')
    .map((entry) => path.join('target', 'site', entry.name));
}

function collectTargetBuildCacheEntries(baseDir: string): string[] {
  const targetDir = path.join(baseDir, 'target');
  const stat = entryExistsNoFollow(targetDir);
  if (!stat || stat.isSymbolicLink() || !stat.isDirectory()) return [];

  const hasPreservedReport = TARGET_PRESERVED_REPORT_SUBPATHS.some(
    (sub) => entryExistsNoFollow(path.join(targetDir, sub)) !== undefined
  );
  if (!hasPreservedReport) return ['target'];

  const results: string[] = [];
  for (const entry of fs.readdirSync(targetDir, { withFileTypes: true })) {
    if (entry.name === 'pit-reports' || entry.name === 'karate-reports') continue;
    if (entry.name === 'site') {
      results.push(...collectNonPreservedSiteEntries(targetDir));
    } else {
      results.push(path.join('target', entry.name));
    }
  }
  return results;
}

function collectDotnetBinCacheEntries(baseDir: string): string[] {
  const binStat = entryExistsNoFollow(path.join(baseDir, 'bin'));
  if (!binStat || binStat.isSymbolicLink() || !binStat.isDirectory()) return [];
  const hasDotnetMarker =
    entryExistsNoFollow(path.join(baseDir, 'obj')) !== undefined ||
    fs.readdirSync(baseDir).some((n) => n.endsWith('.csproj') || n.endsWith('.sln'));
  return hasDotnetMarker ? ['bin'] : [];
}

function scanTechnicalArtifactsInDir(
  baseDir: string,
  options: { readonly deepPrune: boolean; readonly includeBuildDist: boolean }
): string[] {
  const candidateDirs = [
    ...TECHNICAL_CACHE_DIR_NAMES,
    ...(options.includeBuildDist ? BUILD_OUTPUT_DIR_NAMES : []),
    ...(options.deepPrune ? DEEP_PRUNE_DIR_NAMES : []),
  ];
  return [
    ...collectExistingEntries(baseDir, candidateDirs),
    ...collectDotnetBinCacheEntries(baseDir),
    ...collectTargetBuildCacheEntries(baseDir),
    ...collectExistingEntries(baseDir, TECHNICAL_CACHE_FILE_PATTERNS),
  ];
}

function collectTopLevelLogFiles(baseDir: string): string[] {
  const found: string[] = [];
  for (const entry of fs.readdirSync(baseDir, { withFileTypes: true })) {
    if (entry.isSymbolicLink() || !entry.isFile()) continue;
    if (entry.name.endsWith('.log') && !hasSymlinkAncestorSegment(baseDir, entry.name)) {
      found.push(entry.name);
    }
  }
  return found;
}

function scanHumanReportsInDir(baseDir: string): string[] {
  return [
    ...collectExistingEntries(baseDir, HUMAN_REPORT_DIR_NAMES),
    ...collectExistingEntries(baseDir, HUMAN_REPORT_FILE_PATTERNS),
    ...collectTopLevelLogFiles(baseDir),
  ];
}

const LOOSE_BACKUP_FILE_RE = /\.(?:11x-backup|11x-incoming|bak)$/i;

function isValidLooseBackupDir(targetDir: string): boolean {
  const dirStat = entryExistsNoFollow(targetDir);
  return Boolean(dirStat && !dirStat.isSymbolicLink() && dirStat.isDirectory());
}

function isLooseBackupFile(entry: fs.Dirent, baseDir: string, relPath: string): boolean {
  if (entry.isSymbolicLink() || !entry.isFile()) return false;
  return LOOSE_BACKUP_FILE_RE.test(entry.name) && !hasSymlinkAncestorSegment(baseDir, relPath);
}

function scanDirForLooseBackups(baseDir: string, relDir: string): string[] {
  const targetDir = relDir ? path.join(baseDir, relDir) : baseDir;
  if (!isValidLooseBackupDir(targetDir)) return [];
  const found: string[] = [];
  for (const entry of fs.readdirSync(targetDir, { withFileTypes: true })) {
    const relPath = path.join(relDir, entry.name);
    if (isLooseBackupFile(entry, baseDir, relPath)) {
      found.push(relPath);
    }
  }
  return found;
}

function collectLooseBackupArtifacts(baseDir: string): string[] {
  return [
    ...scanDirForLooseBackups(baseDir, ''),
    ...scanDirForLooseBackups(baseDir, '.agents'),
    ...scanDirForLooseBackups(baseDir, 'scripts'),
  ];
}

function scanWorkspaceScope(
  baseDir: string,
  dirScanner: (dir: string, isMcpDir: boolean) => string[]
): string[] {
  const rootItems = dirScanner(baseDir, path.basename(baseDir) === MCP_SERVER_DIR_NAME);
  const subItems: string[] = [];
  for (const sub of SCAN_SUBDIRS) {
    const subPath = path.join(baseDir, sub);
    if (entryExistsNoFollow(subPath)?.isDirectory()) {
      for (const item of dirScanner(subPath, sub === MCP_SERVER_DIR_NAME)) {
        subItems.push(path.join(sub, item));
      }
    }
  }
  return Array.from(new Set([...rootItems, ...subItems])).sort((a, b) => a.localeCompare(b));
}

function isProtectedBreakerPath(canonicalRel: string): boolean {
  return (
    PROTECTED_BREAKER_REL_PATHS.has(canonicalRel) ||
    canonicalRel === '.agents' ||
    canonicalRel.endsWith('/.agents') ||
    canonicalRel.endsWith('/.agents/.cache/certify_state.json') ||
    canonicalRel === '.agents/.cache' ||
    canonicalRel.endsWith('/.agents/.cache')
  );
}

function trimTrailingSlashes(input: string): string {
  let end = input.length;
  while (end > 0 && input[end - 1] === '/') {
    end -= 1;
  }
  return input.slice(0, end);
}

function hasUnsafeTargetSegment(relPath: string, canonicalRel: string): boolean {
  if (!relPath || relPath.includes('\0') || path.isAbsolute(relPath)) return true;
  if (canonicalRel === '' || canonicalRel === '.') return true;
  return relPath.split(/[\\/]/).includes('..');
}

function isProtectedOrUnsafeTarget(baseDir: string, relPath: string, checkSymlink = true): boolean {
  const normalizedRel = relPath.replace(/\\/g, '/');
  const canonicalRel = trimTrailingSlashes(path.posix.normalize(normalizedRel));
  if (hasUnsafeTargetSegment(relPath, canonicalRel) || isProtectedBreakerPath(canonicalRel)) {
    return true;
  }
  return checkSymlink && hasSymlinkAncestorSegment(baseDir, relPath);
}

export function removeTarget(
  baseDir: string,
  relPath: string
): { removed: boolean; error?: unknown } {
  if (isProtectedOrUnsafeTarget(baseDir, relPath, true)) {
    return {
      removed: false,
      error: new Error(`Ruta insegura, protegida (BREAKER-42) o symlink ancestral rechazado: ${relPath}`),
    };
  }
  const fullPath = path.join(baseDir, relPath);
  try {
    const stat = fs.lstatSync(fullPath);
    if (stat.isDirectory()) {
      fs.rmSync(fullPath, { recursive: true, force: true });
    } else {
      fs.unlinkSync(fullPath);
    }
    return { removed: true };
  } catch (err) {
    return { removed: false, error: err };
  }
}

function buildAlpineFallbackArgs(baseDir: string, safeTargets: readonly string[]): string[] {
  const workspaceTargets = safeTargets.map((t) => `/workspace/${t}`);
  const uid = process.getuid ? process.getuid() : 1000;
  const gid = process.getgid ? process.getgid() : 1000;
  const script =
    'for p in "$@"; do rm -rf -- "$p" 2>/dev/null || true; chown "$TARGET_OWNER" "$(dirname "$p")" 2>/dev/null || true; done';
  return [
    'run',
    '--rm',
    '--restart=no',
    '--network',
    'none',
    '--security-opt=no-new-privileges:true',
    '--cap-drop=ALL',
    '--cap-add=CHOWN',
    '--cap-add=FOWNER',
    '--cap-add=DAC_OVERRIDE',
    '--cpus=1.0',
    '--memory=256m',
    '--pids-limit=64',
    '-e',
    `TARGET_OWNER=${uid}:${gid}`,
    '-v',
    `${baseDir}:/workspace`,
    ALPINE_FALLBACK_IMAGE,
    'sh',
    '-c',
    script,
    'sh',
    ...workspaceTargets,
  ];
}

export function executeAlpineFallback(
  baseDir: string,
  targets: string[],
  execFileFn: typeof execFileSync = execFileSync,
  guardrails?: DockerGuardrailDeps
): boolean {
  if (!baseDir || baseDir.includes('\0') || /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(baseDir)) {
    return false;
  }
  const dirExists = fs.existsSync(baseDir);
  const safeTargets = targets.filter((t) => !isProtectedOrUnsafeTarget(baseDir, t, dirExists));
  if (safeTargets.length === 0) return false;
  if (runPreFlightDockerGuards(baseDir, guardrails).blocked) return false;
  const slot = tryAcquireDockerSlotLockSync({
    resolvedPath: baseDir,
    stage: 'clean-alpine-fallback',
    deps: guardrails,
  });
  if (!slot) return false;
  try {
    execFileFn('docker', buildAlpineFallbackArgs(baseDir, safeTargets), {
      stdio: 'ignore',
      timeout: 30000,
    });
    return true;
  } catch (err: unknown) {
    // Docker fallback cleanup unavailable or failed: return false so caller surfaces unremoved targets
    reportDebugCatchError('cleanWorkspace.executeAlpineFallback', err);
    return false;
  } finally {
    slot.release();
  }
}

interface DeletionOutcome {
  removed: string[];
  dockerFallbackUsed: boolean;
}

function processFailedWithDocker(
  resolvedPath: string,
  failedTargets: string[],
  removedTargets: string[],
  fallbackExecutor?: (baseDir: string, targets: string[]) => boolean
): boolean {
  if (failedTargets.length === 0) return false;
  const runner = fallbackExecutor || executeAlpineFallback;
  const fallbackSuccess = runner(resolvedPath, failedTargets);
  if (!fallbackSuccess) return false;

  for (const ft of failedTargets) {
    if (!fs.existsSync(path.join(resolvedPath, ft))) {
      removedTargets.push(ft);
    }
  }
  return true;
}

function executeTargetDeletion(
  resolvedPath: string,
  targets: string[],
  fallbackExecutor?: (baseDir: string, targets: string[]) => boolean,
  targetRemover?: (baseDir: string, relPath: string) => { removed: boolean }
): DeletionOutcome {
  const removed: string[] = [];
  const failed: string[] = [];
  const remover = targetRemover || removeTarget;

  for (const target of targets) {
    const res = remover(resolvedPath, target);
    if (res.removed) {
      removed.push(target);
    } else if (!isProtectedOrUnsafeTarget(resolvedPath, target, true)) {
      failed.push(target);
    }
  }

  const dockerFallbackUsed = processFailedWithDocker(
    resolvedPath,
    failed,
    removed,
    fallbackExecutor
  );
  return { removed, dockerFallbackUsed };
}

export interface DockerContainerCleanOutcome {
  readonly found: string[];
  readonly removed: string[];
  readonly foundNetworks?: string[];
  readonly removedNetworks?: string[];
}

export interface CleanWorkspaceDeps {
  readonly includeReports?: boolean;
  readonly fallbackExecutor?: (baseDir: string, targets: string[]) => boolean;
  readonly targetRemover?: (baseDir: string, relPath: string) => { removed: boolean };
  readonly dockerContainerCleaner?: (
    resolvedPath: string,
    dryRun: boolean
  ) => DockerContainerCleanOutcome;
  readonly execFileSyncFn?: typeof execFileSync;
}

interface WorkspaceContainerEntry {
  readonly id: string;
  readonly label: string;
  readonly status: string;
  readonly project: string;
}

interface WorkspaceNetworkEntry {
  readonly id: string;
  readonly label: string;
}

function normalizeDockerLabelValue(raw: string | undefined): string {
  const trimmed = (raw ?? '').trim();
  return trimmed === '<no value>' ? '' : trimmed;
}

function parseWorkspaceContainerLine(
  line: string,
  resolvedPath: string
): WorkspaceContainerEntry | null {
  const [rawId, rawName, rawStatus, rawWorkingDir, rawProject] = line.split('|');
  const id = (rawId ?? '').trim();
  const workingDir = normalizeDockerLabelValue(rawWorkingDir);
  if (!id || !isWorkspaceScopedContainer(workingDir, resolvedPath)) return null;
  const name = (rawName ?? '').trim() || id;
  return {
    id,
    label: `${name}(${id})`,
    status: (rawStatus ?? '').trim(),
    project: normalizeDockerLabelValue(rawProject),
  };
}

function listWorkspaceContainers(
  resolvedPath: string,
  execSyncFn: typeof execFileSync
): WorkspaceContainerEntry[] {
  try {
    const raw = execSyncFn(
      'docker',
      [
        'ps',
        '-a',
        '--filter',
        'status=restarting',
        '--filter',
        'status=exited',
        '--filter',
        'status=dead',
        '--format',
        '{{.ID}}|{{.Names}}|{{.State}}|{{.Label "com.docker.compose.project.working_dir"}}|{{.Label "com.docker.compose.project"}}',
      ],
      { timeout: 2000, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }
    );
    const results: WorkspaceContainerEntry[] = [];
    for (const line of String(raw).split(/\r?\n/)) {
      const parsed = parseWorkspaceContainerLine(line, resolvedPath);
      if (parsed) results.push(parsed);
    }
    return results;
  } catch (err: unknown) {
    reportDebugCatchError('cleanWorkspace.listWorkspaceContainers', err);
    return [];
  }
}

function parseWorkspaceNetworkLine(
  line: string,
  resolvedPath: string,
  scopedProjects: ReadonlySet<string>
): WorkspaceNetworkEntry | null {
  const [rawId, rawName, rawProject, rawWorkingDir] = line.split('|');
  const id = (rawId ?? '').trim();
  if (!id) return null;
  const project = normalizeDockerLabelValue(rawProject);
  const workingDir = normalizeDockerLabelValue(rawWorkingDir);
  const matchesProject = project.length > 0 && scopedProjects.has(project);
  if (!matchesProject && !isWorkspaceScopedContainer(workingDir, resolvedPath)) {
    return null;
  }
  const name = (rawName ?? '').trim() || id;
  return { id, label: `${name}(${id})` };
}

function listWorkspaceNetworks(
  resolvedPath: string,
  scopedProjects: ReadonlySet<string>,
  execSyncFn: typeof execFileSync
): WorkspaceNetworkEntry[] {
  try {
    const raw = execSyncFn(
      'docker',
      [
        'network',
        'ls',
        '--filter',
        'label=com.docker.compose.project',
        '--format',
        '{{.ID}}|{{.Name}}|{{.Label "com.docker.compose.project"}}|{{.Label "com.docker.compose.project.working_dir"}}',
      ],
      { timeout: 2000, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }
    );
    const seen = new Set<string>();
    const results: WorkspaceNetworkEntry[] = [];
    for (const line of String(raw).split(/\r?\n/)) {
      const parsed = parseWorkspaceNetworkLine(line, resolvedPath, scopedProjects);
      if (parsed && !seen.has(parsed.id)) {
        seen.add(parsed.id);
        results.push(parsed);
      }
    }
    return results;
  } catch (err: unknown) {
    reportDebugCatchError('cleanWorkspace.listWorkspaceNetworks', err);
    return [];
  }
}

function removeWorkspaceContainerEntries(
  candidates: readonly WorkspaceContainerEntry[],
  execSyncFn: typeof execFileSync
): string[] {
  const removed: string[] = [];
  for (const item of candidates) {
    try {
      if (item.status === 'restarting') {
        execSyncFn('docker', ['update', '--restart=no', item.id], {
          timeout: 2000,
          stdio: 'ignore',
        });
      }
      execSyncFn('docker', ['rm', '-fv', item.id], { timeout: 3000, stdio: 'ignore' });
      removed.push(item.label);
    } catch (err: unknown) {
      reportDebugCatchError('cleanWorkspace.removeWorkspaceContainer', err);
    }
  }
  return removed;
}

function removeWorkspaceNetworkEntries(
  networks: readonly WorkspaceNetworkEntry[],
  execSyncFn: typeof execFileSync
): string[] {
  const removed: string[] = [];
  for (const net of networks) {
    try {
      execSyncFn('docker', ['network', 'rm', net.id], { timeout: 3000, stdio: 'ignore' });
      removed.push(net.label);
    } catch (err: unknown) {
      reportDebugCatchError('cleanWorkspace.removeWorkspaceNetwork', err);
    }
  }
  return removed;
}

function defaultCleanWorkspaceContainers(
  resolvedPath: string,
  dryRun: boolean,
  execSyncFn: typeof execFileSync = execFileSync
): DockerContainerCleanOutcome {
  const candidates = listWorkspaceContainers(resolvedPath, execSyncFn);
  const scopedProjects = new Set(candidates.map((c) => c.project).filter(Boolean));
  const networks = listWorkspaceNetworks(resolvedPath, scopedProjects, execSyncFn);
  const found = candidates.map((c) => c.label);
  const foundNetworks = networks.map((n) => n.label);
  if (dryRun) {
    return { found, removed: [], foundNetworks, removedNetworks: [] };
  }
  const removed = removeWorkspaceContainerEntries(candidates, execSyncFn);
  const removedNetworks = removeWorkspaceNetworkEntries(networks, execSyncFn);
  return { found, removed, foundNetworks, removedNetworks };
}

function resolveRecommendedCommand(deepPrune: boolean, effectiveIncludeReports: boolean): string {
  if (deepPrune) return './scripts/limpieza.sh --deep';
  if (effectiveIncludeReports) return './scripts/limpieza.sh --include-reports';
  return './scripts/limpieza.sh';
}

/**
 * Purges ONLY Level-1 ephemeral technical caches across workspace root and known stacks
 * (never touches dist/, human-readable logs/reports, .agents/.cache/*, or Docker images).
 */
export function cleanTechnicalCachesOnly(
  resolvedPath: string,
  remover: (baseDir: string, relPath: string) => { removed: boolean } = removeTarget
): string[] {
  const candidates = scanWorkspaceScope(resolvedPath, (dir) =>
    scanTechnicalArtifactsInDir(dir, { deepPrune: false, includeBuildDist: false })
  );
  const removed: string[] = [];
  for (const target of candidates) {
    if (remover(resolvedPath, target).removed) {
      removed.push(target);
    }
  }
  return removed;
}

export function cleanWorkspace11x(
  projectPathInput: string,
  dryRun = true,
  deepPrune = false,
  deps: CleanWorkspaceDeps = {}
): Promise<CleanWorkspaceResult> {
  return Promise.resolve().then(() =>
    executeCleanWorkspace11x(projectPathInput, dryRun, deepPrune, deps)
  );
}

function collectCleanPlan(
  resolvedPath: string,
  deepPrune: boolean,
  effectiveIncludeReports: boolean
): { readonly foundTargets: string[]; readonly preservedReports: string[] } {
  const level1And3 = scanWorkspaceScope(resolvedPath, (dir, isMcpDir) =>
    scanTechnicalArtifactsInDir(dir, { deepPrune, includeBuildDist: !isMcpDir })
  );
  const looseBackups = deepPrune ? collectLooseBackupArtifacts(resolvedPath) : [];
  const level2Reports = scanWorkspaceScope(resolvedPath, (dir) => scanHumanReportsInDir(dir));
  const removable = effectiveIncludeReports
    ? [...level1And3, ...looseBackups, ...level2Reports]
    : [...level1And3, ...looseBackups];
  return {
    foundTargets: Array.from(new Set(removable)).sort((a, b) => a.localeCompare(b)),
    preservedReports: effectiveIncludeReports ? [] : level2Reports,
  };
}

function executeCleanWorkspace11x(
  projectPathInput: string,
  dryRun = true,
  deepPrune = false,
  deps: CleanWorkspaceDeps = {}
): CleanWorkspaceResult {
  const { includeReports, fallbackExecutor, targetRemover, dockerContainerCleaner, execFileSyncFn } = deps;
  const resolvedPath = resolveSafeProjectPath(projectPathInput);

  if (!fs.existsSync(resolvedPath)) {
    throw new Error(`El directorio del proyecto '${projectPathInput}' no existe.`);
  }

  const effectiveIncludeReports = Boolean(includeReports || deepPrune);
  const { foundTargets, preservedReports } = collectCleanPlan(
    resolvedPath,
    deepPrune,
    effectiveIncludeReports
  );

  let removedTargets: string[] = [];
  let dockerFallbackUsed = false;

  if (!dryRun && foundTargets.length > 0) {
    const outcome = executeTargetDeletion(
      resolvedPath,
      foundTargets,
      fallbackExecutor,
      targetRemover
    );
    removedTargets = outcome.removed;
    dockerFallbackUsed = outcome.dockerFallbackUsed;
  }

  const containerOutcome = dockerContainerCleaner
    ? dockerContainerCleaner(resolvedPath, dryRun)
    : defaultCleanWorkspaceContainers(resolvedPath, dryRun, execFileSyncFn);

  return {
    project_path: resolvedPath,
    dry_run: dryRun,
    include_reports: effectiveIncludeReports,
    deep_prune: deepPrune,
    found_targets: foundTargets,
    removed_targets: removedTargets,
    ...(preservedReports.length > 0 ? { preserved_reports: preservedReports } : {}),
    ...(containerOutcome.found.length > 0
      ? {
          found_containers: containerOutcome.found,
          removed_containers: containerOutcome.removed,
        }
      : {}),
    ...((containerOutcome.foundNetworks?.length ?? 0) > 0
      ? {
          found_networks: containerOutcome.foundNetworks,
          removed_networks: containerOutcome.removedNetworks ?? [],
        }
      : {}),
    docker_fallback_used: dockerFallbackUsed,
    recommended_command: resolveRecommendedCommand(deepPrune, effectiveIncludeReports),
  };
}
