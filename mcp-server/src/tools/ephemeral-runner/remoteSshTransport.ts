// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  readStatNoFollow,
} from '../../security/pathRealResolver.js';
import { redactSecretsOnly } from '../../security/secretRedactor.js';
import { resolveSafeChildPath } from '../../services/github-fetcher.js';
import type { RemoteRunnerHealthReport } from '../../types.js';
import type { ResolvedRemoteRunnerConfig } from './remoteRunnerConfig.js';

export const SSH_BINARY = 'ssh';
export const TAR_BINARY = 'tar';
export const RSYNC_BINARY = 'rsync';
export const GIT_BINARY = 'git';
export const MAX_HARVEST_FILE_BYTES = 10 * 1024 * 1024;
export const MAX_HARVEST_TOTAL_BYTES = 25 * 1024 * 1024;
export const SAFE_MAKE_TARGET_RE = /^[a-z0-9][a-z0-9:_-]{0,63}$/;

const HARDENED_SSH_BASE_FLAGS: readonly string[] = [
  '-T',
  '-o',
  'BatchMode=yes',
  '-o',
  'ServerAliveInterval=15',
  '-o',
  'ServerAliveCountMax=3',
  '-o',
  'ForwardAgent=no',
  '-o',
  'ForwardX11=no',
  '-o',
  'ClearAllForwardings=yes',
  '-o',
  'PermitLocalCommand=no',
];

const EXCLUDED_TOP_DIRS = new Set<string>([
  '.git',
  'node_modules',
  '.venv',
  'venv',
  '.pytest_cache',
  '.mypy_cache',
  '.ruff_cache',
  '.stryker-tmp',
  'mutants',
  '.trivycache',
  '.eslintcache',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.angular',
  '.dart_tool',
  '.gradle',
  'graphify-out',
  'site',
  '_site',
]);

const EXCLUDED_AGENTS_SUBDIRS = new Set<string>([
  '.cache',
  'artifacts',
  'backups',
  'proposals',
  'tmp',
]);

const EXCLUDED_EXACT_BASENAMES = new Set<string>([
  '.npmrc',
  '.pypirc',
  '.netrc',
  'credentials.json',
  'id_rsa',
  'id_ed25519',
  'id_ecdsa',
  'id_dsa',
]);

const EXCLUDED_SECRET_EXTS = new Set<string>(['.pem', '.key', '.p12', '.pfx', '.jks']);
const ENV_TEMPLATE_SUFFIXES = ['.example', '.sample', '.template'] as const;
const SAFE_RSYNC_SSH_PATH_RE = /^[A-Za-z0-9._/@:-]+$/;

const ALLOWED_COVERAGE_SUBPATHS = new Set<string>([
  'coverage.xml',
  'coverage/cobertura-coverage.xml',
  'coverage/cobertura.xml',
  'coverage/lcov.info',
  'coverage/coverage.out',
  'coverage.out',
  'coverage/clover.xml',
  'TestResults/coverage.cobertura.xml',
  'target/site/jacoco/jacoco.xml',
  'build/reports/jacoco/test/jacocoTestReport.xml',
  'build/logs/cobertura.xml',
  'coverage_report/kcov-merged/cobertura.xml',
  'coverage_report/cobertura.xml',
]);
const SAFE_MONOREPO_PREFIX_RE = /^[a-z0-9_-]+$/;
const RUN_DIR_ASSIGN = 'RUN_DIR="$1"';

export const REMOTE_HARVEST_ALLOWLIST_PATHS: readonly string[] = [
  '.agents/.cache/coverage',
  '.agents/.cache/sarif',
  '.agents/.cache/mutation_summary.json',
  '.agents/artifacts/PR_VERDICT.md',
  'coverage.xml',
  'coverage/cobertura-coverage.xml',
  'coverage/cobertura.xml',
  'coverage/lcov.info',
  'coverage/coverage.out',
  'coverage.out',
  'coverage/clover.xml',
  'TestResults/coverage.cobertura.xml',
  'target/site/jacoco/jacoco.xml',
  'build/reports/jacoco/test/jacocoTestReport.xml',
  'build/logs/cobertura.xml',
  'coverage_report/kcov-merged/cobertura.xml',
  'coverage_report/cobertura.xml',
];

export const RSYNC_MANDATORY_EXCLUDES: readonly string[] = [
  '.git/',
  '.env',
  '.env.*',
  '!*.example',
  '!*.sample',
  '!*.template',
  '*.pem',
  '*.key',
  '*.p12',
  '*.pfx',
  '*.jks',
  'id_rsa*',
  'id_ed25519*',
  'id_ecdsa*',
  '.npmrc',
  '.pypirc',
  '.netrc',
  'credentials.json',
  '*service-account*.json',
  'node_modules/',
  '.venv/',
  'venv/',
  '.pytest_cache/',
  '.mypy_cache/',
  '.ruff_cache/',
  '.stryker-tmp/',
  'mutants/',
  '.trivycache/',
  '.eslintcache/',
  'graphify-out/',
  '.agents/.cache/',
  '.agents/artifacts/',
  '.agents/backups/',
  '.agents/proposals/',
  '.agents/tmp/',
  '.agents/.qa-evidence.json',
  '.agents/ACTIVE_TASK.md',
];

export const REMOTE_PROBE_SCRIPT = [
  'set -u',
  'DOCKER_VER=$(docker --version 2>/dev/null || true)',
  'echo "DOCKER_VERSION=$DOCKER_VER"',
  'if docker info >/dev/null 2>&1; then echo "DOCKER_INFO_OK=1"; else echo "DOCKER_INFO_OK=0"; fi',
  'if command -v make >/dev/null 2>&1; then echo "MAKE_OK=1"; else echo "MAKE_OK=0"; fi',
  'if command -v tar >/dev/null 2>&1; then echo "TAR_OK=1"; else echo "TAR_OK=0"; fi',
  'if command -v rsync >/dev/null 2>&1; then echo "RSYNC_OK=1"; else echo "RSYNC_OK=0"; fi',
].join('\n');

export const REMOTE_EXEC_STAGE_SCRIPT = [
  'set -u',
  RUN_DIR_ASSIGN,
  'LOCK_DIR="$2"',
  'TARGET="$3"',
  'QA_OFFLINE_VAL="$4"',
  'umask 077',
  'if ! docker info >/dev/null 2>&1; then echo "[REMOTE-DOCKER-UNAVAILABLE] docker info failed on remote host." >&2; exit 126; fi',
  'if [ -r /proc/meminfo ]; then',
  '  MEM_TOTAL=$(awk \'/^MemTotal:/ {print $2}\' /proc/meminfo 2>/dev/null || echo 0)',
  '  MEM_AVAIL=$(awk \'/^MemAvailable:/ {print $2}\' /proc/meminfo 2>/dev/null || echo 0)',
  '  if [ "${MEM_TOTAL:-0}" -gt 0 ] && [ "$((MEM_AVAIL * 100 / MEM_TOTAL))" -lt 12 ]; then',
  '    echo "[REMOTE-MEM-GUARD] Remote host available memory below 12%." >&2; exit 75;',
  '  fi',
  'fi',
  'for TZ_FILE in /sys/class/thermal/thermal_zone*/temp; do',
  '  [ -r "$TZ_FILE" ] || continue',
  '  RAW_T=$(cat "$TZ_FILE" 2>/dev/null || echo 0)',
  '  case "$RAW_T" in (*[!0-9]*) continue ;; esac',
  '  if [ "${RAW_T:-0}" -ge 85000 ]; then echo "[REMOTE-THERMAL-GUARD] Remote host temp >= 85C." >&2; exit 75; fi',
  'done',
  'mkdir -p -- "$LOCK_DIR"',
  'SLOT_LOCK="$LOCK_DIR/slot-0.lock"',
  'WAITED=0',
  'while ! mkdir -- "$SLOT_LOCK" 2>/dev/null; do',
  '  WAITED=$((WAITED + 1))',
  '  if [ "$WAITED" -ge 120 ]; then echo "[REMOTE-SLOT-LOCK] Remote serialized Docker slot busy." >&2; exit 75; fi',
  '  sleep 1',
  'done',
  'cleanup() {',
  '  if [ -f "$RUN_DIR/docker-compose.qa.yml" ]; then',
  '    (cd "$RUN_DIR" && docker compose -f docker-compose.qa.yml down --remove-orphans >/dev/null 2>&1) || true',
  '  fi',
  '  rmdir -- "$SLOT_LOCK" 2>/dev/null || true',
  '}',
  'trap cleanup EXIT INT TERM',
  'cd -- "$RUN_DIR" || exit 2',
  'export COMPOSE_PARALLEL_LIMIT=1 QA_MAX_CONCURRENT_CONTAINERS=1 NO_COLOR=1 TERM=dumb BUILDKIT_PROGRESS=plain COMPOSE_ANSI=never',
  'if [ "$QA_OFFLINE_VAL" = "1" ]; then export QA_OFFLINE=1; fi',
  'make "$TARGET"',
].join('\n');

export const REMOTE_HARVEST_SCRIPT = [
  'set -eu',
  RUN_DIR_ASSIGN,
  'shift',
  'cd -- "$RUN_DIR"',
  'COUNT=$#',
  'while [ "$COUNT" -gt 0 ]; do',
  '  ITEM="$1"',
  '  shift',
  '  if [ -e "$ITEM" ]; then set -- "$@" "$ITEM"; fi',
  '  COUNT=$((COUNT - 1))',
  'done',
  'if [ "$#" -eq 0 ]; then exit 0; fi',
  'tar -czf - -- "$@"'
].join('\n');

export const REMOTE_CLEANUP_SCRIPT = [
  'set -u',
  RUN_DIR_ASSIGN,
  'KEEP_WS="$2"',
  'if [ -f "$RUN_DIR/docker-compose.qa.yml" ]; then',
  '  (cd "$RUN_DIR" && docker compose -f docker-compose.qa.yml down --remove-orphans >/dev/null 2>&1) || true',
  'fi',
  'if [ "$KEEP_WS" = "0" ] && [ -n "$RUN_DIR" ] && [ "$RUN_DIR" != "/" ]; then',
  '  rm -rf -- "$RUN_DIR" || true',
  'fi',
].join('\n');

export interface HarvestTarEntry {
  readonly path: string;
  readonly sizeBytes: number;
  readonly isDirectory: boolean;
}

export type HarvestValidationResult =
  | { readonly ok: true; readonly entries: readonly HarvestTarEntry[]; readonly totalBytes: number }
  | { readonly ok: false; readonly reason: string };

export type LocalSyncCollectionResult =
  | { readonly ok: true; readonly files: readonly string[] }
  | { readonly ok: false; readonly reason: string };

export function buildHardenedSshArgs(
  config: ResolvedRemoteRunnerConfig,
  remoteCommand: readonly string[]
): string[] {
  const args: string[] = [
    ...HARDENED_SSH_BASE_FLAGS,
    '-o',
    `StrictHostKeyChecking=${config.strictHostKeyChecking}`,
    '-o',
    `ConnectTimeout=${config.sshConnectTimeoutSeconds}`,
  ];
  if (config.port !== undefined) {
    args.push('-p', String(config.port));
  }
  if (config.identityFile !== undefined) {
    args.push('-i', config.identityFile);
  }
  if (config.knownHostsFile !== undefined) {
    args.push('-o', `UserKnownHostsFile=${config.knownHostsFile}`);
  }
  args.push('--', config.host, ...remoteCommand);
  return args;
}

export function buildRsyncSshCommand(config: ResolvedRemoteRunnerConfig): string | null {
  const parts: string[] = [
    SSH_BINARY,
    ...HARDENED_SSH_BASE_FLAGS,
    '-o',
    `StrictHostKeyChecking=${config.strictHostKeyChecking}`,
    '-o',
    `ConnectTimeout=${config.sshConnectTimeoutSeconds}`,
  ];
  if (config.port !== undefined) {
    parts.push('-p', String(config.port));
  }
  if (config.identityFile !== undefined) {
    if (!SAFE_RSYNC_SSH_PATH_RE.test(config.identityFile)) return null;
    parts.push('-i', config.identityFile);
  }
  if (config.knownHostsFile !== undefined) {
    if (!SAFE_RSYNC_SSH_PATH_RE.test(config.knownHostsFile)) return null;
    parts.push('-o', `UserKnownHostsFile=${config.knownHostsFile}`);
  }
  return parts.join(' ');
}

function isProtectedEnvFile(lowerBase: string): boolean {
  if (lowerBase !== '.env' && !lowerBase.startsWith('.env.')) {
    return false;
  }
  return !ENV_TEMPLATE_SUFFIXES.some((suffix) => lowerBase.endsWith(suffix));
}

function isSecretKeyBasename(lowerBase: string): boolean {
  if (EXCLUDED_EXACT_BASENAMES.has(lowerBase)) {
    return true;
  }
  if (lowerBase.startsWith('id_rsa.') || lowerBase.startsWith('id_ed25519.') || lowerBase.startsWith('id_ecdsa.')) {
    return true;
  }
  if (lowerBase.includes('service-account') && lowerBase.endsWith('.json')) {
    return true;
  }
  const ext = path.posix.extname(lowerBase);
  return EXCLUDED_SECRET_EXTS.has(ext);
}

export function isSyncExcludedRelativePath(relPosixPath: string): boolean {
  const normalized = relPosixPath.replace(/\\/g, '/').replace(/^\.\//, '');
  if (!normalized || normalized.startsWith('/')) {
    return true;
  }
  const segments = normalized.split('/');
  if (segments.some((seg) => seg === '..' || EXCLUDED_TOP_DIRS.has(seg))) {
    return true;
  }
  if (segments[0] === '.agents') {
    const second = segments[1] ?? '';
    if (EXCLUDED_AGENTS_SUBDIRS.has(second) || second === '.qa-evidence.json' || second === 'ACTIVE_TASK.md') {
      return true;
    }
  }
  const lowerBase = (segments[segments.length - 1] ?? '').toLowerCase();
  return isProtectedEnvFile(lowerBase) || isSecretKeyBasename(lowerBase);
}

function listCandidateFilesViaGit(
  resolvedPath: string,
  execSyncFn: typeof execFileSync
): string[] | null {
  if (!fs.existsSync(path.join(resolvedPath, '.git'))) {
    return null;
  }
  try {
    const raw = execSyncFn(
      GIT_BINARY,
      ['-c', 'core.quotepath=false', 'ls-files', '-co', '--exclude-standard', '-z'],
      { cwd: resolvedPath, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 }
    );
    return String(raw).split('\0').filter((entry) => entry.length > 0);
  } catch {
    return null;
  }
}

function walkWorkspaceFiles(rootDir: string, currentRel: string, acc: string[]): void {
  const absDir = currentRel ? path.join(rootDir, currentRel) : rootDir;
  for (const entry of fs.readdirSync(absDir, { withFileTypes: true })) {
    const nextRel = currentRel ? `${currentRel}/${entry.name}` : entry.name;
    if (isSyncExcludedRelativePath(nextRel)) {
      continue;
    }
    if (entry.isDirectory()) {
      walkWorkspaceFiles(rootDir, nextRel, acc);
    } else {
      acc.push(nextRel);
    }
  }
}

function validateLocalCandidatePath(
  resolvedPath: string,
  relPosix: string
): { readonly ok: true; readonly include: boolean } | { readonly ok: false; readonly reason: string } {
  let absPath: string;
  try {
    absPath = resolveSafeChildPath(resolvedPath, relPosix);
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    return { ok: false, reason: `[SEC-PATH-01] ${detail}` };
  }
  const st = readStatNoFollow(absPath);
  if (!st) {
    return { ok: true, include: false };
  }
  if (st.isSymbolicLink()) {
    try {
      const realTarget = fs.realpathSync(absPath);
      return { ok: true, include: fs.statSync(realTarget).isFile() };
    } catch {
      return { ok: false, reason: `[SEC-PATH-01] Broken or unreadable symlink rejected: ${relPosix}` };
    }
  }
  return { ok: true, include: st.isFile() };
}

export function collectSafeLocalSyncFiles(
  resolvedPath: string,
  execSyncFn: typeof execFileSync = execFileSync
): LocalSyncCollectionResult {
  const gitList = listCandidateFilesViaGit(resolvedPath, execSyncFn);
  const rawCandidates = gitList ?? (() => {
    const walked: string[] = [];
    walkWorkspaceFiles(resolvedPath, '', walked);
    return walked;
  })();

  const seen = new Set<string>();
  const safeFiles: string[] = [];
  for (const rawItem of rawCandidates) {
    const relPosix = rawItem.replace(/\\/g, '/').replace(/^\.\//, '');
    if (seen.has(relPosix) || isSyncExcludedRelativePath(relPosix)) {
      continue;
    }
    seen.add(relPosix);
    const check = validateLocalCandidatePath(resolvedPath, relPosix);
    if (!check.ok) {
      return check;
    }
    if (check.include) {
      safeFiles.push(relPosix);
    }
  }
  safeFiles.sort((a, b) => a.localeCompare(b));
  return { ok: true, files: safeFiles };
}

function isAllowedCoverageRelativePath(norm: string): boolean {
  if (ALLOWED_COVERAGE_SUBPATHS.has(norm)) {
    return true;
  }
  const slashIdx = norm.indexOf('/');
  if (slashIdx <= 0) {
    return false;
  }
  const prefix = norm.slice(0, slashIdx);
  const rest = norm.slice(slashIdx + 1);
  return SAFE_MONOREPO_PREFIX_RE.test(prefix) && ALLOWED_COVERAGE_SUBPATHS.has(rest);
}

export function isAllowedHarvestPath(relPosixPath: string): boolean {
  const norm = relPosixPath.replace(/\\/g, '/').replace(/^\.\//, '');
  if (!norm || norm.startsWith('/') || norm.includes('\0') || norm.split('/').includes('..')) {
    return false;
  }
  if (norm.startsWith('.agents/.cache/coverage/')) return norm.length > '.agents/.cache/coverage/'.length;
  if (norm.startsWith('.agents/.cache/sarif/') && norm.endsWith('.sarif')) return true;
  if (norm === '.agents/.cache/mutation_summary.json') return true;
  if (norm === '.agents/artifacts/PR_VERDICT.md') return true;
  return isAllowedCoverageRelativePath(norm);
}

const VALID_TAR_TYPE_CHARS = new Set(['d', 'l', 'h', 'c', 'b', 'p', 's', '-']);
const ISO_DATE_TOKEN_RE = /^\d{4}-\d{2}-\d{2}$/;
const CLOCK_HHMM_RE = /^\d{2}:\d{2}$/;
const CLOCK_HHMMSS_RE = /^\d{2}:\d{2}:\d{2}$/;

function isClockToken(token: string): boolean {
  return CLOCK_HHMM_RE.test(token) || CLOCK_HHMMSS_RE.test(token);
}

function parseTarListingLine(rawLine: string): {
  readonly typeChar: string;
  readonly sizeBytes: number;
  readonly entryPath: string;
} | null {
  const trimmed = rawLine.trim();
  const tokens = trimmed.split(/\s+/);
  if (tokens.length < 6) return null;
  const [modeToken, , sizeToken, dateToken, timeToken] = tokens as [string, string, string, string, string];
  const typeChar = modeToken.charAt(0);
  if (!VALID_TAR_TYPE_CHARS.has(typeChar) || !/^\d+$/.test(sizeToken)) return null;
  if (!ISO_DATE_TOKEN_RE.test(dateToken) || !isClockToken(timeToken)) return null;
  const timeIdx = trimmed.indexOf(timeToken, trimmed.indexOf(dateToken));
  const entryPath = trimmed.slice(timeIdx + timeToken.length).trim();
  const sizeBytes = Number.parseInt(sizeToken, 10);
  if (!entryPath) return null;
  return { typeChar, sizeBytes, entryPath };
}

function validateTarFileEntry(entryPath: string, sizeBytes: number): string | null {
  if (entryPath.includes(' -> ') || entryPath.startsWith('/')) {
    return `[REMOTE-HARVEST-SEC] Unsafe archive path rejected: ${entryPath}`;
  }
  const normalized = entryPath.replace(/^\.\//, '');
  if (normalized.split('/').includes('..') || !isAllowedHarvestPath(normalized)) {
    return `[REMOTE-HARVEST-SEC] Non-allowlisted or traversal archive path rejected: ${entryPath}`;
  }
  if (sizeBytes > MAX_HARVEST_FILE_BYTES) {
    return `[REMOTE-HARVEST-SEC] Archive file exceeds 10 MiB limit: ${normalized}`;
  }
  return null;
}

export function validateHarvestTarListing(tarVerboseListing: string): HarvestValidationResult {
  const lines = tarVerboseListing.split(/\r?\n/).filter((line) => line.trim().length > 0);
  const entries: HarvestTarEntry[] = [];
  let totalBytes = 0;

  for (const line of lines) {
    const parsed = parseTarListingLine(line);
    if (!parsed) {
      return { ok: false, reason: `[REMOTE-HARVEST-SEC] Unparseable tar listing entry: ${line.slice(0, 80)}` };
    }
    if (parsed.typeChar !== '-' && parsed.typeChar !== 'd') {
      return { ok: false, reason: `[REMOTE-HARVEST-SEC] Forbidden symlink/device tar entry rejected: ${parsed.entryPath}` };
    }
    if (parsed.typeChar === 'd') {
      if (parsed.entryPath.startsWith('/') || parsed.entryPath.split('/').includes('..')) {
        return { ok: false, reason: `[REMOTE-HARVEST-SEC] Unsafe directory tar entry rejected: ${parsed.entryPath}` };
      }
      entries.push({ path: parsed.entryPath.replace(/^\.\//, ''), sizeBytes: 0, isDirectory: true });
      continue;
    }
    const err = validateTarFileEntry(parsed.entryPath, parsed.sizeBytes);
    if (err) {
      return { ok: false, reason: err };
    }
    totalBytes += parsed.sizeBytes;
    if (totalBytes > MAX_HARVEST_TOTAL_BYTES) {
      return { ok: false, reason: '[REMOTE-HARVEST-SEC] Total harvested evidence archive exceeds 25 MiB cap.' };
    }
    entries.push({ path: parsed.entryPath.replace(/^\.\//, ''), sizeBytes: parsed.sizeBytes, isDirectory: false });
  }
  return { ok: true, entries, totalBytes };
}

export function classifySshTransportError(stderr: string, exitCode: number): string {
  const sanitized = redactSecretsOnly(stderr).trim();
  const lower = sanitized.toLowerCase();
  if (exitCode === 124) {
    return `[REMOTE-SSH-TIMEOUT] Remote SSH QA execution exceeded timeout (${sanitized || 'exit 124'}).`;
  }
  if (lower.includes('host key verification failed') || lower.includes('remote host identification has changed')) {
    return `[REMOTE-SSH-HOSTKEY] SSH host key verification failed. Verify ~/.ssh/known_hosts before retrying. ${sanitized}`.trim();
  }
  if (lower.includes('permission denied') || lower.includes('publickey')) {
    return `[REMOTE-SSH-AUTH] Non-interactive SSH authentication failed (BatchMode=yes). Configure SSH key/agent in ~/.ssh/config. ${sanitized}`.trim();
  }
  if (lower.includes('[remote-docker-unavailable]')) {
    return `[REMOTE-DOCKER-UNAVAILABLE] Docker daemon is unavailable on remote runner host. ${sanitized}`.trim();
  }
  if (
    lower.includes('could not resolve') ||
    lower.includes('connection refused') ||
    lower.includes('connection timed out') ||
    lower.includes('operation timed out') ||
    lower.includes('no route to host')
  ) {
    return `[REMOTE-SSH-UNREACHABLE] Remote SSH runner host is unreachable. ${sanitized}`.trim();
  }
  return `[REMOTE-SSH-ERROR] Remote SSH transport failed (exit=${exitCode}): ${sanitized || 'unknown error'}`;
}

function parseRemoteProbeOutput(stdout: string): Record<string, string> {
  const values: Record<string, string> = {};
  for (const line of stdout.split(/\r?\n/)) {
    const eqIdx = line.indexOf('=');
    if (eqIdx <= 0) continue;
    values[line.slice(0, eqIdx).trim()] = line.slice(eqIdx + 1).trim();
  }
  return values;
}

function collectRemoteProbeWarnings(input: {
  readonly makeOk: boolean;
  readonly tarOk: boolean;
  readonly rsyncOk: boolean | null;
  readonly syncMethod: 'tar' | 'rsync';
  readonly isEn: boolean;
}): string[] {
  const warnings: string[] = [];
  if (!input.makeOk) {
    warnings.push(
      input.isEn
        ? 'GNU make was not detected on the remote SSH runner.'
        : 'No se detectó GNU make en el runner remoto SSH.'
    );
  }
  if (!input.tarOk) {
    warnings.push(
      input.isEn
        ? 'POSIX tar was not detected on the remote SSH runner (required for evidence harvest).'
        : 'No se detectó tar POSIX en el runner remoto SSH (requerido para recolectar evidencias).'
    );
  }
  if (input.syncMethod === 'rsync' && input.rsyncOk === false) {
    warnings.push(
      input.isEn
        ? 'rsync was not detected on the remote SSH runner (required when syncMethod=rsync).'
        : 'No se detectó rsync en el runner remoto SSH (requerido cuando syncMethod=rsync).'
    );
  }
  return warnings;
}

function extractExecErrorStderr(execErr: {
  stderr?: string | Buffer;
  message?: string;
}): string {
  if (typeof execErr.stderr === 'string') {
    return execErr.stderr;
  }
  if (Buffer.isBuffer(execErr.stderr)) {
    return execErr.stderr.toString('utf8');
  }
  return execErr.message ?? '';
}

export function probeRemoteRunnerHealth(
  config: ResolvedRemoteRunnerConfig,
  deps: { readonly execFileSyncFn?: typeof execFileSync; readonly lang?: 'en' | 'es' } = {}
): RemoteRunnerHealthReport {
  const execSyncFn = deps.execFileSyncFn ?? execFileSync;
  const isEn = deps.lang === 'en';
  const sshArgs = buildHardenedSshArgs(config, ['sh', '-s']);
  try {
    const stdout = execSyncFn(SSH_BINARY, sshArgs, {
      input: REMOTE_PROBE_SCRIPT,
      timeout: (config.sshConnectTimeoutSeconds + 5) * 1000,
      encoding: 'utf8',
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const parsed = parseRemoteProbeOutput(String(stdout));
    const dockerVer = parsed.DOCKER_VERSION || null;
    const remoteDockerOk = parsed.DOCKER_INFO_OK === '1';
    const makeOk = parsed.MAKE_OK === '1';
    const tarOk = parsed.TAR_OK === '1';
    const rsyncOk = config.syncMethod === 'rsync' ? parsed.RSYNC_OK === '1' : null;
    return {
      configured: true,
      mode: config.mode,
      host: config.host,
      sync_method: config.syncMethod,
      ssh_ok: true,
      remote_docker_ok: remoteDockerOk,
      remote_docker_version: dockerVer,
      remote_make_ok: makeOk,
      remote_tar_ok: tarOk,
      remote_rsync_ok: rsyncOk,
      warnings: collectRemoteProbeWarnings({
        makeOk,
        tarOk,
        rsyncOk,
        syncMethod: config.syncMethod,
        isEn,
      }),
    };
  } catch (err: unknown) {
    const execErr = err as { stderr?: string | Buffer; message?: string; status?: number };
    const rawStderr = extractExecErrorStderr(execErr);
    const exitCode = typeof execErr.status === 'number' ? execErr.status : 255;
    return {
      configured: true,
      mode: config.mode,
      host: config.host,
      sync_method: config.syncMethod,
      ssh_ok: false,
      remote_docker_ok: false,
      remote_docker_version: null,
      remote_make_ok: false,
      remote_tar_ok: false,
      remote_rsync_ok: config.syncMethod === 'rsync' ? false : null,
      warnings: [],
      error: classifySshTransportError(rawStderr, exitCode),
    };
  }
}
