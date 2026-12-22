// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { execFile as defaultExecFile, type execFile } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertNoSymlinkSegments, assertNotSymlinkPath } from '../../security/pathRealResolver.js';
import { resolveSafeProjectPath } from '../../security/workspacePathValidator.js';
import { resolveSafeChildPath } from '../../services/github-fetcher.js';
import {
  DEFAULT_SARIF_CACHE_REL_DIR,
  ingestSingleSarifReport,
} from '../../utils/sarifIngester.js';
import { execCommand } from './composeFallback.js';
import {
  DOCKER_BINARY,
  resolveHostUidGid,
  resolveSafeCacheTarget,
  type DockerGuardrailDeps,
} from './coverageHarvest.js';
import { acquireDockerSlotLock, runPreFlightDockerGuards } from './dockerGuardrails.js';

export type ExternalSarifScanner = 'semgrep' | 'opengrep' | 'trivy' | 'codeql';

export const PINNED_TRIVY_SARIF_IMAGE =
  'aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb';
export const PINNED_SEMGREP_SARIF_IMAGE =
  'semgrep/semgrep:1.119.0@sha256:f552de9f1ad268552aaea0487a9c1694eb08071b01ff3e51fbdb02420ce828a6';
export const PINNED_OPENGREP_SARIF_IMAGE =
  'sinfallas/base-sast-opengrep:2.2.0@sha256:25f086e76bad41686d427da3420f4ca557b48133652f8eb22ba49fa0b1e1f7a4';
export const PINNED_CODEQL_SARIF_IMAGE =
  'mcr.microsoft.com/cstsectools/codeql-container@sha256:0fd52101e30652e0998be85f6e09ac59534c6f40cebb670acd77b78869c45bc2';

const DEFAULT_TIMEOUT_SECONDS = 300;
const DEFAULT_CODEQL_DB_REL = '.agents/.cache/codeql-db';
const STATUS_BLOCKED = 'BLOCKED' as const;
const CONTAINER_WORKSPACE = '/workspace';

export interface RunExternalSarifScannerOptions {
  readonly scanner: ExternalSarifScanner;
  readonly image?: string;
  readonly rulesRelDir?: string;
  readonly trivyCacheDir?: string;
  readonly codeqlDbRelPath?: string;
  readonly timeoutSeconds?: number;
  readonly signal?: AbortSignal;
  readonly execFileFn?: typeof execFile;
  readonly guardrails?: DockerGuardrailDeps;
}

export interface ExternalSarifScanResult {
  readonly status: 'PASSED' | 'FAILED' | 'BLOCKED';
  readonly scanner: ExternalSarifScanner;
  readonly exit_code: number;
  readonly sarif_path: string;
  readonly duration_ms: number;
  readonly findings_count: number;
  readonly summary: string;
  readonly command_args: readonly string[];
}

function ensureSarifCacheDir(resolvedRoot: string): string {
  const relCacheRoot = path.join('.agents', '.cache');
  const cacheRoot = resolveSafeCacheTarget(resolvedRoot, relCacheRoot);
  const sarifDir = resolveSafeCacheTarget(resolvedRoot, DEFAULT_SARIF_CACHE_REL_DIR);
  fs.mkdirSync(sarifDir, { recursive: true, mode: 0o700 });
  resolveSafeCacheTarget(resolvedRoot, relCacheRoot);
  resolveSafeCacheTarget(resolvedRoot, DEFAULT_SARIF_CACHE_REL_DIR);
  fs.chmodSync(cacheRoot, 0o700);
  fs.chmodSync(sarifDir, 0o700);
  return sarifDir;
}

const SAFE_IMAGE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,190}$/;
const SAFE_IMAGE_TAG_RE = /^[A-Za-z0-9_.-]{1,128}$/;
const SAFE_DIGEST_HEX_RE = /^[0-9a-f]{64}$/;

function validateSafeDockerImageRef(rawImage: string): string {
  const trimmed = rawImage.trim();
  const atIdx = trimmed.indexOf('@sha256:');
  const nameAndTag = atIdx > 0 ? trimmed.slice(0, atIdx) : '';
  const digestHex = atIdx > 0 ? trimmed.slice(atIdx + '@sha256:'.length) : '';
  const colonIdx = nameAndTag.lastIndexOf(':');
  const slashIdx = nameAndTag.lastIndexOf('/');
  const hasTag = colonIdx > slashIdx;
  const repoPart = hasTag ? nameAndTag.slice(0, colonIdx) : nameAndTag;
  const tagPart = hasTag ? nameAndTag.slice(colonIdx + 1) : '';
  const validName = SAFE_IMAGE_NAME_RE.test(repoPart);
  const validTag = !hasTag || SAFE_IMAGE_TAG_RE.test(tagPart);
  if (!validName || !validTag || !SAFE_DIGEST_HEX_RE.test(digestHex)) {
    throw new Error(
      `[RULE-ZERO] Referencia de imagen Docker inválida o sin digest inmutable @sha256 rechazado: '${trimmed}'.`
    );
  }
  return trimmed;
}

const ALLOWED_SARIF_SCANNERS = new Set<string>(['semgrep', 'opengrep', 'trivy', 'codeql']);

function isAllowedSarifScanner(scanner: unknown): scanner is ExternalSarifScanner {
  return typeof scanner === 'string' && ALLOWED_SARIF_SCANNERS.has(scanner);
}

function resolveScannerImage(scanner: ExternalSarifScanner, explicit?: string): string {
  const envMap: Record<ExternalSarifScanner, string> = {
    trivy: process.env.QA11X_TRIVY_IMAGE || PINNED_TRIVY_SARIF_IMAGE,
    semgrep: process.env.QA11X_SEMGREP_IMAGE || PINNED_SEMGREP_SARIF_IMAGE,
    opengrep: process.env.QA11X_OPENGREP_IMAGE || PINNED_OPENGREP_SARIF_IMAGE,
    codeql: process.env.QA11X_CODEQL_IMAGE || PINNED_CODEQL_SARIF_IMAGE,
  };
  const candidate = explicit && explicit.trim().length > 0 ? explicit : envMap[scanner];
  return validateSafeDockerImageRef(candidate);
}

function resolveSafeTrivyCacheDir(resolvedRoot: string, explicitCacheDir?: string): string | null {
  const rawCandidate = explicitCacheDir ?? '.trivycache';
  if (/[\s:\0]/.test(rawCandidate)) {
    throw new Error(
      `[RULE-ZERO] Ruta trivyCacheDir insegura (carácter prohibido en bind-mount): '${rawCandidate}'.`
    );
  }
  const safePath = resolveSafeCacheTarget(resolvedRoot, rawCandidate);
  if (!fs.existsSync(safePath)) {
    return null;
  }
  assertNotSymlinkPath(safePath);
  return safePath;
}

function resolveDefaultSemgrepConfig(resolvedRoot: string): string | null {
  if (fs.existsSync(path.join(resolvedRoot, '.semgrep'))) {
    return '/workspace/.semgrep';
  }
  if (fs.existsSync(path.join(resolvedRoot, '.semgrep.yml'))) {
    return '/workspace/.semgrep.yml';
  }
  if (fs.existsSync(path.join(resolvedRoot, '.semgrep.yaml'))) {
    return '/workspace/.semgrep.yaml';
  }
  return null;
}

function buildBaseDockerArgs(resolvedRoot: string, sarifDir: string): string[] {
  return [
    'run',
    '--rm',
    '--restart=no',
    '--network',
    'none',
    '--read-only',
    '--tmpfs',
    '/tmp:rw,noexec,nosuid,nodev',
    '--cpus=2',
    '--memory=2g',
    '--pids-limit=256',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges:true',
    '-u',
    resolveHostUidGid(),
    '-e',
    'HOME=/tmp',
    '-v',
    `${resolvedRoot}:${CONTAINER_WORKSPACE}:ro`,
    '-v',
    `${sarifDir}:/sarif-out:rw`,
    '-w',
    CONTAINER_WORKSPACE,
  ];
}

interface BuiltScannerArgs {
  readonly ok: boolean;
  readonly args: string[];
  readonly blockedReason?: string;
}

function buildSemgrepScannerArgs(
  args: string[],
  image: string,
  resolvedRoot: string,
  options: RunExternalSarifScannerOptions
): BuiltScannerArgs {
  let configTarget = resolveDefaultSemgrepConfig(resolvedRoot);
  if (options.rulesRelDir) {
    const safeRules = resolveSafeCacheTarget(resolvedRoot, options.rulesRelDir);
    if (!fs.existsSync(safeRules)) {
      return {
        ok: false,
        args: [],
        blockedReason: `[SARIF:semgrep] Directorio de reglas '${options.rulesRelDir}' no existe (evita montaje root-owned en Docker).`,
      };
    }
    args.push('-v', `${safeRules}:/rules:ro`);
    configTarget = '/rules';
  }
  if (!configTarget) {
    return {
      ok: false,
      args: [],
      blockedReason:
        '[SARIF:semgrep] Modo offline (--network none) requiere .semgrep, .semgrep.yml, .semgrep.yaml o rulesRelDir local (no se pasa --config off).',
    };
  }
  args.push(
    image,
    'semgrep',
    'scan',
    '--error',
    '--config',
    configTarget,
    '--sarif',
    '--sarif-output=/sarif-out/semgrep.sarif',
    '--metrics=off',
    CONTAINER_WORKSPACE
  );
  return { ok: true, args };
}

function buildTrivyScannerArgs(
  args: string[],
  image: string,
  resolvedRoot: string,
  options: RunExternalSarifScannerOptions
): BuiltScannerArgs {
  const cacheDir = resolveSafeTrivyCacheDir(resolvedRoot, options.trivyCacheDir);
  const hasOfflineVulnDb =
    cacheDir !== null && fs.existsSync(path.join(cacheDir, 'db', 'trivy.db'));
  if (!hasOfflineVulnDb || !cacheDir) {
    return {
      ok: false,
      args: [],
      blockedReason:
        '[SARIF:trivy] TRIVY_OFFLINE_DB_MISSING: Base de datos offline trivy.db no encontrada en trivyCacheDir; fail-closed para evitar falso PASSED sin escaneo de vulnerabilidades.',
    };
  }
  args.push('-v', `${cacheDir}:/tmp/trivy-cache:rw`, '-e', 'TRIVY_CACHE_DIR=/tmp/trivy-cache');
  args.push(image, 'fs', '.', '--scanners', 'vuln,misconfig,secret', '--offline-scan', '--skip-db-update');
  args.push(
    '--format',
    'sarif',
    '--output',
    '/sarif-out/trivy.sarif',
    '--severity',
    'HIGH,CRITICAL',
    '--exit-code',
    '1'
  );
  return { ok: true, args };
}

function buildCodeqlScannerArgs(
  args: string[],
  image: string,
  resolvedRoot: string,
  options: RunExternalSarifScannerOptions
): BuiltScannerArgs {
  const dbRel = options.codeqlDbRelPath ?? DEFAULT_CODEQL_DB_REL;
  assertNoSymlinkSegments(resolvedRoot, dbRel);
  const dbAbs = resolveSafeCacheTarget(resolvedRoot, dbRel);
  if (!fs.existsSync(dbAbs)) {
    return {
      ok: false,
      args: [],
      blockedReason: `[SARIF:codeql] Base de datos CodeQL no encontrada en '${dbRel}'; créala primero antes de ejecutar database analyze.`,
    };
  }
  args.push(
    '-v',
    `${dbAbs}:/codeql-db:rw`,
    image,
    'database',
    'analyze',
    '/codeql-db',
    '--format=sarif-latest',
    '--output=/sarif-out/codeql.sarif'
  );
  return { ok: true, args };
}

function buildOpengrepScannerArgs(
  args: string[],
  image: string,
  resolvedRoot: string,
  options: RunExternalSarifScannerOptions
): BuiltScannerArgs {
  let configTarget = '/opt/opengrep-rules';
  if (options.rulesRelDir) {
    const safeRules = resolveSafeCacheTarget(resolvedRoot, options.rulesRelDir);
    if (!fs.existsSync(safeRules)) {
      return {
        ok: false,
        args: [],
        blockedReason: `[SARIF:opengrep] Directorio de reglas '${options.rulesRelDir}' no existe.`,
      };
    }
    args.push('-v', `${safeRules}:/rules:ro`);
    configTarget = '/rules';
  }
  args.push(
    image,
    'opengrep',
    'scan',
    '--config',
    configTarget,
    '--sarif',
    '--sarif-output=/sarif-out/opengrep.sarif',
    '--quiet',
    CONTAINER_WORKSPACE
  );
  return { ok: true, args };
}

function buildScannerDockerArgs(
  resolvedRoot: string,
  sarifDir: string,
  options: RunExternalSarifScannerOptions
): BuiltScannerArgs {
  const args = buildBaseDockerArgs(resolvedRoot, sarifDir);
  const image = resolveScannerImage(options.scanner, options.image);

  if (options.scanner === 'semgrep') {
    return buildSemgrepScannerArgs(args, image, resolvedRoot, options);
  }
  if (options.scanner === 'opengrep') {
    return buildOpengrepScannerArgs(args, image, resolvedRoot, options);
  }
  if (options.scanner === 'trivy') {
    return buildTrivyScannerArgs(args, image, resolvedRoot, options);
  }
  return buildCodeqlScannerArgs(args, image, resolvedRoot, options);
}

function buildBlockedOutcome(
  scanner: ExternalSarifScanner,
  sarifPath: string,
  exitCode: number,
  summary: string
): ExternalSarifScanResult {
  return {
    status: STATUS_BLOCKED,
    scanner,
    exit_code: exitCode,
    sarif_path: sarifPath,
    duration_ms: 0,
    findings_count: 0,
    summary,
    command_args: [],
  };
}

/**
 * Runs an external SARIF scanner (`semgrep`, `trivy`, `codeql`) exclusively inside a serialized
 * non-root offline Docker container (`--rm --restart=no --network none`, `QA_MAX_CONCURRENT_CONTAINERS=1`).
 */
function purgeStaleSarifFile(sarifPath: string): void {
  if (fs.existsSync(sarifPath)) {
    fs.rmSync(sarifPath, { force: true });
  }
}

export async function runExternalSarifScannerInDocker(
  projectPath: string,
  options: RunExternalSarifScannerOptions
): Promise<ExternalSarifScanResult> {
  const resolvedRoot = resolveSafeProjectPath(projectPath);
  const sarifDir = ensureSarifCacheDir(resolvedRoot);
  if (!isAllowedSarifScanner(options.scanner)) {
    return buildBlockedOutcome(
      options.scanner,
      path.join(sarifDir, 'invalid.sarif'),
      2,
      `[SARIF] Escáner externo inválido o no permitido: '${String(options.scanner)}'.`
    );
  }
  const sarifPath = resolveSafeChildPath(sarifDir, `${options.scanner}.sarif`);
  const timeoutSeconds = options.timeoutSeconds ?? DEFAULT_TIMEOUT_SECONDS;
  const timeoutMs = timeoutSeconds * 1000;

  const preFlight = runPreFlightDockerGuards(resolvedRoot, options.guardrails);
  if (preFlight.blocked) {
    return buildBlockedOutcome(
      options.scanner,
      sarifPath,
      preFlight.exitCode,
      preFlight.summary ?? '[QA-DOCKER-LOOP-01] Guardrail Docker activo: escaneo SARIF bloqueado.'
    );
  }

  const slot = await acquireDockerSlotLock({
    resolvedPath: resolvedRoot,
    stage: `sarif-${options.scanner}`,
    timeoutMs,
    signal: options.signal,
    deps: options.guardrails,
  });
  if (!slot) {
    return buildBlockedOutcome(
      options.scanner,
      sarifPath,
      124,
      `[TIMEOUT] Cola serializada Docker (sarif-${options.scanner}) agotó ${timeoutSeconds}s.`
    );
  }

  const startTime = Date.now();
  try {
    const builtArgs = buildScannerDockerArgs(resolvedRoot, sarifDir, options);
    if (!builtArgs.ok) {
      return buildBlockedOutcome(
        options.scanner,
        sarifPath,
        2,
        builtArgs.blockedReason ?? '[SARIF] Configuración local inválida.'
      );
    }
    const commandArgs = builtArgs.args;
    purgeStaleSarifFile(sarifPath);
    const executor = options.execFileFn ?? defaultExecFile;
    const execRes = await execCommand({
      executor,
      binary: DOCKER_BINARY,
      args: commandArgs,
      cwd: resolvedRoot,
      timeoutMs,
      signal: options.signal,
      env: { ...process.env, COMPOSE_PARALLEL_LIMIT: '1' },
    });

    const durationMs = Date.now() - startTime;
    if (execRes.errorCode === 'ENOENT') {
      return {
        status: STATUS_BLOCKED,
        scanner: options.scanner,
        exit_code: 127,
        sarif_path: sarifPath,
        duration_ms: durationMs,
        findings_count: 0,
        summary:
          '[RULE-ZERO] Docker Engine no está instalado o disponible en PATH (ENOENT); nunca se ejecutan escáneres externos directamente en el host.',
        command_args: commandArgs,
      };
    }

    const scopedFindings = ingestSingleSarifReport(resolvedRoot, sarifPath);
    const status = execRes.exitCode === 0 && scopedFindings.length === 0 ? 'PASSED' : 'FAILED';
    const rawDetail = [execRes.stderr || execRes.errorMessage, execRes.stdout]
      .filter((chunk) => chunk.trim().length > 0)
      .join('\n')
      .trim();

    return {
      status,
      scanner: options.scanner,
      exit_code: execRes.exitCode,
      sarif_path: sarifPath,
      duration_ms: durationMs,
      findings_count: scopedFindings.length,
      summary:
        rawDetail ||
        `✔ [SARIF:${options.scanner}] Escaneo Docker completado (${scopedFindings.length} hallazgos).`,
      command_args: commandArgs,
    };
  } finally {
    slot.release();
  }
}
