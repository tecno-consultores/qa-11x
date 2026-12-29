// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { execFileSync } from 'child_process';
import {
  GateCheckStatus,
  QaCircuitBreakerAlert,
  QaTrackedFindingSummary,
  TrackedFindingStatus,
} from '../types.js';
import { reportDebugCatchError, sanitizeCommandSecrets } from '../utils/diagnosticFormatter.js';
import { resolveSafeChildPath } from './github-fetcher.js';
import { resolveFixedGitBinary } from './governanceDetector.js';

export const QA_EVIDENCE_REL_PATH = '.agents/.qa-evidence.json';
export const CERTIFY_STATE_REL_PATH = '.agents/.cache/certify_state.json';
export const EXIT_BREAKER_42 = 42;
export const DEFAULT_BREAKER_MAX_STREAK = 3;
const MAX_BREAKER_HISTORY_RUNS = 10;
const BREAKER_CODE = 'BREAKER_42' as const;
const UNKNOWN_TOKEN = '<unknown>';
const TMP_MASK = '/tmp/<tmp>';
const TRACKABLE_BREAKER_STAGES = new Set(['lint', 'unit', 'integration', 'ci', 'all', 'sarif']);
const CONTAINER_PREFIXES = ['/app/', '/workspace/', '/repo/', './'] as const;
const COLON_LINE_COL_SUFFIX_RE = /:\d{1,10}:\d{1,10}$/;
const COLON_LINE_SUFFIX_RE = /:\d{1,10}$/;
const PAREN_LINE_COL_SUFFIX_RE = /\(\d{1,10},\s*\d{1,10}\)$/;
const MEM_ADDR_RE = /\b0x[0-9a-fA-F]{6,16}\b/g;
const TMP_PATH_RE = /\/tmp\/[^\s"':)]+/g;
const MESSAGE_NORMALIZATION_RULES: ReadonlyArray<readonly [RegExp, string]> = [
  [MEM_ADDR_RE, '<addr>'],
  [/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\.\d{1,9}[+-]\d{2}:\d{2}\b/g, '<ts>'],
  [/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\.\d{1,9}Z\b/g, '<ts>'],
  [/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\.\d{1,9}\b/g, '<ts>'],
  [/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}\b/g, '<ts>'],
  [/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}Z\b/g, '<ts>'],
  [/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\b/g, '<ts>'],
  [/\b\d+\.\d+\s*(?:ms|s|sec|seconds)\b/gi, '<dur>'],
  [/\b\d+\s*(?:ms|s|sec|seconds)\b/gi, '<dur>'],
  [TMP_PATH_RE, TMP_MASK],
  [/:\d{1,10}:\d{1,10}/g, ''],
  [/:\d{1,10}\b/g, ''],
  [/\(\d{1,10},\s*\d{1,10}\)/g, ''],
  [/\b(?:line|línea|linea|col|column)\s+\d{1,10}\b/gi, ''],
  [/\bL(?!0[1-9]\b|1[0-3]\b)\d{1,10}\b/gi, ''],
  [/\s+/g, ' '],
];

const DOC_EXTENSIONS = new Set([
  '.md',
  '.txt',
  '.rst',
  '.adoc',
  '.png',
  '.jpg',
  '.jpeg',
  '.svg',
  '.gif',
  '.webp',
  '.pdf',
]);

export function isDocFilePath(fp: string): boolean {
  const normalized = fp.replace(/\\/g, '/').replace(/^\.\//, '').toLowerCase();
  if (
    normalized.startsWith('.agents/skills/') ||
    normalized.startsWith('.agents/rules/') ||
    normalized.startsWith('.agents/schemas/')
  ) {
    return false;
  }
  if (normalized.endsWith('.md')) return true;
  const inDocsDir = normalized.startsWith('docs/') || normalized.includes('/docs/');
  if (!inDocsDir) return false;
  const ext = path.posix.extname(normalized);
  return DOC_EXTENSIONS.has(ext);
}

function unquoteGitPath(rawPath: string): string {
  const trimmed = rawPath.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    return trimmed.slice(1, -1).replace(/\\"/g, '"');
  }
  return trimmed;
}

export function extractPathsFromPorcelainLine(rawLine: string): string[] {
  const cleaned =
    rawLine.length > 3 && rawLine[2] === ' '
      ? rawLine.slice(3)
      : rawLine.trim().replace(/^\S+\s+/, '');
  const arrowIdx = cleaned.indexOf(' -> ');
  if (arrowIdx !== -1) {
    return [
      unquoteGitPath(cleaned.slice(0, arrowIdx)),
      unquoteGitPath(cleaned.slice(arrowIdx + 4)),
    ];
  }
  return [unquoteGitPath(cleaned)];
}

export function resolveExplicitGitRoot(projectPath: string): string | null {
  let current = path.resolve(projectPath);
  while (true) {
    if (fs.existsSync(path.join(current, '.git'))) {
      return current;
    }
    const parent = path.dirname(current);
    if (parent === current) {
      return null;
    }
    current = parent;
  }
}

export function isEphemeralQaArtifactPath(relPath: string): boolean {
  const norm = relPath.replace(/\\/g, '/').replace(/^\.\//, '');
  if (!norm) return true;
  if (norm === QA_EVIDENCE_REL_PATH || norm.endsWith('/.qa-evidence.json')) return true;
  if (norm === '.agents/.cache' || norm.startsWith('.agents/.cache/') || norm.includes('/.agents/.cache/')) {
    return true;
  }
  if (norm === '.agents/artifacts' || norm.startsWith('.agents/artifacts/') || norm.includes('/.agents/artifacts/')) {
    return true;
  }
  return norm === 'graphify-out' || norm.startsWith('graphify-out/') || norm.includes('/graphify-out/');
}

function isEphemeralOrDocIgnoredForFingerprint(relPath: string): boolean {
  return isEphemeralQaArtifactPath(relPath) || isDocFilePath(relPath);
}

function hashSingleCodeEntry(gitRoot: string, relFile: string): string {
  const full = path.join(gitRoot, relFile);
  try {
    const st = fs.statSync(full);
    if (st.isFile()) {
      const digest = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex');
      return `${relFile}:${digest}`;
    }
    if (st.isDirectory()) {
      return `${relFile}:DIR`;
    }
  } catch (err: unknown) {
    // Deleted or inaccessible working-tree file is fingerprinted deterministically as DELETED
    reportDebugCatchError(`qaEvidence.hashSingleCodeEntry(${relFile})`, err);
  }
  return `${relFile}:DELETED`;
}

function readHeadCommitOrFallback(gitRoot: string, execFileSyncFn: typeof execFileSync): string {
  try {
    const gitBin = resolveFixedGitBinary() ?? 'git';
    const out = execFileSyncFn(gitBin, ['rev-parse', '--verify', 'HEAD'], {
      cwd: gitRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    return String(out).trim() || 'UNBORN_HEAD';
  } catch (err: unknown) {
    // Repository with no initial commit yet falls back to UNBORN_HEAD sentinel
    reportDebugCatchError('qaEvidence.readHeadCommitOrFallback', err);
    return 'UNBORN_HEAD';
  }
}

export interface CodeStateFingerprint {
  isGitRepo: boolean;
  gitRoot: string | null;
  hasDirtyCodeChanges: boolean;
  codeFiles: string[];
  fingerprint: string | null;
  gitError?: string;
}

function collectChangedCodeFiles(rawLines: readonly string[]): string[] {
  const codeSet = new Set<string>();
  for (const line of rawLines) {
    for (const p of extractPathsFromPorcelainLine(line)) {
      const normalized = p.replace(/\\/g, '/').replace(/^\.\//, '');
      if (!isEphemeralOrDocIgnoredForFingerprint(normalized)) {
        codeSet.add(normalized);
      }
    }
  }
  return Array.from(codeSet).sort((a, b) => a.localeCompare(b));
}

export function computeCodeStateFingerprint(
  projectPath: string,
  execFileSyncFn: typeof execFileSync = execFileSync
): CodeStateFingerprint {
  const gitRoot = resolveExplicitGitRoot(projectPath);
  if (!gitRoot) {
    return {
      isGitRepo: false,
      gitRoot: null,
      hasDirtyCodeChanges: false,
      codeFiles: [],
      fingerprint: null,
    };
  }

  try {
    const gitBin = resolveFixedGitBinary() ?? 'git';
    const raw = execFileSyncFn(
      gitBin,
      ['-c', 'core.quotepath=false', 'status', '--porcelain', '-uall'],
      {
        cwd: gitRoot,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      }
    );
    const rawLines = String(raw)
      .split(/\r?\n/)
      .filter((l) => l.trim().length > 0);

    const codeFiles = collectChangedCodeFiles(rawLines);
    if (codeFiles.length === 0) {
      return {
        isGitRepo: true,
        gitRoot,
        hasDirtyCodeChanges: false,
        codeFiles: [],
        fingerprint: null,
      };
    }

    const headSha = readHeadCommitOrFallback(gitRoot, execFileSyncFn);
    const hasher = crypto.createHash('sha256');
    hasher.update(`HEAD:${headSha}\n`);
    for (const relFile of codeFiles) {
      hasher.update(`${hashSingleCodeEntry(gitRoot, relFile)}\n`);
    }

    return {
      isGitRepo: true,
      gitRoot,
      hasDirtyCodeChanges: true,
      codeFiles,
      fingerprint: hasher.digest('hex'),
    };
  } catch (err: unknown) {
    // Fail-closed inside a detected Git workspace when git status cannot execute
    reportDebugCatchError('qaEvidence.computeCodeStateFingerprint', err);
    const detail = err instanceof Error ? err.message : String(err);
    return {
      isGitRepo: true,
      gitRoot,
      hasDirtyCodeChanges: true,
      codeFiles: ['<git-status-error>'],
      fingerprint: null,
      gitError: sanitizeCommandSecrets(detail),
    };
  }
}

interface QaStageStamp {
  fingerprint: string;
  recorded_at: string;
  head_sha?: string;
}

interface QaRedStageStamp {
  fingerprint: string;
  recorded_at: string;
  failed_count: number;
  head_sha?: string;
}

interface QaEvidenceDocument {
  version: 1;
  stages: Record<string, QaStageStamp>;
  red_verified?: Record<string, QaRedStageStamp>;
}

const RECORDABLE_STAGES = new Set(['lint', 'unit', 'migration', 'integration', 'ci', 'all']);

function resolveSafeEvidenceTarget(root: string, relPath: string): string {
  const safePath = resolveSafeChildPath(root, relPath);
  const segments = relPath.split(/[/\\]+/).filter(Boolean);
  let cursor = path.resolve(root);
  for (const seg of segments) {
    cursor = path.join(cursor, seg);
    const stat = fs.lstatSync(cursor, { throwIfNoEntry: false });
    if (stat?.isSymbolicLink()) {
      throw new Error(`Ruta symlink rechazada por seguridad: ${cursor}`);
    }
  }
  return safePath;
}

function toCleanRecordMap<T>(raw: unknown): Record<string, T> | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return undefined;
  }
  const clean: Record<string, T> = Object.create(null) as Record<string, T>;
  for (const [key, value] of Object.entries(raw as Record<string, T>)) {
    if (key !== '__proto__' && key !== 'constructor' && key !== 'prototype') {
      clean[key] = value;
    }
  }
  return clean;
}

function readEvidenceDocument(evidencePath: string): QaEvidenceDocument {
  try {
    if (fs.existsSync(evidencePath)) {
      const parsed = JSON.parse(fs.readFileSync(evidencePath, 'utf8')) as Partial<QaEvidenceDocument>;
      const stages = toCleanRecordMap<QaStageStamp>(parsed?.stages);
      if (stages) {
        const redMap = toCleanRecordMap<QaRedStageStamp>(parsed.red_verified);
        return { version: 1, stages, ...(redMap ? { red_verified: redMap } : {}) };
      }
    }
  } catch (err: unknown) {
    // Corrupt/unreadable ephemeral evidence file resets cleanly; missing stamp still fails dirty checks
    reportDebugCatchError(`qaEvidence.readEvidenceDocument(${evidencePath})`, err);
  }
  return { version: 1, stages: {} };
}

function writeEvidenceAtomically(evidencePath: string, payload: string): void {
  const nonce = crypto.randomBytes(6).toString('hex');
  const tmpPath = `${evidencePath}.${process.pid}.${nonce}.tmp`;
  try {
    fs.writeFileSync(tmpPath, payload, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    fs.renameSync(tmpPath, evidencePath);
    safeChmodSync(evidencePath, 0o600);
  } catch (err: unknown) {
    try {
      if (fs.existsSync(tmpPath)) {
        fs.unlinkSync(tmpPath);
      }
    } catch {
      // Best-effort cleanup of temp file
    }
    throw err;
  }
}

export function recordRedPhaseEvidence(
  projectPath: string,
  stage: string,
  failedCount: number,
  execFileSyncFn: typeof execFileSync = execFileSync
): void {
  if (failedCount <= 0 || !RECORDABLE_STAGES.has(stage)) {
    return;
  }
  const state = computeCodeStateFingerprint(projectPath, execFileSyncFn);
  if (!state.gitRoot) {
    return;
  }
  try {
    const evidencePath = resolveSafeEvidenceTarget(state.gitRoot, QA_EVIDENCE_REL_PATH);
    fs.mkdirSync(path.dirname(evidencePath), { recursive: true });
    const doc = readEvidenceDocument(evidencePath);
    const headSha = readHeadCommitOrFallback(state.gitRoot, execFileSyncFn);
    const nextRed = { ...(doc.red_verified ?? {}) };
    nextRed[stage] = {
      fingerprint: state.fingerprint ?? 'CLEAN_HEAD',
      recorded_at: new Date().toISOString(),
      failed_count: failedCount,
      head_sha: headSha,
    };
    doc.red_verified = nextRed;
    writeEvidenceAtomically(evidencePath, JSON.stringify(doc, null, 2));
  } catch (err: unknown) {
    reportDebugCatchError('qaEvidence.recordRedPhaseEvidence', err);
  }
}

export function recordQaStageEvidence(
  projectPath: string,
  stage: string,
  status: string,
  execFileSyncFn: typeof execFileSync = execFileSync
): void {
  if (status !== 'PASSED' || !RECORDABLE_STAGES.has(stage)) {
    return;
  }

  const state = computeCodeStateFingerprint(projectPath, execFileSyncFn);
  if (!state.gitRoot) {
    return;
  }

  const stampValue: QaStageStamp = {
    fingerprint: state.fingerprint ?? 'CLEAN_HEAD',
    recorded_at: new Date().toISOString(),
    head_sha: readHeadCommitOrFallback(state.gitRoot, execFileSyncFn),
  };

  try {
    const evidencePath = resolveSafeEvidenceTarget(state.gitRoot, QA_EVIDENCE_REL_PATH);
    fs.mkdirSync(path.dirname(evidencePath), { recursive: true });
    const doc = readEvidenceDocument(evidencePath);
    doc.stages[stage] = stampValue;
    if (stage === 'all' || stage === 'ci') {
      doc.stages.lint = stampValue;
      doc.stages.unit = stampValue;
      doc.stages.integration = stampValue;
    }
    writeEvidenceAtomically(evidencePath, JSON.stringify(doc, null, 2));
  } catch (err: unknown) {
    // Read-only mounted workspaces cannot persist ephemeral cache stamps; emit debug trace only
    reportDebugCatchError('qaEvidence.recordQaStageEvidence', err);
  }
}

export interface LintEvidenceCheckResult {
  passed: boolean;
  status: GateCheckStatus;
  blockers: string[];
  warnings?: string[];
}

export function checkLintEvidenceForDirtyCode(
  projectPath: string,
  execFileSyncFn: typeof execFileSync = execFileSync
): LintEvidenceCheckResult {
  return checkStageEvidenceForDirtyCode(projectPath, 'lint', execFileSyncFn);
}

const RED_GREEN_ELIGIBLE_STAGES = ['unit', 'integration', 'ci', 'all'] as const;

interface RedGreenEvalContext {
  readonly currentHeadSha: string;
  readonly currentFingerprint: string;
}

function pickOwnRecord<T>(map: Record<string, T> | undefined, key: string): T | undefined {
  if (!map || !Object.hasOwn(map, key)) {
    return undefined;
  }
  return map[key];
}

function hasNonEmptyString(val: unknown): val is string {
  return typeof val === 'string' && val.length > 0;
}

function hasValidFailedCount(val: unknown): boolean {
  return typeof val === 'number' && Number.isFinite(val) && val >= 1;
}

function isGreenTimestampAfterRed(redIso: unknown, greenIso: unknown): boolean {
  if (!hasNonEmptyString(redIso) || !hasNonEmptyString(greenIso)) {
    return false;
  }
  const redTs = Date.parse(redIso);
  const greenTs = Date.parse(greenIso);
  return Number.isFinite(redTs) && Number.isFinite(greenTs) && greenTs >= redTs;
}

function isRedStampBoundToCurrentHead(
  redStamp: QaRedStageStamp | undefined,
  currentHeadSha: string
): redStamp is QaRedStageStamp {
  if (!redStamp || !hasNonEmptyString(redStamp.fingerprint)) {
    return false;
  }
  return hasValidFailedCount(redStamp.failed_count) && redStamp.head_sha === currentHeadSha;
}

function hasDistinctFreshGreen(
  redStamp: QaRedStageStamp,
  greenStamp: QaStageStamp | undefined,
  currentFingerprint: string
): greenStamp is QaStageStamp {
  return Boolean(
    greenStamp &&
      hasNonEmptyString(greenStamp.fingerprint) &&
      greenStamp.fingerprint === currentFingerprint &&
      greenStamp.fingerprint !== redStamp.fingerprint
  );
}

function isValidRedGreenPair(
  redStamp: QaRedStageStamp | undefined,
  greenStamp: QaStageStamp | undefined,
  ctx: RedGreenEvalContext
): boolean {
  if (!isRedStampBoundToCurrentHead(redStamp, ctx.currentHeadSha)) {
    return false;
  }
  if (!hasDistinctFreshGreen(redStamp, greenStamp, ctx.currentFingerprint)) {
    return false;
  }
  return isGreenTimestampAfterRed(redStamp.recorded_at, greenStamp.recorded_at);
}

function hasValidRedGreenTransition(
  doc: QaEvidenceDocument,
  ctx: RedGreenEvalContext
): boolean {
  const redMap = doc.red_verified;
  if (!redMap) {
    return false;
  }
  return RED_GREEN_ELIGIBLE_STAGES.some((stage) =>
    isValidRedGreenPair(pickOwnRecord(redMap, stage), pickOwnRecord(doc.stages, stage), ctx)
  );
}

function findFirstBoundRedStage(
  redMap: Record<string, QaRedStageStamp> | undefined,
  currentHeadSha: string
): { stage: string; redStamp: QaRedStageStamp } | null {
  if (!redMap) {
    return null;
  }
  for (const stage of RED_GREEN_ELIGIBLE_STAGES) {
    const stamp = pickOwnRecord(redMap, stage);
    if (isRedStampBoundToCurrentHead(stamp, currentHeadSha)) {
      return { stage, redStamp: stamp };
    }
  }
  return null;
}

function describeBoundRedMismatch(
  stage: string,
  redStamp: QaRedStageStamp,
  greenStamp: QaStageStamp | undefined,
  currentFingerprint: string
): string {
  if (!greenStamp || greenStamp.fingerprint !== currentFingerprint) {
    return `Fase RED registrada para stage="${stage}" en el HEAD actual, pero falta evidencia GREEN vigente para el árbol modificado. Ejecuta run_ephemeral_qa(stage="${stage}") en Docker tras aplicar el fix.`;
  }
  if (greenStamp.fingerprint === redStamp.fingerprint) {
    return `Fase RED y GREEN de stage="${stage}" comparten el mismo fingerprint SHA-256 (sin cambio real de código entre RED y GREEN). Aplica el fix y vuelve a ejecutar run_ephemeral_qa(stage="${stage}").`;
  }
  return `Evidencia GREEN de stage="${stage}" no tiene timestamp posterior a la fase RED registrada. Re-ejecuta run_ephemeral_qa(stage="${stage}") tras confirmar RED.`;
}

function hasStaleRedStamp(
  redMap: Record<string, QaRedStageStamp> | undefined,
  currentHeadSha: string
): boolean {
  if (!redMap) {
    return false;
  }
  return RED_GREEN_ELIGIBLE_STAGES.some((stage) => {
    const stamp = pickOwnRecord(redMap, stage);
    return Boolean(stamp && stamp.head_sha !== currentHeadSha);
  });
}

function formatDirtyFilesLabel(codeFiles: readonly string[]): string {
  const sampleFiles = codeFiles.slice(0, 3).join(', ');
  const suffix = codeFiles.length > 3 ? ` (+${codeFiles.length - 3} más)` : '';
  return `${sampleFiles}${suffix}`;
}

function classifyRedGreenFailure(
  doc: QaEvidenceDocument,
  ctx: RedGreenEvalContext,
  filesLabel: string
): string {
  const bound = findFirstBoundRedStage(doc.red_verified, ctx.currentHeadSha);
  if (bound) {
    return describeBoundRedMismatch(
      bound.stage,
      bound.redStamp,
      pickOwnRecord(doc.stages, bound.stage),
      ctx.currentFingerprint
    );
  }
  if (hasStaleRedStamp(doc.red_verified, ctx.currentHeadSha)) {
    return `Sello TDD RED obsoleto (pertenece a otro commit o carece de head_sha) para el árbol modificado (${filesLabel}). Ejecuta run_ephemeral_qa(stage="unit", expect_red=true) en el HEAD actual antes de aplicar el fix.`;
  }
  return `Falta evidencia verificable TDD RED→GREEN para el árbol modificado (${filesLabel}). Ejecuta run_ephemeral_qa(stage="unit", expect_red=true), aplica el fix y verifica con run_ephemeral_qa(stage="unit") antes de certificar.`;
}

export function checkRedGreenEvidenceForDirtyCode(
  projectPath: string,
  execFileSyncFn: typeof execFileSync = execFileSync
): LintEvidenceCheckResult {
  const state = computeCodeStateFingerprint(projectPath, execFileSyncFn);
  if (state.gitError) {
    return {
      passed: false,
      status: 'FAILED',
      blockers: [
        `No se pudo verificar el árbol Git para evidencia TDD RED→GREEN (fail-closed): ${state.gitError}`,
      ],
    };
  }
  if (!state.gitRoot || !state.fingerprint) {
    return { passed: false, status: 'SKIPPED', blockers: [] };
  }
  const evidencePath = resolveSafeEvidenceTarget(state.gitRoot, QA_EVIDENCE_REL_PATH);
  const doc = readEvidenceDocument(evidencePath);
  const ctx: RedGreenEvalContext = {
    currentHeadSha: readHeadCommitOrFallback(state.gitRoot, execFileSyncFn),
    currentFingerprint: state.fingerprint,
  };
  if (hasValidRedGreenTransition(doc, ctx)) {
    return { passed: true, status: 'PASSED', blockers: [] };
  }
  return {
    passed: false,
    status: 'FAILED',
    blockers: [classifyRedGreenFailure(doc, ctx, formatDirtyFilesLabel(state.codeFiles))],
  };
}

export function checkUnitEvidenceForDirtyCode(
  projectPath: string,
  execFileSyncFn: typeof execFileSync = execFileSync
): LintEvidenceCheckResult {
  return checkStageEvidenceForDirtyCode(projectPath, 'unit', execFileSyncFn);
}

function readHeadCommitTimestampMs(
  gitRoot: string,
  execFileSyncFn: typeof execFileSync
): number | null {
  try {
    const gitBin = resolveFixedGitBinary() ?? 'git';
    const raw = execFileSyncFn(gitBin, ['log', '-1', '--format=%ct'], {
      cwd: gitRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    const epochSec = Number(String(raw).trim());
    return Number.isFinite(epochSec) && epochSec > 0 ? epochSec * 1000 : null;
  } catch (err: unknown) {
    reportDebugCatchError('qaEvidence.readHeadCommitTimestampMs', err);
    return null;
  }
}

function isStageStampStaleAgainstHead(
  stageStamp: QaStageStamp,
  currentHeadSha: string,
  headCommitTsMs: number | null
): boolean {
  if (stageStamp.head_sha && currentHeadSha && stageStamp.head_sha !== currentHeadSha) {
    return true;
  }
  const recordedMs = Date.parse(stageStamp.recorded_at);
  return (
    headCommitTsMs !== null &&
    Number.isFinite(recordedMs) &&
    recordedMs + 1000 < headCommitTsMs
  );
}

function evaluateCleanTreeStaleEvidence(
  gitRoot: string,
  stage: 'lint' | 'unit',
  execFileSyncFn: typeof execFileSync
): LintEvidenceCheckResult {
  const evidencePath = resolveSafeEvidenceTarget(gitRoot, QA_EVIDENCE_REL_PATH);
  if (!fs.existsSync(evidencePath)) {
    return { passed: false, status: 'SKIPPED', blockers: [] };
  }
  const doc = readEvidenceDocument(evidencePath);
  const stageStamp = doc.stages[stage];
  if (!stageStamp) {
    return { passed: false, status: 'SKIPPED', blockers: [] };
  }
  const currentHeadSha = readHeadCommitOrFallback(gitRoot, execFileSyncFn);
  const headCommitTsMs = readHeadCommitTimestampMs(gitRoot, execFileSyncFn);
  if (!isStageStampStaleAgainstHead(stageStamp, currentHeadSha, headCommitTsMs)) {
    return { passed: false, status: 'SKIPPED', blockers: [] };
  }
  return {
    passed: false,
    status: 'SKIPPED',
    blockers: [],
    warnings: [
      `[STALE_EVIDENCE] Evidencia de stage="${stage}" en ${QA_EVIDENCE_REL_PATH} precede al commit HEAD actual (${currentHeadSha.slice(0, 12)}). Re-ejecuta run_ephemeral_qa(stage="${stage}") en Docker para refrescar el sello.`,
    ],
  };
}

function checkStageEvidenceForDirtyCode(
  projectPath: string,
  stage: 'lint' | 'unit',
  execFileSyncFn: typeof execFileSync = execFileSync
): LintEvidenceCheckResult {
  const state = computeCodeStateFingerprint(projectPath, execFileSyncFn);
  if (state.gitError) {
    return {
      passed: false,
      status: 'FAILED',
      blockers: [
        `No se pudo verificar el árbol Git para evidencia stage="${stage}" (fail-closed): ${state.gitError}`,
      ],
    };
  }
  if (!state.gitRoot) {
    return { passed: false, status: 'SKIPPED', blockers: [] };
  }
  if (!state.fingerprint) {
    return evaluateCleanTreeStaleEvidence(state.gitRoot, stage, execFileSyncFn);
  }

  const evidencePath = resolveSafeEvidenceTarget(state.gitRoot, QA_EVIDENCE_REL_PATH);
  const doc = readEvidenceDocument(evidencePath);
  const stageStamp = doc.stages[stage];
  const currentHeadSha = readHeadCommitOrFallback(state.gitRoot, execFileSyncFn);
  const headMatches = !stageStamp?.head_sha || stageStamp.head_sha === currentHeadSha;

  if (stageStamp && stageStamp.fingerprint === state.fingerprint && headMatches) {
    return { passed: true, status: 'PASSED', blockers: [] };
  }

  const sampleFiles = state.codeFiles.slice(0, 3).join(', ');
  const suffix = state.codeFiles.length > 3 ? ` (+${state.codeFiles.length - 3} más)` : '';
  const stalePrefix = stageStamp ? '[STALE_EVIDENCE] ' : '';
  return {
    passed: false,
    status: 'FAILED',
    blockers: [
      `${stalePrefix}Falta evidencia vigente de run_ephemeral_qa(stage="${stage}") para el árbol de código modificado (${sampleFiles}${suffix}). Ejecuta stage="${stage}" (o stage="ci"/"all") en Docker antes de certificar.`,
    ],
  };
}

export interface RawFindingInput {
  layer?: string;
  stack?: string;
  relative_file?: string;
  file?: string;
  path?: string;
  rule_or_test_name?: string;
  rule?: string;
  test_name?: string;
  code?: string;
  canonical_message?: string;
  symbol?: string;
  message?: string;
  error_summary?: string;
}

export interface NormalizedFindingRecord {
  fingerprint: string;
  layer: string;
  stack: string;
  relative_file: string;
  rule_or_test_name: string;
  canonical_message: string;
}

interface CertifyRunRecord {
  recorded_at: string;
  fingerprints: string[];
  items: Record<string, NormalizedFindingRecord>;
}

interface CertifySessionRecord {
  updated_at: string;
  runs: CertifyRunRecord[];
  stage_runs: Record<string, CertifyRunRecord[]>;
  streaks?: Record<string, number>;
  oscillations?: Record<string, number>;
}

const CERTIFY_STATE_SCHEMA_VERSION = 2 as const;

interface CertifyStateDocument {
  version: typeof CERTIFY_STATE_SCHEMA_VERSION;
  sessions: Record<string, CertifySessionRecord>;
}

function firstNonEmptyString(values: Array<string | undefined>, fallback: string): string {
  for (const val of values) {
    if (typeof val === 'string' && val.trim().length > 0) {
      return val.trim();
    }
  }
  return fallback;
}

function stripKnownContainerPrefixes(filePath: string): string {
  let current = filePath;
  let changed = true;
  while (changed) {
    changed = false;
    for (const prefix of CONTAINER_PREFIXES) {
      if (current.startsWith(prefix)) {
        current = current.slice(prefix.length);
        changed = true;
      }
    }
  }
  return current;
}

function trimTrailingSlashes(raw: string): string {
  let end = raw.length;
  while (end > 0 && raw[end - 1] === '/') {
    end -= 1;
  }
  return raw.slice(0, end);
}

function normalizeRelativeFindingFile(rawPath: string, workspacePath: string): string {
  let cleaned = sanitizeCommandSecrets(rawPath).replace(/\\/g, '/').trim();
  cleaned = cleaned
    .replace(COLON_LINE_COL_SUFFIX_RE, '')
    .replace(COLON_LINE_SUFFIX_RE, '')
    .replace(PAREN_LINE_COL_SUFFIX_RE, '');
  const wsPrefix = `${trimTrailingSlashes(path.resolve(workspacePath).replace(/\\/g, '/'))}/`;
  if (cleaned.startsWith(wsPrefix)) {
    cleaned = cleaned.slice(wsPrefix.length);
  }
  cleaned = stripKnownContainerPrefixes(cleaned).replace(TMP_PATH_RE, TMP_MASK);
  return cleaned || UNKNOWN_TOKEN;
}

function normalizeCanonicalMessage(rawMessage: string): string {
  let cleaned = sanitizeCommandSecrets(rawMessage);
  for (const [pattern, replacement] of MESSAGE_NORMALIZATION_RULES) {
    cleaned = cleaned.replace(pattern, replacement);
  }
  return cleaned.trim();
}

export function computeFindingFingerprint(
  finding: Omit<NormalizedFindingRecord, 'fingerprint'>
): string {
  const canonical = [
    finding.layer,
    finding.stack,
    finding.relative_file,
    finding.rule_or_test_name,
    finding.canonical_message,
  ].join('\x1f');
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex').slice(0, 16);
}

export function normalizeFindingForFingerprint(
  raw: RawFindingInput,
  workspacePath: string,
  defaultLayer = 'qa'
): NormalizedFindingRecord {
  const layer = firstNonEmptyString([raw.layer], defaultLayer).toLowerCase();
  const stack = firstNonEmptyString([raw.stack], 'generic').toLowerCase();
  const relative_file = normalizeRelativeFindingFile(
    firstNonEmptyString([raw.relative_file, raw.file, raw.path], UNKNOWN_TOKEN),
    workspacePath
  );
  const rule_or_test_name = normalizeCanonicalMessage(
    firstNonEmptyString([raw.rule_or_test_name, raw.rule, raw.test_name, raw.code], '<unspecified>')
  );
  const canonical_message = normalizeCanonicalMessage(
    firstNonEmptyString(
      [raw.canonical_message, raw.symbol, raw.message, raw.error_summary],
      rule_or_test_name
    )
  );
  const base = { layer, stack, relative_file, rule_or_test_name, canonical_message };
  return { ...base, fingerprint: computeFindingFingerprint(base) };
}

function runGitTrimmed(
  cwd: string,
  args: string[],
  execFileSyncFn: typeof execFileSync
): string | null {
  try {
    const gitBin = resolveFixedGitBinary() ?? 'git';
    const raw = execFileSyncFn(gitBin, args, {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    const out = String(raw).trim();
    return out || null;
  } catch (err: unknown) {
    // Non-git or unborn branch metadata falls back to path-based session key
    reportDebugCatchError(`qaEvidence.readGitCommandOutput(${args.join(' ')})`, err);
    return null;
  }
}

export function resolveQaSessionKey(
  projectPath: string,
  execFileSyncFn: typeof execFileSync = execFileSync
): string {
  const root = resolveExplicitGitRoot(projectPath) ?? path.resolve(projectPath);
  const branchRaw = runGitTrimmed(root, ['rev-parse', '--abbrev-ref', 'HEAD'], execFileSyncFn);
  if (!branchRaw) {
    return 'nogit:unborn';
  }
  const branch = branchRaw === 'HEAD' ? 'detached' : branchRaw;
  for (const ref of ['origin/main', 'main']) {
    const base = runGitTrimmed(root, ['merge-base', 'HEAD', ref], execFileSyncFn);
    if (base) {
      return `${branch}:${base.slice(0, 12)}`;
    }
  }
  const head = runGitTrimmed(root, ['rev-parse', '--verify', 'HEAD'], execFileSyncFn);
  return `${branch}:${head ? head.slice(0, 12) : 'unborn'}`;
}

function parseNumericStageRecord(raw: unknown): Record<string, number> | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return undefined;
  }
  const out: Record<string, number> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof v === 'number' && Number.isFinite(v)) {
      out[k] = v;
    }
  }
  return out;
}

function normalizeStageRunsMap(raw: unknown): Record<string, CertifyRunRecord[]> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return {};
  }
  const stageRuns: Record<string, CertifyRunRecord[]> = {};
  for (const [stageKey, arr] of Object.entries(raw as Record<string, unknown>)) {
    if (Array.isArray(arr)) {
      stageRuns[stageKey] = arr as CertifyRunRecord[];
    }
  }
  return stageRuns;
}

function normalizeSessionEntry(entry: unknown): CertifySessionRecord {
  const empty: CertifySessionRecord = { updated_at: '', runs: [], stage_runs: {} };
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
    return empty;
  }
  const rawObj = entry as {
    updated_at?: unknown;
    runs?: unknown;
    stage_runs?: unknown;
    streaks?: unknown;
    oscillations?: unknown;
  };
  const streaks = parseNumericStageRecord(rawObj.streaks);
  const oscillations = parseNumericStageRecord(rawObj.oscillations);
  return {
    updated_at: typeof rawObj.updated_at === 'string' ? rawObj.updated_at : '',
    runs: Array.isArray(rawObj.runs) ? (rawObj.runs as CertifyRunRecord[]) : [],
    stage_runs: normalizeStageRunsMap(rawObj.stage_runs),
    ...(streaks ? { streaks } : {}),
    ...(oscillations ? { oscillations } : {}),
  };
}

function readCertifyStateDocument(root: string, relPath: string): { statePath: string; doc: CertifyStateDocument } {
  const statePath = resolveSafeEvidenceTarget(root, relPath);
  if (!fs.existsSync(statePath)) {
    return { statePath, doc: { version: CERTIFY_STATE_SCHEMA_VERSION, sessions: {} } };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(statePath, 'utf8')) as { sessions?: unknown };
    if (!parsed || typeof parsed !== 'object' || !parsed.sessions || typeof parsed.sessions !== 'object' || Array.isArray(parsed.sessions)) {
      return { statePath, doc: { version: CERTIFY_STATE_SCHEMA_VERSION, sessions: {} } };
    }
    const sessions: Record<string, CertifySessionRecord> = {};
    for (const [key, entry] of Object.entries(parsed.sessions as Record<string, unknown>)) {
      sessions[key] = normalizeSessionEntry(entry);
    }
    return { statePath, doc: { version: CERTIFY_STATE_SCHEMA_VERSION, sessions } };
  } catch (err: unknown) {
    // Corrupt circuit-breaker state resets cleanly rather than crashing gate evaluation
    reportDebugCatchError(`qaEvidence.readCertifyStateDocument(${statePath})`, err);
    return { statePath, doc: { version: CERTIFY_STATE_SCHEMA_VERSION, sessions: {} } };
  }
}

export function safeChmodSync(
  targetPath: string,
  mode: number,
  chmodFn: (p: string, m: number) => void = fs.chmodSync
): void {
  try {
    chmodFn(targetPath, mode);
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code !== 'EPERM' && code !== 'EROFS' && code !== 'ENOSYS') {
      throw err;
    }
  }
}

function writeCertifyStateDocument(root: string, relPath: string, doc: CertifyStateDocument): void {
  const statePath = resolveSafeEvidenceTarget(root, relPath);
  const parent = path.dirname(statePath);
  fs.mkdirSync(parent, { recursive: true, mode: 0o700 });
  safeChmodSync(parent, 0o700);
  writeEvidenceAtomically(statePath, `${JSON.stringify(doc, null, 2)}\n`);
}

function countOscillations(historySets: ReadonlyArray<Set<string>>, fingerprint: string): number {
  let seenBefore = false;
  let wasAbsent = false;
  let oscillations = 0;
  for (const fpSet of historySets) {
    const present = fpSet.has(fingerprint);
    if (present && seenBefore && wasAbsent) {
      oscillations += 1;
    }
    if (present) {
      seenBefore = true;
      wasAbsent = false;
    } else if (seenBefore) {
      wasAbsent = true;
    }
  }
  return oscillations;
}

function countTrailingStreak(historySets: ReadonlyArray<Set<string>>, fingerprint: string): number {
  let streak = 0;
  for (let idx = historySets.length - 1; idx >= 0; idx -= 1) {
    const entrySet = historySets[idx];
    if (!entrySet || !entrySet.has(fingerprint)) {
      break;
    }
    streak += 1;
  }
  return streak;
}

function evaluateFindingHistory(
  finding: NormalizedFindingRecord,
  historySets: ReadonlyArray<Set<string>>,
  maxStreak: number
): { summary: QaTrackedFindingSummary; blocking: boolean } {
  const fp = finding.fingerprint;
  const oscillations = countOscillations([...historySets, new Set([fp])], fp);
  const prevSet = historySets.length > 0 ? historySets[historySets.length - 1] : null;
  let status: TrackedFindingStatus = 'NEW';
  let consecutive_streak = 1;
  if (prevSet && prevSet.has(fp)) {
    status = 'PERSISTENT';
    consecutive_streak = 1 + countTrailingStreak(historySets, fp);
  } else if (oscillations > 0) {
    status = 'REGRESSION_OSCILLATION';
  }
  const blocking = consecutive_streak >= maxStreak || oscillations >= 1;
  return {
    summary: {
      ...finding,
      status,
      consecutive_streak,
      oscillations,
    },
    blocking,
  };
}

export interface RecordStageFindingsOptions {
  readonly maxStreak?: number;
  readonly execFileSyncFn?: typeof execFileSync;
}

function persistCertifyStateSafe(root: string, doc: CertifyStateDocument): void {
  try {
    writeCertifyStateDocument(root, CERTIFY_STATE_REL_PATH, doc);
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code !== 'EROFS' && code !== 'EACCES' && code !== 'EPERM') {
      throw err;
    }
    reportDebugCatchError('qaEvidence.recordQaStageFindingsState', err);
  }
}

function dedupeNormalizedFindings(
  rawFindings: readonly RawFindingInput[],
  root: string,
  stage: string
): { readonly orderedKeys: string[]; readonly deduped: Map<string, NormalizedFindingRecord> } {
  const deduped = new Map<string, NormalizedFindingRecord>();
  for (const item of rawFindings) {
    const normalized = normalizeFindingForFingerprint(item, root, stage);
    deduped.set(normalized.fingerprint, normalized);
  }
  const orderedKeys = Array.from(deduped.keys()).sort((a, b) => a.localeCompare(b));
  return { orderedKeys, deduped };
}

export function recordQaStageFindingsState(
  projectPath: string,
  stage: string,
  rawFindings: readonly RawFindingInput[],
  options: RecordStageFindingsOptions = {}
): QaCircuitBreakerAlert {
  const maxStreak = options.maxStreak ?? DEFAULT_BREAKER_MAX_STREAK;
  const execFileSyncFn = options.execFileSyncFn ?? execFileSync;
  if (!TRACKABLE_BREAKER_STAGES.has(stage)) {
    return {
      triggered: false,
      code: null,
      session_key: '',
      max_streak_observed: 0,
      oscillations_observed: 0,
      blocking_findings: [],
    };
  }

  const root = resolveExplicitGitRoot(projectPath) ?? path.resolve(projectPath);
  const sessionKey = resolveQaSessionKey(root, execFileSyncFn);
  const { doc } = readCertifyStateDocument(root, CERTIFY_STATE_REL_PATH);
  const session = doc.sessions[sessionKey] ?? { updated_at: '', runs: [], stage_runs: {} };
  const priorRuns = (session.stage_runs[stage] ?? []).slice(-MAX_BREAKER_HISTORY_RUNS);
  const historySets = priorRuns.map((run) => new Set(run.fingerprints));
  const { orderedKeys, deduped } = dedupeNormalizedFindings(rawFindings, root, stage);

  const blockingFindings: QaTrackedFindingSummary[] = [];
  let maxStreakObserved = 0;
  let oscillationsObserved = 0;
  const itemsRecord: Record<string, NormalizedFindingRecord> = {};

  for (const fp of orderedKeys) {
    const finding = deduped.get(fp) as NormalizedFindingRecord;
    itemsRecord[fp] = finding;
    const evaluated = evaluateFindingHistory(finding, historySets, maxStreak);
    maxStreakObserved = Math.max(maxStreakObserved, evaluated.summary.consecutive_streak);
    oscillationsObserved += evaluated.summary.oscillations;
    if (evaluated.blocking) {
      blockingFindings.push(evaluated.summary);
    }
  }

  const nowIso = new Date().toISOString();
  const nextStageRuns = [
    ...priorRuns,
    { recorded_at: nowIso, fingerprints: orderedKeys, items: itemsRecord },
  ].slice(-MAX_BREAKER_HISTORY_RUNS);
  session.updated_at = nowIso;
  session.stage_runs[stage] = nextStageRuns;
  session.streaks = { ...(session.streaks ?? {}), [stage]: maxStreakObserved };
  session.oscillations = { ...(session.oscillations ?? {}), [stage]: oscillationsObserved };
  doc.sessions[sessionKey] = session;
  persistCertifyStateSafe(root, doc);

  const triggered = blockingFindings.length > 0;
  return {
    triggered,
    code: triggered ? BREAKER_CODE : null,
    session_key: sessionKey,
    max_streak_observed: maxStreakObserved,
    oscillations_observed: oscillationsObserved,
    blocking_findings: blockingFindings,
  };
}

export function resetQaFindingsState(
  projectPath: string,
  execFileSyncFn: typeof execFileSync = execFileSync
): string {
  const root = resolveExplicitGitRoot(projectPath) ?? path.resolve(projectPath);
  const sessionKey = resolveQaSessionKey(root, execFileSyncFn);
  const { doc } = readCertifyStateDocument(root, CERTIFY_STATE_REL_PATH);
  delete doc.sessions[sessionKey];
  writeCertifyStateDocument(root, CERTIFY_STATE_REL_PATH, doc);
  return sessionKey;
}
