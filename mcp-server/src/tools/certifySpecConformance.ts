// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  DEFAULT_SPECS_DIR,
  type LoadedQa11xConfig,
  readQa11xConfig,
} from '../services/qa11xConfig.js';
import { resolveExplicitGitRoot } from '../services/qa-evidence.js';
import { reportDebugCatchError } from '../utils/diagnosticFormatter.js';

const UTF8 = 'utf8' as const;
const CHECKPOINT_REL = path.join('.agents', '.cache', 'session_checkpoint.json');

const REQ_DEF_RE = /^\s*[-*]\s+\*{0,2}(REQ-\d{3,})\*{0,2}\b(.*)$/;
const MATRIX_ROW_RE = /^\|\s*`?(REQ-\d{3,})`?\s*\|([^|]+)\|([^|]+)\|([^|]+)\|([^|]+)\|([^|]*)\|/;
const EARS_MODAL_RE = /\b(?:SHALL|DEBE|IF|THEN|SI|ENTONCES)\b/i;
const UNWANTED_RE = /(?:\(`?Unwanted`?\)|\bIF\b.*\bTHEN\b|\bSI\b.*\bENTONCES\b)/i;
const VAGUE_ADVERB_RE =
  /\b(?:fast|scalable|r[aá]pido|escalable|efficient|eficiente)\b|\b(?:be|is|remain)\s+secure\b|\b(?:ser|sea)\s+seguro\b/i;
const LINE_NUM_RE = /^L?(\d+)$/;
const PROD_EXT_RE = /\.(?:py|ts|tsx|js|jsx|mjs|cjs|vue|svelte|php|go|rs|java|kt|cs|dart|sh)$/i;
const TEST_FILE_PATTERNS: readonly RegExp[] = [
  /(?:^|\/)(?:tests?|__tests__|e2e|fixtures)\//i,
  /\.(?:unit|spec|test|e2e)\.[a-z0-9]+$/i,
  /(?:^|\/)test_[^/]+\.(?:py|php)$/i,
  /_test\.(?:py|go|dart|rs)$/i,
  /(?:Test|Tests)\.(?:php|cs|java|kt)$/,
  /\.(?:feature|bats)$/i,
];
const HIGH_RISK_PATH_RE = /(?:^|\/)(?:routes?|routers?|controllers?|models?|migrations?|schemas?|api)\//i;
const IGNORED_PROD_PREFIXES = ['.agents/', 'docs/', 'graphify-out/', 'catalogs/', '.github/'] as const;
const GIT_CMD = 'git' as const;

const VALID_SPEC_STATUSES = new Set(['DRAFT', 'APPROVED', 'SUPERSEDED']);
const VALID_ORIGINS = new Set(['FORWARD', 'BACKFILL_AS_BUILT']);
const VALID_ROW_STATUSES = new Set(['PENDING', 'PASS', 'PARTIAL', 'MISSING', 'DEVIATION', 'RETIRED']);

interface MatrixRow {
  readonly reqId: string;
  readonly priority: string;
  readonly status: string;
  readonly implRef: string;
  readonly testRef: string;
  readonly notes: string;
}

export interface SpecConformanceCheckResult {
  readonly status: 'PASSED' | 'FAILED' | 'SKIPPED';
  readonly specsChecked: string[];
  readonly blockers: string[];
  readonly warnings: string[];
}

function isSafeRelParts(parts: readonly string[]): boolean {
  return !parts.some((p) => !p || p === '.' || p === '..' || p.includes(':'));
}

function walkNoSymlinks(realRoot: string, parts: readonly string[]): string | null {
  let cur = realRoot;
  for (const part of parts) {
    cur = path.join(cur, part);
    const stat = fs.lstatSync(cur, { throwIfNoEntry: false });
    if (stat?.isSymbolicLink()) return null;
  }
  return cur;
}

function resolveSafeRelativeFile(
  projectPath: string,
  rawRel: string
): { readonly ok: true; readonly fullPath: string } | { readonly ok: false; readonly error: string } {
  const clean = rawRel.trim().replace(/^`|`$/g, '').replace(/\\/g, '/').replace(/^\.\//, '');
  const parts = clean.split('/');
  if (!clean || clean.length > 256 || clean.startsWith('/') || clean.includes('\0') || !isSafeRelParts(parts)) {
    return { ok: false, error: `Ruta insegura o inválida (SEC-PATH-01): '${rawRel}'.` };
  }
  const realRoot = fs.realpathSync(projectPath);
  const fullPath = walkNoSymlinks(realRoot, parts);
  if (fullPath === null) {
    return { ok: false, error: `Symlink no permitido (SEC-PATH-01): '${clean}'.` };
  }
  return { ok: true, fullPath };
}

function readCheckpointFileSpecPath(ckptPath: string): string | null {
  try {
    const stat = fs.lstatSync(ckptPath, { throwIfNoEntry: false });
    if (!stat || stat.isSymbolicLink() || !stat.isFile()) return null;
    const data = JSON.parse(fs.readFileSync(ckptPath, UTF8)) as Record<string, unknown>;
    if (data.status !== 'IN_PROGRESS' || typeof data.spec_path !== 'string') return null;
    const trimmed = data.spec_path.trim();
    return trimmed.length > 0 ? trimmed : null;
  } catch (err: unknown) {
    reportDebugCatchError('certifySpecConformance.readActiveCheckpointSpecPath', err);
    return null;
  }
}

function readActiveCheckpointSpecPath(
  projectPath: string,
  gitRoot: string | null
): { readonly specPath: string; readonly baseDir: string } | null {
  const localSpec = readCheckpointFileSpecPath(path.join(projectPath, CHECKPOINT_REL));
  if (localSpec) return { specPath: localSpec, baseDir: projectPath };
  if (gitRoot && path.resolve(gitRoot) !== path.resolve(projectPath)) {
    const parentSpec = readCheckpointFileSpecPath(path.join(gitRoot, CHECKPOINT_REL));
    if (parentSpec) return { specPath: parentSpec, baseDir: gitRoot };
  }
  return null;
}

function parsePorcelainLine(line: string): string {
  if (line.length < 4 || line.charAt(0) === 'D' || line.charAt(1) === 'D') return '';
  let raw = line.slice(3).trim();
  const arrowIdx = raw.indexOf(' -> ');
  if (arrowIdx >= 0) raw = raw.slice(arrowIdx + 4).trim();
  return raw.replace(/^"|"$/g, '').replace(/\\/g, '/');
}

function runGitTextSafe(gitRoot: string, args: readonly string[]): string | null {
  try {
    return execFileSync(GIT_CMD, ['-c', 'core.quotepath=false', ...args], {
      cwd: gitRoot,
      encoding: UTF8,
      timeout: 5000,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
  } catch (err: unknown) {
    reportDebugCatchError(`certifySpecConformance.runGitTextSafe(${args[0] ?? ''})`, err);
    return null;
  }
}

function buildDiffBaseCandidates(explicitBaseRef?: string): string[] {
  const candidates: string[] = [];
  if (explicitBaseRef?.trim()) candidates.push(explicitBaseRef.trim());
  const ghBase = process.env.GITHUB_BASE_REF?.trim();
  if (ghBase) candidates.push(`origin/${ghBase}`);
  candidates.push('HEAD~1');
  return candidates;
}

function collectGitDiffFiles(gitRoot: string, explicitBaseRef?: string): string[] {
  for (const ref of buildDiffBaseCandidates(explicitBaseRef)) {
    if (runGitTextSafe(gitRoot, ['rev-parse', '--verify', ref]) === null) continue;
    const diffOut = runGitTextSafe(gitRoot, ['diff', '--name-only', '--diff-filter=ACMR', `${ref}...HEAD`]);
    if (diffOut === null) continue;
    const files = diffOut
      .split(/\r?\n/)
      .map((line) => line.trim().replace(/^"|"$/g, '').replace(/\\/g, '/'))
      .filter((line) => line.length > 0);
    return Array.from(new Set(files)).sort((a, b) => a.localeCompare(b));
  }
  return [];
}

function collectGitChangedFiles(
  projectPath: string,
  gitRoot: string | null,
  explicitBaseRef?: string
): string[] {
  if (!gitRoot) return [];
  const statusOut = runGitTextSafe(gitRoot, ['status', '--porcelain=v1', '-uall']);
  const out = new Set<string>();
  if (statusOut !== null) {
    for (const line of statusOut.split(/\r?\n/)) {
      const clean = parsePorcelainLine(line);
      if (clean) out.add(clean);
    }
  }
  if (explicitBaseRef?.trim() || out.size === 0) {
    for (const file of collectGitDiffFiles(gitRoot, explicitBaseRef)) {
      out.add(file);
    }
  }
  const relSub = path.relative(gitRoot, projectPath).replace(/\\/g, '/');
  if (!relSub || relSub === '.') {
    return Array.from(out).sort((a, b) => a.localeCompare(b));
  }
  const subPrefix = `${relSub}/`;
  return Array.from(out)
    .map((p) => (p.startsWith(subPrefix) ? p.slice(subPrefix.length) : p))
    .sort((a, b) => a.localeCompare(b));
}

function isProdCodeFile(relPath: string): boolean {
  if (IGNORED_PROD_PREFIXES.some((prefix) => relPath.startsWith(prefix))) return false;
  return PROD_EXT_RE.test(relPath) && !TEST_FILE_PATTERNS.some((pattern) => pattern.test(relPath));
}

function stripFencedCode(lines: readonly string[]): string[] {
  const out: string[] = [];
  let inFence = false;
  for (const line of lines) {
    if (line.trim().startsWith('```')) {
      inFence = !inFence;
      continue;
    }
    if (!inFence) out.push(line);
  }
  return out;
}

function extractHeaderToken(line: string, fieldName: string): string | null {
  let trimmed = line.trim();
  if (trimmed.startsWith('- ') || trimmed.startsWith('* ')) {
    trimmed = trimmed.slice(2).trim();
  }
  const normalized = trimmed.replaceAll('*', '');
  const colonIdx = normalized.indexOf(':');
  if (colonIdx <= 0) return null;
  const key = normalized.slice(0, colonIdx).trim().toLowerCase();
  if (key !== fieldName) return null;
  const rawVal = normalized.slice(colonIdx + 1).trim().replace(/^`/, '');
  const match = /^[a-z_]+/i.exec(rawVal);
  return match ? match[0].toUpperCase() : null;
}

function extractSpecMetadata(lines: readonly string[]): { readonly status: string | null; readonly origin: string } {
  let status: string | null = null;
  let origin = 'FORWARD';
  for (const line of lines.slice(0, 40)) {
    if (status === null) {
      status = extractHeaderToken(line, 'status');
    }
    const foundOrigin = extractHeaderToken(line, 'origin');
    if (foundOrigin !== null) {
      origin = foundOrigin;
    }
  }
  return { status, origin };
}

function checkSingleReqBody(relSpec: string, reqId: string, body: string): string[] {
  const errs: string[] = [];
  if (!EARS_MODAL_RE.test(body)) {
    errs.push(`${relSpec}: '${reqId}' carece de sintaxis EARS (SHALL/DEBE/IF...THEN).`);
  }
  if (VAGUE_ADVERB_RE.test(body) && !/\d/.test(body)) {
    errs.push(`${relSpec}: '${reqId}' usa adverbio no medible sin umbral numérico.`);
  }
  return errs;
}

function parseRequirements(
  lines: readonly string[],
  relSpec: string
): { readonly reqs: Map<string, string>; readonly errors: string[] } {
  const reqs = new Map<string, string>();
  const errors: string[] = [];
  for (const line of lines) {
    const match = REQ_DEF_RE.exec(line);
    if (!match) continue;
    const reqId = match[1]!;
    const body = (match[2] ?? '').trim();
    if (reqs.has(reqId)) {
      errors.push(`${relSpec}: ID duplicado '${reqId}'.`);
      continue;
    }
    reqs.set(reqId, body);
    errors.push(...checkSingleReqBody(relSpec, reqId, body));
  }
  if (reqs.size === 0) {
    errors.push(`${relSpec}: no define ningún requisito REQ-NNN.`);
  } else if (reqs.size >= 2 && !Array.from(reqs.values()).some((b) => UNWANTED_RE.test(b))) {
    errors.push(`${relSpec}: requiere al menos 1 cláusula Unwanted (IF...THEN) para fallos.`);
  }
  return { reqs, errors };
}

function parseMatrixRows(
  lines: readonly string[],
  relSpec: string
): { readonly rows: Map<string, MatrixRow>; readonly errors: string[] } {
  const rows = new Map<string, MatrixRow>();
  const errors: string[] = [];
  for (const line of lines) {
    const match = MATRIX_ROW_RE.exec(line.trim());
    if (!match) continue;
    const reqId = match[1]!.trim();
    if (rows.has(reqId)) {
      errors.push(`${relSpec}: fila duplicada '${reqId}' en la Matriz de Conformidad.`);
      continue;
    }
    rows.set(reqId, {
      reqId,
      priority: (match[2] ?? '').trim().toUpperCase(),
      status: (match[3] ?? '').trim().toUpperCase(),
      implRef: (match[4] ?? '').trim(),
      testRef: (match[5] ?? '').trim(),
      notes: (match[6] ?? '').trim(),
    });
  }
  return { rows, errors };
}

interface LineTokenCheckInput {
  readonly text: string;
  readonly relFile: string;
  readonly lineStr?: string;
  readonly label: string;
  readonly requiredToken?: string;
}

function checkLineAndToken(input: LineTokenCheckInput): string[] {
  const errs: string[] = [];
  if (input.lineStr !== undefined) {
    const lineNo = Number.parseInt(input.lineStr, 10);
    const totalLines =
      input.text.length === 0 ? 0 : input.text.replace(/\r?\n$/, '').split(/\r?\n/).length;
    if (lineNo < 1 || lineNo > totalLines) {
      errs.push(`${input.label}: línea L${lineNo} fuera de rango en '${input.relFile}' (${totalLines} líneas).`);
    }
  }
  if (input.requiredToken && !input.text.includes(input.requiredToken)) {
    errs.push(
      `${input.label}: archivo de prueba '${input.relFile}' no contiene token literal '${input.requiredToken}'.`
    );
  }
  return errs;
}

function parseFileLineSpec(cleaned: string): { readonly relFile: string; readonly lineStr?: string } | null {
  if (!cleaned || cleaned.toUpperCase() === 'TBD' || /\s/.test(cleaned)) {
    return null;
  }
  const colonIdx = cleaned.lastIndexOf(':');
  if (colonIdx === -1) {
    return { relFile: cleaned };
  }
  const relFile = cleaned.slice(0, colonIdx);
  const lineMatch = LINE_NUM_RE.exec(cleaned.slice(colonIdx + 1));
  if (!relFile || !lineMatch?.[1]) {
    return null;
  }
  return { relFile, lineStr: lineMatch[1] };
}

function splitFileLineRefs(rawRef: string): string[] {
  const nonEmpty = rawRef
    .split(',')
    .map((part) => part.trim().replace(/^`|`$/g, ''))
    .filter((part) => part.length > 0);
  return nonEmpty.length > 0 ? nonEmpty : [''];
}

function verifySingleFileLineRef(
  projectPath: string,
  cleaned: string,
  label: string,
  requiredToken?: string
): string[] {
  const parsed = parseFileLineSpec(cleaned);
  if (!parsed) {
    return [`${label}: referencia inválida '${cleaned}' (use archivo:Línea).`];
  }
  const resolved = resolveSafeRelativeFile(projectPath, parsed.relFile);
  if (!resolved.ok) return [`${label}: ${resolved.error}`];
  const stat = fs.lstatSync(resolved.fullPath, { throwIfNoEntry: false });
  if (!stat?.isFile()) return [`${label}: archivo no encontrado en disco '${parsed.relFile}'.`];
  const text = fs.readFileSync(resolved.fullPath, UTF8);
  return checkLineAndToken({ text, relFile: parsed.relFile, lineStr: parsed.lineStr, label, requiredToken });
}

function verifyFileLineRef(
  projectPath: string,
  rawRef: string,
  label: string,
  requiredToken?: string
): string[] {
  const parts = splitFileLineRefs(rawRef);
  const errors: string[] = [];
  for (const part of parts) {
    errors.push(...verifySingleFileLineRef(projectPath, part, label, requiredToken));
  }
  return errors;
}

function checkRowStatusRule(relSpec: string, row: MatrixRow, effectivePriority: string): string | null {
  if (!VALID_ROW_STATUSES.has(row.status)) {
    return `${relSpec}: estado inválido '${row.status}' en matriz para ${row.reqId}.`;
  }
  if (effectivePriority === 'MUST' && ['PENDING', 'PARTIAL', 'MISSING'].includes(row.status)) {
    return `${relSpec}: requisito MUST '${row.reqId}' incompleto (Status=${row.status}).`;
  }
  if (row.status === 'DEVIATION' && !row.notes.toUpperCase().includes('DELTA-APPROVED')) {
    return `${relSpec}: deriva sin aprobar en '${row.reqId}' (marque DELTA-APPROVED o corrija código).`;
  }
  return null;
}

function isSelfSpecCitation(relSpec: string, rawRef: string): boolean {
  const normSpec = relSpec.replace(/\\/g, '/').replace(/^\.\//, '');
  return splitFileLineRefs(rawRef).some((part) => {
    const cleaned = part.replace(/\\/g, '/').replace(/^\.\//, '');
    const parsed = parseFileLineSpec(cleaned);
    return parsed !== null && parsed.relFile === normSpec;
  });
}

function validateMatrixRow(projectPath: string, relSpec: string, row: MatrixRow, reqBody: string): string[] {
  const effectivePriority = reqBody.toUpperCase().includes('[MUST]') ? 'MUST' : row.priority;
  const statusErr = checkRowStatusRule(relSpec, row, effectivePriority);
  if (statusErr) return [statusErr];
  if (row.status !== 'PASS') return [];
  const implErrs = verifyFileLineRef(projectPath, row.implRef, `${relSpec} [${row.reqId} impl]`);
  const testErrs = isSelfSpecCitation(relSpec, row.testRef)
    ? [`${relSpec} [${row.reqId} test]: archivo de prueba no puede ser la propia especificación.`]
    : verifyFileLineRef(projectPath, row.testRef, `${relSpec} [${row.reqId} test]`, row.reqId);
  return [...implErrs, ...testErrs];
}

function validateApprovedMatrix(
  projectPath: string,
  relSpec: string,
  reqs: ReadonlyMap<string, string>,
  matrix: ReadonlyMap<string, MatrixRow>
): string[] {
  const errors: string[] = [];
  for (const [reqId, reqBody] of reqs.entries()) {
    const row = matrix.get(reqId);
    if (!row) {
      errors.push(`${relSpec}: '${reqId}' falta en la Matriz de Conformidad.`);
      continue;
    }
    if (row.status === 'RETIRED') {
      errors.push(`${relSpec}: ID retirado '${reqId}' no puede reutilizarse en Requisitos.`);
      continue;
    }
    errors.push(...validateMatrixRow(projectPath, relSpec, row, reqBody));
  }
  return errors;
}

function validateHeadersAndDeltas(
  lines: readonly string[],
  relSpec: string
): { readonly status: string | null; readonly origin: string; readonly errors: string[] } {
  const { status, origin } = extractSpecMetadata(lines);
  const errors: string[] = [];
  if (!status || !VALID_SPEC_STATUSES.has(status)) {
    errors.push(`${relSpec}: falta encabezado válido 'Status: DRAFT | APPROVED | SUPERSEDED'.`);
  }
  if (!VALID_ORIGINS.has(origin)) {
    errors.push(`${relSpec}: 'Origin' inválido '${origin}' (use FORWARD | BACKFILL_AS_BUILT).`);
  }
  if (lines.some((line) => line.includes('DELTA_PENDING'))) {
    errors.push(`${relSpec}: contiene marcadores sin resolver 'DELTA_PENDING'.`);
  }
  return { status, origin, errors };
}

function evaluateDraftStatus(
  relSpec: string,
  origin: string,
  options: { readonly hasProdChanges: boolean; readonly fromCheckpoint: boolean }
): { readonly blockers: string[]; readonly warnings: string[] } {
  if (options.hasProdChanges || options.fromCheckpoint) {
    return {
      blockers: [
        `${relSpec}: spec en estado DRAFT (Origin=${origin}) no puede certificar código productivo; requiere revisión humana y cambio a Status: APPROVED.`,
      ],
      warnings: [],
    };
  }
  return {
    blockers: [],
    warnings: [
      `[DRAFT_PENDING_HUMAN_REVIEW] ${relSpec} (Origin=${origin}) guardada como borrador sin cambios de código; requiere aprobación humana antes de certificar código.`,
    ],
  };
}

export function validateSingleFeatureSpec(
  projectPath: string,
  relSpec: string,
  options: { readonly hasProdChanges: boolean; readonly fromCheckpoint: boolean }
): { readonly blockers: string[]; readonly warnings: string[] } {
  const resolved = resolveSafeRelativeFile(projectPath, relSpec);
  if (!resolved.ok) return { blockers: [resolved.error], warnings: [] };
  const stat = fs.lstatSync(resolved.fullPath, { throwIfNoEntry: false });
  if (!stat?.isFile()) {
    return { blockers: [`Spec activa no encontrada en disco: '${relSpec}'.`], warnings: [] };
  }
  const lines = stripFencedCode(fs.readFileSync(resolved.fullPath, UTF8).split(/\r?\n/));
  const { status, origin, errors: blockers } = validateHeadersAndDeltas(lines, relSpec);
  const { reqs, errors: reqErrors } = parseRequirements(lines, relSpec);
  blockers.push(...reqErrors);
  if (status === 'DRAFT') {
    const draft = evaluateDraftStatus(relSpec, origin, options);
    return { blockers: [...blockers, ...draft.blockers], warnings: draft.warnings };
  }
  if (status === 'SUPERSEDED' && options.fromCheckpoint) {
    blockers.push(
      `${relSpec}: spec en estado SUPERSEDED no puede mantenerse activa como spec_path en el checkpoint.`
    );
    return { blockers, warnings: [] };
  }
  if (status === 'APPROVED') {
    const parsedMatrix = parseMatrixRows(lines, relSpec);
    blockers.push(...parsedMatrix.errors);
    blockers.push(...validateApprovedMatrix(projectPath, relSpec, reqs, parsedMatrix.rows));
  }
  return { blockers, warnings: [] };
}

interface CandidateSpecEntry {
  readonly rel: string;
  readonly baseDir: string;
  readonly fromCkpt: boolean;
}

function discoverCandidateSpecs(
  projectPath: string,
  gitRoot: string | null,
  specsDir: string,
  changed: readonly string[]
): CandidateSpecEntry[] {
  const candidates: CandidateSpecEntry[] = [];
  const seen = new Set<string>();
  const ckpt = readActiveCheckpointSpecPath(projectPath, gitRoot);
  if (ckpt) {
    candidates.push({ rel: ckpt.specPath, baseDir: ckpt.baseDir, fromCkpt: true });
    seen.add(ckpt.specPath);
  }
  const prefix = `${specsDir}/`;
  for (const rel of changed) {
    if (rel.startsWith(prefix) && rel.endsWith('.spec.md') && !seen.has(rel)) {
      const resolvedBase =
        fs.existsSync(path.join(projectPath, rel)) || !gitRoot ? projectPath : gitRoot;
      candidates.push({ rel, baseDir: resolvedBase, fromCkpt: false });
      seen.add(rel);
    }
  }
  return candidates;
}

function buildMissingSpecsResult(
  cfg: LoadedQa11xConfig,
  specsDir: string,
  prodChanged: readonly string[]
): SpecConformanceCheckResult {
  const isFull11xDiff =
    prodChanged.length > 3 || prodChanged.some((p) => HIGH_RISK_PATH_RE.test(p));
  if (prodChanged.length > 0 && isFull11xDiff) {
    const msg = `[SPEC-MISSING-01] Cambio FULL_11X (${prodChanged.length} archivo(s) productivos) sin spec_path activa en ${specsDir}/ (use qa-11x-spec-driven).`;
    return cfg.requireFeatureSpecs
      ? { status: 'FAILED', specsChecked: [], blockers: [msg], warnings: [] }
      : { status: 'SKIPPED', specsChecked: [], blockers: [], warnings: [msg] };
  }
  return { status: 'SKIPPED', specsChecked: [], blockers: [], warnings: [] };
}

function loadEffectiveSpecConfig(
  projectPath: string,
  gitRoot: string | null,
  loadedConfig?: LoadedQa11xConfig
): LoadedQa11xConfig {
  if (loadedConfig) return loadedConfig;
  const localCfg = readQa11xConfig(projectPath);
  if (localCfg.exists || !gitRoot || path.resolve(gitRoot) === path.resolve(projectPath)) {
    return localCfg;
  }
  return readQa11xConfig(gitRoot);
}

export function checkActiveSpecConformance(
  projectPath: string,
  loadedConfig?: LoadedQa11xConfig,
  options?: { readonly baseRef?: string }
): SpecConformanceCheckResult {
  const gitRoot = resolveExplicitGitRoot(projectPath);
  const cfg = loadEffectiveSpecConfig(projectPath, gitRoot, loadedConfig);
  const specsDir = cfg.specsDir || DEFAULT_SPECS_DIR;
  const changed = collectGitChangedFiles(projectPath, gitRoot, options?.baseRef);
  const prodChanged = changed.filter(isProdCodeFile);
  const candidates = discoverCandidateSpecs(projectPath, gitRoot, specsDir, changed);
  if (candidates.length === 0) {
    return buildMissingSpecsResult(cfg, specsDir, prodChanged);
  }

  const blockers: string[] = [];
  const warnings: string[] = [];
  for (const item of candidates) {
    const res = validateSingleFeatureSpec(item.baseDir, item.rel, {
      hasProdChanges: prodChanged.length > 0,
      fromCheckpoint: item.fromCkpt,
    });
    blockers.push(...res.blockers);
    warnings.push(...res.warnings);
  }
  return {
    status: blockers.length > 0 ? 'FAILED' : 'PASSED',
    specsChecked: candidates.map((c) => c.rel),
    blockers,
    warnings,
  };
}
