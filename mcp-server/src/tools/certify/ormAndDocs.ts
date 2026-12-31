// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import type { execFileSync } from 'node:child_process';
import { isUpstreamBlueprintsRepo } from '../../services/projectContextDetector.js';
import {
  TIER_STANDARD,
  isTierAtLeast,
  type LoadedQa11xConfig,
} from '../../services/qa11xConfig.js';
import { reportDebugCatchError } from '../../utils/diagnosticFormatter.js';
import {
  evaluateDjangoOrmParity,
  evaluatePolyglotOrmParity,
} from '../certifyFrameworkParity.js';
import {
  collectRoadmapGraduationWarnings,
  validateBilingualRoadmapFiles,
  validateSingleRoadmapFile,
} from '../certifyHelpers.js';
import { checkActiveSpecConformance } from '../certifySpecConformance.js';
import { checkChangelogDetailWarning } from './changelogDetailWarning.js';
import { checkCalmForTier, checkManifestCryptographicParity } from './manifestAndCalm.js';
import {
  buildCheckOutcome,
  collectFilesWithExtensions,
  GATE_STATUS_FAILED,
  GATE_STATUS_PASSED,
  GATE_STATUS_SKIPPED,
  IGNORED_SCAN_DIRS,
  resolveWithParentFallback,
  type CertifyTierContext,
  type GateCheckOutcome,
} from './shared.js';

const SQLALCHEMY_MODEL_RE =
  /\b__tablename__\s*=|\bDeclarativeBase\b|\bdeclarative_base\s*\(|\bclass\s+\w+\([^)]*\bSQLModel\b/;

function fileContainsSqlAlchemyModel(filePath: string): boolean {
  try {
    const content = fs.readFileSync(filePath, 'utf8');
    return SQLALCHEMY_MODEL_RE.test(content);
  } catch (err: unknown) {
    reportDebugCatchError(`certifyGate.fileContainsSqlAlchemyModel(${filePath})`, err);
    return false;
  }
}

function pathContainsSqlAlchemyModels(candidatePath: string): boolean {
  if (!fs.existsSync(candidatePath)) return false;
  const stat = fs.statSync(candidatePath);
  if (stat.isFile()) {
    return candidatePath.endsWith('.py') && fileContainsSqlAlchemyModel(candidatePath);
  }
  if (!stat.isDirectory()) return false;
  const pyFiles = collectFilesWithExtensions(candidatePath, ['.py']);
  return pyFiles.some((pyFile) => fileContainsSqlAlchemyModel(pyFile));
}

function collectPackageModelCandidates(srcRoot: string): string[] {
  if (!fs.existsSync(srcRoot) || !fs.statSync(srcRoot).isDirectory()) {
    return [];
  }
  const candidates: string[] = [];
  for (const entry of fs.readdirSync(srcRoot, { withFileTypes: true })) {
    if (!entry.isDirectory() || entry.name.startsWith('.') || IGNORED_SCAN_DIRS.has(entry.name)) {
      continue;
    }
    const pkgDir = path.join(srcRoot, entry.name);
    candidates.push(
      path.join(pkgDir, 'db', 'models.py'),
      path.join(pkgDir, 'db', 'models'),
      path.join(pkgDir, 'models.py'),
      path.join(pkgDir, 'models')
    );
  }
  return candidates;
}

function collectSrcLayoutModelCandidates(projectPath: string): string[] {
  const srcRoots = [
    path.join(projectPath, 'src'),
    path.join(projectPath, 'backend', 'src'),
    path.join(projectPath, 'fastapi', 'src'),
  ];
  return [
    path.join(projectPath, 'src', 'db', 'models.py'),
    path.join(projectPath, 'src', 'db', 'models'),
    path.join(projectPath, 'backend', 'src', 'db', 'models.py'),
    path.join(projectPath, 'backend', 'src', 'db', 'models'),
    path.join(projectPath, 'fastapi', 'src', 'db', 'models.py'),
    path.join(projectPath, 'fastapi', 'src', 'db', 'models'),
    ...srcRoots.flatMap((srcRoot) => collectPackageModelCandidates(srcRoot)),
  ];
}

function hasAlembicMigrationsDir(projectPath: string): boolean {
  const roots = ['', 'fastapi', 'backend'];
  const migrationRoots = ['alembic', 'migrations'];
  const versionDirs = roots.flatMap((root) =>
    migrationRoots.map((mig) => path.join(projectPath, root, mig, 'versions'))
  );
  if (versionDirs.some((p) => fs.existsSync(p))) {
    return true;
  }
  const backendAlembic = path.join(projectPath, 'backend', 'alembic');
  if (fs.existsSync(path.join(backendAlembic, 'env.py'))) {
    return true;
  }
  return (
    fs.existsSync(backendAlembic) &&
    fs.statSync(backendAlembic).isDirectory() &&
    fs.readdirSync(backendAlembic).some((entry) => entry.endsWith('.py'))
  );
}

export function checkOrmParity(projectPath: string): GateCheckOutcome {
  const blockers: string[] = [];
  const modelPaths = [
    path.join(projectPath, 'src', 'models'),
    path.join(projectPath, 'app', 'models'),
    path.join(projectPath, 'fastapi', 'src', 'models'),
    path.join(projectPath, 'backend', 'src', 'models'),
    path.join(projectPath, 'src', 'models.py'),
    path.join(projectPath, 'app', 'models.py'),
    path.join(projectPath, 'fastapi', 'src', 'models.py'),
    path.join(projectPath, 'backend', 'src', 'models.py'),
    ...collectSrcLayoutModelCandidates(projectPath),
  ];

  const hasModels = modelPaths.some((p) => pathContainsSqlAlchemyModels(p));
  if (!hasModels) {
    const djangoOrm = evaluateDjangoOrmParity(projectPath);
    if (djangoOrm.detected) {
      return buildCheckOutcome(
        djangoOrm.blockers.length === 0 ? GATE_STATUS_PASSED : GATE_STATUS_FAILED,
        djangoOrm.blockers
      );
    }
    const polyglotOrm = evaluatePolyglotOrmParity(projectPath);
    if (!polyglotOrm.detected) {
      return buildCheckOutcome(GATE_STATUS_SKIPPED);
    }
    return buildCheckOutcome(
      polyglotOrm.blockers.length === 0 ? GATE_STATUS_PASSED : GATE_STATUS_FAILED,
      polyglotOrm.blockers
    );
  }

  if (!hasAlembicMigrationsDir(projectPath)) {
    blockers.push('Modelos SQLAlchemy detectados pero no se encontró directorio alembic/versions o migrations/versions.');
  }

  return buildCheckOutcome(blockers.length === 0 ? GATE_STATUS_PASSED : GATE_STATUS_FAILED, blockers);
}

export function checkDuplicateVersionHeaders(changelogContent: string): string[] {
  const blockers: string[] = [];
  const seenVersions = new Set<string>();
  const lines = changelogContent.split(/\r?\n/);

  for (const line of lines) {
    const match = /^##\s+\[([^\]]+)\]/.exec(line);
    if (!match || match[1] === undefined) continue;
    const versionTag = match[1].trim();
    if (seenVersions.has(versionTag)) {
      blockers.push(`Encabezado de versión duplicado en CHANGELOG.md: [${versionTag}].`);
    } else {
      seenVersions.add(versionTag);
    }
  }

  return blockers;
}

const ACTIVE_TASK_CLOSED_STATE_RE =
  /(?:Estado|Status):\*{0,2}\s*`?(?:COMPLETED|CERTIFIED_CLEAN)`?/i;

const VALID_CHECKPOINT_STATUSES = new Set<string>(['IN_PROGRESS', 'CERTIFIED_CLEAN']);

function isClosedCheckpointStatus(status: unknown): boolean {
  return typeof status === 'string' && status.trim().toUpperCase() === 'CERTIFIED_CLEAN';
}

function isValidCheckpointStatus(status: unknown): status is string {
  return typeof status === 'string' && VALID_CHECKPOINT_STATUSES.has(status.trim().toUpperCase());
}

function splitContentLines(content: string): string[] {
  if (content.length === 0) {
    return [];
  }
  return content.replace(/\r?\n$/, '').split(/\r?\n/);
}

function parseSessionCheckpointDoc(
  ckptPath: string
): { readonly ok: true; readonly doc: Record<string, unknown> } | { readonly ok: false; readonly err: string } {
  let rawParsed: unknown;
  try {
    rawParsed = JSON.parse(fs.readFileSync(ckptPath, 'utf8'));
  } catch (err: unknown) {
    reportDebugCatchError('certifyGate.checkSessionCheckpointGovernance', err);
    return { ok: false, err: '.agents/.cache/session_checkpoint.json contiene JSON corrupto o ilegible.' };
  }
  if (!rawParsed || typeof rawParsed !== 'object' || Array.isArray(rawParsed)) {
    return { ok: false, err: '.agents/.cache/session_checkpoint.json debe contener un objeto JSON en la raíz.' };
  }
  return { ok: true, doc: rawParsed as Record<string, unknown> };
}

function checkSessionCheckpointGovernance(projectPath: string, activeTaskPath: string): string[] {
  const ckptPath = resolveWithParentFallback(projectPath, '.agents', '.cache', 'session_checkpoint.json');
  if (!fs.existsSync(ckptPath)) {
    return [];
  }
  const parsedRes = parseSessionCheckpointDoc(ckptPath);
  if (!parsedRes.ok) {
    return [parsedRes.err];
  }
  const parsed = parsedRes.doc;
  const blockers: string[] = [];
  if (!isValidCheckpointStatus(parsed.status)) {
    blockers.push('.agents/.cache/session_checkpoint.json tiene un status inválido o no textual.');
  }
  const intent = parsed.intent_140chars;
  const intentCodepoints = typeof intent === 'string' ? [...intent].length : 0;
  if (typeof intent !== 'string' || intentCodepoints === 0 || intentCodepoints > 140) {
    blockers.push('.agents/.cache/session_checkpoint.json excede 140 caracteres en intent_140chars.');
  }
  if (!isClosedCheckpointStatus(parsed.status)) {
    return blockers;
  }
  if (Array.isArray(parsed.planned_steps) && parsed.planned_steps.length > 0) {
    blockers.push('session_checkpoint.json en CERTIFIED_CLEAN aún tiene planned_steps.');
  }
  if (
    fs.existsSync(activeTaskPath) &&
    !ACTIVE_TASK_CLOSED_STATE_RE.test(fs.readFileSync(activeTaskPath, 'utf8'))
  ) {
    blockers.push('session_checkpoint.json CERTIFIED_CLEAN no coincide con Estado COMPLETED en ACTIVE_TASK.md.');
  }
  return blockers;
}

export function checkActiveTaskGovernance(projectPath: string): string[] {
  const blockers: string[] = [];
  const activeTaskPath = resolveWithParentFallback(projectPath, '.agents', 'ACTIVE_TASK.md');
  blockers.push(...checkSessionCheckpointGovernance(projectPath, activeTaskPath));
  if (!fs.existsSync(activeTaskPath)) return blockers;

  try {
    const content = fs.readFileSync(activeTaskPath, 'utf8');
    const lines = splitContentLines(content);
    const totalLines = lines.length;
    if (totalLines > 40) {
      blockers.push(
        `.agents/ACTIVE_TASK.md excede el presupuesto compacto de 40 líneas (${totalLines} líneas totales).`
      );
    }
    const isCompleted = ACTIVE_TASK_CLOSED_STATE_RE.test(content);
    const hasPendingCheckboxes = lines.some((l) => /^\s*-\s*\[\s\]/.test(l));
    if (isCompleted && hasPendingCheckboxes) {
      blockers.push(
        '.agents/ACTIVE_TASK.md está marcado como COMPLETED pero aún contiene fases pendientes (- [ ]).'
      );
    }
  } catch (err: unknown) {
    // Fail-secure: an existing ACTIVE_TASK.md that cannot be read blocks certification
    reportDebugCatchError('certifyGate.checkActiveTaskGovernance', err);
    blockers.push('No se pudo leer .agents/ACTIVE_TASK.md.');
  }

  return blockers;
}

const ROADMAP_EN_FILE = 'ROADMAP.md';
const ROADMAP_ES_FILE = 'ROADMAP.es.md';

export function checkRoadmapConsistency(
  projectPath: string,
  loadedConfig?: LoadedQa11xConfig
): { readonly blockers: string[]; readonly warnings: string[] } {
  if (loadedConfig?.governanceDocs[ROADMAP_EN_FILE] === 'legacy_preserved') {
    return { blockers: [], warnings: [] };
  }
  const isUpstreamLiving =
    isUpstreamBlueprintsRepo(projectPath) &&
    fs.existsSync(path.join(projectPath, 'scripts', 'generar-manifiesto.py')) &&
    fs.existsSync(path.join(projectPath, 'mcp-server', 'package.json'));
  const requireLiving =
    loadedConfig?.roadmapPolicy === 'living' ||
    (loadedConfig?.roadmapPolicy === undefined && isUpstreamLiving);
  const roadmapPath = resolveWithParentFallback(projectPath, ROADMAP_EN_FILE);
  const roadmapEsPath = resolveWithParentFallback(projectPath, ROADMAP_ES_FILE);
  const blockers: string[] = [];
  const warnings: string[] = [];
  try {
    if (fs.existsSync(roadmapPath)) {
      blockers.push(...validateSingleRoadmapFile(roadmapPath, ROADMAP_EN_FILE, requireLiving));
      if (!requireLiving) {
        warnings.push(...collectRoadmapGraduationWarnings(roadmapPath, ROADMAP_EN_FILE));
      }
    }
    if (fs.existsSync(roadmapEsPath)) {
      blockers.push(...validateSingleRoadmapFile(roadmapEsPath, ROADMAP_ES_FILE, requireLiving));
      if (!requireLiving) {
        warnings.push(...collectRoadmapGraduationWarnings(roadmapEsPath, ROADMAP_ES_FILE));
      }
    }
    blockers.push(...validateBilingualRoadmapFiles(roadmapPath, roadmapEsPath));
  } catch (err: unknown) {
    // Fail-secure: an existing ROADMAP.md that cannot be read blocks certification
    reportDebugCatchError('certifyGate.checkRoadmapConsistency', err);
    blockers.push('No se pudo leer ROADMAP.md.');
  }
  return { blockers, warnings };
}

function checkChangelogFile(changelogMd: string, requireCoreDocs: boolean): string[] {
  if (!fs.existsSync(changelogMd)) {
    return requireCoreDocs ? ['Falta archivo de historial CHANGELOG.md en la raíz.'] : [];
  }
  const blockers: string[] = [];
  try {
    const content = fs.readFileSync(changelogMd, 'utf8');
    if (!content.includes('## [Unreleased]')) {
      blockers.push('CHANGELOG.md carece de la sección obligatoria ## [Unreleased].');
    }
    blockers.push(...checkDuplicateVersionHeaders(content));
  } catch (err: unknown) {
    reportDebugCatchError('certifyGate.checkDocumentationSync(CHANGELOG.md)', err);
    blockers.push('No se pudo leer CHANGELOG.md.');
  }
  return blockers;
}

export function checkDocumentationSync(
  projectPath: string,
  tierCtx: CertifyTierContext,
  execFileSyncFn?: typeof execFileSync
): GateCheckOutcome {
  const blockers: string[] = [];
  const requireCoreDocs = isTierAtLeast(tierCtx.effectiveTier, TIER_STANDARD);
  const testingMd = resolveWithParentFallback(projectPath, 'TESTING.md');
  const changelogMd = resolveWithParentFallback(projectPath, 'CHANGELOG.md');
  const securityMd = resolveWithParentFallback(projectPath, 'SECURITY.md');

  const hasTesting = fs.existsSync(testingMd);
  const hasChangelog = fs.existsSync(changelogMd);
  const hasSecurity = fs.existsSync(securityMd);

  if (!hasTesting && requireCoreDocs) {
    blockers.push('Falta archivo de aseguramiento de calidad TESTING.md en la raíz.');
  }
  blockers.push(...checkChangelogFile(changelogMd, requireCoreDocs));
  if (!hasSecurity && requireCoreDocs) {
    blockers.push('Falta archivo de política de seguridad SECURITY.md en la raíz.');
  }

  blockers.push(...checkActiveTaskGovernance(projectPath));
  blockers.push(...checkManifestCryptographicParity(projectPath));
  const roadmapCheck = checkRoadmapConsistency(projectPath, tierCtx.loadedConfig);
  blockers.push(...roadmapCheck.blockers);
  const specCheck = checkActiveSpecConformance(projectPath, tierCtx.loadedConfig);
  blockers.push(...specCheck.blockers);
  const changelogWarnings = checkChangelogDetailWarning(
    projectPath,
    changelogMd,
    execFileSyncFn
  );
  const warnings = [...roadmapCheck.warnings, ...specCheck.warnings, ...changelogWarnings];
  blockers.push(...checkCalmForTier(projectPath, tierCtx));

  if (!requireCoreDocs && blockers.length === 0 && !hasTesting && !hasChangelog && !hasSecurity) {
    return buildCheckOutcome(GATE_STATUS_SKIPPED, [], warnings);
  }
  return buildCheckOutcome(blockers.length === 0 ? GATE_STATUS_PASSED : GATE_STATUS_FAILED, blockers, warnings);
}
