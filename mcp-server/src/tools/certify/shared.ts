// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import type { execFileSync } from 'node:child_process';
import { resolveSafeProjectPath } from '../../security/workspacePathValidator.js';
import { resolveEffectiveQa11xTier } from '../../services/projectContextDetector.js';
import {
  TIER_STANDARD,
  formatQa11xStatusBanner,
  readQa11xConfig,
  type LoadedQa11xConfig,
} from '../../services/qa11xConfig.js';
import {
  evaluateUpdateStatus,
  type EvaluateUpdateOptions,
} from '../../services/version-manager.js';
import type { CertifyGateResult, GateCheckStatus, StandardTier } from '../../types.js';
import { reportDebugCatchError } from '../../utils/diagnosticFormatter.js';
import { CANONICAL_IGNORED_DIRS } from '../../utils/ignoredDirs.js';

export const GATE_STATUS_PASSED: GateCheckStatus = 'PASSED';
export const GATE_STATUS_FAILED: GateCheckStatus = 'FAILED';
export const GATE_STATUS_SKIPPED: GateCheckStatus = 'SKIPPED';

export const IGNORED_SCAN_DIRS = CANONICAL_IGNORED_DIRS;

export const REACT_FRONTEND_DIR = 'react-frontend';
export const FRONTEND_DIR = 'frontend';
export const PACKAGE_JSON_FILE = 'package.json';
export const GRAPHIFY_OUT_DIR = 'graphify-out';
export const GRAPH_JSON_FILE = 'graph.json';

export const ALL_GATE_CHECK_KEYS = [
  'zero_unmerged_examples',
  'zero_secrets_exposed',
  'json_integrity',
  'zero_orphan_ui_components',
  'zero_orphan_api_endpoints',
  'orm_alembic_parity',
  'ast_topology_clean',
  'lint_evidence_verified',
  'unit_evidence_verified',
  'security_stig_owasp_clean',
  'documentation_synced',
  'zero_ignored_tests',
  'executable_scripts_mode_ok',
] as const;

export const SKIPPED_CHECK_REMEDIATIONS: Readonly<Record<string, string>> = Object.freeze({
  ast_topology_clean:
    'Proyecto sin código fuente analizable para grafo AST; al añadir código ejecuta `./scripts/actualizar-grafos-graphify.sh` o `inspect_ast_blast_radius(auto_build_if_missing: true)`.',
  zero_orphan_ui_components:
    'Sin componentes UI detectados; al añadir vistas Vue/React crea su `.unit.ts` correspondiente.',
  zero_orphan_api_endpoints: 'Sin rutas API frontend/backend para contrastar paridad.',
  orm_alembic_parity: 'Sin modelos SQLAlchemy/Alembic detectados en el workspace.',
  lint_evidence_verified:
    'Sin cambios pendientes de código o verificación de evidencia lint desactivada; ejecuta `run_ephemeral_qa(stage="lint")`.',
  unit_evidence_verified:
    'Sin cambios pendientes de código o verificación de evidencia unit desactivada; ejecuta `run_ephemeral_qa(stage="unit")`.',
  red_green_evidence_verified:
    'Sin cambios pendientes de código o tier starter; ejecuta `run_ephemeral_qa(stage="unit", expect_red=true)` seguido del fix y `run_ephemeral_qa(stage="unit")` en Docker.',
  zero_unmerged_examples:
    'Omitido en repositorio fuente de blueprints (`allow_unmerged_examples=true`).',
  zero_ignored_tests:
    'Workspace sin repositorio Git detectado o Git no disponible; inicializa Git y valida que `.gitignore` no oculte pruebas ni scripts (`QA-GITIGNORE-TEST-01`).',
  executable_scripts_mode_ok:
    'Workspace sin repositorio Git detectado o Git no disponible; inicializa Git y valida que los scripts ejecutables conserven modo `100755` y `+x` (`QA-GIT-MODE-01`).',
});

export const EVOLUTION_REMINDER_TEXT =
  'MANDATORY POST-MORTEM CHECK: If this fixed a UAT/prod bug that bypassed tests, present "💡 Oportunidad de Mejora Detectada para el Estándar QA 11X" in the user prompt language and invoke propose_skill_evolution_pr to generate the ready-to-send email template for soporte@tecnoconsultores.net (primary channel; never send email automatically from MCP) plus optional GitHub URL.';

export interface GateCheckOutcome {
  passed: boolean;
  status: GateCheckStatus;
  blockers: string[];
  warnings?: string[];
}

export interface CertifyGateOptions {
  requireLintEvidence?: boolean;
  requireUnitEvidence?: boolean;
  requireRedGreenEvidence?: boolean;
  strict?: boolean;
  allowUnmergedExamples?: boolean;
  execFileSyncFn?: typeof execFileSync;
  astGraphBuilder?: (projectPath: string, signal?: AbortSignal) => boolean | Promise<boolean>;
  updateOptions?: Partial<Omit<EvaluateUpdateOptions, 'projectPath'>>;
  signal?: AbortSignal;
}

export interface CertifyTierContext {
  readonly loadedConfig: LoadedQa11xConfig;
  readonly effectiveTier: StandardTier;
  readonly tierConfirmedByUser: boolean;
  readonly qa11xBanner: string;
}

export function buildCheckOutcome(
  status: GateCheckStatus,
  blockers: string[] = [],
  warnings: string[] = []
): GateCheckOutcome {
  return {
    passed: status === GATE_STATUS_PASSED,
    status,
    blockers,
    ...(warnings.length > 0 ? { warnings } : {}),
  };
}

export function throwIfCertifyAborted(signal?: AbortSignal): void {
  if (!signal?.aborted) return;
  const reason: unknown = signal.reason;
  if (reason instanceof Error) {
    throw reason;
  }
  throw new Error(
    typeof reason === 'string' && reason.length > 0
      ? reason
      : 'certify_11x_gate abortado por timeout o cancelación.'
  );
}

export function resolveCertifyTierContext(projectPath: string): CertifyTierContext {
  const loadedConfig = readQa11xConfig(projectPath);
  const effectiveTier: StandardTier = resolveEffectiveQa11xTier(projectPath, loadedConfig);
  return {
    loadedConfig,
    effectiveTier,
    tierConfirmedByUser: loadedConfig.tierConfirmedByUser,
    qa11xBanner: formatQa11xStatusBanner(effectiveTier, 'FULL_11X'),
  };
}

export function resolveWithParentFallback(projectPath: string, ...segments: string[]): string {
  const directPath = path.join(projectPath, ...segments);
  if (fs.existsSync(directPath)) {
    return directPath;
  }
  if (fs.existsSync(path.join(projectPath, '.git'))) {
    return directPath;
  }
  const parentDir = path.dirname(path.resolve(projectPath));
  try {
    const safeParent = resolveSafeProjectPath(parentDir);
    const parentPath = path.join(safeParent, ...segments);
    if (fs.existsSync(parentPath)) {
      return parentPath;
    }
  } catch (err: unknown) {
    reportDebugCatchError('certifyGate.resolveWithParentFallback', err);
    return directPath;
  }
  return directPath;
}

export function collectFilesWithExtensions(dir: string, exts: string[]): string[] {
  const found: string[] = [];
  if (!fs.existsSync(dir)) return found;
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (IGNORED_SCAN_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      found.push(...collectFilesWithExtensions(full, exts));
    } else if (exts.some((e) => entry.name.endsWith(e))) {
      found.push(full);
    }
  }
  return found;
}

export function optionalWarningsField(warnings?: string[]): { warnings?: string[] } {
  return warnings && warnings.length > 0 ? { warnings } : {};
}

export function buildSkippedRemediations(
  skippedChecks: readonly string[]
): Record<string, string> | undefined {
  if (skippedChecks.length === 0) {
    return undefined;
  }
  const out: Record<string, string> = {};
  for (const key of skippedChecks) {
    const remediation = Object.hasOwn(SKIPPED_CHECK_REMEDIATIONS, key)
      ? SKIPPED_CHECK_REMEDIATIONS[key]
      : undefined;
    if (remediation !== undefined) {
      out[key] = remediation;
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

export function mapCheckStatusesToBooleans(
  checkStatuses: Record<string, GateCheckStatus>
): CertifyGateResult['checks'] {
  const mapped: CertifyGateResult['checks'] = {
    zero_unmerged_examples: checkStatuses.zero_unmerged_examples === GATE_STATUS_PASSED,
    zero_secrets_exposed: checkStatuses.zero_secrets_exposed === GATE_STATUS_PASSED,
    json_integrity: checkStatuses.json_integrity === GATE_STATUS_PASSED,
    zero_orphan_ui_components: checkStatuses.zero_orphan_ui_components === GATE_STATUS_PASSED,
    zero_orphan_api_endpoints: checkStatuses.zero_orphan_api_endpoints === GATE_STATUS_PASSED,
    orm_alembic_parity: checkStatuses.orm_alembic_parity === GATE_STATUS_PASSED,
    ast_topology_clean: checkStatuses.ast_topology_clean === GATE_STATUS_PASSED,
    lint_evidence_verified: checkStatuses.lint_evidence_verified === GATE_STATUS_PASSED,
    unit_evidence_verified: checkStatuses.unit_evidence_verified === GATE_STATUS_PASSED,
    security_stig_owasp_clean: checkStatuses.security_stig_owasp_clean === GATE_STATUS_PASSED,
    documentation_synced: checkStatuses.documentation_synced === GATE_STATUS_PASSED,
    zero_ignored_tests: checkStatuses.zero_ignored_tests === GATE_STATUS_PASSED,
    executable_scripts_mode_ok: checkStatuses.executable_scripts_mode_ok === GATE_STATUS_PASSED,
  };
  if (checkStatuses.red_green_evidence_verified !== undefined) {
    mapped.red_green_evidence_verified =
      checkStatuses.red_green_evidence_verified === GATE_STATUS_PASSED;
  }
  return mapped;
}

export async function buildMissingDirCertifyResult(
  resolvedPath: string,
  options?: CertifyGateOptions
): Promise<CertifyGateResult> {
  const skippedStatuses = Object.fromEntries(
    ALL_GATE_CHECK_KEYS.map((key) => [key, GATE_STATUS_SKIPPED])
  ) as Record<string, GateCheckStatus>;
  const updateAvailable = await evaluateUpdateStatus({
    projectPath: resolvedPath,
    signal: options?.signal,
    ...options?.updateOptions,
  });
  return {
    gate_passed: false,
    project_path: resolvedPath,
    effective_tier: TIER_STANDARD,
    tier_confirmed_by_user: false,
    qa_11x_banner: formatQa11xStatusBanner(TIER_STANDARD, 'FULL_11X'),
    checks: mapCheckStatusesToBooleans(skippedStatuses),
    check_statuses: skippedStatuses,
    skipped_checks: [...ALL_GATE_CHECK_KEYS],
    blockers: [`La ruta del proyecto no existe o no es un directorio: ${resolvedPath}`],
    upstream_evolution_reminder: EVOLUTION_REMINDER_TEXT,
    update_available: updateAvailable,
  };
}
