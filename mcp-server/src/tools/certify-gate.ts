// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import { resolveSafeProjectPath } from '../security/workspacePathValidator.js';
import { TIER_STANDARD, isTierAtLeast } from '../services/qa11xConfig.js';
import { evaluateUpdateStatus } from '../services/version-manager.js';
import type { CertifyGateResult, GateCheckStatus } from '../types.js';
import { checkExecutableScriptsModeParity } from './certifyExecModeParity.js';
import { checkIgnoredTestsParity } from './certifyGitignoreParity.js';
import { auditSecurityStigOwasp } from './security-auditor.js';
import { checkZeroOrphanApiEndpoints } from './certify/apiOrphans.js';
import {
  checkAstTopology,
  collectSecurityOutcome,
  evaluateDirtyCodeEvidences,
} from './certify/astTopology.js';
import { checkJsonIntegrity, checkUnmergedExamples } from './certify/jsonAndExamples.js';
import { checkDocumentationSync, checkOrmParity } from './certify/ormAndDocs.js';
import {
  buildCheckOutcome,
  buildMissingDirCertifyResult,
  buildSkippedRemediations,
  type CertifyGateOptions,
  EVOLUTION_REMINDER_TEXT,
  GATE_STATUS_FAILED,
  GATE_STATUS_PASSED,
  GATE_STATUS_SKIPPED,
  type GateCheckOutcome,
  mapCheckStatusesToBooleans,
  optionalWarningsField,
  resolveCertifyTierContext,
  throwIfCertifyAborted,
} from './certify/shared.js';
import { checkOrphanUiComponents } from './certify/uiOrphans.js';

export type { CertifyGateOptions } from './certify/shared.js';

function evaluateStandardOnlyChecks(
  resolvedPath: string,
  isStandardPlus: boolean
): {
  readonly orphanUi: GateCheckOutcome;
  readonly orphanApi: GateCheckOutcome;
  readonly ormCheck: GateCheckOutcome;
} {
  if (!isStandardPlus) {
    const skipped = buildCheckOutcome(GATE_STATUS_SKIPPED);
    return { orphanUi: skipped, orphanApi: skipped, ormCheck: skipped };
  }
  return {
    orphanUi: checkOrphanUiComponents(resolvedPath),
    orphanApi: checkZeroOrphanApiEndpoints(resolvedPath),
    ormCheck: checkOrmParity(resolvedPath),
  };
}

function appendOptionalRedGreenStatus(
  checkStatuses: Record<string, GateCheckStatus>,
  redGreenEvidence: GateCheckOutcome | null
): string[] {
  if (!redGreenEvidence) {
    return [];
  }
  checkStatuses.red_green_evidence_verified = redGreenEvidence.status;
  return redGreenEvidence.blockers;
}

/**
 * Tool 8: certify_11x_gate
 * Ejecuta todas las validaciones del estándar 11X sobre el proyecto destino
 * para certificar si cumple con la compuerta de cierre.
 */
const ENTERPRISE_VERIFIED_EVIDENCE_KEYS: readonly string[] = [
  'unit_evidence_verified',
  'lint_evidence_verified',
  'ast_topology_clean',
  'documentation_synced',
];

function collectEnterpriseHollowBlockers(
  effectiveTier: string,
  checkStatuses: Readonly<Record<string, GateCheckStatus>>,
  skippedChecks: readonly string[]
): string[] {
  const hasVerifiedEvidence = ENTERPRISE_VERIFIED_EVIDENCE_KEYS.some(
    (key) => checkStatuses[key] === GATE_STATUS_PASSED
  );
  if (effectiveTier === 'enterprise' && skippedChecks.length > 5 && !hasVerifiedEvidence) {
    return [
      `ENTERPRISE_HOLLOW_GATE: ${skippedChecks.length} checks SKIPPED sin evidencia de pruebas/contratos verificados.`,
    ];
  }
  return [];
}

function mergeCertifyWarnings(
  ...groups: ReadonlyArray<readonly string[] | undefined>
): string[] {
  const merged: string[] = [];
  for (const group of groups) {
    if (group && group.length > 0) merged.push(...group);
  }
  return merged;
}

function collectSkippedGateSummary(
  strict: boolean,
  effectiveTier: string,
  checkStatuses: Readonly<Record<string, GateCheckStatus>>
): {
  skippedChecks: string[];
  skippedRemediations: Record<string, string> | undefined;
  strictBlockers: string[];
  enterpriseHollowBlockers: string[];
} {
  const skippedChecks = Object.entries(checkStatuses)
    .filter(([, status]) => status === GATE_STATUS_SKIPPED)
    .map(([key]) => key);
  return {
    skippedChecks,
    skippedRemediations: buildSkippedRemediations(skippedChecks),
    strictBlockers: strict ? skippedChecks.map((key) => `STRICT_SKIPPED_CHECK: ${key}`) : [],
    enterpriseHollowBlockers: collectEnterpriseHollowBlockers(
      effectiveTier,
      checkStatuses,
      skippedChecks
    ),
  };
}

export async function certify11xGate(
  projectPath: string,
  options?: CertifyGateOptions
): Promise<CertifyGateResult> {
  const signal = options?.signal;
  throwIfCertifyAborted(signal);
  const resolvedPath = resolveSafeProjectPath(projectPath);
  const strict = options?.strict ?? false;

  const isExistingDir = fs.existsSync(resolvedPath) && fs.statSync(resolvedPath).isDirectory();
  if (!isExistingDir) {
    return buildMissingDirCertifyResult(resolvedPath, options);
  }

  const tierCtx = resolveCertifyTierContext(resolvedPath);
  const isStandardPlus = isTierAtLeast(tierCtx.effectiveTier, TIER_STANDARD);

  const unmerged = checkUnmergedExamples(resolvedPath, options?.allowUnmergedExamples);
  const jsonCheck = checkJsonIntegrity(resolvedPath);
  const { orphanUi, orphanApi, ormCheck } = evaluateStandardOnlyChecks(resolvedPath, isStandardPlus);
  const astTopology = await checkAstTopology(resolvedPath, options, tierCtx.effectiveTier);
  const { lintEvidence, unitEvidence, redGreenEvidence } = evaluateDirtyCodeEvidences(
    resolvedPath,
    options,
    tierCtx
  );
  const docCheck = checkDocumentationSync(resolvedPath, tierCtx, options?.execFileSyncFn);
  const ignoredTestsCheck = checkIgnoredTestsParity(resolvedPath, options?.execFileSyncFn);
  const execModeCheck = checkExecutableScriptsModeParity(resolvedPath, options?.execFileSyncFn);

  throwIfCertifyAborted(signal);
  const securityAudit = await auditSecurityStigOwasp(resolvedPath);
  const { secretsExposed, blockers: securityBlockers } = collectSecurityOutcome(
    securityAudit,
    tierCtx.effectiveTier
  );

  const checkStatuses: Record<string, GateCheckStatus> = {
    zero_unmerged_examples: unmerged.status,
    zero_secrets_exposed: secretsExposed ? GATE_STATUS_FAILED : GATE_STATUS_PASSED,
    json_integrity: jsonCheck.status,
    zero_orphan_ui_components: orphanUi.status,
    zero_orphan_api_endpoints: orphanApi.status,
    orm_alembic_parity: ormCheck.status,
    ast_topology_clean: astTopology.status,
    lint_evidence_verified: lintEvidence.status,
    unit_evidence_verified: unitEvidence.status,
    security_stig_owasp_clean: securityBlockers.length === 0 ? GATE_STATUS_PASSED : GATE_STATUS_FAILED,
    documentation_synced: docCheck.status,
    zero_ignored_tests: ignoredTestsCheck.status,
    executable_scripts_mode_ok: execModeCheck.status,
  };
  const redGreenBlockers = appendOptionalRedGreenStatus(checkStatuses, redGreenEvidence);
  const { skippedChecks, skippedRemediations, strictBlockers, enterpriseHollowBlockers } =
    collectSkippedGateSummary(strict, tierCtx.effectiveTier, checkStatuses);

  const allBlockers = [
    ...unmerged.blockers,
    ...jsonCheck.blockers,
    ...orphanUi.blockers,
    ...orphanApi.blockers,
    ...ormCheck.blockers,
    ...astTopology.blockers,
    ...lintEvidence.blockers,
    ...unitEvidence.blockers,
    ...redGreenBlockers,
    ...securityBlockers,
    ...docCheck.blockers,
    ...ignoredTestsCheck.blockers,
    ...execModeCheck.blockers,
    ...strictBlockers,
    ...enterpriseHollowBlockers,
  ];

  throwIfCertifyAborted(signal);
  const checks = mapCheckStatusesToBooleans(checkStatuses);
  const gatePassed = allBlockers.length === 0;
  const updateAvailable = await evaluateUpdateStatus({
    projectPath: resolvedPath,
    signal,
    ...options?.updateOptions,
  });

  const allWarnings = mergeCertifyWarnings(
    docCheck.warnings,
    lintEvidence.warnings,
    unitEvidence.warnings
  );

  return {
    gate_passed: gatePassed,
    project_path: resolvedPath,
    effective_tier: tierCtx.effectiveTier,
    tier_confirmed_by_user: tierCtx.tierConfirmedByUser,
    qa_11x_banner: tierCtx.qa11xBanner,
    checks,
    check_statuses: checkStatuses,
    skipped_checks: skippedChecks,
    ...(skippedRemediations ? { skipped_remediations: skippedRemediations } : {}),
    ...(astTopology.autoBuilt ? { ast_graph_auto_built: true } : {}),
    blockers: allBlockers,
    ...optionalWarningsField(allWarnings),
    upstream_evolution_reminder: EVOLUTION_REMINDER_TEXT,
    update_available: updateAvailable,
  };
}
