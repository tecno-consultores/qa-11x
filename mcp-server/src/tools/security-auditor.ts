// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { resolveSafeProjectPath } from '../security/workspacePathValidator.js';
import { applySarifBaseline, isForbiddenSuppressionRule } from '../security/sarifBaseline.js';
import type {
  FindingConfidence,
  GroupedSecurityFinding,
  SecurityAuditResult,
  SecurityFinding,
  SuppressedSecurityFinding,
} from '../types.js';
import { pickAt, reportDebugCatchError } from '../utils/diagnosticFormatter.js';
import { ingestExternalSarifReports } from '../utils/sarifIngester.js';
import {
  checkSec08Oshp, checkSec09Npmrc, checkSec11AuditSemanticIntegrity,
  checkUi11x01VisualGeometry, checkUi11x02DualRefreshAndSemanticElse, isNonHttpNodeCliEntry,
} from './security-auditor/auditAndNodeRules.js';
import {
  SEC_CI_ARTIPACKED_RULE,
  SEC_CI_INJECT_RULE,
  SEC_CI_PR_TARGET_RULE,
  checkQaCiEscape01WorkflowExpansion, checkQaMakeCurdir01SubMakefile,
  checkQaStrykerCfg01, checkSecCiActionRef, checkSecCiZizmorRules, checkSecWsPubsub01,
} from './security-auditor/ciStrykerWsRules.js';
import {
  checkSec01MassAssignment, checkSec02AntiCswsh, checkSec03CommandAndDeserialization,
  checkSec04Xxe, checkSec05UnicodeNfkc, checkSec06XssPrototypePollution,
  checkSec07SwaggerInProd, checkSec10Secrets,
} from './security-auditor/coreSecRules.js';
import {
  checkQaDockerLock01LockfileAndSmoke, checkQaMypy01StrictChain,
  checkQaPlaywrightPin01VersionParity, checkQaSsrHydration01DualScheme,
} from './security-auditor/dockerPlaywrightSsrRules.js';
import {
  checkQaContractSdk01RealTransport, checkQaHealth01ContainerHeartbeatContract,
} from './security-auditor/healthAndSdkRules.js';
import { checkUi11x03FaviconPwaAndEdgeHeaders } from './security-auditor/pwaAndEdgeRules.js';
import {
  checkQaCov01AddoptsBypass, checkQaKarateStaticIdempotency, checkQaPg17RlsInvalidCatalog,
  checkQaPg17RlsViewsProjectLevel,
  checkQaSmoke01SettingsSingletonSync, checkSec12McpServiceRbac, checkSec13RlsMultiTxPersistence,
  checkSec14WormDeterministicChain, checkSec15EphemeralProdPipelineCreds,
  checkSec16PreAuthMultiStepContinuity,
} from './security-auditor/rbacRlsWormRules.js';
import {
  SEC_MOB_01_RULE,
  SEC_RSC_01_RULE,
  checkSecMob01MobileSecurity,
  checkSecRsc01ServerActions,
} from './security-auditor/rscAndMobileRules.js';
import { collectFiles, normalizeExampleRelPath, type AuditSecurityOptions } from './security-auditor/shared.js';
import {
  QA_IGNORE_EXPIRED_RULE,
  QA_IGNORE_NO_TRIGGER_RULE,
  buildExpiredSuppressionFinding,
  buildForbiddenSuppressionFinding,
  buildNoTriggerSuppressionFinding,
  parseSuppressionMetadata,
} from './security-auditor/suppressionDebt.js';
import {
  checkQaCliTty01InteractiveHangGuard, checkQaDockerTty01NonInteractiveAndReadOnly,
  checkQaHealth01SupervisorTaskExit,
} from './security-auditor/ttyAndDockerRules.js';
import { checkQaDockerLoop01Containment } from './security-auditor/dockerLoopRules.js';
import {
  SEC_17_RULE,
  checkSec17MarkdownAndAiRules,
  checkSec17UnicodeAndMcp,
} from './security-auditor/sec17UnicodeAndMcpRules.js';
import { checkSecFailClosedHttp } from './security-auditor/failClosedHttpRules.js';
import {
  QA_UI_I18N_01_RULE,
  checkFrontendI18nLogicalCss,
  projectHasI18nOrRtlEnabled,
} from './security-auditor/frontendI18nRules.js';
import { checkPythonCliSecRules } from './security-auditor/pythonCliSecRules.js';

export { isNonHttpNodeCliEntry, type AuditSecurityOptions };

function checkLiveEnvFilePermissions(projectPath: string): SecurityFinding[] {
  if (process.platform === 'win32') return [];
  const envPath = path.join(projectPath, '.env');
  try {
    const stat = fs.lstatSync(envPath);
    if (!stat.isFile()) return [];
    const perms = stat.mode & 0o777;
    if ((perms & 0o077) === 0) return [];
    return [
      {
        rule_id: 'SEC-10',
        severity: 'HIGH',
        confidence: 'HIGH',
        file: '.env',
        line: 1,
        stig_owasp_ref: 'DISA STIG V6R5 APSC-DV-000650 / OWASP ASVS 5.0 V6.4.1',
        message: `Live .env file has overly permissive mode 0${perms.toString(8)} (group/other accessible across Docker bind-mounts).`,
        remediation:
          'Move live credentials outside the repository (e.g. ~/.config/qa-11x/.env with chmod 0600) and never bind-mount .env into Docker containers.',
      },
    ];
  } catch {
    return [];
  }
}

function checkProjectLevelRules(
  projectPath: string,
  allRelFiles: string[],
  options?: AuditSecurityOptions
): SecurityFinding[] {
  const scannedRelSet = new Set(allRelFiles.map((f) => f.replace(/\\/g, '/')));
  return [
    ...checkSec09Npmrc(projectPath),
    ...checkSec08Oshp(projectPath, allRelFiles),
    ...checkQaMypy01StrictChain(projectPath),
    ...checkQaHealth01ContainerHeartbeatContract(projectPath, allRelFiles, options),
    ...checkQaContractSdk01RealTransport(projectPath, allRelFiles),
    ...checkQaDockerLock01LockfileAndSmoke(projectPath, options),
    ...checkQaPlaywrightPin01VersionParity(projectPath, allRelFiles, options),
    ...checkQaSsrHydration01DualScheme(projectPath, allRelFiles),
    ...checkUi11x03FaviconPwaAndEdgeHeaders(projectPath, allRelFiles),
    ...checkSec17MarkdownAndAiRules(projectPath, scannedRelSet, options),
    ...checkQaPg17RlsViewsProjectLevel(projectPath, allRelFiles),
    ...checkLiveEnvFilePermissions(projectPath),
  ];
}

const HEURISTIC_CONFIDENCE_RULES = new Set([
  'SEC-01',
  'SEC-05',
  'SEC-06',
  'SEC-11',
  SEC_RSC_01_RULE,
  'UI-11X-01',
  'UI-11X-02',
]);

const HIGH_CONFIDENCE_RULES = new Set([
  'SEC-08',
  'SEC-09',
  'SEC-10',
  SEC_17_RULE,
  'SEC-CI-ACTION-REF',
  SEC_CI_INJECT_RULE,
  SEC_CI_PR_TARGET_RULE,
  SEC_CI_ARTIPACKED_RULE,
  SEC_MOB_01_RULE,
  'QA-COV-01',
  'QA-MYPY-01',
  'QA-PG17-RLS',
  'QA-DOCKER-LOCK-01',
  'QA-DOCKER-LOOP-01',
  'QA-DOCKER-TTY-01',
  'QA-PLAYWRIGHT-PIN-01',
  'QA-MAKE-CURDIR-01',
  'QA-CI-ESCAPE-01',
  'QA-STRYKER-CFG-01',
  'UI-11X-03',
  QA_UI_I18N_01_RULE,
  QA_IGNORE_EXPIRED_RULE,
  QA_IGNORE_NO_TRIGGER_RULE,
]);

const QA_11X_IGNORE_MARKER = 'qa-11x-ignore';
const MIN_IGNORE_REASON_CHARS = 12;

function resolveRuleConfidence(ruleId: string, existing?: FindingConfidence): FindingConfidence {
  if (existing) return existing;
  if (HIGH_CONFIDENCE_RULES.has(ruleId) || ruleId.startsWith('SARIF:')) return 'HIGH';
  if (HEURISTIC_CONFIDENCE_RULES.has(ruleId)) return 'HEURISTIC';
  return 'MEDIUM';
}

function enrichFindingMetadata(finding: SecurityFinding): SecurityFinding {
  return {
    ...finding,
    confidence: resolveRuleConfidence(finding.rule_id, finding.confidence),
    source: finding.source ?? 'qa-11x-native',
  };
}

function stripTrailingCommentCloser(raw: string): string {
  let out = raw.trim();
  if (out.endsWith('*/')) {
    out = out.slice(0, -2).trim();
  } else if (out.endsWith('-->')) {
    out = out.slice(0, -3).trim();
  }
  return out;
}

function hasCommentPrefixBeforeMarker(lineText: string, markerIdx: number): boolean {
  const prefix = lineText.slice(0, markerIdx);
  return /(?:^|[\s;>)}])(?:#|\/\/|--|\/\*|<!--)\s*$/.test(prefix);
}

function matchInlineSuppressionReason(lineText: string, ruleId: string): string | null {
  const lower = lineText.toLowerCase();
  const markerIdx = lower.indexOf(QA_11X_IGNORE_MARKER);
  if (markerIdx === -1 || !hasCommentPrefixBeforeMarker(lineText, markerIdx)) return null;
  const afterMarker = lineText.slice(markerIdx + QA_11X_IGNORE_MARKER.length);
  const colonIdx = afterMarker.indexOf(':');
  if (colonIdx === -1) return null;
  const rulesSegment = afterMarker.slice(0, colonIdx).trim();
  const reason = stripTrailingCommentCloser(afterMarker.slice(colonIdx + 1));
  if (rulesSegment.length === 0 || reason.length < MIN_IGNORE_REASON_CHARS) return null;
  const declaredRules = rulesSegment
    .split(',')
    .map((entry) => entry.trim().toUpperCase())
    .filter((entry) => entry.length > 0);
  return declaredRules.includes(ruleId.toUpperCase()) ? reason : null;
}

interface PartitionedSuppressions {
  readonly active: SecurityFinding[];
  readonly suppressed: SuppressedSecurityFinding[];
  readonly expiredCount: number;
  readonly withoutTriggerCount: number;
}

interface MutablePartitionState {
  readonly active: SecurityFinding[];
  readonly suppressed: SuppressedSecurityFinding[];
  expiredCount: number;
  withoutTriggerCount: number;
}

function recordMatchedSuppression(
  item: SecurityFinding,
  justification: string,
  options: AuditSecurityOptions | undefined,
  state: MutablePartitionState
): void {
  if (isForbiddenSuppressionRule(item.rule_id, item.severity)) {
    state.active.push(item, buildForbiddenSuppressionFinding(item));
    return;
  }
  const meta = parseSuppressionMetadata(justification, options?.referenceDate);
  if (meta.triggerStatus === 'EXPIRED') {
    state.active.push(
      item,
      buildExpiredSuppressionFinding(item, meta.expiresAt!, meta.expiryInvalid)
    );
    state.expiredCount += 1;
    return;
  }
  state.suppressed.push({
    rule_id: item.rule_id,
    file: item.file,
    line: item.line,
    justification,
    trigger_status: meta.triggerStatus,
    ...(meta.triggerRef ? { trigger_ref: meta.triggerRef } : {}),
    ...(meta.expiresAt ? { expires_at: meta.expiresAt } : {}),
  });
  if (meta.triggerStatus === 'NO_TRIGGER') {
    state.withoutTriggerCount += 1;
    if (options?.strictIgnoreTriggers) {
      state.active.push(buildNoTriggerSuppressionFinding(item));
    }
  }
}

function isPureCommentLine(rawLine: string): boolean {
  const trimmed = rawLine.trim();
  if (trimmed.length === 0) return false;
  return (
    trimmed.startsWith('#') ||
    trimmed.startsWith('//') ||
    trimmed.startsWith('--') ||
    trimmed.startsWith('*') ||
    (trimmed.startsWith('/*') && trimmed.endsWith('*/')) ||
    (trimmed.startsWith('<!--') && trimmed.endsWith('-->'))
  );
}

function resolveInlineSuppressionReason(
  lines: readonly string[],
  item: SecurityFinding
): string | null {
  if (item.line >= 1 && item.line <= lines.length) {
    const curReason = matchInlineSuppressionReason(lines[item.line - 1] ?? '', item.rule_id);
    if (curReason !== null) return curReason;
  }
  if (item.line >= 2 && item.line - 2 < lines.length) {
    const prevLine = lines[item.line - 2] ?? '';
    if (isPureCommentLine(prevLine)) {
      return matchInlineSuppressionReason(prevLine, item.rule_id);
    }
  }
  return null;
}

function partitionInlineSuppressions(
  findings: readonly SecurityFinding[],
  lines: readonly string[],
  options?: AuditSecurityOptions
): PartitionedSuppressions {
  const state: MutablePartitionState = {
    active: [],
    suppressed: [],
    expiredCount: 0,
    withoutTriggerCount: 0,
  };
  for (const item of findings) {
    const justification = resolveInlineSuppressionReason(lines, item);
    if (justification !== null) {
      recordMatchedSuppression(item, justification, options, state);
    } else {
      state.active.push(item);
    }
  }
  return state;
}

export function loadCachedFileLines(
  projectPath: string,
  relFile: string,
  cache: Map<string, readonly string[]>
): readonly string[] {
  const norm = relFile.replace(/\\/g, '/');
  const cached = cache.get(norm);
  if (cached !== undefined) return cached;
  const resolvedRoot = path.resolve(projectPath);
  const absPath = path.resolve(resolvedRoot, norm);
  const insideRoot =
    absPath === resolvedRoot || absPath.startsWith(`${resolvedRoot}${path.sep}`);
  if (!insideRoot) {
    cache.set(norm, []);
    return [];
  }
  try {
    const stat = fs.statSync(absPath);
    if (!stat.isFile()) {
      cache.set(norm, []);
      return [];
    }
    const lines = fs.readFileSync(absPath, 'utf8').split(/\r?\n/);
    cache.set(norm, lines);
    return lines;
  } catch (err: unknown) {
    reportDebugCatchError('security-auditor.loadCachedFileLines', err);
    cache.set(norm, []);
    return [];
  }
}

function partitionProjectLevelSuppressions(
  projectPath: string,
  findings: readonly SecurityFinding[],
  fileLinesCache: Map<string, readonly string[]>,
  options?: AuditSecurityOptions
): PartitionedSuppressions {
  const state: MutablePartitionState = {
    active: [],
    suppressed: [],
    expiredCount: 0,
    withoutTriggerCount: 0,
  };
  for (const item of findings) {
    const lines = loadCachedFileLines(projectPath, item.file, fileLinesCache);
    const justification = resolveInlineSuppressionReason(lines, item);
    if (justification !== null) {
      recordMatchedSuppression(item, justification, options, state);
    } else {
      state.active.push(item);
    }
  }
  return state;
}

interface SingleFileScanContext {
  readonly options?: AuditSecurityOptions;
  readonly fileLinesCache?: Map<string, readonly string[]>;
  readonly i18nEnabled: boolean;
}

function scanSingleFile(
  absPath: string,
  relPath: string,
  ctx: SingleFileScanContext
): PartitionedSuppressions {
  const { options, fileLinesCache, i18nEnabled } = ctx;
  let content: string;
  try {
    content = fs.readFileSync(absPath, 'utf8');
  } catch (err: unknown) {
    // Archivo inaccesible o enlace simbólico roto durante recorrido del proyecto; omitir solo ese archivo
    reportDebugCatchError('security-auditor.scanSingleFile', err);
    return { active: [], suppressed: [], expiredCount: 0, withoutTriggerCount: 0 };
  }

  const lines = content.split(/\r?\n/);
  fileLinesCache?.set(relPath.replace(/\\/g, '/'), lines);
  const effectiveRel = normalizeExampleRelPath(relPath, options);
  const rawFindings = [
    ...checkSec01MassAssignment(effectiveRel, lines),
    ...checkSec02AntiCswsh(effectiveRel, lines),
    ...checkSec03CommandAndDeserialization(effectiveRel, lines),
    ...checkSec04Xxe(effectiveRel, lines),
    ...checkSec05UnicodeNfkc(effectiveRel, lines),
    ...checkSec06XssPrototypePollution(effectiveRel, lines),
    ...checkSec07SwaggerInProd(effectiveRel, lines),
    ...checkSec10Secrets(effectiveRel, lines, Boolean(options?.includeExamples)),
    ...checkSec11AuditSemanticIntegrity(effectiveRel, lines),
    ...checkSec12McpServiceRbac(effectiveRel, lines),
    ...checkSec13RlsMultiTxPersistence(effectiveRel, lines),
    ...checkSec14WormDeterministicChain(effectiveRel, lines),
    ...checkSec15EphemeralProdPipelineCreds(effectiveRel, lines),
    ...checkSec16PreAuthMultiStepContinuity(effectiveRel, lines),
    ...checkSec17UnicodeAndMcp(effectiveRel, lines),
    ...checkSecFailClosedHttp(effectiveRel, lines),
    ...checkSecCiActionRef(effectiveRel, lines),
    ...checkSecCiZizmorRules(effectiveRel, lines),
    ...checkSecRsc01ServerActions(effectiveRel, lines),
    ...checkSecMob01MobileSecurity(effectiveRel, lines),
    ...checkQaCiEscape01WorkflowExpansion(effectiveRel, lines),
    ...checkQaMakeCurdir01SubMakefile(effectiveRel, lines),
    ...checkQaCov01AddoptsBypass(effectiveRel, lines),
    ...checkQaPg17RlsInvalidCatalog(effectiveRel, lines),
    ...checkQaSmoke01SettingsSingletonSync(effectiveRel, lines),
    ...checkQaHealth01SupervisorTaskExit(effectiveRel, lines),
    ...checkQaCliTty01InteractiveHangGuard(effectiveRel, lines),
    ...checkQaDockerTty01NonInteractiveAndReadOnly(effectiveRel, lines),
    ...checkQaDockerLoop01Containment(effectiveRel, lines),
    ...checkQaKarateStaticIdempotency(effectiveRel, lines),
    ...checkUi11x01VisualGeometry(effectiveRel, lines),
    ...checkUi11x02DualRefreshAndSemanticElse(effectiveRel, lines),
    ...checkFrontendI18nLogicalCss(effectiveRel, lines, i18nEnabled),
    ...checkQaStrykerCfg01(effectiveRel, lines),
    ...checkSecWsPubsub01(effectiveRel, lines),
    ...checkPythonCliSecRules(effectiveRel, lines),
  ];
  const normalized =
    effectiveRel === relPath
      ? rawFindings
      : rawFindings.map((finding) =>
          finding.file === effectiveRel ? { ...finding, file: relPath } : finding
        );
  return partitionInlineSuppressions(normalized, lines, options);
}

function countSeverities(findings: SecurityFinding[]): {
  CRITICAL: number;
  HIGH: number;
  MEDIUM: number;
  LOW: number;
} {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) {
    if (f.severity in counts) {
      counts[f.severity]++;
    }
  }
  return counts;
}

export function groupFindingsByRule(
  findings: SecurityFinding[],
  maxLocationsPerRule = 15
): GroupedSecurityFinding[] {
  const groups = new Map<string, GroupedSecurityFinding>();

  for (const f of findings) {
    const existing = groups.get(f.rule_id);
    const loc = `${f.file}:${f.line}`;
    if (!existing) {
      groups.set(f.rule_id, {
        rule_id: f.rule_id,
        severity: f.severity,
        confidence: resolveRuleConfidence(f.rule_id, f.confidence),
        stig_owasp_ref: f.stig_owasp_ref,
        message: f.message,
        remediation: f.remediation,
        occurrences_count: 1,
        locations: [loc],
      });
    } else {
      existing.occurrences_count++;
      if (existing.locations.length < maxLocationsPerRule) {
        existing.locations.push(loc);
      }
    }
  }

  return Array.from(groups.values());
}


const SEVERITY_SORT_RANK: Readonly<Record<SecurityFinding['severity'], number>> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
};

function sortFindingsBySeverity(findings: SecurityFinding[]): SecurityFinding[] {
  return [...findings].sort((a, b) => SEVERITY_SORT_RANK[a.severity] - SEVERITY_SORT_RANK[b.severity]);
}

function parseEnvReferenceDate(): Date | undefined {
  const raw = process.env.QA11X_REFERENCE_DATE?.trim();
  if (!raw) return undefined;
  const parsed = new Date(raw);
  return Number.isNaN(parsed.getTime()) ? undefined : parsed;
}

function resolveAuditSecurityFlags(
  maxFindingsOrOptions?: number | AuditSecurityOptions,
  extraOptions?: Omit<AuditSecurityOptions, 'maxFindings'>
): {
  maxFindings?: number;
  includeExamples: boolean;
  ingestExternalSarif: boolean;
  strictIgnoreTriggers: boolean;
  referenceDate?: Date;
} {
  const merged: AuditSecurityOptions =
    typeof maxFindingsOrOptions === 'object'
      ? { ...extraOptions, ...maxFindingsOrOptions }
      : { ...extraOptions, maxFindings: maxFindingsOrOptions };
  return {
    maxFindings: merged.maxFindings,
    includeExamples: merged.includeExamples ?? false,
    ingestExternalSarif: merged.ingestExternalSarif ?? true,
    strictIgnoreTriggers: merged.strictIgnoreTriggers ?? false,
    referenceDate: merged.referenceDate ?? parseEnvReferenceDate(),
  };
}

interface AuditResultAssemblyInput {
  readonly resolvedPath: string;
  readonly totalFilesScanned: number;
  readonly findings: SecurityFinding[];
  readonly maxFindings: number | undefined;
  readonly suppressedFindings: SuppressedSecurityFinding[];
  readonly withoutTriggerCount: number;
  readonly expiredCount: number;
  readonly externalSarifFiles: string[];
  readonly baselineSummary: SecurityAuditResult['baseline_summary'];
}

function assembleSecurityAuditResult(input: AuditResultAssemblyInput): SecurityAuditResult {
  const counts = countSeverities(input.findings);
  const baselineValid = input.baselineSummary ? input.baselineSummary.valid : true;
  const passed = counts.CRITICAL === 0 && counts.HIGH === 0 && baselineValid;
  const groupedFindings = groupFindingsByRule(input.findings);
  const maxF = input.maxFindings;
  const isTruncated = typeof maxF === 'number' && maxF >= 0 && input.findings.length > maxF;
  const returnedFindings = isTruncated ? input.findings.slice(0, maxF) : input.findings;
  const truncatedCount = isTruncated ? input.findings.length - maxF : undefined;

  return {
    project_path: input.resolvedPath,
    passed,
    total_files_scanned: input.totalFilesScanned,
    findings_count: counts,
    findings: returnedFindings,
    grouped_findings: groupedFindings,
    ...(truncatedCount !== undefined ? { truncated_findings_count: truncatedCount } : {}),
    ...(input.suppressedFindings.length > 0
      ? {
          suppressed_findings_count: input.suppressedFindings.length,
          suppressed_findings: input.suppressedFindings,
        }
      : {}),
    ...(input.withoutTriggerCount > 0
      ? { suppressed_without_trigger_count: input.withoutTriggerCount }
      : {}),
    ...(input.expiredCount > 0 ? { expired_suppressions_count: input.expiredCount } : {}),
    ...(input.externalSarifFiles.length > 0
      ? { external_sarif_files: input.externalSarifFiles }
      : {}),
    ...(input.baselineSummary ? { baseline_summary: input.baselineSummary } : {}),
  };
}

/**
 * Tool 5: audit_security_stig_owasp
 * Audita estáticamente el código fuente frente a los 22 patrones DISA ASD STIG V6R5 y OWASP ASVS 5.0 / MASVS v2.1.
 */
export async function auditSecurityStigOwasp(
  projectPath: string,
  maxFindingsOrOptions?: number | AuditSecurityOptions,
  extraOptions?: Omit<AuditSecurityOptions, 'maxFindings'>
): Promise<SecurityAuditResult> {
  const {
    maxFindings,
    includeExamples,
    ingestExternalSarif,
    strictIgnoreTriggers,
    referenceDate,
  } = resolveAuditSecurityFlags(maxFindingsOrOptions, extraOptions);

  return Promise.resolve().then(() => {
    const resolvedPath = resolveSafeProjectPath(projectPath);
    if (!fs.existsSync(resolvedPath) || !fs.statSync(resolvedPath).isDirectory()) {
      throw new Error(`La ruta del proyecto no existe o no es un directorio: ${resolvedPath}`);
    }
    const auditOptions: AuditSecurityOptions = {
      includeExamples,
      ingestExternalSarif,
      strictIgnoreTriggers,
      ...(referenceDate ? { referenceDate } : {}),
    };
    const allAbsoluteFiles = collectFiles(resolvedPath, auditOptions);
    const allRelFiles = allAbsoluteFiles.map((abs) => path.relative(resolvedPath, abs));
    const rawFindings: SecurityFinding[] = [];
    const suppressedFindings: SuppressedSecurityFinding[] = [];
    const fileLinesCache = new Map<string, readonly string[]>();
    let withoutTriggerCount = 0;
    let expiredCount = 0;

    const i18nEnabled = projectHasI18nOrRtlEnabled(resolvedPath);
    const fileScanCtx: SingleFileScanContext = {
      options: auditOptions,
      fileLinesCache,
      i18nEnabled,
    };

    for (const [i, absPath] of allAbsoluteFiles.entries()) {
      const scanned = scanSingleFile(absPath, pickAt(allRelFiles, i), fileScanCtx);
      rawFindings.push(...scanned.active);
      suppressedFindings.push(...scanned.suppressed);
      withoutTriggerCount += scanned.withoutTriggerCount;
      expiredCount += scanned.expiredCount;
    }

    const projectRawFindings = checkProjectLevelRules(resolvedPath, allRelFiles, auditOptions);
    const projectPartitioned = partitionProjectLevelSuppressions(
      resolvedPath,
      projectRawFindings,
      fileLinesCache,
      auditOptions
    );
    rawFindings.push(...projectPartitioned.active);
    suppressedFindings.push(...projectPartitioned.suppressed);
    withoutTriggerCount += projectPartitioned.withoutTriggerCount;
    expiredCount += projectPartitioned.expiredCount;
    const sarifSummary = ingestExternalSarif
      ? ingestExternalSarifReports(resolvedPath)
      : { files_ingested: [], skipped_files: [], findings: [] };
    rawFindings.push(...sarifSummary.findings);

    const enrichedFindings = sortFindingsBySeverity(rawFindings.map((f) => enrichFindingMetadata(f)));
    const baselineOutcome = applySarifBaseline(resolvedPath, enrichedFindings, referenceDate);
    const findings = sortFindingsBySeverity(baselineOutcome.activeFindings);

    return assembleSecurityAuditResult({
      resolvedPath,
      totalFilesScanned: allAbsoluteFiles.length,
      findings,
      maxFindings,
      suppressedFindings,
      withoutTriggerCount,
      expiredCount,
      externalSarifFiles: sarifSummary.files_ingested,
      baselineSummary: baselineOutcome.summary,
    });
  });
}
