// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  checkLintEvidenceForDirtyCode,
  checkRedGreenEvidenceForDirtyCode,
  checkUnitEvidenceForDirtyCode,
} from '../../services/qa-evidence.js';
import {
  TIER_ENTERPRISE,
  TIER_STANDARD,
  TIER_STARTER,
  isTierAtLeast,
} from '../../services/qa11xConfig.js';
import type { StandardTier } from '../../types.js';
import { reportDebugCatchError } from '../../utils/diagnosticFormatter.js';
import { defaultGraphifyBuilder } from '../blast-radius.js';
import {
  type BoundaryRuleEntry,
  evaluateDeclarativeBoundaryEdge,
  loadProjectBoundaryRules,
  validateBoundaryRuleCoverage,
} from '../certifyHelpers.js';
import type { auditSecurityStigOwasp } from '../security-auditor.js';
import { hasAnalyzableSourceCode } from '../standardReadiness.js';
import {
  collectQualifiedGraphNodeFiles,
  detectAstGraphCycles,
  GRAPH_TEST_PATH_RE,
  qualifyTopologyPath,
  type RawGraphLink,
  type RawGraphNode,
  resolveGraphNodeFiles,
  resolveSubgraphPrefixForTopology,
  STRUCTURAL_RELATIONS,
} from './astGraphDfs.js';
import {
  buildCheckOutcome,
  type CertifyGateOptions,
  type CertifyTierContext,
  GATE_STATUS_FAILED,
  GATE_STATUS_PASSED,
  GATE_STATUS_SKIPPED,
  type GateCheckOutcome,
  GRAPHIFY_OUT_DIR,
  GRAPH_JSON_FILE,
  IGNORED_SCAN_DIRS,
} from './shared.js';

const UI_SOURCE_PATH_RE =
  /(?:(?:^|\/)(?:components|views|pages|screens|widgets)\/)|(?:\.(?:vue|tsx|jsx|svelte|component\.ts|dart)$)/;

function isUiToDbLink(srcRef: string, tgtRef: string): boolean {
  const src = srcRef.replace(/\\/g, '/').toLowerCase();
  const tgt = tgtRef.replace(/\\/g, '/').toLowerCase();
  if (GRAPH_TEST_PATH_RE.test(src) || GRAPH_TEST_PATH_RE.test(tgt)) {
    return false;
  }
  const isUiSource = UI_SOURCE_PATH_RE.test(src);
  const isDbTarget = tgt.includes('models/') || tgt.includes('models.py') || tgt.includes('alembic/');
  const isDomainToApi =
    /(?:^|\/)(?:src\/)?(?:models|schemas|core|domain|services)\//.test(src) &&
    /(?:^|\/)(?:src\/)?(?:api|controllers|routes|views)\//.test(tgt);
  const isCommonUiToView =
    /(?:^|\/)(?:src\/)?components\/common\//.test(src) && /(?:^|\/)(?:src\/)?(?:views|pages)\//.test(tgt);
  return (isUiSource && isDbTarget) || isDomainToApi || isCommonUiToView;
}

interface SingleLinkBlockerContext {
  readonly nodeFileMap: ReadonlyMap<string, string>;
  readonly boundaryRules: readonly BoundaryRuleEntry[];
  readonly relGraph: string;
  readonly subgraphPrefix: string;
}

function collectSingleLinkBlockers(link: RawGraphLink, ctx: SingleLinkBlockerContext): string[] {
  if (STRUCTURAL_RELATIONS.has(link.relation ?? '')) {
    return [];
  }
  const rawSrc = link.source_file ?? ctx.nodeFileMap.get(link.source ?? '') ?? link.source ?? '';
  const srcRef = qualifyTopologyPath(rawSrc, ctx.subgraphPrefix);
  const tgtRef = ctx.nodeFileMap.get(link.target ?? '') ?? link.target ?? '';
  const blockers: string[] = [];
  if (isUiToDbLink(srcRef, tgtRef)) {
    blockers.push(`Violación topológica AST en ${ctx.relGraph}: ${srcRef} -> ${tgtRef}`);
  }
  if (
    ctx.boundaryRules.length > 0 &&
    !GRAPH_TEST_PATH_RE.test(srcRef) &&
    !GRAPH_TEST_PATH_RE.test(tgtRef)
  ) {
    blockers.push(...evaluateDeclarativeBoundaryEdge(ctx.boundaryRules, srcRef, tgtRef, ctx.relGraph));
  }
  return blockers;
}

interface SingleGraphTopologyResult {
  readonly blockers: string[];
  readonly nodeFiles: string[];
  readonly parsedOk: boolean;
}

function inspectSingleGraphTopology(
  projectPath: string,
  gPath: string,
  boundaryRules: readonly BoundaryRuleEntry[] = []
): SingleGraphTopologyResult {
  if (!fs.existsSync(gPath)) {
    return { blockers: [], nodeFiles: [], parsedOk: false };
  }
  const relGraph = path.relative(projectPath, gPath);
  const subgraphPrefix = resolveSubgraphPrefixForTopology(relGraph);
  const blockers: string[] = [];

  try {
    const parsed = JSON.parse(fs.readFileSync(gPath, 'utf8')) as {
      nodes?: RawGraphNode[];
      links?: RawGraphLink[];
    };
    const rawNodes = parsed.nodes ?? [];
    const links = parsed.links ?? [];
    const nodeFileMap = resolveGraphNodeFiles(rawNodes, subgraphPrefix);
    const nodeFiles = collectQualifiedGraphNodeFiles(rawNodes, subgraphPrefix);
    const linkCtx: SingleLinkBlockerContext = {
      nodeFileMap,
      boundaryRules,
      relGraph,
      subgraphPrefix,
    };
    for (const link of links) {
      blockers.push(...collectSingleLinkBlockers(link, linkCtx));
    }
    blockers.push(...detectAstGraphCycles(links, nodeFileMap, relGraph, subgraphPrefix));
    return { blockers: Array.from(new Set(blockers)), nodeFiles, parsedOk: true };
  } catch (err: unknown) {
    reportDebugCatchError(`certifyGate.inspectSingleGraphTopology(${relGraph})`, err);
    return {
      blockers: [`Archivo de grafo AST corrupto: ${relGraph}`],
      nodeFiles: [],
      parsedOk: false,
    };
  }
}

function registerGraphCandidate(graphDir: string, seenReal: Set<string>, collected: string[]): void {
  const candidate = path.join(graphDir, GRAPH_JSON_FILE);
  try {
    const realCandidate = fs.realpathSync(candidate);
    if (!seenReal.has(realCandidate)) {
      seenReal.add(realCandidate);
      collected.push(candidate);
    }
  } catch (err: unknown) {
    reportDebugCatchError('certifyGate.collectGraphFilesRecursive.realpath', err);
  }
}

function collectGraphFilesRecursive(
  dirPath: string,
  seenReal: Set<string>,
  collected: string[]
): void {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dirPath, { withFileTypes: true });
  } catch (err: unknown) {
    reportDebugCatchError('certifyGate.collectGraphFilesRecursive', err);
    return;
  }
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const full = path.join(dirPath, entry.name);
    if (entry.name === GRAPHIFY_OUT_DIR) {
      registerGraphCandidate(full, seenReal, collected);
      continue;
    }
    if (IGNORED_SCAN_DIRS.has(entry.name) || entry.isSymbolicLink() || !entry.isDirectory()) {
      continue;
    }
    collectGraphFilesRecursive(full, seenReal, collected);
  }
}

export interface AstTopologyOutcome extends GateCheckOutcome {
  readonly autoBuilt: boolean;
}

function collectBoundaryCoverageBlockers(
  projectPath: string,
  existingGraphs: readonly string[],
  boundaryRules: readonly BoundaryRuleEntry[],
  allNodeFiles: readonly string[]
): string[] {
  if (boundaryRules.length === 0 || existingGraphs.length === 0) {
    return [];
  }
  if (existingGraphs.length === 1) {
    const relGraph = path.relative(projectPath, existingGraphs[0] ?? '').replace(/\\/g, '/');
    const scopePrefix = resolveSubgraphPrefixForTopology(relGraph);
    return validateBoundaryRuleCoverage(boundaryRules, allNodeFiles, relGraph, scopePrefix);
  }
  return validateBoundaryRuleCoverage(
    boundaryRules,
    allNodeFiles,
    '.agents/boundaries.json',
    ''
  );
}

function evaluateGraphsWithBoundaries(
  projectPath: string,
  existingGraphs: readonly string[],
  boundaryRules: readonly BoundaryRuleEntry[]
): string[] {
  const blockers: string[] = [];
  const allNodeFiles: string[] = [];
  let parsedGraphCount = 0;
  for (const gPath of existingGraphs) {
    const res = inspectSingleGraphTopology(projectPath, gPath, boundaryRules);
    blockers.push(...res.blockers);
    if (res.parsedOk) {
      parsedGraphCount += 1;
      allNodeFiles.push(...res.nodeFiles);
    }
  }
  if (parsedGraphCount > 0) {
    blockers.push(
      ...collectBoundaryCoverageBlockers(projectPath, existingGraphs, boundaryRules, allNodeFiles)
    );
  }
  return blockers;
}

export async function checkAstTopology(
  projectPath: string,
  options: CertifyGateOptions | undefined,
  effectiveTier: StandardTier
): Promise<AstTopologyOutcome> {
  const blockers: string[] = [];
  const existingGraphs: string[] = [];
  collectGraphFilesRecursive(projectPath, new Set<string>(), existingGraphs);
  let autoBuilt = false;

  if (existingGraphs.length === 0) {
    if (effectiveTier === TIER_STARTER || !hasAnalyzableSourceCode(projectPath)) {
      return { ...buildCheckOutcome(GATE_STATUS_SKIPPED), autoBuilt: false };
    }
    const built = options?.astGraphBuilder
      ? await options.astGraphBuilder(projectPath, options?.signal)
      : await defaultGraphifyBuilder(projectPath, { signal: options?.signal });
    if (built) {
      collectGraphFilesRecursive(projectPath, new Set<string>(), existingGraphs);
      autoBuilt = existingGraphs.length > 0;
    }
    if (existingGraphs.length === 0) {
      return {
        ...buildCheckOutcome(GATE_STATUS_FAILED, [
          "[RULE-ZERO][AST-GRAPH] No se detectó grafo AST (graphify-out/graph.json) y falló la construcción automática en Docker efímero. Inicia Docker Engine y ejecuta './scripts/actualizar-grafos-graphify.sh' o 'inspect_ast_blast_radius(auto_build_if_missing: true)'.",
        ]),
        autoBuilt: false,
      };
    }
  }

  const loadedBoundaries = loadProjectBoundaryRules(projectPath);
  if (loadedBoundaries.error) {
    blockers.push(loadedBoundaries.error);
  }
  blockers.push(...evaluateGraphsWithBoundaries(projectPath, existingGraphs, loadedBoundaries.rules));

  const uniqueBlockers = Array.from(new Set(blockers));
  return {
    ...buildCheckOutcome(
      uniqueBlockers.length === 0 ? GATE_STATUS_PASSED : GATE_STATUS_FAILED,
      uniqueBlockers
    ),
    autoBuilt,
  };
}

function collectBaselineBlockers(
  securityAudit: Awaited<ReturnType<typeof auditSecurityStigOwasp>>
): string[] {
  const summary = securityAudit.baseline_summary;
  if (!summary || summary.valid) {
    return [];
  }
  return summary.diagnostics.map((d) => `[SARIF-BASELINE] ${d}`);
}

export function collectSecurityOutcome(
  securityAudit: Awaited<ReturnType<typeof auditSecurityStigOwasp>>,
  effectiveTier: StandardTier
): { secretsExposed: boolean; blockers: string[] } {
  const blockers: string[] = collectBaselineBlockers(securityAudit);
  let secretsExposed = false;
  const blockHigh = isTierAtLeast(effectiveTier, TIER_STANDARD);
  const isEnterprise = effectiveTier === TIER_ENTERPRISE;

  for (const finding of securityAudit.findings) {
    if (finding.rule_id === 'SEC-10') {
      secretsExposed = true;
      blockers.push(`Secreto detectado (${finding.file}:${finding.line}): ${finding.message}`);
    } else if (
      finding.severity === 'CRITICAL' ||
      (blockHigh && finding.severity === 'HIGH') ||
      (isEnterprise && finding.rule_id === 'SEC-CI-ARTIPACKED-01')
    ) {
      blockers.push(
        `Vulnerabilidad ${finding.severity} (${finding.rule_id} en ${finding.file}:${finding.line}): ${finding.message}`
      );
    }
  }

  return { secretsExposed, blockers };
}

function evaluateOptionalRedGreenEvidence(
  resolvedPath: string,
  options: CertifyGateOptions | undefined,
  tierCtx: CertifyTierContext
): GateCheckOutcome | null {
  const requireRedGreen =
    options?.requireRedGreenEvidence ?? tierCtx.loadedConfig.requireRedGreenEvidence;
  if (!requireRedGreen) {
    return null;
  }
  if (!isTierAtLeast(tierCtx.effectiveTier, TIER_STANDARD)) {
    return buildCheckOutcome(GATE_STATUS_SKIPPED);
  }
  return checkRedGreenEvidenceForDirtyCode(resolvedPath, options?.execFileSyncFn);
}

export function evaluateDirtyCodeEvidences(
  resolvedPath: string,
  options: CertifyGateOptions | undefined,
  tierCtx: CertifyTierContext
): {
  readonly lintEvidence: GateCheckOutcome;
  readonly unitEvidence: GateCheckOutcome;
  readonly redGreenEvidence: GateCheckOutcome | null;
} {
  const tierRequiresEvidence = isTierAtLeast(tierCtx.effectiveTier, TIER_STANDARD);
  const requireLint = tierRequiresEvidence && (options?.requireLintEvidence ?? true);
  const requireUnit = tierRequiresEvidence && (options?.requireUnitEvidence ?? true);
  return {
    lintEvidence: requireLint
      ? checkLintEvidenceForDirtyCode(resolvedPath, options?.execFileSyncFn)
      : buildCheckOutcome(GATE_STATUS_SKIPPED),
    unitEvidence: requireUnit
      ? checkUnitEvidenceForDirtyCode(resolvedPath, options?.execFileSyncFn)
      : buildCheckOutcome(GATE_STATUS_SKIPPED),
    redGreenEvidence: evaluateOptionalRedGreenEvidence(resolvedPath, options, tierCtx),
  };
}
