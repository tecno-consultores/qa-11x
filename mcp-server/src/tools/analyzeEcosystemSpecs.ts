// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import type { CallToolResult, Tool } from '@modelcontextprotocol/sdk/types.js';
import {
  WorkspacePathValidationError,
  resolveSafeProjectPath,
} from '../security/workspacePathValidator.js';
import { throwIfSignalAborted } from '../utils/diagnosticFormatter.js';
import { detectProjectApiDocs } from './ecosystem-specs/apiDocsDetector.js';
import { traceEcosystemFunctionalFlows } from './ecosystem-specs/astFlowTracer.js';
import { extractAsyncAndExternalArtifacts } from './ecosystem-specs/asyncAndExternalExtractor.js';
import { writeJsonAtomicSafe } from './ecosystem-specs/atomicWriter.js';
import { extractProjectConsumerArtifacts } from './ecosystem-specs/consumerExtractor.js';
import { correlateEcosystemContracts } from './ecosystem-specs/contractCorrelator.js';
import {
  buildAndWriteEcosystemImpactGraph,
  correlateSharedIntegrations,
} from './ecosystem-specs/crossRepoImpactGraph.js';
import { extractProjectEnvVars } from './ecosystem-specs/envExtractor.js';
import { buildAndAnalyzeProjectGraph } from './ecosystem-specs/graphBuilder.js';
import { writeImpactExplorerHtml } from './ecosystem-specs/impactExplorerRenderer.js';
import { generateProjectOpenApiContracts } from './ecosystem-specs/openapiGenerator.js';
import {
  discoverEcosystemProjects,
  resolveSafeOutputDir,
  toPosixRel,
} from './ecosystem-specs/projectDiscovery.js';
import { extractProjectProviderArtifacts } from './ecosystem-specs/providerExtractor.js';
import { renderEcosystemSkeletons } from './ecosystem-specs/skeletonRenderer.js';
import {
  DEFAULT_ECOSYSTEM_DETAIL_LEVEL,
  DEFAULT_ECOSYSTEM_OUTPUT_DIR,
  DEFAULT_MAX_FINDINGS_PER_CATEGORY,
  DEFAULT_OPENAPI_GENERATION_MODE,
  ECOSYSTEM_INVENTORY_SCHEMA_VERSION,
  ECOSYSTEM_SCOPE_POLICY,
  INVENTORY_FILENAME,
  type AnalyzeEcosystemSpecsArgs,
  type AnalyzeEcosystemSpecsDeps,
  type AnalyzeEcosystemSpecsResult,
  type DiscoveredProject,
  type EcosystemDetailLevel,
  type EcosystemInventoryDocument,
  type FunctionalFlowTrace,
  type IntegrationEdge,
  type OpenApiGenerationMode,
  type ProjectAnalysisRecord,
  type ProjectSummaryPreview,
  type SharedIntegrationEdge,
} from './ecosystem-specs/types.js';

export type {
  AnalyzeEcosystemSpecsArgs,
  AnalyzeEcosystemSpecsDeps,
  AnalyzeEcosystemSpecsResult,
  EcosystemInventoryDocument,
} from './ecosystem-specs/types.js';

const PREVIEW_FINDINGS_CAP = 10;
const EXHAUSTIVE_PREVIEW_FINDINGS_CAP = 25;
const EXHAUSTIVE_DEFAULT_MAX_FINDINGS = 250;

export const ANALYZE_ECOSYSTEM_SPECS_TOOL: Pick<Tool, 'name' | 'description'> = {
  name: 'analyze_ecosystem_specs',
  description:
    'Multi-project deep reverse-spec & integration analyzer (Zero-Footprint v2.1): discovers sibling projects across all 15 QA-11X stacks (incl. .NET/C#/EF Core/MAUI, Java Spring Boot, Go, Flutter/Dart, Rust), sequentially builds read-only (:ro) Graphify AST graphs into <outputDir>/.graphs/<slug>/, extracts HTTP endpoints + DTO/enum schemas + realtime/async jobs + AST E2E flows, conditionally generates OpenAPI 3.1 YAML contracts (<outputDir>/contracts/<slug>.openapi.yaml) when no static/runtime Swagger exists, correlates HTTP + shared DB tables + async/realtime channels into <outputDir>/ecosystem-impact.json and an offline interactive HTML explorer (<outputDir>/impact-explorer.html), detects 8 functional/AST inconsistency categories into <outputDir>/ecosystem-inventory.json, and pre-renders 00..05 skeletons strictly without vulnerability audits or writes inside source repos.',
};

async function analyzeSingleProject(
  project: DiscoveredProject,
  ctx: {
    readonly workspaceReal: string;
    readonly outputRealDir: string;
    readonly buildGraphs: boolean;
    readonly refreshGraphs: boolean;
    readonly detailLevel: EcosystemDetailLevel;
    readonly deps: AnalyzeEcosystemSpecsDeps;
  }
): Promise<ProjectAnalysisRecord> {
  throwIfSignalAborted(ctx.deps.signal, 'analyze_ecosystem_specs abortado por timeout o cancelación.');
  const graph = await buildAndAnalyzeProjectGraph({
    workspaceReal: ctx.workspaceReal,
    outputRealDir: ctx.outputRealDir,
    project,
    buildGraphs: ctx.buildGraphs,
    refreshGraphs: ctx.refreshGraphs,
    detailLevel: ctx.detailLevel,
    execFileFn: ctx.deps.execFileFn,
    graphBuilderFn: ctx.deps.graphBuilderFn,
    signal: ctx.deps.signal,
  });
  const envVars = extractProjectEnvVars(project);
  const { endpoints, models, enums } = extractProjectProviderArtifacts(project);
  const { consumerCalls, uiViews, apiBasePrefixes } = extractProjectConsumerArtifacts(
    project,
    envVars
  );
  const { realtimeChannels, asyncJobs, externalIntegrations } =
    ctx.detailLevel === 'standard'
      ? { realtimeChannels: [], asyncJobs: [], externalIntegrations: [] }
      : extractAsyncAndExternalArtifacts(project, consumerCalls);

  return {
    slug: project.slug,
    name: project.name,
    relative_path: project.relativePath,
    role: project.role,
    stacks: project.stacks,
    manifest_files: project.manifestFiles,
    api_docs: project.apiDocs ?? detectProjectApiDocs(project.absPath),
    graph,
    api_base_prefixes: apiBasePrefixes,
    endpoints,
    models,
    enums: ctx.detailLevel === 'standard' ? [] : enums,
    consumer_calls: consumerCalls,
    ui_views: uiViews,
    env_vars: envVars,
    realtime_channels: realtimeChannels,
    async_jobs: asyncJobs,
    external_integrations: externalIntegrations,
  };
}

function toProjectSummaryPreview(record: ProjectAnalysisRecord): ProjectSummaryPreview {
  return {
    slug: record.slug,
    name: record.name,
    relative_path: record.relative_path,
    role: record.role,
    stacks: record.stacks,
    api_docs_status: record.api_docs.status,
    graph_status: record.graph.status,
    graph_json_rel: record.graph.graph_json_rel,
    graph_report_rel: record.graph.graph_report_rel,
    endpoints_count: record.endpoints.length,
    models_count: record.models.length,
    enums_count: record.enums.length,
    consumer_calls_count: record.consumer_calls.length,
    ui_views_count: record.ui_views.length,
    env_vars_count: record.env_vars.length,
    realtime_channels_count: record.realtime_channels.length,
    async_jobs_count: record.async_jobs.length,
    external_integrations_count: record.external_integrations.length,
    cycles_count: record.graph.cycles.length,
    file_cycles_count: record.graph.file_cycles.length,
    god_modules_count: record.graph.god_modules.length,
  };
}

function buildRecommendedDeliverables(
  outputRel: string,
  records: readonly ProjectAnalysisRecord[],
  extraArtifacts: {
    readonly generatedOpenApiFiles: readonly string[];
    readonly impactExplorerPath?: string;
  }
): string[] {
  return [
    `${outputRel}/00-resumen-ecosistema.md`,
    ...records.map((r) => `${outputRel}/01-specs-${r.slug}.md`),
    `${outputRel}/02-modelo-de-datos-y-estados.md`,
    `${outputRel}/03-flujos-funcionales-e2e.md`,
    `${outputRel}/04-integracion-y-contratos.md`,
    `${outputRel}/05-inconsistencias-y-mejoras.md`,
    ...extraArtifacts.generatedOpenApiFiles,
    ...(extraArtifacts.impactExplorerPath ? [extraArtifacts.impactExplorerPath] : []),
  ];
}

function resolveBoundedMaxFindings(
  raw?: number,
  detailLevel: EcosystemDetailLevel = DEFAULT_ECOSYSTEM_DETAIL_LEVEL
): number {
  if (typeof raw !== 'number' || !Number.isFinite(raw)) {
    return detailLevel === 'exhaustive'
      ? EXHAUSTIVE_DEFAULT_MAX_FINDINGS
      : DEFAULT_MAX_FINDINGS_PER_CATEGORY;
  }
  return Math.min(500, Math.max(1, Math.floor(raw)));
}

function resolveDetailLevel(raw?: EcosystemDetailLevel): EcosystemDetailLevel {
  if (raw === 'standard' || raw === 'deep' || raw === 'exhaustive') {
    return raw;
  }
  return DEFAULT_ECOSYSTEM_DETAIL_LEVEL;
}

function resolveOpenApiMode(raw?: OpenApiGenerationMode): OpenApiGenerationMode {
  if (raw === 'auto' || raw === 'always' || raw === 'never') {
    return raw;
  }
  return DEFAULT_OPENAPI_GENERATION_MODE;
}

function emitImpactArtifactsIfEnabled(
  enabled: boolean,
  input: {
    readonly workspaceReal: string;
    readonly outputRealDir: string;
    readonly generatedAtUtc: string;
    readonly projects: readonly ProjectAnalysisRecord[];
    readonly integrationEdges: readonly IntegrationEdge[];
    readonly sharedIntegrationEdges: readonly SharedIntegrationEdge[];
    readonly functionalFlows: readonly FunctionalFlowTrace[];
  }
): { readonly impactGraphPath?: string; readonly impactExplorerPath?: string } {
  if (!enabled) return {};
  const { document, outputRelPath } = buildAndWriteEcosystemImpactGraph(input);
  const explorerRelPath = writeImpactExplorerHtml(input.workspaceReal, input.outputRealDir, document);
  return { impactGraphPath: outputRelPath, impactExplorerPath: explorerRelPath };
}

function buildEcosystemNextSteps(
  outputRel: string,
  inventoryRel: string,
  generatedOpenApiFiles: readonly string[],
  impactExplorerPath?: string
): string[] {
  const steps = [
    `Read '${inventoryRel}', '${outputRel}/.skeletons/*.skeleton.md', and each '${outputRel}/.graphs/<slug>/GRAPH_REPORT.md' (follow skill 'qa-11x-reverse-specs').`,
    'Inspect targeted 40-80 line source windows around cited file:line pointers (do NOT write inside source repos; do NOT run vulnerability audits).',
    `Synthesize all 6 numbered deliverables (00..05-*.md) in '${outputRel}/' in the user prompt language (single language, <=20% [INFERRED], preserving 100% of deterministic skeleton tables & Mermaid diagrams).`,
  ];
  if (generatedOpenApiFiles.length > 0) {
    steps.push(
      `Enrich Layer-2 business errors (4xx/5xx) and realistic JSON examples inside generated OpenAPI YAML contract(s) (${generatedOpenApiFiles.join(', ')}) marking inferences with x-qa11x-inferred: true (<=20%).`
    );
  }
  if (impactExplorerPath) {
    steps.push(
      `Deliver offline interactive cross-repo impact explorer '${impactExplorerPath}' alongside deliverables.`
    );
  }
  return steps;
}

export async function runAnalyzeEcosystemSpecs(
  args: AnalyzeEcosystemSpecsArgs = {},
  deps: AnalyzeEcosystemSpecsDeps = {}
): Promise<AnalyzeEcosystemSpecsResult> {
  throwIfSignalAborted(deps.signal, 'analyze_ecosystem_specs abortado por timeout o cancelación.');
  const workspaceReal = resolveSafeProjectPath(args.workspaceRoot ?? process.cwd(), {
    allowNonExistentLeaf: false,
  });
  if (!fs.statSync(workspaceReal).isDirectory()) {
    throw new WorkspacePathValidationError(
      `[SEC-PATH-01] workspaceRoot no es un directorio válido: ${workspaceReal}`
    );
  }

  const rawOutputDir = args.outputDir ?? DEFAULT_ECOSYSTEM_OUTPUT_DIR;
  const outputRealDir = resolveSafeOutputDir(workspaceReal, rawOutputDir);
  const discovered = discoverEcosystemProjects(workspaceReal, outputRealDir, args.projects);
  const buildGraphs = args.buildGraphs !== false;
  const refreshGraphs = args.refreshGraphs === true;
  const detailLevel = resolveDetailLevel(args.detailLevel);
  const generateSkeletons = args.generateSkeletons !== false;
  const openApiMode = resolveOpenApiMode(args.generateOpenApi);
  const generateImpactExplorer = args.generateImpactExplorer !== false;
  const maxFindings = resolveBoundedMaxFindings(args.maxFindingsPerCategory, detailLevel);
  const previewCap =
    detailLevel === 'exhaustive' ? EXHAUSTIVE_PREVIEW_FINDINGS_CAP : PREVIEW_FINDINGS_CAP;

  const records: ProjectAnalysisRecord[] = [];
  for (const project of discovered) {
    records.push(
      await analyzeSingleProject(project, {
        workspaceReal,
        outputRealDir,
        buildGraphs,
        refreshGraphs,
        detailLevel,
        deps,
      })
    );
  }

  const {
    integrationEdges,
    findings,
    findingsTotalCounts,
    truncatedCategories,
    improvementOpportunities,
  } = correlateEcosystemContracts(records, maxFindings, detailLevel !== 'standard');
  const functionalFlows =
    detailLevel === 'standard'
      ? []
      : traceEcosystemFunctionalFlows(workspaceReal, records, integrationEdges, detailLevel);
  const sharedIntegrationEdges = correlateSharedIntegrations(workspaceReal, records);

  const outputRel = toPosixRel(workspaceReal, outputRealDir);
  const inventoryAbs = path.join(outputRealDir, INVENTORY_FILENAME);
  const inventoryRel = toPosixRel(workspaceReal, inventoryAbs);
  const nowIso = (deps.nowFn ? deps.nowFn() : new Date()).toISOString().replace(/\.\d{3}Z$/, 'Z');

  const { records: openApiContracts, generatedFiles: generatedOpenApiFiles } =
    generateProjectOpenApiContracts({
      workspaceReal,
      outputRealDir,
      projects: records,
      mode: openApiMode,
    });
  const { impactGraphPath, impactExplorerPath } = emitImpactArtifactsIfEnabled(
    generateImpactExplorer,
    {
      workspaceReal,
      outputRealDir,
      generatedAtUtc: nowIso,
      projects: records,
      integrationEdges,
      sharedIntegrationEdges,
      functionalFlows,
    }
  );

  const inventoryDoc: EcosystemInventoryDocument = {
    schema_version: ECOSYSTEM_INVENTORY_SCHEMA_VERSION,
    detail_level: detailLevel,
    generated_at_utc: nowIso,
    scope_policy: ECOSYSTEM_SCOPE_POLICY,
    zero_footprint_verified: true,
    workspace_root_name: path.basename(workspaceReal),
    output_dir_rel: outputRel,
    projects: records,
    integration_edges: integrationEdges,
    shared_integration_edges: sharedIntegrationEdges,
    functional_flows: functionalFlows,
    openapi_contracts: openApiContracts,
    ...(impactGraphPath ? { impact_graph_path: impactGraphPath } : {}),
    ...(impactExplorerPath ? { impact_explorer_path: impactExplorerPath } : {}),
    findings,
    findings_total_counts: findingsTotalCounts,
    truncated_categories: truncatedCategories,
    improvement_opportunities: improvementOpportunities,
  };
  writeJsonAtomicSafe(workspaceReal, inventoryAbs, inventoryDoc);
  const skeletonFiles = generateSkeletons
    ? renderEcosystemSkeletons(workspaceReal, outputRealDir, inventoryDoc)
    : [];

  const deliverables = buildRecommendedDeliverables(outputRel, records, {
    generatedOpenApiFiles,
    impactExplorerPath,
  });
  const summaryLine =
    `[PASS] ECOSYSTEM-SPECS v2.1 (${detailLevel}) | Projects: ${records.length} | Edges: ${integrationEdges.length} | ` +
    `Shared: ${sharedIntegrationEdges.length} | OpenAPI: ${generatedOpenApiFiles.length} | Flows: ${functionalFlows.length} | ` +
    `Broken: ${findingsTotalCounts.BROKEN_CONSUMER_CALL} | Orphans: ${findingsTotalCounts.ORPHAN_PROVIDER_ENDPOINT} | ` +
    `SpecDrift: ${findingsTotalCounts.SPEC_VS_CODE_DRIFT} | PayloadDrift: ${findingsTotalCounts.PAYLOAD_SCHEMA_DRIFT} | ` +
    `AST: ${findingsTotalCounts.AST_STRUCTURAL_FINDINGS}`;

  return {
    schema_version: ECOSYSTEM_INVENTORY_SCHEMA_VERSION,
    detail_level: detailLevel,
    status: 'PASSED',
    scope_policy: ECOSYSTEM_SCOPE_POLICY,
    zero_footprint_verified: true,
    summary_1line: summaryLine,
    workspace_root: workspaceReal,
    output_dir: outputRel,
    inventory_path: inventoryRel,
    skeleton_files: skeletonFiles,
    openapi_contracts: openApiContracts,
    generated_openapi_files: generatedOpenApiFiles,
    shared_integration_edges_count: sharedIntegrationEdges.length,
    ...(impactGraphPath ? { impact_graph_path: impactGraphPath } : {}),
    ...(impactExplorerPath ? { impact_explorer_path: impactExplorerPath } : {}),
    projects_count: records.length,
    functional_flows_count: functionalFlows.length,
    projects_summary: records.map(toProjectSummaryPreview),
    integration_summary: {
      matched_edges_count: integrationEdges.length,
      broken_calls_count: findingsTotalCounts.BROKEN_CONSUMER_CALL,
      orphan_endpoints_count: findingsTotalCounts.ORPHAN_PROVIDER_ENDPOINT,
      channel_asymmetry_count: findingsTotalCounts.CHANNEL_ASYMMETRY,
      env_drift_count: findingsTotalCounts.ENV_CONFIG_DRIFT,
      ast_structural_count: findingsTotalCounts.AST_STRUCTURAL_FINDINGS,
      spec_vs_code_drift_count: findingsTotalCounts.SPEC_VS_CODE_DRIFT,
      payload_schema_drift_count: findingsTotalCounts.PAYLOAD_SCHEMA_DRIFT,
      unhandled_contract_count: findingsTotalCounts.UNHANDLED_PAGINATION_OR_ERROR_CONTRACT,
      improvement_opportunities_count: improvementOpportunities.length,
    },
    findings_total_counts: findingsTotalCounts,
    truncated_categories: truncatedCategories,
    findings_preview: {
      broken_consumer_calls: findings.BROKEN_CONSUMER_CALL.slice(0, previewCap),
      orphan_provider_endpoints: findings.ORPHAN_PROVIDER_ENDPOINT.slice(0, previewCap),
      channel_asymmetry: findings.CHANNEL_ASYMMETRY.slice(0, previewCap),
      env_config_drift: findings.ENV_CONFIG_DRIFT.slice(0, previewCap),
      ast_structural: findings.AST_STRUCTURAL_FINDINGS.slice(0, previewCap),
      spec_vs_code_drift: findings.SPEC_VS_CODE_DRIFT.slice(0, previewCap),
      payload_schema_drift: findings.PAYLOAD_SCHEMA_DRIFT.slice(0, previewCap),
      unhandled_contracts: findings.UNHANDLED_PAGINATION_OR_ERROR_CONTRACT.slice(0, previewCap),
    },
    recommended_deliverables: deliverables,
    next_steps: buildEcosystemNextSteps(
      outputRel,
      inventoryRel,
      generatedOpenApiFiles,
      impactExplorerPath
    ),
  };
}

export async function handleAnalyzeEcosystemSpecs(
  rawArgs: AnalyzeEcosystemSpecsArgs = {},
  deps: AnalyzeEcosystemSpecsDeps = {}
): Promise<CallToolResult> {
  const result = await runAnalyzeEcosystemSpecs(rawArgs, deps);
  return {
    isError: false,
    content: [
      {
        type: 'text',
        text: JSON.stringify(result),
      },
    ],
    structuredContent: JSON.parse(JSON.stringify(result)) as Record<string, unknown>,
  };
}
