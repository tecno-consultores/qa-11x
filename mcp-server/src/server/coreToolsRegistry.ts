// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { z } from 'zod';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { reconcileAgentsGovernance } from '../cli/reconcile-agents.js';
import { resolveSafeProjectPath } from '../security/workspacePathValidator.js';
import type { GitHubFetcher } from '../services/github-fetcher.js';
import type { SurgicalMerger } from '../services/surgical-merger.js';
import { inspectAstBlastRadius } from '../tools/blast-radius.js';
import { bootstrapOrMerge11x } from '../tools/bootstrap-merge.js';
import { certify11xGate } from '../tools/certify-gate.js';
import { cleanWorkspace11x } from '../tools/clean-workspace.js';
import { runEphemeralQa } from '../tools/ephemeral-runner.js';
import { fetchBlueprintBundle } from '../tools/fetch-bundle.js';
import { initOrAppendAgentsMd } from '../tools/initOrAppendAgentsMd.js';
import { inspectProjectConfig } from '../tools/inspect-project.js';
import { proposeSkillEvolutionPr } from '../tools/propose-evolution-pr.js';
import { auditSecurityStigOwasp } from '../tools/security-auditor.js';
import { auditTestPyramidGaps } from '../tools/test-pyramid-auditor.js';
import {
  AuditSecurityInputSchema,
  AuditTestPyramidInputSchema,
  BlastRadiusInputSchema,
  BootstrapMergeInputSchema,
  CertifyGateInputSchema,
  CleanWorkspaceInputSchema,
  FetchBundleInputSchema,
  InitAgentsMdInputSchema,
  InspectProjectInputSchema,
  ProposeEvolutionPrInputSchema,
  ReconcileAgentsInputSchema,
  RunEphemeralQaInputSchema,
} from '../types.js';
import { getToolAnnotations, toJsonToolResult } from './toolResults.js';
import {
  CanonicalToolCatalogEntry,
  getCanonicalToolDescription,
  registerLiveCoreCatalogProvider,
  registerLiveCoreSchemaProvider,
} from '../services/toolsCatalogDigest.js';

export const CORE_REGISTERED_TOOL_NAMES = [
  'inspect_project_config',
  'fetch_blueprint_bundle',
  'bootstrap_or_merge_11x',
  'inspect_ast_blast_radius',
  'clean_workspace_11x',
  'audit_security_stig_owasp',
  'run_ephemeral_qa',
  'certify_11x_gate',
  'audit_test_pyramid_gaps',
  'init_or_append_agents_md',
  'propose_skill_evolution_pr',
  'reconcile_agents_governance',
] as const;

type CoreRegisteredToolName = (typeof CORE_REGISTERED_TOOL_NAMES)[number];

const CORE_TOOL_DESCRIPTORS_BY_NAME: Record<CoreRegisteredToolName, CanonicalToolCatalogEntry> =
  Object.fromEntries(
    CORE_REGISTERED_TOOL_NAMES.map((name) => [
      name,
      {
        name,
        description: getCanonicalToolDescription(name),
        annotations: getToolAnnotations(name),
      },
    ])
  ) as Record<CoreRegisteredToolName, CanonicalToolCatalogEntry>;

export const CORE_TOOL_CATALOG_DESCRIPTORS: CanonicalToolCatalogEntry[] =
  CORE_REGISTERED_TOOL_NAMES.map((name) => CORE_TOOL_DESCRIPTORS_BY_NAME[name]);

registerLiveCoreCatalogProvider(() => CORE_TOOL_CATALOG_DESCRIPTORS);

const CORE_TOOL_ZOD_SCHEMAS: ReadonlyArray<readonly [CoreRegisteredToolName, z.ZodType]> = [
  ['inspect_project_config', InspectProjectInputSchema],
  ['fetch_blueprint_bundle', FetchBundleInputSchema],
  ['bootstrap_or_merge_11x', BootstrapMergeInputSchema],
  ['inspect_ast_blast_radius', BlastRadiusInputSchema],
  ['clean_workspace_11x', CleanWorkspaceInputSchema],
  ['audit_security_stig_owasp', AuditSecurityInputSchema],
  ['run_ephemeral_qa', RunEphemeralQaInputSchema],
  ['certify_11x_gate', CertifyGateInputSchema],
  ['audit_test_pyramid_gaps', AuditTestPyramidInputSchema],
  ['init_or_append_agents_md', InitAgentsMdInputSchema],
  ['propose_skill_evolution_pr', ProposeEvolutionPrInputSchema],
  ['reconcile_agents_governance', ReconcileAgentsInputSchema],
];

registerLiveCoreSchemaProvider(() =>
  CORE_TOOL_ZOD_SCHEMAS.map(([name, schema]) => ({
    name,
    inputSchema: z.toJSONSchema(schema),
  }))
);

function buildCoreToolRegistrationSpec<TSchema>(
  name: CoreRegisteredToolName,
  inputSchema: TSchema
): {
  readonly description: string;
  readonly inputSchema: TSchema;
  readonly annotations: CanonicalToolCatalogEntry['annotations'];
} {
  const descriptor = CORE_TOOL_DESCRIPTORS_BY_NAME[name];
  return {
    description: descriptor.description,
    inputSchema,
    annotations: descriptor.annotations,
  };
}

export function registerCoreAnalysisTools(
  server: McpServer,
  fetcher: GitHubFetcher,
  merger: SurgicalMerger
): void {
  server.registerTool(
    'inspect_project_config',
    buildCoreToolRegistrationSpec('inspect_project_config', InspectProjectInputSchema),
    async (args) => {
      const safePath = resolveSafeProjectPath(args.project_path);
      return toJsonToolResult(await inspectProjectConfig(safePath, undefined, { fetcher }));
    }
  );

  server.registerTool(
    'fetch_blueprint_bundle',
    buildCoreToolRegistrationSpec('fetch_blueprint_bundle', FetchBundleInputSchema),
    async (args) =>
      toJsonToolResult(
        await fetchBlueprintBundle(
          args.stack,
          args.include_common_and_agents,
          fetcher,
          args.include_content
        )
      )
  );

  server.registerTool(
    'bootstrap_or_merge_11x',
    buildCoreToolRegistrationSpec('bootstrap_or_merge_11x', BootstrapMergeInputSchema),
    async (args) => {
      const safePath = resolveSafeProjectPath(args.project_path);
      return toJsonToolResult(
        await bootstrapOrMerge11x(safePath, args.stack, args.dry_run, {
          fetcher,
          merger,
          createBackup: args.create_backup,
        })
      );
    }
  );

  server.registerTool(
    'inspect_ast_blast_radius',
    buildCoreToolRegistrationSpec('inspect_ast_blast_radius', BlastRadiusInputSchema),
    async (args, extra) => {
      const targetSymbol = args.target_symbol ?? '';
      const hasScope =
        args.changed_since_ref !== undefined || args.include_git_signals === true;
      if (!targetSymbol.trim() && !hasScope) {
        throw new Error(
          'Se requiere target_symbol (o changed_since_ref / include_git_signals).'
        );
      }
      const safePath = resolveSafeProjectPath(args.project_path);
      return toJsonToolResult(
        await inspectAstBlastRadius(safePath, targetSymbol, args.max_items, {
          autoBuildIfMissing: args.auto_build_if_missing,
          refreshGraph: args.refresh_graph,
          changedSinceRef: args.changed_since_ref,
          maxTokensBudget: args.max_tokens_budget,
          includeGitSignals: args.include_git_signals,
          signal: extra.signal,
        })
      );
    }
  );

  server.registerTool(
    'clean_workspace_11x',
    buildCoreToolRegistrationSpec('clean_workspace_11x', CleanWorkspaceInputSchema),
    async (args) => {
      const safePath = resolveSafeProjectPath(args.project_path);
      return toJsonToolResult(
        await cleanWorkspace11x(safePath, args.dry_run, args.deep_prune, {
          includeReports: args.include_reports,
        })
      );
    }
  );

  server.registerTool(
    'audit_security_stig_owasp',
    buildCoreToolRegistrationSpec('audit_security_stig_owasp', AuditSecurityInputSchema),
    async (args) => {
      const safePath = resolveSafeProjectPath(args.project_path);
      return toJsonToolResult(
        await auditSecurityStigOwasp(safePath, {
          maxFindings: args.max_findings,
          includeExamples: args.include_examples,
          ingestExternalSarif: args.ingest_external_sarif,
          strictIgnoreTriggers: args.strict_ignore_triggers,
        })
      );
    }
  );
}

export function registerQaGovernanceTools(server: McpServer, fetcher: GitHubFetcher): void {
  server.registerTool(
    'run_ephemeral_qa',
    buildCoreToolRegistrationSpec('run_ephemeral_qa', RunEphemeralQaInputSchema),
    async (args, extra) => {
      const safePath = resolveSafeProjectPath(args.project_path);
      return toJsonToolResult(
        await runEphemeralQa(safePath, args.stage, args.timeout_seconds, {
          skipIfDocsOnly: args.skip_if_docs_only,
          expectRed: args.expect_red,
          autoCleanCaches: args.auto_clean_caches,
          signal: extra.signal,
        })
      );
    }
  );

  server.registerTool(
    'certify_11x_gate',
    buildCoreToolRegistrationSpec('certify_11x_gate', CertifyGateInputSchema),
    async (args, extra) => {
      const safePath = resolveSafeProjectPath(args.project_path);
      return toJsonToolResult(
        await certify11xGate(safePath, {
          requireLintEvidence: args.require_lint_evidence,
          requireUnitEvidence: args.require_unit_evidence,
          ...(args.require_red_green_evidence !== undefined
            ? { requireRedGreenEvidence: args.require_red_green_evidence }
            : {}),
          strict: args.strict,
          allowUnmergedExamples: args.allow_unmerged_examples,
          updateOptions: { fetcher },
          signal: extra.signal,
        })
      );
    }
  );

  server.registerTool(
    'audit_test_pyramid_gaps',
    buildCoreToolRegistrationSpec('audit_test_pyramid_gaps', AuditTestPyramidInputSchema),
    async (args) => {
      const safePath = resolveSafeProjectPath(args.project_path);
      return toJsonToolResult(await auditTestPyramidGaps(safePath, args.stack, args.max_items));
    }
  );

  server.registerTool(
    'init_or_append_agents_md',
    buildCoreToolRegistrationSpec('init_or_append_agents_md', InitAgentsMdInputSchema),
    async (args) => {
      const safePath = resolveSafeProjectPath(args.project_path);
      return toJsonToolResult(
        await initOrAppendAgentsMd({
          projectPath: safePath,
          dryRun: Boolean(args.dry_run),
          lang: args.lang,
          agents: args.agents,
          tier: args.tier,
          governanceDocs: args.governance_docs,
          declineGovernanceDocs: args.decline_governance_docs,
          bilingualMirrors: args.bilingual_mirrors,
        })
      );
    }
  );

  server.registerTool(
    'propose_skill_evolution_pr',
    buildCoreToolRegistrationSpec('propose_skill_evolution_pr', ProposeEvolutionPrInputSchema),
    async (args) => {
      const safePath = resolveSafeProjectPath(args.project_path);
      return toJsonToolResult(await proposeSkillEvolutionPr({ ...args, project_path: safePath }));
    }
  );

  server.registerTool(
    'reconcile_agents_governance',
    buildCoreToolRegistrationSpec('reconcile_agents_governance', ReconcileAgentsInputSchema),
    async (args) => {
      const safePath = resolveSafeProjectPath(args.project_path);
      return toJsonToolResult(
        await reconcileAgentsGovernance({
          projectPath: safePath,
          dryRun: args.dry_run,
          pruneBridges: args.prune_bridges,
        })
      );
    }
  );
}
