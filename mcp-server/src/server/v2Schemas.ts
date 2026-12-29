// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { z } from 'zod';

const LIVE_TIMEOUT_MSG = 'Live mode requires timeoutMs >= 180000 ms.';
const LIVE_TIMEOUT_MAX_MSG = 'Live mode requires timeoutMs <= 600000 ms.';
const LIVE_TIMEOUT_DESC = 'Live timeout ms.';
const WORKSPACE_CONTAINMENT_DESC = 'Workspace root.';
const DRY_RUN_DESC = 'Dry-run mode.';

export const ValidateCalmInputSchema = z
  .object({
    workspaceRoot: z.string().optional().describe(WORKSPACE_CONTAINMENT_DESC),
    architecturePath: z.string().optional().describe('CALM JSON path.'),
    profile: z.enum(['auto', 'generic', 'qa-11x-self']).optional().describe('CALM profile.'),
  })
  .strict();

export const EvaluateReleaseGateInputSchema = z
  .object({
    workspaceRoot: z.string().optional().describe(WORKSPACE_CONTAINMENT_DESC),
    scope: z.enum(['full', 'smoke']).optional().describe('Eval scope.'),
    dryRun: z.boolean().optional().describe(DRY_RUN_DESC),
    enforce: z.boolean().optional().describe('Enforce NO_GO.'),
    timestamp: z.string().optional().describe('ISO-8601 UTC.'),
    junitXmlPath: z.string().optional().describe('JUnit XML path.'),
    junitXmlContent: z.string().optional().describe('Inline JUnit XML.'),
    telemetryJsonPath: z.string().optional().describe('Telemetry path.'),
    telemetry: z.record(z.string(), z.unknown()).optional().describe('Telemetry JSON.'),
    defectsJsonPath: z.string().optional().describe('Defects path.'),
    defects: z.record(z.string(), z.unknown()).optional().describe('Defects JSON.'),
    evolution_dr: z
      .record(z.string(), z.unknown())
      .optional()
      .describe('MG-05 N-1/DR.'),
    supply_chain_compliance: z
      .record(z.string(), z.unknown())
      .optional()
      .describe('MG-06 SC/PII.'),
    thresholds: z
      .object({
        minPassRatePct: z.number().optional().describe('Min pass %.'),
        maxErrorRatePct: z.number().optional().describe('Max error %.'),
        maxP95Ms: z.number().optional().describe('Max p95 ms.'),
        maxP99Ms: z.number().optional().describe('Max p99 ms.'),
        maxActiveIncidents: z.number().optional().describe('Max incidents.'),
        maxOpenBlockers: z.number().optional().describe('Max blockers.'),
        maxOpenCriticals: z.number().optional().describe('Max criticals.'),
        maxQaEscapes: z.number().optional().describe('Max escapes.'),
      })
      .strict()
      .optional()
      .describe('Threshold overrides.'),
    minPassRatePct: z.number().optional().describe('Min pass %.'),
    maxErrorRatePct: z.number().optional().describe('Max error %.'),
    maxP95Ms: z.number().optional().describe('Max p95 ms.'),
    maxP99Ms: z.number().optional().describe('Max p99 ms.'),
    maxActiveIncidents: z.number().optional().describe('Max incidents.'),
    maxOpenBlockers: z.number().optional().describe('Max blockers.'),
    maxOpenCriticals: z.number().optional().describe('Max criticals.'),
    maxQaEscapes: z.number().optional().describe('Max escapes.'),
  })
  .strict();

export const EvaluateTrajectoryInputSchema = z
  .object({
    mode: z.enum(['offline', 'live']).optional().describe('Execution mode.'),
    workspaceRoot: z.string().optional().describe(WORKSPACE_CONTAINMENT_DESC),
    testPath: z.string().optional().describe('DeepEval test path.'),
    steps: z
      .array(
        z
          .object({
            tool: z.string().describe('Tool ID.'),
            args: z.unknown().optional().describe('Tool args.'),
            status: z.enum(['passed', 'failed', 'error']).optional().describe('Step status.'),
            output: z.string().optional().describe('Step output.'),
            retries: z.number().min(0).optional().describe('Retry count.'),
            compiled: z.boolean().optional().describe('Compile ok.'),
            durationMs: z.number().min(0).optional().describe('Duration ms.'),
          })
          .strict()
      )
      .optional()
      .describe('Agent steps.'),
    rawTrace: z.record(z.string(), z.unknown()).optional().describe('Raw trace JSON.'),
    traceFormat: z
      .enum(['auto', 'langchain', 'langgraph', 'llamaindex', 'crewai', 'autogen'])
      .optional()
      .describe('Trace adapter.'),
    requiredSequence: z.array(z.string()).optional().describe('Required tools.'),
    actualOutput: z.string().optional().describe('Agent output.'),
    retrievalContext: z.array(z.string()).optional().describe('RAG contexts.'),
    enforceAstBeforeEdit: z.boolean().optional().describe('Require AST first.'),
    timeoutMs: z
      .number()
      .min(180_000, LIVE_TIMEOUT_MSG)
      .max(600_000, LIVE_TIMEOUT_MAX_MSG)
      .optional()
      .describe(LIVE_TIMEOUT_DESC),
  })
  .strict();

export const RunLlmRedTeamInputSchema = z
  .object({
    mode: z.enum(['offline', 'live']).optional().describe('Audit mode.'),
    workspaceRoot: z.string().optional().describe(WORKSPACE_CONTAINMENT_DESC),
    configPath: z.string().optional().describe('Promptfoo YAML path.'),
    timeoutMs: z
      .number()
      .min(180_000, LIVE_TIMEOUT_MSG)
      .max(600_000, LIVE_TIMEOUT_MAX_MSG)
      .optional()
      .describe(LIVE_TIMEOUT_DESC),
  })
  .strict();

export const AuditVibeInputSchema = z
  .object({
    targetDir: z.string().optional().describe('Prototype dir.'),
    workspaceRoot: z.string().optional().describe(WORKSPACE_CONTAINMENT_DESC),
    dryRun: z.boolean().optional().describe(DRY_RUN_DESC),
    remediationSubdir: z.string().optional().describe('Output subdir.'),
    maxLines: z.number().optional().describe('Max module lines.'),
    enforce: z.boolean().optional().describe('Error on RESCUE.'),
  })
  .strict();

export const SyncEnterpriseTmsInputSchema = z
  .object({
    mode: z.enum(['inventory', 'push-results', 'pull-stories']).describe('Sync mode.'),
    provider: z
      .enum(['jira', 'zephyr', 'xray', 'github-issues'])
      .optional()
      .describe('TMS provider.'),
    targetDir: z.string().optional().describe('Tests subdir.'),
    junitXmlPath: z.string().optional().describe('JUnit XML path.'),
    junitXmlContent: z.string().optional().describe('Inline JUnit XML.'),
    baseUrl: z.string().optional().describe('HTTPS TMS URL.'),
    projectKey: z.string().optional().describe('TMS project key.'),
    issueKey: z.string().optional().describe('TMS issue key.'),
    testExecutionKey: z.string().optional().describe('Execution key.'),
    repo: z.string().optional().describe('GitHub owner/repo.'),
    requiredKeys: z.array(z.string()).optional().describe('Required keys.'),
    dryRun: z.boolean().optional().describe(DRY_RUN_DESC),
    timeoutMs: z.number().positive().max(600_000).optional().describe('HTTP timeout ms.'),
    workspaceRoot: z.string().optional().describe(WORKSPACE_CONTAINMENT_DESC),
  })
  .strict();

export const SessionFlightRecorderInputSchema = z
  .object({
    project_path: z.string().optional().describe('Project path.'),
    action: z.enum(['save', 'recover', 'clear']).describe('Recorder action.'),
    task_id: z.string().optional().describe('Task identifier.'),
    active_step: z.string().optional().describe('Active step ID.'),
    intent_140chars: z.string().optional().describe('Intent <=140c.'),
    completed_steps: z.array(z.string()).optional().describe('Completed IDs.'),
    planned_steps: z.array(z.string()).optional().describe('Planned step IDs.'),
    allowed_globs: z.array(z.string()).optional().describe('Allowed globs.'),
    forbidden_globs: z.array(z.string()).optional().describe('Forbidden globs.'),
    spec_path: z.string().optional().describe('Active spec path.'),
    reason: z.string().optional().describe('Clear reason.'),
  })
  .strict();

export const AnalyzeEcosystemSpecsInputSchema = z
  .object({
    workspaceRoot: z.string().optional().describe(WORKSPACE_CONTAINMENT_DESC),
    outputDir: z.string().optional().describe('Output dir.'),
    projects: z.array(z.string()).optional().describe('Project paths.'),
    buildGraphs: z.boolean().optional().describe('Build :ro ASTs.'),
    refreshGraphs: z.boolean().optional().describe('Rebuild ASTs.'),
    maxFindingsPerCategory: z.number().int().min(1).max(500).optional().describe('Max findings.'),
    detailLevel: z.enum(['standard', 'deep', 'exhaustive']).optional().describe('Detail level.'),
    generateSkeletons: z.boolean().optional().describe('Render skeletons.'),
    generateOpenApi: z.enum(['auto', 'always', 'never']).optional().describe('OpenAPI mode.'),
    generateImpactExplorer: z.boolean().optional().describe('Build explorer.'),
  })
  .strict();
