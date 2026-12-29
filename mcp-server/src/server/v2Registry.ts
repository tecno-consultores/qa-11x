// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as path from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { CallToolResult, Tool, ToolAnnotations } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { SYNC_ENTERPRISE_TMS_TOOL, handleSyncEnterpriseTms } from '../integrations/tmsSyncCli.js';
import {
  WorkspacePathValidationError,
  resolveSafeProjectPath,
} from '../security/workspacePathValidator.js';
import {
  ANALYZE_ECOSYSTEM_SPECS_TOOL,
  handleAnalyzeEcosystemSpecs,
} from '../tools/analyzeEcosystemSpecs.js';
import {
  AUDIT_VIBE_PROTOTYPE_TOOL,
  handleAuditVibePrototype,
} from '../tools/auditVibePrototype.js';
import {
  EVALUATE_AGENT_TRAJECTORY_TOOL,
  handleEvaluateAgentTrajectory,
} from '../tools/evaluateAgentTrajectory.js';
import {
  EVALUATE_RELEASE_GATE_TOOL,
  handleEvaluateReleaseGate,
} from '../tools/evaluateReleaseGate.js';
import { RUN_LLM_RED_TEAM_TOOL, handleRunLlmRedTeam } from '../tools/runLlmRedTeam.js';
import {
  SESSION_FLIGHT_RECORDER_TOOL,
  handleSessionFlightRecorder,
} from '../tools/sessionFlightRecorder.js';
import {
  VALIDATE_CALM_ARCHITECTURE_TOOL,
  handleValidateCalmArchitecture,
} from '../tools/validateCalmArchitecture.js';
import { throwIfSignalAborted } from '../utils/diagnosticFormatter.js';
import { ensureStructuredToolResult, getToolAnnotations } from './toolResults.js';
import {
  getCanonicalToolDescription,
  registerLiveV2CatalogProvider,
  registerLiveV2SchemaProvider,
} from '../services/toolsCatalogDigest.js';
import {
  AnalyzeEcosystemSpecsInputSchema,
  AuditVibeInputSchema,
  EvaluateReleaseGateInputSchema,
  EvaluateTrajectoryInputSchema,
  RunLlmRedTeamInputSchema,
  SessionFlightRecorderInputSchema,
  SyncEnterpriseTmsInputSchema,
  ValidateCalmInputSchema,
} from './v2Schemas.js';

const TRAVERSAL_SEG_RE = /(?:^|[\\/])\.\.(?:[\\/]|$)/;

export interface V2ToolExecutionExtra {
  readonly signal?: AbortSignal;
}

export interface V2ToolRegistration {
  readonly definition: Pick<Tool, 'name' | 'description'>;
  readonly annotations: ToolAnnotations;
  readonly inputSchema: z.ZodType<Record<string, unknown>>;
  readonly execute: (
    args: Record<string, unknown>,
    extra?: V2ToolExecutionExtra
  ) => Promise<CallToolResult> | CallToolResult;
}

function canonicalizeV2Definition(tool: Pick<Tool, 'name' | 'description'>): Pick<Tool, 'name' | 'description'> {
  return {
    name: tool.name,
    description: getCanonicalToolDescription(tool.name),
  };
}

export const V2_TOOL_REGISTRATIONS: readonly V2ToolRegistration[] = [
  {
    definition: canonicalizeV2Definition(VALIDATE_CALM_ARCHITECTURE_TOOL),
    annotations: getToolAnnotations(VALIDATE_CALM_ARCHITECTURE_TOOL.name),
    inputSchema: ValidateCalmInputSchema,
    execute: (args, extra) => {
      throwIfSignalAborted(
        extra?.signal,
        'validate_calm_architecture abortado por timeout o cancelación.'
      );
      return handleValidateCalmArchitecture(args);
    },
  },
  {
    definition: canonicalizeV2Definition(EVALUATE_RELEASE_GATE_TOOL),
    annotations: getToolAnnotations(EVALUATE_RELEASE_GATE_TOOL.name),
    inputSchema: EvaluateReleaseGateInputSchema,
    execute: (args, extra) => {
      throwIfSignalAborted(
        extra?.signal,
        'evaluate_release_gate abortado por timeout o cancelación.'
      );
      return handleEvaluateReleaseGate(args);
    },
  },
  {
    definition: canonicalizeV2Definition(EVALUATE_AGENT_TRAJECTORY_TOOL),
    annotations: getToolAnnotations(EVALUATE_AGENT_TRAJECTORY_TOOL.name),
    inputSchema: EvaluateTrajectoryInputSchema,
    execute: async (args, extra) =>
      await handleEvaluateAgentTrajectory(args, { signal: extra?.signal }),
  },
  {
    definition: canonicalizeV2Definition(RUN_LLM_RED_TEAM_TOOL),
    annotations: getToolAnnotations(RUN_LLM_RED_TEAM_TOOL.name),
    inputSchema: RunLlmRedTeamInputSchema,
    execute: async (args, extra) => await handleRunLlmRedTeam(args, { signal: extra?.signal }),
  },
  {
    definition: canonicalizeV2Definition(AUDIT_VIBE_PROTOTYPE_TOOL),
    annotations: getToolAnnotations(AUDIT_VIBE_PROTOTYPE_TOOL.name),
    inputSchema: AuditVibeInputSchema,
    execute: (args, extra) => {
      throwIfSignalAborted(
        extra?.signal,
        'audit_vibe_prototype abortado por timeout o cancelación.'
      );
      return handleAuditVibePrototype(args);
    },
  },
  {
    definition: canonicalizeV2Definition(SYNC_ENTERPRISE_TMS_TOOL),
    annotations: getToolAnnotations(SYNC_ENTERPRISE_TMS_TOOL.name),
    inputSchema: SyncEnterpriseTmsInputSchema,
    execute: async (args, extra) =>
      await handleSyncEnterpriseTms(args, { signal: extra?.signal }),
  },
  {
    definition: canonicalizeV2Definition(SESSION_FLIGHT_RECORDER_TOOL),
    annotations: getToolAnnotations(SESSION_FLIGHT_RECORDER_TOOL.name),
    inputSchema: SessionFlightRecorderInputSchema,
    execute: async (args, extra) =>
      await handleSessionFlightRecorder(args, { signal: extra?.signal }),
  },
  {
    definition: canonicalizeV2Definition(ANALYZE_ECOSYSTEM_SPECS_TOOL),
    annotations: getToolAnnotations(ANALYZE_ECOSYSTEM_SPECS_TOOL.name),
    inputSchema: AnalyzeEcosystemSpecsInputSchema,
    execute: async (args, extra) =>
      await handleAnalyzeEcosystemSpecs(args, { signal: extra?.signal }),
  },
];

registerLiveV2CatalogProvider(() =>
  V2_TOOL_REGISTRATIONS.map((entry) => ({
    name: entry.definition.name,
    description: entry.definition.description ?? '',
    annotations: entry.annotations,
  }))
);

registerLiveV2SchemaProvider(() =>
  V2_TOOL_REGISTRATIONS.map((entry) => ({
    name: entry.definition.name,
    inputSchema: z.toJSONSchema(entry.inputSchema),
  }))
);

function isRecordObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function assertContainedInRoot(resolvedTarget: string, baseRoot: string, rawTarget: string): void {
  const rel = path.relative(baseRoot, resolvedTarget);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new WorkspacePathValidationError(
      `[SEC-PATH-01] Ruta '${rawTarget}' escapa los límites de workspaceRoot '${baseRoot}'.`
    );
  }
}

function resolveV2TargetDirPath(rawTargetDir: string, rawWorkspaceRoot: unknown): string {
  const normalizedTarget = rawTargetDir.normalize('NFKC').trim();
  const baseRoot =
    typeof rawWorkspaceRoot === 'string' && rawWorkspaceRoot.trim().length > 0
      ? resolveSafeProjectPath(rawWorkspaceRoot)
      : null;

  if (
    normalizedTarget.length === 0 ||
    normalizedTarget.includes('\0') ||
    TRAVERSAL_SEG_RE.test(normalizedTarget)
  ) {
    return resolveSafeProjectPath(rawTargetDir);
  }
  if (path.isAbsolute(normalizedTarget)) {
    const safeAbs = resolveSafeProjectPath(rawTargetDir);
    if (baseRoot) {
      assertContainedInRoot(safeAbs, baseRoot, rawTargetDir);
    }
    return safeAbs;
  }
  const effectiveBase = baseRoot ?? resolveSafeProjectPath(process.cwd());
  const safeJoined = resolveSafeProjectPath(path.resolve(effectiveBase, normalizedTarget));
  assertContainedInRoot(safeJoined, effectiveBase, rawTargetDir);
  return safeJoined;
}

function validateRelativePathsArray(rawList: unknown, rawWorkspaceRoot: unknown): void {
  if (!Array.isArray(rawList)) {
    return;
  }
  for (const item of rawList) {
    if (typeof item === 'string') {
      resolveV2TargetDirPath(item, rawWorkspaceRoot);
    }
  }
}

const V2_AUX_RELATIVE_PATH_KEYS = [
  'architecturePath',
  'junitXmlPath',
  'telemetryJsonPath',
  'defectsJsonPath',
  'testPath',
  'configPath',
  'remediationSubdir',
  'spec_path',
] as const;

/** Validates SEC-PATH-01 workspace/project/targetDir/outputDir and auxiliary relative path boundaries for V2/V3 MCP tool calls. */
export function validateV2ToolWorkspaceArgs(rawArgs: unknown): void {
  if (!isRecordObject(rawArgs)) {
    return;
  }
  if (typeof rawArgs.workspaceRoot === 'string') {
    resolveSafeProjectPath(rawArgs.workspaceRoot);
  }
  if (typeof rawArgs.project_path === 'string') {
    resolveSafeProjectPath(rawArgs.project_path);
  }
  const effectiveRoot = rawArgs.workspaceRoot ?? rawArgs.project_path;
  if (typeof rawArgs.targetDir === 'string') {
    resolveV2TargetDirPath(rawArgs.targetDir, effectiveRoot);
  }
  if (typeof rawArgs.outputDir === 'string') {
    resolveV2TargetDirPath(rawArgs.outputDir, effectiveRoot);
  }
  for (const key of V2_AUX_RELATIVE_PATH_KEYS) {
    const val = rawArgs[key];
    if (typeof val === 'string' && val.trim().length > 0) {
      resolveV2TargetDirPath(val, effectiveRoot);
    }
  }
  validateRelativePathsArray(rawArgs.projects, effectiveRoot);
}

export function registerV2Tools(server: McpServer): void {
  for (const entry of V2_TOOL_REGISTRATIONS) {
    server.registerTool(
      entry.definition.name,
      {
        description: entry.definition.description,
        inputSchema: entry.inputSchema,
        annotations: entry.annotations,
      },
      async (args, extra) => {
        validateV2ToolWorkspaceArgs(args);
        const result = await entry.execute(args, { signal: extra.signal });
        return ensureStructuredToolResult(result);
      }
    );
  }
}
