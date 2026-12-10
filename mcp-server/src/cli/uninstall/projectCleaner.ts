// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertNotSymlinkPath } from '../../security/pathRealResolver.js';
import {
  AIDER_BRIDGE_END,
  AIDER_BRIDGE_START,
  BRIDGE_END_MARKER,
  BRIDGE_START_MARKER,
  CONNECTOR_END_MARKER,
  CONNECTOR_START_MARKER,
  removeDelimitedSection,
} from '../../services/agents-connector.js';
import {
  CURSOR_MDC_HEADER,
  SUPPORTED_AGENT_IDS,
  SUPPORTED_AI_AGENTS,
  detectProjectAgents,
  isDedicatedQa11xBridgeFile,
  resolveSafeBridgePath,
} from '../../tools/initOrAppendAgentsMd.js';
import type { AgentsTargetSpec } from '../../types.js';
import type { UninstallCategory, UninstallItemOutcome } from './types.js';

const UTF8 = 'utf-8';
const AGENTS_MD_REL = 'AGENTS.md';

interface ProjectMarkerSpec {
  readonly relPath: string;
  readonly category: UninstallCategory;
  readonly startMarker: string;
  readonly endMarker: string;
}

function selectTargetAgents(
  projectRoot: string,
  agentsSpec: AgentsTargetSpec
): readonly string[] {
  if (agentsSpec === 'all') {
    return SUPPORTED_AGENT_IDS;
  }
  if (agentsSpec === 'auto') {
    return detectProjectAgents(projectRoot);
  }
  return agentsSpec;
}

function collectProjectTargets(
  projectRoot: string,
  agentsSpec: AgentsTargetSpec
): ProjectMarkerSpec[] {
  const seen = new Set<string>([AGENTS_MD_REL]);
  const targets: ProjectMarkerSpec[] = [
    {
      relPath: AGENTS_MD_REL,
      category: 'project-connector',
      startMarker: CONNECTOR_START_MARKER,
      endMarker: CONNECTOR_END_MARKER,
    },
  ];
  for (const agentId of selectTargetAgents(projectRoot, agentsSpec)) {
    const desc = SUPPORTED_AI_AGENTS[agentId as keyof typeof SUPPORTED_AI_AGENTS];
    if (!desc || seen.has(desc.bridgeFile)) {
      continue;
    }
    seen.add(desc.bridgeFile);
    const isAider = desc.format === 'aider-yaml';
    targets.push({
      relPath: desc.bridgeFile,
      category: 'project-bridge',
      startMarker: isAider ? AIDER_BRIDGE_START : BRIDGE_START_MARKER,
      endMarker: isAider ? AIDER_BRIDGE_END : BRIDGE_END_MARKER,
    });
  }
  return targets;
}

function isEffectivelyEmptyBridge(relPath: string, content: string, remainingEmpty: boolean): boolean {
  if (remainingEmpty) {
    return true;
  }
  if (relPath !== '.cursor/rules/qa-11x.mdc') {
    return false;
  }
  return content.trim() === CURSOR_MDC_HEADER.trim();
}

function cleanSingleProjectTarget(
  projectRoot: string,
  spec: ProjectMarkerSpec,
  dryRun: boolean
): UninstallItemOutcome {
  const absPath =
    spec.relPath === AGENTS_MD_REL
      ? path.join(projectRoot, AGENTS_MD_REL)
      : resolveSafeBridgePath(projectRoot, spec.relPath);
  assertNotSymlinkPath(absPath);
  if (!fs.existsSync(absPath)) {
    return { category: spec.category, target: absPath, status: 'not_found' };
  }
  const existing = fs.readFileSync(absPath, UTF8);
  let res = removeDelimitedSection(existing, {
    startMarker: spec.startMarker,
    endMarker: spec.endMarker,
  });
  if (!res.removed && spec.category === 'project-bridge') {
    res = removeDelimitedSection(existing, {
      startMarker: CONNECTOR_START_MARKER,
      endMarker: CONNECTOR_END_MARKER,
    });
  }
  if (!res.removed) {
    return { category: spec.category, target: absPath, status: 'unchanged' };
  }
  const shouldDelete =
    isDedicatedQa11xBridgeFile(spec.relPath) &&
    isEffectivelyEmptyBridge(spec.relPath, res.content, res.remainingEmpty);
  if (shouldDelete) {
    if (!dryRun) {
      fs.rmSync(absPath, { force: true });
    }
    return { category: spec.category, target: absPath, status: 'deleted' };
  }
  if (!dryRun) {
    fs.writeFileSync(absPath, res.content, UTF8);
  }
  return { category: spec.category, target: absPath, status: 'cleaned' };
}

/** Surgically removes QA-11X connector and bridge blocks inside a project root. */
export function cleanProjectGovernanceBlocks(
  projectRoot: string,
  agentsSpec: AgentsTargetSpec,
  dryRun: boolean
): UninstallItemOutcome[] {
  const targets = collectProjectTargets(projectRoot, agentsSpec);
  return targets.map((spec) => cleanSingleProjectTarget(projectRoot, spec, dryRun));
}
