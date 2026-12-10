// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { readQa11xConfig, TIER_ENTERPRISE } from '../services/qa11xConfig.js';
import { AI_EVALS_WORKSPACE_MARKERS, hasAiPythonToken } from '../utils/aiFrameworkTokens.js';
import { reportDebugCatchError } from '../utils/diagnosticFormatter.js';
import { CANONICAL_IGNORED_DIRS } from '../utils/ignoredDirs.js';

export type ToolsetMode = 'core' | 'auto' | 'full';

export const CORE_TOOLSET_NAMES: ReadonlySet<string> = new Set([
  'inspect_project_config',
  'fetch_blueprint_bundle',
  'audit_test_pyramid_gaps',
  'inspect_ast_blast_radius',
  'bootstrap_or_merge_11x',
  'audit_security_stig_owasp',
  'run_ephemeral_qa',
  'certify_11x_gate',
  'clean_workspace_11x',
  'init_or_append_agents_md',
  'reconcile_agents_governance',
  'propose_skill_evolution_pr',
  'session_flight_recorder',
]);

const VALID_TOOLSET_MODES = new Set<string>(['core', 'auto', 'full']);

/** Validates and normalizes --toolset / QA_11X_TOOLSET mode (defaults to 'full'). */
export function parseToolsetMode(raw?: string): ToolsetMode {
  const effectiveRaw = raw ?? process.env.QA_11X_TOOLSET ?? 'full';
  const normalized = effectiveRaw.trim().toLowerCase();
  if (!normalized) {
    return 'full';
  }
  if (!VALID_TOOLSET_MODES.has(normalized)) {
    throw new Error(
      `Modo --toolset inválido: '${effectiveRaw}'. Valores permitidos: core | auto | full.`
    );
  }
  return normalized as ToolsetMode;
}

function safeReadPkgText(projectDir: string): string {
  try {
    const pkgPath = path.join(projectDir, 'package.json');
    return fs.existsSync(pkgPath) ? fs.readFileSync(pkgPath, 'utf8') : '';
  } catch (err: unknown) {
    reportDebugCatchError('toolsetFilter.safeReadPkgText', err);
    return '';
  }
}

function safeReadWorkspaceText(projectDir: string, filename: string): string {
  try {
    const filePath = path.join(projectDir, filename);
    return fs.existsSync(filePath) ? fs.readFileSync(filePath, 'utf8') : '';
  } catch (err: unknown) {
    reportDebugCatchError(`toolsetFilter.safeReadWorkspaceText(${filename})`, err);
    return '';
  }
}

function safeReadPythonDepsText(projectDir: string): string {
  const pyproject = safeReadWorkspaceText(projectDir, 'pyproject.toml');
  const requirements = safeReadWorkspaceText(projectDir, 'requirements.txt');
  return `${pyproject}\n${requirements}`;
}

function hasAnyWorkspacePath(projectDir: string, relPaths: readonly string[]): boolean {
  return relPaths.some((relPath) => fs.existsSync(path.join(projectDir, relPath)));
}

const SUBPROJECT_MARKERS = [
  'package.json',
  'pyproject.toml',
  'composer.json',
  'requirements.txt',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'go.mod',
  'pubspec.yaml',
  'Cargo.toml',
] as const;

function isNavigableSubdir(entry: fs.Dirent): boolean {
  return (
    entry.isDirectory() &&
    !entry.isSymbolicLink() &&
    !entry.name.startsWith('.') &&
    !CANONICAL_IGNORED_DIRS.has(entry.name)
  );
}

function hasDotnetManifest(dirPath: string): boolean {
  return fs.readdirSync(dirPath, { withFileTypes: true }).some(
    (entry) =>
      entry.isFile() &&
      (entry.name.toLowerCase().endsWith('.csproj') || entry.name.toLowerCase().endsWith('.sln'))
  );
}

function hasSubprojectMarker(dirPath: string): boolean {
  return (
    SUBPROJECT_MARKERS.some((marker) => fs.existsSync(path.join(dirPath, marker))) ||
    hasDotnetManifest(dirPath)
  );
}

function countSubprojectsInDir(dirPath: string, depth: number): number {
  let count = 0;
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    if (!isNavigableSubdir(entry)) continue;
    const child = path.join(dirPath, entry.name);
    if (hasSubprojectMarker(child)) {
      count += 1;
    } else if (depth < 1) {
      count += countSubprojectsInDir(child, depth + 1);
    }
    if (count >= 2) return count;
  }
  return count;
}

function hasMultipleSubprojects(projectDir: string): boolean {
  try {
    return countSubprojectsInDir(projectDir, 0) >= 2;
  } catch (err: unknown) {
    reportDebugCatchError('toolsetFilter.hasMultipleSubprojects', err);
    return false;
  }
}

function hasRealVibeScaffoldDir(projectDir: string, dirName: string, connectorFile: string): boolean {
  const dirPath = path.join(projectDir, dirName);
  try {
    if (!fs.existsSync(dirPath)) return false;
    if (!fs.statSync(dirPath).isDirectory()) return true;
    const entries = fs.readdirSync(dirPath);
    return entries.length === 0 || entries.some((entry) => entry !== connectorFile);
  } catch (err: unknown) {
    reportDebugCatchError(`toolsetFilter.hasRealVibeScaffoldDir(${dirPath})`, err);
    return false;
  }
}

function detectAutoExtensionTools(projectDir: string): string[] {
  const extra: string[] = [];
  const pkgText = safeReadPkgText(projectDir);
  const pyText = safeReadPythonDepsText(projectDir);
  const loadedCfg = readQa11xConfig(projectDir);

  if (
    hasRealVibeScaffoldDir(projectDir, '.bolt', 'prompt') ||
    hasRealVibeScaffoldDir(projectDir, '.lovable', 'rules.md') ||
    hasRealVibeScaffoldDir(projectDir, '.v0', 'rules.md') ||
    hasAnyWorkspacePath(projectDir, ['.replit', 'replit.nix']) ||
    pkgText.includes('lovable-tagger')
  ) {
    extra.push('audit_vibe_prototype');
  }
  if (
    fs.existsSync(path.join(projectDir, 'architecture')) ||
    loadedCfg.effectiveTier === TIER_ENTERPRISE
  ) {
    extra.push('validate_calm_architecture');
  }
  if (
    hasAnyWorkspacePath(projectDir, AI_EVALS_WORKSPACE_MARKERS) ||
    pkgText.includes('promptfoo') ||
    hasAiPythonToken(pyText)
  ) {
    extra.push('evaluate_agent_trajectory', 'run_llm_red_team');
  }
  if (loadedCfg.exists) {
    extra.push('evaluate_release_gate', 'sync_enterprise_tms');
  }
  if (hasMultipleSubprojects(projectDir)) {
    extra.push('analyze_ecosystem_specs');
  }
  return extra;
}

/**
 * Computes the allowed MCP tool names for the given toolset mode.
 * Returns null when mode === 'full' so all 20 tools are registered unchanged.
 */
export function resolveAllowedToolNames(
  mode: ToolsetMode = 'full',
  projectPath: string = process.cwd()
): ReadonlySet<string> | null {
  if (mode === 'full') {
    return null;
  }
  const allowed = new Set<string>(CORE_TOOLSET_NAMES);
  if (mode === 'auto') {
    for (const toolName of detectAutoExtensionTools(projectPath)) {
      allowed.add(toolName);
    }
  }
  return allowed;
}
