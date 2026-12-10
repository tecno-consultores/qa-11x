// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  GitHubFetcher,
  resolveSafeChildPath,
  resolveSafeHomeDir,
} from '../services/github-fetcher.js';
import { pickAt, reportDebugCatchError } from '../utils/diagnosticFormatter.js';
import {
  type CliCommandOutput,
  type CliLangFlagValue,
  type ResolvedCliLang,
  createMissingFlagErrorFormatter,
  extractValidatedLangFlag,
  formatCliJson,
  formatUnknownOptionError,
  hasHelpFlag,
  matchFlagValue,
  resolveCliProjectPath,
} from './cliArgHelpers.js';
import { renderSubcommandHelpText, resolveCliHelpLang } from './commandCatalog.js';
import {
  assertValidSkillTarget,
  InstallSkillRuntimeOptions,
  runInstallSkillCli,
} from './install-skill.js';

const PREFIX_ERROR = '❌ [upgrade]';
const UTF8_ENCODING = 'utf-8';
const FLAG_CACHE_ONLY = '--cache-only';
const FLAG_TARGET = '--target';
const FLAG_TARGET_SHORT = '-t';
const FLAG_RECONCILE = '--reconcile';
const FLAG_INCLUDE_SCRIPTS = '--include-scripts';
const FLAG_INIT_AGENTS = '--init-agents';
const FLAG_PROJECT_PATH = '--project-path';
const FLAG_PROJECT_PATH_SHORT = '-p';
const FLAG_DIR = '--dir';
const FLAG_OFFLINE = '--offline';
const FLAG_DRY_RUN = '--dry-run';
const FLAG_JSON = '--json';
const NODE_MODULES_DIR = 'node_modules';
const PKG_SCOPE = '@sinfallas';
const PKG_NAME = 'mcp-qa-11x';
const FULL_PKG_NAME = `${PKG_SCOPE}/${PKG_NAME}`;
const PACKAGE_JSON_FILE = 'package.json';
const DEFAULT_TARGET = 'all';
const RELOAD_NOTICE_ES =
  'Reinicia o recarga el servidor MCP en tu IDE (los procesos stdio activos mantienen en memoria la versión anterior hasta recargar).';
const RELOAD_NOTICE_EN =
  'Restart or reload the MCP server in your IDE (active stdio processes keep the previous version in memory until reloaded).';
const UPGRADE_KNOWN_FLAGS: readonly string[] = [
  FLAG_CACHE_ONLY,
  FLAG_TARGET,
  FLAG_TARGET_SHORT,
  FLAG_RECONCILE,
  FLAG_INCLUDE_SCRIPTS,
  FLAG_INIT_AGENTS,
  FLAG_PROJECT_PATH,
  FLAG_PROJECT_PATH_SHORT,
  FLAG_DIR,
  FLAG_OFFLINE,
  FLAG_DRY_RUN,
  FLAG_JSON,
  '--lang',
  '-l',
  '--help',
  '-h',
];

export const UPGRADE_HELP_TEXT = renderSubcommandHelpText('upgrade', 'en');

export interface UpgradeCliDeps {
  readonly homeDir?: string;
  readonly cwd?: string;
  readonly fetcher?: GitHubFetcher;
  readonly installSkillRunner?: (
    args: string[],
    fetcher?: GitHubFetcher,
    runtimeOptions?: InstallSkillRuntimeOptions
  ) => Promise<void>;
}

export interface UpgradeReport {
  readonly home_dir: string;
  readonly target: string;
  readonly cache_only: boolean;
  readonly offline: boolean;
  readonly dry_run: boolean;
  readonly reconcile: boolean;
  readonly include_scripts: boolean;
  readonly init_agents: boolean;
  readonly project_path?: string;
  readonly targeted_paths: readonly string[];
  readonly removed_paths: readonly string[];
  readonly skills_synced: boolean;
  readonly reload_notice: string;
}

interface ParsedUpgradeArgs {
  cacheOnly: boolean;
  target: string;
  reconcile: boolean;
  includeScripts: boolean;
  initAgents: boolean;
  projectPath?: string;
  offline: boolean;
  dryRun: boolean;
  json: boolean;
  lang: ResolvedCliLang;
  explicitLang?: CliLangFlagValue;
}

const UPGRADE_TARGET_FLAGS = new Set([FLAG_TARGET, FLAG_TARGET_SHORT]);
const UPGRADE_PROJECT_FLAGS = new Set([FLAG_PROJECT_PATH, FLAG_PROJECT_PATH_SHORT, FLAG_DIR]);
const UPGRADE_BOOL_FLAGS: Readonly<Record<string, (state: ParsedUpgradeArgs) => void>> = {
  [FLAG_CACHE_ONLY]: (state) => {
    state.cacheOnly = true;
  },
  [FLAG_RECONCILE]: (state) => {
    state.reconcile = true;
  },
  [FLAG_INCLUDE_SCRIPTS]: (state) => {
    state.includeScripts = true;
  },
  [FLAG_INIT_AGENTS]: (state) => {
    state.initAgents = true;
  },
  [FLAG_OFFLINE]: (state) => {
    state.offline = true;
  },
  [FLAG_DRY_RUN]: (state) => {
    state.dryRun = true;
  },
  [FLAG_JSON]: (state) => {
    state.json = true;
  },
};

function applyUpgradeToken(
  args: readonly string[],
  index: number,
  state: ParsedUpgradeArgs
): number {
  const arg = pickAt(args, index);
  const boolAction = Object.hasOwn(UPGRADE_BOOL_FLAGS, arg) ? UPGRADE_BOOL_FLAGS[arg] : undefined;
  if (boolAction) {
    boolAction(state);
    return 0;
  }
  const missingFlagFmt = createMissingFlagErrorFormatter(state.lang);
  const targetMatch = matchFlagValue(args, index, UPGRADE_TARGET_FLAGS, missingFlagFmt);
  if (targetMatch) {
    state.target = targetMatch.value;
    return targetMatch.consumed;
  }
  const projectMatch = matchFlagValue(args, index, UPGRADE_PROJECT_FLAGS, missingFlagFmt);
  if (projectMatch) {
    state.projectPath = projectMatch.value;
    return projectMatch.consumed;
  }
  throw new Error(formatUnknownOptionError('upgrade', arg, UPGRADE_KNOWN_FLAGS, state.lang));
}

function parseUpgradeArgs(args: readonly string[]): ParsedUpgradeArgs {
  const { cleanArgs, explicitLang, resolvedLang } = extractValidatedLangFlag(args, {
    defaultLang: 'es',
  });
  const state: ParsedUpgradeArgs = {
    cacheOnly: false,
    target: DEFAULT_TARGET,
    reconcile: false,
    includeScripts: false,
    initAgents: false,
    offline: false,
    dryRun: false,
    json: false,
    lang: resolvedLang,
    explicitLang,
  };
  for (let i = 0; i < cleanArgs.length; i++) {
    i += applyUpgradeToken(cleanArgs, i, state);
  }
  return state;
}

function isExclusiveQa11xNpxHash(hashDirPath: string): boolean {
  const pkgJsonPath = resolveSafeChildPath(hashDirPath, PACKAGE_JSON_FILE);
  if (!fs.existsSync(pkgJsonPath)) {
    return false;
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(pkgJsonPath, UTF8_ENCODING)) as {
      dependencies?: unknown;
      devDependencies?: unknown;
      optionalDependencies?: unknown;
    };
    const deps = parsed.dependencies;
    if (typeof deps !== 'object' || deps === null || Array.isArray(deps)) {
      return false;
    }
    const hasPkg = Object.prototype.hasOwnProperty.call(deps, FULL_PKG_NAME);
    const otherDeps = Object.keys(deps).filter((dep) => dep !== FULL_PKG_NAME);
    const hasExtraSections =
      (typeof parsed.devDependencies === 'object' &&
        parsed.devDependencies !== null &&
        Object.keys(parsed.devDependencies).length > 0) ||
      (typeof parsed.optionalDependencies === 'object' &&
        parsed.optionalDependencies !== null &&
        Object.keys(parsed.optionalDependencies).length > 0);
    return hasPkg && otherDeps.length === 0 && !hasExtraSections;
  } catch (err: unknown) {
    reportDebugCatchError('upgrade.isExclusiveQa11xNpxHash', err);
    return false;
  }
}

function collectHashDirRemovalTargets(npxRoot: string, hashDirName: string): string[] {
  const hashDirPath = resolveSafeChildPath(npxRoot, hashDirName);
  const pkgNodeModulesDir = resolveSafeChildPath(
    hashDirPath,
    path.join(NODE_MODULES_DIR, PKG_SCOPE, PKG_NAME)
  );
  if (!fs.existsSync(pkgNodeModulesDir)) {
    return [];
  }
  if (isExclusiveQa11xNpxHash(hashDirPath)) {
    return [hashDirPath];
  }
  const targets = [pkgNodeModulesDir];
  const binPath = resolveSafeChildPath(hashDirPath, path.join(NODE_MODULES_DIR, '.bin', PKG_NAME));
  if (fs.existsSync(binPath)) {
    targets.push(binPath);
  }
  return targets;
}

function collectRemovalTargets(homeDir: string, preserveBlueprintsCache = false): string[] {
  const targets: string[] = [];
  const npxRoot = resolveSafeChildPath(homeDir, path.join('.npm', '_npx'));
  if (fs.existsSync(npxRoot)) {
    for (const dirent of fs.readdirSync(npxRoot, { withFileTypes: true })) {
      if (dirent.isDirectory()) {
        targets.push(...collectHashDirRemovalTargets(npxRoot, dirent.name));
      }
    }
  }
  if (!preserveBlueprintsCache) {
    const blueprintsCacheDir = resolveSafeChildPath(
      homeDir,
      path.join('.cache', 'qa-11x-blueprints')
    );
    if (fs.existsSync(blueprintsCacheDir)) {
      targets.push(blueprintsCacheDir);
    }
  }
  return targets;
}

function resolveUpgradeItemLabel(dryRun: boolean, isEn: boolean): string {
  if (dryRun) {
    return isEn ? 'target' : 'objetivo';
  }
  return isEn ? 'removed' : 'eliminado';
}

function formatUpgradeText(report: UpgradeReport, lang: ResolvedCliLang): string {
  const isEn = lang === 'en';
  let modeLabel: string;
  if (report.dry_run) {
    modeLabel = 'DRY-RUN';
  } else {
    modeLabel = isEn ? 'APPLIED' : 'APLICADO';
  }
  const summaryLine = isEn
    ? `🔄 [QA-11X Upgrade | ${modeLabel}] targets=${report.targeted_paths.length} | removed=${report.removed_paths.length} | skills_synced=${report.skills_synced}`
    : `🔄 [QA-11X Upgrade | ${modeLabel}] objetivos=${report.targeted_paths.length} | eliminados=${report.removed_paths.length} | skills_synced=${report.skills_synced}`;
  const itemLabel = resolveUpgradeItemLabel(report.dry_run, isEn);
  const lines: string[] = [summaryLine];
  for (const targetPath of report.targeted_paths) {
    lines.push(`  - ${itemLabel}: ${targetPath}`);
  }
  lines.push(`  ⚠️ ${report.reload_notice}`);
  return lines.join('\n');
}

async function runInstallSkillsForUpgrade(
  runner: (
    args: string[],
    fetcher?: GitHubFetcher,
    runtimeOptions?: InstallSkillRuntimeOptions
  ) => Promise<void>,
  parsed: ParsedUpgradeArgs,
  deps: UpgradeCliDeps
): Promise<void> {
  const skillArgs = [
    FLAG_TARGET,
    parsed.target,
    ...(parsed.reconcile ? [FLAG_RECONCILE] : []),
    ...(parsed.includeScripts ? [FLAG_INCLUDE_SCRIPTS] : []),
    ...(parsed.initAgents ? [FLAG_INIT_AGENTS] : []),
    ...(parsed.projectPath ? [FLAG_PROJECT_PATH, parsed.projectPath] : []),
    ...(parsed.explicitLang ? ['--lang', parsed.explicitLang] : []),
  ];
  const runtimeOptions: InstallSkillRuntimeOptions = {
    homeDir: deps.homeDir,
    cwd: deps.cwd,
    log: parsed.json ? () => undefined : console.log,
  };
  await runner(skillArgs, deps.fetcher, runtimeOptions);
}

function pruneUpgradeTargetPaths(targetedPaths: readonly string[], dryRun: boolean): string[] {
  if (dryRun) {
    return [];
  }
  const removedPaths: string[] = [];
  for (const targetPath of targetedPaths) {
    fs.rmSync(targetPath, { recursive: true, force: true });
    removedPaths.push(targetPath);
  }
  return removedPaths;
}

async function syncUpgradeSkillsIfEnabled(
  shouldSyncSkills: boolean,
  parsed: ParsedUpgradeArgs,
  deps: UpgradeCliDeps
): Promise<void> {
  if (!shouldSyncSkills) {
    return;
  }
  const runner = deps.installSkillRunner ?? runInstallSkillCli;
  await runInstallSkillsForUpgrade(runner, parsed, deps);
}

async function executeUpgradeWorkflow(
  args: readonly string[],
  deps: UpgradeCliDeps
): Promise<CliCommandOutput> {
  const parsed = parseUpgradeArgs(args);
  assertValidSkillTarget(parsed.target, parsed.lang);
  const resolvedProjectPath =
    parsed.projectPath !== undefined
      ? resolveCliProjectPath(parsed.projectPath, deps.cwd ?? process.cwd())
      : undefined;
  const validatedParsed: ParsedUpgradeArgs =
    resolvedProjectPath !== undefined ? { ...parsed, projectPath: resolvedProjectPath } : parsed;
  const homeDir = resolveSafeHomeDir(deps.homeDir);
  const targetedPaths = collectRemovalTargets(homeDir, validatedParsed.offline);
  const removedPaths = pruneUpgradeTargetPaths(targetedPaths, validatedParsed.dryRun);
  const shouldSyncSkills =
    !validatedParsed.cacheOnly && !validatedParsed.offline && !validatedParsed.dryRun;
  await syncUpgradeSkillsIfEnabled(shouldSyncSkills, validatedParsed, deps);

  const report: UpgradeReport = {
    home_dir: homeDir,
    target: validatedParsed.target,
    cache_only: validatedParsed.cacheOnly,
    offline: validatedParsed.offline,
    dry_run: validatedParsed.dryRun,
    reconcile: validatedParsed.reconcile,
    include_scripts: validatedParsed.includeScripts,
    init_agents: validatedParsed.initAgents,
    ...(validatedParsed.projectPath ? { project_path: validatedParsed.projectPath } : {}),
    targeted_paths: targetedPaths,
    removed_paths: removedPaths,
    skills_synced: shouldSyncSkills,
    reload_notice: validatedParsed.lang === 'en' ? RELOAD_NOTICE_EN : RELOAD_NOTICE_ES,
  };

  return {
    exitCode: 0,
    output: validatedParsed.json
      ? formatCliJson(report)
      : formatUpgradeText(report, validatedParsed.lang),
  };
}

export async function runUpgradeCli(
  args: readonly string[],
  deps: UpgradeCliDeps = {}
): Promise<CliCommandOutput> {
  if (hasHelpFlag(args)) {
    return {
      exitCode: 0,
      output: renderSubcommandHelpText('upgrade', resolveCliHelpLang(args)),
    };
  }
  try {
    return await executeUpgradeWorkflow(args, deps);
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return { exitCode: 1, output: `${PREFIX_ERROR} ${message}`, isError: true };
  }
}
