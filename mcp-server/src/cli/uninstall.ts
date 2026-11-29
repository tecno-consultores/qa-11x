// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { resolveSafeHomeDir } from '../services/github-fetcher.js';
import {
  type CliCommandOutput,
  type ResolvedCliLang,
  formatCliJson,
  hasHelpFlag,
  resolveCliProjectPath,
} from './cliArgHelpers.js';
import { renderSubcommandHelpText, resolveCliHelpLang } from './commandCatalog.js';
import { cleanGlobalSkillsAndConnectors } from './uninstall/globalSkillsCleaner.js';
import { cleanGlobalMcpClients } from './uninstall/mcpClientsCleaner.js';
import { parseUninstallArgs } from './uninstall/parseArgs.js';
import { cleanProjectGovernanceBlocks } from './uninstall/projectCleaner.js';
import type {
  ParsedUninstallArgs,
  UninstallCliDeps,
  UninstallItemOutcome,
  UninstallResult,
} from './uninstall/types.js';

const SUBCMD_UNINSTALL = 'uninstall' as const;
const ERROR_PREFIX = `❌ [${SUBCMD_UNINSTALL}]`;

export const UNINSTALL_HELP_TEXT = renderSubcommandHelpText(SUBCMD_UNINSTALL, 'en');

function countRemovedItems(items: readonly UninstallItemOutcome[]): number {
  return items.filter((item) => item.status === 'cleaned' || item.status === 'deleted').length;
}

function formatUninstallText(result: UninstallResult, lang: ResolvedCliLang): string {
  const modeTag = result.dry_run ? ' [dry-run]' : '';
  const header =
    lang === 'en'
      ? `✔ [${SUBCMD_UNINSTALL}]${modeTag} scope=${result.scope} | removed=${result.removed_count}`
      : `✔ [${SUBCMD_UNINSTALL}]${modeTag} scope=${result.scope} | removidos=${result.removed_count}`;
  const lines: string[] = [header];
  for (const item of result.items) {
    if (item.status === 'cleaned' || item.status === 'deleted') {
      const backupSuffix = item.backupPath ? ` (backup=${item.backupPath})` : '';
      lines.push(`  - [${item.status}] ${item.category}: ${item.target}${backupSuffix}`);
    }
  }
  for (const warn of result.warnings) {
    lines.push(`  ⚠️ ${warn}`);
  }
  for (const cmd of result.manual_commands) {
    lines.push(`  ℹ️ ${cmd}`);
  }
  return lines.join('\n');
}

function executeUninstallPlan(
  parsed: ParsedUninstallArgs,
  deps: UninstallCliDeps
): UninstallResult {
  const cwd = deps.cwd ?? process.cwd();
  const includeProject = parsed.scope === 'project' || parsed.scope === 'all';
  const includeGlobal = parsed.scope === 'global' || parsed.scope === 'all';
  const items: UninstallItemOutcome[] = [];
  const warnings: string[] = [];
  const manualCommands: string[] = [];

  let projectPath: string | undefined;
  if (includeProject) {
    projectPath = resolveCliProjectPath(parsed.rawProjectPath, cwd);
    items.push(...cleanProjectGovernanceBlocks(projectPath, parsed.agents, parsed.dryRun));
  }

  let homeDir: string | undefined;
  if (includeGlobal) {
    homeDir = resolveSafeHomeDir(deps.homeDir);
    items.push(...cleanGlobalSkillsAndConnectors(homeDir, parsed.dryRun));
    const mcpAgg = cleanGlobalMcpClients(parsed.clients, {
      homeDir,
      platform: deps.platform ?? process.platform,
      dryRun: parsed.dryRun,
      noBackup: parsed.noBackup,
      lang: parsed.lang,
    });
    items.push(...mcpAgg.items);
    warnings.push(...mcpAgg.warnings);
    manualCommands.push(...mcpAgg.manualCommands);
  }

  return {
    scope: parsed.scope,
    dry_run: parsed.dryRun,
    ...(projectPath ? { project_path: projectPath } : {}),
    ...(homeDir ? { home_dir: homeDir } : {}),
    removed_count: countRemovedItems(items),
    items,
    warnings,
    manual_commands: manualCommands,
  };
}

/** Executes the surgical `uninstall` CLI subcommand cleanly and idempotently. */
export function runUninstallCli(
  args: readonly string[],
  deps: UninstallCliDeps = {}
): CliCommandOutput {
  if (hasHelpFlag(args)) {
    return {
      exitCode: 0,
      output: renderSubcommandHelpText(SUBCMD_UNINSTALL, resolveCliHelpLang(args)),
    };
  }
  try {
    const parsed = parseUninstallArgs(args);
    const result = executeUninstallPlan(parsed, deps);
    return {
      exitCode: 0,
      output: parsed.json ? formatCliJson(result) : formatUninstallText(result, parsed.lang),
    };
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    return {
      exitCode: 1,
      output: `${ERROR_PREFIX} ${detail}`,
      isError: true,
    };
  }
}
