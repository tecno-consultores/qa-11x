// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import type { AgentsTargetSpec } from '../../types.js';
import type { ResolvedCliLang } from '../cliArgHelpers.js';

export type UninstallScope = 'project' | 'global' | 'all';

export type UninstallCategory =
  | 'project-connector'
  | 'project-bridge'
  | 'global-connector'
  | 'global-skill'
  | 'global-version-stamp'
  | 'mcp-client-config';

export type UninstallItemStatus =
  | 'cleaned'
  | 'deleted'
  | 'not_found'
  | 'unchanged'
  | 'skipped_malformed_json'
  | 'manual_required';

export interface UninstallItemOutcome {
  readonly category: UninstallCategory;
  readonly target: string;
  readonly status: UninstallItemStatus;
  readonly backupPath?: string;
  readonly detail?: string;
}

export interface UninstallResult {
  readonly scope: UninstallScope;
  readonly dry_run: boolean;
  readonly project_path?: string;
  readonly home_dir?: string;
  readonly removed_count: number;
  readonly items: readonly UninstallItemOutcome[];
  readonly warnings: readonly string[];
  readonly manual_commands: readonly string[];
}

export interface UninstallCliDeps {
  readonly cwd?: string;
  readonly homeDir?: string;
  readonly platform?: NodeJS.Platform;
}

export interface ParsedUninstallArgs {
  readonly scope: UninstallScope;
  readonly rawProjectPath: string | undefined;
  readonly agents: AgentsTargetSpec;
  readonly clients: string;
  readonly dryRun: boolean;
  readonly noBackup: boolean;
  readonly json: boolean;
  readonly lang: ResolvedCliLang;
}
