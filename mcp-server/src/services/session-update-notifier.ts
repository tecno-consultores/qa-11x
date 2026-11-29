// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { resolveSafeProjectPath } from '../security/workspacePathValidator.js';
import { reportDebugCatchError } from '../utils/diagnosticFormatter.js';
import type { UpdateAvailabilityInfo } from '../types.js';
import { GitHubFetcher, MCP_SERVER_VERSION, resolveSafeHomeDir } from './github-fetcher.js';
import {
  buildAgentUpdateNotice,
  evaluateGlobalSkillsState,
  evaluateProjectScriptsState,
  formatSessionUpdateBanner,
  isQaOfflineEnv,
  isStrictlyNewer,
  pickHigherSemver,
  readCachedLatestVersion,
  resolveEffectiveVersionTtlMs,
  resolveLatestPublishedVersion,
  resolveRecommendedUpdateCommand,
  type ProjectScriptsState,
} from './version-manager.js';

const CONTENT_TYPE_TEXT = 'text' as const;
const EMBEDDED_UPDATE_TOOLS = new Set(['inspect_project_config', 'certify_11x_gate']);
const EMPTY_PROJECT_STATE: ProjectScriptsState = {
  version: null,
  outdated: false,
  hasLocalScripts: false,
  hasLegacyLocalSkills: false,
};

export interface SessionUpdateNotifierOptions {
  readonly fetcher?: GitHubFetcher;
  readonly homeDir?: string;
  readonly runningMcpVersion?: string;
  readonly ttlMs?: number;
  readonly nowFn?: () => number;
  readonly fetchFn?: typeof fetch;
  readonly npmTimeoutMs?: number;
  readonly enabled?: boolean;
  readonly lang?: 'en' | 'es';
  readonly env?: NodeJS.ProcessEnv;
}

function isNoticeDisabledByEnv(env: NodeJS.ProcessEnv): boolean {
  const raw = env.QA_DISABLE_UPDATE_NOTICE?.trim().toLowerCase();
  return raw === '1' || raw === 'true';
}

function isTestRuntimeEnv(env: NodeJS.ProcessEnv): boolean {
  return env.VITEST === 'true' || env.NODE_ENV === 'test';
}

function parseLocaleLang(raw: string | undefined): 'en' | 'es' | undefined {
  if (!raw) {
    return undefined;
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized === 'es' || normalized.startsWith('es_') || normalized.startsWith('es-')) {
    return 'es';
  }
  if (normalized === 'en' || normalized.startsWith('en_') || normalized.startsWith('en-')) {
    return 'en';
  }
  return undefined;
}

function resolveNotifierLang(
  explicitLang: 'en' | 'es' | undefined,
  env: NodeJS.ProcessEnv
): 'en' | 'es' {
  if (explicitLang) {
    return explicitLang;
  }
  return (
    parseLocaleLang(env.QA_OUTPUT_LANG) ??
    parseLocaleLang(env.LC_ALL) ??
    parseLocaleLang(env.LANG) ??
    'en'
  );
}

function extractSafeProjectPath(rawArgs: unknown): string | undefined {
  if (typeof rawArgs !== 'object' || rawArgs === null) {
    return undefined;
  }
  const record = rawArgs as Record<string, unknown>;
  let candidate: string | undefined;
  if (typeof record.project_path === 'string') {
    candidate = record.project_path;
  } else if (typeof record.workspaceRoot === 'string') {
    candidate = record.workspaceRoot;
  }
  if (!candidate || candidate.trim().length === 0) {
    return undefined;
  }
  try {
    return resolveSafeProjectPath(candidate);
  } catch (err: unknown) {
    reportDebugCatchError('sessionUpdateNotifier.extractSafeProjectPath', err);
    return undefined;
  }
}

function extractEmbeddedUpdateInfo(result: CallToolResult): UpdateAvailabilityInfo | null {
  const structured = result.structuredContent;
  if (!structured || typeof structured !== 'object') {
    return null;
  }
  const rawUpdate = structured.update_available;
  if (typeof rawUpdate !== 'object' || rawUpdate === null) {
    return null;
  }
  const info = rawUpdate as Partial<UpdateAvailabilityInfo>;
  if (typeof info.update_needed !== 'boolean' || typeof info.latest_version !== 'string') {
    return null;
  }
  return info as UpdateAvailabilityInfo;
}

function appendBannerBlock(result: CallToolResult, banner: string): CallToolResult {
  const existingContent = Array.isArray(result.content) ? result.content : [];
  return {
    ...result,
    content: [...existingContent, { type: CONTENT_TYPE_TEXT, text: banner }],
  };
}

export class SessionUpdateNotifier {
  private readonly fetcher: GitHubFetcher;
  private readonly homeDir: string;
  private readonly runningMcpVersion: string;
  private readonly explicitTtlMs?: number;
  private readonly nowFn: () => number;
  private readonly fetchFn?: typeof fetch;
  private readonly npmTimeoutMs?: number;
  private readonly enabled: boolean;
  private readonly explicitLang?: 'en' | 'es';
  private readonly resolvedLang: 'en' | 'es';
  private readonly env: NodeJS.ProcessEnv;

  private latestVersion: string | null = null;
  private lastRefreshAtMs = 0;
  private refreshInFlight: Promise<void> | null = null;
  private notifiedMcpVersion: string | null = null;
  private notifiedGlobalVersion: string | null = null;
  private readonly notifiedProjects = new Map<string, string>();

  constructor(options: SessionUpdateNotifierOptions = {}) {
    this.env = options.env ?? process.env;
    this.fetcher = options.fetcher ?? new GitHubFetcher();
    this.homeDir = resolveSafeHomeDir(options.homeDir);
    this.runningMcpVersion = (options.runningMcpVersion ?? MCP_SERVER_VERSION)
      .trim()
      .replace(/^v/, '');
    this.explicitTtlMs = options.ttlMs;
    this.nowFn = options.nowFn ?? (() => Date.now());
    this.fetchFn = options.fetchFn;
    this.npmTimeoutMs = options.npmTimeoutMs;
    this.explicitLang = options.lang;
    this.resolvedLang = resolveNotifierLang(options.lang, this.env);
    this.enabled = options.enabled ?? !isTestRuntimeEnv(this.env);
  }

  public isActive(): boolean {
    return this.enabled && !isNoticeDisabledByEnv(this.env);
  }

  public warmUp(): Promise<void> {
    if (!this.isActive()) {
      return Promise.resolve();
    }
    this.syncFromLocalCache();
    if (isQaOfflineEnv(this.env)) {
      this.lastRefreshAtMs = this.nowFn();
      return Promise.resolve();
    }
    return this.triggerRefresh(true);
  }

  public decorateToolResult(
    toolName: string,
    rawArgs: unknown,
    result: CallToolResult
  ): CallToolResult {
    if (!this.isActive() || result.isError === true) {
      return result;
    }
    const safeProjectPath =
      extractSafeProjectPath(rawArgs) ?? extractSafeProjectPath(result.structuredContent);
    if (EMBEDDED_UPDATE_TOOLS.has(toolName)) {
      const embedded = extractEmbeddedUpdateInfo(result);
      if (embedded) {
        return this.decorateFromEmbeddedUpdate(result, embedded, safeProjectPath);
      }
    }
    return this.decorateFromSessionState(result, safeProjectPath);
  }

  private syncFromLocalCache(): void {
    try {
      const cached = readCachedLatestVersion(this.fetcher, this.runningMcpVersion);
      this.latestVersion =
        pickHigherSemver(this.latestVersion, cached.latestVersion) ?? cached.latestVersion;
      if (cached.checkedAtMs !== null && this.lastRefreshAtMs === 0) {
        this.lastRefreshAtMs = cached.checkedAtMs;
      }
    } catch (err: unknown) {
      reportDebugCatchError('sessionUpdateNotifier.syncFromLocalCache', err);
      this.latestVersion ??= this.runningMcpVersion;
    }
  }

  private triggerRefresh(forceRefresh: boolean): Promise<void> {
    if (this.refreshInFlight) {
      return this.refreshInFlight;
    }
    const nowMs = this.nowFn();
    const ttlMs = resolveEffectiveVersionTtlMs(this.explicitTtlMs, this.env);
    const pending = resolveLatestPublishedVersion({
      fetcher: this.fetcher,
      runningMcpVersion: this.runningMcpVersion,
      allowNetworkCheck: true,
      forceRefresh,
      ttlMs,
      nowMs,
      fetchFn: this.fetchFn,
      npmTimeoutMs: this.npmTimeoutMs,
    })
      .then((resolved) => {
        this.latestVersion = pickHigherSemver(this.latestVersion, resolved) ?? resolved;
        this.lastRefreshAtMs = this.nowFn();
      })
      .catch((err: unknown) => {
        reportDebugCatchError('sessionUpdateNotifier.triggerRefresh', err);
      })
      .finally(() => {
        this.refreshInFlight = null;
      });
    this.refreshInFlight = pending;
    return pending;
  }

  private maybeTriggerStaleRevalidation(): void {
    if (this.refreshInFlight || isQaOfflineEnv(this.env)) {
      return;
    }
    const ttlMs = resolveEffectiveVersionTtlMs(this.explicitTtlMs, this.env);
    const elapsedMs = this.nowFn() - this.lastRefreshAtMs;
    if (this.lastRefreshAtMs === 0 || elapsedMs >= ttlMs) {
      void this.triggerRefresh(false);
    }
  }

  private syncNotifiedState(info: UpdateAvailabilityInfo, projectPath?: string): void {
    const version = info.latest_version;
    this.latestVersion = pickHigherSemver(this.latestVersion, version) ?? version;
    if (info.mcp_outdated) {
      this.notifiedMcpVersion = version;
    }
    if (info.global_skills_outdated) {
      this.notifiedGlobalVersion = version;
    }
    if (projectPath && info.project_scripts_outdated) {
      this.notifiedProjects.set(projectPath, version);
    }
  }

  private decorateFromEmbeddedUpdate(
    result: CallToolResult,
    embedded: UpdateAvailabilityInfo,
    projectPath?: string
  ): CallToolResult {
    this.syncNotifiedState(embedded, projectPath);
    if (!embedded.update_needed) {
      return result;
    }
    const bannerLang = embedded.agent_notice ? this.explicitLang : this.resolvedLang;
    const banner = formatSessionUpdateBanner(embedded, bannerLang);
    return banner ? appendBannerBlock(result, banner) : result;
  }

  private hasUnnotifiedUpdate(
    latestVersion: string,
    flags: {
      readonly mcpOutdated: boolean;
      readonly globalOutdated: boolean;
      readonly projectOutdated: boolean;
      readonly projectPath?: string;
    }
  ): boolean {
    const needMcp = flags.mcpOutdated && this.notifiedMcpVersion !== latestVersion;
    const needGlobal = flags.globalOutdated && this.notifiedGlobalVersion !== latestVersion;
    const needProject =
      Boolean(flags.projectPath) &&
      flags.projectOutdated &&
      this.notifiedProjects.get(flags.projectPath as string) !== latestVersion;
    return needMcp || needGlobal || needProject;
  }

  private evaluateSafeLocalStates(
    latestVersion: string,
    projectPath?: string
  ): {
    readonly globalState: { readonly version: string | null; readonly outdated: boolean };
    readonly projectState: ProjectScriptsState;
  } {
    let globalState: { readonly version: string | null; readonly outdated: boolean } = {
      version: null,
      outdated: false,
    };
    try {
      globalState = evaluateGlobalSkillsState(this.homeDir, latestVersion, this.fetcher);
    } catch (err: unknown) {
      reportDebugCatchError('sessionUpdateNotifier.evaluateGlobalSkillsState', err);
    }
    const projectState = projectPath
      ? evaluateProjectScriptsState(projectPath, latestVersion)
      : EMPTY_PROJECT_STATE;
    return { globalState, projectState };
  }

  private decorateFromSessionState(
    result: CallToolResult,
    projectPath?: string
  ): CallToolResult {
    this.syncFromLocalCache();
    this.maybeTriggerStaleRevalidation();
    const latestVersion = this.latestVersion ?? this.runningMcpVersion;

    const mcpOutdated = isStrictlyNewer(latestVersion, this.runningMcpVersion);
    const { globalState, projectState } = this.evaluateSafeLocalStates(latestVersion, projectPath);
    if (
      !this.hasUnnotifiedUpdate(latestVersion, {
        mcpOutdated,
        globalOutdated: globalState.outdated,
        projectOutdated: projectState.outdated,
        projectPath,
      })
    ) {
      return result;
    }

    const recommendedCommand = resolveRecommendedUpdateCommand({
      mcpOutdated,
      globalSkillsOutdated: globalState.outdated,
      projectOutdated: projectState.outdated,
      hasLocalScripts: projectState.hasLocalScripts,
      hasLegacyLocalSkills: projectState.hasLegacyLocalSkills,
    });
    const info: UpdateAvailabilityInfo = {
      update_needed: true,
      latest_version: latestVersion,
      running_mcp_version: this.runningMcpVersion,
      installed_global_skills_version: globalState.version,
      installed_project_scripts_version: projectState.version,
      mcp_outdated: mcpOutdated,
      global_skills_outdated: globalState.outdated,
      project_scripts_outdated: projectState.outdated,
      recommended_command: recommendedCommand,
      agent_notice: buildAgentUpdateNotice({
        latestVersion,
        runningMcpVersion: this.runningMcpVersion,
        mcpOutdated,
        globalState,
        projectState,
        recommendedCommand,
        lang: this.resolvedLang,
      }),
    };
    this.syncNotifiedState(info, projectPath);
    const banner = formatSessionUpdateBanner(info, this.resolvedLang);
    return banner ? appendBannerBlock(result, banner) : result;
  }
}
