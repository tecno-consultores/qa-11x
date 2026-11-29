// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { GitHubFetcher } from '../src/services/github-fetcher.js';
import { SessionUpdateNotifier } from '../src/services/session-update-notifier.js';
import {
  DEFAULT_VERSION_TTL_MS,
  LATEST_CHECK_CACHE_FILENAME,
  RECOMMENDED_UPGRADE_CMD,
  RECOMMENDED_UPGRADE_WITH_SCRIPTS_CMD,
  writeVersionStamp,
} from '../src/services/version-manager.js';

function makeOkResult(payload: Record<string, unknown> = { ok: true }): CallToolResult {
  return {
    content: [{ type: 'text', text: JSON.stringify(payload) }],
    structuredContent: payload,
  };
}

describe('SessionUpdateNotifier — Once-Per-Session MCP Update Middleware (Oleada 1)', () => {
  let tmpRoot: string;
  let homeDir: string;
  let cacheDir: string;
  let projectA: string;
  let projectB: string;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-session-notifier-'));
    homeDir = path.join(tmpRoot, 'home');
    cacheDir = path.join(tmpRoot, 'cache');
    projectA = path.join(tmpRoot, 'proj-a');
    projectB = path.join(tmpRoot, 'proj-b');
    fs.mkdirSync(homeDir, { recursive: true });
    fs.mkdirSync(cacheDir, { recursive: true });
    fs.mkdirSync(projectA, { recursive: true });
    fs.mkdirSync(projectB, { recursive: true });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it('defaults to disabled under VITEST/NODE_ENV=test and honors QA_DISABLE_UPDATE_NOTICE=1 vs QA_DISABLE_AUTO_SYNC=1', async () => {
    const fetcher = new GitHubFetcher({ cacheDir });
    const defaultNotifier = new SessionUpdateNotifier({ fetcher, homeDir });
    expect(defaultNotifier.isActive()).toBe(false);
    await defaultNotifier.warmUp();
    const res = makeOkResult();
    expect(defaultNotifier.decorateToolResult('inspect_ast_blast_radius', {}, res)).toBe(res);

    const disabledByEnv = new SessionUpdateNotifier({
      fetcher,
      homeDir,
      enabled: true,
      env: { QA_DISABLE_UPDATE_NOTICE: '1' },
    });
    expect(disabledByEnv.isActive()).toBe(false);
    await disabledByEnv.warmUp();
    expect(disabledByEnv.decorateToolResult('inspect_ast_blast_radius', {}, res)).toBe(res);

    // QA_DISABLE_AUTO_SYNC=1 only stops $HOME writes and MUST NOT silence update notices
    fs.writeFileSync(
      path.join(cacheDir, LATEST_CHECK_CACHE_FILENAME),
      JSON.stringify({ latest_version: '9.9.0', checked_at_ms: Date.now() }),
      'utf-8'
    );
    const autoSyncOffNotifier = new SessionUpdateNotifier({
      fetcher,
      homeDir,
      runningMcpVersion: '3.12.0',
      enabled: true,
      env: { QA_DISABLE_AUTO_SYNC: '1', QA_OFFLINE: '1' },
    });
    expect(autoSyncOffNotifier.isActive()).toBe(true);
    const decorated = autoSyncOffNotifier.decorateToolResult('inspect_ast_blast_radius', {}, res);
    expect(decorated.content).toHaveLength(2);
    expect(decorated.content[0]).toEqual(res.content[0]);
    expect(decorated.structuredContent).toBe(res.structuredContent);
    const banner = decorated.content[1];
    expect(banner?.type).toBe('text');
    if (banner?.type === 'text') {
      expect(banner.text).toContain('⚠️ [QA-11X UPDATE]');
      expect(banner.text).toContain('9.9.0');
      expect(banner.text).toContain(RECOMMENDED_UPGRADE_CMD);
    }
  });

  it('passes through isError results unchanged and emits once per version and project scope without mutating content[0]', () => {
    const now = 1_700_000_000_000;
    fs.writeFileSync(
      path.join(cacheDir, LATEST_CHECK_CACHE_FILENAME),
      JSON.stringify({ latest_version: '4.0.0', checked_at_ms: now }),
      'utf-8'
    );
    writeVersionStamp(path.join(projectA, '.agents'), '3.0.0');
    writeVersionStamp(path.join(projectB, '.agents'), '3.1.0');
    const globalSkillsDir = path.join(homeDir, '.claude', 'skills');
    fs.mkdirSync(path.join(globalSkillsDir, 'qa-11x-architect'), { recursive: true });
    fs.writeFileSync(path.join(globalSkillsDir, 'qa-11x-architect', 'SKILL.md'), '# skill\n');
    writeVersionStamp(globalSkillsDir, '3.0.0');

    const fetcher = new GitHubFetcher({ cacheDir });
    const notifier = new SessionUpdateNotifier({
      fetcher,
      homeDir,
      runningMcpVersion: '3.12.0',
      enabled: true,
      nowFn: () => now,
      env: { QA_OFFLINE: '1' },
      lang: 'en',
    });

    // isError results are never decorated
    const errRes: CallToolResult = {
      isError: true,
      content: [{ type: 'text', text: 'boom' }],
    };
    expect(notifier.decorateToolResult('inspect_ast_blast_radius', { project_path: projectA }, errRes)).toBe(errRes);

    // 1st call on projectA (using project_path): appends content[1] with upgrade --include-scripts
    const baseA = makeOkResult({ scope: 'A' });
    const firstA = notifier.decorateToolResult(
      'inspect_ast_blast_radius',
      { project_path: projectA },
      baseA
    );
    expect(baseA.content).toHaveLength(1);
    expect(firstA.content).toHaveLength(2);
    expect(firstA.content[0]).toEqual(baseA.content[0]);
    const textA = firstA.content[1]?.type === 'text' ? firstA.content[1].text : '';
    expect(textA).toContain('⚠️ [QA-11X UPDATE]');
    expect(textA).toContain(RECOMMENDED_UPGRADE_WITH_SCRIPTS_CMD);
    expect(textA).toContain('restart or reload the MCP server');

    // 2nd call on projectA: already notified for v4.0.0 -> silent
    const secondA = notifier.decorateToolResult(
      'audit_security_stig_owasp',
      { project_path: projectA },
      makeOkResult({ scope: 'A2' })
    );
    expect(secondA.content).toHaveLength(1);

    // Switching to outdated projectB (via workspaceRoot): notifies once for projectB
    const firstB = notifier.decorateToolResult(
      'validate_calm_architecture',
      { workspaceRoot: projectB },
      makeOkResult({ scope: 'B' })
    );
    expect(firstB.content).toHaveLength(2);

    // 2nd call on projectB: silent
    const secondB = notifier.decorateToolResult(
      'validate_calm_architecture',
      { workspaceRoot: projectB },
      makeOkResult({ scope: 'B2' })
    );
    expect(secondB.content).toHaveLength(1);

    // Traversal / invalid project_path fails open cleanly without throwing
    const badPathRes = notifier.decorateToolResult(
      'inspect_ast_blast_radius',
      { project_path: '../../../etc/passwd' },
      makeOkResult({ safe: true })
    );
    expect(badPathRes.content).toHaveLength(1);
  });

  it('decorates inspect_project_config and certify_11x_gate from embedded update_available and deduplicates subsequent tool calls', () => {
    const fetcher = new GitHubFetcher({ cacheDir });
    const notifier = new SessionUpdateNotifier({
      fetcher,
      homeDir,
      runningMcpVersion: '3.12.0',
      enabled: true,
      env: { QA_OFFLINE: '1' },
    });

    const embeddedRes = makeOkResult({
      update_available: {
        update_needed: true,
        latest_version: '5.0.0',
        running_mcp_version: '3.12.0',
        installed_global_skills_version: '3.12.0',
        installed_project_scripts_version: '3.12.0',
        mcp_outdated: true,
        global_skills_outdated: true,
        project_scripts_outdated: true,
        recommended_command: RECOMMENDED_UPGRADE_WITH_SCRIPTS_CMD,
        agent_notice: 'Custom precomputed notice for 5.0.0',
      },
    });

    const decoratedInspect = notifier.decorateToolResult(
      'inspect_project_config',
      { project_path: projectA },
      embeddedRes
    );
    expect(decoratedInspect.content).toHaveLength(2);
    const text1 = decoratedInspect.content[1]?.type === 'text' ? decoratedInspect.content[1].text : '';
    expect(text1).toBe('⚠️ [QA-11X UPDATE] Custom precomputed notice for 5.0.0');

    // Subsequent generic tool call for same projectA & version does NOT duplicate
    const nextGeneric = notifier.decorateToolResult(
      'audit_test_pyramid_gaps',
      { project_path: projectA },
      makeOkResult({ ok: true })
    );
    expect(nextGeneric.content).toHaveLength(1);

    // Embedded update_needed=false passes through unchanged
    const upToDateCertify = makeOkResult({
      update_available: {
        update_needed: false,
        latest_version: '5.0.0',
        running_mcp_version: '5.0.0',
        installed_global_skills_version: '5.0.0',
        installed_project_scripts_version: null,
        mcp_outdated: false,
        global_skills_outdated: false,
        project_scripts_outdated: false,
        recommended_command: null,
        agent_notice: null,
      },
    });
    expect(
      notifier.decorateToolResult('certify_11x_gate', { project_path: projectA }, upToDateCertify)
    ).toBe(upToDateCertify);

    // Embedded tool without structuredContent or with missing/malformed update_available falls back gracefully
    const noStructured: CallToolResult = {
      content: [{ type: 'text', text: '{}' }],
    };
    expect(
      notifier.decorateToolResult('certify_11x_gate', null, noStructured).content
    ).toHaveLength(1);
    expect(
      notifier.decorateToolResult('certify_11x_gate', {}, makeOkResult({ ok: true })).content
    ).toHaveLength(1);
    expect(
      notifier.decorateToolResult(
        'certify_11x_gate',
        {},
        makeOkResult({ update_available: { update_needed: 'yes' } })
      ).content
    ).toHaveLength(1);
  });

  it('performs warmUp deduplication, stale-while-revalidate after 2h TTL, and fail-open recovery on network/symlink errors', async () => {
    let clockMs = 1_700_000_000_000;
    const fetcher = new GitHubFetcher({ cacheDir });
    vi.spyOn(fetcher, 'fetchManifest').mockRejectedValue(new Error('offline-manifest'));
    let remoteVer = '4.1.0';
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async () => {
      await Promise.resolve();
      return new Response(JSON.stringify({ version: remoteVer }), { status: 200 });
    });

    const notifier = new SessionUpdateNotifier({
      fetcher,
      homeDir,
      runningMcpVersion: '3.12.0',
      enabled: true,
      nowFn: () => clockMs,
      fetchFn: fetchMock,
      env: {},
    });

    // Concurrent warmUp calls share one in-flight promise
    await Promise.all([notifier.warmUp(), notifier.warmUp()]);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    const firstNotice = notifier.decorateToolResult('inspect_ast_blast_radius', {}, makeOkResult());
    expect(firstNotice.content).toHaveLength(2);
    expect(firstNotice.content[1]?.type === 'text' ? firstNotice.content[1].text : '').toContain('4.1.0');

    // Advance clock past 2h TTL and publish 4.2.0 -> triggers background stale-while-revalidate
    remoteVer = '4.2.0';
    clockMs += DEFAULT_VERSION_TTL_MS + 1000;
    const staleCall = notifier.decorateToolResult('inspect_ast_blast_radius', {}, makeOkResult());
    expect(staleCall.content).toHaveLength(1);
    await vi.waitFor(() => {
      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(
        fs.readFileSync(path.join(cacheDir, LATEST_CHECK_CACHE_FILENAME), 'utf-8')
      ).toContain('4.2.0');
    });
    await new Promise<void>((resolve) => {
      setImmediate(resolve);
    });

    // Next tool call sees 4.2.0 and notifies once for the new version
    const refreshedCall = notifier.decorateToolResult('inspect_ast_blast_radius', {}, makeOkResult());
    expect(refreshedCall.content).toHaveLength(2);
    expect(refreshedCall.content[1]?.type === 'text' ? refreshedCall.content[1].text : '').toContain('4.2.0');

    // QA_OFFLINE=1 warmUp skips network completely
    const offlineFetch = vi.fn<typeof fetch>();
    const offlineNotifier = new SessionUpdateNotifier({
      fetcher,
      homeDir,
      runningMcpVersion: '4.2.0',
      enabled: true,
      nowFn: () => clockMs,
      fetchFn: offlineFetch,
      env: { QA_OFFLINE: 'true' },
    });
    await offlineNotifier.warmUp();
    expect(offlineFetch).not.toHaveBeenCalled();

    // Fail-open when cacheDir/homeDir symlink errors occur during seed or global evaluation
    const outsideDir = fs.mkdtempSync(path.join(tmpRoot, 'outside-sym-'));
    const symCache = path.join(tmpRoot, 'sym-cache');
    fs.symlinkSync(outsideDir, symCache);
    const symHome = path.join(tmpRoot, 'sym-home');
    fs.mkdirSync(symHome, { recursive: true });
    fs.symlinkSync(outsideDir, path.join(symHome, '.claude'));

    const brokenFetcher = new GitHubFetcher({ cacheDir: symCache });
    const resilientNotifier = new SessionUpdateNotifier({
      fetcher: brokenFetcher,
      homeDir: symHome,
      runningMcpVersion: '3.12.0',
      enabled: true,
      env: { QA_OFFLINE: '1' },
    });
    const safeRes = resilientNotifier.decorateToolResult(
      'inspect_ast_blast_radius',
      { project_path: '   ' },
      makeOkResult()
    );
    expect(safeRes.content).toHaveLength(1);

    // triggerRefresh catch fail-open when cacheDir symlink throws inside resolveLatestPublishedVersion
    const netBrokenNotifier = new SessionUpdateNotifier({
      fetcher: brokenFetcher,
      homeDir,
      runningMcpVersion: '3.12.0',
      enabled: true,
      env: {},
      fetchFn: fetchMock,
    });
    await expect(netBrokenNotifier.warmUp()).resolves.toBeUndefined();
  });

  it('resolves env locale, merges disk cache updates written after warmUp, and deduplicates structuredContent.project_path', async () => {
    const syncCache = path.join(tmpRoot, 'sync-cache');
    fs.mkdirSync(syncCache, { recursive: true });
    const syncFetcher = new GitHubFetcher({ cacheDir: syncCache });

    // 1. warmUp offline seeds running version; subsequent background sync writes 4.5.0 to cache
    const enEnvNotifier = new SessionUpdateNotifier({
      fetcher: syncFetcher,
      homeDir,
      runningMcpVersion: '3.12.0',
      enabled: true,
      env: { LANG: 'en_US.UTF-8', QA_OFFLINE: '1' },
    });
    await enEnvNotifier.warmUp();
    fs.writeFileSync(
      path.join(syncCache, LATEST_CHECK_CACHE_FILENAME),
      JSON.stringify({ latest_version: '4.5.0', checked_at_ms: Date.now() }),
      'utf-8'
    );
    const mergedEn = enEnvNotifier.decorateToolResult('inspect_ast_blast_radius', {}, makeOkResult());
    expect(mergedEn.content).toHaveLength(2);
    const mergedEnText = mergedEn.content[1]?.type === 'text' ? mergedEn.content[1].text : '';
    expect(mergedEnText).toContain('A new version 4.5.0 is available');

    // 2. QA_OUTPUT_LANG=es produces Spanish banner; unsupported locale falls back to EN
    const esEnvNotifier = new SessionUpdateNotifier({
      fetcher: syncFetcher,
      homeDir,
      runningMcpVersion: '3.12.0',
      enabled: true,
      env: { QA_OUTPUT_LANG: 'es', QA_OFFLINE: '1' },
    });
    const esRes = esEnvNotifier.decorateToolResult('inspect_ast_blast_radius', {}, makeOkResult());
    expect(esRes.content).toHaveLength(2);
    const esText = esRes.content[1]?.type === 'text' ? esRes.content[1].text : '';
    expect(esText).toContain('Hay una nueva versión 4.5.0 publicada');

    const frFallbackNotifier = new SessionUpdateNotifier({
      fetcher: syncFetcher,
      homeDir,
      runningMcpVersion: '3.12.0',
      enabled: true,
      env: { LANG: 'fr_FR.UTF-8', QA_OFFLINE: '1' },
    });
    const frRes = frFallbackNotifier.decorateToolResult('inspect_ast_blast_radius', {}, makeOkResult());
    expect(frRes.content[1]?.type === 'text' ? frRes.content[1].text : '').toContain(
      'A new version 4.5.0 is available'
    );

    // 3. inspect_project_config({}) with structuredContent.project_path deduplicates subsequent tool call
    writeVersionStamp(path.join(projectA, '.agents'), '3.10.0');
    const dedupNotifier = new SessionUpdateNotifier({
      fetcher: syncFetcher,
      homeDir,
      runningMcpVersion: '4.5.0',
      enabled: true,
      env: { LANG: 'en_US.UTF-8', QA_OFFLINE: '1' },
    });
    const inspectNoArgsRes = dedupNotifier.decorateToolResult(
      'inspect_project_config',
      {},
      makeOkResult({
        project_path: projectA,
        update_available: {
          update_needed: true,
          latest_version: '4.5.0',
          running_mcp_version: '4.5.0',
          installed_global_skills_version: null,
          installed_project_scripts_version: '3.10.0',
          mcp_outdated: false,
          global_skills_outdated: false,
          project_scripts_outdated: true,
          recommended_command: RECOMMENDED_UPGRADE_WITH_SCRIPTS_CMD,
          agent_notice: null,
        },
      })
    );
    expect(inspectNoArgsRes.content).toHaveLength(2);
    const inspectText =
      inspectNoArgsRes.content[1]?.type === 'text' ? inspectNoArgsRes.content[1].text : '';
    expect(inspectText).toContain('A new version 4.5.0 is available');

    const followUp = dedupNotifier.decorateToolResult(
      'audit_security_stig_owasp',
      { project_path: projectA },
      makeOkResult({ ok: true })
    );
    expect(followUp.content).toHaveLength(1);
  });
});
