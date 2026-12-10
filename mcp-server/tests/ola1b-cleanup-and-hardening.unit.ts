// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { cleanWorkspace11x, executeAlpineFallback } from '../src/tools/clean-workspace.js';
import { CleanWorkspaceInputSchema } from '../src/types.js';

describe('Ola 1B.4a — cleanWorkspace11x network pruning, Alpine cgroups/BREAKER-42, and L1/L2 parity (R-021, R-004)', () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-ola1b-clean-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('prunes workspace-scoped orphan Compose networks while preserving foreign networks and dry_run safety', async () => {
    const dockerCalls: string[][] = [];
    const mockSync = ((_bin: string, args: readonly string[]) => {
      dockerCalls.push([...args]);
      if (args[0] === 'ps') {
        return [
          `c1|ws_api|exited|${tmpDir}|demo_proj`,
          'c2|foreign_api|exited|/other/workspace|foreign_proj',
        ].join('\n');
      }
      if (args[0] === 'network' && args[1] === 'ls') {
        return [
          'net111|demo_proj_default|demo_proj|<no value>',
          `net222|ws_orphan_net|orphan_proj|${tmpDir}`,
          'net333|foreign_proj_default|foreign_proj|/other/workspace',
        ].join('\n');
      }
      return '';
    }) as unknown as typeof execFileSync;

    const dry = await cleanWorkspace11x(tmpDir, true, false, { execFileSyncFn: mockSync });
    expect(dry.found_containers).toEqual(['ws_api(c1)']);
    expect(dry.removed_containers).toEqual([]);
    expect(dry.found_networks).toEqual(['demo_proj_default(net111)', 'ws_orphan_net(net222)']);
    expect(dry.removed_networks).toEqual([]);
    expect(dockerCalls.some((c) => c[0] === 'network' && c[1] === 'rm')).toBe(false);

    dockerCalls.length = 0;
    const live = await cleanWorkspace11x(tmpDir, false, false, { execFileSyncFn: mockSync });
    expect(live.removed_containers).toEqual(['ws_api(c1)']);
    expect(live.found_networks).toEqual(['demo_proj_default(net111)', 'ws_orphan_net(net222)']);
    expect(live.removed_networks).toEqual(['demo_proj_default(net111)', 'ws_orphan_net(net222)']);
    expect(dockerCalls.some((c) => c[0] === 'network' && c[1] === 'rm' && c[2] === 'net111')).toBe(true);
    expect(dockerCalls.some((c) => c[0] === 'network' && c[1] === 'rm' && c[2] === 'net222')).toBe(true);
    expect(dockerCalls.some((c) => c[2] === 'net333')).toBe(false);

    const failingNetRm = ((_bin: string, args: readonly string[]) => {
      if (args[0] === 'ps') return '';
      if (args[0] === 'network' && args[1] === 'ls') {
        return `net999|ws_busy_net|busy_proj|${tmpDir}\n`;
      }
      if (args[0] === 'network' && args[1] === 'rm') {
        throw new Error('network has active endpoints');
      }
      return '';
    }) as unknown as typeof execFileSync;
    const partial = await cleanWorkspace11x(tmpDir, false, false, { execFileSyncFn: failingNetRm });
    expect(partial.found_networks).toEqual(['ws_busy_net(net999)']);
    expect(partial.removed_networks).toEqual([]);
  });

  it('hardens executeAlpineFallback with cgroup limits and rejects BREAKER-42 and dot targets', () => {
    const recorded: string[][] = [];
    const mockExec = ((_bin: string, args: readonly string[]) => {
      recorded.push([...args]);
      return Buffer.from('');
    }) as unknown as typeof execFileSync;

    const ok = executeAlpineFallback(
      tmpDir,
      [
        '.',
        './',
        '.agents/.cache/certify_state.json',
        '.agents/.cache/session_checkpoint.json',
        '.agents/.cache/qa-11x-last-failure.json',
        '.agents/.cache',
        'sub/.agents/.cache/certify_state.json',
        '.pytest_cache',
      ],
      mockExec
    );
    expect(ok).toBe(true);
    expect(recorded).toHaveLength(1);
    const args = recorded[0] ?? [];
    expect(args).toContain('--cap-drop=ALL');
    expect(args).toContain('--cpus=1.0');
    expect(args).toContain('--memory=256m');
    expect(args).toContain('--pids-limit=64');
    expect(args).toContain('/workspace/.pytest_cache');
    expect(args).not.toContain('/workspace/.');
    expect(args).not.toContain('/workspace/./');
    expect(args).not.toContain('/workspace/.agents/.cache/certify_state.json');
    expect(args).not.toContain('/workspace/.agents/.cache/session_checkpoint.json');
    expect(args).not.toContain('/workspace/.agents/.cache/qa-11x-last-failure.json');
    expect(args).not.toContain('/workspace/.agents/.cache');
    expect(args).not.toContain('/workspace/sub/.agents/.cache/certify_state.json');

    expect(executeAlpineFallback(tmpDir, ['.', '.agents/.cache/certify_state.json'], mockExec)).toBe(false);
  });

  it('classifies top-level *.log as Level-2 human reports and aligns schema/skill target/ documentation', async () => {
    const logFile = path.join(tmpDir, 'server.log');
    fs.writeFileSync(logFile, 'startup log\n', 'utf8');
    const mockNoDocker = (() => '') as unknown as typeof execFileSync;

    const normal = await cleanWorkspace11x(tmpDir, false, false, { execFileSyncFn: mockNoDocker });
    expect(normal.removed_targets).not.toContain('server.log');
    expect(normal.preserved_reports).toContain('server.log');
    expect(fs.existsSync(logFile)).toBe(true);

    const withReports = await cleanWorkspace11x(tmpDir, false, false, {
      includeReports: true,
      execFileSyncFn: mockNoDocker,
    });
    expect(withReports.removed_targets).toContain('server.log');
    expect(fs.existsSync(logFile)).toBe(false);

    const includeReportsDesc = CleanWorkspaceInputSchema.shape.include_reports.description ?? '';
    expect(includeReportsDesc).toContain('target/{site/jacoco,pit-reports,karate-reports}');
    expect(includeReportsDesc).not.toMatch(/,\s*target\/\)/);

    const skillPath = path.resolve(
      process.cwd(),
      '..',
      '.agents',
      'skills',
      'qa-11x-docker-certifier',
      'SKILL.md'
    );
    if (fs.existsSync(skillPath)) {
      const skillText = fs.readFileSync(skillPath, 'utf8');
      expect(skillText).toContain('target/{site/jacoco,pit-reports,karate-reports}');
      expect(skillText).toContain('TestResults/');
      expect(skillText).toContain('build/reports/');
    }
  });
});
