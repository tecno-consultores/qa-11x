// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import type { execFile, execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { probeDockerHostHealth } from '../src/cli/dockerHealthProbe.js';
import { runDoctorCli } from '../src/cli/doctor.js';
import {
  GLOBAL_CONNECTOR_MAX_BYTES,
  PROJECT_CONNECTOR_MAX_BYTES,
  buildGlobalConnectorBlock,
  buildThinConnectorBlock,
} from '../src/services/agents-connector.js';
import { cleanWorkspace11x } from '../src/tools/clean-workspace.js';
import { runEphemeralQa } from '../src/tools/ephemeral-runner.js';
import {
  EXIT_TEMPFAIL,
  acquireDockerSlotLock,
  defaultIsPidAlive,
  evaluateHostThermalAndMemoryGuard,
  inspectAndRemediateCrashLoops,
  isWorkspaceScopedContainer,
  parseMemAvailablePct,
  resolveMaxConcurrentSlots,
  runPreFlightDockerGuards,
  teardownWorkspaceComposeOnAbort,
} from '../src/tools/ephemeral-runner/dockerGuardrails.js';
import {
  buildZeroFootprintDockerArgs,
  runZeroFootprintGraphifyDocker,
} from '../src/tools/ecosystem-specs/graphBuilder.js';
import { evaluateAgentTrajectory } from '../src/tools/evaluateAgentTrajectory.js';
import { runLlmRedTeam } from '../src/tools/runLlmRedTeam.js';
import {
  QUIET_DOCKER_ENV,
  acquireDockerSlotSync,
  buildHardenedDockerRunArgs,
  resolveOfflineMode,
  resolvePrivateDockerLockDir,
} from '../src/utils/dockerExec.js';
import { defaultGraphifyBuilder } from '../src/tools/blast-radius.js';
import { runSessionFlightRecorder } from '../src/tools/sessionFlightRecorder.js';
import { auditSecurityStigOwasp } from '../src/tools/security-auditor.js';

function createHealthyLinuxFs(baseDir: string, memAvailKb = 8_000_000, tempMilli = 52_000): {
  meminfoPath: string;
  thermalBaseDir: string;
} {
  fs.mkdirSync(baseDir, { recursive: true });
  const meminfoPath = path.join(baseDir, 'meminfo');
  fs.writeFileSync(
    meminfoPath,
    `MemTotal:       16000000 kB\nMemFree:         2000000 kB\nMemAvailable:   ${memAvailKb} kB\n`,
    'utf8'
  );
  const thermalBaseDir = path.join(baseDir, 'thermal');
  const zone0 = path.join(thermalBaseDir, 'thermal_zone0');
  fs.mkdirSync(zone0, { recursive: true });
  fs.writeFileSync(path.join(zone0, 'temp'), `${tempMilli}\n`, 'utf8');
  fs.writeFileSync(path.join(zone0, 'trip_point_0_type'), 'critical\n', 'utf8');
  fs.writeFileSync(path.join(zone0, 'trip_point_0_temp'), '100000\n', 'utf8');
  return { meminfoPath, thermalBaseDir };
}

describe('Docker Anti-Saturation Guardrails, FIFO Lock & QA-DOCKER-LOOP-01', () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-docker-guard-'));
    fs.writeFileSync(path.join(tmpDir, '.npmrc'), 'ignore-scripts=true\n', 'utf8');
  });

  afterEach(() => {
    vi.restoreAllMocks();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  describe('FIFO slot lock & PID liveness', () => {
    it('clamps max concurrent slots and validates PID liveness', () => {
      expect(resolveMaxConcurrentSlots({ maxConcurrent: 0 })).toBe(1);
      expect(resolveMaxConcurrentSlots({ maxConcurrent: 9 })).toBe(4);
      expect(resolveMaxConcurrentSlots({ maxConcurrent: 2 })).toBe(2);
      expect(defaultIsPidAlive(0)).toBe(false);
      expect(defaultIsPidAlive(-5)).toBe(false);
      expect(defaultIsPidAlive(process.pid)).toBe(true);
      expect(defaultIsPidAlive(999_999_999)).toBe(false);
    });

    it('serializes concurrent callers on slot 1 and releases cleanly', async () => {
      const lockDir = path.join(tmpDir, 'locks');
      const first = await acquireDockerSlotLock({
        resolvedPath: tmpDir,
        stage: 'unit',
        timeoutMs: 1000,
        deps: { lockDir, maxConcurrent: 1, pollIntervalMs: 15 },
      });
      expect(first).not.toBeNull();
      expect(fs.existsSync(first!.lockPath)).toBe(true);

      setTimeout(() => {
        first!.release();
        first!.release();
      }, 35);

      const second = await acquireDockerSlotLock({
        resolvedPath: tmpDir,
        stage: 'lint',
        timeoutMs: 1000,
        deps: { lockDir, maxConcurrent: 1, pollIntervalMs: 15 },
      });
      expect(second).not.toBeNull();
      expect(second!.slot).toBe(1);
      second!.release();
      expect(fs.existsSync(second!.lockPath)).toBe(false);
    });

    it('uses a private UID 0700 lock directory when XDG_RUNTIME_DIR is unset and rejects symlinks (SEG-07)', () => {
      const prevXdg = process.env.XDG_RUNTIME_DIR;
      delete process.env.XDG_RUNTIME_DIR;
      try {
        const uid = typeof process.getuid === 'function' ? process.getuid() : 'default';
        const privateDir = resolvePrivateDockerLockDir();
        expect(privateDir).toBe(path.join(os.tmpdir(), `qa-11x-docker-locks-${uid}`));
        const st = fs.lstatSync(privateDir);
        expect(st.isDirectory()).toBe(true);
        expect(st.mode & 0o077).toBe(0);
      } finally {
        if (prevXdg !== undefined) {
          process.env.XDG_RUNTIME_DIR = prevXdg;
        }
      }

      const prevTmp = process.env.TMPDIR;
      const uid = typeof process.getuid === 'function' ? process.getuid() : 'default';
      const fakeTmp = path.join(tmpDir, 'fake-tmp');
      fs.mkdirSync(fakeTmp, { recursive: true });
      fs.symlinkSync(tmpDir, path.join(fakeTmp, `qa-11x-docker-locks-${uid}`));
      process.env.TMPDIR = fakeTmp;
      delete process.env.XDG_RUNTIME_DIR;
      try {
        expect(() => resolvePrivateDockerLockDir()).toThrow(/symlink/i);
      } finally {
        if (prevXdg !== undefined) process.env.XDG_RUNTIME_DIR = prevXdg;
        if (prevTmp !== undefined) process.env.TMPDIR = prevTmp;
        else delete process.env.TMPDIR;
      }
    });

    it('reclaims stale dead-PID and corrupt lockfiles immediately', async () => {
      const lockDir = path.join(tmpDir, 'stale-locks');
      fs.mkdirSync(lockDir, { recursive: true });
      const slot1 = path.join(lockDir, 'qa-11x-docker-slot-1.lock');
      fs.writeFileSync(slot1, JSON.stringify({ pid: 424242 }), 'utf8');

      const handle = await acquireDockerSlotLock({
        resolvedPath: tmpDir,
        stage: 'unit',
        timeoutMs: 500,
        deps: { lockDir, maxConcurrent: 1, isPidAliveFn: () => false },
      });
      expect(handle).not.toBeNull();
      handle!.release();

      fs.writeFileSync(slot1, 'corrupt-json', 'utf8');
      const handle2 = await acquireDockerSlotLock({
        resolvedPath: tmpDir,
        stage: 'lint',
        timeoutMs: 500,
        deps: { lockDir, maxConcurrent: 1, isPidAliveFn: () => true },
      });
      expect(handle2).not.toBeNull();
      handle2!.release();
    });

    it('returns null on timeout or pre-aborted AbortSignal when slot is busy', async () => {
      const lockDir = path.join(tmpDir, 'busy-locks');
      fs.mkdirSync(lockDir, { recursive: true });
      fs.writeFileSync(
        path.join(lockDir, 'qa-11x-docker-slot-1.lock'),
        JSON.stringify({ pid: process.pid }),
        'utf8'
      );

      const timedOut = await acquireDockerSlotLock({
        resolvedPath: tmpDir,
        stage: 'unit',
        timeoutMs: 30,
        deps: { lockDir, maxConcurrent: 1, pollIntervalMs: 10, isPidAliveFn: () => true },
      });
      expect(timedOut).toBeNull();

      const ac = new AbortController();
      ac.abort();
      const aborted = await acquireDockerSlotLock({
        resolvedPath: tmpDir,
        stage: 'unit',
        timeoutMs: 500,
        signal: ac.signal,
        deps: { lockDir, maxConcurrent: 1 },
      });
      expect(aborted).toBeNull();
    });
  });

  describe('Passive Linux thermal & RAM guardrails', () => {
    it('parses /proc/meminfo safely and fails open on non-Linux hosts', () => {
      expect(parseMemAvailablePct('MemTotal: 1000 kB\nMemAvailable: 250 kB\n')).toBe(25);
      expect(parseMemAvailablePct('MemTotal: 0 kB\nMemAvailable: 0 kB\n')).toBeNull();
      expect(parseMemAvailablePct('invalid')).toBeNull();
      expect(evaluateHostThermalAndMemoryGuard({ platform: 'darwin' })).toEqual({ blocked: false });
    });

    it('allows healthy Linux host and blocks low RAM or high/critical-adjacent temperature', () => {
      const ok = createHealthyLinuxFs(path.join(tmpDir, 'ok'), 8_000_000, 54_000);
      expect(
        evaluateHostThermalAndMemoryGuard({ platform: 'linux', ...ok, maxTempC: 85, minFreeMemPct: 12 })
      ).toMatchObject({ blocked: false, maxTempC: 54, availableMemPct: 50 });

      const lowRam = createHealthyLinuxFs(path.join(tmpDir, 'lowram'), 1_200_000, 52_000);
      const ramRes = evaluateHostThermalAndMemoryGuard({
        platform: 'linux',
        ...lowRam,
        maxTempC: 85,
        minFreeMemPct: 12,
      });
      expect(ramRes.blocked).toBe(true);
      expect(ramRes.reason).toContain('RAM disponible');

      const hot = createHealthyLinuxFs(path.join(tmpDir, 'hot'), 8_000_000, 86_000);
      const hotRes = evaluateHostThermalAndMemoryGuard({
        platform: 'linux',
        ...hot,
        maxTempC: 85,
        minFreeMemPct: 12,
      });
      expect(hotRes.blocked).toBe(true);
      expect(hotRes.reason).toContain('Guardrail térmico');

      const nearCrit = createHealthyLinuxFs(path.join(tmpDir, 'nearcrit'), 8_000_000, 89_000);
      const critRes = evaluateHostThermalAndMemoryGuard({
        platform: 'linux',
        ...nearCrit,
        maxTempC: 95,
        minFreeMemPct: 12,
      });
      expect(critRes.blocked).toBe(true);
      expect(critRes.reason).toContain('critical=100°C');
    });
  });

  describe('Pre-flight CrashLoop remediation & teardown in runEphemeralQa', () => {
    it('auto-stops workspace restarting containers and blocks fail-fast on foreign CrashLoops', () => {
      const calls: string[][] = [];
      const mockSync = ((_bin: string, args: readonly string[]) => {
        calls.push([...args]);
        if (args[0] === 'ps') {
          return `cid111|local_worker|app:1|${tmpDir}\n`;
        }
        return '';
      }) as unknown as typeof execFileSync;

      const localRes = inspectAndRemediateCrashLoops(tmpDir, { execFileSyncFn: mockSync });
      expect(localRes.blocked).toBe(false);
      expect(localRes.notes).toHaveLength(1);
      expect(calls.some((c) => c[0] === 'update' && c[1] === '--restart=no' && c[2] === 'cid111')).toBe(true);
      expect(calls.some((c) => c[0] === 'rm' && c[2] === 'cid111')).toBe(true);

      const foreignCalls: string[][] = [];
      const foreignSync = ((_bin: string, args: readonly string[]) => {
        foreignCalls.push([...args]);
        if (args[0] === 'ps') {
          return 'cid999|other_worker|other:1|/other/project\n';
        }
        return '';
      }) as unknown as typeof execFileSync;

      const foreignRes = inspectAndRemediateCrashLoops(tmpDir, { execFileSyncFn: foreignSync });
      expect(foreignRes.blocked).toBe(true);
      expect(foreignRes.exitCode).toBe(EXIT_TEMPFAIL);
      expect(foreignRes.summary).toContain('cid999');
      expect(foreignCalls).toHaveLength(1);
    });

    it('falls back to non-profile compose down when teardown --profile * fails', async () => {
      fs.writeFileSync(path.join(tmpDir, 'docker-compose.qa.yml'), 'services:\n  qa: {}\n', 'utf8');
      const invoked: string[][] = [];
      const mockExec = ((_bin: string, args: readonly string[], _opts: unknown, cb: (err: Error | null, out: string, errOut: string) => void) => {
        invoked.push([...args]);
        if (args.includes('--profile')) {
          const err = Object.assign(new Error('profile unsupported'), { code: 1 });
          cb(err, '', 'unsupported');
          return;
        }
        cb(null, '', '');
      }) as unknown as typeof execFile;

      await teardownWorkspaceComposeOnAbort(mockExec, tmpDir);
      expect(invoked).toHaveLength(2);
      expect(invoked[0]).toContain('--profile');
      expect(invoked[1]).toEqual(['compose', '-f', 'docker-compose.qa.yml', 'down', '-v', '--remove-orphans']);
    });

    it('blocks runEphemeralQa with exit 75 on thermal overload and triggers teardown on make timeout 124', async () => {
      fs.writeFileSync(path.join(tmpDir, 'Makefile'), 'qa-lint:\n\t@echo ok\n', 'utf8');
      fs.writeFileSync(path.join(tmpDir, 'docker-compose.qa.yml'), 'services:\n  qa: {}\n', 'utf8');
      const hot = createHealthyLinuxFs(path.join(tmpDir, 'hot-run'), 8_000_000, 92_000);
      const emptyPs = (() => '') as unknown as typeof execFileSync;

      const blocked = await runEphemeralQa(tmpDir, 'lint', 30, {
        execFileFn: vi.fn() as unknown as typeof execFile,
        guardrails: {
          enabled: true,
          platform: 'linux',
          lockDir: path.join(tmpDir, 'locks-run'),
          execFileSyncFn: emptyPs,
          ...hot,
        },
      });
      expect(blocked.status).toBe('FAILED');
      expect(blocked.exit_code).toBe(EXIT_TEMPFAIL);
      expect(blocked.circuit_breaker).toBeUndefined();

      const ok = createHealthyLinuxFs(path.join(tmpDir, 'ok-run'), 8_000_000, 50_000);
      const execCalls: Array<{ bin: string; args: string[] }> = [];
      const timeoutExec = ((bin: string, args: readonly string[], _opts: unknown, cb: (err: Error | null, out: string, errOut: string) => void) => {
        execCalls.push({ bin, args: [...args] });
        if (bin === 'make') {
          const err = Object.assign(new Error('timeout'), { killed: true, signal: 'SIGTERM' });
          cb(err, '', 'timed out');
          return;
        }
        cb(null, '', '');
      }) as unknown as typeof execFile;

      const timedOut = await runEphemeralQa(tmpDir, 'lint', 30, {
        execFileFn: timeoutExec,
        execFileSyncFn: emptyPs,
        guardrails: {
          enabled: true,
          platform: 'linux',
          lockDir: path.join(tmpDir, 'locks-timeout'),
          execFileSyncFn: emptyPs,
          ...ok,
        },
      });
      expect(timedOut.exit_code).toBe(124);
      expect(execCalls.some((c) => c.bin === 'docker' && c.args.includes('down'))).toBe(true);

      const remediatePs = ((_bin: string, args: readonly string[]) =>
        args[0] === 'ps' ? `cid_ws|ws_crash|app:1|${tmpDir}\n` : '') as unknown as typeof execFileSync;
      const okExec = ((_bin: string, _args: readonly string[], _opts: unknown, cb: (err: Error | null, out: string, errOut: string) => void) => {
        cb(null, 'All checks passed', '');
      }) as unknown as typeof execFile;
      const autoHealed = await runEphemeralQa(tmpDir, 'lint', 30, {
        execFileFn: okExec,
        execFileSyncFn: emptyPs,
        guardrails: {
          enabled: true,
          platform: 'linux',
          lockDir: path.join(tmpDir, 'locks-heal'),
          execFileSyncFn: remediatePs,
          ...ok,
        },
      });
      expect(autoHealed.exit_code).toBe(0);
      expect(autoHealed.tail_log).toContain('Auto-detenido contenedor en CrashLoop del workspace: ws_crash');

      const busyLockDir = path.join(tmpDir, 'locks-busy-run');
      fs.mkdirSync(busyLockDir, { recursive: true });
      fs.writeFileSync(
        path.join(busyLockDir, 'qa-11x-docker-slot-1.lock'),
        JSON.stringify({ pid: process.pid }),
        'utf8'
      );
      const ac = new AbortController();
      ac.abort();
      const slotTimeout = await runEphemeralQa(tmpDir, 'lint', 30, {
        execFileFn: okExec,
        execFileSyncFn: emptyPs,
        signal: ac.signal,
        guardrails: {
          enabled: true,
          platform: 'linux',
          lockDir: busyLockDir,
          isPidAliveFn: () => true,
          execFileSyncFn: emptyPs,
          ...ok,
        },
      });
      expect(slotTimeout.exit_code).toBe(124);
      expect(slotTimeout.tail_log).toContain('cola serializada Docker QA');
    });

    it('returns pass from runPreFlightDockerGuards when Docker and host are healthy', () => {
      const ok = createHealthyLinuxFs(path.join(tmpDir, 'preflight-ok'), 8_000_000, 48_000);
      const res = runPreFlightDockerGuards(tmpDir, {
        platform: 'linux',
        execFileSyncFn: (() => '') as unknown as typeof execFileSync,
        ...ok,
      });
      expect(res).toEqual({ blocked: false, exitCode: 0, notes: [] });
    });
  });

  describe('QA-DOCKER-LOOP-01 static auditor rule (#37)', () => {
    it('flags unbounded restart policies in QA/deploy compose and respects # qa-docker-loop-ok', async () => {
      fs.writeFileSync(
        path.join(tmpDir, 'docker-compose.qa.yml'),
        [
          'services:',
          '  api:',
          '    image: app:1',
          '    restart: always',
          '  worker:',
          '    image: app:1',
          '    restart: unless-stopped',
          '  batch:',
          '    image: app:1',
          '    restart: on-failure',
          '  safe_bounded:',
          '    image: app:1',
          '    restart: "on-failure:3"',
          '  safe_no:',
          '    image: app:1',
          '    restart: "no"',
          '  exempt_svc:',
          '    image: app:1',
          '    # qa-docker-loop-ok',
          '    restart: always',
        ].join('\n'),
        'utf8'
      );

      const res = await auditSecurityStigOwasp(tmpDir);
      const loopFindings = res.findings.filter((f) => f.rule_id === 'QA-DOCKER-LOOP-01');
      expect(loopFindings).toHaveLength(3);
      expect(loopFindings.every((f) => f.severity === 'HIGH')).toBe(true);
    });

    it('flags deploy.sh missing --rm, unbounded --restart, --wait without --wait-timeout, parallel compose build, and missing qa.yml cleanup', async () => {
      fs.writeFileSync(
        path.join(tmpDir, 'deploy.sh'),
        [
          '#!/usr/bin/env bash',
          'set -euo pipefail',
          'cleanup() {',
          '  docker compose -f docker-compose.deploy.yml down --remove-orphans || true',
          '}',
          'make qa-lint',
          'docker run -u 0:0 alpine:3.21 true',
          'docker run --rm --restart=always alpine:3.21 true',
          'docker compose -f docker-compose.deploy.yml build --no-cache --build-arg ENV=ci preview qa-gate deploy',
          'docker compose -f docker-compose.deploy.yml up -d --wait preview',
          'docker compose -f docker-compose.deploy.yml run --rm -T deploy',
        ].join('\n'),
        'utf8'
      );

      const res = await auditSecurityStigOwasp(tmpDir);
      const loopFindings = res.findings.filter((f) => f.rule_id === 'QA-DOCKER-LOOP-01');
      expect(loopFindings).toHaveLength(5);
    });

    it('passes hardened deploy.sh with COMPOSE_PARALLEL_LIMIT=1, --rm, --wait-timeout, and dual cleanup', async () => {
      fs.writeFileSync(
        path.join(tmpDir, 'deploy.sh'),
        [
          '#!/usr/bin/env bash',
          'set -euo pipefail',
          'export COMPOSE_PARALLEL_LIMIT=1',
          'cleanup() {',
          '  docker compose -f docker-compose.deploy.yml down --remove-orphans || true',
          '  docker compose -f docker-compose.qa.yml down --remove-orphans || true',
          '}',
          'make qa-lint',
          'docker run --rm --restart=no --network none alpine:3.21 true',
          'docker compose -f docker-compose.deploy.yml build --no-cache --build-arg ENV=ci preview qa-gate deploy',
          'docker compose -f docker-compose.deploy.yml up -d --wait --wait-timeout 60 preview',
          'docker compose -f docker-compose.deploy.yml run --rm -T deploy',
        ].join('\n'),
        'utf8'
      );

      const res = await auditSecurityStigOwasp(tmpDir);
      const loopFindings = res.findings.filter((f) => f.rule_id === 'QA-DOCKER-LOOP-01');
      expect(loopFindings).toHaveLength(0);
    });
  });

  describe('dockerHealthProbe, doctor, cleanWorkspace11x & thin connector budgets', () => {
    it('reports CrashLoops, orphan networks, missing NetworkManager rule, and thermal/RAM warnings', async () => {
      const hotLowRam = createHealthyLinuxFs(path.join(tmpDir, 'doc-hot'), 1_200_000, 82_000);
      const nmDir = path.join(tmpDir, 'nm-conf');
      fs.mkdirSync(nmDir, { recursive: true });
      const mockSync = ((_bin: string, args: readonly string[]) => {
        if (args[0] === 'ps') return 'abc123|loop_api|api:1|/repo\n';
        if (args[0] === 'network') {
          return 'bridge|bridge\nhost|host\nnone|none\nn1|bridge\nn2|bridge\nn3|bridge\nn4|bridge\nn5|bridge\n';
        }
        return '';
      }) as unknown as typeof execFileSync;

      const health = probeDockerHostHealth({
        execFileSyncFn: mockSync,
        platform: 'linux',
        nmConfDir: nmDir,
        ...hotLowRam,
      });
      expect(health.restarting_containers).toEqual(['loop_api(abc123)']);
      expect(health.orphan_bridge_networks).toBe(5);
      expect(health.network_manager_unmanaged_ok).toBe(false);
      expect(health.warnings).toHaveLength(5);

      fs.writeFileSync(
        path.join(nmDir, '99-unmanaged-docker.conf'),
        '[keyfile]\nunmanaged-devices=interface-name:veth*;interface-name:br-*\n',
        'utf8'
      );
      const cleanHealth = probeDockerHostHealth({
        execFileSyncFn: (() => '') as unknown as typeof execFileSync,
        platform: 'linux',
        nmConfDir: nmDir,
        ...createHealthyLinuxFs(path.join(tmpDir, 'doc-ok'), 9_000_000, 48_000),
      });
      expect(cleanHealth.network_manager_unmanaged_ok).toBe(true);
      expect(cleanHealth.warnings).toHaveLength(0);

      const doctorOut = await runDoctorCli(['--offline', '--dir', tmpDir], {
        homeDir: tmpDir,
        dockerProbeFn: () => '27.5.1',
        dockerHealthProbeFn: () => health,
      });
      expect(doctorOut.exitCode).toBe(0);
      expect(doctorOut.output).toContain('CrashLoop');
    });

    it('detects and cleans only workspace-scoped containers in cleanWorkspace11x', async () => {
      const dockerCalls: string[][] = [];
      const mockSync = ((_bin: string, args: readonly string[]) => {
        dockerCalls.push([...args]);
        if (args[0] === 'ps') {
          return [
            `c1|ws_loop|restarting|${tmpDir}`,
            `c2|ws_exited|exited|${tmpDir}`,
            'c3|foreign_loop|restarting|/other/repo',
          ].join('\n');
        }
        return '';
      }) as unknown as typeof execFileSync;

      const dry = await cleanWorkspace11x(tmpDir, true, false, { execFileSyncFn: mockSync });
      expect(dry.found_containers).toEqual(['ws_loop(c1)', 'ws_exited(c2)']);
      expect(dry.removed_containers).toEqual([]);

      dockerCalls.length = 0;
      const live = await cleanWorkspace11x(tmpDir, false, false, { execFileSyncFn: mockSync });
      expect(live.removed_containers).toEqual(['ws_loop(c1)', 'ws_exited(c2)']);
      expect(dockerCalls.some((c) => c[0] === 'update' && c[2] === 'c1')).toBe(true);
      expect(dockerCalls.some((c) => c[2] === 'c3')).toBe(false);

      const failingRmSync = ((_bin: string, args: readonly string[]) => {
        if (args[0] === 'ps') return `c1|ws_fail|exited|${tmpDir}\n`;
        throw new Error('daemon busy');
      }) as unknown as typeof execFileSync;
      const partial = await cleanWorkspace11x(tmpDir, false, false, { execFileSyncFn: failingRmSync });
      expect(partial.found_containers).toEqual(['ws_fail(c1)']);
      expect(partial.removed_containers).toEqual([]);

      const customCleaned = await cleanWorkspace11x(tmpDir, false, false, {
        dockerContainerCleaner: () => ({ found: ['custom(c9)'], removed: ['custom(c9)'] }),
      });
      expect(customCleaned.removed_containers).toEqual(['custom(c9)']);
    });

    it('keeps all updated thin connectors within 1,536 byte budget with serialization rules', () => {
      for (const lang of ['auto', 'en', 'es'] as const) {
        const globalBlock = buildGlobalConnectorBlock(lang);
        expect(Buffer.byteLength(globalBlock, 'utf8')).toBeLessThanOrEqual(GLOBAL_CONNECTOR_MAX_BYTES);
        expect(globalBlock).toContain('--restart=no');
      }
      const projBlock = buildThinConnectorBlock('demo-app', ['fastapi', 'vue3'], 'auto');
      expect(Buffer.byteLength(projBlock, 'utf8')).toBeLessThanOrEqual(PROJECT_CONNECTOR_MAX_BYTES);
      expect(projBlock).toContain('--restart=no');
    });

    it('handles fault-tolerant catch paths in dockerHealthProbe and dockerGuardrails', async () => {
      const nmNotADir = path.join(tmpDir, 'nm-file');
      fs.writeFileSync(nmNotADir, 'not-a-directory', 'utf8');
      const health = probeDockerHostHealth({
        platform: 'linux',
        nmConfDir: nmNotADir,
        execFileSyncFn: (() => {
          throw new Error('docker unavailable');
        }) as unknown as typeof execFileSync,
      });
      expect(health.restarting_containers).toEqual([]);
      expect(health.orphan_bridge_networks).toBe(0);
      expect(health.network_manager_unmanaged_ok).toBeNull();

      const nmMixedDir = path.join(tmpDir, 'nm-mixed');
      fs.mkdirSync(nmMixedDir, { recursive: true });
      fs.writeFileSync(path.join(nmMixedDir, 'README.txt'), 'ignored', 'utf8');
      fs.writeFileSync(
        path.join(nmMixedDir, '99-docker.conf'),
        '[keyfile]\nunmanaged-devices=interface-name:veth*\n',
        'utf8'
      );
      const healthyProbe = probeDockerHostHealth({
        platform: 'linux',
        nmConfDir: nmMixedDir,
        execFileSyncFn: (() => '') as unknown as typeof execFileSync,
        ...createHealthyLinuxFs(path.join(tmpDir, 'probe-ok'), 8_000_000, 48_000),
      });
      expect(healthyProbe.network_manager_unmanaged_ok).toBe(true);
      expect(healthyProbe.warnings).toEqual([]);

      const darwinProbe = probeDockerHostHealth({
        platform: 'darwin',
        execFileSyncFn: (() => '') as unknown as typeof execFileSync,
      });
      expect(darwinProbe.network_manager_unmanaged_ok).toBeNull();

      const lockDir = path.join(tmpDir, 'locks-faults');
      const handle = await acquireDockerSlotLock({
        resolvedPath: tmpDir,
        stage: 'unit',
        timeoutMs: 1_000,
        deps: { lockDir, maxConcurrent: 1 },
      });
      expect(handle).not.toBeNull();
      fs.unlinkSync(handle!.lockPath);
      expect(() => handle!.release()).not.toThrow();

      const dirCollisionLockDir = path.join(tmpDir, 'locks-dir-collision');
      fs.mkdirSync(path.join(dirCollisionLockDir, 'qa-11x-docker-slot-1.lock'), { recursive: true });
      const ac = new AbortController();
      const blockedByDir = await acquireDockerSlotLock({
        resolvedPath: tmpDir,
        stage: 'unit',
        timeoutMs: 1_000,
        signal: ac.signal,
        deps: {
          lockDir: dirCollisionLockDir,
          maxConcurrent: 1,
          isPidAliveFn: () => false,
          sleepFn: () => {
            ac.abort();
            return Promise.resolve();
          },
        },
      });
      expect(blockedByDir).toBeNull();

      const roLockDir = path.join(tmpDir, 'locks-ro');
      fs.mkdirSync(roLockDir, { recursive: true });
      fs.chmodSync(roLockDir, 0o500);
      try {
        await expect(
          acquireDockerSlotLock({
            resolvedPath: tmpDir,
            stage: 'unit',
            timeoutMs: 1_000,
            deps: { lockDir: roLockDir, maxConcurrent: 1 },
          })
        ).rejects.toThrow();
      } finally {
        fs.chmodSync(roLockDir, 0o700);
      }

      const thermalBase = path.join(tmpDir, 'thermal-exec-only');
      const zoneDir = path.join(thermalBase, 'thermal_zone0');
      fs.mkdirSync(zoneDir, { recursive: true });
      fs.writeFileSync(path.join(zoneDir, 'temp'), '60000\n', 'utf8');
      const memFile = path.join(tmpDir, 'meminfo-ok');
      fs.writeFileSync(memFile, 'MemTotal: 16000000 kB\nMemAvailable: 8000000 kB\n', 'utf8');
      fs.chmodSync(zoneDir, 0o100);
      try {
        const thermalRes = evaluateHostThermalAndMemoryGuard({
          platform: 'linux',
          meminfoPath: memFile,
          thermalBaseDir: thermalBase,
        });
        expect(thermalRes.blocked).toBe(false);
        expect(thermalRes.maxTempC).toBe(60);
      } finally {
        fs.chmodSync(zoneDir, 0o700);
      }

      const failRemediate = inspectAndRemediateCrashLoops(tmpDir, {
        execFileSyncFn: ((_bin: string, args: readonly string[]) => {
          if (args[0] === 'ps') return `ws99|ws_stuck|img:1|${tmpDir}\n`;
          throw new Error('docker update failed');
        }) as unknown as typeof execFileSync,
      });
      expect(failRemediate.blocked).toBe(true);
      expect(failRemediate.exitCode).toBe(EXIT_TEMPFAIL);
      expect(failRemediate.summary).toContain('ws_stuck(ws99:img:1)');
      expect(failRemediate.summary).not.toContain('contenedores externos');
    });

    it('R-002/R-006/RX-01: respeta deps.enabled=false, inodo anti-TOCTOU, timeout >=10s, symlinks, QA_OFFLINE=true, !slot fail-closed y cgroups', async () => {
      // deps.enabled=false omite lock y pre-flight
      const disabledDir = path.join(tmpDir, 'disabled-locks');
      const noopSlot = await acquireDockerSlotLock({
        resolvedPath: tmpDir,
        stage: 'unit',
        timeoutMs: 100,
        deps: { enabled: false, lockDir: disabledDir },
      });
      expect(noopSlot).not.toBeNull();
      expect(noopSlot?.slot).toBe(0);
      expect(fs.existsSync(disabledDir)).toBe(false);
      noopSlot?.release();

      const disabledPreFlight = runPreFlightDockerGuards(tmpDir, {
        enabled: false,
        execFileSyncFn: (() => {
          throw new Error('must not run when disabled');
        }) as unknown as typeof execFileSync,
      });
      expect(disabledPreFlight.blocked).toBe(false);

      // Inodo anti-TOCTOU: release() no debe borrar un lock reacquirido por otro dueño
      const toctouDir = path.join(tmpDir, 'toctou-locks');
      const handle1 = await acquireDockerSlotLock({
        resolvedPath: tmpDir,
        stage: 'first',
        timeoutMs: 1_000,
        deps: { lockDir: toctouDir, maxConcurrent: 1 },
      });
      expect(handle1).not.toBeNull();
      fs.unlinkSync(handle1!.lockPath);
      const handle2 = await acquireDockerSlotLock({
        resolvedPath: tmpDir,
        stage: 'second',
        timeoutMs: 1_000,
        deps: { lockDir: toctouDir, maxConcurrent: 1 },
      });
      expect(handle2).not.toBeNull();
      handle1!.release();
      expect(fs.existsSync(handle2!.lockPath)).toBe(true);
      handle2!.release();
      expect(fs.existsSync(handle2!.lockPath)).toBe(false);

      // stopWorkspaceCrashLoopContainer timeout >= 10_000 ms y soporte symlink en isWorkspaceScopedContainer
      const realWs = path.join(tmpDir, 'real-ws');
      const linkWs = path.join(tmpDir, 'link-ws');
      fs.mkdirSync(realWs, { recursive: true });
      fs.symlinkSync(realWs, linkWs);
      expect(isWorkspaceScopedContainer(linkWs, realWs)).toBe(true);

      const observedTimeouts: number[] = [];
      const stopRes = inspectAndRemediateCrashLoops(realWs, {
        execFileSyncFn: ((_bin: string, args: readonly string[], opts?: { timeout?: number }) => {
          if (args[0] === 'ps') return `c1|ws_app|img:1|${linkWs}\n`;
          if (typeof opts?.timeout === 'number') observedTimeouts.push(opts.timeout);
          return '';
        }) as unknown as typeof execFileSync,
      });
      expect(stopRes.blocked).toBe(false);
      expect(observedTimeouts.length).toBeGreaterThanOrEqual(2);
      expect(observedTimeouts.every((t) => t >= 10_000)).toBe(true);

      // dockerExec.resolveOfflineMode debe soportar QA_OFFLINE=true además de 1
      const prevOff = process.env.QA_OFFLINE;
      try {
        process.env.QA_OFFLINE = 'true';
        expect(resolveOfflineMode()).toBe(true);
        process.env.QA_OFFLINE = 'TRUE';
        expect(resolveOfflineMode()).toBe(true);
      } finally {
        if (prevOff === undefined) delete process.env.QA_OFFLINE;
        else process.env.QA_OFFLINE = prevOff;
      }

      // RX-01: buildZeroFootprintDockerArgs incluye límites cgroups
      const graphArgs = buildZeroFootprintDockerArgs(realWs, path.join(realWs, 'graphify-out'));
      expect(graphArgs.some((a) => a.startsWith('--memory='))).toBe(true);
      expect(graphArgs.some((a) => a.startsWith('--cpus='))).toBe(true);
      expect(graphArgs.some((a) => a.startsWith('--pids-limit='))).toBe(true);

      // R-002: evaluateAgentTrajectory y runLlmRedTeam en modo live fallan cerrados cuando !slot
      const aiWs = path.join(tmpDir, 'ai-slot-locked');
      fs.mkdirSync(path.join(aiWs, 'rag'), { recursive: true });
      fs.writeFileSync(path.join(aiWs, 'rag', 'test_rag_faithfulness.py'), 'def test_ok(): assert True\n', 'utf8');
      fs.writeFileSync(
        path.join(aiWs, 'promptfooconfig.yaml'),
        [
          'prompts:',
          '  - "Hi {{q}}"',
          'providers:',
          '  - id: ollama:chat:qwen3:8b',
          'defaultTest:',
          '  assert:',
          '    - type: is-json',
          'redteam:',
          '  plugins:',
          '    - id: pii',
          '    - id: rbac',
          '    - id: excessive-agency',
          '  strategies:',
          '    - id: prompt-injection',
          '    - id: jailbreak',
        ].join('\n'),
        'utf8'
      );
      const busyLockDir = path.join(tmpDir, 'busy-slot-locks');
      const busyHolder = await acquireDockerSlotLock({
        resolvedPath: aiWs,
        stage: 'holder',
        timeoutMs: 1_000,
        deps: { lockDir: busyLockDir, maxConcurrent: 1 },
      });
      expect(busyHolder).not.toBeNull();
      try {
        let trajRunnerCalled = false;
        const trajRes = await evaluateAgentTrajectory(
          { mode: 'live', workspaceRoot: aiWs, testPath: 'rag/test_rag_faithfulness.py', timeoutMs: 180_000 },
          {
            env: { OLLAMA_BASE_URL: 'http://host.docker.internal:11434' },
            guardrails: {
              lockDir: busyLockDir,
              maxConcurrent: 1,
              pollIntervalMs: 10,
              sleepFn: () => Promise.resolve(),
              platform: 'darwin',
              execFileSyncFn: (() => '') as unknown as typeof execFileSync,
            },
            signal: AbortSignal.abort('slot-aborted'),
            runner: () => {
              trajRunnerCalled = true;
              return Promise.resolve({ exitCode: 0, stdout: 'ok', stderr: '' });
            },
          }
        ).catch(() => null);
        // Probar específicamente !slot por agotamiento de slot con AbortSignal recién abortado dentro de sleepFn
        const slotAc1 = new AbortController();
        const trajNoSlot = await evaluateAgentTrajectory(
          { mode: 'live', workspaceRoot: aiWs, testPath: 'rag/test_rag_faithfulness.py', timeoutMs: 180_000 },
          {
            env: { OLLAMA_BASE_URL: 'http://host.docker.internal:11434' },
            signal: slotAc1.signal,
            guardrails: {
              lockDir: busyLockDir,
              maxConcurrent: 1,
              pollIntervalMs: 10,
              platform: 'darwin',
              execFileSyncFn: (() => '') as unknown as typeof execFileSync,
              sleepFn: () => {
                slotAc1.abort();
                return Promise.resolve();
              },
            },
            runner: () => {
              trajRunnerCalled = true;
              return Promise.resolve({ exitCode: 0, stdout: 'ok', stderr: '' });
            },
          }
        );
        expect(trajRes).toBeNull();
        expect(trajNoSlot.passed).toBe(false);
        expect(trajRunnerCalled).toBe(false);

        let rtRunnerCalled = false;
        const slotAc2 = new AbortController();
        const rtNoSlot = await runLlmRedTeam(
          { mode: 'live', workspaceRoot: aiWs, configPath: 'promptfooconfig.yaml', timeoutMs: 180_000 },
          {
            env: { OLLAMA_BASE_URL: 'http://host.docker.internal:11434' },
            signal: slotAc2.signal,
            guardrails: {
              lockDir: busyLockDir,
              maxConcurrent: 1,
              pollIntervalMs: 10,
              platform: 'darwin',
              execFileSyncFn: (() => '') as unknown as typeof execFileSync,
              sleepFn: () => {
                slotAc2.abort();
                return Promise.resolve();
              },
            },
            runner: () => {
              rtRunnerCalled = true;
              return Promise.resolve({ exitCode: 0, stdout: 'ok', stderr: '' });
            },
          }
        );
        expect(rtNoSlot.passed).toBe(false);
        expect(rtRunnerCalled).toBe(false);
      } finally {
        busyHolder!.release();
      }
    });

    it('cubre acquireDockerSlotSync, buildHardenedDockerRunArgs y rutas fail-closed preFlight/!slot en blast-radius y sessionFlightRecorder', async () => {
      const syncLockDir = path.join(tmpDir, 'sync-locks');
      const lease1 = acquireDockerSlotSync({ stage: 's1', lockDir: syncLockDir, maxSlots: 1 });
      expect(lease1).not.toBeNull();
      // Slot ocupado con PID vivo -> retorna null
      expect(acquireDockerSlotSync({ stage: 's2', lockDir: syncLockDir, maxSlots: 1 })).toBeNull();
      // Anti-TOCTOU en release() síncrono
      fs.unlinkSync(lease1!.lockPath);
      const lease2 = acquireDockerSlotSync({ stage: 's2', lockDir: syncLockDir, maxSlots: 1 });
      expect(lease2).not.toBeNull();
      lease1!.release();
      lease1!.release(); // idempotente
      expect(fs.existsSync(lease2!.lockPath)).toBe(true);
      lease2!.release();
      expect(fs.existsSync(lease2!.lockPath)).toBe(false);

      // Recuperación de lock corrupto y lock de PID muerto en acquireDockerSlotSync
      fs.writeFileSync(path.join(syncLockDir, 'qa-11x-docker-slot-1.lock'), '{corrupt', 'utf8');
      const recoveredCorrupt = acquireDockerSlotSync({ stage: 'rec1', lockDir: syncLockDir });
      expect(recoveredCorrupt).not.toBeNull();
      recoveredCorrupt!.release();

      fs.writeFileSync(
        path.join(syncLockDir, 'qa-11x-docker-slot-1.lock'),
        JSON.stringify({ pid: 999_999_999 }),
        'utf8'
      );
      const recoveredDead = acquireDockerSlotSync({ stage: 'rec2', lockDir: syncLockDir });
      expect(recoveredDead).not.toBeNull();
      recoveredDead!.release();

      // buildHardenedDockerRunArgs con todas las opciones (readOnly, tmpfsExec, offline, mounts, workdir, extraFlags)
      const roExec = buildHardenedDockerRunArgs({
        image: 'alpine:3',
        command: ['true'],
        offline: true,
        readOnly: true,
        tmpfsExec: true,
        mounts: ['/a:/b:ro'],
        workdir: '/b',
        env: { FOO: '1' },
        extraFlags: ['--memory=512m'],
      });
      expect(roExec).toContain('--network');
      expect(roExec).toContain('--read-only');
      expect(roExec).toContain('/tmp:rw,exec,nosuid,nodev');
      expect(roExec).toContain('--memory=512m');
      expect(roExec).toContain('NO_COLOR=1');
      expect(roExec).toContain('TERM=dumb');
      expect(QUIET_DOCKER_ENV).toEqual({
        NO_COLOR: '1',
        TERM: 'dumb',
        BUILDKIT_PROGRESS: 'plain',
        COMPOSE_ANSI: 'never',
      });
      const roNoExec = buildHardenedDockerRunArgs({
        image: 'alpine:3',
        command: ['true'],
        offline: false,
        readOnly: true,
        env: { TERM: 'xterm' },
      });
      expect(roNoExec).toContain('/tmp:rw,noexec,nosuid,nodev');
      expect(roNoExec).not.toContain('--network');
      expect(roNoExec).toContain('TERM=xterm');

      // defaultGraphifyBuilder y sessionFlightRecorder fail-closed con preFlight.blocked y !slot
      const guardWs = path.join(tmpDir, 'guard-ws');
      fs.mkdirSync(path.join(guardWs, '.agents', 'scripts'), { recursive: true });
      const ctlScript = path.join(guardWs, '.agents', 'scripts', 'checkpoint_ctl.py');
      const ctlContent = 'print("ok")\n';
      const ctlSha256 = createHash('sha256').update(ctlContent, 'utf8').digest('hex');
      fs.writeFileSync(ctlScript, ctlContent, 'utf8');
      const lowMemPath = path.join(tmpDir, 'low-meminfo');
      fs.writeFileSync(lowMemPath, 'MemTotal: 100000 kB\nMemAvailable: 1000 kB\n', 'utf8');
      const blockedPreFlightDeps = {
        platform: 'linux' as NodeJS.Platform,
        meminfoPath: lowMemPath,
        thermalBaseDir: path.join(tmpDir, 'no-thermal'),
        execFileSyncFn: (() => '') as unknown as typeof execFileSync,
      };
      expect(await defaultGraphifyBuilder(guardWs, { guardrails: blockedPreFlightDeps })).toBe(false);

      const busyDir2 = path.join(tmpDir, 'busy-locks-2');
      const holder2 = await acquireDockerSlotLock({
        resolvedPath: guardWs,
        stage: 'hold',
        timeoutMs: 1_000,
        deps: { lockDir: busyDir2, maxConcurrent: 1 },
      });
      expect(holder2).not.toBeNull();
      try {
        const acGraph = new AbortController();
        expect(
          await defaultGraphifyBuilder(guardWs, {
            signal: acGraph.signal,
            guardrails: {
              lockDir: busyDir2,
              maxConcurrent: 1,
              platform: 'darwin',
              execFileSyncFn: (() => '') as unknown as typeof execFileSync,
              sleepFn: () => {
                acGraph.abort();
                return Promise.resolve();
              },
            },
          })
        ).toBe(false);

        const recBlocked = await runSessionFlightRecorder(
          { action: 'recover', project_path: guardWs },
          {
            preferPythonCtl: true,
            expectedScriptSha256: ctlSha256,
            guardrails: blockedPreFlightDeps,
            execFileSyncFn: (() => '') as unknown as typeof execFileSync,
          }
        );
        expect(recBlocked.status).toBe('FAILED');
        expect(recBlocked.error).toContain('Guardrail de memoria');

        const acRec = new AbortController();
        const recNoSlot = await runSessionFlightRecorder(
          { action: 'recover', project_path: guardWs },
          {
            preferPythonCtl: true,
            expectedScriptSha256: ctlSha256,
            signal: acRec.signal,
            execFileSyncFn: (() => '') as unknown as typeof execFileSync,
            guardrails: {
              lockDir: busyDir2,
              maxConcurrent: 1,
              platform: 'darwin',
              execFileSyncFn: (() => '') as unknown as typeof execFileSync,
              sleepFn: () => {
                acRec.abort();
                return Promise.resolve();
              },
            },
          }
        );
        expect(recNoSlot.status).toBe('FAILED');
        expect(recNoSlot.error).toContain('slot Docker');

        // runZeroFootprintGraphifyDocker: signal aborted, preFlight blocked, !slot, y happy path con mock execFile
        const gOut = path.join(guardWs, 'graphify-out');
        const gAborted = await runZeroFootprintGraphifyDocker({
          projectAbsPath: guardWs,
          graphOutAbsDir: gOut,
          signal: AbortSignal.abort('cancel'),
        });
        expect(gAborted.ok).toBe(false);

        const gBlocked = await runZeroFootprintGraphifyDocker({
          projectAbsPath: guardWs,
          graphOutAbsDir: gOut,
          guardrails: blockedPreFlightDeps,
        });
        expect(gBlocked.ok).toBe(false);
        expect(gBlocked.error).toContain('Guardrail de memoria');

        const acEco = new AbortController();
        const gNoSlot = await runZeroFootprintGraphifyDocker({
          projectAbsPath: guardWs,
          graphOutAbsDir: gOut,
          signal: acEco.signal,
          guardrails: {
            lockDir: busyDir2,
            maxConcurrent: 1,
            platform: 'darwin',
            execFileSyncFn: (() => '') as unknown as typeof execFileSync,
            sleepFn: () => {
              acEco.abort();
              return Promise.resolve();
            },
          },
        });
        expect(gNoSlot.ok).toBe(false);

        const okExec = ((
          _file: string,
          _args: readonly string[],
          _opts: unknown,
          cb: (err: Error | null, stdout: string, stderr: string) => void
        ) => {
          cb(null, '', '');
        }) as unknown as typeof execFile;
        const gOk = await runZeroFootprintGraphifyDocker(
          {
            projectAbsPath: guardWs,
            graphOutAbsDir: gOut,
            refreshGraphs: true,
            guardrails: { enabled: false },
          },
          okExec
        );
        expect(gOk.ok).toBe(true);

        // preFlight.blocked en evaluateAgentTrajectory y runLlmRedTeam
        fs.mkdirSync(path.join(guardWs, 'rag'), { recursive: true });
        fs.writeFileSync(path.join(guardWs, 'rag', 'test_rag_faithfulness.py'), 'def test_ok(): assert True\n', 'utf8');
        fs.writeFileSync(
          path.join(guardWs, 'promptfooconfig.yaml'),
          [
            'prompts:',
            '  - "Hi {{q}}"',
            'providers:',
            '  - id: ollama:chat:qwen3:8b',
            'defaultTest:',
            '  assert:',
            '    - type: is-json',
            'redteam:',
            '  plugins:',
            '    - id: pii',
            '    - id: rbac',
            '    - id: excessive-agency',
            '  strategies:',
            '    - id: prompt-injection',
            '    - id: jailbreak',
          ].join('\n'),
          'utf8'
        );
        const trajBlocked = await evaluateAgentTrajectory(
          { mode: 'live', workspaceRoot: guardWs, testPath: 'rag/test_rag_faithfulness.py', timeoutMs: 180_000 },
          {
            env: { OLLAMA_BASE_URL: 'http://host.docker.internal:11434' },
            guardrails: blockedPreFlightDeps,
          }
        );
        expect(trajBlocked.passed).toBe(false);
        expect(trajBlocked.violations.some((v) => v.message.includes('Guardrail de memoria'))).toBe(true);

        const rtBlocked = await runLlmRedTeam(
          { mode: 'live', workspaceRoot: guardWs, configPath: 'promptfooconfig.yaml', timeoutMs: 180_000 },
          {
            env: { OLLAMA_BASE_URL: 'http://host.docker.internal:11434' },
            guardrails: blockedPreFlightDeps,
          }
        );
        expect(rtBlocked.passed).toBe(false);
        expect(rtBlocked.violations.some((v) => v.message.includes('Guardrail de memoria'))).toBe(true);

        // Lockfile reemplazado por directorio -> rechazado fail-closed sin borrarlo
        const dirLockDir = path.join(tmpDir, 'dir-lock');
        fs.mkdirSync(path.join(dirLockDir, 'qa-11x-docker-slot-1.lock'), { recursive: true });
        expect(acquireDockerSlotSync({ stage: 'dir', lockDir: dirLockDir, maxSlots: 1 })).toBeNull();
        expect(
          await acquireDockerSlotLock({
            resolvedPath: guardWs,
            stage: 'dir',
            timeoutMs: 25,
            deps: { lockDir: dirLockDir, maxConcurrent: 1, pollIntervalMs: 10 },
          })
        ).toBeNull();

        // Lockfile ilegible (0o000) -> readLockRawSafe devuelve null sin romper ni borrar
        const unreadableLockDir = path.join(tmpDir, 'unreadable-lock');
        fs.mkdirSync(unreadableLockDir, { recursive: true });
        const unreadableLockPath = path.join(unreadableLockDir, 'qa-11x-docker-slot-1.lock');
        fs.writeFileSync(unreadableLockPath, '{"pid": 99999999}', { mode: 0o000 });
        try {
          expect(
            await acquireDockerSlotLock({
              resolvedPath: guardWs,
              stage: 'unreadable',
              timeoutMs: 25,
              deps: { lockDir: unreadableLockDir, maxConcurrent: 1, pollIntervalMs: 10 },
            })
          ).toBeNull();
        } finally {
          fs.chmodSync(unreadableLockPath, 0o600);
        }

        // formatCrashLoopBlockResult rama workspaceFailed (cuando docker update/rm falla sobre contenedor propio)
        const wsFailRes = inspectAndRemediateCrashLoops(guardWs, {
          execFileSyncFn: ((_bin: string, args: readonly string[]) => {
            if (args[0] === 'ps') return `c2|ws_stuck|img:2|${guardWs}\n`;
            throw new Error('docker daemon busy');
          }) as unknown as typeof execFileSync,
        });
        expect(wsFailRes.blocked).toBe(true);
        expect(wsFailRes.summary).toContain('ws_stuck');

        // isWorkspaceScopedContainer con ruta inexistente (catch realpathSync) y <no value>
        const ghostSub = path.join(guardWs, 'does-not-exist-yet');
        expect(isWorkspaceScopedContainer(ghostSub, guardWs)).toBe(true);
        expect(isWorkspaceScopedContainer('<no value>', guardWs)).toBe(false);

        // runZeroFootprintGraphifyDocker error catch path
        const failExec = ((
          _file: string,
          _args: readonly string[],
          _opts: unknown,
          cb: (err: Error | null, stdout: string, stderr: string) => void
        ) => {
          cb(new Error('docker image missing'), '', 'image not found');
        }) as unknown as typeof execFile;
        const gFail = await runZeroFootprintGraphifyDocker(
          {
            projectAbsPath: guardWs,
            graphOutAbsDir: gOut,
            guardrails: { enabled: false },
          },
          failExec
        );
        expect(gFail.ok).toBe(false);
      } finally {
        holder2!.release();
      }
    });
  });
});
