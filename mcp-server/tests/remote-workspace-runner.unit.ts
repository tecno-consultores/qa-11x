// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { execFileSync, type execFile } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { runDoctorCli } from '../src/cli/doctor.js';
import { QA_EVIDENCE_REL_PATH } from '../src/services/qa-evidence.js';
import { runEphemeralQa } from '../src/tools/ephemeral-runner.js';
import {
  DEFAULT_REMOTE_BASE_DIR,
  DEFAULT_SSH_CONNECT_TIMEOUT_SECONDS,
  FORBIDDEN_REMOTE_CONFIG_KEYS,
  resolveRemoteRunnerConfig,
  type ResolvedRemoteRunnerConfig,
} from '../src/tools/ephemeral-runner/remoteRunnerConfig.js';
import {
  buildHardenedSshArgs,
  buildRsyncSshCommand,
  classifySshTransportError,
  collectSafeLocalSyncFiles,
  isAllowedHarvestPath,
  isSyncExcludedRelativePath,
  MAX_HARVEST_FILE_BYTES,
  MAX_HARVEST_TOTAL_BYTES,
  probeRemoteRunnerHealth,
  REMOTE_CLEANUP_SCRIPT,
  REMOTE_EXEC_STAGE_SCRIPT,
  validateHarvestTarListing,
} from '../src/tools/ephemeral-runner/remoteSshTransport.js';
import {
  computeRemoteRunDirectory,
  copyValidatedHarvestFiles,
  decideRemoteExecutionRoute,
  defaultIsLocalDockerReachable,
  executeRemoteWorkspaceQa,
  extractValidatedHarvestArchive,
} from '../src/tools/ephemeral-runner/remoteWorkspaceRunner.js';

const tmpDirs: string[] = [];

function createTempWorkspace(config?: Record<string, unknown>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-remote-test-'));
  tmpDirs.push(dir);
  fs.writeFileSync(path.join(dir, 'Makefile'), 'qa-unit:\n\t@echo ok\nqa-lint:\n\t@echo ok\n', 'utf8');
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'src', 'app.ts'), 'export const answer = 42;\n', 'utf8');
  if (config) {
    fs.writeFileSync(
      path.join(dir, '.qa-11x.json'),
      JSON.stringify(
        {
          schemaVersion: 3,
          tier: 'enterprise',
          tierConfirmedByUser: true,
          lang: 'en',
          stacks: ['node-backend'],
          governanceDocs: {},
          ruleZeroEphemeralDocker: true,
          ...config,
        },
        null,
        2
      ),
      'utf8'
    );
  }
  return dir;
}

function makeFakeExecFile(stdout: string, exitCode = 0): typeof execFile {
  return ((_cmd: string, _args: readonly string[], _opts: unknown, cb: unknown) => {
    const callback = (typeof _opts === 'function' ? _opts : cb) as (
      err: Error | null,
      out: string,
      errOut: string
    ) => void;
    if (exitCode === 0) {
      callback(null, stdout, '');
    } else {
      const err = Object.assign(new Error('fail'), { code: exitCode });
      callback(err, stdout, 'stderr fail');
    }
    return {} as never;
  }) as unknown as typeof execFile;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('SPEC-CORE-REMOTE-SSH-WORKSPACE-RUNNER (REQ-001..REQ-012)', () => {
  it('REQ-001: preserves local Docker execution with zero SSH calls when unconfigured or mode=off', async () => {
    const ws = createTempWorkspace();
    const res = resolveRemoteRunnerConfig(ws, {});
    expect(res).toEqual({ ok: true, active: false, mode: 'off' });

    const route = decideRemoteExecutionRoute(ws, { env: {} });
    expect(route).toEqual({ route: 'local' });

    const syncSpy = vi.fn();
    const localExec = makeFakeExecFile('5 passed in 0.12s\nAll files | 100.00 | 100.00 | 100.00 | 100.00 |\n', 0);
    const qaRes = await runEphemeralQa(ws, 'unit', 30, {
      execFileFn: localExec,
      guardrails: { enabled: false },
      remoteRunner: { env: {}, syncWorkspaceFn: syncSpy },
    });
    expect(qaRes.status).toBe('PASSED');
    expect(qaRes.execution_target).toBeUndefined();
    expect(syncSpy).not.toHaveBeenCalled();

    // DOCS_ONLY fast-path runs before remote resolution
    const wsRemote = createTempWorkspace({
      remoteRunner: { mode: 'ssh', host: 'frankie' },
    });
    const docsOnlyExecSync = ((_bin: string, _args: readonly string[]) => ' M README.md\n') as unknown as typeof execFileSync;
    const skipped = await runEphemeralQa(wsRemote, 'lint', 30, {
      skipIfDocsOnly: true,
      execFileSyncFn: docsOnlyExecSync,
      remoteRunner: { env: {}, syncWorkspaceFn: syncSpy },
    });
    expect(skipped.status).toBe('SKIPPED');
    expect(syncSpy).not.toHaveBeenCalled();
  });

  it('REQ-002: enforces ENV > .qa-11x.json > defaults precedence and validates host/port/baseDir/sync/timeout', () => {
    const ws = createTempWorkspace({
      remoteRunner: {
        mode: 'ssh',
        host: 'frankie',
        port: 2222,
        remoteBaseDir: '/var/tmp/qa-remote/',
        syncMethod: 'rsync',
        keepWorkspace: true,
        sshConnectTimeoutSeconds: 20,
        strictHostKeyChecking: 'accept-new',
      },
    });
    const fromCfg = resolveRemoteRunnerConfig(ws, {});
    expect(fromCfg.ok).toBe(true);
    if (!fromCfg.ok || !fromCfg.active) throw new Error('expected active config');
    expect(fromCfg.config).toMatchObject({
      mode: 'ssh',
      host: 'frankie',
      port: 2222,
      remoteBaseDir: '/var/tmp/qa-remote',
      syncMethod: 'rsync',
      keepWorkspace: true,
      sshConnectTimeoutSeconds: 20,
      strictHostKeyChecking: 'accept-new',
      source: 'config',
    });

    const fakeKey = path.join(ws, 'dummy-env-key.txt');
    const fakeKnownHosts = path.join(ws, 'dummy-known-hosts.txt');
    fs.writeFileSync(fakeKey, 'dummy-key-placeholder\n', 'utf8');
    fs.writeFileSync(fakeKnownHosts, 'frankie ssh-ed25519 AAAA\n', 'utf8');

    const merged = resolveRemoteRunnerConfig(ws, {
      QA_REMOTE_RUNNER_HOST: 'dev@codespace-1',
      QA_REMOTE_RUNNER_PORT: '2200',
      QA_REMOTE_RUNNER_BASE_DIR: '/tmp/custom-qa',
      QA_REMOTE_RUNNER_SYNC_METHOD: 'tar',
      QA_REMOTE_RUNNER_KEEP_WORKSPACE: '0',
      QA_REMOTE_RUNNER_CONNECT_TIMEOUT: '10',
      QA_REMOTE_RUNNER_STRICT_HOST_KEY_CHECKING: 'yes',
      QA_REMOTE_RUNNER_IDENTITY_FILE: fakeKey,
      QA_REMOTE_RUNNER_KNOWN_HOSTS: fakeKnownHosts,
    });
    expect(merged.ok).toBe(true);
    if (!merged.ok || !merged.active) throw new Error('expected merged config');
    expect(merged.config).toMatchObject({
      host: 'dev@codespace-1',
      port: 2200,
      remoteBaseDir: '/tmp/custom-qa',
      syncMethod: 'tar',
      keepWorkspace: false,
      sshConnectTimeoutSeconds: 10,
      strictHostKeyChecking: 'yes',
      identityFile: fakeKey,
      knownHostsFile: fakeKnownHosts,
      source: 'merged',
    });

    const envOnly = resolveRemoteRunnerConfig(createTempWorkspace(), {
      QA_REMOTE_RUNNER_MODE: 'ssh',
      QA_REMOTE_RUNNER_HOST: 'proxmox-qa',
    });
    expect(envOnly.ok).toBe(true);
    if (!envOnly.ok || !envOnly.active) throw new Error('expected env-only config');
    expect(envOnly.config.remoteBaseDir).toBe(DEFAULT_REMOTE_BASE_DIR);
    expect(envOnly.config.sshConnectTimeoutSeconds).toBe(DEFAULT_SSH_CONNECT_TIMEOUT_SECONDS);
    expect(envOnly.config.source).toBe('env');
  });

  it('REQ-003: fails closed on forbidden credential/hook keys, host injection, unsafe StrictHostKeyChecking, or missing host', async () => {
    for (const forbiddenKey of FORBIDDEN_REMOTE_CONFIG_KEYS) {
      const ws = createTempWorkspace({
        remoteRunner: { mode: 'off', [forbiddenKey]: 'fake-value-123456' },
      });
      const res = resolveRemoteRunnerConfig(ws, {});
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.reason).toContain(forbiddenKey);
    }

    const badCases: Array<Record<string, unknown>> = [
      { remoteRunner: 'not-an-object' },
      { remoteRunner: { mode: 'ssh', host: 'frankie', unknownKey: true } },
      { remoteRunner: { mode: 'ssh', host: '-oProxyCommand=id' } },
      { remoteRunner: { mode: 'ssh', host: 'frankie;rm -rf /' } },
      { remoteRunner: { mode: 'ssh' } },
      { remoteRunner: { mode: 'ssh', host: 'frankie', port: 70000 } },
      { remoteRunner: { mode: 'ssh', host: 'frankie', remoteBaseDir: '/tmp/../etc' } },
      { remoteRunner: { mode: 'ssh', host: 'frankie', remoteBaseDir: 'relative/path' } },
      { remoteRunner: { mode: 'ssh', host: 'frankie', syncMethod: 'scp' } },
      { remoteRunner: { mode: 'ssh', host: 'frankie', strictHostKeyChecking: 'no' } },
      { remoteRunner: { mode: 'off', strictHostKeyChecking: 'no' } },
      { remoteRunner: { mode: 'ssh', host: 'frankie', sshConnectTimeoutSeconds: 1 } },
      { remoteRunner: { mode: 'invalid', host: 'frankie' } },
      { remoteRunner: { mode: 'ssh', host: 'frankie', keepWorkspace: 'yes' } },
    ];
    for (const cfg of badCases) {
      const ws = createTempWorkspace(cfg);
      const res = resolveRemoteRunnerConfig(ws, {});
      expect(res.ok).toBe(false);
    }

    const badWs = createTempWorkspace({ remoteRunner: { mode: 'ssh', host: '-oProxyCommand=sh' } });
    const blocked = await runEphemeralQa(badWs, 'unit', 30, { remoteRunner: { env: {} } });
    expect(blocked.status).toBe('FAILED');
    expect(blocked.exit_code).toBe(2);
    expect(blocked.tail_log).toContain('[REMOTE-SSH-CONFIG]');

    // Env invalid identity file (missing / symlink)
    const wsSym = createTempWorkspace();
    const targetFile = path.join(wsSym, 'real.txt');
    const linkFile = path.join(wsSym, 'link.txt');
    fs.writeFileSync(targetFile, 'x', 'utf8');
    fs.symlinkSync(targetFile, linkFile);
    const badId = resolveRemoteRunnerConfig(wsSym, {
      QA_REMOTE_RUNNER_MODE: 'ssh',
      QA_REMOTE_RUNNER_HOST: 'frankie',
      QA_REMOTE_RUNNER_IDENTITY_FILE: linkFile,
    });
    expect(badId.ok).toBe(false);
  });

  it('REQ-004: builds hardened OpenSSH argv without shell interpolation and supports rsync -e', () => {
    const cfg: ResolvedRemoteRunnerConfig = {
      mode: 'ssh',
      host: 'dev@frankie',
      port: 2222,
      remoteBaseDir: '/tmp/qa-11x-remote',
      syncMethod: 'rsync',
      keepWorkspace: true,
      sshConnectTimeoutSeconds: 12,
      strictHostKeyChecking: 'yes',
      identityFile: '/home/user/.ssh/id_qa',
      knownHostsFile: '/home/user/.ssh/known_hosts',
      source: 'env',
    };
    const args = buildHardenedSshArgs(cfg, ['sh', '-s', '--', '/tmp/qa-11x-remote/run-1']);
    expect(args).toContain('-T');
    expect(args).toContain('BatchMode=yes');
    expect(args).toContain('StrictHostKeyChecking=yes');
    expect(args).toContain('ConnectTimeout=12');
    expect(args).toContain('ServerAliveInterval=15');
    expect(args).toContain('ServerAliveCountMax=3');
    expect(args).toContain('ForwardAgent=no');
    expect(args).toContain('ForwardX11=no');
    expect(args).toContain('ClearAllForwardings=yes');
    expect(args).toContain('PermitLocalCommand=no');
    const sepIdx = args.indexOf('--');
    expect(sepIdx).toBeGreaterThan(0);
    expect(args[sepIdx + 1]).toBe('dev@frankie');
    expect(args.slice(sepIdx + 2)).toEqual(['sh', '-s', '--', '/tmp/qa-11x-remote/run-1']);

    const rsyncSsh = buildRsyncSshCommand(cfg);
    expect(rsyncSsh).toContain('ssh -T -o BatchMode=yes');
    expect(rsyncSsh).toContain('-p 2222');
    expect(rsyncSsh).toContain('-i /home/user/.ssh/id_qa');

    const unsafeRsync = buildRsyncSshCommand({ ...cfg, identityFile: '/tmp/path with spaces/key' });
    expect(unsafeRsync).toBeNull();
  });

  it('REQ-005: excludes SEC-06 secrets & caches while preserving .env.example and blocking external symlinks', () => {
    expect(isSyncExcludedRelativePath('.env')).toBe(true);
    expect(isSyncExcludedRelativePath('.env.production')).toBe(true);
    expect(isSyncExcludedRelativePath('.env.local')).toBe(true);
    expect(isSyncExcludedRelativePath('.env.example')).toBe(false);
    expect(isSyncExcludedRelativePath('.env.sample')).toBe(false);
    expect(isSyncExcludedRelativePath('.env.template')).toBe(false);
    expect(isSyncExcludedRelativePath('secrets/prod.pem')).toBe(true);
    expect(isSyncExcludedRelativePath('certs/server.key')).toBe(true);
    expect(isSyncExcludedRelativePath('id_ed25519')).toBe(true);
    expect(isSyncExcludedRelativePath('id_rsa.pub')).toBe(true);
    expect(isSyncExcludedRelativePath('.npmrc')).toBe(true);
    expect(isSyncExcludedRelativePath('.git/config')).toBe(true);
    expect(isSyncExcludedRelativePath('gcp-service-account.json')).toBe(true);
    expect(isSyncExcludedRelativePath('node_modules/pkg/index.js')).toBe(true);
    expect(isSyncExcludedRelativePath('.agents/.cache/coverage/cobertura.xml')).toBe(true);
    expect(isSyncExcludedRelativePath('src/app.ts')).toBe(false);

    const ws = createTempWorkspace();
    fs.writeFileSync(path.join(ws, '.env'), 'SECRET=dummy-token-1234567890\n', 'utf8');
    fs.writeFileSync(path.join(ws, '.env.example'), 'SECRET=placeholder-only\n', 'utf8');
    fs.writeFileSync(path.join(ws, 'private.pem'), 'dummy-pem\n', 'utf8');
    fs.mkdirSync(path.join(ws, 'node_modules', 'x'), { recursive: true });
    fs.writeFileSync(path.join(ws, 'node_modules', 'x', 'a.js'), '1', 'utf8');

    const collected = collectSafeLocalSyncFiles(ws);
    expect(collected.ok).toBe(true);
    if (!collected.ok) throw new Error('expected clean file list');
    expect(collected.files).toContain('Makefile');
    expect(collected.files).toContain('src/app.ts');
    expect(collected.files).toContain('.env.example');
    expect(collected.files).not.toContain('.env');
    expect(collected.files).not.toContain('private.pem');
    expect(collected.files.some((f) => f.includes('node_modules'))).toBe(false);

    // Adversarial symlink escaping workspace (SEC-PATH-01)
    const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-outside-'));
    tmpDirs.push(outsideDir);
    const outsideFile = path.join(outsideDir, 'host-secret.txt');
    fs.writeFileSync(outsideFile, 'outside', 'utf8');
    fs.symlinkSync(outsideFile, path.join(ws, 'escape-link.txt'));
    const blocked = collectSafeLocalSyncFiles(ws);
    expect(blocked.ok).toBe(false);
    if (!blocked.ok) expect(blocked.reason).toContain('[SEC-PATH-01]');
  });

  it('REQ-006 & REQ-007: executes remote stage with Rule Zero script, serialized lock, QA_OFFLINE, and guaranteed cleanup on timeout/failure', async () => {
    expect(REMOTE_EXEC_STAGE_SCRIPT).toContain('docker info');
    expect(REMOTE_EXEC_STAGE_SCRIPT).toContain('MemAvailable');
    expect(REMOTE_EXEC_STAGE_SCRIPT).toContain('85000');
    expect(REMOTE_EXEC_STAGE_SCRIPT).toContain('slot-0.lock');
    expect(REMOTE_EXEC_STAGE_SCRIPT).toContain('COMPOSE_PARALLEL_LIMIT=1');
    expect(REMOTE_EXEC_STAGE_SCRIPT).toContain('docker compose -f docker-compose.qa.yml down --remove-orphans');
    expect(REMOTE_CLEANUP_SCRIPT).toContain('rm -rf -- "$RUN_DIR"');

    const ws = createTempWorkspace({
      remoteRunner: { mode: 'ssh', host: 'frankie', keepWorkspace: false },
    });
    const cleanupSpy = vi.fn(() => Promise.resolve());
    const runSpy = vi.fn(() =>
      Promise.resolve({
        exitCode: 124,
        stdout: '',
        stderr: 'timed out waiting for make qa-unit',
      })
    );

    const timeoutRes = await runEphemeralQa(ws, 'unit', 60, {
      remoteRunner: {
        env: {},
        syncWorkspaceFn: () => Promise.resolve({ exitCode: 0, stdout: '', stderr: '' }),
        runRemoteStageFn: runSpy,
        harvestEvidenceFn: () => Promise.resolve([]),
        cleanupRemoteFn: cleanupSpy,
      },
    });
    expect(timeoutRes.status).toBe('FAILED');
    expect(timeoutRes.exit_code).toBe(124);
    expect(timeoutRes.tail_log).toContain('[REMOTE-SSH-TIMEOUT]');
    expect(cleanupSpy).toHaveBeenCalledTimes(1);

    // Deterministic persistent workspace dir when keepWorkspace=true vs unique run dir when false
    const cfgKeep: ResolvedRemoteRunnerConfig = {
      mode: 'ssh',
      host: 'frankie',
      remoteBaseDir: '/tmp/qa-11x-remote',
      syncMethod: 'rsync',
      keepWorkspace: true,
      sshConnectTimeoutSeconds: 15,
      strictHostKeyChecking: 'yes',
      source: 'config',
    };
    const d1 = computeRemoteRunDirectory(cfgKeep, ws);
    const d2 = computeRemoteRunDirectory(cfgKeep, ws);
    expect(d1).toBe(d2);
    expect(d1).toMatch(/^\/tmp\/qa-11x-remote\/ws-[a-f0-9]{16}$/);

    const eph1 = computeRemoteRunDirectory({ ...cfgKeep, keepWorkspace: false }, ws);
    const eph2 = computeRemoteRunDirectory({ ...cfgKeep, keepWorkspace: false }, ws);
    expect(eph1).not.toBe(eph2);
    expect(eph1).toMatch(/^\/tmp\/qa-11x-remote\/run-[a-f0-9]{16}$/);
  });

  it('REQ-008: validates allowlisted evidence tar archives and rejects zip-slip, symlinks, non-allowlisted paths, and size cap violations', async () => {
    expect(isAllowedHarvestPath('.agents/.cache/coverage/cobertura.xml')).toBe(true);
    expect(isAllowedHarvestPath('.agents/.cache/sarif/opengrep.sarif')).toBe(true);
    expect(isAllowedHarvestPath('.agents/.cache/mutation_summary.json')).toBe(true);
    expect(isAllowedHarvestPath('.agents/artifacts/PR_VERDICT.md')).toBe(true);
    expect(isAllowedHarvestPath('coverage/cobertura-coverage.xml')).toBe(true);
    expect(isAllowedHarvestPath('src/app.ts')).toBe(false);
    expect(isAllowedHarvestPath('../outside.xml')).toBe(false);
    expect(isAllowedHarvestPath('/etc/passwd')).toBe(false);

    const validListing = [
      'drwxr-xr-x user/user 0 2026-12-31 12:00 .agents/.cache/coverage/',
      '-rw-r--r-- user/user 1280 2026-12-31 12:00 .agents/.cache/coverage/cobertura.xml',
      '-rw-r--r-- user/user 2048 2026-12-31 12:00 .agents/.cache/sarif/trivy.sarif',
    ].join('\n');
    const ok = validateHarvestTarListing(validListing);
    expect(ok.ok).toBe(true);
    if (ok.ok) expect(ok.totalBytes).toBe(3328);

    expect(MAX_HARVEST_TOTAL_BYTES).toBe(25 * 1024 * 1024);
    const maliciousListings = [
      '-rw-r--r-- user/user 100 2026-12-31 12:00 ../escape.xml',
      '-rw-r--r-- user/user 100 2026-12-31 12:00 /etc/shadow',
      'lrwxrwxrwx user/user 0 2026-12-31 12:00 .agents/.cache/coverage/link.xml -> /etc/passwd',
      '-rw-r--r-- user/user 100 2026-12-31 12:00 src/injected.ts',
      `-rw-r--r-- user/user ${MAX_HARVEST_FILE_BYTES + 1} 2026-12-31 12:00 .agents/.cache/coverage/huge.xml`,
      [
        `-rw-r--r-- user/user ${MAX_HARVEST_FILE_BYTES} 2026-12-31 12:00 .agents/.cache/coverage/a.xml`,
        `-rw-r--r-- user/user ${MAX_HARVEST_FILE_BYTES} 2026-12-31 12:00 .agents/.cache/coverage/b.xml`,
        `-rw-r--r-- user/user ${MAX_HARVEST_FILE_BYTES} 2026-12-31 12:00 .agents/.cache/coverage/c.xml`,
      ].join('\n'),
    ];
    for (const bad of maliciousListings) {
      expect(validateHarvestTarListing(bad).ok).toBe(false);
    }

    // Real local tarball validation + mode 0600 extraction (offline)
    const ws = createTempWorkspace();
    const srcStage = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-tar-src-'));
    tmpDirs.push(srcStage);
    fs.mkdirSync(path.join(srcStage, '.agents', '.cache', 'sarif'), { recursive: true });
    fs.writeFileSync(
      path.join(srcStage, '.agents', '.cache', 'sarif', 'opengrep.sarif'),
      '{"version":"2.1.0","runs":[]}\n',
      'utf8'
    );
    const archivePath = path.join(srcStage, 'ev.tar.gz');
    const tarBin = fs.existsSync('/usr/bin/tar') ? '/usr/bin/tar' : '/bin/tar';
    execFileSync(tarBin, ['-czf', archivePath, '.agents/.cache/sarif/opengrep.sarif'], { cwd: srcStage });

    const extracted = await extractValidatedHarvestArchive({
      archivePath,
      resolvedPath: ws,
      stage: 'unit',
    });
    expect(extracted).toEqual(['.agents/.cache/sarif/opengrep.sarif']);
    const destSarif = path.join(ws, '.agents', '.cache', 'sarif', 'opengrep.sarif');
    expect(fs.existsSync(destSarif)).toBe(true);
    expect(fs.statSync(destSarif).mode & 0o777).toBe(0o600);

    // Direct copy helper ignores missing files cleanly
    expect(copyValidatedHarvestFiles(srcStage, ws, ['.agents/.cache/coverage/missing.xml'])).toEqual([]);

    // Extraction failure after valid tar listing throws [REMOTE-HARVEST-SEC]
    const failExtractTar = path.join(srcStage, 'fail-extract-tar');
    fs.writeFileSync(
      failExtractTar,
      '#!/bin/sh\nif [ "$1" = "-tvzf" ]; then echo "-rw-r--r-- u/u 12 2026-12-31 12:00 .agents/.cache/sarif/opengrep.sarif"; exit 0; fi\necho "extract disk error" >&2; exit 2\n',
      { mode: 0o755 }
    );
    await expect(
      extractValidatedHarvestArchive({
        archivePath,
        resolvedPath: ws,
        stage: 'unit',
        tarBinary: failExtractTar,
      })
    ).rejects.toThrow('[REMOTE-HARVEST-SEC] Failed extracting validated evidence archive');
  });

  it('REQ-009: redacts secrets from remote logs, records local .qa-evidence.json, supports expect_red, and sets execution_target', async () => {
    const ws = createTempWorkspace({
      remoteRunner: { mode: 'ssh', host: 'frankie', syncMethod: 'tar' },
    });
    const fakeToken = ['ghp', 'fake1234567890abcdefghijklmnopqrst'].join('_');
    fs.mkdirSync(path.join(ws, '.git'), { recursive: true });
    const mockGitSync = ((_bin: string, args: readonly string[]) => {
      if (args.includes('rev-parse')) return 'abcdef1234567890abcdef1234567890abcdef12\n';
      if (args.includes('ls-files')) return 'Makefile\0src/app.ts\0';
      if (args.includes('status')) return ' M src/app.ts\n';
      return '';
    }) as unknown as typeof execFileSync;
    const res = await runEphemeralQa(ws, 'unit', 60, {
      execFileSyncFn: mockGitSync,
      remoteRunner: {
        env: {},
        execFileSyncFn: mockGitSync,
        syncWorkspaceFn: () => Promise.resolve({ exitCode: 0, stdout: '', stderr: '' }),
        runRemoteStageFn: () =>
          Promise.resolve({
            exitCode: 0,
            stdout: `12 passed in 0.42s\nAll files | 98.50 | 98.50 | 98.50 | 98.50 |\ntoken=${fakeToken}\n`,
            stderr: '',
          }),
        harvestEvidenceFn: () => Promise.resolve(['.agents/.cache/coverage/cobertura.xml']),
        cleanupRemoteFn: () => Promise.resolve(),
      },
    });
    expect(res.status).toBe('PASSED');
    expect(res.execution_target).toEqual({
      mode: 'ssh',
      host_alias: 'frankie',
      sync_method: 'tar',
    });
    expect(res.tail_log).not.toContain(fakeToken);
    expect(res.tail_log).toContain('[Remote SSH Runner: frankie | sync=tar]');
    expect(fs.existsSync(path.join(ws, QA_EVIDENCE_REL_PATH))).toBe(true);

    // TDD expect_red works seamlessly on remote execution
    const redRes = await runEphemeralQa(ws, 'unit', 60, {
      expectRed: true,
      execFileSyncFn: mockGitSync,
      remoteRunner: {
        env: {},
        execFileSyncFn: mockGitSync,
        syncWorkspaceFn: () => Promise.resolve({ exitCode: 0, stdout: '', stderr: '' }),
        runRemoteStageFn: () =>
          Promise.resolve({
            exitCode: 1,
            stdout: 'FAIL tests/example.unit.ts > should reject invalid payload\nAssertionError: expected 200 to be 400\n',
            stderr: '',
          }),
        harvestEvidenceFn: () => Promise.resolve([]),
        cleanupRemoteFn: () => Promise.resolve(),
      },
    });
    expect(redRes.red_phase_verified).toBe(true);
    expect(redRes.execution_target?.mode).toBe('ssh');
  });

  it('REQ-010: mode=auto runs locally when local Docker is reachable and falls back to SSH when local Docker is unavailable', () => {
    const ws = createTempWorkspace({
      remoteRunner: { mode: 'auto', host: 'frankie' },
    });
    const localRoute = decideRemoteExecutionRoute(ws, {
      env: {},
      localDockerProbeFn: () => true,
    });
    expect(localRoute).toEqual({ route: 'local' });

    const remoteRoute = decideRemoteExecutionRoute(ws, {
      env: {},
      localDockerProbeFn: () => false,
    });
    expect(remoteRoute.route).toBe('ssh');
    if (remoteRoute.route === 'ssh') {
      expect(remoteRoute.config.host).toBe('frankie');
    }
  });

  it('REQ-011 & REQ-012: doctor probes remote runner health, clears local-Docker blocker in ssh mode when healthy, and classifies SSH transport errors', async () => {
    const cfg: ResolvedRemoteRunnerConfig = {
      mode: 'ssh',
      host: 'frankie',
      remoteBaseDir: '/tmp/qa-11x-remote',
      syncMethod: 'rsync',
      keepWorkspace: true,
      sshConnectTimeoutSeconds: 15,
      strictHostKeyChecking: 'yes',
      source: 'config',
    };

    const okProbe = probeRemoteRunnerHealth(cfg, {
      execFileSyncFn: (() =>
        [
          'DOCKER_VERSION=Docker version 28.0.0',
          'DOCKER_INFO_OK=1',
          'MAKE_OK=1',
          'TAR_OK=1',
          'RSYNC_OK=0',
        ].join('\n')) as unknown as typeof execFileSync,
      lang: 'en',
    });
    expect(okProbe.ssh_ok).toBe(true);
    expect(okProbe.remote_docker_ok).toBe(true);
    expect(okProbe.remote_rsync_ok).toBe(false);
    expect(okProbe.warnings.some((w) => w.includes('rsync'))).toBe(true);

    // REQ-012 error classification (redacted & categorized)
    expect(classifySshTransportError('Host key verification failed.', 255)).toContain('[REMOTE-SSH-HOSTKEY]');
    expect(classifySshTransportError('Permission denied (publickey).', 255)).toContain('[REMOTE-SSH-AUTH]');
    expect(classifySshTransportError('ssh: Could not resolve hostname frankie', 255)).toContain('[REMOTE-SSH-UNREACHABLE]');
    expect(classifySshTransportError('[REMOTE-DOCKER-UNAVAILABLE] no daemon', 126)).toContain('[REMOTE-DOCKER-UNAVAILABLE]');
    expect(classifySshTransportError('timed out', 124)).toContain('[REMOTE-SSH-TIMEOUT]');

    const failProbe = probeRemoteRunnerHealth(cfg, {
      execFileSyncFn: (() => {
        const fakeLeak = ['ghp', 'fake1234567890abcdefghijklmnopqrst'].join('_');
        const err = Object.assign(new Error('ssh failed'), {
          stderr: `Permission denied (publickey) token=${fakeLeak}`,
          status: 255,
        });
        throw err;
      }) as unknown as typeof execFileSync,
      lang: 'es',
    });
    expect(failProbe.ssh_ok).toBe(false);
    expect(failProbe.error).toContain('[REMOTE-SSH-AUTH]');
    expect(failProbe.error).not.toContain('fake1234567890');

    // Doctor CLI integration: missing local Docker is NOT a blocker when ssh remote Docker is healthy
    const ws = createTempWorkspace({
      remoteRunner: { mode: 'ssh', host: 'frankie', syncMethod: 'tar' },
    });
    const fakeHome = createTempWorkspace();
    const docPass = await runDoctorCli(['--dir', ws, '--offline', '--json', '--lang', 'en'], {
      homeDir: fakeHome,
      dockerProbeFn: () => null,
      env: {},
      remoteRunnerProbeFn: () => ({
        configured: true,
        mode: 'ssh',
        host: 'frankie',
        sync_method: 'tar',
        ssh_ok: true,
        remote_docker_ok: true,
        remote_docker_version: 'Docker version 28.0.0',
        remote_make_ok: true,
        remote_tar_ok: true,
        remote_rsync_ok: null,
        warnings: [],
      }),
    });
    const parsedPass = JSON.parse(docPass.output) as {
      docker_daemon_ok: boolean;
      remote_runner?: { ssh_ok: boolean; remote_docker_ok: boolean };
      blockers: string[];
    };
    expect(parsedPass.docker_daemon_ok).toBe(false);
    expect(parsedPass.remote_runner?.ssh_ok).toBe(true);
    expect(parsedPass.remote_runner?.remote_docker_ok).toBe(true);
    expect(parsedPass.blockers.some((b) => b.includes('[RULE-ZERO]'))).toBe(false);

    // Doctor CLI integration: failing remote SSH adds [RULE-ZERO-REMOTE] blocker
    const docFail = await runDoctorCli(['--dir', ws, '--offline', '--lang', 'es'], {
      homeDir: fakeHome,
      dockerProbeFn: () => null,
      env: {},
      remoteRunnerProbeFn: () => ({
        configured: true,
        mode: 'ssh',
        host: 'frankie',
        sync_method: 'tar',
        ssh_ok: false,
        remote_docker_ok: false,
        remote_docker_version: null,
        remote_make_ok: false,
        remote_tar_ok: false,
        remote_rsync_ok: null,
        warnings: [],
        error: '[REMOTE-SSH-UNREACHABLE] Connection refused',
      }),
    });
    expect(docFail.exitCode).toBe(1);
    expect(docFail.output).toContain('[RULE-ZERO-REMOTE]');
    expect(docFail.output).toContain('Runner Remoto SSH: DEGRADED');
  });

  it('REQ-003..REQ-012 extra branch coverage: unsafe target, sync/harvest/cleanup faults, git ls-files, broken/internal symlinks, Buffer stderr, and doctor config error', async () => {
    const ws = createTempWorkspace({
      remoteRunner: { mode: 'ssh', host: 'frankie', syncMethod: 'tar' },
    });
    const resolved = resolveRemoteRunnerConfig(ws, {});
    if (!resolved.ok || !resolved.active) throw new Error('expected active config');

    // Unsafe make target rejected fail-closed
    const badTarget = await executeRemoteWorkspaceQa({
      config: resolved.config,
      resolvedPath: ws,
      stage: 'unit',
      makeTarget: 'qa-unit;rm -rf /',
      timeoutSeconds: 30,
      startTime: Date.now(),
      finalizeResult: (p) => p,
    });
    expect(badTarget.status).toBe('FAILED');
    expect(badTarget.exit_code).toBe(2);

    // Sync failure + cleanup still runs + cleanup error swallowed
    const cleanupThrows = vi.fn(() => Promise.reject(new Error('cleanup disconnect')));
    const syncFail = await executeRemoteWorkspaceQa({
      config: resolved.config,
      resolvedPath: ws,
      stage: 'unit',
      makeTarget: 'qa-unit',
      timeoutSeconds: 30,
      startTime: Date.now(),
      deps: {
        syncWorkspaceFn: () =>
          Promise.resolve({ exitCode: 255, stdout: '', stderr: 'Host key verification failed.' }),
        cleanupRemoteFn: cleanupThrows,
      },
      finalizeResult: (p) => p,
    });
    expect(syncFail.status).toBe('FAILED');
    expect(syncFail.tail_log).toContain('[REMOTE-SSH-HOSTKEY]');
    expect(cleanupThrows).toHaveBeenCalledTimes(1);

    // Harvest throws warning without losing stage result + exit 126 remote Docker unavailable
    const harvestFail = await executeRemoteWorkspaceQa({
      config: resolved.config,
      resolvedPath: ws,
      stage: 'unit',
      makeTarget: 'qa-unit',
      timeoutSeconds: 30,
      startTime: Date.now(),
      deps: {
        syncWorkspaceFn: () => Promise.resolve({ exitCode: 0, stdout: '', stderr: '' }),
        runRemoteStageFn: () =>
          Promise.resolve({ exitCode: 126, stdout: '', stderr: '[REMOTE-DOCKER-UNAVAILABLE] down' }),
        harvestEvidenceFn: () => Promise.reject(new Error('corrupt tar archive')),
        cleanupRemoteFn: () => Promise.resolve(),
      },
      finalizeResult: (p) => p,
    });
    expect(harvestFail.status).toBe('FAILED');
    expect(harvestFail.tail_log).toContain('[REMOTE-DOCKER-UNAVAILABLE]');
    expect(harvestFail.tail_log).toContain('[REMOTE-HARVEST-WARN]');

    // collectSafeLocalSyncFiles with .git + in-workspace symlink + broken symlink
    const gitWs = createTempWorkspace();
    fs.mkdirSync(path.join(gitWs, '.git'));
    fs.symlinkSync(path.join(gitWs, 'src', 'app.ts'), path.join(gitWs, 'src', 'app-link.ts'));
    const gitListed = collectSafeLocalSyncFiles(
      gitWs,
      (() => 'Makefile\0src/app.ts\0src/app-link.ts\0.env\0') as unknown as typeof execFileSync
    );
    expect(gitListed.ok).toBe(true);
    if (gitListed.ok) {
      expect(gitListed.files).toContain('src/app-link.ts');
      expect(gitListed.files).not.toContain('.env');
    }

    fs.symlinkSync(path.join(gitWs, 'does-not-exist.ts'), path.join(gitWs, 'broken-link.ts'));
    const brokenRes = collectSafeLocalSyncFiles(
      gitWs,
      (() => 'broken-link.ts\0') as unknown as typeof execFileSync
    );
    expect(brokenRes.ok).toBe(false);

    // Malformed tar listing + unsafe dir entry + invalid archive extraction
    expect(validateHarvestTarListing('not a valid tar line').ok).toBe(false);
    expect(validateHarvestTarListing('drwxr-xr-x u/u 0 2026-12-31 12:00 ../evil/').ok).toBe(false);
    await expect(
      extractValidatedHarvestArchive({
        archivePath: path.join(ws, 'missing.tar.gz'),
        resolvedPath: ws,
        stage: 'unit',
      })
    ).rejects.toThrow('[REMOTE-HARVEST-SEC]');

    // defaultIsLocalDockerReachable true & false
    expect(defaultIsLocalDockerReachable((() => '') as unknown as typeof execFileSync)).toBe(true);
    expect(
      defaultIsLocalDockerReachable(() => {
        throw new Error('no docker');
      })
    ).toBe(false);

    // probeRemoteRunnerHealth missing make/tar in ES + Buffer stderr fallback
    const degradedProbe = probeRemoteRunnerHealth(resolved.config, {
      execFileSyncFn: (() => 'DOCKER_VERSION=\nDOCKER_INFO_OK=0\nMAKE_OK=0\nTAR_OK=0\nRSYNC_OK=0\n') as unknown as typeof execFileSync,
      lang: 'es',
    });
    expect(degradedProbe.remote_docker_ok).toBe(false);
    expect(degradedProbe.warnings).toHaveLength(2);

    const bufErrProbe = probeRemoteRunnerHealth(resolved.config, {
      execFileSyncFn: (() => {
        const err = Object.assign(new Error('fail'), {
          stderr: Buffer.from('Connection refused', 'utf8'),
          status: 255,
        });
        throw err;
      }) as unknown as typeof execFileSync,
      lang: 'en',
    });
    expect(bufErrProbe.error).toContain('[REMOTE-SSH-UNREACHABLE]');

    // Doctor with invalid remoteRunner config surfaces config blocker
    const badCfgWs = createTempWorkspace({ remoteRunner: { mode: 'ssh', password: 'dummy-password-1234' } });
    const fakeHome = createTempWorkspace();
    const docCfgErr = await runDoctorCli(['--dir', badCfgWs, '--offline', '--json', '--lang', 'en'], {
      homeDir: fakeHome,
      dockerProbeFn: () => 'Docker version 28.0.0',
      env: {},
    });
    expect(docCfgErr.exitCode).toBe(1);
    expect(docCfgErr.output).toContain('Forbidden credential/hook key');
  });

  it('REQ-004..REQ-009 real offline loopback transport: tar sync -> remote exec -> harvest tarball -> cleanup + rsync sync path', async () => {
    const ws = createTempWorkspace();
    const remoteRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-remote-sim-'));
    tmpDirs.push(remoteRoot);
    fs.writeFileSync(path.join(ws, '.env'), 'SECRET=dummy-secret-value-123456\n', 'utf8');
    fs.writeFileSync(path.join(ws, '.env.example'), 'SECRET=placeholder-only\n', 'utf8');

    // Create a local executable POSIX mock-ssh that strips hardened ssh flags up to "-- <host>"
    // and executes the remote command locally (simulating real stdin/stdout tar streaming & scripts)
    const binDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-mock-bin-'));
    tmpDirs.push(binDir);
    const mockSsh = path.join(binDir, 'mock-ssh');
    const mockDocker = path.join(binDir, 'docker');
    const mockMake = path.join(binDir, 'make');
    const mockRsync = path.join(binDir, 'mock-rsync');

    fs.writeFileSync(
      mockDocker,
      '#!/bin/sh\nif [ "$1" = "info" ]; then exit 0; fi\nif [ "$1" = "--version" ]; then echo "Docker version 28.0.0"; exit 0; fi\nexit 0\n',
      { mode: 0o755 }
    );
    fs.writeFileSync(
      mockMake,
      [
        '#!/bin/sh',
        'mkdir -p .agents/.cache/coverage .agents/.cache/sarif',
        'printf \'<coverage line-rate="1.0"/>\\n\' > .agents/.cache/coverage/cobertura.xml',
        'printf \'{"version":"2.1.0","runs":[]}\\n\' > .agents/.cache/sarif/opengrep.sarif',
        'echo "7 passed in 0.10s"',
        'echo "All files | 100.00 | 100.00 | 100.00 | 100.00 |"',
        'exit 0',
      ].join('\n'),
      { mode: 0o755 }
    );
    fs.writeFileSync(
      mockSsh,
      [
        '#!/bin/sh',
        'set -eu',
        `export PATH="${binDir}:$PATH"`,
        'while [ "$#" -gt 0 ]; do',
        '  if [ "$1" = "--" ]; then shift; break; fi',
        '  shift',
        'done',
        'HOST="$1"; shift',
        'exec "$@"',
      ].join('\n'),
      { mode: 0o755 }
    );
    fs.writeFileSync(
      mockRsync,
      [
        '#!/bin/sh',
        'set -eu',
        'echo "RSYNC_ARGS=$*"',
        'exit 0',
      ].join('\n'),
      { mode: 0o755 }
    );

    // 1. Real tar-stream sync + remote execution + real tar harvest + ephemeral cleanup
    const tarRes = await runEphemeralQa(ws, 'unit', 60, {
      remoteRunner: {
        env: {
          QA_REMOTE_RUNNER_MODE: 'ssh',
          QA_REMOTE_RUNNER_HOST: 'frankie',
          QA_REMOTE_RUNNER_BASE_DIR: remoteRoot,
          QA_REMOTE_RUNNER_SYNC_METHOD: 'tar',
          QA_REMOTE_RUNNER_KEEP_WORKSPACE: '0',
        },
        sshBinary: mockSsh,
      },
    });
    expect(tarRes.status).toBe('PASSED');
    expect(tarRes.execution_target).toEqual({
      mode: 'ssh',
      host_alias: 'frankie',
      sync_method: 'tar',
    });
    // Harvested coverage & SARIF arrived locally with mode 0600
    const harvestedCov = path.join(ws, '.agents', '.cache', 'coverage', 'cobertura.xml');
    const harvestedSarif = path.join(ws, '.agents', '.cache', 'sarif', 'opengrep.sarif');
    expect(fs.existsSync(harvestedCov)).toBe(true);
    expect(fs.existsSync(harvestedSarif)).toBe(true);
    expect(fs.statSync(harvestedSarif).mode & 0o777).toBe(0o600);
    // Ephemeral remote run-* dir was deleted by guaranteed cleanup
    const remainingRunDirs = fs.readdirSync(remoteRoot).filter((d) => d.startsWith('run-'));
    expect(remainingRunDirs).toEqual([]);

    // 2. Real rsync path + keepWorkspace=1 preserves remote ws-<hash> dir
    const rsyncRes = await runEphemeralQa(ws, 'unit', 60, {
      remoteRunner: {
        env: {
          QA_REMOTE_RUNNER_MODE: 'ssh',
          QA_REMOTE_RUNNER_HOST: 'frankie',
          QA_REMOTE_RUNNER_BASE_DIR: remoteRoot,
          QA_REMOTE_RUNNER_SYNC_METHOD: 'rsync',
          QA_REMOTE_RUNNER_KEEP_WORKSPACE: '1',
        },
        sshBinary: mockSsh,
        rsyncBinary: mockRsync,
      },
    });
    expect(rsyncRes.status).toBe('PASSED');
    expect(rsyncRes.execution_target?.sync_method).toBe('rsync');
    const preservedWsDirs = fs.readdirSync(remoteRoot).filter((d) => d.startsWith('ws-'));
    expect(preservedWsDirs).toHaveLength(1);

    // 3. Rsync rejects unsafe identity path containing spaces cleanly
    const spaceKeyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x key space-'));
    tmpDirs.push(spaceKeyDir);
    const spaceKeyFile = path.join(spaceKeyDir, 'dummy-key');
    fs.writeFileSync(spaceKeyFile, 'dummy-key\n', 'utf8');
    const badRsyncRes = await runEphemeralQa(ws, 'unit', 60, {
      remoteRunner: {
        env: {
          QA_REMOTE_RUNNER_MODE: 'ssh',
          QA_REMOTE_RUNNER_HOST: 'frankie',
          QA_REMOTE_RUNNER_BASE_DIR: remoteRoot,
          QA_REMOTE_RUNNER_SYNC_METHOD: 'rsync',
          QA_REMOTE_RUNNER_IDENTITY_FILE: spaceKeyFile,
        },
        sshBinary: mockSsh,
        rsyncBinary: mockRsync,
      },
    });
    expect(badRsyncRes.status).toBe('FAILED');
    expect(badRsyncRes.exit_code).toBe(2);

    // 4. Spawn ENOENT error path on missing ssh binary
    const missingBinRes = await runEphemeralQa(ws, 'unit', 60, {
      remoteRunner: {
        env: {
          QA_REMOTE_RUNNER_MODE: 'ssh',
          QA_REMOTE_RUNNER_HOST: 'frankie',
          QA_REMOTE_RUNNER_BASE_DIR: remoteRoot,
        },
        sshBinary: path.join(binDir, 'nonexistent-ssh-binary'),
      },
    });
    expect(missingBinRes.status).toBe('FAILED');
    expect(missingBinRes.exit_code).toBe(255);

    // 5. Real timeout=1s triggers SIGTERM -> exit_code=124 in runSpawnWithInput
    const slowSsh = path.join(binDir, 'slow-ssh');
    fs.writeFileSync(slowSsh, '#!/bin/sh\nsleep 3\n', { mode: 0o755 });
    const realTimeoutRes = await runEphemeralQa(ws, 'unit', 1, {
      remoteRunner: {
        env: {
          QA_REMOTE_RUNNER_MODE: 'ssh',
          QA_REMOTE_RUNNER_HOST: 'frankie',
          QA_REMOTE_RUNNER_BASE_DIR: remoteRoot,
        },
        sshBinary: slowSsh,
        cleanupRemoteFn: () => Promise.resolve(),
      },
    });
    expect(realTimeoutRes.status).toBe('FAILED');
    expect(realTimeoutRes.exit_code).toBe(124);

    // 6. Remote harvest returns 0 bytes (no evidence generated) cleanly + real archive with non-allowlisted file rejected
    const noEvidenceMake = path.join(binDir, 'make');
    fs.writeFileSync(
      noEvidenceMake,
      '#!/bin/sh\necho "2 passed in 0.05s"\necho "All files | 100.00 | 100.00 | 100.00 | 100.00 |"\nexit 0\n',
      { mode: 0o755 }
    );
    const noEvRes = await runEphemeralQa(ws, 'unit', 60, {
      remoteRunner: {
        env: {
          QA_REMOTE_RUNNER_MODE: 'ssh',
          QA_REMOTE_RUNNER_HOST: 'frankie',
          QA_REMOTE_RUNNER_BASE_DIR: remoteRoot,
        },
        sshBinary: mockSsh,
      },
    });
    expect(noEvRes.status).toBe('PASSED');

    // Real tarball containing non-allowlisted file fails validation inside extractValidatedHarvestArchive
    const badTarSrc = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-bad-tar-'));
    tmpDirs.push(badTarSrc);
    fs.writeFileSync(path.join(badTarSrc, 'evil.txt'), 'nope\n', 'utf8');
    const badTarArchive = path.join(badTarSrc, 'bad.tar.gz');
    const tarBin = fs.existsSync('/usr/bin/tar') ? '/usr/bin/tar' : '/bin/tar';
    execFileSync(tarBin, ['-czf', badTarArchive, 'evil.txt'], { cwd: badTarSrc });
    await expect(
      extractValidatedHarvestArchive({
        archivePath: badTarArchive,
        resolvedPath: ws,
        stage: 'unit',
      })
    ).rejects.toThrow('[REMOTE-HARVEST-SEC]');

    // Directory-only tarball returns empty harvested list
    fs.mkdirSync(path.join(badTarSrc, '.agents', '.cache', 'coverage'), { recursive: true });
    const dirOnlyArchive = path.join(badTarSrc, 'dir.tar.gz');
    execFileSync(tarBin, ['-czf', dirOnlyArchive, '.agents/.cache/coverage'], { cwd: badTarSrc });
    expect(
      await extractValidatedHarvestArchive({
        archivePath: dirOnlyArchive,
        resolvedPath: ws,
        stage: 'unit',
      })
    ).toEqual([]);

    // 7. Failing mkdir during rsync sync propagates error cleanly
    const failSsh = path.join(binDir, 'fail-ssh');
    fs.writeFileSync(failSsh, '#!/bin/sh\necho "Permission denied (publickey)." >&2\nexit 255\n', { mode: 0o755 });
    const rsyncMkdirFail = await runEphemeralQa(ws, 'unit', 60, {
      remoteRunner: {
        env: {
          QA_REMOTE_RUNNER_MODE: 'ssh',
          QA_REMOTE_RUNNER_HOST: 'frankie',
          QA_REMOTE_RUNNER_BASE_DIR: remoteRoot,
          QA_REMOTE_RUNNER_SYNC_METHOD: 'rsync',
        },
        sshBinary: failSsh,
        rsyncBinary: mockRsync,
      },
    });
    expect(rsyncMkdirFail.status).toBe('FAILED');
    expect(rsyncMkdirFail.tail_log).toContain('[REMOTE-SSH-AUTH]');

    // 8. Additional config & transport edge branches for >= 95% branch coverage
    expect(
      resolveRemoteRunnerConfig(ws, {
        QA_REMOTE_RUNNER_MODE: 'ssh',
        QA_REMOTE_RUNNER_HOST: 'a@b@c',
      }).ok
    ).toBe(false);
    expect(
      resolveRemoteRunnerConfig(ws, {
        QA_REMOTE_RUNNER_MODE: 'ssh',
        QA_REMOTE_RUNNER_HOST: 'a'.repeat(130),
      }).ok
    ).toBe(false);
    expect(
      resolveRemoteRunnerConfig(ws, {
        QA_REMOTE_RUNNER_MODE: 'ssh',
        QA_REMOTE_RUNNER_HOST: 'frankie',
        QA_REMOTE_RUNNER_PORT: 'not-a-port',
      }).ok
    ).toBe(false);
    expect(
      resolveRemoteRunnerConfig(ws, {
        QA_REMOTE_RUNNER_MODE: 'ssh',
        QA_REMOTE_RUNNER_HOST: 'frankie',
        QA_REMOTE_RUNNER_KEEP_WORKSPACE: 'maybe',
      }).ok
    ).toBe(false);
    expect(
      resolveRemoteRunnerConfig(ws, {
        QA_REMOTE_RUNNER_MODE: 'ssh',
        QA_REMOTE_RUNNER_HOST: 'frankie',
        QA_REMOTE_RUNNER_IDENTITY_FILE: '/tmp/bad\nkey',
      }).ok
    ).toBe(false);
    expect(
      resolveRemoteRunnerConfig(ws, {
        QA_REMOTE_RUNNER_MODE: 'ssh',
        QA_REMOTE_RUNNER_HOST: 'frankie',
        QA_REMOTE_RUNNER_KNOWN_HOSTS: path.join(ws, 'missing-known-hosts'),
      }).ok
    ).toBe(false);
    const badBaseTypeWs = createTempWorkspace({
      remoteRunner: { mode: 'ssh', host: 'frankie', remoteBaseDir: 123 },
    });
    expect(resolveRemoteRunnerConfig(badBaseTypeWs, {}).ok).toBe(false);

    expect(isSyncExcludedRelativePath('')).toBe(true);
    expect(isSyncExcludedRelativePath('/etc/passwd')).toBe(true);
    expect(isAllowedHarvestPath('fastapi/coverage.xml')).toBe(true);
    expect(isAllowedHarvestPath('not-a-coverage-file')).toBe(false);
    expect(classifySshTransportError('', 1)).toContain('[REMOTE-SSH-ERROR]');
    expect(
      buildRsyncSshCommand({
        mode: 'ssh',
        host: 'frankie',
        remoteBaseDir: '/tmp/qa-11x-remote',
        syncMethod: 'rsync',
        keepWorkspace: false,
        sshConnectTimeoutSeconds: 15,
        strictHostKeyChecking: 'yes',
        knownHostsFile: '/tmp/bad space/known_hosts',
        source: 'env',
      })
    ).toBeNull();

    // git ls-files failure falls back to filesystem walk cleanly
    const gitFallbackWs = createTempWorkspace();
    fs.mkdirSync(path.join(gitFallbackWs, '.git'));
    const walked = collectSafeLocalSyncFiles(gitFallbackWs, () => {
      throw new Error('git broken');
    });
    expect(walked.ok).toBe(true);

    // probeRemoteRunnerHealth EN warnings & message-only fallback error
    const enDegraded = probeRemoteRunnerHealth(
      {
        mode: 'ssh',
        host: 'frankie',
        remoteBaseDir: '/tmp/qa-11x-remote',
        syncMethod: 'rsync',
        keepWorkspace: false,
        sshConnectTimeoutSeconds: 15,
        strictHostKeyChecking: 'yes',
        source: 'env',
      },
      {
        execFileSyncFn: (() => 'DOCKER_INFO_OK=0\nMAKE_OK=0\nTAR_OK=0\nRSYNC_OK=0\n') as unknown as typeof execFileSync,
        lang: 'en',
      }
    );
    expect(enDegraded.warnings).toHaveLength(3);

    const msgOnlyErr = probeRemoteRunnerHealth(
      {
        mode: 'ssh',
        host: 'frankie',
        remoteBaseDir: '/tmp/qa-11x-remote',
        syncMethod: 'tar',
        keepWorkspace: false,
        sshConnectTimeoutSeconds: 15,
        strictHostKeyChecking: 'yes',
        source: 'env',
      },
      {
        execFileSyncFn: () => {
          throw new Error('spawn ENOENT');
        },
        lang: 'en',
      }
    );
    expect(msgOnlyErr.error).toContain('spawn ENOENT');

    // External symlink inside workspace causes executeRemoteWorkspaceQa to fail closed (exit 2)
    const symWs = createTempWorkspace({ remoteRunner: { mode: 'ssh', host: 'frankie' } });
    const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-ext-'));
    tmpDirs.push(outsideDir);
    fs.writeFileSync(path.join(outsideDir, 'x.txt'), '1', 'utf8');
    fs.symlinkSync(path.join(outsideDir, 'x.txt'), path.join(symWs, 'leak.txt'));
    const symFail = await runEphemeralQa(symWs, 'unit', 30, { remoteRunner: { env: {} } });
    expect(symFail.status).toBe('FAILED');
    expect(symFail.exit_code).toBe(2);
    expect(symFail.tail_log).toContain('[SEC-PATH-01]');
  });

  it('REQ-001..REQ-012 mutation-killing boundary, flag omission, dedup, and transport contract assertions', async () => {
    // 1. Config boundary values (ports 0/1/65535/65536, timeouts 4/5/60/61, null/array remoteRunner, blank env fallback)
    const wsNull = createTempWorkspace({ remoteRunner: null });
    expect(resolveRemoteRunnerConfig(wsNull, {}).ok).toBe(false);
    const wsArr = createTempWorkspace({ remoteRunner: [] });
    expect(resolveRemoteRunnerConfig(wsArr, {}).ok).toBe(false);
    const wsCfg = createTempWorkspace({
      remoteRunner: {
        mode: 'ssh',
        host: 'frankie',
        port: 1,
        sshConnectTimeoutSeconds: 5,
        keepWorkspace: false,
      },
    });
    const minBounds = resolveRemoteRunnerConfig(wsCfg, { QA_REMOTE_RUNNER_HOST: '   ' });
    expect(minBounds.ok).toBe(true);
    if (minBounds.ok && minBounds.active) {
      expect(minBounds.config.host).toBe('frankie');
      expect(minBounds.config.port).toBe(1);
      expect(minBounds.config.sshConnectTimeoutSeconds).toBe(5);
    }
    const maxBounds = resolveRemoteRunnerConfig(createTempWorkspace(), {
      QA_REMOTE_RUNNER_MODE: 'ssh',
      QA_REMOTE_RUNNER_HOST: 'u@h',
      QA_REMOTE_RUNNER_PORT: '65535',
      QA_REMOTE_RUNNER_CONNECT_TIMEOUT: '60',
      QA_REMOTE_RUNNER_KEEP_WORKSPACE: 'true',
    });
    expect(maxBounds.ok).toBe(true);
    if (maxBounds.ok && maxBounds.active) {
      expect(maxBounds.config.port).toBe(65535);
      expect(maxBounds.config.sshConnectTimeoutSeconds).toBe(60);
      expect(maxBounds.config.keepWorkspace).toBe(true);
    }
    const falseKeep = resolveRemoteRunnerConfig(createTempWorkspace(), {
      QA_REMOTE_RUNNER_MODE: 'ssh',
      QA_REMOTE_RUNNER_HOST: 'frankie',
      QA_REMOTE_RUNNER_KEEP_WORKSPACE: 'false',
    });
    expect(falseKeep.ok && falseKeep.active && falseKeep.config.keepWorkspace).toBe(false);

    const invalidEnvMatrix: Array<NodeJS.ProcessEnv> = [
      { QA_REMOTE_RUNNER_MODE: 'ssh', QA_REMOTE_RUNNER_HOST: '   ' },
      { QA_REMOTE_RUNNER_MODE: 'ssh', QA_REMOTE_RUNNER_HOST: 'bad!user@frankie' },
      { QA_REMOTE_RUNNER_MODE: 'ssh', QA_REMOTE_RUNNER_HOST: 'user@-badhost' },
      { QA_REMOTE_RUNNER_MODE: 'ssh', QA_REMOTE_RUNNER_HOST: 'frankie', QA_REMOTE_RUNNER_PORT: '0' },
      { QA_REMOTE_RUNNER_MODE: 'ssh', QA_REMOTE_RUNNER_HOST: 'frankie', QA_REMOTE_RUNNER_PORT: '65536' },
      { QA_REMOTE_RUNNER_MODE: 'ssh', QA_REMOTE_RUNNER_HOST: 'frankie', QA_REMOTE_RUNNER_CONNECT_TIMEOUT: '4' },
      { QA_REMOTE_RUNNER_MODE: 'ssh', QA_REMOTE_RUNNER_HOST: 'frankie', QA_REMOTE_RUNNER_CONNECT_TIMEOUT: '61' },
      { QA_REMOTE_RUNNER_MODE: 'ssh', QA_REMOTE_RUNNER_HOST: 'frankie', QA_REMOTE_RUNNER_BASE_DIR: '/' },
      { QA_REMOTE_RUNNER_MODE: 'ssh', QA_REMOTE_RUNNER_HOST: 'frankie', QA_REMOTE_RUNNER_BASE_DIR: '/tmp/a/.' },
    ];
    for (const badEnv of invalidEnvMatrix) {
      expect(resolveRemoteRunnerConfig(createTempWorkspace(), badEnv).ok).toBe(false);
    }

    // 2. Hardened SSH args presence vs omission (port, identityFile, knownHostsFile)
    const minimalCfg: ResolvedRemoteRunnerConfig = {
      mode: 'ssh',
      host: 'frankie',
      remoteBaseDir: '/tmp/qa-11x-remote',
      syncMethod: 'tar',
      keepWorkspace: false,
      sshConnectTimeoutSeconds: 15,
      strictHostKeyChecking: 'yes',
      source: 'env',
    };
    const minArgs = buildHardenedSshArgs(minimalCfg, ['echo', 'ok']);
    expect(minArgs).not.toContain('-p');
    expect(minArgs).not.toContain('-i');
    expect(minArgs.some((a) => a.startsWith('UserKnownHostsFile='))).toBe(false);
    const fullArgs = buildHardenedSshArgs(
      { ...minimalCfg, port: 2222, identityFile: '/tmp/id', knownHostsFile: '/tmp/kh' },
      ['echo']
    );
    expect(fullArgs).toContain('-p');
    expect(fullArgs).toContain('2222');
    expect(fullArgs).toContain('-i');
    expect(fullArgs).toContain('/tmp/id');
    expect(fullArgs).toContain('UserKnownHostsFile=/tmp/kh');
    const minRsyncCmd = buildRsyncSshCommand(minimalCfg);
    expect(minRsyncCmd).not.toContain('-p ');
    expect(minRsyncCmd).not.toContain('-i ');
    expect(minRsyncCmd).not.toContain('UserKnownHostsFile=');
    const fullRsyncCmd = buildRsyncSshCommand({
      ...minimalCfg,
      port: 2222,
      identityFile: '/tmp/id',
      knownHostsFile: '/tmp/kh',
    });
    expect(fullRsyncCmd).toContain('-p 2222');
    expect(fullRsyncCmd).toContain('-i /tmp/id');
    expect(fullRsyncCmd).toContain('UserKnownHostsFile=/tmp/kh');

    // 3. SEC-06 exclusions & allowlisted harvest edge cases
    expect(isSyncExcludedRelativePath('.agents/.qa-evidence.json')).toBe(true);
    expect(isSyncExcludedRelativePath('.agents/ACTIVE_TASK.md')).toBe(true);
    expect(isSyncExcludedRelativePath('.agents/skills/qa-11x-architect/SKILL.md')).toBe(false);
    expect(isSyncExcludedRelativePath('sub/..')).toBe(true);
    expect(isSyncExcludedRelativePath('id_ecdsa.pub')).toBe(true);
    expect(isSyncExcludedRelativePath('credentials.json')).toBe(true);
    expect(isSyncExcludedRelativePath('keystore.p12')).toBe(true);
    expect(isSyncExcludedRelativePath('.netrc')).toBe(true);
    expect(isSyncExcludedRelativePath('.pypirc')).toBe(true);

    expect(isAllowedHarvestPath('')).toBe(false);
    expect(isAllowedHarvestPath('.agents/.cache/coverage/')).toBe(false);
    expect(isAllowedHarvestPath('.agents/.cache/coverage/a\0b.xml')).toBe(false);
    expect(isAllowedHarvestPath('.agents/.cache/sarif/not-sarif.json')).toBe(false);
    expect(isAllowedHarvestPath('./.agents/.cache/coverage/x.xml')).toBe(true);
    expect(isAllowedHarvestPath('.agents\\.cache\\coverage\\x.xml')).toBe(true);
    expect(isAllowedHarvestPath('INVALID/coverage.xml')).toBe(false);

    // 4. Tar listing exact boundaries & malformed tokens
    const exactMaxFile = validateHarvestTarListing(
      `-rw-r--r-- u/u ${MAX_HARVEST_FILE_BYTES} 2026-12-31 12:00:59 .agents/.cache/coverage/max.xml`
    );
    expect(exactMaxFile.ok).toBe(true);
    const badTarLines = [
      'xrw-r--r-- u/u 10 2026-12-31 12:00 .agents/.cache/coverage/a.xml',
      '-rw-r--r-- u/u abc 2026-12-31 12:00 .agents/.cache/coverage/a.xml',
      '-rw-r--r-- u/u 10 2026-1-1 12:00 .agents/.cache/coverage/a.xml',
      '-rw-r--r-- u/u 10 2026-12-31 12:0 .agents/.cache/coverage/a.xml',
      '-rw-r--r-- u/u 10 2026-12-31 12:00 .agents/.cache/coverage/a -> b',
      'drwxr-xr-x u/u 0 2026-12-31 12:00 /abs/dir',
    ];
    for (const line of badTarLines) {
      expect(validateHarvestTarListing(line).ok).toBe(false);
    }

    // 5. Git ls-files dedup, sorting, missing file skip, and exact options
    const gitWs = createTempWorkspace();
    fs.mkdirSync(path.join(gitWs, '.git'));
    fs.writeFileSync(path.join(gitWs, 'src', 'a.ts'), 'export const a = 1;\n', 'utf8');
    fs.writeFileSync(path.join(gitWs, 'src', 'z.ts'), 'export const z = 2;\n', 'utf8');
    let capturedGitArgs: readonly string[] = [];
    let capturedGitOpts: Record<string, unknown> = {};
    const dedup = collectSafeLocalSyncFiles(
      gitWs,
      ((_bin: string, args: readonly string[], opts: Record<string, unknown>) => {
        capturedGitArgs = args;
        capturedGitOpts = opts;
        return 'src/z.ts\0src/a.ts\0src/a.ts\0src/nonexistent.ts\0';
      }) as unknown as typeof execFileSync
    );
    expect(dedup.ok).toBe(true);
    if (dedup.ok) {
      expect(dedup.files).toEqual(['src/a.ts', 'src/z.ts']);
    }
    expect(capturedGitArgs).toContain('ls-files');
    expect(capturedGitOpts.cwd).toBe(gitWs);
    expect(capturedGitOpts.encoding).toBe('utf8');

    // 6. Error classification & probeRemoteRunnerHealth exact fields (EN/ES, tar vs rsync)
    expect(classifySshTransportError('', 124)).toContain('exit 124');
    expect(classifySshTransportError('REMOTE HOST IDENTIFICATION HAS CHANGED', 255)).toContain('[REMOTE-SSH-HOSTKEY]');
    expect(classifySshTransportError('Connection timed out', 255)).toContain('[REMOTE-SSH-UNREACHABLE]');
    expect(classifySshTransportError('Operation timed out', 255)).toContain('[REMOTE-SSH-UNREACHABLE]');
    expect(classifySshTransportError('No route to host', 255)).toContain('[REMOTE-SSH-UNREACHABLE]');

    const rsyncOkProbe = probeRemoteRunnerHealth(
      { ...minimalCfg, syncMethod: 'rsync' },
      {
        execFileSyncFn: (() =>
          'DOCKER_VERSION=Docker version 28.1.0\nDOCKER_INFO_OK=1\nMAKE_OK=1\nTAR_OK=1\nRSYNC_OK=1\n') as unknown as typeof execFileSync,
        lang: 'es',
      }
    );
    expect(rsyncOkProbe.remote_docker_version).toBe('Docker version 28.1.0');
    expect(rsyncOkProbe.remote_rsync_ok).toBe(true);
    expect(rsyncOkProbe.warnings).toEqual([]);

    const esRsyncMissing = probeRemoteRunnerHealth(
      { ...minimalCfg, syncMethod: 'rsync' },
      {
        execFileSyncFn: (() => 'DOCKER_INFO_OK=1\nMAKE_OK=0\nTAR_OK=0\nRSYNC_OK=0\n') as unknown as typeof execFileSync,
        lang: 'es',
      }
    );
    expect(esRsyncMissing.remote_docker_version).toBeNull();
    expect(esRsyncMissing.warnings).toEqual([
      'No se detectó GNU make en el runner remoto SSH.',
      'No se detectó tar POSIX en el runner remoto SSH (requerido para recolectar evidencias).',
      'No se detectó rsync en el runner remoto SSH (requerido cuando syncMethod=rsync).',
    ]);

    const tarFailProbe = probeRemoteRunnerHealth(minimalCfg, {
      execFileSyncFn: () => {
        const err = Object.assign(new Error('boom'), { status: 124, stderr: 'timed out' });
        throw err;
      },
      lang: 'en',
    });
    expect(tarFailProbe.remote_rsync_ok).toBeNull();
    expect(tarFailProbe.error).toContain('[REMOTE-SSH-TIMEOUT]');

    const rsyncFailProbe = probeRemoteRunnerHealth(
      { ...minimalCfg, syncMethod: 'rsync' },
      {
        execFileSyncFn: () => {
          throw new Error('offline');
        },
        lang: 'en',
      }
    );
    expect(rsyncFailProbe.remote_rsync_ok).toBe(false);

    // 7. executeRemoteWorkspaceQa passes bounded timeouts, QA_OFFLINE, and handles pre-aborted AbortSignal
    let seenRunTimeout = 0;
    let seenHarvestTimeout = 0;
    const ws = createTempWorkspace();
    const resCheck = await executeRemoteWorkspaceQa({
      config: minimalCfg,
      resolvedPath: ws,
      stage: 'unit',
      makeTarget: 'qa-unit',
      timeoutSeconds: 120,
      startTime: Date.now(),
      deps: {
        syncWorkspaceFn: () => Promise.resolve({ exitCode: 0, stdout: '', stderr: '' }),
        runRemoteStageFn: (step) => {
          seenRunTimeout = step.timeoutMs;
          return Promise.resolve({
            exitCode: 0,
            stdout: '3 passed in 0.1s\nAll files | 100.00 | 100.00 | 100.00 | 100.00 |\n',
            stderr: '',
          });
        },
        harvestEvidenceFn: (step) => {
          seenHarvestTimeout = step.timeoutMs;
          return Promise.resolve([]);
        },
        cleanupRemoteFn: () => Promise.resolve(),
      },
      finalizeResult: (p) => p,
    });
    expect(resCheck.status).toBe('PASSED');
    expect(seenRunTimeout).toBeGreaterThanOrEqual(1000);
    expect(seenRunTimeout).toBeLessThanOrEqual(120_000);
    expect(seenHarvestTimeout).toBe(60_000);

    const abortedController = new AbortController();
    abortedController.abort();
    const abortedRes = await runEphemeralQa(ws, 'unit', 30, {
      signal: abortedController.signal,
      remoteRunner: {
        env: { QA_REMOTE_RUNNER_MODE: 'ssh', QA_REMOTE_RUNNER_HOST: 'frankie' },
        cleanupRemoteFn: () => Promise.resolve(),
      },
    });
    expect(abortedRes.status).toBe('FAILED');
    expect(abortedRes.exit_code).toBe(124);
  });
});
