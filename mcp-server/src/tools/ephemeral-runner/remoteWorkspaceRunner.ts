// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { execFileSync, spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { parseQaOutput } from '../../parsers/output-parsers.js';
import { redactSecretsOnly } from '../../security/secretRedactor.js';
import type { QaExecutionResult } from '../../types.js';
import { resolveOfflineMode } from '../../utils/dockerExec.js';
import { reportDebugCatchError } from '../../utils/diagnosticFormatter.js';
import {
  buildStructuredFailureResult,
  ensureCoverageCacheDir,
  harvestCoverageForStage,
  MAX_EXEC_BUFFER_BYTES,
  resolveSafeCacheTarget,
  STATUS_FAILED,
} from './coverageHarvest.js';
import {
  resolveRemoteRunnerConfig,
  type RemoteCleanupStepInput,
  type RemoteCmdOutcome,
  type RemoteExecStepInput,
  type RemoteHarvestStepInput,
  type RemoteSyncStepInput,
  type RemoteWorkspaceRunnerDeps,
  type ResolvedRemoteRunnerConfig,
} from './remoteRunnerConfig.js';
import {
  buildHardenedSshArgs,
  buildRsyncSshCommand,
  classifySshTransportError,
  collectSafeLocalSyncFiles,
  REMOTE_CLEANUP_SCRIPT,
  REMOTE_EXEC_STAGE_SCRIPT,
  REMOTE_HARVEST_ALLOWLIST_PATHS,
  REMOTE_HARVEST_SCRIPT,
  RSYNC_BINARY,
  RSYNC_MANDATORY_EXCLUDES,
  SAFE_MAKE_TARGET_RE,
  SSH_BINARY,
  TAR_BINARY,
  validateHarvestTarListing,
} from './remoteSshTransport.js';

export type {
  RemoteCleanupStepInput,
  RemoteCmdOutcome,
  RemoteExecStepInput,
  RemoteHarvestStepInput,
  RemoteSyncStepInput,
  RemoteWorkspaceRunnerDeps,
};

export interface RemoteStageExecutionInput {
  readonly config: ResolvedRemoteRunnerConfig;
  readonly resolvedPath: string;
  readonly stage: string;
  readonly makeTarget: string;
  readonly timeoutSeconds: number;
  readonly startTime: number;
  readonly signal?: AbortSignal;
  readonly deps?: RemoteWorkspaceRunnerDeps;
  readonly finalizeResult: (parsed: QaExecutionResult) => QaExecutionResult;
}

const CLEANUP_TIMEOUT_MS = 20_000;
const HARVEST_MIN_TIMEOUT_MS = 15_000;
const LOCAL_DOCKER_PROBE_TIMEOUT_MS = 2_000;

export function defaultIsLocalDockerReachable(
  execSyncFn: typeof execFileSync = execFileSync
): boolean {
  try {
    execSyncFn('docker', ['info'], {
      timeout: LOCAL_DOCKER_PROBE_TIMEOUT_MS,
      stdio: ['ignore', 'ignore', 'ignore'],
    });
    return true;
  } catch {
    return false;
  }
}

export function computeRemoteRunDirectory(
  config: ResolvedRemoteRunnerConfig,
  resolvedPath: string
): string {
  if (config.keepWorkspace) {
    const hash = createHash('sha256').update(resolvedPath).digest('hex').slice(0, 16);
    return `${config.remoteBaseDir}/ws-${hash}`;
  }
  const runId = randomBytes(8).toString('hex');
  return `${config.remoteBaseDir}/run-${runId}`;
}

interface SpawnInputOptions {
  readonly binary: string;
  readonly args: readonly string[];
  readonly cwd?: string;
  readonly stdinText?: string;
  readonly stdinFilePath?: string;
  readonly stdoutFilePath?: string;
  readonly timeoutMs: number;
  readonly signal?: AbortSignal;
}

function attachStdoutConsumer(
  child: ReturnType<typeof spawn>,
  stdoutFilePath: string | undefined,
  onText: (chunk: string) => void,
  onBytes: (n: number) => void
): fs.WriteStream | null {
  const outStream = stdoutFilePath ? fs.createWriteStream(stdoutFilePath, { mode: 0o600 }) : null;
  child.stdout?.on('data', (chunk: Buffer) => {
    onBytes(chunk.length);
    if (outStream) {
      outStream.write(chunk);
    } else {
      onText(chunk.toString('utf8'));
    }
  });
  return outStream;
}

function runSpawnWithInput(input: SpawnInputOptions): Promise<RemoteCmdOutcome & { readonly bytesWritten: number }> {
  return new Promise((resolve) => {
    const child = spawn(input.binary, [...input.args], {
      cwd: input.cwd,
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
      signal: input.signal,
    });
    let stdout = '';
    let stderr = '';
    let bytesWritten = 0;
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGTERM');
    }, Math.max(200, input.timeoutMs));

    const outStream = attachStdoutConsumer(
      child,
      input.stdoutFilePath,
      (text) => {
        if (stdout.length < MAX_EXEC_BUFFER_BYTES) stdout += text;
      },
      (n) => {
        bytesWritten += n;
      }
    );
    child.stderr.on('data', (chunk: Buffer) => {
      if (stderr.length < MAX_EXEC_BUFFER_BYTES) stderr += chunk.toString('utf8');
    });
    const finish = (exitCode: number, fallbackErr = ''): void => {
      clearTimeout(timer);
      const outcome = { exitCode, stdout, stderr: stderr || fallbackErr, bytesWritten };
      if (outStream) {
        outStream.end(() => resolve(outcome));
      } else {
        resolve(outcome);
      }
    };
    child.on('error', (err: NodeJS.ErrnoException) => {
      finish(timedOut || err.name === 'AbortError' ? 124 : 255, err.message);
    });
    child.on('close', (code) => {
      finish(timedOut ? 124 : (code ?? 1));
    });
    child.stdin.on('error', () => {
      // Ignore EPIPE/ERR_STREAM_DESTROYED when remote ssh exits before reading stdin
    });
    if (input.stdinFilePath !== undefined) {
      fs.createReadStream(input.stdinFilePath).pipe(child.stdin);
      return;
    }
    if (input.stdinText !== undefined) {
      child.stdin.write(input.stdinText);
    }
    child.stdin.end();
  });
}

async function syncWorkspaceViaTarStream(input: RemoteSyncStepInput): Promise<RemoteCmdOutcome> {
  const sshBinary = input.sshBinary ?? SSH_BINARY;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-sync-'));
  const tarArchive = path.join(tmpDir, 'workspace.tar.gz');
  const fileListPath = path.join(tmpDir, 'files.null');
  try {
    fs.chmodSync(tmpDir, 0o700);
    fs.writeFileSync(fileListPath, input.files.length > 0 ? `${input.files.join('\0')}\0` : '', { mode: 0o600 });
    const pack = await runSpawnWithInput({
      binary: TAR_BINARY,
      args: ['-czf', tarArchive, '--null', '-T', fileListPath],
      cwd: input.resolvedPath,
      timeoutMs: input.timeoutMs,
      signal: input.signal,
    });
    if (pack.exitCode !== 0) {
      return pack;
    }
    const mkdirOutcome = await runSpawnWithInput({
      binary: sshBinary,
      args: buildHardenedSshArgs(input.config, ['sh', '-s', '--', input.remoteRunDir]),
      stdinText: 'set -eu\numask 077\nmkdir -p -- "$1"\n',
      timeoutMs: input.timeoutMs,
      signal: input.signal,
    });
    if (mkdirOutcome.exitCode !== 0) {
      return mkdirOutcome;
    }
    const sshExtractArgs = buildHardenedSshArgs(input.config, [
      TAR_BINARY,
      '-xzf',
      '-',
      '--no-same-owner',
      '--no-same-permissions',
      '-C',
      input.remoteRunDir,
    ]);
    return await runSpawnWithInput({
      binary: sshBinary,
      args: sshExtractArgs,
      stdinFilePath: tarArchive,
      timeoutMs: input.timeoutMs,
      signal: input.signal,
    });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function syncWorkspaceViaRsync(input: RemoteSyncStepInput): Promise<RemoteCmdOutcome> {
  const sshBinary = input.sshBinary ?? SSH_BINARY;
  const rsyncBinary = input.rsyncBinary ?? RSYNC_BINARY;
  const sshTransport = buildRsyncSshCommand(input.config);
  if (!sshTransport) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: '[REMOTE-SSH-CONFIG] Identity or known_hosts path contains characters unsupported by rsync -e; use syncMethod=tar.',
    };
  }
  const mkdirOutcome = await runSpawnWithInput({
    binary: sshBinary,
    args: buildHardenedSshArgs(input.config, ['sh', '-s', '--', input.remoteRunDir]),
    stdinText: 'set -eu\numask 077\nmkdir -p -- "$1"\n',
    timeoutMs: input.timeoutMs,
    signal: input.signal,
  });
  if (mkdirOutcome.exitCode !== 0) {
    return mkdirOutcome;
  }
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-rsync-'));
  const excludeFile = path.join(tmpDir, 'excludes.txt');
  try {
    fs.chmodSync(tmpDir, 0o700);
    fs.writeFileSync(excludeFile, `${RSYNC_MANDATORY_EXCLUDES.join('\n')}\n`, { mode: 0o600 });
    return await runSpawnWithInput({
      binary: rsyncBinary,
      args: [
        '-az',
        '--delete',
        '--safe-links',
        '--protect-args',
        `--exclude-from=${excludeFile}`,
        '-e',
        sshTransport,
        `${input.resolvedPath}/`,
        `${input.config.host}:${input.remoteRunDir}/`,
      ],
      cwd: input.resolvedPath,
      timeoutMs: input.timeoutMs,
      signal: input.signal,
    });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function defaultSyncWorkspace(input: RemoteSyncStepInput): Promise<RemoteCmdOutcome> {
  if (input.config.syncMethod === 'rsync') {
    return syncWorkspaceViaRsync(input);
  }
  return syncWorkspaceViaTarStream(input);
}

async function defaultRunRemoteStage(input: RemoteExecStepInput): Promise<RemoteCmdOutcome> {
  const sshBinary = input.sshBinary ?? SSH_BINARY;
  const sshArgs = buildHardenedSshArgs(input.config, [
    'sh',
    '-s',
    '--',
    input.remoteRunDir,
    input.remoteLockDir,
    input.makeTarget,
    input.qaOffline ? '1' : '0',
  ]);
  return runSpawnWithInput({
    binary: sshBinary,
    args: sshArgs,
    stdinText: REMOTE_EXEC_STAGE_SCRIPT,
    timeoutMs: input.timeoutMs,
    signal: input.signal,
  });
}

export function copyValidatedHarvestFiles(
  stagingDir: string,
  resolvedPath: string,
  relFiles: readonly string[]
): string[] {
  const copied: string[] = [];
  for (const relPath of relFiles) {
    const srcPath = resolveSafeCacheTarget(stagingDir, relPath);
    if (!fs.existsSync(srcPath) || !fs.lstatSync(srcPath).isFile()) {
      continue;
    }
    const destPath = resolveSafeCacheTarget(resolvedPath, relPath);
    const parentDir = path.dirname(destPath);
    fs.mkdirSync(parentDir, { recursive: true, mode: 0o700 });
    fs.copyFileSync(srcPath, destPath);
    fs.chmodSync(destPath, 0o600);
    copied.push(relPath);
  }
  return copied;
}

export async function extractValidatedHarvestArchive(input: {
  readonly archivePath: string;
  readonly resolvedPath: string;
  readonly stage: string;
  readonly tarBinary?: string;
}): Promise<string[]> {
  const tarBin = input.tarBinary ?? TAR_BINARY;
  const listOutcome = await runSpawnWithInput({
    binary: tarBin,
    args: ['-tvzf', input.archivePath],
    timeoutMs: HARVEST_MIN_TIMEOUT_MS,
  });
  if (listOutcome.exitCode !== 0) {
    throw new Error(`[REMOTE-HARVEST-SEC] Unable to inspect remote evidence archive: ${listOutcome.stderr}`);
  }
  const validated = validateHarvestTarListing(listOutcome.stdout);
  if (!validated.ok) {
    throw new Error(validated.reason);
  }
  const filePaths = validated.entries.filter((e) => !e.isDirectory).map((e) => e.path);
  if (filePaths.length === 0) {
    return [];
  }
  const stagingDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-harvest-stage-'));
  try {
    fs.chmodSync(stagingDir, 0o700);
    const extract = await runSpawnWithInput({
      binary: tarBin,
      args: ['-xzf', input.archivePath, '--no-same-owner', '--no-same-permissions', '-C', stagingDir],
      timeoutMs: HARVEST_MIN_TIMEOUT_MS,
    });
    if (extract.exitCode !== 0) {
      throw new Error(`[REMOTE-HARVEST-SEC] Failed extracting validated evidence archive: ${extract.stderr}`);
    }
    ensureCoverageCacheDir(input.resolvedPath);
    const copied = copyValidatedHarvestFiles(stagingDir, input.resolvedPath, filePaths);
    harvestCoverageForStage(input.resolvedPath, input.stage);
    return copied;
  } finally {
    fs.rmSync(stagingDir, { recursive: true, force: true });
  }
}

async function defaultHarvestEvidence(input: RemoteHarvestStepInput): Promise<string[]> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-harvest-'));
  const archivePath = path.join(tmpDir, 'evidence.tar.gz');
  try {
    fs.chmodSync(tmpDir, 0o700);
    const sshArgs = buildHardenedSshArgs(input.config, [
      'sh',
      '-s',
      '--',
      input.remoteRunDir,
      ...REMOTE_HARVEST_ALLOWLIST_PATHS,
    ]);
    const pulled = await runSpawnWithInput({
      binary: input.sshBinary ?? SSH_BINARY,
      args: sshArgs,
      stdinText: REMOTE_HARVEST_SCRIPT,
      stdoutFilePath: archivePath,
      timeoutMs: Math.max(HARVEST_MIN_TIMEOUT_MS, input.timeoutMs),
    });
    if (pulled.exitCode !== 0 || pulled.bytesWritten === 0) {
      return [];
    }
    return await extractValidatedHarvestArchive({
      archivePath,
      resolvedPath: input.resolvedPath,
      stage: input.stage,
    });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function defaultCleanupRemote(input: RemoteCleanupStepInput): Promise<void> {
  const sshArgs = buildHardenedSshArgs(input.config, [
    'sh',
    '-s',
    '--',
    input.remoteRunDir,
    input.config.keepWorkspace ? '1' : '0',
  ]);
  await runSpawnWithInput({
    binary: input.sshBinary ?? SSH_BINARY,
    args: sshArgs,
    stdinText: REMOTE_CLEANUP_SCRIPT,
    timeoutMs: CLEANUP_TIMEOUT_MS,
  });
}

export type RemoteRoutingDecision =
  | { readonly route: 'local' }
  | { readonly route: 'blocked'; readonly reason: string }
  | { readonly route: 'ssh'; readonly config: ResolvedRemoteRunnerConfig };

export function decideRemoteExecutionRoute(
  resolvedPath: string,
  deps?: RemoteWorkspaceRunnerDeps
): RemoteRoutingDecision {
  const resolution = resolveRemoteRunnerConfig(resolvedPath, deps?.env);
  if (!resolution.ok) {
    return { route: 'blocked', reason: resolution.reason };
  }
  if (!resolution.active) {
    return { route: 'local' };
  }
  if (resolution.config.mode === 'auto') {
    const localProbe = deps?.localDockerProbeFn ?? (() => defaultIsLocalDockerReachable(deps?.execFileSyncFn));
    if (localProbe()) {
      return { route: 'local' };
    }
  }
  return { route: 'ssh', config: resolution.config };
}

function buildRemoteFailure(input: {
  readonly stage: string;
  readonly config: ResolvedRemoteRunnerConfig;
  readonly message: string;
  readonly exitCode: number;
  readonly startTime: number;
}): QaExecutionResult {
  const failed = buildStructuredFailureResult({
    stage: input.stage,
    testName: `qa-${input.stage}:remote-ssh`,
    errorSummary: input.message,
    tailLog: input.message,
    durationMs: Date.now() - input.startTime,
  });
  failed.exit_code = input.exitCode;
  failed.execution_target = {
    mode: 'ssh',
    host_alias: input.config.host,
    sync_method: input.config.syncMethod,
  };
  return failed;
}

function finalizeRemoteQaOutcome(input: {
  readonly config: ResolvedRemoteRunnerConfig;
  readonly stage: string;
  readonly startTime: number;
  readonly remoteOutcome: RemoteCmdOutcome;
  readonly harvestWarning: string;
  readonly finalizeResult: (parsed: QaExecutionResult) => QaExecutionResult;
}): QaExecutionResult {
  const safeStdout = redactSecretsOnly(input.remoteOutcome.stdout);
  const safeStderr = redactSecretsOnly(input.remoteOutcome.stderr);
  const durationMs = Date.now() - input.startTime;
  const parsed = parseQaOutput(safeStdout, safeStderr, input.stage, {
    durationMs,
    exitCode: input.remoteOutcome.exitCode,
  });

  if (
    input.remoteOutcome.exitCode === 124 ||
    input.remoteOutcome.exitCode === 255 ||
    input.remoteOutcome.exitCode === 126
  ) {
    parsed.status = STATUS_FAILED;
    const diag = classifySshTransportError(safeStderr, input.remoteOutcome.exitCode);
    parsed.tail_log = `${diag}\n${parsed.tail_log}`.trim();
  }
  const targetPrefix = `[Remote SSH Runner: ${input.config.host} | sync=${input.config.syncMethod}]`;
  parsed.tail_log = [targetPrefix, input.harvestWarning, parsed.tail_log].filter(Boolean).join('\n').trim();
  parsed.execution_target = {
    mode: 'ssh',
    host_alias: input.config.host,
    sync_method: input.config.syncMethod,
  };
  return input.finalizeResult(parsed);
}

type RemoteRunCycleOutcome =
  | { readonly syncFailed: QaExecutionResult }
  | { readonly remoteOutcome: RemoteCmdOutcome; readonly harvestWarning: string };

async function runHarvestStepSafe(input: {
  readonly harvestFn: (step: RemoteHarvestStepInput) => Promise<string[]>;
  readonly stepInput: RemoteHarvestStepInput;
}): Promise<string> {
  try {
    await input.harvestFn(input.stepInput);
    return '';
  } catch (err: unknown) {
    const rawErr = err instanceof Error ? err.message : String(err);
    reportDebugCatchError('remoteWorkspaceRunner.harvestEvidence', err);
    return `[REMOTE-HARVEST-WARN] ${redactSecretsOnly(rawErr)}`;
  }
}

async function runCleanupStepSafe(
  cleanupFn: (step: RemoteCleanupStepInput) => Promise<void>,
  stepInput: RemoteCleanupStepInput
): Promise<void> {
  try {
    await cleanupFn(stepInput);
  } catch (err: unknown) {
    reportDebugCatchError('remoteWorkspaceRunner.cleanupRemote', err);
  }
}

async function runRemoteCycleWithCleanup(input: {
  readonly stageInput: RemoteStageExecutionInput;
  readonly files: readonly string[];
  readonly remoteRunDir: string;
}): Promise<RemoteRunCycleOutcome> {
  const { config, resolvedPath, stage, makeTarget, timeoutSeconds, startTime, signal, deps } =
    input.stageInput;
  const timeoutMs = timeoutSeconds * 1000;
  const remoteLockDir = `${config.remoteBaseDir}/.locks`;
  const sshBinary = deps?.sshBinary;
  const syncFn = deps?.syncWorkspaceFn ?? defaultSyncWorkspace;
  const runFn = deps?.runRemoteStageFn ?? defaultRunRemoteStage;
  const harvestFn = deps?.harvestEvidenceFn ?? defaultHarvestEvidence;
  const cleanupFn = deps?.cleanupRemoteFn ?? defaultCleanupRemote;

  try {
    const syncOutcome = await syncFn({
      config,
      resolvedPath,
      remoteRunDir: input.remoteRunDir,
      files: input.files,
      timeoutMs,
      signal,
      sshBinary,
      rsyncBinary: deps?.rsyncBinary,
    });
    if (syncOutcome.exitCode !== 0) {
      const diag = classifySshTransportError(syncOutcome.stderr, syncOutcome.exitCode);
      return {
        syncFailed: buildRemoteFailure({
          stage,
          config,
          message: diag,
          exitCode: syncOutcome.exitCode,
          startTime,
        }),
      };
    }

    const remainingMs = Math.max(1000, timeoutMs - (Date.now() - startTime));
    const remoteOutcome = await runFn({
      config,
      remoteRunDir: input.remoteRunDir,
      remoteLockDir,
      makeTarget,
      qaOffline: resolveOfflineMode(),
      timeoutMs: remainingMs,
      signal,
      sshBinary,
    });

    const harvestWarning = await runHarvestStepSafe({
      harvestFn,
      stepInput: {
        config,
        resolvedPath,
        remoteRunDir: input.remoteRunDir,
        stage,
        timeoutMs: Math.max(HARVEST_MIN_TIMEOUT_MS, Math.min(remainingMs, 60_000)),
        sshBinary,
      },
    });
    return { remoteOutcome, harvestWarning };
  } finally {
    await runCleanupStepSafe(cleanupFn, { config, remoteRunDir: input.remoteRunDir, sshBinary });
  }
}

export async function executeRemoteWorkspaceQa(
  input: RemoteStageExecutionInput
): Promise<QaExecutionResult> {
  const { config, resolvedPath, stage, makeTarget, startTime, deps } = input;
  if (!SAFE_MAKE_TARGET_RE.test(makeTarget)) {
    return buildRemoteFailure({
      stage,
      config,
      message: `[REMOTE-SSH-CONFIG] Unsafe make target rejected: ${makeTarget}`,
      exitCode: 2,
      startTime,
    });
  }

  const collected = collectSafeLocalSyncFiles(resolvedPath, deps?.execFileSyncFn);
  if (!collected.ok) {
    return buildRemoteFailure({ stage, config, message: collected.reason, exitCode: 2, startTime });
  }

  const remoteRunDir = computeRemoteRunDirectory(config, resolvedPath);
  const cycle = await runRemoteCycleWithCleanup({
    stageInput: input,
    files: collected.files,
    remoteRunDir,
  });
  if ('syncFailed' in cycle) {
    return cycle.syncFailed;
  }

  return finalizeRemoteQaOutcome({
    config,
    stage,
    startTime,
    remoteOutcome: cycle.remoteOutcome,
    harvestWarning: cycle.harvestWarning,
    finalizeResult: input.finalizeResult,
  });
}
