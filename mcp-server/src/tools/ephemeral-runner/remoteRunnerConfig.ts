// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import type { execFile, execFileSync } from 'node:child_process';
import { readStatNoFollow } from '../../security/pathRealResolver.js';
import { readQa11xConfig } from '../../services/qa11xConfig.js';
import type {
  RemoteHostKeyChecking,
  RemoteRunnerMode,
  RemoteRunnerSyncMethod,
} from '../../types.js';

export const DEFAULT_REMOTE_BASE_DIR = '/tmp/qa-11x-remote';
export const DEFAULT_SSH_CONNECT_TIMEOUT_SECONDS = 15;
export const MIN_SSH_CONNECT_TIMEOUT_SECONDS = 5;
export const MAX_SSH_CONNECT_TIMEOUT_SECONDS = 60;
export const MIN_SSH_PORT = 1;
export const MAX_SSH_PORT = 65535;

const SAFE_HOST_TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const SAFE_USER_TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const SAFE_REMOTE_BASE_DIR_RE = /^\/[A-Za-z0-9._/-]{1,179}$/;
const MAX_SSH_HOST_LENGTH = 128;

const ALLOWED_MODES = new Set<string>(['off', 'ssh', 'auto']);
const ALLOWED_SYNC_METHODS = new Set<string>(['tar', 'rsync']);
const ALLOWED_HOST_KEY_MODES = new Set<string>(['yes', 'accept-new']);

const ALLOWED_CONFIG_KEYS = new Set<string>([
  'mode',
  'host',
  'port',
  'remoteBaseDir',
  'syncMethod',
  'keepWorkspace',
  'sshConnectTimeoutSeconds',
  'strictHostKeyChecking',
]);

export const FORBIDDEN_REMOTE_CONFIG_KEYS = new Set<string>([
  'password',
  'passphrase',
  'privateKey',
  'private_key',
  'identityFile',
  'identity_file',
  'preCommand',
  'postCommand',
  'sshOptions',
  'proxyCommand',
]);

const REMOTE_CONFIG_PREFIX = '[REMOTE-SSH-CONFIG]';

export interface ResolvedRemoteRunnerConfig {
  readonly mode: 'ssh' | 'auto';
  readonly host: string;
  readonly port?: number;
  readonly remoteBaseDir: string;
  readonly syncMethod: RemoteRunnerSyncMethod;
  readonly keepWorkspace: boolean;
  readonly sshConnectTimeoutSeconds: number;
  readonly strictHostKeyChecking: RemoteHostKeyChecking;
  readonly identityFile?: string;
  readonly knownHostsFile?: string;
  readonly source: 'env' | 'config' | 'merged';
}

export interface RemoteCmdOutcome {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
}

export interface RemoteSyncStepInput {
  readonly config: ResolvedRemoteRunnerConfig;
  readonly resolvedPath: string;
  readonly remoteRunDir: string;
  readonly files: readonly string[];
  readonly timeoutMs: number;
  readonly signal?: AbortSignal;
  readonly sshBinary?: string;
  readonly rsyncBinary?: string;
}

export interface RemoteExecStepInput {
  readonly config: ResolvedRemoteRunnerConfig;
  readonly remoteRunDir: string;
  readonly remoteLockDir: string;
  readonly makeTarget: string;
  readonly qaOffline: boolean;
  readonly timeoutMs: number;
  readonly signal?: AbortSignal;
  readonly sshBinary?: string;
}

export interface RemoteHarvestStepInput {
  readonly config: ResolvedRemoteRunnerConfig;
  readonly resolvedPath: string;
  readonly remoteRunDir: string;
  readonly stage: string;
  readonly timeoutMs: number;
  readonly sshBinary?: string;
}

export interface RemoteCleanupStepInput {
  readonly config: ResolvedRemoteRunnerConfig;
  readonly remoteRunDir: string;
  readonly sshBinary?: string;
}

export interface RemoteWorkspaceRunnerDeps {
  readonly env?: NodeJS.ProcessEnv;
  readonly execFileFn?: typeof execFile;
  readonly execFileSyncFn?: typeof execFileSync;
  readonly localDockerProbeFn?: () => boolean;
  readonly sshBinary?: string;
  readonly rsyncBinary?: string;
  readonly syncWorkspaceFn?: (input: RemoteSyncStepInput) => Promise<RemoteCmdOutcome>;
  readonly runRemoteStageFn?: (input: RemoteExecStepInput) => Promise<RemoteCmdOutcome>;
  readonly harvestEvidenceFn?: (input: RemoteHarvestStepInput) => Promise<string[]>;
  readonly cleanupRemoteFn?: (input: RemoteCleanupStepInput) => Promise<void>;
}

export type RemoteRunnerResolution =
  | { readonly ok: true; readonly active: false; readonly mode: 'off' }
  | { readonly ok: true; readonly active: true; readonly config: ResolvedRemoteRunnerConfig }
  | { readonly ok: false; readonly reason: string };

type FieldResult<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly reason: string };

function okField<T>(value: T): FieldResult<T> {
  return { ok: true, value };
}

function errField<T>(reason: string): FieldResult<T> {
  return { ok: false, reason };
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function validateRawRemoteConfigObject(rawValue: unknown): FieldResult<Record<string, unknown> | null> {
  if (rawValue === undefined) {
    return okField(null);
  }
  if (!isPlainRecord(rawValue)) {
    return errField(`${REMOTE_CONFIG_PREFIX} .qa-11x.json#remoteRunner must be an object.`);
  }
  for (const key of Object.keys(rawValue)) {
    if (FORBIDDEN_REMOTE_CONFIG_KEYS.has(key)) {
      return errField(
        `${REMOTE_CONFIG_PREFIX} Forbidden credential/hook key '${key}' in .qa-11x.json#remoteRunner.`
      );
    }
    if (!ALLOWED_CONFIG_KEYS.has(key)) {
      return errField(`${REMOTE_CONFIG_PREFIX} Unsupported key '${key}' in .qa-11x.json#remoteRunner.`);
    }
  }
  return okField(rawValue);
}

function readEnvTrimmed(env: NodeJS.ProcessEnv, key: string): string | undefined {
  const value = env[key];
  if (typeof value !== 'string') {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function parseModeValue(raw: unknown, origin: string): FieldResult<RemoteRunnerMode> {
  if (raw === undefined) {
    return okField('off');
  }
  if (typeof raw !== 'string' || !ALLOWED_MODES.has(raw.trim().toLowerCase())) {
    return errField(`${REMOTE_CONFIG_PREFIX} Invalid mode in ${origin}; expected off | ssh | auto.`);
  }
  return okField(raw.trim().toLowerCase() as RemoteRunnerMode);
}

function isValidSshHostToken(candidate: string): boolean {
  if (candidate.length === 0 || candidate.length > MAX_SSH_HOST_LENGTH) {
    return false;
  }
  const atIdx = candidate.indexOf('@');
  if (atIdx < 0) {
    return SAFE_HOST_TOKEN_RE.test(candidate);
  }
  if (candidate.indexOf('@', atIdx + 1) >= 0) {
    return false;
  }
  return (
    SAFE_USER_TOKEN_RE.test(candidate.slice(0, atIdx)) &&
    SAFE_HOST_TOKEN_RE.test(candidate.slice(atIdx + 1))
  );
}

function parseHostValue(raw: unknown): FieldResult<string> {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    return errField(`${REMOTE_CONFIG_PREFIX} Missing remote SSH host (QA_REMOTE_RUNNER_HOST or remoteRunner.host).`);
  }
  const candidate = raw.trim();
  if (!isValidSshHostToken(candidate)) {
    return errField(
      `${REMOTE_CONFIG_PREFIX} Invalid SSH host '${candidate}'; only alphanumeric/._-@ host aliases without leading '-' are allowed.`
    );
  }
  return okField(candidate);
}

function toStrictInteger(raw: unknown): number {
  if (typeof raw === 'number') {
    return raw;
  }
  if (typeof raw === 'string' && /^\d+$/.test(raw)) {
    return Number(raw);
  }
  return Number.NaN;
}

function parseBoundedInteger(input: {
  readonly raw: unknown;
  readonly label: string;
  readonly min: number;
  readonly max: number;
  readonly fallback?: number;
}): FieldResult<number | undefined> {
  const { raw, label, min, max, fallback } = input;
  if (raw === undefined) {
    return okField(fallback);
  }
  const numeric = toStrictInteger(raw);
  if (!Number.isInteger(numeric) || numeric < min || numeric > max) {
    return errField(`${REMOTE_CONFIG_PREFIX} Invalid ${label}; expected integer in ${min}..${max}.`);
  }
  return okField(numeric);
}

function stripTrailingSlashes(rawPath: string): string {
  let end = rawPath.length;
  while (end > 1 && rawPath.charAt(end - 1) === '/') {
    end -= 1;
  }
  return rawPath.slice(0, end);
}

function parseRemoteBaseDir(raw: unknown): FieldResult<string> {
  if (raw === undefined) {
    return okField(DEFAULT_REMOTE_BASE_DIR);
  }
  if (typeof raw !== 'string') {
    return errField(`${REMOTE_CONFIG_PREFIX} Invalid remoteBaseDir; expected absolute POSIX path.`);
  }
  const trimmed = stripTrailingSlashes(raw.trim());
  const segments = trimmed.split('/');
  if (!SAFE_REMOTE_BASE_DIR_RE.test(trimmed) || segments.includes('..') || segments.includes('.')) {
    return errField(
      `${REMOTE_CONFIG_PREFIX} Unsafe remoteBaseDir '${raw}'; expected absolute POSIX path without '..' or shell characters.`
    );
  }
  return okField(trimmed);
}

function parseSyncMethod(raw: unknown): FieldResult<RemoteRunnerSyncMethod> {
  if (raw === undefined) {
    return okField('tar');
  }
  if (typeof raw !== 'string' || !ALLOWED_SYNC_METHODS.has(raw.trim().toLowerCase())) {
    return errField(`${REMOTE_CONFIG_PREFIX} Invalid syncMethod; expected tar | rsync.`);
  }
  return okField(raw.trim().toLowerCase() as RemoteRunnerSyncMethod);
}

function parseHostKeyChecking(raw: unknown): FieldResult<RemoteHostKeyChecking> {
  if (raw === undefined) {
    return okField('yes');
  }
  if (typeof raw !== 'string' || !ALLOWED_HOST_KEY_MODES.has(raw.trim().toLowerCase())) {
    return errField(
      `${REMOTE_CONFIG_PREFIX} Invalid strictHostKeyChecking; only 'yes' or 'accept-new' are allowed (fail-closed).`
    );
  }
  return okField(raw.trim().toLowerCase() as RemoteHostKeyChecking);
}

function parseKeepWorkspace(envRaw: string | undefined, cfgRaw: unknown): FieldResult<boolean> {
  if (envRaw !== undefined) {
    const norm = envRaw.toLowerCase();
    if (norm === '1' || norm === 'true') return okField(true);
    if (norm === '0' || norm === 'false') return okField(false);
    return errField(`${REMOTE_CONFIG_PREFIX} Invalid QA_REMOTE_RUNNER_KEEP_WORKSPACE; expected 0|1|true|false.`);
  }
  if (cfgRaw === undefined) return okField(false);
  if (typeof cfgRaw === 'boolean') return okField(cfgRaw);
  return errField(`${REMOTE_CONFIG_PREFIX} Invalid remoteRunner.keepWorkspace; expected boolean.`);
}

function validateEnvLocalFile(raw: string | undefined, envKey: string): FieldResult<string | undefined> {
  if (raw === undefined) {
    return okField(undefined);
  }
  if (/[\0\r\n]/.test(raw)) {
    return errField(`${REMOTE_CONFIG_PREFIX} Invalid control character in ${envKey}.`);
  }
  const st = readStatNoFollow(raw);
  if (!st || !st.isFile()) {
    return errField(`${REMOTE_CONFIG_PREFIX} ${envKey} must point to an existing regular non-symlink file.`);
  }
  return okField(raw);
}

function detectConfigSource(
  env: NodeJS.ProcessEnv,
  cfgRecord: Record<string, unknown> | null
): 'env' | 'config' | 'merged' {
  const hasEnv = [
    'QA_REMOTE_RUNNER_MODE',
    'QA_REMOTE_RUNNER_HOST',
    'QA_REMOTE_RUNNER_PORT',
    'QA_REMOTE_RUNNER_BASE_DIR',
    'QA_REMOTE_RUNNER_SYNC_METHOD',
    'QA_REMOTE_RUNNER_KEEP_WORKSPACE',
    'QA_REMOTE_RUNNER_CONNECT_TIMEOUT',
    'QA_REMOTE_RUNNER_STRICT_HOST_KEY_CHECKING',
    'QA_REMOTE_RUNNER_IDENTITY_FILE',
    'QA_REMOTE_RUNNER_KNOWN_HOSTS',
  ].some((key) => readEnvTrimmed(env, key) !== undefined);
  if (hasEnv && cfgRecord !== null) return 'merged';
  return hasEnv ? 'env' : 'config';
}

interface ParsedPortAndBase {
  readonly port?: number;
  readonly remoteBaseDir: string;
}

function parsePortAndBaseDir(
  env: NodeJS.ProcessEnv,
  cfgRecord: Record<string, unknown> | null
): FieldResult<ParsedPortAndBase> {
  const portRes = parseBoundedInteger({
    raw: readEnvTrimmed(env, 'QA_REMOTE_RUNNER_PORT') ?? cfgRecord?.port,
    label: 'port',
    min: MIN_SSH_PORT,
    max: MAX_SSH_PORT,
  });
  if (!portRes.ok) return portRes;

  const baseRes = parseRemoteBaseDir(
    readEnvTrimmed(env, 'QA_REMOTE_RUNNER_BASE_DIR') ?? cfgRecord?.remoteBaseDir
  );
  if (!baseRes.ok) return baseRes;

  return okField({
    ...(portRes.value !== undefined ? { port: portRes.value } : {}),
    remoteBaseDir: baseRes.value,
  });
}

interface ParsedSyncAndTimeout {
  readonly syncMethod: RemoteRunnerSyncMethod;
  readonly keepWorkspace: boolean;
  readonly sshConnectTimeoutSeconds: number;
}

function parseSyncAndTimeout(
  env: NodeJS.ProcessEnv,
  cfgRecord: Record<string, unknown> | null
): FieldResult<ParsedSyncAndTimeout> {
  const syncRes = parseSyncMethod(
    readEnvTrimmed(env, 'QA_REMOTE_RUNNER_SYNC_METHOD') ?? cfgRecord?.syncMethod
  );
  if (!syncRes.ok) return syncRes;

  const keepRes = parseKeepWorkspace(
    readEnvTrimmed(env, 'QA_REMOTE_RUNNER_KEEP_WORKSPACE'),
    cfgRecord?.keepWorkspace
  );
  if (!keepRes.ok) return keepRes;

  const timeoutRes = parseBoundedInteger({
    raw: readEnvTrimmed(env, 'QA_REMOTE_RUNNER_CONNECT_TIMEOUT') ?? cfgRecord?.sshConnectTimeoutSeconds,
    label: 'sshConnectTimeoutSeconds',
    min: MIN_SSH_CONNECT_TIMEOUT_SECONDS,
    max: MAX_SSH_CONNECT_TIMEOUT_SECONDS,
    fallback: DEFAULT_SSH_CONNECT_TIMEOUT_SECONDS,
  });
  if (!timeoutRes.ok) return timeoutRes;

  return okField({
    syncMethod: syncRes.value,
    keepWorkspace: keepRes.value,
    sshConnectTimeoutSeconds: timeoutRes.value ?? DEFAULT_SSH_CONNECT_TIMEOUT_SECONDS,
  });
}

interface ParsedSecurityFields {
  readonly strictHostKeyChecking: RemoteHostKeyChecking;
  readonly identityFile?: string;
  readonly knownHostsFile?: string;
}

function parseSecurityFields(
  env: NodeJS.ProcessEnv,
  cfgRecord: Record<string, unknown> | null
): FieldResult<ParsedSecurityFields> {
  const hostKeyRes = parseHostKeyChecking(
    readEnvTrimmed(env, 'QA_REMOTE_RUNNER_STRICT_HOST_KEY_CHECKING') ?? cfgRecord?.strictHostKeyChecking
  );
  if (!hostKeyRes.ok) return hostKeyRes;

  const idRes = validateEnvLocalFile(
    readEnvTrimmed(env, 'QA_REMOTE_RUNNER_IDENTITY_FILE'),
    'QA_REMOTE_RUNNER_IDENTITY_FILE'
  );
  if (!idRes.ok) return idRes;

  const khRes = validateEnvLocalFile(
    readEnvTrimmed(env, 'QA_REMOTE_RUNNER_KNOWN_HOSTS'),
    'QA_REMOTE_RUNNER_KNOWN_HOSTS'
  );
  if (!khRes.ok) return khRes;

  return okField({
    strictHostKeyChecking: hostKeyRes.value,
    ...(idRes.value !== undefined ? { identityFile: idRes.value } : {}),
    ...(khRes.value !== undefined ? { knownHostsFile: khRes.value } : {}),
  });
}

function validateActiveRemoteFields(input: {
  readonly mode: 'ssh' | 'auto';
  readonly env: NodeJS.ProcessEnv;
  readonly cfgRecord: Record<string, unknown> | null;
}): RemoteRunnerResolution {
  const { mode, env, cfgRecord } = input;
  const hostRes = parseHostValue(readEnvTrimmed(env, 'QA_REMOTE_RUNNER_HOST') ?? cfgRecord?.host);
  if (!hostRes.ok) return { ok: false, reason: hostRes.reason };

  const portBaseRes = parsePortAndBaseDir(env, cfgRecord);
  if (!portBaseRes.ok) return { ok: false, reason: portBaseRes.reason };

  const syncTimeRes = parseSyncAndTimeout(env, cfgRecord);
  if (!syncTimeRes.ok) return { ok: false, reason: syncTimeRes.reason };

  const securityRes = parseSecurityFields(env, cfgRecord);
  if (!securityRes.ok) return { ok: false, reason: securityRes.reason };

  return {
    ok: true,
    active: true,
    config: {
      mode,
      host: hostRes.value,
      ...portBaseRes.value,
      ...syncTimeRes.value,
      ...securityRes.value,
      source: detectConfigSource(env, cfgRecord),
    },
  };
}

export function resolveRemoteRunnerConfig(
  projectPath: string,
  env: NodeJS.ProcessEnv = process.env
): RemoteRunnerResolution {
  const loaded = readQa11xConfig(projectPath);
  const rawCheck = validateRawRemoteConfigObject(loaded.raw?.remoteRunner);
  if (!rawCheck.ok) {
    return { ok: false, reason: rawCheck.reason };
  }
  const cfgRecord = rawCheck.value;
  if (cfgRecord?.strictHostKeyChecking !== undefined) {
    const cfgHostKey = parseHostKeyChecking(cfgRecord.strictHostKeyChecking);
    if (!cfgHostKey.ok) {
      return { ok: false, reason: cfgHostKey.reason };
    }
  }
  const envMode = readEnvTrimmed(env, 'QA_REMOTE_RUNNER_MODE');
  const parsedMode =
    envMode !== undefined
      ? parseModeValue(envMode, 'QA_REMOTE_RUNNER_MODE')
      : parseModeValue(cfgRecord?.mode, '.qa-11x.json#remoteRunner.mode');
  if (!parsedMode.ok) {
    return { ok: false, reason: parsedMode.reason };
  }
  if (parsedMode.value === 'off') {
    return { ok: true, active: false, mode: 'off' };
  }
  return validateActiveRemoteFields({ mode: parsedMode.value, env, cfgRecord });
}
