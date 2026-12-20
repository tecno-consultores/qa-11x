// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { reportDebugCatchError } from './diagnosticFormatter.js';

export const HARDENED_DOCKER_RUN_FLAGS = [
  '--rm',
  '--restart=no',
  '--cap-drop=ALL',
  '--security-opt=no-new-privileges:true',
] as const;

export const DEFAULT_DOCKER_SLOT_CAP = 1;
export const MAX_DOCKER_SLOT_CAP = 4;

/** Non-noisy, deterministic Docker/BuildKit/Compose env for AI token economy (QA-AI-TOKEN-ECON-01). */
export const QUIET_DOCKER_ENV = {
  NO_COLOR: '1',
  TERM: 'dumb',
  BUILDKIT_PROGRESS: 'plain',
  COMPOSE_ANSI: 'never',
} as const;

export interface HardenedDockerRunOptions {
  readonly image: string;
  readonly command: readonly string[];
  readonly mounts?: readonly string[];
  readonly env?: Readonly<Record<string, string>>;
  readonly workdir?: string;
  readonly offline?: boolean;
  readonly readOnly?: boolean;
  readonly tmpfsExec?: boolean;
  readonly uidGid?: string;
  readonly extraFlags?: readonly string[];
}

export function resolveCurrentUidGid(): string {
  const uid = typeof process.getuid === 'function' ? process.getuid() : 1000;
  const gid = typeof process.getgid === 'function' ? process.getgid() : 1000;
  return `${uid}:${gid}`;
}

export function resolveOfflineMode(explicitOffline?: boolean): boolean {
  if (typeof explicitOffline === 'boolean') return explicitOffline;
  const raw = (process.env.QA_OFFLINE ?? '').trim().toLowerCase();
  return raw === '1' || raw === 'true';
}

export function buildHardenedDockerRunArgs(options: HardenedDockerRunOptions): string[] {
  const args: string[] = ['run', ...HARDENED_DOCKER_RUN_FLAGS];
  if (resolveOfflineMode(options.offline)) {
    args.push('--network', 'none');
  }
  if (options.readOnly) {
    args.push('--read-only');
    args.push(
      '--tmpfs',
      options.tmpfsExec ? '/tmp:rw,exec,nosuid,nodev' : '/tmp:rw,noexec,nosuid,nodev'
    );
  }
  args.push('-u', options.uidGid ?? resolveCurrentUidGid());

  const mergedEnv: Record<string, string> = {
    HOME: '/tmp',
    TZ: process.env.TZ ?? 'UTC',
    NO_COLOR: QUIET_DOCKER_ENV.NO_COLOR,
    TERM: QUIET_DOCKER_ENV.TERM,
    ...(resolveOfflineMode(options.offline) ? { QA_OFFLINE: '1' } : {}),
    ...(options.env ?? {}),
  };
  for (const [key, value] of Object.entries(mergedEnv)) {
    args.push('-e', `${key}=${value}`);
  }
  for (const mount of options.mounts ?? []) {
    args.push('-v', mount);
  }
  if (options.workdir) {
    args.push('-w', options.workdir);
  }
  if (options.extraFlags) {
    args.push(...options.extraFlags);
  }
  args.push(options.image, ...options.command);
  return args;
}

export function readLinuxSysfsFileSafe(filePath: string): string | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    return fs.readFileSync(filePath, 'utf8');
  } catch (err: unknown) {
    reportDebugCatchError('dockerExec.readLinuxSysfsFileSafe', err);
    return null;
  }
}

export interface DockerSlotLease {
  readonly lockPath: string;
  readonly slot: number;
  readonly release: () => void;
}

function parseSlotLimit(raw: string | undefined): number {
  const parsed = Number.parseInt(raw ?? '', 10);
  if (!Number.isFinite(parsed) || Number.isNaN(parsed)) return DEFAULT_DOCKER_SLOT_CAP;
  return Math.min(MAX_DOCKER_SLOT_CAP, Math.max(1, parsed));
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err: unknown) {
    return (err as NodeJS.ErrnoException).code === 'EPERM';
  }
}

function lstatSafe(filePath: string): fs.Stats | null {
  try {
    return fs.lstatSync(filePath);
  } catch {
    return null;
  }
}

function unlinkSyncIfSameLock(
  lockPath: string,
  expectedIno: number,
  expectedRaw?: string
): boolean {
  const current = lstatSafe(lockPath);
  if (current === null || current.ino !== expectedIno) return false;
  if (expectedRaw !== undefined && readLinuxSysfsFileSafe(lockPath) !== expectedRaw) return false;
  fs.rmSync(lockPath, { force: true });
  return true;
}

function tryLinkExclusiveLock(lockPath: string, payload: string, slot: number): DockerSlotLease | null {
  const tmpPath = `${lockPath}.${process.pid}.${Date.now()}.${randomBytes(4).toString('hex')}.tmp`;
  try {
    const fd = fs.openSync(tmpPath, 'wx', 0o600);
    let acquiredIno = 0;
    try {
      fs.writeSync(fd, payload);
      acquiredIno = fs.fstatSync(fd).ino;
    } finally {
      fs.closeSync(fd);
    }
    try {
      fs.linkSync(tmpPath, lockPath);
    } finally {
      fs.rmSync(tmpPath, { force: true });
    }
    let released = false;
    return {
      lockPath,
      slot,
      release: () => {
        if (released) return;
        released = true;
        try {
          unlinkSyncIfSameLock(lockPath, acquiredIno, payload);
        } catch (err: unknown) {
          reportDebugCatchError('dockerExec.releaseSlot', err);
        }
      },
    };
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') return null;
    throw err;
  }
}

function clearIfStaleLock(lockPath: string): boolean {
  const statBefore = lstatSafe(lockPath);
  if (statBefore === null || statBefore.isDirectory()) return false;
  const raw = readLinuxSysfsFileSafe(lockPath);
  if (raw === null) return false;
  try {
    const parsed = JSON.parse(raw) as { pid?: unknown };
    if (typeof parsed.pid === 'number' && isProcessAlive(parsed.pid)) {
      return false;
    }
  } catch {
    // Corrupted lock payload: treat as stale
  }
  return unlinkSyncIfSameLock(lockPath, statBefore.ino, raw);
}

export function resolvePrivateDockerLockDir(explicitDir?: string): string {
  const configured = explicitDir ?? process.env.XDG_RUNTIME_DIR;
  if (configured && configured.trim().length > 0) {
    fs.mkdirSync(configured, { recursive: true, mode: 0o700 });
    return configured;
  }
  const uid = typeof process.getuid === 'function' ? process.getuid() : 'default';
  const uidDir = path.join(os.tmpdir(), `qa-11x-docker-locks-${uid}`);
  const st = fs.lstatSync(uidDir, { throwIfNoEntry: false });
  if (st?.isSymbolicLink()) {
    throw new Error(`[SEC-PATH-01] Directorio de lock Docker es un symlink inseguro: ${uidDir}`);
  }
  if (
    st &&
    typeof process.getuid === 'function' &&
    typeof st.uid === 'number' &&
    st.uid !== process.getuid()
  ) {
    throw new Error(`[SEC-PATH-01] Directorio de lock Docker pertenece a otro UID: ${uidDir}`);
  }
  if (!st) {
    fs.mkdirSync(uidDir, { recursive: true, mode: 0o700 });
  }
  try {
    fs.chmodSync(uidDir, 0o700);
  } catch (err: unknown) {
    reportDebugCatchError('dockerExec.resolvePrivateDockerLockDir.chmod', err);
  }
  return uidDir;
}

/**
 * Acquires a serialized Docker execution slot respecting QA_MAX_CONCURRENT_CONTAINERS (default 1).
 */
export function acquireDockerSlotSync(options: {
  readonly stage: string;
  readonly lockDir?: string;
  readonly maxSlots?: number;
}): DockerSlotLease | null {
  const lockDir = resolvePrivateDockerLockDir(options.lockDir);
  const maxSlots =
    typeof options.maxSlots === 'number'
      ? Math.min(MAX_DOCKER_SLOT_CAP, Math.max(1, Math.trunc(options.maxSlots)))
      : parseSlotLimit(process.env.QA_MAX_CONCURRENT_CONTAINERS);
  const payload = JSON.stringify({
    pid: process.pid,
    owner_token: randomBytes(8).toString('hex'),
    stage: options.stage,
    acquired_at_utc: new Date().toISOString(),
  });
  for (let slot = 1; slot <= maxSlots; slot += 1) {
    const lockPath = path.join(lockDir, `qa-11x-docker-slot-${slot}.lock`);
    const lease = tryLinkExclusiveLock(lockPath, payload, slot);
    if (lease) return lease;
    if (clearIfStaleLock(lockPath)) {
      const retry = tryLinkExclusiveLock(lockPath, payload, slot);
      if (retry) return retry;
    }
  }
  return null;
}
