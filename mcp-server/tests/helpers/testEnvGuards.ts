// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import fs from 'node:fs';
import path from 'node:path';

/** Returns true when executing under UID 0 (where POSIX chmod permission locks do not fail EACCES). */
export function isRunningAsRoot(): boolean {
  return typeof process.getuid === 'function' && process.getuid() === 0;
}

/** Alias indicating POSIX chmod(0o000/0o400/0o500) negative assertions should be skipped under UID 0. */
export function skipIfRoot(): boolean {
  return isRunningAsRoot();
}

/** Resolves an executable `git` binary portably across Linux/macOS/CI paths. */
export function resolveGitBinary(): string {
  const pathEnv = process.env.PATH ?? '';
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, 'git');
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      return candidate;
    } catch {
      // continue scanning PATH
    }
  }
  const fallbacks = ['/usr/bin/git', '/usr/local/bin/git', '/bin/git', '/opt/homebrew/bin/git'];
  return fallbacks.find((candidate) => fs.existsSync(candidate)) ?? 'git';
}
