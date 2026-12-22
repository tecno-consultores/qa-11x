// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { assertNotSymlinkPath } from '../src/security/pathRealResolver.js';
import { assertNoSymlinkBetween } from '../src/tools/ecosystem-specs/projectDiscovery.js';

const createdDirs: string[] = [];

function mkTmp(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  createdDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (createdDirs.length > 0) {
    const dir = createdDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('Ola 2B High Fan-In Security Helpers (assertNotSymlinkPath, assertNoSymlinkBetween)', () => {
  it('assertNotSymlinkPath allows regular files/dirs and nonexistent paths, rejects symlinks', () => {
    const root = mkTmp('qa-fanin-sym-');
    const regularFile = path.join(root, 'safe.txt');
    fs.writeFileSync(regularFile, 'ok\n', 'utf8');
    const linkPath = path.join(root, 'link.txt');
    fs.symlinkSync(regularFile, linkPath);

    expect(() => assertNotSymlinkPath(regularFile)).not.toThrow();
    expect(() => assertNotSymlinkPath(path.join(root, 'nonexistent.txt'))).not.toThrow();
    expect(() => assertNotSymlinkPath(linkPath)).toThrow(/symlink|enlace/i);
  });

  it('assertNoSymlinkBetween blocks symlinked intermediate directories and accepts contained real paths', () => {
    const root = mkTmp('qa-fanin-between-');
    const realSub = path.join(root, 'nested', 'dir');
    fs.mkdirSync(realSub, { recursive: true });
    const realFile = path.join(realSub, 'doc.md');
    fs.writeFileSync(realFile, '# ok\n', 'utf8');

    expect(() => assertNoSymlinkBetween(root, realFile)).not.toThrow();

    const outside = mkTmp('qa-fanin-outside-');
    const symDir = path.join(root, 'escape');
    fs.symlinkSync(outside, symDir);
    expect(() => assertNoSymlinkBetween(root, path.join(symDir, 'secret.txt'))).toThrow(
      /symlink|enlace|fuera/i
    );
  });
});
