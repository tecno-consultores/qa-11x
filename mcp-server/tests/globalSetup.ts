// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';

function getLatestTsMtimeMs(dirPath: string): number {
  if (!fs.existsSync(dirPath)) return 0;
  let latest = 0;
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const fullPath = path.join(dirPath, entry.name);
    let mtime = 0;
    if (entry.isDirectory()) {
      mtime = getLatestTsMtimeMs(fullPath);
    } else if (entry.name.endsWith('.ts')) {
      mtime = fs.statSync(fullPath).mtimeMs;
    }
    if (mtime > latest) latest = mtime;
  }
  return latest;
}

function isDirWritable(dirPath: string): boolean {
  try {
    fs.accessSync(dirPath, fs.constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

export default function setup(): void {
  const mcpRoot = fs.existsSync(path.resolve(process.cwd(), 'src', 'index.ts'))
    ? process.cwd()
    : path.resolve(process.cwd(), 'mcp-server');
  const requiredDistFiles = [
    path.join(mcpRoot, 'dist', 'index.js'),
    path.join(mcpRoot, 'dist', 'server.js'),
    path.join(mcpRoot, 'dist', 'cli.js'),
  ];
  const srcLatestMtime = getLatestTsMtimeMs(path.join(mcpRoot, 'src'));
  const pkgMtime = fs.statSync(path.join(mcpRoot, 'package.json')).mtimeMs;
  const minDistMtime = requiredDistFiles.every((f) => fs.existsSync(f))
    ? Math.min(...requiredDistFiles.map((f) => fs.statSync(f).mtimeMs))
    : 0;
  const needsBuild = minDistMtime === 0 || Math.max(srcLatestMtime, pkgMtime) > minDistMtime;
  if (!needsBuild) return;
  if (!isDirWritable(mcpRoot)) {
    if (minDistMtime > 0) return;
    throw new Error(
      `mcp-server/dist is missing on read-only workspace (${mcpRoot}); run 'make build' first.`
    );
  }
  const localTsc = path.join(mcpRoot, 'node_modules', '.bin', 'tsc');
  if (fs.existsSync(localTsc)) {
    execFileSync(localTsc, ['-p', 'tsconfig.build.json'], { cwd: mcpRoot, stdio: 'pipe' });
  } else {
    const tscBin = path.join(mcpRoot, 'node_modules', 'typescript', 'bin', 'tsc');
    execFileSync(process.execPath, [tscBin, '-p', 'tsconfig.build.json'], {
      cwd: mcpRoot,
      stdio: 'pipe',
    });
  }
}
