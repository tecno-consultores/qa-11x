// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  assertNoSymlinkSegments,
  resolveRealTargetWithSymlinks,
} from './pathRealResolver.js';

const FORBIDDEN_PATH_SEGMENTS = new Set(['..', '__proto__', 'constructor', 'prototype']);

export function isOwnObjectProperty<T extends object>(obj: T, key: string): boolean {
  if (FORBIDDEN_PATH_SEGMENTS.has(key)) return false;
  return Object.prototype.hasOwnProperty.call(obj, key);
}

export function assertSafeRelativePath(relPath: string): string {
  const normalizedInput = relPath.normalize('NFKC').trim();
  if (
    !normalizedInput ||
    normalizedInput.includes('\0') ||
    path.isAbsolute(normalizedInput) ||
    normalizedInput.startsWith('\\')
  ) {
    throw new Error(`Ruta relativa inválida o insegura (CWE-22): '${relPath}'`);
  }
  const segments = normalizedInput.split(/[/\\]+/);
  if (segments.some((seg) => FORBIDDEN_PATH_SEGMENTS.has(seg))) {
    throw new Error(
      `Intento de Path Traversal o segmento prohibido detectado (CWE-22): '${relPath}'`
    );
  }
  return normalizedInput;
}

export function resolveSafeChildPath(baseDir: string, relPath: string): string {
  const safeRel = assertSafeRelativePath(relPath);
  const resolvedBase = path.resolve(baseDir);
  const basePrefix = resolvedBase.endsWith(path.sep) ? resolvedBase : `${resolvedBase}${path.sep}`;
  const resolvedTarget = path.resolve(resolvedBase, safeRel);
  if (resolvedTarget !== resolvedBase && !resolvedTarget.startsWith(basePrefix)) {
    throw new Error(
      `Violación de confinamiento de directorio (CWE-22): '${relPath}' escapa de '${baseDir}'`
    );
  }
  const baseOutcome = resolveRealTargetWithSymlinks(resolvedBase);
  const targetOutcome = resolveRealTargetWithSymlinks(resolvedTarget);
  if (!baseOutcome.ok || !targetOutcome.ok) {
    throw new Error(`Ciclo de enlaces simbólicos detectado (CWE-22): '${relPath}'`);
  }
  const realBase = baseOutcome.resolved;
  const realBasePrefix = realBase.endsWith(path.sep) ? realBase : `${realBase}${path.sep}`;
  const realTarget = targetOutcome.resolved;
  if (realTarget !== realBase && !realTarget.startsWith(realBasePrefix)) {
    throw new Error(
      `Violación de confinamiento de symlink (CWE-22): '${relPath}' escapa de '${baseDir}'`
    );
  }
  // Return lexical resolvedTarget (after realTarget containment check) so callers' lstatSync() still detects internal symlinks ([SEC-SYMLINK-01])
  return resolvedTarget;
}

export function resolveSafeHomeDir(
  explicitHome?: string,
  homedirFn: () => string = os.homedir
): string {
  const candidate = explicitHome || process.env.HOME || process.env.USERPROFILE;
  if (candidate && candidate.trim().length > 0) {
    return candidate;
  }
  try {
    return homedirFn();
  } catch (err: unknown) {
    // Container UIDs without /etc/passwd entry fall back safely to OS tmpdir
    if (process.env.QA11X_DEBUG === '1') {
      const msg = err instanceof Error ? err.message : 'homedir error';
      process.stderr.write(`[QA11X_DEBUG] pathGuards.resolveSafeHomeDir: ${msg.slice(0, 120)}\n`);
    }
    return os.tmpdir();
  }
}

function isStrictChildPath(targetPath: string, anchorPath: string): boolean {
  const rel = path.relative(anchorPath, targetPath);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

function addAnchorVariants(anchors: Set<string>, rawPath: string): void {
  const resolved = path.resolve(rawPath);
  anchors.add(resolved);
  try {
    anchors.add(fs.realpathSync(resolved));
  } catch {
    // Non-existent anchor path only retains lexical resolved path
  }
}

function collectSafeAnchors(homeDir?: string): string[] {
  const anchors = new Set<string>();
  addAnchorVariants(anchors, resolveSafeHomeDir(homeDir));
  try {
    addAnchorVariants(anchors, process.cwd());
  } catch {
    // Deleted or inaccessible cwd falls back cleanly to remaining anchors
  }
  addAnchorVariants(anchors, os.tmpdir());
  addAnchorVariants(anchors, '/tmp');
  // macOS symlinks /var -> /private/var (used by /var/folders temp paths)
  addAnchorVariants(anchors, '/var');
  return Array.from(anchors);
}

export function resolveSafeDefaultAnchor(targetPath: string, homeDir?: string): string {
  const resolvedTarget = path.resolve(targetPath);
  let bestAnchor = path.parse(resolvedTarget).root;
  for (const anchor of collectSafeAnchors(homeDir)) {
    if (isStrictChildPath(resolvedTarget, anchor) && anchor.length > bestAnchor.length) {
      bestAnchor = anchor;
    }
  }
  return bestAnchor;
}

export function assertSafeAnchoredTarget(targetPath: string, confinementRoot?: string): string {
  const resolvedTarget = path.resolve(targetPath);
  const anchor = confinementRoot ?? resolveSafeDefaultAnchor(resolvedTarget);
  const relDir = path.relative(path.resolve(anchor), resolvedTarget);
  resolveSafeChildPath(anchor, relDir);
  assertNoSymlinkSegments(anchor, relDir);
  return resolvedTarget;
}
