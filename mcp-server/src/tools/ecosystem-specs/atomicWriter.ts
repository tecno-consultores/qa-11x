// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { WorkspacePathValidationError } from '../../security/workspacePathValidator.js';
import { assertNoSymlinkBetween, isStrictlyInsidePath } from './projectDiscovery.js';
import { UTF8_ENCODING } from './types.js';

function assertNotSymlinkLeaf(targetPath: string): void {
  const stat = fs.lstatSync(targetPath, { throwIfNoEntry: false });
  if (stat?.isSymbolicLink() || stat?.isDirectory()) {
    throw new WorkspacePathValidationError(
      `[SEC-PATH-01] Destino inseguro (symlink o directorio) en '${targetPath}'.`
    );
  }
}

export function writeTextAtomicSafe(
  workspaceReal: string,
  targetAbs: string,
  content: string
): void {
  if (!isStrictlyInsidePath(targetAbs, workspaceReal)) {
    throw new WorkspacePathValidationError(
      `[SEC-PATH-01] Destino fuera del workspace '${workspaceReal}': '${targetAbs}'.`
    );
  }
  const parentDir = path.dirname(targetAbs);
  assertNoSymlinkBetween(workspaceReal, parentDir);
  fs.mkdirSync(parentDir, { recursive: true });
  assertNoSymlinkBetween(workspaceReal, targetAbs);
  assertNotSymlinkLeaf(targetAbs);

  const nonce = crypto.randomBytes(6).toString('hex');
  const tmpPath = path.join(parentDir, `.${path.basename(targetAbs)}.${process.pid}.${nonce}.tmp`);
  try {
    fs.writeFileSync(tmpPath, content, { encoding: UTF8_ENCODING, mode: 0o644, flag: 'wx' });
    fs.renameSync(tmpPath, targetAbs);
  } catch (err: unknown) {
    fs.rmSync(tmpPath, { force: true });
    throw err;
  }
}

export function writeJsonAtomicSafe(
  workspaceReal: string,
  targetAbs: string,
  payload: unknown
): void {
  writeTextAtomicSafe(workspaceReal, targetAbs, `${JSON.stringify(payload, null, 2)}\n`);
}
