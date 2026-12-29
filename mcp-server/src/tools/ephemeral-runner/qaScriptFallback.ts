// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'fs';
import * as path from 'path';
import {
  assertNoSymlinkSegments,
  isContainedPath,
  readStatNoFollow,
} from '../../security/pathRealResolver.js';
import { BASH_BINARY, type FallbackCommandStep } from './coverageHarvest.js';

export const QA_SCRIPT_REL_POSIX = './scripts/qa.sh';
const QA_SCRIPT_REL_SEGMENTS = path.join('scripts', 'qa.sh');
const MAX_QA_SCRIPT_BYTES = 512 * 1024;
const QA_SCRIPT_BLOCKED_PREFIX = "Receta './scripts/qa.sh' bloqueada por Regla Cero";
const QA_SCRIPT_STAGE_RE = /^[a-z0-9][a-z0-9:_-]{0,63}$/;
const RULE_ZERO_DOCKER_CMD_RE = /\bdocker[ \t]+(?:compose|run)\b/;
const RULE_ZERO_RM_FLAG_RE = /(?:^|[\s"'(=])--rm(?=$|[\s"')\\])/;
const RULE_ZERO_CAP_DROP_RE = /--cap-drop(?:=|[ \t]+)ALL(?=$|[\s"')\\])/;
const FORBIDDEN_PRIVILEGED_RE = /(?:^|[\s"'(=])--privileged(?:=true)?(?=$|[\s"')\\])/;

export type QaScriptRecipeResolution =
  | { readonly matched: false }
  | { readonly matched: true; readonly ok: true; readonly step: FallbackCommandStep }
  | { readonly matched: true; readonly ok: false; readonly reason: string };

function blockedReason(detail: string): string {
  return `${QA_SCRIPT_BLOCKED_PREFIX}: ${detail}`;
}

function isQaScriptInvocation(stmt: string): boolean {
  const trimmed = stmt.trim();
  const rest =
    trimmed.startsWith(BASH_BINARY) && (trimmed[4] === ' ' || trimmed[4] === '\t')
      ? trimmed.slice(4).trimStart()
      : trimmed;
  return rest.startsWith(QA_SCRIPT_REL_POSIX) || rest.startsWith('scripts/qa.sh');
}

function parseQaScriptStageArg(stmt: string): string | null {
  if (stmt.includes('\n') || stmt.includes('\r')) {
    return null;
  }
  const parts = stmt.trim().split(/[ \t]+/);
  const offset = parts[0] === BASH_BINARY ? 1 : 0;
  if (parts.length !== offset + 2 || parts[offset] !== QA_SCRIPT_REL_POSIX) {
    return null;
  }
  const stageArg = parts[offset + 1] ?? '';
  return QA_SCRIPT_STAGE_RE.test(stageArg) ? stageArg : null;
}

function stripTrailingUnquotedComment(line: string): string {
  for (let i = 1; i < line.length; i += 1) {
    if (line[i] !== '#' || (line[i - 1] !== ' ' && line[i - 1] !== '\t')) {
      continue;
    }
    const tail = line.slice(i + 1);
    if (!tail.includes("'") && !tail.includes('"')) {
      return line.slice(0, i).trimEnd();
    }
  }
  return line;
}

function stripShellCommentsForRuleZeroScan(content: string): string {
  return content
    .split(/\r?\n/)
    .filter((line) => !line.trimStart().startsWith('#'))
    .map(stripTrailingUnquotedComment)
    .join('\n')
    .replace(/\\\n[ \t]*/g, ' ');
}

function hasVerifiedRuleZeroMarkers(content: string): boolean {
  const active = stripShellCommentsForRuleZeroScan(content);
  if (FORBIDDEN_PRIVILEGED_RE.test(active)) {
    return false;
  }
  return (
    RULE_ZERO_DOCKER_CMD_RE.test(active) &&
    RULE_ZERO_RM_FLAG_RE.test(active) &&
    RULE_ZERO_CAP_DROP_RE.test(active)
  );
}

function validateQaScriptPathAndFile(
  rootDir: string,
  currentDir: string
): { readonly ok: true; readonly absScript: string } | { readonly ok: false; readonly reason: string } {
  const absScript = path.join(currentDir, QA_SCRIPT_REL_SEGMENTS);
  if (!isContainedPath(rootDir, absScript)) {
    return { ok: false, reason: blockedReason('ruta fuera del workspace.') };
  }
  const relFromRoot = path.relative(rootDir, absScript);
  try {
    assertNoSymlinkSegments(rootDir, relFromRoot);
  } catch {
    return { ok: false, reason: blockedReason('symlink o path traversal rechazado.') };
  }
  const st = readStatNoFollow(absScript);
  if (!st) {
    return { ok: false, reason: blockedReason('scripts/qa.sh no existe en el workspace.') };
  }
  if (!st.isFile() || st.size <= 0 || st.size > MAX_QA_SCRIPT_BYTES) {
    return { ok: false, reason: blockedReason('scripts/qa.sh debe ser archivo regular no vacío sin symlinks.') };
  }
  return { ok: true, absScript };
}

function validateQaScriptExecutableAndMarkers(absScript: string): string | null {
  try {
    fs.accessSync(absScript, fs.constants.X_OK);
  } catch {
    return blockedReason('scripts/qa.sh requiere permiso ejecutable (+x).');
  }
  const content = fs.readFileSync(absScript, 'utf8');
  if (!hasVerifiedRuleZeroMarkers(content)) {
    return blockedReason(
      'scripts/qa.sh no acredita marcadores obligatorios (--rm, --cap-drop=ALL, docker compose/docker run).'
    );
  }
  return null;
}

export function validateQaScriptRuleZero(rootDir: string, currentDir: string): string | null {
  const pathCheck = validateQaScriptPathAndFile(rootDir, currentDir);
  if (!pathCheck.ok) {
    return pathCheck.reason;
  }
  return validateQaScriptExecutableAndMarkers(pathCheck.absScript);
}

export function resolveQaScriptFallbackStep(
  stmt: string,
  rootDir: string,
  currentDir: string
): QaScriptRecipeResolution {
  const stageArg = parseQaScriptStageArg(stmt);
  if (!stageArg) {
    if (isQaScriptInvocation(stmt)) {
      return {
        matched: true,
        ok: false,
        reason: blockedReason(`argumento o sintaxis de shell no permitida (${stmt}).`),
      };
    }
    return { matched: false };
  }
  const validationErr = validateQaScriptRuleZero(rootDir, currentDir);
  if (validationErr) {
    return { matched: true, ok: false, reason: validationErr };
  }
  const resolvedRoot = path.resolve(rootDir);
  const resolvedCurrent = path.resolve(currentDir);
  const step: FallbackCommandStep =
    resolvedCurrent === resolvedRoot
      ? { binary: BASH_BINARY, args: [QA_SCRIPT_REL_POSIX, stageArg] }
      : { binary: BASH_BINARY, args: [QA_SCRIPT_REL_POSIX, stageArg], cwd: resolvedCurrent };
  return { matched: true, ok: true, step };
}
