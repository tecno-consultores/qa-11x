// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as path from 'node:path';
import type { SecurityFinding } from '../../types.js';
import { pickAt } from '../../utils/diagnosticFormatter.js';
import { isAuditorSelfDefinition, isTestFilePath } from './shared.js';

export const SEC_FAIL_CLOSED_HTTP_RULE = 'SEC-FAIL-CLOSED-HTTP';
export const SEC_FAIL_CLOSED_HTTP_REF =
  'DISA STIG V6R5 APSC-DV-002310 / OWASP ASVS 5.0 / CWE-636 (Fail-Closed HTTP 401/403 & Timeout Reactive Fallback)';

const SEC_FAIL_CLOSED_HTTP_REMEDIATION =
  'Proteger todo fallback reactivo en modo fail-closed frente a respuestas HTTP 401/403 envueltas en errores de transporte (status === 401 || status === 403 || /\\bHTTP\\s*40[13]\\b/i) y errores de timeout/UPID_TIMEOUT (no solo códigos simbólicos como PERMISSION_DENIED), y cubrirlo con pruebas unitarias.';

const FAIL_CLOSED_CODE_EXTS = new Set([
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.go',
  '.java',
  '.kt',
  '.cs',
  '.php',
  '.rs',
]);

const SYMBOLIC_AUTH_CODE_RE =
  /['"](?:PERMISSION_DENIED|ACCESS_DENIED|UNAUTHORIZED|FORBIDDEN|UNAUTHENTICATED|AUTH_DENIED|AUTH_FAILED|AUTH_ERROR|INSUFFICIENT_PERMISSIONS)['"]/;
const TRANSPORT_WRAPPER_CODE_RE =
  /['"](TRANSPORT_ERROR|HTTP_CLIENT_ERROR|REQUEST_ERROR)['"]/;
const ERROR_CODE_CHECK_RES: readonly RegExp[] = [
  /\.(?:code|error_code|errorCode|errCode)\b/i,
  /\bgetattr\s*\([^,\n]{1,60},\s*['"](?:code|error_code)['"]/,
  /\b(?:err_?code|error_?code|code)\s*(?:===?|!==?|in\b|\.equals\()/i,
  /\.(?:has|includes)\s*\([^)\n]{0,40}(?:code|err)/i,
];
const CATCH_HEADER_RE = /\b(?:catch|except)\b|\.catch\s*\(/;
const KEYWORD_FUNC_DECL_RE = /\b(?:function|def|fn|func)\s+([A-Za-z_$]\w*)\s*\(/;
const VAR_BINDING_RE = /\b(?:const|let)\s+([A-Za-z_$]\w*)\s*=/;
const SINGLE_ARG_ARROW_RE = /^[A-Za-z_$]\w*\s*=>/;
const GO_METHOD_DECL_RE = /^func\s+\([^)\n]{1,40}\)\s+([A-Za-z_]\w*)\s*\(/;
const CONST_GUARD_DECL_RE = /\b(?:const|let)\s+([A-Z_][A-Z0-9_]*)\s*=/;
const AUTH_HELPER_NAME_RE =
  /(?:Auth|Perm|Fatal|FailClosed|Rethrow|Fallback|Recoverable|Transient)/i;
const HTTP_401_403_COMBINED_RE =
  /40\[13\]|40\(\?:1\|3\)|40\(1\|3\)|\b401\|403\b|\b403\|401\b/;
const HTTP_401_RE = /\b401\b/;
const HTTP_403_RE = /\b403\b/;
const HTTP_RESPONSE_MAPPER_RES: readonly RegExp[] = [
  /\.(?:status|code)\s*\(\s*40[13]\s*\)/,
  /\bsendStatus\s*\(\s*40[13]\s*\)/,
  /\bHTTPException\s*\([^)\n]{0,80}40[13]/,
  /\bstatus_code\s*=\s*40[13]\b/,
  /\bHttpStatus\.(?:FORBIDDEN|UNAUTHORIZED)\b/,
  /\bhttp\.Status(?:Forbidden|Unauthorized)\b/,
];
const TOP_LEVEL_FUNC_PREFIXES = [
  'function ',
  'async function ',
  'export function ',
  'export async function ',
  'def ',
  'async def ',
  'fn ',
  'pub fn ',
  'func ',
] as const;
const THROW_OR_RAISE_RE = /^\s*(?:throw|raise)\b/;
const FALLBACK_BRANCH_RE = /\breturn\b|(?<![=!<>])=(?!=)/;

function isCommentOrEmpty(line: string): boolean {
  const trimmed = line.trim();
  return (
    trimmed.length === 0 ||
    trimmed.startsWith('//') ||
    trimmed.startsWith('#') ||
    trimmed.startsWith('*') ||
    trimmed.startsWith('/*')
  );
}

function advanceStringLiteral(text: string, start: number, quote: string): number {
  let i = start + 1;
  while (i < text.length) {
    const ch = text[i];
    if (ch === '\\') {
      i += 2;
      continue;
    }
    if (ch === quote) {
      return i + 1;
    }
    i += 1;
  }
  return text.length;
}

function advanceCommentSpan(text: string, start: number): number | null {
  const ch = text[start];
  const next = text[start + 1];
  if (ch === '/' && next === '*') {
    const end = text.indexOf('*/', start + 2);
    return end === -1 ? text.length : end + 2;
  }
  if ((ch === '/' && next === '/') || ch === '#') {
    const nl = text.indexOf('\n', start);
    return nl === -1 ? text.length : nl;
  }
  return null;
}

function stripCommentsForGuardCheck(text: string): string {
  const parts: string[] = [];
  let i = 0;
  while (i < text.length) {
    const ch = text[i] ?? '';
    if (ch === '"' || ch === "'" || ch === '`') {
      const end = advanceStringLiteral(text, i, ch);
      parts.push(text.slice(i, end));
      i = end;
      continue;
    }
    const commentEnd = advanceCommentSpan(text, i);
    if (commentEnd !== null) {
      parts.push(' ');
      i = commentEnd;
      continue;
    }
    parts.push(ch);
    i += 1;
  }
  return parts.join('');
}

function hasBothHttp401And403Guard(text: string): boolean {
  const codeOnly = stripCommentsForGuardCheck(text);
  return (
    HTTP_401_403_COMBINED_RE.test(codeOnly) ||
    (HTTP_401_RE.test(codeOnly) && HTTP_403_RE.test(codeOnly))
  );
}

function extractVarFuncDeclName(line: string): string | undefined {
  const match = VAR_BINDING_RE.exec(line);
  const name = match?.[1];
  if (!name) return undefined;
  let rhs = line.slice(match.index + match[0].length).trimStart();
  if (rhs.startsWith('async ')) rhs = rhs.slice(6).trimStart();
  if (
    rhs.startsWith('(') ||
    rhs.startsWith('function(') ||
    rhs.startsWith('function ') ||
    SINGLE_ARG_ARROW_RE.test(rhs)
  ) {
    return name;
  }
  return undefined;
}

function extractDeclName(line: string): string | undefined {
  return (
    KEYWORD_FUNC_DECL_RE.exec(line)?.[1] ??
    GO_METHOD_DECL_RE.exec(line.trimStart())?.[1] ??
    extractVarFuncDeclName(line)
  );
}

function isIdentChar(ch: string): boolean {
  return (
    (ch >= 'a' && ch <= 'z') ||
    (ch >= 'A' && ch <= 'Z') ||
    (ch >= '0' && ch <= '9') ||
    ch === '_' ||
    ch === '$'
  );
}

function hasBoundaryToken(text: string, needle: string): boolean {
  let idx = text.indexOf(needle);
  while (idx >= 0) {
    const prev = idx > 0 ? pickAt(text, idx - 1) : '';
    if (!prev || !isIdentChar(prev)) return true;
    idx = text.indexOf(needle, idx + 1);
  }
  return false;
}

interface FileGuardIndex {
  readonly authHelpers: ReadonlySet<string>;
  readonly authPatternConsts: ReadonlySet<string>;
}

function collectFileGuardIndex(lines: readonly string[]): FileGuardIndex {
  const authHelpers = new Set<string>();
  const authPatternConsts = new Set<string>();
  for (const [i, line] of lines.entries()) {
    const name = extractDeclName(line);
    if (name && hasBothHttp401And403Guard(extractBlockSlice(lines, i).join('\n'))) {
      authHelpers.add(name);
      continue;
    }
    const constName = CONST_GUARD_DECL_RE.exec(line)?.[1];
    if (constName && hasBothHttp401And403Guard(line)) {
      authPatternConsts.add(constName);
    }
  }
  return { authHelpers, authPatternConsts };
}

function isGuardedByWindowOrHelper(
  windowText: string,
  guards: FileGuardIndex
): boolean {
  if (hasBothHttp401And403Guard(windowText)) return true;
  for (const name of guards.authHelpers) {
    if (hasBoundaryToken(windowText, `${name}(`)) return true;
  }
  for (const constName of guards.authPatternConsts) {
    if (hasBoundaryToken(windowText, `${constName}.`)) return true;
  }
  return false;
}

function isTopLevelFunctionHeader(ln: string): boolean {
  return TOP_LEVEL_FUNC_PREFIXES.some((prefix) => ln.startsWith(prefix));
}

function findEnclosingCatchIndex(lines: readonly string[], lineIdx: number): number {
  const start = Math.max(0, lineIdx - 12);
  for (let j = lineIdx; j >= start; j -= 1) {
    const ln = pickAt(lines, j);
    if (CATCH_HEADER_RE.test(ln)) return j;
    if (j < lineIdx && isTopLevelFunctionHeader(ln)) {
      return -1;
    }
  }
  return -1;
}

function extractBraceBlock(lines: readonly string[], startIdx: number): string[] {
  const out: string[] = [];
  let depth = 0;
  let seenOpen = false;
  const maxIdx = Math.min(lines.length, startIdx + 35);
  for (let j = startIdx; j < maxIdx; j += 1) {
    const ln = pickAt(lines, j);
    out.push(ln);
    for (const ch of ln) {
      if (ch === '{') {
        depth += 1;
        seenOpen = true;
      } else if (ch === '}' && seenOpen) {
        depth -= 1;
      }
    }
    if (seenOpen && depth <= 0) break;
  }
  return out;
}

function extractIndentBlock(lines: readonly string[], startIdx: number): string[] {
  const header = pickAt(lines, startIdx);
  const baseIndent = header.length - header.trimStart().length;
  const out: string[] = [header];
  const maxIdx = Math.min(lines.length, startIdx + 35);
  for (let j = startIdx + 1; j < maxIdx; j += 1) {
    const ln = pickAt(lines, j);
    if (ln.trim().length === 0) {
      out.push(ln);
      continue;
    }
    const ind = ln.length - ln.trimStart().length;
    if (ind <= baseIndent) break;
    out.push(ln);
  }
  return out;
}

function extractBlockSlice(lines: readonly string[], startIdx: number): string[] {
  const header = pickAt(lines, startIdx);
  const nextLine = pickAt(lines, startIdx + 1);
  const isExprArrow = header.includes('=>') && !header.trimEnd().endsWith('{');
  if (!isExprArrow && (header.includes('{') || nextLine.trimStart().startsWith('{'))) {
    return extractBraceBlock(lines, startIdx);
  }
  return extractIndentBlock(lines, startIdx);
}

function findBodyIndent(inner: readonly string[]): number {
  let bodyIndent = Number.POSITIVE_INFINITY;
  for (const ln of inner) {
    const trimmed = ln.trim();
    if (!trimmed || trimmed === '}' || trimmed === '});' || isCommentOrEmpty(trimmed)) {
      continue;
    }
    bodyIndent = Math.min(bodyIndent, ln.length - ln.trimStart().length);
  }
  return bodyIndent;
}

function isUnconditionalRethrowCatch(catchLines: readonly string[]): boolean {
  const inner = catchLines.slice(1);
  if (/\breturn\b/.test(inner.join('\n'))) return false;
  const bodyIndent = findBodyIndent(inner);
  for (let j = inner.length - 1; j >= 0; j -= 1) {
    const ln = pickAt(inner, j);
    const trimmed = ln.trim();
    if (!trimmed || isCommentOrEmpty(trimmed)) continue;
    const ind = ln.length - ln.trimStart().length;
    if (trimmed === '}' || trimmed === '});') {
      if (ind < bodyIndent) continue;
      return false;
    }
    return ind <= bodyIndent && THROW_OR_RAISE_RE.test(trimmed);
  }
  return false;
}

function findEnclosingAuthHelperIndex(lines: readonly string[], lineIdx: number): number {
  const start = Math.max(0, lineIdx - 6);
  for (let j = lineIdx; j >= start; j -= 1) {
    const name = extractDeclName(pickAt(lines, j));
    if (name && AUTH_HELPER_NAME_RE.test(name)) return j;
  }
  return -1;
}

function hasErrorCodeCheckContext(lines: readonly string[], lineIdx: number): boolean {
  const start = Math.max(0, lineIdx - 2);
  const snippet = lines.slice(start, lineIdx + 1).join('\n');
  return ERROR_CODE_CHECK_RES.some((re) => re.test(snippet));
}

function buildFailClosedFinding(
  relPath: string,
  line: number,
  message: string
): SecurityFinding {
  return {
    rule_id: SEC_FAIL_CLOSED_HTTP_RULE,
    severity: 'HIGH',
    confidence: 'MEDIUM',
    stig_owasp_ref: SEC_FAIL_CLOSED_HTTP_REF,
    file: relPath,
    line,
    message,
    remediation: SEC_FAIL_CLOSED_HTTP_REMEDIATION,
  };
}

interface LineScanCtx {
  readonly relPath: string;
  readonly lines: readonly string[];
  readonly guards: FileGuardIndex;
  readonly reportedScopes: Set<number>;
}

function evaluateSymbolicAuthGuard(
  ctx: LineScanCtx,
  lineIdx: number
): SecurityFinding | null {
  const localBranch = ctx.lines
    .slice(lineIdx, Math.min(ctx.lines.length, lineIdx + 5))
    .join('\n');
  if (HTTP_RESPONSE_MAPPER_RES.some((re) => re.test(localBranch))) return null;

  const catchIdx = findEnclosingCatchIndex(ctx.lines, lineIdx);
  if (catchIdx >= 0) {
    if (ctx.reportedScopes.has(catchIdx)) return null;
    const catchLines = extractBlockSlice(ctx.lines, catchIdx);
    const catchText = catchLines.join('\n');
    if (
      isUnconditionalRethrowCatch(catchLines) ||
      isGuardedByWindowOrHelper(catchText, ctx.guards)
    ) {
      return null;
    }
    ctx.reportedScopes.add(catchIdx);
    return buildFailClosedFinding(
      ctx.relPath,
      lineIdx + 1,
      'Guardia fail-closed en bloque catch/except valida solo códigos simbólicos de autorización (p. ej. PERMISSION_DENIED) antes del fallback sin cubrir HTTP 401/403 envueltos en errores de transporte.'
    );
  }

  const helperIdx = findEnclosingAuthHelperIndex(ctx.lines, lineIdx);
  if (helperIdx < 0 || ctx.reportedScopes.has(helperIdx)) return null;
  const helperText = extractBlockSlice(ctx.lines, helperIdx).join('\n');
  if (isGuardedByWindowOrHelper(helperText, ctx.guards)) return null;
  ctx.reportedScopes.add(helperIdx);
  return buildFailClosedFinding(
    ctx.relPath,
    lineIdx + 1,
    'Helper de clasificación de errores de autorización evalúa solo códigos simbólicos sin cubrir respuestas HTTP 401/403 envueltas en wrappers de transporte.'
  );
}

function evaluateTransportFallback(
  ctx: LineScanCtx,
  lineIdx: number,
  transportCode: string
): SecurityFinding | null {
  const catchIdx = findEnclosingCatchIndex(ctx.lines, lineIdx);
  if (catchIdx < 0 || ctx.reportedScopes.has(catchIdx)) return null;
  const catchLines = extractBlockSlice(ctx.lines, catchIdx);
  const branchText = ctx.lines
    .slice(lineIdx, Math.min(ctx.lines.length, lineIdx + 6))
    .join('\n');
  if (!FALLBACK_BRANCH_RE.test(branchText) || isUnconditionalRethrowCatch(catchLines)) {
    return null;
  }
  if (isGuardedByWindowOrHelper(catchLines.join('\n'), ctx.guards)) return null;
  ctx.reportedScopes.add(catchIdx);
  return buildFailClosedFinding(
    ctx.relPath,
    lineIdx + 1,
    `Fallback reactivo sobre '${transportCode}' omite exclusión fail-closed de respuestas HTTP 401/403 envueltas en el wrapper de transporte.`
  );
}

function inspectLineForFailClosed(ctx: LineScanCtx, lineIdx: number): SecurityFinding | null {
  const line = pickAt(ctx.lines, lineIdx);
  if (isCommentOrEmpty(line) || !hasErrorCodeCheckContext(ctx.lines, lineIdx)) {
    return null;
  }
  if (SYMBOLIC_AUTH_CODE_RE.test(line)) {
    return evaluateSymbolicAuthGuard(ctx, lineIdx);
  }
  const transportMatch = TRANSPORT_WRAPPER_CODE_RE.exec(line);
  return transportMatch?.[1]
    ? evaluateTransportFallback(ctx, lineIdx, transportMatch[1])
    : null;
}

export function checkSecFailClosedHttp(
  relPath: string,
  lines: string[]
): SecurityFinding[] {
  const ext = path.extname(relPath).toLowerCase();
  if (
    !FAIL_CLOSED_CODE_EXTS.has(ext) ||
    isTestFilePath(relPath) ||
    isAuditorSelfDefinition(relPath)
  ) {
    return [];
  }

  const ctx: LineScanCtx = {
    relPath,
    lines,
    guards: collectFileGuardIndex(lines),
    reportedScopes: new Set<number>(),
  };
  const findings: SecurityFinding[] = [];
  for (let i = 0; i < lines.length; i += 1) {
    const finding = inspectLineForFailClosed(ctx, i);
    if (finding) findings.push(finding);
  }
  return findings;
}
