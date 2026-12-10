// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as path from 'node:path';
import type { SecurityFinding } from '../../types.js';
import { pickAt } from '../../utils/diagnosticFormatter.js';
import { isAuditorSelfDefinition, isTestFilePath } from './shared.js';

export const SEC_RSC_01_RULE = 'SEC-RSC-01';
export const SEC_MOB_01_RULE = 'SEC-MOB-01';

const SEC_RSC_01_REF = 'OWASP ASVS 5.0 / Next.js React Server Actions Security (DAL + Schema)';
const SEC_MOB_01_REF = 'OWASP MASVS v2.1 / MASTG v2 (Network, WebView & Secure Storage)';

const JS_TS_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mts', '.mjs', '.cjs']);
const MOBILE_CODE_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.dart', '.java', '.kt']);
const USE_SERVER_DIRECTIVES = new Set([
  "'use server'",
  "'use server';",
  '"use server"',
  '"use server";',
]);

export function isJsTsActionExt(ext: string): boolean {
  return JS_TS_EXTS.has(ext.toLowerCase());
}

function stripLineCommentForDirective(line: string): string {
  const commentIdx = line.indexOf('//');
  return (commentIdx === -1 ? line : line.slice(0, commentIdx)).trim();
}

export function hasTopLevelUseServerDirective(lines: readonly string[]): boolean {
  let inBlockComment = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (inBlockComment) {
      if (trimmed.includes('*/')) inBlockComment = false;
      continue;
    }
    if (trimmed.startsWith('/*')) {
      if (!trimmed.includes('*/')) inBlockComment = true;
      continue;
    }
    if (trimmed.startsWith('//')) continue;
    return USE_SERVER_DIRECTIVES.has(stripLineCommentForDirective(line));
  }
  return false;
}

export function hasAnyUseServerDirective(lines: readonly string[]): boolean {
  return lines.some((line) => USE_SERVER_DIRECTIVES.has(stripLineCommentForDirective(line)));
}

export interface ServerActionHeader {
  readonly name: string;
  readonly paramParenCol: number;
}

const IDENT_RE = /^[A-Za-z_$]\w*/;

function consumeKeywordPrefix(rest: string, keyword: string): string | null {
  if (!rest.startsWith(keyword)) return null;
  const after = rest.slice(keyword.length);
  if (after.length === 0 || !/\s/.test(after[0] ?? '')) return null;
  return after.trimStart();
}

function findParamParenAfterOptionalGeneric(line: string, fromIdx: number): number {
  let idx = fromIdx;
  while (idx < line.length && /\s/.test(line[idx] ?? '')) idx += 1;
  if (line[idx] === '<') {
    const close = line.indexOf('>', idx + 1);
    if (close === -1) return -1;
    idx = close + 1;
    while (idx < line.length && /\s/.test(line[idx] ?? '')) idx += 1;
  }
  return line[idx] === '(' ? idx : -1;
}

function parseFunctionDeclHeader(
  line: string,
  rest: string,
  allowAnonymousDefault: boolean
): ServerActionHeader | null {
  const afterFn = consumeKeywordPrefix(rest, 'function');
  if (afterFn === null) return null;
  const offset = line.length - afterFn.length;
  const identMatch = IDENT_RE.exec(afterFn);
  if (identMatch) {
    const parenCol = findParamParenAfterOptionalGeneric(line, offset + identMatch[0].length);
    return parenCol === -1 ? null : { name: identMatch[0], paramParenCol: parenCol };
  }
  if (!allowAnonymousDefault) return null;
  const parenCol = findParamParenAfterOptionalGeneric(line, offset);
  return parenCol === -1 ? null : { name: 'default', paramParenCol: parenCol };
}

const ASSIGN_SKIP_DELIMS: Readonly<Record<string, string>> = {
  '(': ')',
  '<': '>',
  '[': ']',
  '{': '}',
};

function isPlainAssignEq(line: string, idx: number): boolean {
  return line.charAt(idx) === '=' && line.charAt(idx + 1) !== '>';
}

function findConstAssignmentEq(line: string, fromIdx: number): number {
  let idx = fromIdx;
  while (idx < line.length) {
    const ch = line.charAt(idx);
    const closer = ASSIGN_SKIP_DELIMS[ch];
    if (closer) {
      idx = skipBalancedDelim(line, idx, ch, closer);
    } else if (isPlainAssignEq(line, idx)) {
      return idx;
    } else {
      idx += 1;
    }
  }
  return -1;
}

function parseConstArrowHeader(line: string, rest: string): ServerActionHeader | null {
  const afterConst = consumeKeywordPrefix(rest, 'const');
  if (afterConst === null) return null;
  const identMatch = IDENT_RE.exec(afterConst);
  if (!identMatch) return null;
  const afterNameIdx = line.length - afterConst.length + identMatch[0].length;
  const eqIdx = findConstAssignmentEq(line, afterNameIdx);
  if (eqIdx === -1) return null;
  let rhs = line.slice(eqIdx + 1).trimStart();
  const afterAsync = consumeKeywordPrefix(rhs, 'async');
  if (afterAsync !== null) rhs = afterAsync;
  const rhsOffset = line.length - rhs.length;
  const parenCol = findParamParenAfterOptionalGeneric(line, rhsOffset);
  return parenCol === -1 ? null : { name: identMatch[0], paramParenCol: parenCol };
}

export function extractServerActionHeader(
  line: string,
  allowNonExported = false
): ServerActionHeader | null {
  let rest = line.trimStart();
  const afterExport = consumeKeywordPrefix(rest, 'export');
  if (afterExport === null && !allowNonExported) return null;
  if (afterExport !== null) rest = afterExport;

  const afterDefault = consumeKeywordPrefix(rest, 'default');
  const isDefault = afterDefault !== null;
  if (isDefault) rest = afterDefault;

  const afterAsync = consumeKeywordPrefix(rest, 'async');
  if (afterAsync !== null) rest = afterAsync;

  const fnHeader = parseFunctionDeclHeader(line, rest, isDefault);
  if (fnHeader !== null) return fnHeader;
  return isDefault ? null : parseConstArrowHeader(line, rest);
}

const PREAUTH_ACTION_NAME_RE =
  /^(?:login|signIn|signUp|register|logout|forgotPassword|resetPassword)/i;
const SCHEMA_VALIDATION_MARKERS = [
  'zod',
  'valibot',
  'arktype',
  'superstruct',
  '.parse(',
  '.safeParse(',
  '.safeParseAsync(',
  '.parseAsync(',
  'v.parse(',
  'v.safeParse(',
];
export const SCHEMA_CALL_MARKERS = [
  '.parse(',
  '.safeParse(',
  '.safeParseAsync(',
  '.parseAsync(',
  'v.parse(',
  'v.safeParse(',
  'type.errors',
  '.assert(',
  'assert(',
  'validate(',
  'mask(',
] as const;
export const SESSION_GUARD_MARKERS = [
  'auth(',
  'getServerSession',
  'getUser(',
  'verifySession',
  'requireRole',
  'requireSession',
];

const ANDROID_CLEARTEXT_RE = /android:usesCleartextTraffic\s*=\s*["']true["']/i;
const CAPACITOR_CLEARTEXT_RE = /\bcleartext\s*:\s*true\b/i;
const WEBVIEW_FILE_ACCESS_RE =
  /\b(?:setAllowUniversalAccessFromFileURLs|setAllowFileAccessFromFileURLs)\s*\(\s*true\s*\)/;
const ASYNC_STORAGE_SET_RE = /\bAsyncStorage\.setItem\s*\(\s*([^,\r\n]{1,120})/;
const SHARED_PREFS_SET_RE = /\b(?:setString|putString)\s*\(\s*([^,\r\n]{1,120})/;
const SENSITIVE_MOBILE_KEY_RE =
  /token|jwt|secret|password|passwd|api_?key|refresh_?token|access_?token|auth/i;

function skipJsStringLiteral(text: string, start: number): number {
  const quote = text[start];
  let idx = start + 1;
  while (idx < text.length) {
    const ch = text[idx];
    if (ch === '\\') {
      idx += 2;
      continue;
    }
    if (ch === quote) return idx + 1;
    idx += 1;
  }
  return text.length;
}

function skipBalancedDelim(text: string, openIdx: number, openCh: string, closeCh: string): number {
  let depth = 0;
  let idx = openIdx;
  while (idx < text.length) {
    const ch = text[idx];
    if (ch === "'" || ch === '"' || ch === '`') {
      idx = skipJsStringLiteral(text, idx);
      continue;
    }
    if (ch === openCh) depth += 1;
    else if (ch === closeCh) {
      depth -= 1;
      if (depth === 0) return idx + 1;
    }
    idx += 1;
  }
  return text.length;
}

function nextNonSpaceChar(text: string, start: number): string {
  let idx = start;
  while (idx < text.length && /\s/.test(text[idx] ?? '')) {
    idx += 1;
  }
  return text[idx] ?? '';
}

function isObjectReturnTypeBrace(text: string, braceIdx: number, sawColon: boolean): number {
  if (!sawColon) return -1;
  const afterClose = skipBalancedDelim(text, braceIdx, '{', '}');
  const nextCh = nextNonSpaceChar(text, afterClose);
  return '{|&=['.includes(nextCh) && nextCh.length > 0 ? afterClose : -1;
}

const CLOSE_DELIM_FOR: Readonly<Record<string, string>> = {
  '<': '>',
  '(': ')',
  '[': ']',
};

function resolveArrowBodyBrace(text: string, arrowIdx: number): number {
  const afterArrow = arrowIdx + 2;
  return nextNonSpaceChar(text, afterArrow) === '{' ? text.indexOf('{', afterArrow) : -1;
}

function findBodyBraceAfterParams(text: string, startIdx: number): number {
  let idx = startIdx;
  let sawColon = false;
  while (idx < text.length) {
    const ch = text[idx] ?? '';
    if (ch === '=' && text[idx + 1] === '>') {
      return resolveArrowBodyBrace(text, idx);
    }
    if (ch === ':') {
      sawColon = true;
      idx += 1;
      continue;
    }
    const closer = CLOSE_DELIM_FOR[ch];
    if (closer) {
      idx = skipBalancedDelim(text, idx, ch, closer);
      continue;
    }
    if (ch === '{') {
      const typeSkip = isObjectReturnTypeBrace(text, idx, sawColon);
      if (typeSkip === -1) return idx;
      idx = typeSkip;
      continue;
    }
    idx += 1;
  }
  return -1;
}

export function sliceServerActionBody(
  lines: readonly string[],
  startIdx: number,
  paramParenCol: number
): string {
  const chunk = lines.slice(startIdx, startIdx + 80).join('\n');
  const afterParams = skipBalancedDelim(chunk, paramParenCol, '(', ')');
  const bodyBraceIdx = findBodyBraceAfterParams(chunk, afterParams);
  if (bodyBraceIdx === -1) {
    const semiIdx = chunk.indexOf(';', afterParams);
    return semiIdx === -1 ? chunk : chunk.slice(0, semiIdx + 1);
  }
  const endIdx = skipBalancedDelim(chunk, bodyBraceIdx, '{', '}');
  return chunk.slice(bodyBraceIdx, endIdx);
}

function hasAnyMarker(text: string, markers: readonly string[]): boolean {
  return markers.some((marker) => text.includes(marker));
}

function isDirectInlineUseServerBody(body: string): boolean {
  const openBrace = body.indexOf('{');
  if (openBrace === -1) return false;
  const innerLines = body.slice(openBrace + 1).split(/\r?\n/);
  for (const line of innerLines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('//')) continue;
    return USE_SERVER_DIRECTIVES.has(stripLineCommentForDirective(line));
  }
  return false;
}

export interface AuditedServerAction {
  readonly fnName: string;
  readonly line: number;
  readonly hasSchema: boolean;
  readonly hasSession: boolean;
  readonly isPreAuth: boolean;
}

export function collectAuditedServerActions(
  lines: readonly string[],
  fullText: string
): AuditedServerAction[] {
  const topLevel = hasTopLevelUseServerDirective(lines);
  if (!topLevel && !hasAnyUseServerDirective(lines)) {
    return [];
  }
  const cleanFullText = fullText.replace(/\bJSON\.parse\s*\(/g, '');
  const fileHasSchema = hasAnyMarker(cleanFullText, SCHEMA_VALIDATION_MARKERS);
  const actions: AuditedServerAction[] = [];

  for (const [idx, line] of lines.entries()) {
    const header = extractServerActionHeader(line, !topLevel);
    if (!header) continue;
    const body = sliceServerActionBody(lines, idx, header.paramParenCol);
    if (!topLevel && !isDirectInlineUseServerBody(body)) continue;
    const cleanBody = body.replace(/\bJSON\.parse\s*\(/g, '');
    actions.push({
      fnName: header.name,
      line: idx + 1,
      hasSchema: fileHasSchema && hasAnyMarker(cleanBody, SCHEMA_CALL_MARKERS),
      hasSession: hasAnyMarker(body, SESSION_GUARD_MARKERS),
      isPreAuth: PREAUTH_ACTION_NAME_RE.test(header.name),
    });
  }
  return actions;
}

export function checkSecRsc01ServerActions(
  relPath: string,
  lines: readonly string[]
): SecurityFinding[] {
  const norm = relPath.replace(/\\/g, '/');
  if (norm.endsWith('.example') || isTestFilePath(norm) || isAuditorSelfDefinition(norm)) {
    return [];
  }
  if (!isJsTsActionExt(path.extname(norm))) {
    return [];
  }
  const findings: SecurityFinding[] = [];
  for (const action of collectAuditedServerActions(lines, lines.join('\n'))) {
    if (!action.hasSchema) {
      findings.push({
        rule_id: SEC_RSC_01_RULE,
        severity: 'MEDIUM',
        confidence: 'HEURISTIC',
        stig_owasp_ref: SEC_RSC_01_REF,
        file: relPath,
        line: action.line,
        message: `Server Action '${action.fnName}' ('use server') carece de validación de esquema (Zod/Valibot/ArkType/Superstruct).`,
        remediation:
          'Validar los argumentos de entrada con un esquema estricto (ej. Schema.safeParse(input)) antes de ejecutar mutaciones en Server Actions.',
      });
    }
    if (!action.isPreAuth && !action.hasSession) {
      findings.push({
        rule_id: SEC_RSC_01_RULE,
        severity: 'MEDIUM',
        confidence: 'HEURISTIC',
        stig_owasp_ref: SEC_RSC_01_REF,
        file: relPath,
        line: action.line,
        message: `Server Action privada '${action.fnName}' ('use server') carece de verificación de sesión/rol (auth/verifySession/getServerSession/getUser/requireRole).`,
        remediation:
          'Verificar la sesión y autorización RBAC al inicio de cada Server Action no pública (patrón Data Access Layer).',
      });
    }
  }
  return findings;
}

function buildSecMobFinding(
  relPath: string,
  line: number,
  message: string,
  remediation: string
): SecurityFinding {
  return {
    rule_id: SEC_MOB_01_RULE,
    severity: 'HIGH',
    confidence: 'HIGH',
    stig_owasp_ref: SEC_MOB_01_REF,
    file: relPath,
    line,
    message,
    remediation,
  };
}

function scanPlistCleartext(relPath: string, lines: readonly string[]): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = pickAt(lines, i);
    if (!line.includes('NSAllowsArbitraryLoads')) continue;
    const windowText = lines.slice(i, Math.min(lines.length, i + 3)).join(' ');
    if (/<true\s*\/>/i.test(windowText)) {
      findings.push(
        buildSecMobFinding(
          relPath,
          i + 1,
          'Info.plist habilita NSAllowsArbitraryLoads=<true/> desactivando App Transport Security (MASVS-NETWORK-1).',
          'Establecer NSAllowsArbitraryLoads en <false/> y exigir TLS 1.2+ con certificate pinning en dominios sensibles.'
        )
      );
    }
  }
  return findings;
}

interface MobileLineScanContext {
  readonly relPath: string;
  readonly isCapacitorConfig: boolean;
  readonly usesSharedPrefs: boolean;
}

function scanSingleMobileCodeLine(
  line: string,
  lineNo: number,
  ctx: MobileLineScanContext,
  findings: SecurityFinding[]
): void {
  const { relPath, isCapacitorConfig, usesSharedPrefs } = ctx;
  if (isCapacitorConfig && CAPACITOR_CLEARTEXT_RE.test(line)) {
    findings.push(
      buildSecMobFinding(
        relPath,
        lineNo,
        'capacitor.config habilita cleartext: true exponiendo tráfico HTTP sin cifrar (MASVS-NETWORK-1).',
        'Eliminar cleartext: true de capacitor.config en producción y usar exclusivamente endpoints HTTPS.'
      )
    );
  }
  if (WEBVIEW_FILE_ACCESS_RE.test(line)) {
    findings.push(
      buildSecMobFinding(
        relPath,
        lineNo,
        'WebView habilita acceso universal/file URLs (setAllowUniversalAccessFromFileURLs / setAllowFileAccessFromFileURLs = true).',
        'Deshabilitar acceso file:// en WebView (false) y servir recursos locales mediante WebViewAssetLoader.'
      )
    );
  }
  const asyncMatch = ASYNC_STORAGE_SET_RE.exec(line);
  if (asyncMatch?.[1] && SENSITIVE_MOBILE_KEY_RE.test(asyncMatch[1])) {
    findings.push(
      buildSecMobFinding(
        relPath,
        lineNo,
        'Almacenamiento de credenciales/tokens en texto plano mediante AsyncStorage.setItem (MASVS-STORAGE-1).',
        'Migrar tokens y secretos a Keychain/Keystore cifrado (expo-secure-store o react-native-keychain).'
      )
    );
  }
  const prefsMatch = usesSharedPrefs ? SHARED_PREFS_SET_RE.exec(line) : null;
  if (prefsMatch?.[1] && SENSITIVE_MOBILE_KEY_RE.test(prefsMatch[1])) {
    findings.push(
      buildSecMobFinding(
        relPath,
        lineNo,
        'Almacenamiento de credenciales/tokens en texto plano en SharedPreferences (MASVS-STORAGE-1).',
        'Usar flutter_secure_storage o EncryptedSharedPreferences / Android Keystore para almacenar tokens.'
      )
    );
  }
}

function scanMobileCodeLines(
  relPath: string,
  lines: readonly string[],
  isCapacitorConfig: boolean
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const ctx: MobileLineScanContext = {
    relPath,
    isCapacitorConfig,
    usesSharedPrefs: /(?:^|\W)SharedPreferences\b|\bgetSharedPreferences\b/i.test(
      lines.join('\n')
    ),
  };
  for (const [idx, line] of lines.entries()) {
    const trimmed = line.trim();
    if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
    scanSingleMobileCodeLine(line, idx + 1, ctx, findings);
  }
  return findings;
}

export function checkSecMob01MobileSecurity(
  relPath: string,
  lines: readonly string[]
): SecurityFinding[] {
  const norm = relPath.replace(/\\/g, '/');
  if (norm.endsWith('.example') || isTestFilePath(norm) || isAuditorSelfDefinition(norm)) {
    return [];
  }
  const baseName = path.basename(norm);
  const lowerBase = baseName.toLowerCase();

  if (lowerBase === 'androidmanifest.xml') {
    const findings: SecurityFinding[] = [];
    for (const [idx, line] of lines.entries()) {
      if (ANDROID_CLEARTEXT_RE.test(line)) {
        findings.push(
          buildSecMobFinding(
            relPath,
            idx + 1,
            'AndroidManifest.xml habilita android:usesCleartextTraffic="true" permitiendo tráfico HTTP sin cifrar (MASVS-NETWORK-1).',
            'Establecer android:usesCleartextTraffic="false" y definir network_security_config.xml con cleartextTrafficPermitted="false".'
          )
        );
      }
    }
    return findings;
  }

  if (lowerBase === 'info.plist') {
    return scanPlistCleartext(relPath, lines);
  }

  const isCapacitorConfig = /^capacitor\.config\.(?:ts|js|mjs|cjs|json)$/i.test(baseName);
  if (isCapacitorConfig || MOBILE_CODE_EXTS.has(path.extname(norm).toLowerCase())) {
    return scanMobileCodeLines(relPath, lines, isCapacitorConfig);
  }
  return [];
}
