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

function hasUseServerDirective(lines: readonly string[]): boolean {
  return lines.some((line) => {
    const commentIdx = line.indexOf('//');
    const codePart = (commentIdx === -1 ? line : line.slice(0, commentIdx)).trim();
    return USE_SERVER_DIRECTIVES.has(codePart);
  });
}
const EXPORT_FN_RES: readonly RegExp[] = [
  /^\s*export\s+async\s+function\s+([A-Za-z_$]\w*)\s*\(/,
  /^\s*export\s+function\s+([A-Za-z_$]\w*)\s*\(/,
  /^\s*export\s+const\s+([A-Za-z_$]\w*)\s*=\s*async\s*\(/,
  /^\s*export\s+const\s+([A-Za-z_$]\w*)\s*=\s*\(/,
];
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
const SESSION_GUARD_MARKERS = [
  'auth(',
  'getServerSession',
  'getUser(',
  'verifySession',
  'requireRole',
  'requireSession',
  'cookies(',
];

const ANDROID_CLEARTEXT_RE = /android:usesCleartextTraffic\s*=\s*["']true["']/i;
const CAPACITOR_CLEARTEXT_RE = /\bcleartext\s*:\s*true\b/i;
const WEBVIEW_FILE_ACCESS_RE =
  /\b(?:setAllowUniversalAccessFromFileURLs|setAllowFileAccessFromFileURLs)\s*\(\s*true\s*\)/;
const ASYNC_STORAGE_SET_RE = /\bAsyncStorage\.setItem\s*\(\s*([^,\r\n]{1,120})/;
const SHARED_PREFS_SET_RE = /\b(?:setString|putString)\s*\(\s*([^,\r\n]{1,120})/;
const SENSITIVE_MOBILE_KEY_RE =
  /token|jwt|secret|password|passwd|api_?key|refresh_?token|access_?token|auth/i;

function extractExportedActionName(line: string): string | null {
  for (const re of EXPORT_FN_RES) {
    const match = re.exec(line);
    if (match?.[1]) {
      return match[1];
    }
  }
  return null;
}

function collectActionBlockText(lines: readonly string[], startIdx: number): string {
  const slice: string[] = [];
  let braceDepth = 0;
  let sawOpenBrace = false;
  for (let i = startIdx; i < Math.min(lines.length, startIdx + 80); i += 1) {
    const cur = pickAt(lines, i);
    slice.push(cur);
    for (const ch of cur) {
      if (ch === '{') {
        braceDepth += 1;
        sawOpenBrace = true;
      } else if (ch === '}') {
        braceDepth -= 1;
      }
    }
    if (sawOpenBrace && braceDepth <= 0) {
      break;
    }
  }
  return slice.join('\n');
}

function hasAnyMarker(text: string, markers: readonly string[]): boolean {
  return markers.some((marker) => text.includes(marker));
}

export function checkSecRsc01ServerActions(
  relPath: string,
  lines: readonly string[]
): SecurityFinding[] {
  const norm = relPath.replace(/\\/g, '/');
  if (norm.endsWith('.example') || isTestFilePath(norm) || isAuditorSelfDefinition(norm)) {
    return [];
  }
  if (!JS_TS_EXTS.has(path.extname(norm).toLowerCase())) {
    return [];
  }
  const fullText = lines.join('\n');
  if (!hasUseServerDirective(lines)) {
    return [];
  }

  const findings: SecurityFinding[] = [];
  const fileHasSchema = hasAnyMarker(fullText, SCHEMA_VALIDATION_MARKERS);
  for (const [idx, line] of lines.entries()) {
    const fnName = extractExportedActionName(line);
    if (!fnName) continue;
    const body = collectActionBlockText(lines, idx);
    const hasSchema = fileHasSchema && hasAnyMarker(body, ['.parse(', '.safeParse(', '.safeParseAsync(', '.parseAsync(', 'v.parse(', 'v.safeParse(']);
    const hasSession = hasAnyMarker(body, SESSION_GUARD_MARKERS);
    const isPreAuth = PREAUTH_ACTION_NAME_RE.test(fnName);

    if (!hasSchema) {
      findings.push({
        rule_id: SEC_RSC_01_RULE,
        severity: 'MEDIUM',
        confidence: 'HEURISTIC',
        stig_owasp_ref: SEC_RSC_01_REF,
        file: relPath,
        line: idx + 1,
        message: `Server Action '${fnName}' ('use server') carece de validación de esquema (Zod/Valibot/ArkType parse/safeParse).`,
        remediation:
          'Validar los argumentos de entrada con un esquema estricto (ej. Schema.safeParse(input)) antes de ejecutar mutaciones en Server Actions.',
      });
    }
    if (!isPreAuth && !hasSession) {
      findings.push({
        rule_id: SEC_RSC_01_RULE,
        severity: 'MEDIUM',
        confidence: 'HEURISTIC',
        stig_owasp_ref: SEC_RSC_01_REF,
        file: relPath,
        line: idx + 1,
        message: `Server Action privada '${fnName}' ('use server') carece de verificación de sesión/rol (auth/verifySession/getServerSession/getUser/requireRole/cookies).`,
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
    usesSharedPrefs: /SharedPreferences|getSharedPreferences/i.test(lines.join('\n')),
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
