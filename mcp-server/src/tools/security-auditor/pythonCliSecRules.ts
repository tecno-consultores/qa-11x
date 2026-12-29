// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import type { SecurityFinding } from '../../types.js';
import { APSC_DV_002510_REF, isAuditorSelfDefinition, isTestFilePath } from './shared.js';

const SEC_04_CLI_REF = 'APSC-DV-002390 / 002550 / Patrón 4 (Python CLI SSRF & Symlink Guard)';
const SEC_12_CLI_REF = 'APSC-DV-002310 / CWE-636 / Fail-Secure Config Parsing';
const SUBPROCESS_CALL_RE = /\bsubprocess\.(?:run|Popen|check_output|check_call|call)\s*\(/;
const GIT_EXEC_TOKEN_RE = /['"](?:\/usr\/bin\/)?git['"]|\bgit_bin\b/;
const GIT_RISKY_SUBCMD_RE =
  /['"](?:clone|fetch|ls-remote|checkout|diff|log|show|archive|push|pull|add|rm|mv|reset)['"]/;
const GIT_DOUBLE_DASH_RE = /['"]--['"]/;
const DYNAMIC_FSTRING_ARG_RE = /,\s*f['"]/;
const DYNAMIC_IDENT_ARG_RE = /,\s*\*?[a-zA-Z_][a-zA-Z0-9_.]*\s*[,)\]]/;
const DYNAMIC_CALL_ARG_RE = /,\s*[a-zA-Z_]\w*\s*\(/;
const GIT_EXT_PROTOCOL_CALL_RE = /['"](?:ext|fd)::/i;
const URL_CLIENT_RE = /\b(?:urllib\.request\.(?:urlopen|Request)|http\.client\.HTTP(?:S)?Connection)\b/;
const PAGINATION_LOOP_RE = /\b(?:while|for)\b[^\n]*(?:next_url|next_link|next_page|pagination|link_header)/i;
const PAGINATION_HEADER_RE =
  /(?:\.headers\.get\s*\(\s*['"](?:link|location)['"]|rel\s*=\s*["']next["']|parse_next_link)/i;
const SSRF_ORIGIN_AND_LINKLOCAL_RE =
  /(?:169\.254|fd00:ec2|is_link_local|is_private|ip_address\s*\(|validate_same_origin|same_origin)/i;
const SENSITIVE_OPEN_RE =
  /\bopen\([^)]{0,160}(?:token|secret|cred|netrc|auth_file|cookie_file|key_file|password)/i;
const SENSITIVE_VAR_READ_RE =
  /\b(?:token|secret|cred|netrc|auth|cookie|key)_\w{1,40}\.(?:read_text|read_bytes)\(/i;
const PATH_READ_METHOD_RE = /\.(?:read_text|read_bytes)\(/;
const SENSITIVE_BASENAME_RE = /(?:\.netrc|(?:tokens?|credentials?|secrets?|auth)\.json)/i;
const SYMLINK_GUARD_RE = /\b(?:O_NOFOLLOW|is_symlink\s*\(|lstat\s*\(|follow_symlinks\s*=\s*False)\b/;
const FAIL_OPEN_BOOL_DIRECT_RE = /\bbool\(\s*[A-Za-z_]\w*\.get\(\s*['"]([^'"]+)['"]/;
const FAIL_OPEN_BOOL_INDEXED_RE = /\bbool\(\s*[A-Za-z_]\w*\[[^\]]+\]\.get\(\s*['"]([^'"]+)['"]/;
const SECURITY_BOOL_KEYWORDS: readonly string[] = [
  'allow',
  'enable',
  'strict',
  'verify',
  'tls',
  'ssl',
  'public',
  'private',
  'protect',
  'force',
  'dry',
  'safe',
  'auth',
  'require',
  'block',
  'deny',
  'skip',
  'disable',
  'readonly',
  'read_only',
  'insecure',
  'risky',
  'confirm',
  'mirror',
  'push',
];
const CONFIG_PARSE_MODULE_RE = /\b(?:tomllib|tomli|toml|configparser)\b/;

function hasDynamicListArg(listSlice: string): boolean {
  return (
    DYNAMIC_FSTRING_ARG_RE.test(listSlice) ||
    DYNAMIC_IDENT_ARG_RE.test(listSlice) ||
    DYNAMIC_CALL_ARG_RE.test(listSlice)
  );
}

function isSensitiveFileReadLine(line: string): boolean {
  if (SENSITIVE_OPEN_RE.test(line) || SENSITIVE_VAR_READ_RE.test(line)) {
    return true;
  }
  return line.includes('Path(') && PATH_READ_METHOD_RE.test(line) && SENSITIVE_BASENAME_RE.test(line);
}

function isSecurityBoolKey(keyName: string): boolean {
  const lower = keyName.toLowerCase();
  return SECURITY_BOOL_KEYWORDS.some((kw) => lower.includes(kw));
}

function collectCallWindow(lines: readonly string[], startIdx: number, maxLines = 5): string {
  const end = Math.min(lines.length, startIdx + maxLines);
  const parts: string[] = [];
  for (let j = startIdx; j < end; j++) {
    const line = lines[j];
    if (line === undefined) break;
    parts.push(line);
    if (line.includes(')') && j > startIdx) break;
  }
  return parts.join(' ');
}

function hasNearbyPattern(
  lines: readonly string[],
  centerIdx: number,
  pattern: RegExp,
  radius = 12
): boolean {
  const start = Math.max(0, centerIdx - radius);
  const end = Math.min(lines.length, centerIdx + radius + 1);
  for (let j = start; j < end; j++) {
    const candidate = lines[j];
    if (candidate !== undefined && pattern.test(candidate)) return true;
  }
  return false;
}

function extractFirstListArgSlice(callWindow: string): string {
  const openIdx = callWindow.indexOf('[');
  if (openIdx === -1) return '';
  const closeIdx = callWindow.indexOf(']', openIdx + 1);
  return closeIdx === -1 ? callWindow.slice(openIdx) : callWindow.slice(openIdx, closeIdx + 1);
}

function checkGitSubprocessArgInjection(
  relPath: string,
  lines: readonly string[],
  idx: number,
  line: string
): SecurityFinding | null {
  if (!SUBPROCESS_CALL_RE.test(line)) return null;
  const callWindow = collectCallWindow(lines, idx);
  if (!GIT_EXEC_TOKEN_RE.test(callWindow)) return null;

  if (GIT_EXT_PROTOCOL_CALL_RE.test(callWindow) && !callWindow.includes('protocol.ext.allow=never')) {
    return {
      rule_id: 'SEC-03',
      severity: 'HIGH',
      confidence: 'MEDIUM',
      stig_owasp_ref: APSC_DV_002510_REF,
      file: relPath,
      line: idx + 1,
      message:
        'Invocación subprocess de git con esquema ext::/fd:: sin bloquear protocol.ext.allow=never (riesgo de ejecución arbitraria).',
      remediation:
        'Rechazar esquemas ext::/fd:: antes de invocar git y fijar -c protocol.ext.allow=never en subprocesos git.',
    };
  }

  const listSlice = extractFirstListArgSlice(callWindow);
  if (!listSlice || !GIT_RISKY_SUBCMD_RE.test(listSlice)) return null;
  if (GIT_DOUBLE_DASH_RE.test(listSlice)) return null;
  if (!hasDynamicListArg(listSlice)) return null;

  return {
    rule_id: 'SEC-03',
    severity: 'HIGH',
    confidence: 'MEDIUM',
    stig_owasp_ref: APSC_DV_002510_REF,
    file: relPath,
    line: idx + 1,
    message:
      'Invocación subprocess de git con argumentos dinámicos sin separador literal "--" (riesgo de inyección de opciones como --upload-pack).',
    remediation:
      'Insertar el separador "--" antes de rutas/refs/URLs dinámicos y validar que los argumentos no inicien con "-" ni usen esquemas ext::.',
  };
}

function checkPaginationSsrf(relPath: string, lines: readonly string[], fullText: string): SecurityFinding[] {
  if (!URL_CLIENT_RE.test(fullText) || SSRF_ORIGIN_AND_LINKLOCAL_RE.test(fullText)) {
    return [];
  }
  const hasHeaderFollow = PAGINATION_HEADER_RE.test(fullText);
  for (const [i, rawLine] of lines.entries()) {
    const trimmed = rawLine.trim();
    if (trimmed.startsWith('#')) continue;
    if (PAGINATION_LOOP_RE.test(trimmed) || (hasHeaderFollow && URL_CLIENT_RE.test(trimmed))) {
      return [
        {
          rule_id: 'SEC-04',
          severity: 'HIGH',
          confidence: 'MEDIUM',
          stig_owasp_ref: SEC_04_CLI_REF,
          file: relPath,
          line: i + 1,
          message:
            'Paginación HTTP con urllib/http.client siguiendo enlaces Link/next/Location sin validar mismo origen ni bloquear IPs link-local/metadata (169.254.0.0/16, fd00:ec2::254).',
          remediation:
            'Validar esquema HTTPS y mismo origen (urlparse().netloc) en cada enlace de paginación y rechazar IPs privadas/link-local (169.254.0.0/16, fd00:ec2::254).',
        },
      ];
    }
  }
  return [];
}

function checkSensitiveFileNoFollow(
  relPath: string,
  lines: readonly string[],
  idx: number,
  line: string
): SecurityFinding | null {
  if (!isSensitiveFileReadLine(line)) return null;
  if (hasNearbyPattern(lines, idx, SYMLINK_GUARD_RE, 12)) return null;
  return {
    rule_id: 'SEC-04',
    severity: 'HIGH',
    confidence: 'MEDIUM',
    stig_owasp_ref: SEC_04_CLI_REF,
    file: relPath,
    line: idx + 1,
    message:
      'Lectura de archivo sensible de credenciales/tokens con open()/read_text() sin guarda O_NOFOLLOW ni verificación is_symlink().',
    remediation:
      'Abrir archivos de tokens/credenciales con os.open(..., os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)) o verificar previamente is_symlink() y permisos 0600.',
  };
}

function checkFailOpenBoolCoercion(
  relPath: string,
  line: string,
  lineNum: number,
  isConfigModule: boolean
): SecurityFinding | null {
  const match = FAIL_OPEN_BOOL_DIRECT_RE.exec(line) ?? FAIL_OPEN_BOOL_INDEXED_RE.exec(line);
  if (!match) return null;
  if (line.includes('isinstance(')) return null;
  const keyName = match[1] ?? '';
  if (!isSecurityBoolKey(keyName) && !isConfigModule) return null;
  return {
    rule_id: 'SEC-12',
    severity: 'HIGH',
    confidence: 'MEDIUM',
    stig_owasp_ref: SEC_12_CLI_REF,
    file: relPath,
    line: lineNum,
    message: `Coerción fail-open bool(mapping.get("${keyName}")) en Python: cadenas como "false" o "0" evalúan a True.`,
    remediation:
      'Validar estrictamente isinstance(val, bool) o parsear cadenas explícitamente ("true"/"1" vs "false"/"0") rechazando tipos inválidos en modo fail-closed.',
  };
}

export function checkPythonCliSecRules(relPath: string, lines: string[]): SecurityFinding[] {
  if (!relPath.endsWith('.py') || relPath.endsWith('.example')) return [];
  if (isTestFilePath(relPath) || isAuditorSelfDefinition(relPath)) return [];

  const fullText = lines.join('\n');
  const isConfigModule = CONFIG_PARSE_MODULE_RE.test(fullText);
  const findings: SecurityFinding[] = [...checkPaginationSsrf(relPath, lines, fullText)];

  for (const [i, line] of lines.entries()) {
    if (line.trim().startsWith('#')) continue;

    const gitHit = checkGitSubprocessArgInjection(relPath, lines, i, line);
    if (gitHit) findings.push(gitHit);

    const symlinkHit = checkSensitiveFileNoFollow(relPath, lines, i, line);
    if (symlinkHit) findings.push(symlinkHit);

    const boolHit = checkFailOpenBoolCoercion(relPath, line, i + 1, isConfigModule);
    if (boolHit) findings.push(boolHit);
  }

  return findings;
}
