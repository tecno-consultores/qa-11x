// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import type { SecurityFinding } from '../../types.js';
import { reportDebugCatchError } from '../../utils/diagnosticFormatter.js';
import { SEC_11_REF, UI_11X_02_REF, isTestFilePath, readTextFileSafe } from './shared.js';

const UI_GEOMETRY_EXTS = new Set(['.vue', '.svelte', '.tsx', '.jsx', '.html']);

export function checkUi11x01VisualGeometry(relPath: string, lines: string[]): SecurityFinding[] {
  const dotIdx = relPath.lastIndexOf('.');
  if (dotIdx < 0 || !UI_GEOMETRY_EXTS.has(relPath.slice(dotIdx))) {
    return [];
  }
  const findings: SecurityFinding[] = [];

  for (const [i, line] of lines.entries()) {
    if (line.includes('<footer') && (/\bfixed\b/.test(line) || line.includes('position: fixed'))) {
      findings.push({
        rule_id: 'UI-11X-01',
        severity: 'MEDIUM',
        stig_owasp_ref: 'Refactoring UI / Spec 70 / Anti-JSDOM',
        file: relPath,
        line: i + 1,
        message: 'Footer con posición fija detectado (roba espacio vertical e infringe ergonomía in-flow).',
        remediation: 'Ubicar el <footer> en el flujo natural dentro del contenedor principal con margin-top: auto.',
      });
    }

    if (line.includes('outline-none') && !line.includes('focus-visible:') && !line.includes('outline-hidden')) {
      findings.push({
        rule_id: 'UI-11X-01',
        severity: 'MEDIUM',
        stig_owasp_ref: 'WCAG 2.1 AA (2.4.7 Focus Visible)',
        file: relPath,
        line: i + 1,
        message: 'Clase outline-none sin reemplazo focus-visible detectada (elimina indicador de foco para accesibilidad).',
        remediation: 'Utilizar focus-visible:ring-2 o outline-hidden con un indicador visual accesible.',
      });
    }

    if (line.includes('text-white/50') || line.includes('text-white/40') || line.includes('text-white/30')) {
      findings.push({
        rule_id: 'UI-11X-01',
        severity: 'MEDIUM',
        stig_owasp_ref: 'WCAG 2.1 AA (1.4.3 Contrast Minimum 4.5:1)',
        file: relPath,
        line: i + 1,
        message: 'Texto blanco translúcido con opacidad <= 50% detectado (degrada el ratio de contraste 4.5:1).',
        remediation: 'Utilizar colores sólidos con contraste garantizado como text-slate-300 o text-white/80.',
      });
    }
  }

  return findings;
}


function checkRawSubInActorUsername(relPath: string, lines: string[]): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const rawSubPattern =
    /actor_username\s*[:=]\s*(?:claims\.get\(\s*["']sub["']\s*\)|claims\[\s*["']sub["']\s*\]|(?:token|payload|jwt_payload)\.sub\b)/;

  for (const [i, line] of lines.entries()) {
    if (line.trim().startsWith('#') || line.trim().startsWith('//')) continue;
    if (rawSubPattern.test(line)) {
      findings.push({
        rule_id: 'SEC-11',
        severity: 'HIGH',
        stig_owasp_ref: SEC_11_REF,
        file: relPath,
        line: i + 1,
        message:
          'Asignación directa de JWT "sub" (UUID crudo) a actor_username detectada en bitácora de auditoría.',
        remediation:
          'Resolver actor_username a un nombre humano legible (ej. user.username o claims.get("username")) y nunca almacenar un UUID v4 crudo como nombre visible.',
      });
    }
  }
  return findings;
}

function isDirectRealAuditFunctionTest(fullContent: string): boolean {
  const importsRealAuditFn = fullContent
    .split(/\r?\n/)
    .some(
      (line) =>
        /\bfrom[ \t]+[\w.]*audit[ \t]+import\b/.test(line) &&
        (line.includes('write_audit_log') || line.includes('writeAuditLog'))
    );
  const patchesAuditFn =
    /(?:patch|setattr)\s*\([^)]*(?:write_audit_log|writeAuditLog)/.test(fullContent) ||
    /\b(?:write_audit_log|writeAuditLog)\s*=\s*(?:AsyncMock|MagicMock|vi\.fn)/.test(fullContent);

  if (importsRealAuditFn && !patchesAuditFn) {
    return true;
  }

  return (
    (fullContent.includes('record_sha256_hash') || fullContent.includes('prev_record_hash')) &&
    !patchesAuditFn
  );
}

const AUDIT_MOCK_ASSERT_METHOD_RE =
  /\bassert_(?:(?:not_)?(?:called|awaited)\w*|any_(?:call|await)|has_(?:calls|awaits))\b/;
const AUDIT_MOCK_INSPECT_ATTR_RE =
  /\b(?:(?:call|await)_(?:args|args_list|count)|toHaveBeenCalled(?:With|Times))\b/;

function checkBlindAuditMockInTests(relPath: string, lines: string[]): SecurityFinding[] {
  const fullContent = lines.join('\n');
  const mocksAudit =
    fullContent.includes('write_audit_log') || fullContent.includes('writeAuditLog');
  if (!mocksAudit) return [];

  if (isDirectRealAuditFunctionTest(fullContent)) return [];

  const hasMockReplacement =
    fullContent.includes('AsyncMock') ||
    fullContent.includes('MagicMock') ||
    fullContent.includes('vi.fn(') ||
    fullContent.includes('jest.fn(');
  if (!hasMockReplacement) return [];

  if (
    AUDIT_MOCK_ASSERT_METHOD_RE.test(fullContent) ||
    AUDIT_MOCK_INSPECT_ATTR_RE.test(fullContent)
  ) {
    return [];
  }

  const lineIdx = lines.findIndex(
    (l) => l.includes('write_audit_log') || l.includes('writeAuditLog')
  );

  return [
    {
      rule_id: 'SEC-11',
      severity: 'HIGH',
      stig_owasp_ref: SEC_11_REF,
      file: relPath,
      line: lineIdx + 1,
      message:
        'Mock ciego sobre write_audit_log detectado sin aserciones sobre los argumentos recibidos (assert_called_once / call_args).',
      remediation:
        'Inspeccionar explícitamente los argumentos pasados a write_audit_log verificando que actor_username y resource_display_name sean legibles y no UUIDs crudos.',
    },
  ];
}

export function checkSec11AuditSemanticIntegrity(relPath: string, lines: string[]): SecurityFinding[] {
  if (
    !relPath.endsWith('.py') &&
    !relPath.endsWith('.ts') &&
    !relPath.endsWith('.js') &&
    !relPath.endsWith('.php')
  ) {
    return [];
  }
  if (isTestFilePath(relPath)) {
    return checkBlindAuditMockInTests(relPath, lines);
  }
  return checkRawSubInActorUsername(relPath, lines);
}

function checkCatchAllDomainElse(relPath: string, lines: string[]): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const catchAllPattern =
    /(?:\belse\s*\{\s*|\belse\s+)return\s+["'](?:MAINTENANCE|MANTENIMIENTO|CAÍDA|CAIDA|CRITICAL|SECURITY|SEGURIDAD)["']/i;

  for (const [i, line] of lines.entries()) {
    if (catchAllPattern.test(line)) {
      findings.push({
        rule_id: 'UI-11X-02',
        severity: 'MEDIUM',
        stig_owasp_ref: UI_11X_02_REF,
        file: relPath,
        line: i + 1,
        message:
          'Cláusula else genérica detectada devolviendo una insignia de dominio específica (ej. MAINTENANCE / MANTENIMIENTO).',
        remediation:
          'Mapear explícitamente cada categoría de evento (CAÍDA, MANTENIMIENTO, RESPALDO, SEGURIDAD, OPERACIÓN) y usar una etiqueta neutral (OPERACIÓN / INFO) en el caso por defecto.',
      });
    }
  }
  return findings;
}

const UI_INTERVAL_EXTS = new Set(['.vue', '.svelte', '.tsx', '.jsx']);
const UI_DUAL_REFRESH_EXTS = new Set(['.vue', '.svelte', '.tsx', '.jsx', '.ts']);

function checkUncleanedSetInterval(relPath: string, lines: string[]): SecurityFinding[] {
  const dotIdx = relPath.lastIndexOf('.');
  const isUiFile =
    (dotIdx >= 0 && UI_INTERVAL_EXTS.has(relPath.slice(dotIdx))) ||
    relPath.endsWith('.component.ts');
  if (!isUiFile) {
    return [];
  }
  const fullContent = lines.join('\n');
  if (!fullContent.includes('setInterval(')) return [];
  if (fullContent.includes('clearInterval(')) return [];

  const lineIdx = lines.findIndex((l) => l.includes('setInterval('));
  return [
    {
      rule_id: 'UI-11X-02',
      severity: 'HIGH',
      stig_owasp_ref: UI_11X_02_REF,
      file: relPath,
      line: lineIdx + 1,
      message:
        'Uso de setInterval() en componente UI sin limpieza correspondiente con clearInterval() en onUnmounted / useEffect / onDestroy / ngOnDestroy.',
      remediation:
        'Almacenar el identificador del intervalo y limpiarlo con clearInterval() dentro de onUnmounted (Vue 3), retorno de useEffect/$effect (React/Svelte) o ngOnDestroy (Angular).',
    },
  ];
}

export function checkUi11x02DualRefreshAndSemanticElse(
  relPath: string,
  lines: string[]
): SecurityFinding[] {
  const dotIdx = relPath.lastIndexOf('.');
  if (dotIdx < 0 || !UI_DUAL_REFRESH_EXTS.has(relPath.slice(dotIdx))) {
    return [];
  }
  if (isTestFilePath(relPath)) return [];

  return [
    ...checkCatchAllDomainElse(relPath, lines),
    ...checkUncleanedSetInterval(relPath, lines),
  ];
}

const PACKAGE_JSON_FILENAME = 'package.json';
const ESLINTRC_JSON_FILENAME = '.eslintrc.json';

function checkSingleDirNpmrc(baseDir: string, relPrefix: string): SecurityFinding | null {
  const pkgPath = path.join(baseDir, PACKAGE_JSON_FILENAME);
  if (!fs.existsSync(pkgPath)) return null;

  const npmrcCandidates = [
    path.join(baseDir, '.npmrc'),
    path.join(baseDir, 'npmrc.example'),
    path.join(baseDir, '.npmrc.example'),
  ];

  for (const candidate of npmrcCandidates) {
    if (fs.existsSync(candidate)) {
      const activeLines = fs
        .readFileSync(candidate, 'utf8')
        .split(/\r?\n/)
        .filter((ln) => {
          const t = ln.trim();
          return t.length > 0 && !t.startsWith('#') && !t.startsWith(';');
        });
      if (activeLines.some((ln) => /^\s*ignore-scripts\s*=\s*true(?:\s|$)/i.test(ln))) {
        return null;
      }
    }
  }

  return {
    rule_id: 'SEC-09',
    severity: 'HIGH',
    stig_owasp_ref: 'OWASP SFL / Zero-Trust NPM',
    file: relPrefix ? `${relPrefix}/.npmrc` : '.npmrc',
    line: 1,
    message: 'Proyecto Node.js carece de archivo .npmrc con directiva estricta ignore-scripts=true.',
    remediation:
      'Crear .npmrc con ignore-scripts=true para prevenir ejecución de scripts maliciosos en instalación.',
  };
}

function readJsonObjectSafe(filePath: string): Record<string, unknown> | null {
  if (!fs.existsSync(filePath)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as unknown;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch (err: unknown) {
    // JSON malformado o ilegible se devuelve como null; los verificadores superiores tratan null como ausente
    reportDebugCatchError('security-auditor.readJsonObjectSafe', err);
    return null;
  }
}

function checkLegacyPnpmField(pkgObj: Record<string, unknown>, relPrefix: string): SecurityFinding | null {
  const rawPnpm = pkgObj.pnpm;
  if (!rawPnpm || typeof rawPnpm !== 'object' || Array.isArray(rawPnpm)) return null;
  if (!('onlyBuiltDependencies' in rawPnpm)) return null;
  return {
    rule_id: 'SEC-09',
    severity: 'MEDIUM',
    stig_owasp_ref: 'OWASP SFL / pnpm 12 Supply-Chain allowBuilds',
    file: relPrefix ? `${relPrefix}/${PACKAGE_JSON_FILENAME}` : PACKAGE_JSON_FILENAME,
    line: 1,
    message:
      'package.json declara pnpm.onlyBuiltDependencies (ignorado en pnpm 12+ con ERR_PNPM_IGNORED_BUILDS).',
    remediation:
      'Eliminar la clave "pnpm" de package.json y declarar el mapa booleano allowBuilds en pnpm-workspace.yaml.',
  };
}

function hasSecurityPluginV3(pkgObj: Record<string, unknown>): boolean {
  const deps: Record<string, unknown> = {
    ...((pkgObj.dependencies as Record<string, unknown> | undefined) ?? {}),
    ...((pkgObj.devDependencies as Record<string, unknown> | undefined) ?? {}),
  };
  const ver = deps['eslint-plugin-security'];
  return typeof ver === 'string' && /^(?:\^|~|>=)?3\./.test(ver.trim());
}

function checkLegacyEslintSecurityConfig(
  baseDir: string,
  pkgObj: Record<string, unknown>,
  relPrefix: string
): SecurityFinding | null {
  if (!hasSecurityPluginV3(pkgObj)) return null;
  const eslintObj = readJsonObjectSafe(path.join(baseDir, ESLINTRC_JSON_FILENAME));
  if (!eslintObj || !Array.isArray(eslintObj.extends)) return null;
  if (!eslintObj.extends.includes('plugin:security/recommended')) return null;
  return {
    rule_id: 'SEC-09',
    severity: 'MEDIUM',
    stig_owasp_ref: 'OWASP SAST / ESLint 8 + eslint-plugin-security v3',
    file: relPrefix ? `${relPrefix}/${ESLINTRC_JSON_FILENAME}` : ESLINTRC_JSON_FILENAME,
    line: 1,
    message:
      '.eslintrc.json extiende "plugin:security/recommended" (Flat Config) con eslint-plugin-security v3 en ESLint 8 clásico.',
    remediation:
      'Reemplazar "plugin:security/recommended" por "plugin:security/recommended-legacy" en .eslintrc.json.',
  };
}

function checkSec09NodeToolchainHygiene(baseDir: string, relPrefix: string): SecurityFinding[] {
  const pkgObj = readJsonObjectSafe(path.join(baseDir, PACKAGE_JSON_FILENAME));
  if (!pkgObj) return [];
  const findings: SecurityFinding[] = [];
  const legacyPnpm = checkLegacyPnpmField(pkgObj, relPrefix);
  if (legacyPnpm) findings.push(legacyPnpm);
  const legacyEslint = checkLegacyEslintSecurityConfig(baseDir, pkgObj, relPrefix);
  if (legacyEslint) findings.push(legacyEslint);
  return findings;
}

function appendChildSubdirs(projectPath: string, container: string, dirs: Set<string>): void {
  const containerPath = path.join(projectPath, container);
  if (!fs.existsSync(containerPath)) return;
  try {
    for (const entry of fs.readdirSync(containerPath, { withFileTypes: true })) {
      if (entry.isDirectory() && !entry.name.startsWith('.')) {
        dirs.add(path.join(container, entry.name));
      }
    }
  } catch {
    // ignore unreadable subdir containers
  }
}

function collectWorkspaceSubdirs(projectPath: string, staticSubdirs: readonly string[]): string[] {
  const dirs = new Set<string>(staticSubdirs);
  for (const container of ['apps', 'services', 'packages']) {
    appendChildSubdirs(projectPath, container, dirs);
  }
  return Array.from(dirs);
}

export function checkSec09Npmrc(projectPath: string): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const rootFinding = checkSingleDirNpmrc(projectPath, '');
  if (rootFinding) findings.push(rootFinding);
  findings.push(...checkSec09NodeToolchainHygiene(projectPath, ''));

  const subDirs = collectWorkspaceSubdirs(projectPath, [
    'vue3',
    'react-frontend',
    'node-backend',
    'frontend',
    'mcp-server',
    'mobile-appium',
    'angular',
    'next',
    'svelte',
    'web',
    'client',
  ]);
  for (const sub of subDirs) {
    const subDir = path.join(projectPath, sub);
    const subFinding = checkSingleDirNpmrc(subDir, sub);
    if (subFinding) findings.push(subFinding);
    findings.push(...checkSec09NodeToolchainHygiene(subDir, sub));
  }
  return findings;
}

export function isNonHttpNodeCliEntry(projectPath: string, relFile: string): boolean {
  if (!relFile.endsWith('index.ts')) return false;
  try {
    const text = fs.readFileSync(path.join(projectPath, relFile), 'utf8');
    const hasCliSignal = text.startsWith('#!/usr/bin/env node') || text.includes('StdioServerTransport');
    const hasHttpSignal = /\b(?:express|fastify|Hono|createServer|NestFactory|Koa)\b/.test(text);
    return hasCliSignal && !hasHttpSignal;
  } catch {
    return false;
  }
}

const SEC08_OSHP_SCAN_EXTS = new Set([
  '.py',
  '.ts',
  '.js',
  '.mjs',
  '.cjs',
  '.mts',
  '.php',
  '.go',
  '.rs',
  '.java',
  '.kt',
  '.cs',
  '.yaml',
  '.yml',
  '.conf',
]);
const SEC08_EXPLICIT_HEADER_MARKERS = [
  'Strict-Transport-Security',
  'Content-Security-Policy',
  'X-Content-Type-Options',
  'SECURE_HSTS_SECONDS',
  'SECURE_CONTENT_TYPE_NOSNIFF',
  'SecurityMiddleware',
  'SecurityFilterChain',
  'UseHsts(',
  'Talisman(',
  'SetResponseHeaderLayer',
  'unrolled/secure',
  'contentSecurityPolicy(',
  'httpStrictTransportSecurity(',
] as const;
const SEC08_NODE_OSHP_MIDDLEWARE_RE =
  /['"]@fastify\/helmet['"]|\bfastifyHelmet\b|\bhelmet\s*\(|\bsecureHeaders\s*\(/;
const SEC08_CSP_DISABLED_RE = /\bcontentSecurityPolicy\s*:\s*false\b/;
const SEC08_JS_HTTP_SERVER_RE =
  /\b(?:NestFactory|express|fastify|Hono|Koa|createServer)\b/;
const SEC08_POLYGLOT_HTTP_ENTRY_RE =
  /\b(?:Flask\s*\(|gin\.(?:Default|New)|chi\.NewRouter|echo\.New|fiber\.New|http\.ListenAndServe|axum::Router|actix_web::HttpServer|rocket::build|WebApplication\.CreateBuilder|@SpringBootApplication)\b/;

function stripCommentLinesForOshp(text: string): string {
  return text
    .split(/\r?\n/)
    .filter((ln) => {
      const t = ln.trim();
      return !t.startsWith('#') && !t.startsWith('//') && !t.startsWith('*') && !t.startsWith('/*');
    })
    .join('\n');
}

function hasValidOshpHeadersConfig(text: string): boolean {
  const activeText = stripCommentLinesForOshp(text);
  if (SEC08_EXPLICIT_HEADER_MARKERS.some((marker) => activeText.includes(marker))) {
    return true;
  }
  if (!SEC08_NODE_OSHP_MIDDLEWARE_RE.test(activeText)) {
    return false;
  }
  return !SEC08_CSP_DISABLED_RE.test(activeText);
}

function isClassicBackendEntryPath(relFile: string): boolean {
  return (
    relFile.endsWith('main.py') ||
    relFile.endsWith('app.py') ||
    relFile.endsWith('wsgi.py') ||
    relFile.endsWith('asgi.py') ||
    relFile.endsWith('manage.py') ||
    relFile.endsWith('server.ts') ||
    relFile.endsWith('public/index.php') ||
    relFile.endsWith('Kernel.php') ||
    relFile.endsWith('routes/api.php')
  );
}

const SEC08_JS_ENTRY_SUFFIXES = [
  'main.ts',
  'app.ts',
  'server.js',
  'index.js',
  'app.js',
  'main.js',
] as const;
const SEC08_POLY_ENTRY_SUFFIXES = [
  '.py',
  'main.go',
  'server.go',
  'main.rs',
  'Program.cs',
  'Startup.cs',
  'Application.java',
  'Application.kt',
] as const;

function isPolyglotOrJsHttpBackendEntry(projectPath: string, relFile: string): boolean {
  const norm = relFile.replace(/\\/g, '/');
  const isJsCandidate = SEC08_JS_ENTRY_SUFFIXES.some((s) => norm.endsWith(s));
  const isPolyCandidate = !isJsCandidate && SEC08_POLY_ENTRY_SUFFIXES.some((s) => norm.endsWith(s));
  if (!isJsCandidate && !isPolyCandidate) return false;
  const text = readTextFileSafe(path.join(projectPath, relFile));
  if (text === null) return false;
  return isJsCandidate ? SEC08_JS_HTTP_SERVER_RE.test(text) : SEC08_POLYGLOT_HTTP_ENTRY_RE.test(text);
}

export function checkSec08Oshp(projectPath: string, allRelFiles: string[]): SecurityFinding[] {
  const prodFiles = allRelFiles.filter((f) => !isTestFilePath(f));
  const hasBackendApp = prodFiles.some(
    (f) =>
      (isClassicBackendEntryPath(f) && !isNonHttpNodeCliEntry(projectPath, f)) ||
      isPolyglotOrJsHttpBackendEntry(projectPath, f)
  );
  if (!hasBackendApp) return [];

  for (const relFile of prodFiles) {
    const ext = path.extname(relFile).toLowerCase();
    if (!SEC08_OSHP_SCAN_EXTS.has(ext)) continue;
    const fullPath = path.join(projectPath, relFile);
    try {
      const text = fs.readFileSync(fullPath, 'utf8');
      if (hasValidOshpHeadersConfig(text)) {
        return [];
      }
    } catch (err: unknown) {
      // Continuar buscando cabeceras OSHP en el resto del proyecto si un archivo puntual es ilegible
      reportDebugCatchError('security-auditor.checkSec08Oshp', err);
    }
  }

  return [
    {
      rule_id: 'SEC-08',
      severity: 'MEDIUM',
      stig_owasp_ref: 'OWASP 5.4.4 / Cabeceras OSHP',
      file: 'src/',
      line: 1,
      message: 'No se detectó configuración de cabeceras de seguridad OWASP OSHP (HSTS, CSP, X-Content-Type-Options).',
      remediation: 'Incorporar middleware de seguridad inyectando HSTS, CSP estricto y X-Content-Type-Options: nosniff.',
    },
  ];
}

