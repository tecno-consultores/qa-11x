// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import type { execFileSync } from 'child_process';
import {
  checkLintEvidenceForDirtyCode,
  checkRedGreenEvidenceForDirtyCode,
  checkUnitEvidenceForDirtyCode,
} from '../services/qa-evidence.js';
import {
  evaluateUpdateStatus,
  type EvaluateUpdateOptions,
} from '../services/version-manager.js';
import {
  TIER_ENTERPRISE,
  TIER_STANDARD,
  TIER_STARTER,
  formatQa11xStatusBanner,
  isTierAtLeast,
  readQa11xConfig,
  type LoadedQa11xConfig,
} from '../services/qa11xConfig.js';
import { resolveSafeProjectPath } from '../security/workspacePathValidator.js';
import { resolveSafeChildPath } from '../services/github-fetcher.js';
import {
  findFirstCalmArchitectureRelPath,
  isUpstreamBlueprintsRepo,
  resolveEffectiveQa11xTier,
} from '../services/projectContextDetector.js';
import { auditSecurityStigOwasp } from './security-auditor.js';
import { defaultGraphifyBuilder } from './blast-radius.js';
import { hasAnalyzableSourceCode } from './standardReadiness.js';
import {
  buildLiveCanonicalToolsCatalog,
  verifyMcpToolsCatalogIntegrity,
} from '../server/toolsCatalogDigest.js';
import { validateCalmArchitecture } from './validateCalmArchitecture.js';
import { CertifyGateResult, GateCheckStatus, StandardTier } from '../types.js';
import { pickAt, reportDebugCatchError } from '../utils/diagnosticFormatter.js';
import { CANONICAL_IGNORED_DIRS } from '../utils/ignoredDirs.js';
import {
  type BoundaryRuleEntry,
  collectRoadmapGraduationWarnings,
  evaluateDeclarativeBoundaryEdge,
  loadProjectBoundaryRules,
  validateBilingualRoadmapFiles,
  validateSingleRoadmapFile,
} from './certifyHelpers.js';
import { checkActiveSpecConformance } from './certifySpecConformance.js';
import { checkIgnoredTestsParity } from './certifyGitignoreParity.js';
import { checkExecutableScriptsModeParity } from './certifyExecModeParity.js';
import {
  type CertifyBackendRoute,
  evaluateDjangoOrmParity,
  evaluatePolyglotOrmParity,
  extractDjangoRoutesFromProject,
  extractDotnetRoutes,
  extractFlutterHttpCalls,
  extractFullstackJsFileRoutes,
  extractGoRoutes,
  extractJavaSpringRoutes,
  extractPhpRoutesEnhanced,
  extractRustRoutes,
  extractSymfonyYamlRoutes,
  hasUnitTestForUiComponent,
  isFullstackServerRouteFile,
  isMultiFrameworkUiComponent,
  isMultiFrameworkUiUnitFile,
  stripJsCommentsPreserveLines,
} from './certifyFrameworkParity.js';
import { extractFastifyRoutesWithHandled } from './certifyFastifyParity.js';
import {
  extractFlaskRoutesFromFiles,
  extractKoaHonoRoutesFromFiles,
  extractNestJsRoutesFromFiles,
  extractNuxtNitroRoutesFromFiles,
  hasNuxtConfigInDir,
  isFlaskPythonCode,
  isKoaOrHonoPrefixedCode,
  isNuxtLayoutVueFile,
  isNuxtNitroRouteFile,
} from './certifyWebFrameworksParity.js';

const GATE_STATUS_PASSED: GateCheckStatus = 'PASSED';
const GATE_STATUS_FAILED: GateCheckStatus = 'FAILED';
const GATE_STATUS_SKIPPED: GateCheckStatus = 'SKIPPED';

const IGNORED_SCAN_DIRS = CANONICAL_IGNORED_DIRS;

interface GateCheckOutcome {
  passed: boolean;
  status: GateCheckStatus;
  blockers: string[];
  warnings?: string[];
}

function buildCheckOutcome(
  status: GateCheckStatus,
  blockers: string[] = [],
  warnings: string[] = []
): GateCheckOutcome {
  return {
    passed: status === GATE_STATUS_PASSED,
    status,
    blockers,
    ...(warnings.length > 0 ? { warnings } : {}),
  };
}

export interface CertifyGateOptions {
  requireLintEvidence?: boolean;
  requireUnitEvidence?: boolean;
  requireRedGreenEvidence?: boolean;
  strict?: boolean;
  allowUnmergedExamples?: boolean;
  execFileSyncFn?: typeof execFileSync;
  astGraphBuilder?: (projectPath: string, signal?: AbortSignal) => boolean | Promise<boolean>;
  updateOptions?: Partial<Omit<EvaluateUpdateOptions, 'projectPath'>>;
  signal?: AbortSignal;
}

function throwIfCertifyAborted(signal?: AbortSignal): void {
  if (!signal?.aborted) return;
  const reason: unknown = signal.reason;
  if (reason instanceof Error) {
    throw reason;
  }
  throw new Error(
    typeof reason === 'string' && reason.length > 0
      ? reason
      : 'certify_11x_gate abortado por timeout o cancelación.'
  );
}

const ALLOWED_ENV_EXAMPLES = new Set(['.env.example', 'env.example']);
const ENV_VARIANT_EXAMPLE_RE = /^(?:\.?env\.[a-z0-9_-]+|[a-z0-9][a-z0-9._-]*\.env)\.example$/i;

function isDeploymentEnvTemplate(fileName: string): boolean {
  return ALLOWED_ENV_EXAMPLES.has(fileName) || ENV_VARIANT_EXAMPLE_RE.test(fileName);
}

function checkUnmergedExamples(
  projectPath: string,
  allowUnmergedExamples?: boolean
): GateCheckOutcome {
  const optIn =
    allowUnmergedExamples === true || process.env.QA11X_BLUEPRINT_SOURCE_REPO === '1';
  if (optIn) {
    return buildCheckOutcome(GATE_STATUS_SKIPPED);
  }

  const blockers: string[] = [];
  try {
    const files = fs.readdirSync(projectPath);
    for (const file of files) {
      if (isDeploymentEnvTemplate(file)) continue;
      if (file.endsWith('.example') && !file.startsWith('.git')) {
        blockers.push(`Archivo .example sin fusionar en la raíz: ${file}`);
      }
    }
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
      // Missing target workspace directory yields SKIPPED rather than crashing pre-creation probes
      return buildCheckOutcome(GATE_STATUS_SKIPPED);
    }
    reportDebugCatchError('certifyGate.checkUnmergedExamples', err);
    return buildCheckOutcome(GATE_STATUS_FAILED, [
      'No se pudo enumerar el directorio raíz para verificar archivos .example sin fusionar.',
    ]);
  }

  return buildCheckOutcome(blockers.length === 0 ? GATE_STATUS_PASSED : GATE_STATUS_FAILED, blockers);
}

interface JsonStringResult {
  value: string;
  endIdx: number;
}

function readJsonQuotedString(text: string, startQuoteIdx: number): JsonStringResult {
  let i = startQuoteIdx + 1;
  let out = '';
  while (i < text.length) {
    const ch = text[i];
    if (ch === '\\') {
      out += text.slice(i, i + 2);
      i += 2;
      continue;
    }
    if (ch === '"') {
      return { value: out, endIdx: i };
    }
    out += ch;
    i++;
  }
  return { value: out, endIdx: text.length - 1 };
}

function skipWhitespace(text: string, idx: number): number {
  let i = idx;
  while (i < text.length) {
    const ch = text[i];
    if (ch === undefined || !/\s/.test(ch)) {
      break;
    }
    i++;
  }
  return i;
}

const REACT_FRONTEND_DIR = 'react-frontend';
const FRONTEND_DIR = 'frontend';
const PACKAGE_JSON_FILE = 'package.json';

interface JsonScopeFrame {
  type: 'object' | 'array';
  keys: Set<string>;
  expectingKey: boolean;
}

function handleJsonStringToken(
  jsonText: string,
  startIdx: number,
  top: JsonScopeFrame | undefined,
  duplicates: string[]
): number {
  const parsed = readJsonQuotedString(jsonText, startIdx);
  const afterQuote = skipWhitespace(jsonText, parsed.endIdx + 1);
  if (top?.type === 'object' && top.expectingKey && jsonText[afterQuote] === ':') {
    if (top.keys.has(parsed.value)) {
      duplicates.push(parsed.value);
    } else {
      top.keys.add(parsed.value);
    }
    top.expectingKey = false;
  }
  return parsed.endIdx + 1;
}

function updateJsonScopeStack(ch: string, scopeStack: JsonScopeFrame[]): void {
  const top = scopeStack[scopeStack.length - 1];
  if (ch === '{') {
    scopeStack.push({ type: 'object', keys: new Set(), expectingKey: true });
  } else if (ch === '[') {
    scopeStack.push({ type: 'array', keys: new Set(), expectingKey: false });
  } else if ((ch === '}' || ch === ']') && scopeStack.length > 0) {
    scopeStack.pop();
  } else if (ch === ',' && top?.type === 'object') {
    top.expectingKey = true;
  }
}

function findDuplicateKeysInText(jsonText: string): string[] {
  const duplicates: string[] = [];
  const scopeStack: JsonScopeFrame[] = [];
  let i = 0;

  while (i < jsonText.length) {
    const ch = pickAt(jsonText, i);
    if (ch === '"') {
      i = handleJsonStringToken(jsonText, i, scopeStack[scopeStack.length - 1], duplicates);
    } else {
      updateJsonScopeStack(ch, scopeStack);
      i++;
    }
  }

  return duplicates;
}

const JSONC_BASENAMES = new Set(['tsconfig.json', 'jsconfig.json', 'settings.json', 'tasks.json', 'launch.json']);

function consumeJsonString(raw: string, start: number): { chunk: string; nextIdx: number } {
  let i = start + 1;
  let escaped = false;
  while (i < raw.length) {
    const ch = raw.charAt(i);
    i += 1;
    if (escaped) {
      escaped = false;
    } else if (ch === '\\') {
      escaped = true;
    } else if (ch === '"') {
      break;
    }
  }
  return { chunk: raw.slice(start, i), nextIdx: i };
}

function skipJsoncComment(raw: string, start: number): number {
  const next = raw.charAt(start + 1);
  if (next === '/') {
    const nl = raw.indexOf('\n', start + 2);
    return nl === -1 ? raw.length : nl;
  }
  if (next === '*') {
    const end = raw.indexOf('*/', start + 2);
    return end === -1 ? raw.length : end + 2;
  }
  return -1;
}

function nextNonWhitespaceChar(raw: string, start: number): string {
  let idx = start;
  while (idx < raw.length && /\s/.test(raw.charAt(idx))) {
    idx += 1;
  }
  return raw.charAt(idx);
}

function stripTrailingCommasOutsideStrings(raw: string): string {
  let out = '';
  let i = 0;
  while (i < raw.length) {
    const ch = raw.charAt(i);
    if (ch === '"') {
      const token = consumeJsonString(raw, i);
      out += token.chunk;
      i = token.nextIdx;
      continue;
    }
    if (ch === ',' && (nextNonWhitespaceChar(raw, i + 1) === '}' || nextNonWhitespaceChar(raw, i + 1) === ']')) {
      i += 1;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function stripJsoncCommentsAndTrailingCommas(raw: string): string {
  let out = '';
  let i = 0;
  while (i < raw.length) {
    const ch = raw.charAt(i);
    if (ch === '"') {
      const token = consumeJsonString(raw, i);
      out += token.chunk;
      i = token.nextIdx;
      continue;
    }
    const commentEnd = ch === '/' ? skipJsoncComment(raw, i) : -1;
    if (commentEnd !== -1) {
      i = commentEnd;
      continue;
    }
    out += ch;
    i += 1;
  }
  return stripTrailingCommasOutsideStrings(out);
}

function isJsoncFile(rel: string): boolean {
  const base = path.basename(rel);
  const norm = rel.replace(/\\/g, '/');
  return (
    JSONC_BASENAMES.has(base) ||
    base.startsWith('tsconfig.') ||
    norm.startsWith('.vscode/') ||
    norm.includes('/.vscode/')
  );
}

function inspectSingleJsonFile(projectPath: string, file: string): string[] {
  const rel = path.relative(projectPath, file);
  const blockers: string[] = [];
  try {
    const rawText = fs.readFileSync(file, 'utf8');
    const text = isJsoncFile(rel) ? stripJsoncCommentsAndTrailingCommas(rawText) : rawText;
    const dups = findDuplicateKeysInText(text);
    if (dups.length > 0) {
      blockers.push(`Claves duplicadas detectadas en ${rel}: ${dups.join(', ')}`);
    }
    JSON.parse(text);
  } catch (err: unknown) {
    reportDebugCatchError(`certifyGate.inspectSingleJsonFile(${rel})`, err);
    blockers.push(`INVALID_JSON: JSON inválido o ilegible en ${rel}`);
  }
  return blockers;
}

function checkJsonIntegrity(projectPath: string): GateCheckOutcome {
  const blockers: string[] = [];
  const jsonFiles: string[] = [];

  function collectJson(dir: string): void {
    try {
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const entry of entries) {
        if (IGNORED_SCAN_DIRS.has(entry.name)) continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          collectJson(full);
        } else if (
          entry.isFile() &&
          (entry.name.endsWith('.json') || entry.name.endsWith('.json.example'))
        ) {
          jsonFiles.push(full);
        }
      }
    } catch (err: unknown) {
      reportDebugCatchError(`certifyGate.collectJson(${dir})`, err);
      if (dir === projectPath && (err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
        blockers.push(`No se pudo enumerar el directorio raíz para validar integridad JSON: ${dir}`);
      }
    }
  }

  collectJson(projectPath);
  if (jsonFiles.length === 0 && blockers.length === 0) {
    return buildCheckOutcome(GATE_STATUS_SKIPPED);
  }

  for (const file of jsonFiles) {
    blockers.push(...inspectSingleJsonFile(projectPath, file));
  }

  return buildCheckOutcome(blockers.length === 0 ? GATE_STATUS_PASSED : GATE_STATUS_FAILED, blockers);
}

function collectCandidateUiComponents(candidateRoots: readonly string[]): string[] {
  const visited = new Set<string>();
  const components: string[] = [];
  for (const rootDir of candidateRoots) {
    if (!fs.existsSync(rootDir)) continue;
    for (const fullFile of collectFilesWithExtensions(rootDir, [
      '.vue',
      '.tsx',
      '.jsx',
      '.svelte',
      '.component.ts',
    ])) {
      if (visited.has(fullFile)) continue;
      visited.add(fullFile);
      if (isMultiFrameworkUiComponent(path.basename(fullFile)) && !isNuxtLayoutVueFile(fullFile)) {
        components.push(fullFile);
      }
    }
  }
  return components;
}

function resolveUiCandidateRoots(projectPath: string): string[] {
  const roots = [
    path.join(projectPath, 'src', 'components'),
    path.join(projectPath, 'src', 'views'),
    path.join(projectPath, 'src', 'pages'),
    path.join(projectPath, 'src', 'routes'),
    path.join(projectPath, 'src', 'lib'),
    path.join(projectPath, 'src', 'app'),
    path.join(projectPath, FRONTEND_DIR, 'src'),
    path.join(projectPath, 'vue3', 'src'),
    path.join(projectPath, REACT_FRONTEND_DIR, 'src'),
  ];
  for (const sub of ['', FRONTEND_DIR, REACT_FRONTEND_DIR, 'vue3']) {
    const baseDir = sub ? path.join(projectPath, sub) : projectPath;
    if (fs.existsSync(path.join(baseDir, PACKAGE_JSON_FILE))) {
      roots.push(path.join(baseDir, 'app'));
    }
    if (hasNuxtConfigInDir(baseDir)) {
      roots.push(path.join(baseDir, 'pages'), path.join(baseDir, 'components'));
    }
  }
  return roots;
}

function checkFlutterWidgetOrphans(projectPath: string): string[] | null {
  const pubspecPath = path.join(projectPath, 'pubspec.yaml');
  if (!fs.existsSync(pubspecPath)) return null;
  const pubspec = fs.readFileSync(pubspecPath, 'utf8');
  const isFlutter = pubspec
    .split(/\r?\n/)
    .some((ln) => /^\s*flutter\s*:/.test(ln) || /sdk\s*:\s*flutter/i.test(ln));
  if (!isFlutter) return null;
  const libDir = path.join(projectPath, 'lib');
  if (!fs.existsSync(libDir)) return null;
  const dartFiles = collectFilesWithExtensions(libDir, ['.dart']).filter(
    (f) => path.basename(f) !== 'main.dart' && !f.endsWith('.g.dart') && !f.endsWith('.freezed.dart')
  );
  const widgets = dartFiles.filter((f) =>
    /\bclass\s+[A-Z]\w*\s+extends\s+(?:StatelessWidget|StatefulWidget)\b/.test(fs.readFileSync(f, 'utf8'))
  );
  if (widgets.length === 0) return null;
  const testFiles = collectFilesWithExtensions(path.join(projectPath, 'test'), ['_test.dart']);
  const testText = testFiles.map((tf) => fs.readFileSync(tf, 'utf8')).join('\n');
  return widgets
    .filter((wf) => {
      const stem = path.basename(wf, '.dart');
      return !testFiles.some((tf) => path.basename(tf) === `${stem}_test.dart`) && !testText.includes(path.basename(wf));
    })
    .map((wf) => `Widget Flutter huérfano sin prueba unitaria/widget: ${path.relative(projectPath, wf)}`);
}

function checkOrphanUiComponents(projectPath: string): GateCheckOutcome {
  const candidateRoots = resolveUiCandidateRoots(projectPath);
  const testRoots = [
    ...candidateRoots,
    path.join(projectPath, 'tests'),
    path.join(projectPath, 'test'),
    path.join(projectPath, FRONTEND_DIR, 'tests'),
    path.join(projectPath, FRONTEND_DIR, 'test'),
    path.join(projectPath, 'vue3', 'tests'),
    path.join(projectPath, 'vue3', 'test'),
    path.join(projectPath, REACT_FRONTEND_DIR, 'tests'),
    path.join(projectPath, REACT_FRONTEND_DIR, 'test'),
  ];

  const components = collectCandidateUiComponents(candidateRoots);
  const flutterBlockers = checkFlutterWidgetOrphans(projectPath);
  if (components.length === 0 && flutterBlockers === null) {
    return buildCheckOutcome(GATE_STATUS_SKIPPED);
  }

  const allTestFiles = Array.from(
    new Set(
      testRoots
        .flatMap((r) =>
          collectFilesWithExtensions(r, ['.ts', '.tsx', '.js', '.jsx', '.vue', '.svelte'])
        )
        .filter((f) => isMultiFrameworkUiUnitFile(path.basename(f)))
    )
  );
  const testContentsCache = new Map<string, string>();
  const blockers: string[] = [...(flutterBlockers ?? [])];
  for (const compFile of components) {
    if (!hasUnitTestForUiComponent(compFile, allTestFiles, testContentsCache)) {
      blockers.push(`Componente UI huérfano sin prueba unitaria: ${path.relative(projectPath, compFile)}`);
    }
  }

  return buildCheckOutcome(blockers.length === 0 ? GATE_STATUS_PASSED : GATE_STATUS_FAILED, blockers);
}

const ARCHITECTURAL_API_WHITELIST: Array<{ verb: string; path: string }> = [
  { verb: 'GET', path: '/health' },
  { verb: 'GET', path: '/api/v1/health' },
  { verb: 'GET', path: '/metrics' },
  { verb: 'POST', path: '/api/v1/mcp' },
  { verb: 'GET', path: '/users/me' },
  { verb: 'GET', path: '/api/v1/auth/me' },
  { verb: 'POST', path: '/api/v1/auth/login' },
  { verb: 'POST', path: '/api/v1/auth/refresh' },
  { verb: 'POST', path: '/api/v1/auth/logout' },
  { verb: 'GET', path: '/api/v1/auth/bootstrap-status' },
  { verb: 'POST', path: '/api/v1/auth/bootstrap' },
  { verb: 'POST', path: '/api/v1/auth/2fa/confirm-enrollment' },
  { verb: 'POST', path: '/api/v1/auth/2fa/verify' },
];

const SUBPATH_INTERPOLATION_TOKEN = '__SUBPATH_PARAM__';

function isRouteParamSegment(rSeg: string): boolean {
  return rSeg.startsWith('{') || rSeg.startsWith(':');
}

function trimTrailingSlashes(raw: string): string {
  let end = raw.length;
  while (end > 0 && raw[end - 1] === '/') {
    end -= 1;
  }
  return raw.slice(0, end);
}

function segmentsPrefixMatch(routeSegs: string[], urlSegs: string[], count: number): boolean {
  for (let i = 0; i < count; i++) {
    const rSeg = pickAt(routeSegs, i);
    if (!isRouteParamSegment(rSeg) && rSeg !== urlSegs[i]) {
      return false;
    }
  }
  return true;
}

function matchesRouteSegments(routePath: string, testUrl: string): boolean {
  const routeSegs = trimTrailingSlashes(routePath).split('/');
  const urlSegs = trimTrailingSlashes(testUrl).split('/');
  const lastRouteSeg = pickAt(routeSegs, routeSegs.length - 1);
  const lastUrlSeg = pickAt(urlSegs, urlSegs.length - 1);

  if (lastRouteSeg.startsWith('{') && lastRouteSeg.endsWith(':path}')) {
    return urlSegs.length >= routeSegs.length && segmentsPrefixMatch(routeSegs, urlSegs, routeSegs.length - 1);
  }
  if (lastUrlSeg === SUBPATH_INTERPOLATION_TOKEN) {
    return routeSegs.length >= urlSegs.length && segmentsPrefixMatch(routeSegs, urlSegs, urlSegs.length - 1);
  }
  if (routeSegs.length !== urlSegs.length) return false;
  return segmentsPrefixMatch(routeSegs, urlSegs, routeSegs.length);
}

function collectFilesWithExtensions(dir: string, exts: string[]): string[] {
  const found: string[] = [];
  if (!fs.existsSync(dir)) return found;
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (IGNORED_SCAN_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      found.push(...collectFilesWithExtensions(full, exts));
    } else if (exts.some((e) => entry.name.endsWith(e))) {
      found.push(full);
    }
  }
  return found;
}

function normalizeSubRoute(sub: string): string {
  if (!sub) return '';
  return sub.startsWith('/') ? sub : `/${sub}`;
}

function hasRouteParityIgnore(code: string, matchIndex: number): boolean {
  const prefix = code.slice(0, matchIndex);
  const lineEndIdx = code.indexOf('\n', matchIndex);
  const currentLineEnd = lineEndIdx === -1 ? code.length : lineEndIdx;
  const lineStartIdx = prefix.lastIndexOf('\n') + 1;
  const currentLine = code.slice(lineStartIdx, currentLineEnd);
  if (currentLine.includes('api-parity-ignore')) {
    return true;
  }
  const prevLines = prefix.slice(0, Math.max(0, lineStartIdx - 1)).split('\n').slice(-2);
  return prevLines.some((line) => line.includes('api-parity-ignore'));
}

function extractPolyglotBackendRoutes(
  filePath: string,
  code: string,
  relFile: string
): CertifyBackendRoute[] | null {
  if (filePath.endsWith('.cs')) return extractDotnetRoutes(code, relFile);
  if (filePath.endsWith('.java') || filePath.endsWith('.kt')) {
    return extractJavaSpringRoutes(code, relFile);
  }
  if (filePath.endsWith('.go')) return extractGoRoutes(code, relFile);
  if (filePath.endsWith('.rs')) return extractRustRoutes(code, relFile);
  return null;
}

function extractSpecializedBackendRoutes(
  filePath: string,
  code: string,
  relFile: string
): CertifyBackendRoute[] | null {
  const polyglot = extractPolyglotBackendRoutes(filePath, code, relFile);
  if (polyglot !== null) return polyglot;
  if (filePath.endsWith('.php')) return extractPhpRoutesEnhanced(code, relFile);
  if (filePath.endsWith('.yaml') || filePath.endsWith('.yml')) {
    return path.basename(filePath).includes('routes') ? extractSymfonyYamlRoutes(code, relFile) : [];
  }
  if (isFullstackServerRouteFile(filePath)) return extractFullstackJsFileRoutes(code, relFile);
  if (isNuxtNitroRouteFile(filePath)) return [];
  if (filePath.endsWith('.py') && isFlaskPythonCode(code)) return [];
  if (!filePath.endsWith('.py') && isKoaOrHonoPrefixedCode(code)) return [];
  return null;
}

function extractBackendRoutesFromFile(
  projectPath: string,
  filePath: string
): CertifyBackendRoute[] {
  const code = fs.readFileSync(filePath, 'utf8');
  const relFile = path.relative(projectPath, filePath);
  const specialized = extractSpecializedBackendRoutes(filePath, code, relFile);
  if (specialized !== null) {
    return specialized;
  }
  const routes: CertifyBackendRoute[] = [];
  const prefixMatch = /APIRouter\([^)]*prefix\s*=\s*['"]([^'"]+)['"]/.exec(code);
  const routerPrefix = prefixMatch?.[1] ? trimTrailingSlashes(prefixMatch[1]) : '';
  const hasV1Dir = filePath.split(path.sep).includes('v1');
  const basePrefix = hasV1Dir && !routerPrefix.startsWith('/api/v1') ? '/api/v1' : '';

  const decoRegex = /@(?:\w+)\.(get|post|put|patch|delete)\(\s*['"]([^'"]*)['"]/gi;
  let m: RegExpExecArray | null;
  while ((m = decoRegex.exec(code)) !== null) {
    const verb = pickAt(m, 1).toUpperCase();
    const subNorm = normalizeSubRoute(pickAt(m, 2));
    routes.push({
      verb,
      path: `${basePrefix}${routerPrefix}${subNorm}` || '/',
      relFile,
      ignoredInParity: hasRouteParityIgnore(code, m.index),
    });
  }

  if (!filePath.endsWith('.py')) {
    const expressRegex = /\b(?:router|app|fastify|server)\.(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]/gi;
    while ((m = expressRegex.exec(code)) !== null) {
      routes.push({
        verb: pickAt(m, 1).toUpperCase(),
        path: pickAt(m, 2),
        relFile,
        ignoredInParity: hasRouteParityIgnore(code, m.index),
      });
    }
  }
  return routes;
}

function stripDynamicQuerySuffix(url: string): string {
  // Elimina ternarios con '?' o interpolaciones de query pegadas al final de un segmento (ej. `/routers${query}`)
  let cleaned = url.replace(/\$\{[^}?]*\?[^}]*\}/g, '');
  cleaned = pickAt(cleaned.split('?'), 0);
  cleaned = cleaned.replace(/([a-zA-Z0-9_}\]])\$\{[^}]+\}$/g, '$1');
  return trimTrailingSlashes(cleaned);
}

function replaceFrontendInterpolations(url: string): string {
  const withSubpath = url.replace(
    /\/\$\{\s*(?:sub_?path|path|endpoint|route|rest|resource_?path)\b[^}]*\}/gi,
    `/${SUBPATH_INTERPOLATION_TOKEN}`
  );
  return withSubpath.replace(/\$\{[^}]+\}/g, 'test_param');
}

function normalizeFrontendApiUrl(raw: string): string | null {
  let rawUrl = raw.replace(/\s+/g, '');
  const isApiUrl =
    rawUrl === '/api' ||
    rawUrl === 'api' ||
    rawUrl.startsWith('/api/') ||
    rawUrl.startsWith('api/') ||
    rawUrl.startsWith('/health') ||
    rawUrl.startsWith('/users/me');
  if (!isApiUrl) {
    return null;
  }
  if (!rawUrl.startsWith('/')) rawUrl = `/${rawUrl}`;
  return stripDynamicQuerySuffix(rawUrl);
}

function extractFetchCallsFromCode(
  code: string,
  relFile: string
): Array<{ verb: string; url: string; relFile: string }> {
  const calls: Array<{ verb: string; url: string; relFile: string }> = [];
  const fetchRegex = /(?<![.\w$])(?:fetch|\$fetch|useFetch|useLazyFetch)\b/g;
  let m: RegExpExecArray | null;
  while ((m = fetchRegex.exec(code)) !== null) {
    const afterGen = skipBalancedGenericArgs(code, m.index + m[0].length);
    if (afterGen < 0) continue;
    const openMatch = /^\s*\(\s*(['"`])/.exec(code.slice(afterGen));
    if (!openMatch) continue;
    const quote = pickAt(openMatch, 1);
    const urlStart = afterGen + openMatch[0].length;
    const urlEnd = code.indexOf(quote, urlStart);
    const newlineIdx = code.indexOf('\n', urlStart);
    if (urlEnd < 0 || (newlineIdx >= 0 && urlEnd > newlineIdx)) {
      continue;
    }
    const cleanUrl = normalizeFrontendApiUrl(code.slice(urlStart, urlEnd));
    if (!cleanUrl) continue;

    const tailSlice = code.slice(urlEnd + 1, Math.min(code.length, urlEnd + 320));
    const closeParenIdx = tailSlice.indexOf(')');
    const optionsWindow = closeParenIdx >= 0 ? tailSlice.slice(0, closeParenIdx) : tailSlice;
    const methodMatch = /\bmethod\s*:\s*['"](GET|POST|PUT|PATCH|DELETE)['"]/i.exec(optionsWindow);
    const verb = (methodMatch?.[1] ?? 'GET').toUpperCase();
    calls.push({ verb, url: cleanUrl, relFile });
  }
  return calls;
}

function skipBalancedGenericArgs(code: string, fromIdx: number): number {
  let idx = fromIdx;
  while (idx < code.length && /\s/.test(code[idx] ?? '')) idx += 1;
  if (code[idx] !== '<') return idx;
  let depth = 0;
  while (idx < code.length) {
    const ch = code[idx];
    if (ch === '<') depth += 1;
    else if (ch === '>') {
      depth -= 1;
      if (depth === 0) return idx + 1;
    }
    idx += 1;
  }
  return -1;
}

function readFirstQuotedCallArg(code: string, fromIdx: number): string | null {
  const afterGen = skipBalancedGenericArgs(code, fromIdx);
  if (afterGen < 0) return null;
  const argM = /^\s*\(\s*(['"`])((?:\\.|(?!\1)[\s\S])*?)\1/.exec(code.slice(afterGen));
  return argM?.[2] ?? null;
}

function collectTypedClientCalls(
  code: string,
  relFile: string
): Array<{ verb: string; url: string; relFile: string }> {
  const calls: Array<{ verb: string; url: string; relFile: string }> = [];
  const headRe = /\b(?:http|httpClient|api|apiClient|axios)\.(get|post|put|patch|delete)\b/gi;
  let m: RegExpExecArray | null;
  while ((m = headRe.exec(code)) !== null) {
    const rawArg = readFirstQuotedCallArg(code, m.index + m[0].length);
    const cleanUrl = rawArg !== null ? normalizeFrontendApiUrl(rawArg) : null;
    if (cleanUrl) calls.push({ verb: pickAt(m, 1).toUpperCase(), url: cleanUrl, relFile });
  }
  const reqRe = /\b(?:http|httpClient|api|apiClient|axios)\.request\b/gi;
  while ((m = reqRe.exec(code)) !== null) {
    const afterGen = skipBalancedGenericArgs(code, m.index + m[0].length);
    if (afterGen < 0) continue;
    const twoArgM =
      /^\s*\(\s*(['"`])(GET|POST|PUT|PATCH|DELETE)\1\s*,\s*(['"`])((?:\\.|(?!\3)[\s\S])*?)\3/i.exec(
        code.slice(afterGen)
      );
    const cleanUrl = twoArgM?.[4] !== undefined ? normalizeFrontendApiUrl(twoArgM[4]) : null;
    if (cleanUrl && twoArgM?.[2]) {
      calls.push({ verb: twoArgM[2].toUpperCase(), url: cleanUrl, relFile });
    }
  }
  return calls;
}

function extractFrontendCallsFromFile(
  projectPath: string,
  filePath: string
): Array<{ verb: string; url: string; relFile: string }> {
  if (
    /\.(unit|spec|test|e2e)\.(ts|tsx|js|jsx|vue|svelte)$/.test(filePath) ||
    filePath.endsWith('_test.dart') ||
    isFullstackServerRouteFile(filePath)
  ) {
    return [];
  }
  const relFile = path.relative(projectPath, filePath);
  if (filePath.endsWith('.dart')) {
    return extractFlutterHttpCalls(fs.readFileSync(filePath, 'utf8'), relFile);
  }
  const code = stripJsCommentsPreserveLines(fs.readFileSync(filePath, 'utf8'));
  return [...collectTypedClientCalls(code, relFile), ...extractFetchCallsFromCode(code, relFile)];
}

function routeVerbAllowsCall(routeVerb: string, callVerb: string): boolean {
  return routeVerb === '*' || routeVerb.split('|').includes(callVerb);
}

function matchesRouteWithOptionalTail(routePath: string, testUrl: string): boolean {
  if (matchesRouteSegments(routePath, testUrl)) return true;
  if (/\/\{[A-Za-z0-9_-]+\?\}$/.test(routePath)) {
    const stripped = routePath.replace(/\/\{[A-Za-z0-9_-]+\?\}$/, '') || '/';
    return matchesRouteSegments(stripped, testUrl);
  }
  return false;
}

function matchesAnyRoute(
  verb: string,
  url: string,
  routes: Array<{ verb: string; path: string }>
): boolean {
  const testUrl = replaceFrontendInterpolations(url);
  for (const r of routes) {
    if (!routeVerbAllowsCall(r.verb, verb)) continue;
    if (matchesRouteWithOptionalTail(r.path, testUrl)) return true;
  }
  return false;
}

function isBackendRouteReferenced(
  route: { verb: string; path: string; ignoredInParity: boolean },
  frontendCalls: Array<{ verb: string; url: string }>,
  whitelist: Array<{ verb: string; path: string }>
): boolean {
  if (route.ignoredInParity) return true;
  const concreteSample = route.path
    .replace(/\{[^{}]+\}/g, 'test_param')
    .replace(/:\w+/g, 'test_param');
  const routeVerbs = route.verb === '*' ? ['GET'] : route.verb.split('|');
  if (routeVerbs.some((v) => matchesAnyRoute(v, concreteSample, whitelist))) return true;

  for (const call of frontendCalls) {
    if (!routeVerbAllowsCall(route.verb, call.verb)) continue;
    const testCallUrl = replaceFrontendInterpolations(call.url);
    if (matchesRouteWithOptionalTail(route.path, testCallUrl)) return true;
  }
  return false;
}

function collectFrontendCallBlockers(
  frontendCalls: Array<{ verb: string; url: string; relFile: string }>,
  allAllowedRoutes: Array<{ verb: string; path: string }>
): string[] {
  const blockers: string[] = [];
  for (const call of frontendCalls) {
    if (!matchesAnyRoute(call.verb, call.url, allAllowedRoutes)) {
      blockers.push(
        `Llamada HTTP huérfana en frontend hacia endpoint inexistente (404/405): [${call.verb}] ${call.url} en ${call.relFile}`
      );
    }
  }
  return blockers;
}

function collectBackendRouteBlockers(
  backendRoutes: Array<{ verb: string; path: string; relFile: string; ignoredInParity: boolean }>,
  frontendCalls: Array<{ verb: string; url: string }>
): string[] {
  const blockers: string[] = [];
  for (const route of backendRoutes) {
    if (!isBackendRouteReferenced(route, frontendCalls, ARCHITECTURAL_API_WHITELIST)) {
      blockers.push(
        `Endpoint backend huérfano sin consumidor en frontend: [${route.verb}] ${route.path} en ${route.relFile}`
      );
    }
  }
  return blockers;
}

function collectExtraBackendScanDirs(projectPath: string): string[] {
  const dirs = [
    path.join(projectPath, 'php', 'routes'),
    path.join(projectPath, 'php', 'app'),
    path.join(projectPath, 'php', 'config'),
    path.join(projectPath, 'backend', 'routes'),
    path.join(projectPath, 'backend', 'app'),
    path.join(projectPath, 'backend', 'config'),
  ];
  if (
    fs.existsSync(path.join(projectPath, 'composer.json')) ||
    fs.existsSync(path.join(projectPath, 'routes', 'api.php'))
  ) {
    dirs.push(
      path.join(projectPath, 'routes'),
      path.join(projectPath, 'src'),
      path.join(projectPath, 'app'),
      path.join(projectPath, 'config')
    );
  }
  if (fs.existsSync(path.join(projectPath, PACKAGE_JSON_FILE))) {
    dirs.push(
      path.join(projectPath, 'src'),
      path.join(projectPath, 'app'),
      path.join(projectPath, 'src', 'app'),
      path.join(projectPath, 'src', 'routes'),
      path.join(projectPath, 'server', 'api'),
      path.join(projectPath, 'server', 'routes')
    );
  }
  dirs.push(
    path.join(projectPath, FRONTEND_DIR, 'app'),
    path.join(projectPath, FRONTEND_DIR, 'src', 'app'),
    path.join(projectPath, FRONTEND_DIR, 'src', 'routes'),
    path.join(projectPath, FRONTEND_DIR, 'server', 'api'),
    path.join(projectPath, FRONTEND_DIR, 'server', 'routes'),
    path.join(projectPath, 'vue3', 'server', 'api'),
    path.join(projectPath, 'vue3', 'server', 'routes'),
    path.join(projectPath, REACT_FRONTEND_DIR, 'app'),
    path.join(projectPath, REACT_FRONTEND_DIR, 'src', 'app'),
    path.join(projectPath, REACT_FRONTEND_DIR, 'src', 'routes'),
    path.join(projectPath, 'Controllers'),
    path.join(projectPath, 'src', 'main', 'java'),
    path.join(projectPath, 'src', 'main', 'kotlin'),
    path.join(projectPath, 'cmd'),
    path.join(projectPath, 'internal'),
    path.join(projectPath, 'pkg'),
    path.join(projectPath, 'dotnet', 'src'),
    path.join(projectPath, 'java', 'src'),
    path.join(projectPath, 'go'),
    path.join(projectPath, 'rust', 'src')
  );
  if (fs.existsSync(path.join(projectPath, 'Cargo.toml'))) {
    dirs.push(path.join(projectPath, 'src'));
  }
  return Array.from(new Set(dirs));
}

function collectApiParityFrontendDirs(projectPath: string, hasSubstackBackend: boolean): string[] {
  const base = [
    path.join(projectPath, 'vue3', 'src'),
    path.join(projectPath, REACT_FRONTEND_DIR, 'src'),
    path.join(projectPath, REACT_FRONTEND_DIR, 'app'),
    path.join(projectPath, FRONTEND_DIR, 'src'),
    path.join(projectPath, FRONTEND_DIR, 'app'),
    path.join(projectPath, 'flutter', 'lib'),
  ];
  for (const sub of ['vue3', FRONTEND_DIR]) {
    const subDir = path.join(projectPath, sub);
    if (hasNuxtConfigInDir(subDir)) {
      base.push(path.join(subDir, 'pages'), path.join(subDir, 'components'));
    }
  }
  if (hasNuxtConfigInDir(projectPath)) {
    base.push(path.join(projectPath, 'pages'), path.join(projectPath, 'components'));
  }
  if (fs.existsSync(path.join(projectPath, 'pubspec.yaml'))) {
    base.push(path.join(projectPath, 'lib'));
  }
  if (hasSubstackBackend || base.some((d) => fs.existsSync(d))) {
    return base;
  }
  const rootDirs: string[] = [];
  const hasPkg = fs.existsSync(path.join(projectPath, PACKAGE_JSON_FILE));
  const rootSrc = path.join(projectPath, 'src');
  if (
    fs.existsSync(rootSrc) &&
    (fs.existsSync(path.join(rootSrc, 'components')) ||
      fs.existsSync(path.join(rootSrc, 'views')) ||
      (hasPkg &&
        ['pages', 'routes', 'lib', 'app'].some((sub) => fs.existsSync(path.join(rootSrc, sub)))))
  ) {
    rootDirs.push(rootSrc);
  }
  if (hasPkg && fs.existsSync(path.join(projectPath, 'app'))) {
    rootDirs.push(path.join(projectPath, 'app'));
  }
  return rootDirs;
}

function dedupeCertifyRoutes(routes: readonly CertifyBackendRoute[]): CertifyBackendRoute[] {
  const seen = new Set<string>();
  const out: CertifyBackendRoute[] = [];
  for (const r of routes) {
    const key = `${r.verb}:${r.path}:${r.relFile}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(r);
    }
  }
  return out;
}

function hasExtraBackendProjectMarker(projectPath: string): boolean {
  const markers = [
    path.join(projectPath, 'routes', 'api.php'),
    path.join(projectPath, 'php', 'routes', 'api.php'),
    path.join(projectPath, 'manage.py'),
    path.join(projectPath, 'python', 'manage.py'),
    path.join(projectPath, 'backend', 'manage.py'),
    path.join(projectPath, 'server', 'api'),
    path.join(projectPath, 'server', 'routes'),
  ];
  return markers.some((marker) => fs.existsSync(marker));
}

function shouldSkipOrphanApiCheck(params: {
  onlyPhpWithoutRoutes: boolean;
  backendCount: number;
  frontendCount: number;
  hasFrontendDir: boolean;
  hasBackendMarker: boolean;
}): boolean {
  if (params.onlyPhpWithoutRoutes || (params.backendCount === 0 && params.frontendCount === 0)) {
    return true;
  }
  if (params.backendCount > 0 && params.frontendCount === 0 && !params.hasFrontendDir) {
    return true;
  }
  return params.frontendCount > 0 && params.backendCount === 0 && !params.hasBackendMarker;
}

function checkZeroOrphanApiEndpoints(projectPath: string): GateCheckOutcome {
  const phpSrcDir = path.join(projectPath, 'php', 'src');
  const substackBackendDirs = [
    path.join(projectPath, 'fastapi', 'src'),
    path.join(projectPath, 'python', 'src'),
    path.join(projectPath, 'node-backend', 'src'),
    phpSrcDir,
  ];
  const coreBackendDirs = [
    ...substackBackendDirs,
    path.join(projectPath, 'backend', 'src'),
    path.join(projectPath, 'src', 'api'),
  ];
  const allBackendDirs = Array.from(
    new Set([...coreBackendDirs, ...collectExtraBackendScanDirs(projectPath)])
  );
  const frontendDirs = collectApiParityFrontendDirs(
    projectPath,
    substackBackendDirs.some((d) => fs.existsSync(d))
  );

  const existingCoreDirs = coreBackendDirs.filter((d) => fs.existsSync(d));
  const hasBackendMarker =
    existingCoreDirs.length > 0 || hasExtraBackendProjectMarker(projectPath);
  const hasFrontendDir = frontendDirs.some((d) => fs.existsSync(d));
  const backendFiles = Array.from(
    new Set(
      allBackendDirs.flatMap((d) =>
        collectFilesWithExtensions(d, [
          '.py',
          '.ts',
          '.tsx',
          '.js',
          '.jsx',
          '.php',
          '.yaml',
          '.yml',
          '.cs',
          '.java',
          '.kt',
          '.go',
          '.rs',
        ])
      )
    )
  );
  const frontendFiles = Array.from(
    new Set(
      frontendDirs.flatMap((d) =>
        collectFilesWithExtensions(d, ['.ts', '.tsx', '.vue', '.svelte', '.js', '.jsx', '.dart'])
      )
    )
  );

  const fastifyParity = extractFastifyRoutesWithHandled(projectPath, backendFiles);
  const backendRoutes = dedupeCertifyRoutes([
    ...backendFiles
      .filter((f) => !fastifyParity.handledRelFiles.has(path.relative(projectPath, f)))
      .flatMap((f) => extractBackendRoutesFromFile(projectPath, f)),
    ...extractFlaskRoutesFromFiles(projectPath, backendFiles),
    ...extractNestJsRoutesFromFiles(projectPath, backendFiles),
    ...extractKoaHonoRoutesFromFiles(projectPath, backendFiles),
    ...fastifyParity.routes,
    ...extractNuxtNitroRoutesFromFiles(projectPath, backendFiles),
    ...extractDjangoRoutesFromProject(projectPath),
  ]);
  const frontendCalls = frontendFiles.flatMap((f) => extractFrontendCallsFromFile(projectPath, f));
  const onlyPhpWithoutRoutes =
    existingCoreDirs.length === 1 &&
    existingCoreDirs[0] === phpSrcDir &&
    backendRoutes.length === 0;

  if (
    shouldSkipOrphanApiCheck({
      onlyPhpWithoutRoutes,
      backendCount: backendRoutes.length,
      frontendCount: frontendCalls.length,
      hasFrontendDir,
      hasBackendMarker,
    })
  ) {
    return buildCheckOutcome(GATE_STATUS_SKIPPED);
  }

  const allAllowedRoutes = [...backendRoutes, ...ARCHITECTURAL_API_WHITELIST];
  const blockers = [
    ...collectFrontendCallBlockers(frontendCalls, allAllowedRoutes),
    ...collectBackendRouteBlockers(backendRoutes, frontendCalls),
  ];

  return buildCheckOutcome(blockers.length === 0 ? GATE_STATUS_PASSED : GATE_STATUS_FAILED, blockers);
}

const SQLALCHEMY_MODEL_RE =
  /\b__tablename__\s*=|\bDeclarativeBase\b|\bdeclarative_base\s*\(|\bclass\s+\w+\([^)]*\bSQLModel\b/;

function fileContainsSqlAlchemyModel(filePath: string): boolean {
  try {
    const content = fs.readFileSync(filePath, 'utf8');
    return SQLALCHEMY_MODEL_RE.test(content);
  } catch (err: unknown) {
    reportDebugCatchError(`certifyGate.fileContainsSqlAlchemyModel(${filePath})`, err);
    return false;
  }
}

function pathContainsSqlAlchemyModels(candidatePath: string): boolean {
  if (!fs.existsSync(candidatePath)) return false;
  const stat = fs.statSync(candidatePath);
  if (stat.isFile()) {
    return candidatePath.endsWith('.py') && fileContainsSqlAlchemyModel(candidatePath);
  }
  if (!stat.isDirectory()) return false;
  const pyFiles = collectFilesWithExtensions(candidatePath, ['.py']);
  return pyFiles.some((pyFile) => fileContainsSqlAlchemyModel(pyFile));
}

function checkOrmParity(projectPath: string): GateCheckOutcome {
  const blockers: string[] = [];
  const modelPaths = [
    path.join(projectPath, 'src', 'models'),
    path.join(projectPath, 'app', 'models'),
    path.join(projectPath, 'fastapi', 'src', 'models'),
    path.join(projectPath, 'backend', 'src', 'models'),
    path.join(projectPath, 'src', 'models.py'),
    path.join(projectPath, 'app', 'models.py'),
    path.join(projectPath, 'fastapi', 'src', 'models.py'),
    path.join(projectPath, 'backend', 'src', 'models.py'),
  ];

  const hasModels = modelPaths.some((p) => pathContainsSqlAlchemyModels(p));
  if (!hasModels) {
    const djangoOrm = evaluateDjangoOrmParity(projectPath);
    if (djangoOrm.detected) {
      return buildCheckOutcome(
        djangoOrm.blockers.length === 0 ? GATE_STATUS_PASSED : GATE_STATUS_FAILED,
        djangoOrm.blockers
      );
    }
    const polyglotOrm = evaluatePolyglotOrmParity(projectPath);
    if (!polyglotOrm.detected) {
      return buildCheckOutcome(GATE_STATUS_SKIPPED);
    }
    return buildCheckOutcome(
      polyglotOrm.blockers.length === 0 ? GATE_STATUS_PASSED : GATE_STATUS_FAILED,
      polyglotOrm.blockers
    );
  }

  const alembicPaths = [
    path.join(projectPath, 'alembic', 'versions'),
    path.join(projectPath, 'migrations', 'versions'),
    path.join(projectPath, 'fastapi', 'alembic', 'versions'),
    path.join(projectPath, 'fastapi', 'migrations', 'versions'),
    path.join(projectPath, 'backend', 'alembic', 'versions'),
    path.join(projectPath, 'backend', 'migrations', 'versions'),
  ];
  const hasAlembic = alembicPaths.some((p) => fs.existsSync(p));
  if (!hasAlembic) {
    blockers.push('Modelos SQLAlchemy detectados pero no se encontró directorio alembic/versions o migrations/versions.');
  }

  return buildCheckOutcome(blockers.length === 0 ? GATE_STATUS_PASSED : GATE_STATUS_FAILED, blockers);
}

function checkDuplicateVersionHeaders(changelogContent: string): string[] {
  const blockers: string[] = [];
  const seenVersions = new Set<string>();
  const lines = changelogContent.split(/\r?\n/);

  for (const line of lines) {
    const match = /^##\s+\[([^\]]+)\]/.exec(line);
    if (!match || match[1] === undefined) continue;
    const versionTag = match[1].trim();
    if (seenVersions.has(versionTag)) {
      blockers.push(`Encabezado de versión duplicado en CHANGELOG.md: [${versionTag}].`);
    } else {
      seenVersions.add(versionTag);
    }
  }

  return blockers;
}

function resolveWithParentFallback(projectPath: string, ...segments: string[]): string {
  const directPath = path.join(projectPath, ...segments);
  if (fs.existsSync(directPath)) {
    return directPath;
  }
  if (fs.existsSync(path.join(projectPath, '.git'))) {
    return directPath;
  }
  const parentDir = path.dirname(path.resolve(projectPath));
  try {
    const safeParent = resolveSafeProjectPath(parentDir);
    const parentPath = path.join(safeParent, ...segments);
    if (fs.existsSync(parentPath)) {
      return parentPath;
    }
  } catch (err: unknown) {
    reportDebugCatchError('certifyGate.resolveWithParentFallback', err);
    return directPath;
  }
  return directPath;
}

const ACTIVE_TASK_CLOSED_STATE_RE =
  /(?:Estado|Status):\*{0,2}\s*`?(?:COMPLETED|CERTIFIED_CLEAN)`?/i;

const VALID_CHECKPOINT_STATUSES = new Set<string>(['IN_PROGRESS', 'CERTIFIED_CLEAN']);

function isClosedCheckpointStatus(status: unknown): boolean {
  return typeof status === 'string' && status.trim().toUpperCase() === 'CERTIFIED_CLEAN';
}

function isValidCheckpointStatus(status: unknown): status is string {
  return typeof status === 'string' && VALID_CHECKPOINT_STATUSES.has(status.trim().toUpperCase());
}

function splitContentLines(content: string): string[] {
  if (content.length === 0) {
    return [];
  }
  return content.replace(/\r?\n$/, '').split(/\r?\n/);
}

function parseSessionCheckpointDoc(
  ckptPath: string
): { readonly ok: true; readonly doc: Record<string, unknown> } | { readonly ok: false; readonly err: string } {
  let rawParsed: unknown;
  try {
    rawParsed = JSON.parse(fs.readFileSync(ckptPath, 'utf8'));
  } catch (err: unknown) {
    reportDebugCatchError('certifyGate.checkSessionCheckpointGovernance', err);
    return { ok: false, err: '.agents/.cache/session_checkpoint.json contiene JSON corrupto o ilegible.' };
  }
  if (!rawParsed || typeof rawParsed !== 'object' || Array.isArray(rawParsed)) {
    return { ok: false, err: '.agents/.cache/session_checkpoint.json debe contener un objeto JSON en la raíz.' };
  }
  return { ok: true, doc: rawParsed as Record<string, unknown> };
}

function checkSessionCheckpointGovernance(projectPath: string, activeTaskPath: string): string[] {
  const ckptPath = resolveWithParentFallback(projectPath, '.agents', '.cache', 'session_checkpoint.json');
  if (!fs.existsSync(ckptPath)) {
    return [];
  }
  const parsedRes = parseSessionCheckpointDoc(ckptPath);
  if (!parsedRes.ok) {
    return [parsedRes.err];
  }
  const parsed = parsedRes.doc;
  const blockers: string[] = [];
  if (!isValidCheckpointStatus(parsed.status)) {
    blockers.push('.agents/.cache/session_checkpoint.json tiene un status inválido o no textual.');
  }
  const intent = parsed.intent_140chars;
  const intentCodepoints = typeof intent === 'string' ? [...intent].length : 0;
  if (typeof intent !== 'string' || intentCodepoints === 0 || intentCodepoints > 140) {
    blockers.push('.agents/.cache/session_checkpoint.json excede 140 caracteres en intent_140chars.');
  }
  if (!isClosedCheckpointStatus(parsed.status)) {
    return blockers;
  }
  if (Array.isArray(parsed.planned_steps) && parsed.planned_steps.length > 0) {
    blockers.push('session_checkpoint.json en CERTIFIED_CLEAN aún tiene planned_steps.');
  }
  if (
    fs.existsSync(activeTaskPath) &&
    !ACTIVE_TASK_CLOSED_STATE_RE.test(fs.readFileSync(activeTaskPath, 'utf8'))
  ) {
    blockers.push('session_checkpoint.json CERTIFIED_CLEAN no coincide con Estado COMPLETED en ACTIVE_TASK.md.');
  }
  return blockers;
}

function checkActiveTaskGovernance(projectPath: string): string[] {
  const blockers: string[] = [];
  const activeTaskPath = resolveWithParentFallback(projectPath, '.agents', 'ACTIVE_TASK.md');
  blockers.push(...checkSessionCheckpointGovernance(projectPath, activeTaskPath));
  if (!fs.existsSync(activeTaskPath)) return blockers;

  try {
    const content = fs.readFileSync(activeTaskPath, 'utf8');
    const lines = splitContentLines(content);
    const totalLines = lines.length;
    if (totalLines > 40) {
      blockers.push(
        `.agents/ACTIVE_TASK.md excede el presupuesto compacto de 40 líneas (${totalLines} líneas totales).`
      );
    }
    const isCompleted = ACTIVE_TASK_CLOSED_STATE_RE.test(content);
    const hasPendingCheckboxes = lines.some((l) => /^\s*-\s*\[\s\]/.test(l));
    if (isCompleted && hasPendingCheckboxes) {
      blockers.push(
        '.agents/ACTIVE_TASK.md está marcado como COMPLETED pero aún contiene fases pendientes (- [ ]).'
      );
    }
  } catch (err: unknown) {
    // Fail-secure: an existing ACTIVE_TASK.md that cannot be read blocks certification
    reportDebugCatchError('certifyGate.checkActiveTaskGovernance', err);
    blockers.push('No se pudo leer .agents/ACTIVE_TASK.md.');
  }

  return blockers;
}

const GRAPHIFY_OUT_DIR = 'graphify-out';
const GRAPH_JSON_FILE = 'graph.json';
const GRAPH_TEST_PATH_RE = /(?:^|\/)(?:tests?|__tests__|e2e)\//i;
const STRUCTURAL_RELATIONS = new Set<string>([
  'contains',
  'rationale_for',
  'documented_in',
  'defines',
  'declares',
  'method',
]);

interface RawGraphNode {
  id?: string;
  source_file?: string;
  file?: string;
}

interface RawGraphLink {
  source?: string;
  target?: string;
  source_file?: string;
  relation?: string;
  reverse_import?: boolean;
}

const UI_SOURCE_PATH_RE =
  /(?:(?:^|\/)(?:components|views|pages|screens|widgets)\/)|(?:\.(?:vue|tsx|jsx|svelte|component\.ts|dart)$)/;

function isUiToDbLink(srcRef: string, tgtRef: string): boolean {
  const src = srcRef.replace(/\\/g, '/').toLowerCase();
  const tgt = tgtRef.replace(/\\/g, '/').toLowerCase();
  if (GRAPH_TEST_PATH_RE.test(src) || GRAPH_TEST_PATH_RE.test(tgt)) {
    return false;
  }
  const isUiSource = UI_SOURCE_PATH_RE.test(src);
  const isDbTarget = tgt.includes('models/') || tgt.includes('models.py') || tgt.includes('alembic/');
  const isDomainToApi =
    /(?:^|\/)(?:src\/)?(?:models|schemas|core|domain|services)\//.test(src) &&
    /(?:^|\/)(?:src\/)?(?:api|controllers|routes|views)\//.test(tgt);
  const isCommonUiToView =
    /(?:^|\/)(?:src\/)?components\/common\//.test(src) && /(?:^|\/)(?:src\/)?(?:views|pages)\//.test(tgt);
  return (isUiSource && isDbTarget) || isDomainToApi || isCommonUiToView;
}

function resolveSubgraphPrefixForTopology(relGraph: string): string {
  const norm = relGraph.replace(/\\/g, '/').replace(/^\.\//, '');
  const marker = `/${GRAPHIFY_OUT_DIR}/`;
  const idx = norm.lastIndexOf(marker);
  return idx > 0 ? norm.slice(0, idx) : '';
}

function qualifyTopologyPath(rawPath: string, subgraphPrefix: string): string {
  const norm = rawPath.replace(/\\/g, '/').replace(/^\.\//, '');
  if (!subgraphPrefix || !norm || norm === 'unknown') {
    return norm;
  }
  if (norm === subgraphPrefix || norm.startsWith(`${subgraphPrefix}/`)) {
    return norm;
  }
  return `${subgraphPrefix}/${norm}`;
}

function resolveGraphNodeFiles(
  nodes: readonly RawGraphNode[],
  subgraphPrefix = ''
): Map<string, string> {
  const nodeFileMap = new Map<string, string>();
  for (const node of nodes) {
    if (node.id) {
      const raw = node.source_file ?? node.file ?? node.id;
      nodeFileMap.set(node.id, qualifyTopologyPath(raw, subgraphPrefix));
    }
  }
  return nodeFileMap;
}

function isSameFileCallEdge(
  link: RawGraphLink,
  nodeFileMap: ReadonlyMap<string, string>,
  subgraphPrefix = ''
): boolean {
  const src = link.source ?? '';
  const tgt = link.target ?? '';
  const rawSrc = link.source_file ?? nodeFileMap.get(src) ?? '';
  const srcFile = qualifyTopologyPath(rawSrc, subgraphPrefix);
  const tgtFile = (nodeFileMap.get(tgt) ?? '').replace(/\\/g, '/');
  return Boolean(srcFile && srcFile === tgtFile);
}

function addDirectedAdjEdge(rawAdj: Map<string, Set<string>>, from: string, to: string): void {
  let set = rawAdj.get(from);
  if (!set) {
    set = new Set<string>();
    rawAdj.set(from, set);
  }
  set.add(to);
}

function collectDependencyAdjacency(
  links: readonly RawGraphLink[],
  nodeFileMap: ReadonlyMap<string, string>,
  subgraphPrefix = ''
): Map<string, string[]> {
  const rawAdj = new Map<string, Set<string>>();
  for (const link of links) {
    const src = link.source ?? '';
    const tgt = link.target ?? '';
    const rel = link.relation ?? '';
    if (!src || !tgt || src === tgt || STRUCTURAL_RELATIONS.has(rel)) {
      continue;
    }
    if (rel === 'calls' && isSameFileCallEdge(link, nodeFileMap, subgraphPrefix)) {
      continue;
    }
    addDirectedAdjEdge(rawAdj, src, tgt);
    if (link.reverse_import === true) {
      addDirectedAdjEdge(rawAdj, tgt, src);
    }
  }
  const adj = new Map<string, string[]>();
  for (const [key, vals] of rawAdj.entries()) {
    adj.set(key, Array.from(vals).sort((a, b) => a.localeCompare(b)));
  }
  return adj;
}

function formatCanonicalCycle(pathNodes: readonly string[], backTarget: string): string {
  const startIdx = pathNodes.indexOf(backTarget);
  const core = pathNodes.slice(startIdx);
  let minIdx = 0;
  for (let i = 1; i < core.length; i += 1) {
    if ((core[i] ?? '') < (core[minIdx] ?? '')) minIdx = i;
  }
  const rotated = [...core.slice(minIdx), ...core.slice(0, minIdx)];
  return [...rotated, rotated[0] ?? backTarget].join(' -> ');
}

interface CycleDfsState {
  readonly adj: ReadonlyMap<string, string[]>;
  readonly color: Map<string, number>;
  readonly pathStack: string[];
  readonly found: Set<string>;
}

interface CycleFrame {
  readonly node: string;
  readonly neighbors: readonly string[];
  nextIdx: number;
}

function visitCycleNode(startNode: string, state: CycleDfsState): void {
  const frames: CycleFrame[] = [
    { node: startNode, neighbors: state.adj.get(startNode) ?? [], nextIdx: 0 },
  ];
  state.color.set(startNode, 1);
  state.pathStack.push(startNode);

  while (frames.length > 0) {
    const frame = frames[frames.length - 1];
    if (!frame) break;
    if (frame.nextIdx >= frame.neighbors.length) {
      frames.pop();
      state.pathStack.pop();
      state.color.set(frame.node, 2);
      continue;
    }
    const nxt = frame.neighbors[frame.nextIdx] ?? '';
    frame.nextIdx += 1;
    const nxtColor = state.color.get(nxt) ?? 0;
    if (nxtColor === 1) {
      state.found.add(formatCanonicalCycle(state.pathStack, nxt));
    } else if (nxtColor === 0) {
      state.color.set(nxt, 1);
      state.pathStack.push(nxt);
      frames.push({ node: nxt, neighbors: state.adj.get(nxt) ?? [], nextIdx: 0 });
    }
  }
}

function detectAstGraphCycles(
  links: readonly RawGraphLink[],
  nodeFileMap: ReadonlyMap<string, string>,
  relGraph: string,
  subgraphPrefix = ''
): string[] {
  const adj = collectDependencyAdjacency(links, nodeFileMap, subgraphPrefix);
  const state: CycleDfsState = {
    adj,
    color: new Map<string, number>(),
    pathStack: [],
    found: new Set<string>(),
  };
  for (const start of Array.from(adj.keys()).sort((a, b) => a.localeCompare(b))) {
    if ((state.color.get(start) ?? 0) === 0) {
      visitCycleNode(start, state);
    }
  }
  return Array.from(state.found)
    .sort((a, b) => a.localeCompare(b))
    .map((cycle) => `Ciclo de dependencia AST en ${relGraph}: ${cycle}`);
}

interface SingleLinkBlockerContext {
  readonly nodeFileMap: ReadonlyMap<string, string>;
  readonly boundaryRules: readonly BoundaryRuleEntry[];
  readonly relGraph: string;
  readonly subgraphPrefix: string;
}

function collectSingleLinkBlockers(link: RawGraphLink, ctx: SingleLinkBlockerContext): string[] {
  if (STRUCTURAL_RELATIONS.has(link.relation ?? '')) {
    return [];
  }
  const rawSrc = link.source_file ?? ctx.nodeFileMap.get(link.source ?? '') ?? link.source ?? '';
  const srcRef = qualifyTopologyPath(rawSrc, ctx.subgraphPrefix);
  const tgtRef = ctx.nodeFileMap.get(link.target ?? '') ?? link.target ?? '';
  const blockers: string[] = [];
  if (isUiToDbLink(srcRef, tgtRef)) {
    blockers.push(`Violación topológica AST en ${ctx.relGraph}: ${srcRef} -> ${tgtRef}`);
  }
  if (
    ctx.boundaryRules.length > 0 &&
    !GRAPH_TEST_PATH_RE.test(srcRef) &&
    !GRAPH_TEST_PATH_RE.test(tgtRef)
  ) {
    blockers.push(...evaluateDeclarativeBoundaryEdge(ctx.boundaryRules, srcRef, tgtRef, ctx.relGraph));
  }
  return blockers;
}

function inspectSingleGraphTopology(
  projectPath: string,
  gPath: string,
  boundaryRules: readonly BoundaryRuleEntry[] = []
): string[] {
  if (!fs.existsSync(gPath)) return [];
  const relGraph = path.relative(projectPath, gPath);
  const subgraphPrefix = resolveSubgraphPrefixForTopology(relGraph);
  const blockers: string[] = [];

  try {
    const parsed = JSON.parse(fs.readFileSync(gPath, 'utf8')) as {
      nodes?: RawGraphNode[];
      links?: RawGraphLink[];
    };
    const links = parsed.links ?? [];
    const nodeFileMap = resolveGraphNodeFiles(parsed.nodes ?? [], subgraphPrefix);
    const linkCtx: SingleLinkBlockerContext = {
      nodeFileMap,
      boundaryRules,
      relGraph,
      subgraphPrefix,
    };
    for (const link of links) {
      blockers.push(...collectSingleLinkBlockers(link, linkCtx));
    }
    blockers.push(...detectAstGraphCycles(links, nodeFileMap, relGraph, subgraphPrefix));
  } catch (err: unknown) {
    reportDebugCatchError(`certifyGate.inspectSingleGraphTopology(${relGraph})`, err);
    blockers.push(`Archivo de grafo AST corrupto: ${relGraph}`);
  }

  return Array.from(new Set(blockers));
}

function registerGraphCandidate(graphDir: string, seenReal: Set<string>, collected: string[]): void {
  const candidate = path.join(graphDir, GRAPH_JSON_FILE);
  try {
    const realCandidate = fs.realpathSync(candidate);
    if (!seenReal.has(realCandidate)) {
      seenReal.add(realCandidate);
      collected.push(candidate);
    }
  } catch (err: unknown) {
    reportDebugCatchError('certifyGate.collectGraphFilesRecursive.realpath', err);
  }
}

function collectGraphFilesRecursive(
  dirPath: string,
  seenReal: Set<string>,
  collected: string[]
): void {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dirPath, { withFileTypes: true });
  } catch (err: unknown) {
    reportDebugCatchError('certifyGate.collectGraphFilesRecursive', err);
    return;
  }
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const full = path.join(dirPath, entry.name);
    if (entry.name === GRAPHIFY_OUT_DIR) {
      registerGraphCandidate(full, seenReal, collected);
      continue;
    }
    if (IGNORED_SCAN_DIRS.has(entry.name) || entry.isSymbolicLink() || !entry.isDirectory()) {
      continue;
    }
    collectGraphFilesRecursive(full, seenReal, collected);
  }
}

interface AstTopologyOutcome extends GateCheckOutcome {
  readonly autoBuilt: boolean;
}

interface CertifyTierContext {
  readonly loadedConfig: LoadedQa11xConfig;
  readonly effectiveTier: StandardTier;
  readonly tierConfirmedByUser: boolean;
  readonly qa11xBanner: string;
}

function resolveCertifyTierContext(projectPath: string): CertifyTierContext {
  const loadedConfig = readQa11xConfig(projectPath);
  const effectiveTier: StandardTier = resolveEffectiveQa11xTier(projectPath, loadedConfig);
  return {
    loadedConfig,
    effectiveTier,
    tierConfirmedByUser: loadedConfig.tierConfirmedByUser,
    qa11xBanner: formatQa11xStatusBanner(effectiveTier, 'FULL_11X'),
  };
}

function checkCalmForTier(projectPath: string, effectiveTier: StandardTier): string[] {
  const calmRel = findFirstCalmArchitectureRelPath(projectPath);
  if (calmRel) {
    const res = validateCalmArchitecture({ workspaceRoot: projectPath, architecturePath: calmRel });
    if (res.valid) {
      return [];
    }
    return res.violations.map((v) => `[CALM] ${v.code} (${v.subject}): ${v.message}`);
  }
  if (effectiveTier === TIER_ENTERPRISE) {
    return [
      'Falta archivo de arquitectura FINOS CALM (architecture/*.calm.json) requerido en tier enterprise.',
    ];
  }
  return [];
}

async function checkAstTopology(
  projectPath: string,
  options: CertifyGateOptions | undefined,
  effectiveTier: StandardTier
): Promise<AstTopologyOutcome> {
  const blockers: string[] = [];
  const existingGraphs: string[] = [];
  collectGraphFilesRecursive(projectPath, new Set<string>(), existingGraphs);
  let autoBuilt = false;

  if (existingGraphs.length === 0) {
    if (effectiveTier === TIER_STARTER || !hasAnalyzableSourceCode(projectPath)) {
      return { ...buildCheckOutcome(GATE_STATUS_SKIPPED), autoBuilt: false };
    }
    const built = options?.astGraphBuilder
      ? await options.astGraphBuilder(projectPath, options?.signal)
      : await defaultGraphifyBuilder(projectPath, { signal: options?.signal });
    if (built) {
      collectGraphFilesRecursive(projectPath, new Set<string>(), existingGraphs);
      autoBuilt = existingGraphs.length > 0;
    }
    if (existingGraphs.length === 0) {
      return {
        ...buildCheckOutcome(GATE_STATUS_FAILED, [
          "[RULE-ZERO][AST-GRAPH] No se detectó grafo AST (graphify-out/graph.json) y falló la construcción automática en Docker efímero. Inicia Docker Engine y ejecuta './scripts/actualizar-grafos-graphify.sh' o 'inspect_ast_blast_radius(auto_build_if_missing: true)'.",
        ]),
        autoBuilt: false,
      };
    }
  }

  const loadedBoundaries = loadProjectBoundaryRules(projectPath);
  if (loadedBoundaries.error) {
    blockers.push(loadedBoundaries.error);
  }
  for (const gPath of existingGraphs) {
    blockers.push(...inspectSingleGraphTopology(projectPath, gPath, loadedBoundaries.rules));
  }

  return {
    ...buildCheckOutcome(blockers.length === 0 ? GATE_STATUS_PASSED : GATE_STATUS_FAILED, blockers),
    autoBuilt,
  };
}

interface ManifestDigestEntry {
  readonly path: string;
  readonly sha256: string;
}

interface ManifestStackDigestSpec {
  readonly files?: ManifestDigestEntry[];
  readonly readme?: string;
  readonly readme_sha256?: string;
  readonly readme_es?: string;
  readonly readme_es_sha256?: string;
}

function collectManifestDigestEntries(manifest: {
  common_files?: ManifestDigestEntry[];
  agent_governance_files?: ManifestDigestEntry[];
  stacks?: Record<string, ManifestStackDigestSpec>;
}): ManifestDigestEntry[] {
  const rawEntries: ManifestDigestEntry[] = [
    ...(manifest.common_files ?? []),
    ...(manifest.agent_governance_files ?? []),
  ];
  for (const stack of Object.values(manifest.stacks ?? {})) {
    rawEntries.push(...(stack.files ?? []));
    if (stack.readme && stack.readme_sha256) {
      rawEntries.push({ path: stack.readme, sha256: stack.readme_sha256 });
    }
    if (stack.readme_es && stack.readme_es_sha256) {
      rawEntries.push({ path: stack.readme_es, sha256: stack.readme_es_sha256 });
    }
  }
  const seen = new Set<string>();
  return rawEntries.filter((entry) => {
    const key = `${entry.path}|${entry.sha256}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function verifyManifestEntrySafe(
  projectPath: string,
  entry: ManifestDigestEntry
): string | null {
  let full: string;
  try {
    full = resolveSafeChildPath(projectPath, entry.path);
    if (fs.lstatSync(full, { throwIfNoEntry: false })?.isSymbolicLink()) {
      return `Symlink no permitido en entrada del manifiesto: ${entry.path}`;
    }
  } catch (err: unknown) {
    return `Ruta insegura en manifiesto (${entry.path}): ${(err as Error).message}`;
  }
  if (!fs.existsSync(full)) {
    return `Archivo referenciado en manifest.json no existe en disco: ${entry.path}`;
  }
  const actualSha = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex');
  if (actualSha !== entry.sha256) {
    return `Desfase SHA-256 en manifest.json para '${entry.path}' (ejecute scripts/generar-manifiesto.py o .agents/scripts/sync_governance.py).`;
  }
  return null;
}

function checkMcpToolsCatalogPin(projectPath: string, isUpstreamRepo: boolean): string[] {
  const toolsCheck = verifyMcpToolsCatalogIntegrity(
    projectPath,
    undefined,
    buildLiveCanonicalToolsCatalog()
  );
  if (toolsCheck.status === 'MISMATCH') {
    return [
      `[MCP-ANTI-RUG-PULL] Desfase mcp_tools_catalog_sha256 en ${toolsCheck.manifest_source ?? 'manifest.json'} (esperado=${toolsCheck.expected_sha256}, vivo=${toolsCheck.live_sha256}). Ejecute .agents/scripts/sync_governance.py.`,
    ];
  }
  if (
    isUpstreamRepo &&
    toolsCheck.status === 'MISSING_PIN' &&
    fs.existsSync(path.join(projectPath, 'mcp-server', 'tools-catalog.json'))
  ) {
    return [
      '[MCP-ANTI-RUG-PULL] Falta mcp_tools_catalog_sha256 en manifest.json. Ejecute .agents/scripts/sync_governance.py.',
    ];
  }
  return [];
}

function checkManifestCryptographicParity(projectPath: string): string[] {
  const manifestPath = path.join(projectPath, 'manifest.json');
  const genScript = path.join(projectPath, 'scripts', 'generar-manifiesto.py');
  const syncGovScript = path.join(projectPath, '.agents', 'scripts', 'sync_governance.py');
  const isUpstreamRepo =
    fs.existsSync(manifestPath) && (fs.existsSync(genScript) || fs.existsSync(syncGovScript));
  if (!isUpstreamRepo) {
    return checkMcpToolsCatalogPin(projectPath, false);
  }

  const blockers: string[] = [];
  try {
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as {
      common_files?: ManifestDigestEntry[];
      agent_governance_files?: ManifestDigestEntry[];
      stacks?: Record<string, ManifestStackDigestSpec>;
    };
    for (const entry of collectManifestDigestEntries(manifest)) {
      const issue = verifyManifestEntrySafe(projectPath, entry);
      if (issue) blockers.push(issue);
    }
    blockers.push(...checkMcpToolsCatalogPin(projectPath, true));
  } catch (err: unknown) {
    reportDebugCatchError('certifyGate.checkManifestCryptographicParity', err);
    blockers.push('No se pudo validar la integridad criptográfica de manifest.json.');
  }
  return blockers;
}

const ROADMAP_EN_FILE = 'ROADMAP.md';
const ROADMAP_ES_FILE = 'ROADMAP.es.md';

function optionalWarningsField(warnings?: string[]): { warnings?: string[] } {
  return warnings && warnings.length > 0 ? { warnings } : {};
}

function checkRoadmapConsistency(
  projectPath: string,
  loadedConfig?: LoadedQa11xConfig
): { readonly blockers: string[]; readonly warnings: string[] } {
  if (loadedConfig?.governanceDocs[ROADMAP_EN_FILE] === 'legacy_preserved') {
    return { blockers: [], warnings: [] };
  }
  const isUpstreamLiving =
    isUpstreamBlueprintsRepo(projectPath) &&
    fs.existsSync(path.join(projectPath, 'scripts', 'generar-manifiesto.py')) &&
    fs.existsSync(path.join(projectPath, 'mcp-server', 'package.json'));
  const requireLiving =
    loadedConfig?.roadmapPolicy === 'living' ||
    (loadedConfig?.roadmapPolicy === undefined && isUpstreamLiving);
  const roadmapPath = resolveWithParentFallback(projectPath, ROADMAP_EN_FILE);
  const roadmapEsPath = resolveWithParentFallback(projectPath, ROADMAP_ES_FILE);
  const blockers: string[] = [];
  const warnings: string[] = [];
  try {
    if (fs.existsSync(roadmapPath)) {
      blockers.push(...validateSingleRoadmapFile(roadmapPath, ROADMAP_EN_FILE, requireLiving));
      if (!requireLiving) {
        warnings.push(...collectRoadmapGraduationWarnings(roadmapPath, ROADMAP_EN_FILE));
      }
    }
    if (fs.existsSync(roadmapEsPath)) {
      blockers.push(...validateSingleRoadmapFile(roadmapEsPath, ROADMAP_ES_FILE, requireLiving));
      if (!requireLiving) {
        warnings.push(...collectRoadmapGraduationWarnings(roadmapEsPath, ROADMAP_ES_FILE));
      }
    }
    blockers.push(...validateBilingualRoadmapFiles(roadmapPath, roadmapEsPath));
  } catch (err: unknown) {
    // Fail-secure: an existing ROADMAP.md that cannot be read blocks certification
    reportDebugCatchError('certifyGate.checkRoadmapConsistency', err);
    blockers.push('No se pudo leer ROADMAP.md.');
  }
  return { blockers, warnings };
}

function checkChangelogFile(changelogMd: string, requireCoreDocs: boolean): string[] {
  if (!fs.existsSync(changelogMd)) {
    return requireCoreDocs ? ['Falta archivo de historial CHANGELOG.md en la raíz.'] : [];
  }
  const blockers: string[] = [];
  try {
    const content = fs.readFileSync(changelogMd, 'utf8');
    if (!content.includes('## [Unreleased]')) {
      blockers.push('CHANGELOG.md carece de la sección obligatoria ## [Unreleased].');
    }
    blockers.push(...checkDuplicateVersionHeaders(content));
  } catch (err: unknown) {
    reportDebugCatchError('certifyGate.checkDocumentationSync(CHANGELOG.md)', err);
    blockers.push('No se pudo leer CHANGELOG.md.');
  }
  return blockers;
}

function checkDocumentationSync(
  projectPath: string,
  tierCtx: CertifyTierContext
): GateCheckOutcome {
  const blockers: string[] = [];
  const requireCoreDocs = isTierAtLeast(tierCtx.effectiveTier, TIER_STANDARD);
  const testingMd = resolveWithParentFallback(projectPath, 'TESTING.md');
  const changelogMd = resolveWithParentFallback(projectPath, 'CHANGELOG.md');
  const securityMd = resolveWithParentFallback(projectPath, 'SECURITY.md');

  const hasTesting = fs.existsSync(testingMd);
  const hasChangelog = fs.existsSync(changelogMd);
  const hasSecurity = fs.existsSync(securityMd);

  if (!hasTesting && requireCoreDocs) {
    blockers.push('Falta archivo de aseguramiento de calidad TESTING.md en la raíz.');
  }
  blockers.push(...checkChangelogFile(changelogMd, requireCoreDocs));
  if (!hasSecurity && requireCoreDocs) {
    blockers.push('Falta archivo de política de seguridad SECURITY.md en la raíz.');
  }

  blockers.push(...checkActiveTaskGovernance(projectPath));
  blockers.push(...checkManifestCryptographicParity(projectPath));
  const roadmapCheck = checkRoadmapConsistency(projectPath, tierCtx.loadedConfig);
  blockers.push(...roadmapCheck.blockers);
  const specCheck = checkActiveSpecConformance(projectPath, tierCtx.loadedConfig);
  blockers.push(...specCheck.blockers);
  const warnings = [...roadmapCheck.warnings, ...specCheck.warnings];
  blockers.push(...checkCalmForTier(projectPath, tierCtx.effectiveTier));

  if (!requireCoreDocs && blockers.length === 0 && !hasTesting && !hasChangelog && !hasSecurity) {
    return buildCheckOutcome(GATE_STATUS_SKIPPED, [], warnings);
  }
  return buildCheckOutcome(blockers.length === 0 ? GATE_STATUS_PASSED : GATE_STATUS_FAILED, blockers, warnings);
}

function collectBaselineBlockers(
  securityAudit: Awaited<ReturnType<typeof auditSecurityStigOwasp>>
): string[] {
  const summary = securityAudit.baseline_summary;
  if (!summary || summary.valid) {
    return [];
  }
  return summary.diagnostics.map((d) => `[SARIF-BASELINE] ${d}`);
}

function collectSecurityOutcome(
  securityAudit: Awaited<ReturnType<typeof auditSecurityStigOwasp>>,
  effectiveTier: StandardTier
): { secretsExposed: boolean; blockers: string[] } {
  const blockers: string[] = collectBaselineBlockers(securityAudit);
  let secretsExposed = false;
  const blockHigh = isTierAtLeast(effectiveTier, TIER_STANDARD);
  const isEnterprise = effectiveTier === TIER_ENTERPRISE;

  for (const finding of securityAudit.findings) {
    if (finding.rule_id === 'SEC-10') {
      secretsExposed = true;
      blockers.push(`Secreto detectado (${finding.file}:${finding.line}): ${finding.message}`);
    } else if (
      finding.severity === 'CRITICAL' ||
      (blockHigh && finding.severity === 'HIGH') ||
      (isEnterprise && finding.rule_id === 'SEC-CI-ARTIPACKED-01')
    ) {
      blockers.push(
        `Vulnerabilidad ${finding.severity} (${finding.rule_id} en ${finding.file}:${finding.line}): ${finding.message}`
      );
    }
  }

  return { secretsExposed, blockers };
}

function mapCheckStatusesToBooleans(
  checkStatuses: Record<string, GateCheckStatus>
): CertifyGateResult['checks'] {
  const mapped: CertifyGateResult['checks'] = {
    zero_unmerged_examples: checkStatuses.zero_unmerged_examples === GATE_STATUS_PASSED,
    zero_secrets_exposed: checkStatuses.zero_secrets_exposed === GATE_STATUS_PASSED,
    json_integrity: checkStatuses.json_integrity === GATE_STATUS_PASSED,
    zero_orphan_ui_components: checkStatuses.zero_orphan_ui_components === GATE_STATUS_PASSED,
    zero_orphan_api_endpoints: checkStatuses.zero_orphan_api_endpoints === GATE_STATUS_PASSED,
    orm_alembic_parity: checkStatuses.orm_alembic_parity === GATE_STATUS_PASSED,
    ast_topology_clean: checkStatuses.ast_topology_clean === GATE_STATUS_PASSED,
    lint_evidence_verified: checkStatuses.lint_evidence_verified === GATE_STATUS_PASSED,
    unit_evidence_verified: checkStatuses.unit_evidence_verified === GATE_STATUS_PASSED,
    security_stig_owasp_clean: checkStatuses.security_stig_owasp_clean === GATE_STATUS_PASSED,
    documentation_synced: checkStatuses.documentation_synced === GATE_STATUS_PASSED,
    zero_ignored_tests: checkStatuses.zero_ignored_tests === GATE_STATUS_PASSED,
    executable_scripts_mode_ok: checkStatuses.executable_scripts_mode_ok === GATE_STATUS_PASSED,
  };
  if (checkStatuses.red_green_evidence_verified !== undefined) {
    mapped.red_green_evidence_verified =
      checkStatuses.red_green_evidence_verified === GATE_STATUS_PASSED;
  }
  return mapped;
}

/**
 * Tool 8: certify_11x_gate
 * Ejecuta todas las validaciones del estándar 11X sobre el proyecto destino
 * para certificar si cumple con la compuerta de cierre.
 */
const ALL_GATE_CHECK_KEYS = [
  'zero_unmerged_examples',
  'zero_secrets_exposed',
  'json_integrity',
  'zero_orphan_ui_components',
  'zero_orphan_api_endpoints',
  'orm_alembic_parity',
  'ast_topology_clean',
  'lint_evidence_verified',
  'unit_evidence_verified',
  'security_stig_owasp_clean',
  'documentation_synced',
  'zero_ignored_tests',
  'executable_scripts_mode_ok',
] as const;

async function buildMissingDirCertifyResult(
  resolvedPath: string,
  options?: CertifyGateOptions
): Promise<CertifyGateResult> {
  const skippedStatuses = Object.fromEntries(
    ALL_GATE_CHECK_KEYS.map((key) => [key, GATE_STATUS_SKIPPED])
  ) as Record<string, GateCheckStatus>;
  const updateAvailable = await evaluateUpdateStatus({
    projectPath: resolvedPath,
    signal: options?.signal,
    ...options?.updateOptions,
  });
  return {
    gate_passed: false,
    project_path: resolvedPath,
    effective_tier: TIER_STANDARD,
    tier_confirmed_by_user: false,
    qa_11x_banner: formatQa11xStatusBanner(TIER_STANDARD, 'FULL_11X'),
    checks: mapCheckStatusesToBooleans(skippedStatuses),
    check_statuses: skippedStatuses,
    skipped_checks: [...ALL_GATE_CHECK_KEYS],
    blockers: [`La ruta del proyecto no existe o no es un directorio: ${resolvedPath}`],
    upstream_evolution_reminder: EVOLUTION_REMINDER_TEXT,
    update_available: updateAvailable,
  };
}

function evaluateOptionalRedGreenEvidence(
  resolvedPath: string,
  options: CertifyGateOptions | undefined,
  tierCtx: CertifyTierContext
): GateCheckOutcome | null {
  const requireRedGreen =
    options?.requireRedGreenEvidence ?? tierCtx.loadedConfig.requireRedGreenEvidence;
  if (!requireRedGreen) {
    return null;
  }
  if (!isTierAtLeast(tierCtx.effectiveTier, TIER_STANDARD)) {
    return buildCheckOutcome(GATE_STATUS_SKIPPED);
  }
  return checkRedGreenEvidenceForDirtyCode(resolvedPath, options?.execFileSyncFn);
}

function evaluateDirtyCodeEvidences(
  resolvedPath: string,
  options: CertifyGateOptions | undefined,
  tierCtx: CertifyTierContext
): {
  readonly lintEvidence: GateCheckOutcome;
  readonly unitEvidence: GateCheckOutcome;
  readonly redGreenEvidence: GateCheckOutcome | null;
} {
  const tierRequiresEvidence = isTierAtLeast(tierCtx.effectiveTier, TIER_STANDARD);
  const requireLint = tierRequiresEvidence && (options?.requireLintEvidence ?? true);
  const requireUnit = tierRequiresEvidence && (options?.requireUnitEvidence ?? true);
  return {
    lintEvidence: requireLint
      ? checkLintEvidenceForDirtyCode(resolvedPath, options?.execFileSyncFn)
      : buildCheckOutcome(GATE_STATUS_SKIPPED),
    unitEvidence: requireUnit
      ? checkUnitEvidenceForDirtyCode(resolvedPath, options?.execFileSyncFn)
      : buildCheckOutcome(GATE_STATUS_SKIPPED),
    redGreenEvidence: evaluateOptionalRedGreenEvidence(resolvedPath, options, tierCtx),
  };
}

const SKIPPED_CHECK_REMEDIATIONS: Readonly<Record<string, string>> = Object.freeze({
  ast_topology_clean:
    'Proyecto sin código fuente analizable para grafo AST; al añadir código ejecuta `./scripts/actualizar-grafos-graphify.sh` o `inspect_ast_blast_radius(auto_build_if_missing: true)`.',
  zero_orphan_ui_components: 'Sin componentes UI detectados; al añadir vistas Vue/React crea su `.unit.ts` correspondiente.',
  zero_orphan_api_endpoints: 'Sin rutas API frontend/backend para contrastar paridad.',
  orm_alembic_parity: 'Sin modelos SQLAlchemy/Alembic detectados en el workspace.',
  lint_evidence_verified: 'Sin cambios pendientes de código o verificación de evidencia lint desactivada; ejecuta `run_ephemeral_qa(stage="lint")`.',
  unit_evidence_verified: 'Sin cambios pendientes de código o verificación de evidencia unit desactivada; ejecuta `run_ephemeral_qa(stage="unit")`.',
  red_green_evidence_verified:
    'Sin cambios pendientes de código o tier starter; ejecuta `run_ephemeral_qa(stage="unit", expect_red=true)` seguido del fix y `run_ephemeral_qa(stage="unit")` en Docker.',
  zero_unmerged_examples: 'Omitido en repositorio fuente de blueprints (`allow_unmerged_examples=true`).',
  zero_ignored_tests:
    'Workspace sin repositorio Git detectado o Git no disponible; inicializa Git y valida que `.gitignore` no oculte pruebas ni scripts (`QA-GITIGNORE-TEST-01`).',
  executable_scripts_mode_ok:
    'Workspace sin repositorio Git detectado o Git no disponible; inicializa Git y valida que los scripts ejecutables conserven modo `100755` y `+x` (`QA-GIT-MODE-01`).',
});

const EVOLUTION_REMINDER_TEXT =
  'MANDATORY POST-MORTEM CHECK: If this fixed a UAT/prod bug that bypassed tests, present "💡 Oportunidad de Mejora Detectada para el Estándar QA 11X" in the user prompt language and invoke propose_skill_evolution_pr to generate the ready-to-send email template for soporte@tecnoconsultores.net (primary channel; never send email automatically from MCP) plus optional GitHub URL.';

function buildSkippedRemediations(skippedChecks: readonly string[]): Record<string, string> | undefined {
  if (skippedChecks.length === 0) {
    return undefined;
  }
  const out: Record<string, string> = {};
  for (const key of skippedChecks) {
    const remediation = Object.hasOwn(SKIPPED_CHECK_REMEDIATIONS, key)
      ? SKIPPED_CHECK_REMEDIATIONS[key]
      : undefined;
    if (remediation !== undefined) {
      out[key] = remediation;
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function evaluateStandardOnlyChecks(
  resolvedPath: string,
  isStandardPlus: boolean
): {
  readonly orphanUi: GateCheckOutcome;
  readonly orphanApi: GateCheckOutcome;
  readonly ormCheck: GateCheckOutcome;
} {
  if (!isStandardPlus) {
    const skipped = buildCheckOutcome(GATE_STATUS_SKIPPED);
    return { orphanUi: skipped, orphanApi: skipped, ormCheck: skipped };
  }
  return {
    orphanUi: checkOrphanUiComponents(resolvedPath),
    orphanApi: checkZeroOrphanApiEndpoints(resolvedPath),
    ormCheck: checkOrmParity(resolvedPath),
  };
}

function appendOptionalRedGreenStatus(
  checkStatuses: Record<string, GateCheckStatus>,
  redGreenEvidence: GateCheckOutcome | null
): string[] {
  if (!redGreenEvidence) {
    return [];
  }
  checkStatuses.red_green_evidence_verified = redGreenEvidence.status;
  return redGreenEvidence.blockers;
}

export async function certify11xGate(
  projectPath: string,
  options?: CertifyGateOptions
): Promise<CertifyGateResult> {
  const signal = options?.signal;
  throwIfCertifyAborted(signal);
  const resolvedPath = resolveSafeProjectPath(projectPath);
  const strict = options?.strict ?? false;

  const isExistingDir = fs.existsSync(resolvedPath) && fs.statSync(resolvedPath).isDirectory();
  if (!isExistingDir) {
    return buildMissingDirCertifyResult(resolvedPath, options);
  }

  const tierCtx = resolveCertifyTierContext(resolvedPath);
  const isStandardPlus = isTierAtLeast(tierCtx.effectiveTier, TIER_STANDARD);

  const unmerged = checkUnmergedExamples(resolvedPath, options?.allowUnmergedExamples);
  const jsonCheck = checkJsonIntegrity(resolvedPath);
  const { orphanUi, orphanApi, ormCheck } = evaluateStandardOnlyChecks(resolvedPath, isStandardPlus);
  const astTopology = await checkAstTopology(resolvedPath, options, tierCtx.effectiveTier);
  const { lintEvidence, unitEvidence, redGreenEvidence } = evaluateDirtyCodeEvidences(
    resolvedPath,
    options,
    tierCtx
  );
  const docCheck = checkDocumentationSync(resolvedPath, tierCtx);
  const ignoredTestsCheck = checkIgnoredTestsParity(resolvedPath, options?.execFileSyncFn);
  const execModeCheck = checkExecutableScriptsModeParity(resolvedPath, options?.execFileSyncFn);

  throwIfCertifyAborted(signal);
  const securityAudit = await auditSecurityStigOwasp(resolvedPath);
  const { secretsExposed, blockers: securityBlockers } = collectSecurityOutcome(
    securityAudit,
    tierCtx.effectiveTier
  );

  const checkStatuses: Record<string, GateCheckStatus> = {
    zero_unmerged_examples: unmerged.status,
    zero_secrets_exposed: secretsExposed ? GATE_STATUS_FAILED : GATE_STATUS_PASSED,
    json_integrity: jsonCheck.status,
    zero_orphan_ui_components: orphanUi.status,
    zero_orphan_api_endpoints: orphanApi.status,
    orm_alembic_parity: ormCheck.status,
    ast_topology_clean: astTopology.status,
    lint_evidence_verified: lintEvidence.status,
    unit_evidence_verified: unitEvidence.status,
    security_stig_owasp_clean: securityBlockers.length === 0 ? GATE_STATUS_PASSED : GATE_STATUS_FAILED,
    documentation_synced: docCheck.status,
    zero_ignored_tests: ignoredTestsCheck.status,
    executable_scripts_mode_ok: execModeCheck.status,
  };
  const redGreenBlockers = appendOptionalRedGreenStatus(checkStatuses, redGreenEvidence);

  const skippedChecks = Object.entries(checkStatuses)
    .filter(([, status]) => status === GATE_STATUS_SKIPPED)
    .map(([key]) => key);
  const skippedRemediations = buildSkippedRemediations(skippedChecks);
  const strictBlockers = strict
    ? skippedChecks.map((key) => `STRICT_SKIPPED_CHECK: ${key}`)
    : [];

  const allBlockers = [
    ...unmerged.blockers,
    ...jsonCheck.blockers,
    ...orphanUi.blockers,
    ...orphanApi.blockers,
    ...ormCheck.blockers,
    ...astTopology.blockers,
    ...lintEvidence.blockers,
    ...unitEvidence.blockers,
    ...redGreenBlockers,
    ...securityBlockers,
    ...docCheck.blockers,
    ...ignoredTestsCheck.blockers,
    ...execModeCheck.blockers,
    ...strictBlockers,
  ];

  throwIfCertifyAborted(signal);
  const checks = mapCheckStatusesToBooleans(checkStatuses);
  const gatePassed = allBlockers.length === 0;
  const updateAvailable = await evaluateUpdateStatus({
    projectPath: resolvedPath,
    signal,
    ...options?.updateOptions,
  });

  return {
    gate_passed: gatePassed,
    project_path: resolvedPath,
    effective_tier: tierCtx.effectiveTier,
    tier_confirmed_by_user: tierCtx.tierConfirmedByUser,
    qa_11x_banner: tierCtx.qa11xBanner,
    checks,
    check_statuses: checkStatuses,
    skipped_checks: skippedChecks,
    ...(skippedRemediations ? { skipped_remediations: skippedRemediations } : {}),
    ...(astTopology.autoBuilt ? { ast_graph_auto_built: true } : {}),
    blockers: allBlockers,
    ...optionalWarningsField(docCheck.warnings),
    upstream_evolution_reminder: EVOLUTION_REMINDER_TEXT,
    update_available: updateAvailable,
  };
}
