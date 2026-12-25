// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { pickAt, reportDebugCatchError } from '../utils/diagnosticFormatter.js';
import { CANONICAL_IGNORED_DIRS } from '../utils/ignoredDirs.js';
import {
  extractModernJsFileRoutes,
  isAstroLayoutFile,
  isModernFullstackRouteFile,
  isTanStackApiRouteCode,
} from './certifyModernJsParity.js';
import { extractAdditionalJvmRoutes } from './certifyJvmRoutesParity.js';

export interface CertifyBackendRoute {
  readonly verb: string;
  readonly path: string;
  readonly relFile: string;
  readonly ignoredInParity: boolean;
}

const UTF8 = 'utf8';
const PARITY_IGNORE_MARKER = 'api-parity-ignore';
const API_PREFIXES = ['/api/', '/health', '/metrics', '/users/me'] as const;
const HTTP_VERBS_SET = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
const ROUTE_PAGE_BASENAMES = new Set(['page.tsx', 'page.jsx', '+page.svelte']);
const SERVER_ROUTE_BASENAMES = new Set([
  'route.ts',
  'route.tsx',
  'route.js',
  'route.jsx',
  '+server.ts',
  '+server.js',
]);
const EXEMPT_UI_BASENAMES = new Set([
  'main.tsx',
  'main.jsx',
  'index.tsx',
  'index.jsx',
  '_app.tsx',
  '_app.jsx',
  '_document.tsx',
  '_document.jsx',
  'layout.tsx',
  'layout.jsx',
  'loading.tsx',
  'loading.jsx',
  'error.tsx',
  'error.jsx',
  'global-error.tsx',
  'global-error.jsx',
  'not-found.tsx',
  'not-found.jsx',
  'template.tsx',
  'template.jsx',
  'default.tsx',
  'default.jsx',
  'route.tsx',
  'route.jsx',
  'opengraph-image.tsx',
  'icon.tsx',
  'apple-icon.tsx',
  '+layout.svelte',
  '+error.svelte',
  'app.vue',
  'error.vue',
  'root.tsx',
  'root.jsx',
  '__root.tsx',
  '__root.jsx',
  'entry.client.tsx',
  'entry.client.jsx',
  'entry.server.tsx',
  'entry.server.jsx',
  '404.astro',
  '500.astro',
]);
const HOOK_FILE_RE = /^use[A-Z0-9_].*\.(tsx|jsx)$/;
const UNIT_TEST_FILE_RE = /\.(unit|spec|test)\.(ts|tsx|js|jsx|vue|svelte|astro)$/i;
const ANY_UI_TEST_RE = /\.(unit|spec|test|e2e)\.(ts|tsx|js|jsx|vue|svelte|astro)$/i;

const API_RESOURCE_ACTIONS: ReadonlyArray<readonly [string, string, string]> = [
  ['index', 'GET', ''],
  ['store', 'POST', ''],
  ['show', 'GET', '/{id}'],
  ['update', 'PUT|PATCH', '/{id}'],
  ['destroy', 'DELETE', '/{id}'],
];

const DRF_GENERIC_VERBS: Readonly<Record<string, readonly string[]>> = {
  ListAPIView: ['GET'],
  CreateAPIView: ['POST'],
  ListCreateAPIView: ['GET', 'POST'],
  RetrieveAPIView: ['GET'],
  DestroyAPIView: ['DELETE'],
  UpdateAPIView: ['PUT|PATCH'],
  RetrieveUpdateAPIView: ['GET', 'PUT|PATCH'],
  RetrieveDestroyAPIView: ['GET', 'DELETE'],
  RetrieveUpdateDestroyAPIView: ['GET', 'PUT|PATCH', 'DELETE'],
};

export function joinUrlPaths(prefix: string, subPath: string): string {
  const cleanP = trimRightSlashes(prefix.trim());
  const cleanS = trimRightSlashes(subPath.trim());
  if (!cleanP) {
    if (!cleanS || cleanS === '/') return '/';
    return cleanS.startsWith('/') ? cleanS : `/${cleanS}`;
  }
  const leadP = cleanP.startsWith('/') ? cleanP : `/${cleanP}`;
  const trimmedS = trimSlashes(cleanS);
  if (!trimmedS) return leadP;
  return `${leadP}/${trimmedS}`.replace(/\/{2,}/g, '/');
}

function trimRightSlashes(raw: string): string {
  let end = raw.length;
  while (end > 0 && raw[end - 1] === '/') end -= 1;
  return raw.slice(0, end);
}

export function hasParityIgnoreNearIndex(rawCode: string, matchIdx: number): boolean {
  const prefix = rawCode.slice(0, matchIdx);
  const lineEndIdx = rawCode.indexOf('\n', matchIdx);
  const currentLineEnd = lineEndIdx === -1 ? rawCode.length : lineEndIdx;
  const lineStartIdx = prefix.lastIndexOf('\n') + 1;
  if (rawCode.slice(lineStartIdx, currentLineEnd).includes(PARITY_IGNORE_MARKER)) {
    return true;
  }
  const prevLines = prefix.slice(0, Math.max(0, lineStartIdx - 1)).split('\n').slice(-2);
  return prevLines.some((line) => line.includes(PARITY_IGNORE_MARKER));
}

function skipQuotedLiteral(text: string, startIdx: number): number {
  const quote = text[startIdx];
  let i = startIdx + 1;
  while (i < text.length) {
    if (text[i] === '\\') {
      i += 2;
      continue;
    }
    if (text[i] === quote) return i + 1;
    i += 1;
  }
  return text.length;
}

function trimSlashes(raw: string): string {
  let start = 0;
  while (start < raw.length && raw[start] === '/') start += 1;
  let end = raw.length;
  while (end > start && raw[end - 1] === '/') end -= 1;
  return raw.slice(start, end);
}

function trimRouteBracketToken(raw: string): string {
  let start = 0;
  while (start < raw.length && (raw[start] === '[' || raw[start] === '.')) start += 1;
  let end = raw.length;
  while (end > start && raw[end - 1] === ']') end -= 1;
  return raw.slice(start, end);
}

function consumePhpLineComment(raw: string, startIdx: number): { chunk: string; nextIdx: number } {
  const nl = raw.indexOf('\n', startIdx);
  const stop = nl === -1 ? raw.length : nl;
  return { chunk: ' '.repeat(stop - startIdx), nextIdx: stop };
}

function consumePhpBlockComment(raw: string, startIdx: number): { chunk: string; nextIdx: number } {
  const close = raw.indexOf('*/', startIdx + 2);
  const stop = close === -1 ? raw.length : close + 2;
  let chunk = '';
  for (let k = startIdx; k < stop; k += 1) {
    chunk += raw[k] === '\n' ? '\n' : ' ';
  }
  return { chunk, nextIdx: stop };
}

function stepPhpCommentStrip(raw: string, idx: number): { chunk: string; nextIdx: number } {
  const ch = raw[idx] ?? '';
  const next = raw[idx + 1] ?? '';
  if (ch === '"' || ch === "'") {
    const nextIdx = skipQuotedLiteral(raw, idx);
    return { chunk: raw.slice(idx, nextIdx), nextIdx };
  }
  if ((ch === '/' && next === '/') || (ch === '#' && next !== '[')) {
    return consumePhpLineComment(raw, idx);
  }
  if (ch === '/' && next === '*') {
    return consumePhpBlockComment(raw, idx);
  }
  return { chunk: ch, nextIdx: idx + 1 };
}

export function stripPhpCommentsPreserveLines(raw: string): string {
  let out = '';
  let i = 0;
  while (i < raw.length) {
    const step = stepPhpCommentStrip(raw, i);
    out += step.chunk;
    i = step.nextIdx;
  }
  return out;
}

function consumeHtmlComment(raw: string, startIdx: number): { chunk: string; nextIdx: number } {
  const close = raw.indexOf('-->', startIdx + 4);
  const stop = close === -1 ? raw.length : close + 3;
  let chunk = '';
  for (let k = startIdx; k < stop; k += 1) {
    chunk += raw[k] === '\n' ? '\n' : ' ';
  }
  return { chunk, nextIdx: stop };
}

function stepJsCommentStrip(raw: string, idx: number): { chunk: string; nextIdx: number } {
  const ch = raw[idx] ?? '';
  const next = raw[idx + 1] ?? '';
  if (ch === '"' || ch === "'" || ch === '`') {
    const nextIdx = skipQuotedLiteral(raw, idx);
    return { chunk: raw.slice(idx, nextIdx), nextIdx };
  }
  if (ch === '/' && next === '/') {
    return consumePhpLineComment(raw, idx);
  }
  if (ch === '/' && next === '*') {
    return consumePhpBlockComment(raw, idx);
  }
  if (raw.startsWith('<!--', idx)) {
    return consumeHtmlComment(raw, idx);
  }
  return { chunk: ch, nextIdx: idx + 1 };
}

export function stripJsCommentsPreserveLines(raw: string): string {
  let out = '';
  let i = 0;
  while (i < raw.length) {
    const step = stepJsCommentStrip(raw, i);
    out += step.chunk;
    i = step.nextIdx;
  }
  return out;
}

function findMatchingDelimiter(
  text: string,
  openIdx: number,
  openCh: string,
  closeCh: string
): number {
  let depth = 0;
  let i = openIdx;
  while (i < text.length) {
    const ch = text[i] ?? '';
    if (ch === '"' || ch === "'" || ch === '`') {
      i = skipQuotedLiteral(text, i);
      continue;
    }
    if (ch === openCh) depth += 1;
    else if (ch === closeCh) {
      depth -= 1;
      if (depth === 0) return i + 1;
    }
    i += 1;
  }
  return text.length;
}

function extractQuotedTokens(raw: string): string[] {
  return Array.from(raw.matchAll(/['"]([A-Za-z_][A-Za-z0-9_-]*)['"]/g), (m) => pickAt(m, 1));
}

// ============================================================================
// 🧩 Gate 4: Componentes UI Multi-Framework (.svelte, *.component.ts, App Router)
// ============================================================================

export function isMultiFrameworkUiComponent(fileName: string): boolean {
  if (fileName.endsWith('.d.ts') || ANY_UI_TEST_RE.test(fileName)) return false;
  if (EXEMPT_UI_BASENAMES.has(fileName) || HOOK_FILE_RE.test(fileName)) return false;
  if (fileName.endsWith('.component.ts')) return true;
  return (
    fileName.endsWith('.vue') ||
    fileName.endsWith('.tsx') ||
    fileName.endsWith('.jsx') ||
    fileName.endsWith('.svelte') ||
    fileName.endsWith('.astro')
  );
}

export function isMultiFrameworkUiUnitFile(fileName: string): boolean {
  return UNIT_TEST_FILE_RE.test(fileName) && !fileName.includes('.e2e.');
}

function collectRoutePageSegments(compFilePath: string): string[] {
  const parts = path.dirname(compFilePath).split(path.sep);
  const segs: string[] = [];
  for (let i = parts.length - 1; i >= 0; i -= 1) {
    const seg = parts[i] ?? '';
    if (seg === 'app' || seg === 'routes' || seg === 'src' || seg === 'frontend') break;
    if ((seg.startsWith('(') && seg.endsWith(')')) || seg.startsWith('@')) continue;
    const cleaned = pickAt(trimRouteBracketToken(seg).split('='), 0);
    if (cleaned) segs.push(cleaned);
  }
  segs.reverse();
  return segs;
}

function extractRoutePageSegment(compFilePath: string): string {
  const segs = collectRoutePageSegments(compFilePath);
  if (segs.length === 0) return 'index';
  const parentName = path.basename(path.dirname(compFilePath));
  if (parentName.startsWith('[') && segs.length >= 2) {
    return `${pickAt(segs, segs.length - 2)}-${pickAt(segs, segs.length - 1)}`;
  }
  return pickAt(segs, segs.length - 1);
}

function resolveRouteImportPrefix(compDir: string): string {
  const parts = compDir.split(path.sep).filter(Boolean);
  if (parts.length === 0) return 'app';
  const trailing: string[] = [];
  for (let i = parts.length - 1; i >= 0; i -= 1) {
    const part = parts[i] ?? '';
    trailing.push(part);
    if (!part.startsWith('[') && !part.startsWith('(') && !part.startsWith('@')) {
      break;
    }
  }
  trailing.reverse();
  return trailing.join('/');
}

const COLOCATED_UNIT_EXTS = [
  '.unit.ts',
  '.unit.tsx',
  '.spec.ts',
  '.spec.tsx',
  '.test.ts',
  '.test.tsx',
  '.test.svelte',
  '.spec.svelte',
] as const;

function hasColocatedStemUnit(compDir: string, stems: readonly string[]): boolean {
  const subDirs = [compDir, path.join(compDir, '__tests__')];
  for (const dir of subDirs) {
    for (const stem of stems) {
      if (COLOCATED_UNIT_EXTS.some((ext) => fs.existsSync(path.join(dir, `${stem}${ext}`)))) {
        return true;
      }
    }
  }
  return false;
}

function checkRoutePageUnitCoverage(
  compFilePath: string,
  allTestFiles: readonly string[],
  testContentsCache: Map<string, string>
): boolean {
  const compDir = path.dirname(compFilePath);
  const seg = extractRoutePageSegment(compFilePath);
  if (hasColocatedStemUnit(compDir, ['page', '+page', seg])) return true;
  const pascal = seg
    .split(/[-_]/)
    .filter(Boolean)
    .map((p) => pickAt(p, 0).toUpperCase() + p.slice(1))
    .join('');
  const globalStems = new Set([
    `${seg}.page`,
    `${seg}-page`,
    `${seg}Page`,
    `${pascal}Page`,
  ]);
  for (const tf of allTestFiles) {
    const stem = path.basename(tf).replace(/\.(unit|spec|test)\.[^.]+$/i, '');
    if (globalStems.has(stem)) return true;
  }
  const routePrefix = resolveRouteImportPrefix(compDir);
  const pageStem = path.basename(compFilePath).replace(/\.[^.]+$/, '');
  const marker = `${routePrefix}/${pageStem}`;
  return allTestFiles.some((tf) => readTestCached(tf, testContentsCache).includes(marker));
}

function readTestCached(tf: string, cache: Map<string, string>): string {
  const hit = cache.get(tf);
  if (hit !== undefined) return hit;
  let content = '';
  try {
    content = fs.readFileSync(tf, UTF8);
  } catch (err: unknown) {
    reportDebugCatchError(`certifyFrameworkParity.readTestCached(${tf})`, err);
  }
  cache.set(tf, content);
  return content;
}

function deriveAngularClassSymbol(stem: string): string | null {
  if (!stem.endsWith('.component')) return null;
  const raw = stem.slice(0, -'.component'.length);
  const pascal = raw
    .split(/[-_.]/)
    .filter(Boolean)
    .map((p) => pickAt(p, 0).toUpperCase() + p.slice(1))
    .join('');
  return pascal ? `${pascal}Component` : null;
}

export function hasUnitTestForUiComponent(
  compFilePath: string,
  allTestFiles: readonly string[],
  testContentsCache: Map<string, string>
): boolean {
  const file = path.basename(compFilePath);
  if (ROUTE_PAGE_BASENAMES.has(file)) {
    return checkRoutePageUnitCoverage(compFilePath, allTestFiles, testContentsCache);
  }
  const compDir = path.dirname(compFilePath);
  const baseName = file.replace(/\.(vue|tsx|jsx|svelte|ts)$/, '');
  if (hasColocatedStemUnit(compDir, [baseName])) return true;

  const camelName = pickAt(baseName, 0).toLowerCase() + baseName.slice(1);
  const expectedStems = new Set([baseName, camelName]);
  for (const tf of allTestFiles) {
    const tfStem = path.basename(tf).replace(/\.(unit|spec|test)\.[^.]+$/i, '');
    if (expectedStems.has(tfStem)) return true;
  }
  const ngSym = deriveAngularClassSymbol(baseName);
  for (const tf of allTestFiles) {
    const content = readTestCached(tf, testContentsCache);
    if (
      content.includes(file) ||
      content.includes(`'${baseName}'`) ||
      content.includes(`"${baseName}"`) ||
      content.includes(`/${baseName}'`) ||
      content.includes(`/${baseName}"`) ||
      (ngSym !== null && content.includes(ngSym))
    ) {
      return true;
    }
  }
  return false;
}

// ============================================================================
// 🐘 Gate 5A: Laravel + Symfony Route Extraction
// ============================================================================

interface GroupSpan {
  readonly start: number;
  readonly end: number;
  readonly prefix: string;
}

function recordGroupMatchSpan(
  cleaned: string,
  pref: string,
  afterIdx: number,
  spans: GroupSpan[]
): void {
  const braceIdx = cleaned.indexOf('{', afterIdx);
  const semiIdx = cleaned.indexOf(';', afterIdx);
  if (braceIdx >= 0 && (semiIdx === -1 || braceIdx < semiIdx)) {
    const close = findMatchingDelimiter(cleaned, braceIdx, '{', '}');
    spans.push({ start: braceIdx, end: close, prefix: pref });
  } else if (semiIdx > afterIdx) {
    spans.push({ start: afterIdx, end: semiIdx, prefix: pref });
  }
}

function collectLaravelGroupSpans(cleaned: string): GroupSpan[] {
  const spans: GroupSpan[] = [];
  const patterns = [
    /\bRoute\s*::[^;{]{0,160}?\bprefix\s*\(\s*['"]([^'"]+)['"]\s*\)[^;{]{0,160}?->\s*group\s*\(/gi,
    /\bRoute\s*::\s*group\s*\(\s*\[[^\]]{0,160}?['"]prefix['"]\s*=>\s*['"]([^'"]+)['"][^\]]{0,160}?\]\s*,/gi,
  ];
  for (const re of patterns) {
    let m: RegExpExecArray | null;
    while ((m = re.exec(cleaned)) !== null) {
      recordGroupMatchSpan(cleaned, pickAt(m, 1).trim(), m.index + m[0].length, spans);
    }
  }
  spans.sort((a, b) => a.start - b.start || b.end - a.end);
  return spans;
}

function activeGroupPrefix(pos: number, spans: readonly GroupSpan[]): string {
  let acc = '';
  for (const sp of spans) {
    if (sp.start <= pos && pos < sp.end) {
      acc = joinUrlPaths(acc, sp.prefix);
    }
  }
  return acc;
}

function applyLaravelFilePrefix(relFile: string, routePath: string): string | null {
  const normRel = relFile.replace(/\\/g, '/');
  const isApiRoutes = normRel.endsWith('routes/api.php') || normRel.includes('/routes/api/');
  if (
    isApiRoutes &&
    !API_PREFIXES.some((p) => routePath.startsWith(p)) &&
    routePath !== '/api'
  ) {
    return joinUrlPaths('/api', routePath);
  }
  if (normRel.endsWith('routes/web.php') && !API_PREFIXES.some((p) => routePath.startsWith(p))) {
    return null;
  }
  return routePath;
}

function parseLaravelResourceActionFilter(tail: string): (act: string) => boolean {
  const onlyM = /->\s*only\s*\(\s*\[([^\]]+)\]\s*\)/.exec(tail);
  const excM = /->\s*except\s*\(\s*\[([^\]]+)\]\s*\)/.exec(tail);
  const onlySet = onlyM?.[1] ? new Set(extractQuotedTokens(onlyM[1])) : null;
  const excSet = excM?.[1] ? new Set(extractQuotedTokens(excM[1])) : new Set<string>();
  return (act: string): boolean => (!onlySet || onlySet.has(act)) && !excSet.has(act);
}

function extractInlineLaravelPrefix(chainHead: string): string {
  if (!chainHead) return '';
  let acc = '';
  const re = /\bprefix\s*\(\s*['"]([^'"]+)['"]\s*\)/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(chainHead)) !== null) {
    acc = joinUrlPaths(acc, pickAt(m, 1).trim());
  }
  return acc;
}

function emitSingleLaravelResource(
  rawName: string,
  pref: string,
  relFile: string,
  opts: { readonly allowsAction: (act: string) => boolean; readonly ignored: boolean }
): CertifyBackendRoute[] {
  const routes: CertifyBackendRoute[] = [];
  const baseP = joinUrlPaths(pref, rawName.replace(/\./g, '/{id}/'));
  for (const [act, verb, suffix] of API_RESOURCE_ACTIONS) {
    if (!opts.allowsAction(act)) continue;
    const finalP = applyLaravelFilePrefix(relFile, `${baseP}${suffix}`);
    if (finalP) routes.push({ verb, path: finalP, relFile, ignoredInParity: opts.ignored });
  }
  return routes;
}

function findRouteChainStart(cleaned: string, matchIdx: number): number {
  const prevSemi = cleaned.lastIndexOf(';', matchIdx);
  const prevBrace = cleaned.lastIndexOf('{', matchIdx);
  const stmtStart = Math.max(prevSemi, prevBrace) + 1;
  const slice = cleaned.slice(stmtStart, matchIdx + 8);
  const relM = /\bRoute\s*::/.exec(slice);
  return relM ? stmtStart + relM.index : -1;
}

function resolveLaravelCallPrefix(
  cleaned: string,
  matchIdx: number,
  spans: readonly GroupSpan[]
): string | null {
  const routeIdx = findRouteChainStart(cleaned, matchIdx);
  if (routeIdx < 0) return null;
  const chainHead = cleaned.slice(routeIdx, matchIdx);
  return joinUrlPaths(activeGroupPrefix(routeIdx, spans), extractInlineLaravelPrefix(chainHead));
}

function expandLaravelResourceRoutes(
  rawCode: string,
  cleaned: string,
  relFile: string,
  spans: readonly GroupSpan[]
): CertifyBackendRoute[] {
  const routes: CertifyBackendRoute[] = [];
  const resRe = /(?:\bRoute\s*::|->)\s*(?:apiResource|resource)\s*\(\s*['"]([^'"]+)['"]/gi;
  let m: RegExpExecArray | null;
  while ((m = resRe.exec(cleaned)) !== null) {
    const pref = resolveLaravelCallPrefix(cleaned, m.index, spans);
    if (pref === null) continue;
    const semi = cleaned.indexOf(';', m.index + m[0].length);
    const stmtEnd = semi >= 0 ? semi : Math.min(cleaned.length, m.index + 200);
    const allowsAction = parseLaravelResourceActionFilter(
      cleaned.slice(m.index + m[0].length, stmtEnd)
    );
    const ignored = hasParityIgnoreNearIndex(rawCode, m.index);
    routes.push(
      ...emitSingleLaravelResource(pickAt(m, 1), pref, relFile, { allowsAction, ignored })
    );
  }
  const pluralRe = /(?:\bRoute\s*::|->)\s*(?:apiResources|resources)\s*\(\s*\[([^\]]+)\]/gi;
  const allowAll = (): boolean => true;
  while ((m = pluralRe.exec(cleaned)) !== null) {
    const pref = resolveLaravelCallPrefix(cleaned, m.index, spans);
    if (pref === null) continue;
    const ignored = hasParityIgnoreNearIndex(rawCode, m.index);
    for (const entryM of pickAt(m, 1).matchAll(/['"]([^'"]+)['"]\s*=>/g)) {
      routes.push(
        ...emitSingleLaravelResource(pickAt(entryM, 1), pref, relFile, {
          allowsAction: allowAll,
          ignored,
        })
      );
    }
  }
  return routes;
}

function extractLaravelMatchRoutes(
  rawCode: string,
  cleaned: string,
  relFile: string,
  spans: readonly GroupSpan[]
): CertifyBackendRoute[] {
  const routes: CertifyBackendRoute[] = [];
  const matchRe = /(?:\bRoute\s*::|->)\s*match\s*\(\s*\[([^\]]+)\]\s*,\s*['"]([^'"]*)['"]/gi;
  let m: RegExpExecArray | null;
  while ((m = matchRe.exec(cleaned)) !== null) {
    const pref = resolveLaravelCallPrefix(cleaned, m.index, spans);
    if (pref === null) continue;
    const verbs = extractQuotedTokens(pickAt(m, 1))
      .map((v) => v.toUpperCase())
      .filter((v) => HTTP_VERBS_SET.has(v));
    const finalP = applyLaravelFilePrefix(relFile, joinUrlPaths(pref, pickAt(m, 2)));
    const ignored = hasParityIgnoreNearIndex(rawCode, m.index);
    if (!finalP) continue;
    for (const verb of verbs.length > 0 ? verbs : ['GET']) {
      routes.push({ verb, path: finalP, relFile, ignoredInParity: ignored });
    }
  }
  return routes;
}

function extractLaravelRoutes(
  rawCode: string,
  cleaned: string,
  relFile: string
): CertifyBackendRoute[] {
  const spans = collectLaravelGroupSpans(cleaned);
  const routes: CertifyBackendRoute[] = [];
  const verbRe = /(?:\bRoute\s*::|->)\s*(get|post|put|patch|delete|any)\s*\(\s*['"]([^'"]*)['"]/gi;
  let m: RegExpExecArray | null;
  while ((m = verbRe.exec(cleaned)) !== null) {
    const pref = resolveLaravelCallPrefix(cleaned, m.index, spans);
    if (pref === null) continue;
    const rawV = pickAt(m, 1).toUpperCase();
    const verb = rawV === 'ANY' ? '*' : rawV;
    const finalP = applyLaravelFilePrefix(relFile, joinUrlPaths(pref, pickAt(m, 2)));
    if (finalP) {
      routes.push({
        verb,
        path: finalP,
        relFile,
        ignoredInParity: hasParityIgnoreNearIndex(rawCode, m.index),
      });
    }
  }
  routes.push(...extractLaravelMatchRoutes(rawCode, cleaned, relFile, spans));
  routes.push(...expandLaravelResourceRoutes(rawCode, cleaned, relFile, spans));
  return routes;
}

interface ParsedSymfonyAttr {
  readonly start: number;
  readonly end: number;
  readonly path: string;
  readonly verbs: readonly string[];
  readonly ignored: boolean;
}

function extractSymfonyAttrPath(body: string): string | null {
  const directNamed = /\bpath\s*:\s*['"]([^'"]*)['"]/.exec(body);
  if (directNamed?.[1] !== undefined) return directNamed[1];
  const localizedIdx = body.search(/\bpath\s*:\s*\[/);
  if (localizedIdx >= 0) {
    const arrowM = /=>\s*['"]([^'"]*)['"]/.exec(body.slice(localizedIdx));
    if (arrowM?.[1] !== undefined) return arrowM[1];
  }
  const posM = /^\s*['"]([^'"]*)['"]/.exec(body);
  return posM?.[1] ?? null;
}

function parseSymfonyAttrBody(body: string): { path: string; verbs: string[] } | null {
  const rawPath = extractSymfonyAttrPath(body);
  if (rawPath === null) return null;
  const listM = /\bmethods\s*:\s*\[([^\]]*)\]/i.exec(body);
  if (listM?.[1] !== undefined) {
    const verbs = extractQuotedTokens(listM[1])
      .map((v) => v.toUpperCase())
      .filter((v) => HTTP_VERBS_SET.has(v));
    return { path: rawPath, verbs: verbs.length > 0 ? verbs : ['GET'] };
  }
  const strM = /\bmethods\s*:\s*['"]([a-z|]+)['"]/i.exec(body);
  if (strM?.[1]) {
    const verbs = strM[1]
      .split('|')
      .map((v) => v.toUpperCase())
      .filter((v) => HTTP_VERBS_SET.has(v));
    return { path: rawPath, verbs: verbs.length > 0 ? verbs : ['GET'] };
  }
  return { path: rawPath, verbs: ['GET'] };
}

function collectSymfonyAttrs(rawCode: string, cleaned: string): ParsedSymfonyAttr[] {
  const attrs: ParsedSymfonyAttr[] = [];
  const headRe = /#\[\s*([\w\\]+)\s*\(/g;
  let m: RegExpExecArray | null;
  while ((m = headRe.exec(cleaned)) !== null) {
    const attrName = pickAt(m, 1);
    if (attrName !== 'Route' && !attrName.endsWith('\\Route')) continue;
    const openP = m.index + m[0].length - 1;
    const closeP = findMatchingDelimiter(cleaned, openP, '(', ')');
    const closeBr = cleaned.indexOf(']', closeP);
    const attrEnd = closeBr >= 0 ? closeBr + 1 : closeP;
    const parsed = parseSymfonyAttrBody(cleaned.slice(openP + 1, Math.max(openP + 1, closeP - 1)));
    if (parsed) {
      attrs.push({
        start: m.index,
        end: attrEnd,
        path: parsed.path,
        verbs: parsed.verbs,
        ignored: hasParityIgnoreNearIndex(rawCode, m.index),
      });
    }
  }
  return attrs;
}

function findClassBraceAfterAttr(cleaned: string, fromIdx: number): number {
  let cursor = fromIdx;
  while (cursor < cleaned.length) {
    while (cursor < cleaned.length && /\s/.test(cleaned[cursor] ?? '')) cursor += 1;
    if (cleaned.startsWith('#[', cursor)) {
      cursor = findMatchingDelimiter(cleaned, cursor + 1, '[', ']');
      continue;
    }
    const modM = /^(?:final|readonly|abstract)\s+/i.exec(cleaned.slice(cursor));
    if (modM) {
      cursor += modM[0].length;
      continue;
    }
    const clsM = /^class\s+\w+/i.exec(cleaned.slice(cursor));
    if (!clsM) return -1;
    const afterCls = cursor + clsM[0].length;
    const braceIdx = cleaned.indexOf('{', afterCls);
    const semiIdx = cleaned.indexOf(';', afterCls);
    return braceIdx >= 0 && (semiIdx === -1 || braceIdx < semiIdx) ? braceIdx : -1;
  }
  return -1;
}

interface SymfonyScope {
  readonly start: number;
  readonly end: number;
  readonly attr: ParsedSymfonyAttr;
}

function emitInvokableSymfonyScopes(
  cleaned: string,
  scopes: readonly SymfonyScope[],
  usedScopes: ReadonlySet<number>,
  relFile: string
): CertifyBackendRoute[] {
  const out: CertifyBackendRoute[] = [];
  for (let i = 0; i < scopes.length; i += 1) {
    const sc = scopes[i];
    if (sc && !usedScopes.has(i) && cleaned.slice(sc.start, sc.end).includes('function __invoke')) {
      const fullP = joinUrlPaths('', sc.attr.path);
      for (const verb of sc.attr.verbs) {
        out.push({ verb, path: fullP, relFile, ignoredInParity: sc.attr.ignored });
      }
    }
  }
  return out;
}

function extractSymfonyRoutes(
  rawCode: string,
  cleaned: string,
  relFile: string
): CertifyBackendRoute[] {
  const attrs = collectSymfonyAttrs(rawCode, cleaned);
  if (attrs.length === 0) return [];
  const scopes: SymfonyScope[] = [];
  const classStarts = new Set<number>();
  for (const attr of attrs) {
    const braceIdx = findClassBraceAfterAttr(cleaned, attr.end);
    if (braceIdx >= 0) {
      const closeIdx = findMatchingDelimiter(cleaned, braceIdx, '{', '}');
      scopes.push({ start: braceIdx, end: closeIdx, attr });
      classStarts.add(attr.start);
    }
  }
  const usedScopes = new Set<number>();
  const out: CertifyBackendRoute[] = [];
  for (const attr of attrs) {
    if (classStarts.has(attr.start)) continue;
    const scopeIdx = scopes.findIndex((s) => s.start <= attr.start && attr.start < s.end);
    if (scopeIdx >= 0) usedScopes.add(scopeIdx);
    const prefix = scopeIdx >= 0 ? (scopes[scopeIdx]?.attr.path ?? '') : '';
    const fullP = joinUrlPaths(prefix, attr.path);
    const ignored = attr.ignored || (scopeIdx >= 0 && Boolean(scopes[scopeIdx]?.attr.ignored));
    for (const verb of attr.verbs) {
      out.push({ verb, path: fullP, relFile, ignoredInParity: ignored });
    }
  }
  out.push(...emitInvokableSymfonyScopes(cleaned, scopes, usedScopes, relFile));
  return out;
}

export function extractPhpRoutesEnhanced(rawCode: string, relFile: string): CertifyBackendRoute[] {
  const cleaned = stripPhpCommentsPreserveLines(rawCode);
  return [
    ...extractLaravelRoutes(rawCode, cleaned, relFile),
    ...extractSymfonyRoutes(rawCode, cleaned, relFile),
  ];
}

interface YamlBlockState {
  pathVal: string;
  hasController: boolean;
  methodsVal: string;
  ignored: boolean;
}

function emitYamlBlockRoutes(state: YamlBlockState, relFile: string): CertifyBackendRoute[] {
  if (!state.pathVal || !state.hasController) return [];
  const normP = joinUrlPaths('', state.pathVal);
  if (!API_PREFIXES.some((p) => normP.startsWith(p))) return [];
  const verbs = Array.from(state.methodsVal.matchAll(/[A-Za-z]+/g), (m) =>
    pickAt(m, 0).toUpperCase()
  ).filter((v) => HTTP_VERBS_SET.has(v));
  return (verbs.length > 0 ? verbs : ['GET']).map((verb) => ({
    verb,
    path: normP,
    relFile,
    ignoredInParity: state.ignored,
  }));
}

function applyYamlKeyValue(state: YamlBlockState, cleanLine: string): void {
  const colon = cleanLine.indexOf(':');
  if (colon <= 0) return;
  const key = cleanLine.slice(0, colon).trim();
  const val = cleanLine.slice(colon + 1).trim().replace(/^['"]|['"]$/g, '');
  if (!val) return;
  if (key === 'path') state.pathVal = val;
  else if (key === 'controller') state.hasController = true;
  else if (key === 'methods') state.methodsVal = val;
}

export function extractSymfonyYamlRoutes(rawYaml: string, relFile: string): CertifyBackendRoute[] {
  const out: CertifyBackendRoute[] = [];
  let state: YamlBlockState = { pathVal: '', hasController: false, methodsVal: 'GET', ignored: false };
  let pendingIgnore = false;
  for (const line of rawYaml.split(/\r?\n/)) {
    const hasIgnore = line.includes(PARITY_IGNORE_MARKER);
    const clean = pickAt(line.split('#'), 0).trimEnd();
    if (!clean.trim()) {
      pendingIgnore = pendingIgnore || hasIgnore;
      continue;
    }
    const isTopLevelKey = !line.startsWith(' ') && !line.startsWith('\t') && clean.endsWith(':');
    if (isTopLevelKey) {
      out.push(...emitYamlBlockRoutes(state, relFile));
      state = {
        pathVal: '',
        hasController: false,
        methodsVal: 'GET',
        ignored: pendingIgnore || hasIgnore,
      };
      pendingIgnore = false;
      continue;
    }
    state.ignored = state.ignored || hasIgnore;
    applyYamlKeyValue(state, clean);
  }
  out.push(...emitYamlBlockRoutes(state, relFile));
  return out;
}

// ============================================================================
// ⚡ Gate 5B: Next.js App Router (route.ts) & SvelteKit (+server.ts)
// ============================================================================

export function isFullstackServerRouteFile(filePath: string): boolean {
  return SERVER_ROUTE_BASENAMES.has(path.basename(filePath)) || isModernFullstackRouteFile(filePath);
}

export { isAstroLayoutFile, isTanStackApiRouteCode };

function normalizeFsSegment(seg: string): string | null {
  if ((seg.startsWith('(') && seg.endsWith(')')) || seg.startsWith('@')) return null;
  if ((seg.startsWith('[[...') || seg.startsWith('[...')) && seg.endsWith(']')) {
    const inner = trimRouteBracketToken(seg);
    return `{${inner}:path}`;
  }
  if (seg.startsWith('[[') && seg.endsWith(']]')) {
    return `{${seg.slice(2, -2)}?}`;
  }
  if (seg.startsWith('[') && seg.endsWith(']')) {
    return `{${pickAt(seg.slice(1, -1).split('='), 0)}}`;
  }
  return seg;
}

function resolveFsRouteUrlPath(relFile: string): string | null {
  const parts = relFile.replace(/\\/g, '/').split('/');
  const last = parts[parts.length - 1] ?? '';
  if (/^route\.(ts|tsx|js|jsx)$/.test(last)) {
    const appIdx = parts.lastIndexOf('app');
    if (appIdx >= 0 && appIdx < parts.length - 1) {
      const kept = parts
        .slice(appIdx + 1, -1)
        .map(normalizeFsSegment)
        .filter((s): s is string => s !== null);
      return kept.length > 0 ? `/${kept.join('/')}` : '/';
    }
  }
  if (last === '+server.ts' || last === '+server.js') {
    const rIdx = parts.lastIndexOf('routes');
    if (rIdx >= 0 && rIdx < parts.length - 1) {
      const kept = parts
        .slice(rIdx + 1, -1)
        .map(normalizeFsSegment)
        .filter((s): s is string => s !== null);
      return kept.length > 0 ? `/${kept.join('/')}` : '/';
    }
  }
  return null;
}

function normalizeExportedFsVerb(rawToken: string): string | null {
  if (rawToken === 'fallback') return '*';
  const upper = rawToken.toUpperCase();
  return HTTP_VERBS_SET.has(upper) && rawToken === upper ? upper : null;
}

function extractBraceSpecName(rawSpec: string): string {
  const trimmed = rawSpec.trim();
  if (!trimmed || trimmed.startsWith('type ')) return '';
  const asIdx = trimmed.lastIndexOf(' as ');
  if (asIdx >= 0) return trimmed.slice(asIdx + 4).trim();
  const colonIdx = trimmed.lastIndexOf(':');
  return colonIdx >= 0 ? trimmed.slice(colonIdx + 1).trim() : trimmed;
}

function scanBraceExportedFsVerbs(
  cleaned: string,
  pushVerb: (verb: string, idx: number) => void
): void {
  const headRe = /\bexport\s+(?!type\b)/g;
  let m: RegExpExecArray | null;
  while ((m = headRe.exec(cleaned)) !== null) {
    const tail = cleaned.slice(m.index + m[0].length, m.index + m[0].length + 40);
    const relOpen = tail.indexOf('{');
    if (relOpen < 0 || /\b(?:function|class|interface|enum)\b/.test(tail.slice(0, relOpen))) {
      continue;
    }
    const absOpen = m.index + m[0].length + relOpen;
    const absClose = cleaned.indexOf('}', absOpen + 1);
    if (absClose < 0) continue;
    for (const part of cleaned.slice(absOpen + 1, absClose).split(',')) {
      const verb = normalizeExportedFsVerb(extractBraceSpecName(part));
      if (verb) pushVerb(verb, m.index);
    }
  }
}

export function extractFullstackJsFileRoutes(
  rawCode: string,
  relFile: string
): CertifyBackendRoute[] {
  const urlPath = resolveFsRouteUrlPath(relFile);
  if (!urlPath) {
    return extractModernJsFileRoutes(rawCode, relFile, {
      stripComments: stripJsCommentsPreserveLines,
      hasIgnoreNear: hasParityIgnoreNearIndex,
    });
  }
  const cleaned = stripJsCommentsPreserveLines(rawCode);
  const routes: CertifyBackendRoute[] = [];
  const seen = new Set<string>();
  const pushVerb = (verb: string, idx: number): void => {
    if (seen.has(verb)) return;
    seen.add(verb);
    routes.push({
      verb,
      path: urlPath,
      relFile,
      ignoredInParity: hasParityIgnoreNearIndex(rawCode, idx),
    });
  };
  const exportRe =
    /\bexport\s+(?:async\s+function|function|const|let)\s+(GET|POST|PUT|PATCH|DELETE|fallback)\b/g;
  let m: RegExpExecArray | null;
  while ((m = exportRe.exec(cleaned)) !== null) {
    const verb = normalizeExportedFsVerb(pickAt(m, 1));
    if (verb) pushVerb(verb, m.index);
  }
  scanBraceExportedFsVerbs(cleaned, pushVerb);
  return routes;
}

// ============================================================================
// 🐍 Gate 5C & Gate 7: Django / DRF Routes & Django ORM Migration Parity
// ============================================================================

interface DjangoSymbolSpec {
  readonly directVerbs: readonly string[];
  readonly viewsetActions: ReadonlyArray<readonly [string, string]>;
  readonly isApi: boolean;
}

function trimRegexAnchors(raw: string): string {
  let start = 0;
  while (start < raw.length && raw[start] === '^') start += 1;
  let end = raw.length;
  while (end > start && raw[end - 1] === '$') end -= 1;
  return raw.slice(start, end);
}

function replaceDjangoAngleParams(raw: string): string {
  let out = '';
  let cursor = 0;
  while (cursor < raw.length) {
    const open = raw.indexOf('<', cursor);
    const close = open >= 0 ? raw.indexOf('>', open + 1) : -1;
    if (open === -1 || close === -1) {
      out += raw.slice(cursor);
      break;
    }
    out += raw.slice(cursor, open);
    const inner = raw.slice(open + 1, close).trim();
    const parts = inner.split(':');
    const conv = parts.length > 1 ? pickAt(parts, 0) : '';
    const name = parts.length > 1 ? pickAt(parts, 1) : pickAt(parts, 0);
    if (/^[A-Za-z_]\w*$/.test(name)) {
      out += conv === 'path' ? `{${name}:path}` : `{${name}}`;
    } else {
      out += raw.slice(open, close + 1);
    }
    cursor = close + 1;
  }
  return out;
}

function normalizeDjangoSubpath(raw: string): string {
  const withoutAnchors = trimRegexAnchors(raw.trim());
  const withoutNamedGroup = withoutAnchors.replace(/\(\?P<([a-zA-Z_]\w*)>[^)]+\)/g, '{$1}');
  return replaceDjangoAngleParams(withoutNamedGroup);
}

function readUtf8Safe(filePath: string): string {
  try {
    return fs.readFileSync(filePath, UTF8);
  } catch (err: unknown) {
    reportDebugCatchError(`certifyFrameworkParity.readUtf8Safe(${filePath})`, err);
    return '';
  }
}

function listDirEntriesSafe(dirPath: string): fs.Dirent[] {
  try {
    return fs.existsSync(dirPath) ? fs.readdirSync(dirPath, { withFileTypes: true }) : [];
  } catch (err: unknown) {
    reportDebugCatchError(`certifyFrameworkParity.listDirEntriesSafe(${dirPath})`, err);
    return [];
  }
}

function collectDjangoPythonFiles(scopeDir: string): string[] {
  const out: string[] = [];
  const skip = new Set([
    ...CANONICAL_IGNORED_DIRS,
    '.agents',
    'scripts',
    'docs',
    'tests',
    'test',
    'scenarios',
    'migrations',
  ]);
  const walk = (dir: string): void => {
    for (const entry of listDirEntriesSafe(dir)) {
      if (skip.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile() && entry.name.endsWith('.py')) out.push(full);
    }
  };
  walk(scopeDir);
  return out;
}

function indexDjangoViewSymbols(pyFiles: readonly string[]): Map<string, DjangoSymbolSpec> {
  const specs = new Map<string, DjangoSymbolSpec>();
  for (const pyFile of pyFiles) {
    const code = readUtf8Safe(pyFile);
    if (!code) continue;
    const fbvRe = /@api_view\(\s*\[([^\]]*)\]\s*\)[\s\S]{0,120}?\bdef\s+([A-Za-z_]\w*)\s*\(/g;
    let m: RegExpExecArray | null;
    while ((m = fbvRe.exec(code)) !== null) {
      const verbs = extractQuotedTokens(pickAt(m, 1))
        .map((v) => v.toUpperCase())
        .filter((v) => HTTP_VERBS_SET.has(v));
      specs.set(pickAt(m, 2), {
        directVerbs: verbs.length > 0 ? verbs : ['GET'],
        viewsetActions: [],
        isApi: true,
      });
    }
    indexDjangoClassViewsInCode(code, specs);
  }
  return specs;
}

function extractClassBodySlice(code: string, classStartIdx: number, nextClassIdx: number): string {
  return code.slice(classStartIdx, nextClassIdx >= 0 ? nextClassIdx : code.length);
}

const VIEWSET_MIXIN_RULES: ReadonlyArray<readonly [string, RegExp, string, string]> = [
  ['ListModelMixin', /\bdef\s+list\s*\(/, 'GET', ''],
  ['CreateModelMixin', /\bdef\s+create\s*\(/, 'POST', ''],
  ['RetrieveModelMixin', /\bdef\s+retrieve\s*\(/, 'GET', '/{id}'],
  ['UpdateModelMixin', /\bdef\s+(?:partial_)?update\s*\(/, 'PUT|PATCH', '/{id}'],
  ['DestroyModelMixin', /\bdef\s+destroy\s*\(/, 'DELETE', '/{id}'],
];

function resolveBaseViewSetActions(
  basesStr: string,
  body: string
): Array<readonly [string, string]> {
  if (basesStr.includes('ReadOnlyModelViewSet')) {
    return [['GET', ''], ['GET', '/{id}']];
  }
  if (basesStr.includes('ModelViewSet')) {
    return [
      ['GET', ''],
      ['POST', ''],
      ['GET', '/{id}'],
      ['PUT|PATCH', '/{id}'],
      ['DELETE', '/{id}'],
    ];
  }
  return VIEWSET_MIXIN_RULES
    .filter(([mixin, fnRe]) => basesStr.includes(mixin) || fnRe.test(body))
    .map(([, , verb, suffix]) => [verb, suffix] as const);
}

function parseSingleDrfAction(args: string, fnName: string): Array<readonly [string, string]> {
  const detail = /\bdetail\s*=\s*True\b/.test(args);
  const mMatch = /\bmethods\s*=\s*\[([^\]]*)\]/.exec(args);
  const urlM = /\burl_path\s*=\s*['"]([^'"]+)['"]/.exec(args);
  const slug = trimSlashes(urlM?.[1] ?? fnName.replace(/_/g, '-'));
  const parsedVerbs = mMatch?.[1]
    ? extractQuotedTokens(mMatch[1])
        .map((v) => v.toUpperCase())
        .filter((v) => HTTP_VERBS_SET.has(v))
    : [];
  const verbs = parsedVerbs.length > 0 ? parsedVerbs : ['GET'];
  const baseSub = detail ? '/{id}' : '';
  const sub = slug ? `${baseSub}/${slug}` : baseSub;
  return verbs.map((v) => [v, sub] as const);
}

function parseCustomDrfActions(body: string): Array<readonly [string, string]> {
  const actions: Array<readonly [string, string]> = [];
  const headRe = /@action\s*\(/g;
  let am: RegExpExecArray | null;
  while ((am = headRe.exec(body)) !== null) {
    const openP = am.index + am[0].length - 1;
    const closeP = findMatchingDelimiter(body, openP, '(', ')');
    const args = body.slice(openP + 1, Math.max(openP + 1, closeP - 1));
    const defM = /\bdef\s+([A-Za-z_]\w*)\s*\(/.exec(body.slice(closeP, closeP + 200));
    if (defM?.[1]) {
      actions.push(...parseSingleDrfAction(args, defM[1]));
    }
  }
  return actions;
}

function parseViewSetActions(basesStr: string, body: string): Array<readonly [string, string]> {
  return [...resolveBaseViewSetActions(basesStr, body), ...parseCustomDrfActions(body)];
}

const CLASS_HTTP_METHOD_PATTERNS: ReadonlyArray<readonly [string, RegExp]> = [
  ['GET', /\bdef\s+get\s*\(/],
  ['POST', /\bdef\s+post\s*\(/],
  ['PUT', /\bdef\s+put\s*\(/],
  ['PATCH', /\bdef\s+patch\s*\(/],
  ['DELETE', /\bdef\s+delete\s*\(/],
];

function collectClassDirectVerbs(bases: string, body: string): string[] {
  const baseTokens = bases.split(',').map((b) => pickAt(b.trim().split('.'), -1) || b.trim());
  const direct = baseTokens.flatMap((bt) => DRF_GENERIC_VERBS[bt] ?? []);
  for (const [verb, fnRe] of CLASS_HTTP_METHOD_PATTERNS) {
    if (fnRe.test(body)) {
      direct.push(verb);
    }
  }
  return Array.from(new Set(direct));
}

function indexDjangoClassViewsInCode(code: string, specs: Map<string, DjangoSymbolSpec>): void {
  const clsRe = /^class\s+([A-Z]\w*)\s*\(([^)\n]+)\)\s*:/gm;
  const matches = Array.from(code.matchAll(clsRe));
  for (let i = 0; i < matches.length; i += 1) {
    const cur = matches[i];
    if (!cur) continue;
    const clsName = pickAt(cur, 1);
    const bases = pickAt(cur, 2);
    const body = extractClassBodySlice(code, cur.index ?? 0, matches[i + 1]?.index ?? -1);
    if (bases.includes('ViewSet') || bases.includes('ModelMixin')) {
      specs.set(clsName, {
        directVerbs: [],
        viewsetActions: parseViewSetActions(bases, body),
        isApi: true,
      });
      continue;
    }
    const direct = collectClassDirectVerbs(bases, body);
    if (bases.includes('APIView') || direct.length > 0) {
      specs.set(clsName, {
        directVerbs: direct.length > 0 ? direct : ['GET'],
        viewsetActions: [],
        isApi: true,
      });
    }
  }
}

interface DjangoIncludeEdge {
  readonly parentRelMod: string;
  readonly targetMod: string;
  readonly subPref: string;
}

function resolveDjangoModulePrefixes(
  scopeDir: string,
  urlFiles: readonly string[]
): Map<string, string> {
  const edges: DjangoIncludeEdge[] = [];
  for (const uf of urlFiles) {
    const parentRelMod = path.relative(scopeDir, uf).replace(/\\/g, '/').replace(/\.py$/, '');
    const code = readUtf8Safe(uf);
    const incRe = /\b(?:re_)?path\(\s*r?['"]([^'"]*)['"]\s*,\s*include\(\s*['"]([^'"]+)['"]/g;
    let m: RegExpExecArray | null;
    while ((m = incRe.exec(code)) !== null) {
      edges.push({
        parentRelMod,
        targetMod: pickAt(m, 2).replace(/\./g, '/'),
        subPref: joinUrlPaths('', normalizeDjangoSubpath(pickAt(m, 1))),
      });
    }
  }
  const relMods = urlFiles.map((uf) =>
    path.relative(scopeDir, uf).replace(/\\/g, '/').replace(/\.py$/, '')
  );
  const resolved = new Map<string, string>();
  for (const mod of relMods) {
    if (!edges.some((e) => mod.endsWith(e.targetMod))) {
      resolved.set(mod, '');
    }
  }
  for (let pass = 0; pass < 4; pass += 1) {
    for (const edge of edges) {
      const parentPref = resolved.get(edge.parentRelMod) ?? '';
      const targetFull = relMods.find((m) => m.endsWith(edge.targetMod)) ?? edge.targetMod;
      resolved.set(targetFull, joinUrlPaths(parentPref, edge.subPref));
    }
  }
  return resolved;
}

export function extractDjangoRoutesFromProject(projectPath: string): CertifyBackendRoute[] {
  const scopeDir = fs.existsSync(path.join(projectPath, 'backend'))
    ? path.join(projectPath, 'backend')
    : projectPath;
  const pyFiles = collectDjangoPythonFiles(scopeDir);
  const urlFiles = pyFiles.filter((f) => f.endsWith('urls.py'));
  if (urlFiles.length === 0) return [];

  const specs = indexDjangoViewSymbols(pyFiles);
  const modulePrefixes = resolveDjangoModulePrefixes(scopeDir, urlFiles);
  const routes: CertifyBackendRoute[] = [];
  for (const uf of urlFiles) {
    const relFromScope = path.relative(scopeDir, uf).replace(/\\/g, '/').replace(/\.py$/, '');
    const outerPref = modulePrefixes.get(relFromScope) ?? '';
    const relFile = path.relative(projectPath, uf);
    const code = readUtf8Safe(uf);
    routes.push(...extractDjangoUrlFileRoutes(code, relFile, outerPref, specs));
  }
  return routes;
}

function collectDjangoRouterMounts(code: string, outerPref: string): Map<string, string> {
  const mounts = new Map<string, string>();
  const routerIncRe = /\b(?:re_)?path\(\s*r?['"]([^'"]*)['"]\s*,\s*include\(\s*(\w+)\.urls/g;
  let m: RegExpExecArray | null;
  while ((m = routerIncRe.exec(code)) !== null) {
    mounts.set(pickAt(m, 2), joinUrlPaths(outerPref, normalizeDjangoSubpath(pickAt(m, 1))));
  }
  return mounts;
}

function extractDjangoRouterRegistrations(
  code: string,
  relFile: string,
  ctx: { readonly outerPref: string; readonly mounts: ReadonlyMap<string, string> },
  specs: ReadonlyMap<string, DjangoSymbolSpec>
): CertifyBackendRoute[] {
  const routes: CertifyBackendRoute[] = [];
  const regRe = /\b(\w+)\.register\(\s*r?['"]([^'"]+)['"]\s*,\s*([\w.]+)/g;
  let m: RegExpExecArray | null;
  while ((m = regRe.exec(code)) !== null) {
    const routerVar = pickAt(m, 1);
    const symTokens = pickAt(m, 3).split('.');
    const spec = specs.get(pickAt(symTokens, symTokens.length - 1));
    if (!spec) continue;
    const mountPref = ctx.mounts.get(routerVar) ?? ctx.outerPref;
    const baseP = joinUrlPaths(mountPref, normalizeDjangoSubpath(pickAt(m, 2)));
    const ignored = hasParityIgnoreNearIndex(code, m.index);
    for (const [verb, sub] of spec.viewsetActions) {
      routes.push({ verb, path: joinUrlPaths(baseP, sub), relFile, ignoredInParity: ignored });
    }
  }
  return routes;
}

function resolveDjangoViewSymName(rawTarget: string): string {
  const targetExpr = rawTarget.endsWith('.as_view')
    ? rawTarget.slice(0, -'.as_view'.length)
    : rawTarget;
  const parts = targetExpr.split('.');
  return pickAt(parts, parts.length - 1);
}

function parseAsViewActionMapVerbs(code: string, afterTargetIdx: number): string[] {
  if (code[afterTargetIdx] !== '(') return [];
  const closeP = findMatchingDelimiter(code, afterTargetIdx, '(', ')');
  const callArgs = code.slice(afterTargetIdx + 1, Math.max(afterTargetIdx + 1, closeP - 1));
  if (!callArgs.includes('{')) return [];
  const verbs = Array.from(
    callArgs.matchAll(/['"](get|post|put|patch|delete)['"]\s*:/gi),
    (m) => pickAt(m, 1).toUpperCase()
  );
  return Array.from(new Set(verbs));
}

function selectDjangoDirectVerbs(
  mappedVerbs: readonly string[],
  spec: DjangoSymbolSpec | undefined
): readonly string[] {
  if (mappedVerbs.length > 0) return mappedVerbs;
  if (spec?.directVerbs.length) return spec.directVerbs;
  return ['GET'];
}

function extractDjangoDirectPathRoutes(
  code: string,
  relFile: string,
  outerPref: string,
  specs: ReadonlyMap<string, DjangoSymbolSpec>
): CertifyBackendRoute[] {
  const routes: CertifyBackendRoute[] = [];
  const pathRe = /\b(?:re_)?path\(\s*r?['"]([^'"]*)['"]\s*,\s*(?!include\b)([A-Za-z_][\w.]*)/g;
  let m: RegExpExecArray | null;
  while ((m = pathRe.exec(code)) !== null) {
    const rawTarget = pickAt(m, 2);
    if (rawTarget.includes('admin.site')) continue;
    const mappedVerbs = rawTarget.endsWith('.as_view')
      ? parseAsViewActionMapVerbs(code, m.index + m[0].length)
      : [];
    const spec = specs.get(resolveDjangoViewSymName(rawTarget));
    const fullP = joinUrlPaths(outerPref, normalizeDjangoSubpath(pickAt(m, 1)));
    const isApi = Boolean(spec?.isApi) || mappedVerbs.length > 0;
    if (!isApi && !API_PREFIXES.some((p) => fullP.startsWith(p))) continue;
    const ignored = hasParityIgnoreNearIndex(code, m.index);
    for (const verb of selectDjangoDirectVerbs(mappedVerbs, spec)) {
      routes.push({ verb, path: fullP, relFile, ignoredInParity: ignored });
    }
  }
  return routes;
}

function extractDjangoUrlFileRoutes(
  code: string,
  relFile: string,
  outerPref: string,
  specs: ReadonlyMap<string, DjangoSymbolSpec>
): CertifyBackendRoute[] {
  const mounts = collectDjangoRouterMounts(code, outerPref);
  return [
    ...extractDjangoRouterRegistrations(code, relFile, { outerPref, mounts }, specs),
    ...extractDjangoDirectPathRoutes(code, relFile, outerPref, specs),
  ];
}

const DJANGO_MODEL_IMPORT_RE =
  /\bfrom\s+django\.(?:db|contrib\.(?:auth\.models|gis\.db))\b|\bimport\s+django\.db\b/;
const DJANGO_MODEL_CLASS_RE =
  /^class\s+([A-Z]\w*)\s*\([^)\n]*\b(?:models\.Model|Model|AbstractUser|AbstractBaseUser)\b[^)\n]*\)\s*:/gm;

function resolveDjangoAppLabel(appDir: string): string {
  const appsPy = readUtf8Safe(path.join(appDir, 'apps.py'));
  if (appsPy) {
    const labelM = /\blabel\s*=\s*['"]([A-Za-z_]\w*)['"]/.exec(appsPy);
    if (labelM?.[1]) return labelM[1];
    const nameM = /\bname\s*=\s*['"]([\w.]+)['"]/.exec(appsPy);
    if (nameM?.[1]) {
      const parts = nameM[1].split('.');
      const last = pickAt(parts, parts.length - 1);
      if (last) return last;
    }
  }
  return path.basename(appDir);
}

function extractConcreteDjangoModels(code: string, defaultAppLabel: string): string[] {
  if (!DJANGO_MODEL_IMPORT_RE.test(code)) return [];
  const matches = Array.from(code.matchAll(DJANGO_MODEL_CLASS_RE));
  const tables: string[] = [];
  for (let i = 0; i < matches.length; i += 1) {
    const cur = matches[i];
    if (!cur) continue;
    const clsName = pickAt(cur, 1);
    const nextIdx = matches[i + 1]?.index ?? -1;
    const body = extractClassBodySlice(code, cur.index ?? 0, nextIdx);
    if (/\b(?:abstract|proxy)\s*=\s*True\b/.test(body) || /\bmanaged\s*=\s*False\b/.test(body)) {
      continue;
    }
    const dbTblM = /\bdb_table\s*=\s*['"]([^'"]+)['"]/.exec(body);
    const metaLabelM = /\bapp_label\s*=\s*['"]([A-Za-z_]\w*)['"]/.exec(body);
    const effLabel = metaLabelM?.[1] ?? defaultAppLabel;
    tables.push(dbTblM?.[1] ?? `${effLabel}_${clsName.toLowerCase()}`);
  }
  return tables;
}

function iterMigrationOpBodies(code: string, opRe: RegExp): string[] {
  const bodies: string[] = [];
  let m: RegExpExecArray | null;
  while ((m = opRe.exec(code)) !== null) {
    const openP = m.index + m[0].length - 1;
    const closeP = findMatchingDelimiter(code, openP, '(', ')');
    bodies.push(code.slice(openP + 1, Math.max(openP + 1, closeP - 1)));
  }
  return bodies;
}

function applyMigrationCreateAndDelete(
  code: string,
  appLabel: string,
  modelMap: Map<string, string>
): void {
  for (const body of iterMigrationOpBodies(code, /\bCreateModel\s*\(/g)) {
    const nameM = /\bname\s*=\s*['"]([A-Za-z_]\w*)['"]/.exec(body);
    if (!nameM?.[1]) continue;
    if (
      /['"]managed['"]\s*:\s*False/.test(body) ||
      /['"](?:proxy|abstract)['"]\s*:\s*True/.test(body)
    ) {
      continue;
    }
    const modelLower = nameM[1].toLowerCase();
    const customTbl = /['"]db_table['"]\s*:\s*['"]([^'"]+)['"]/.exec(body);
    modelMap.set(modelLower, customTbl?.[1] ?? `${appLabel}_${modelLower}`);
  }
  for (const body of iterMigrationOpBodies(code, /\bDeleteModel\s*\(/g)) {
    const tokens = extractQuotedTokens(body);
    if (tokens[0]) modelMap.delete(tokens[0].toLowerCase());
  }
}

function applyMigrationRenameAndAlter(
  code: string,
  appLabel: string,
  modelMap: Map<string, string>
): void {
  for (const body of iterMigrationOpBodies(code, /\bRenameModel\s*\(/g)) {
    const tokens = extractQuotedTokens(body);
    if (!tokens[0] || !tokens[1]) continue;
    const oldLower = tokens[0].toLowerCase();
    const newLower = tokens[1].toLowerCase();
    const prev = modelMap.get(oldLower);
    modelMap.delete(oldLower);
    const keepCustom = prev !== undefined && prev !== `${appLabel}_${oldLower}`;
    modelMap.set(newLower, keepCustom ? prev : `${appLabel}_${newLower}`);
  }
  for (const body of iterMigrationOpBodies(code, /\bAlterModelTable\s*\(/g)) {
    const allQuoted = Array.from(body.matchAll(/['"]([^'"]*)['"]/g), (m) => pickAt(m, 1));
    const modelName = allQuoted[0];
    if (!modelName) continue;
    const modelLower = modelName.toLowerCase();
    const explicitNone = /\btable\s*=\s*None\b/.test(body) || (allQuoted.length === 1 && /\bNone\b/.test(body));
    const nextTable = explicitNone ? '' : (allQuoted[1] ?? '');
    modelMap.set(modelLower, nextTable || `${appLabel}_${modelLower}`);
  }
}

function applyMigrationRunSql(code: string, sqlTables: Set<string>): void {
  if (!code.includes('RunSQL')) return;
  for (const cm of code.matchAll(/\bCREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+["'`]?([a-z_]\w*)/gi)) {
    sqlTables.add(pickAt(cm, 1));
  }
  for (const cm of code.matchAll(/\bCREATE\s+TABLE\s+(?!IF\b)["'`]?([a-z_]\w*)/gi)) {
    sqlTables.add(pickAt(cm, 1));
  }
  for (const dm of code.matchAll(/\bDROP\s+TABLE\s+IF\s+EXISTS\s+["'`]?([a-z_]\w*)/gi)) {
    sqlTables.delete(pickAt(dm, 1));
  }
  for (const dm of code.matchAll(/\bDROP\s+TABLE\s+(?!IF\b)["'`]?([a-z_]\w*)/gi)) {
    sqlTables.delete(pickAt(dm, 1));
  }
  for (const rm of code.matchAll(
    /\bALTER\s+TABLE\s+["'`]?([a-z_]\w*)["'`]?\s+RENAME\s+TO\s+["'`]?([a-z_]\w*)/gi
  )) {
    sqlTables.delete(pickAt(rm, 1));
    sqlTables.add(pickAt(rm, 2));
  }
}

function collectDjangoAppMigratedTables(migDir: string, appLabel: string): Set<string> {
  const modelMap = new Map<string, string>();
  const sqlTables = new Set<string>();
  const files = listDirEntriesSafe(migDir)
    .filter((e) => e.isFile() && e.name.endsWith('.py') && e.name !== '__init__.py')
    .map((e) => e.name)
    .sort((a, b) => a.localeCompare(b));
  for (const fname of files) {
    const code = readUtf8Safe(path.join(migDir, fname));
    if (!code) continue;
    applyMigrationCreateAndDelete(code, appLabel, modelMap);
    applyMigrationRenameAndAlter(code, appLabel, modelMap);
    applyMigrationRunSql(code, sqlTables);
  }
  return new Set([...modelMap.values(), ...sqlTables]);
}

export function evaluateDjangoOrmParity(projectPath: string): {
  readonly detected: boolean;
  readonly blockers: string[];
} {
  const pyFiles = collectDjangoPythonFiles(projectPath);
  const modelFiles = pyFiles.filter(
    (f) => path.basename(f) === 'models.py' || path.basename(path.dirname(f)) === 'models'
  );
  if (modelFiles.length === 0) return { detected: false, blockers: [] };

  const blockers: string[] = [];
  let totalModels = 0;
  for (const mf of modelFiles) {
    const appDir =
      path.basename(path.dirname(mf)) === 'models'
        ? path.dirname(path.dirname(mf))
        : path.dirname(mf);
    const appLabel = resolveDjangoAppLabel(appDir);
    const ormTables = extractConcreteDjangoModels(readUtf8Safe(mf), appLabel);
    if (ormTables.length === 0) continue;
    totalModels += ormTables.length;
    const migrated = collectDjangoAppMigratedTables(path.join(appDir, 'migrations'), appLabel);
    for (const tbl of ormTables) {
      if (!migrated.has(tbl)) {
        blockers.push(
          `Modelo ORM Django sin migración ('${tbl}' en ${path.relative(projectPath, mf)}). Ejecuta 'python manage.py makemigrations'.`
        );
      }
    }
  }
  return { detected: totalModels > 0, blockers };
}

// ============================================================================
// 🌐 Gate 5D & Gate 7B: Polyglot Routes (.NET, Java, Go, Rust, Flutter) & ORM
// ============================================================================

function parseDotnetControllerPrefix(cleaned: string): string {
  const clsM = /\bclass\s+([A-Za-z_]\w*)Controller\b/.exec(cleaned);
  const ctrlSlug = clsM?.[1] ? clsM[1].toLowerCase() : '';
  const routeM = /\[Route\(\s*"([^"]+)"\s*\)\]/.exec(cleaned);
  if (!routeM?.[1]) return ctrlSlug ? `/api/${ctrlSlug}` : '';
  return routeM[1].replace(/\[controller\]/gi, ctrlSlug);
}

function findNextCsharpMethodName(cleaned: string, fromIdx: number): string {
  const snippet = cleaned.slice(fromIdx, Math.min(cleaned.length, fromIdx + 300));
  const parenIdx = snippet.indexOf('(');
  if (parenIdx <= 0) return '';
  const beforeParen = snippet.slice(0, parenIdx).trim();
  const tokens = beforeParen.split(/\s+/);
  const last = tokens[tokens.length - 1] ?? '';
  return /^[A-Za-z_]\w*$/.test(last) ? last.toLowerCase() : '';
}

function readOptionalParenQuotedPath(text: string, fromIdx: number): string {
  if (text[fromIdx] !== '(') return '';
  const close = text.indexOf(')', fromIdx + 1);
  if (close < 0) return '';
  const qM = /"([^"]*)"/.exec(text.slice(fromIdx + 1, close));
  return qM?.[1] ?? '';
}

function resolveDotnetActionBasePath(ctrlPref: string, rawSub: string): string {
  if (rawSub.startsWith('~/')) return joinUrlPaths('', rawSub.slice(1));
  if (rawSub.startsWith('/')) return rawSub;
  return joinUrlPaths(ctrlPref, rawSub);
}

export function extractDotnetRoutes(rawCode: string, relFile: string): CertifyBackendRoute[] {
  const cleaned = stripJsCommentsPreserveLines(rawCode);
  const routes: CertifyBackendRoute[] = [];
  const ctrlPref = parseDotnetControllerPrefix(cleaned);
  const attrRe = /\[Http(Get|Post|Put|Patch|Delete)\b/g;
  let m: RegExpExecArray | null;
  while ((m = attrRe.exec(cleaned)) !== null) {
    const verb = pickAt(m, 1).toUpperCase();
    const afterAttr = m.index + m[0].length;
    const rawSub = readOptionalParenQuotedPath(cleaned, afterAttr);
    const closeBr = cleaned.indexOf(']', afterAttr);
    const baseJoined = resolveDotnetActionBasePath(ctrlPref, rawSub);
    const resolved = baseJoined.replace(
      /\[action\]/gi,
      findNextCsharpMethodName(cleaned, closeBr >= 0 ? closeBr + 1 : afterAttr)
    );
    routes.push({ verb, path: resolved, relFile, ignoredInParity: hasParityIgnoreNearIndex(rawCode, m.index) });
  }
  const minRe = /\.Map(Get|Post|Put|Patch|Delete)\(\s*"([^"]+)"/g;
  while ((m = minRe.exec(cleaned)) !== null) {
    routes.push({
      verb: pickAt(m, 1).toUpperCase(),
      path: joinUrlPaths('', pickAt(m, 2)),
      relFile,
      ignoredInParity: hasParityIgnoreNearIndex(rawCode, m.index),
    });
  }
  return routes;
}

function readOptionalParenInner(text: string, fromIdx: number): string {
  let idx = fromIdx;
  while (idx < text.length && /\s/.test(text[idx] ?? '')) idx += 1;
  if (text[idx] !== '(') return '';
  const closeEnd = findMatchingDelimiter(text, idx, '(', ')');
  return text.slice(idx + 1, Math.max(idx + 1, closeEnd - 1));
}

function readLeadingSpringQuoted(raw: string): string {
  let cursor = raw.trimStart();
  if (cursor.startsWith('{')) cursor = cursor.slice(1).trimStart();
  if (!cursor.startsWith('"')) return '';
  const endQuote = cursor.indexOf('"', 1);
  return endQuote > 0 ? cursor.slice(1, endQuote) : '';
}

function extractSpringPathFromParen(parenInner: string): string {
  const named = /\b(?:value|path)\s*=/.exec(parenInner);
  if (named) {
    return readLeadingSpringQuoted(parenInner.slice(named.index + named[0].length));
  }
  return readLeadingSpringQuoted(parenInner);
}

function extractSpringClassPrefix(cleaned: string): string {
  const clsM = /\bclass\s+[A-Z]\w*/.exec(cleaned);
  const header = clsM ? cleaned.slice(0, clsM.index) : cleaned;
  const reqIdx = header.indexOf('@RequestMapping');
  if (reqIdx < 0) return '';
  return extractSpringPathFromParen(readOptionalParenInner(header, reqIdx + '@RequestMapping'.length));
}

function extractSpringRequestMappingMethodRoutes(
  rawCode: string,
  cleaned: string,
  clsPref: string,
  relFile: string
): CertifyBackendRoute[] {
  const clsM = /\bclass\s+[A-Z]\w*/.exec(cleaned);
  const bodyStart = clsM ? clsM.index : 0;
  const body = cleaned.slice(bodyStart);
  const routes: CertifyBackendRoute[] = [];
  const reqRe = /@RequestMapping\b/g;
  let m: RegExpExecArray | null;
  while ((m = reqRe.exec(body)) !== null) {
    const inner = readOptionalParenInner(body, m.index + m[0].length);
    const verbs = Array.from(
      inner.matchAll(/RequestMethod\.(GET|POST|PUT|PATCH|DELETE)\b/g),
      (vm) => pickAt(vm, 1)
    );
    if (verbs.length === 0) continue;
    const subPath = extractSpringPathFromParen(inner);
    const ignored = hasParityIgnoreNearIndex(rawCode, bodyStart + m.index);
    for (const verb of Array.from(new Set(verbs))) {
      routes.push({ verb, path: joinUrlPaths(clsPref, subPath), relFile, ignoredInParity: ignored });
    }
  }
  return routes;
}

export function extractJavaSpringRoutes(rawCode: string, relFile: string): CertifyBackendRoute[] {
  const cleaned = stripJsCommentsPreserveLines(rawCode);
  const clsPref = extractSpringClassPrefix(cleaned);
  const routes: CertifyBackendRoute[] = [];
  const mapRe = /@(Get|Post|Put|Patch|Delete)Mapping\b/g;
  let m: RegExpExecArray | null;
  while ((m = mapRe.exec(cleaned)) !== null) {
    const inner = readOptionalParenInner(cleaned, m.index + m[0].length);
    const subPath = extractSpringPathFromParen(inner);
    routes.push({
      verb: pickAt(m, 1).toUpperCase(),
      path: joinUrlPaths(clsPref, subPath),
      relFile,
      ignoredInParity: hasParityIgnoreNearIndex(rawCode, m.index),
    });
  }
  routes.push(...extractSpringRequestMappingMethodRoutes(rawCode, cleaned, clsPref, relFile));
  routes.push(
    ...extractAdditionalJvmRoutes(rawCode, cleaned, relFile, {
      joinUrlPaths,
      hasIgnoreNear: hasParityIgnoreNearIndex,
    })
  );
  return routes;
}

export function extractGoRoutes(rawCode: string, relFile: string): CertifyBackendRoute[] {
  const cleaned = stripJsCommentsPreserveLines(rawCode);
  const routes: CertifyBackendRoute[] = [];
  const stdRe = /\.HandleFunc\(\s*"(GET|POST|PUT|PATCH|DELETE) ([^"]+)"/g;
  let m: RegExpExecArray | null;
  while ((m = stdRe.exec(cleaned)) !== null) {
    routes.push({
      verb: pickAt(m, 1).toUpperCase(),
      path: joinUrlPaths('', pickAt(m, 2)),
      relFile,
      ignoredInParity: hasParityIgnoreNearIndex(rawCode, m.index),
    });
  }
  const fwRe = /\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete)\(\s*"([^"]+)"/g;
  while ((m = fwRe.exec(cleaned)) !== null) {
    routes.push({
      verb: pickAt(m, 1).toUpperCase(),
      path: joinUrlPaths('', pickAt(m, 2)),
      relFile,
      ignoredInParity: hasParityIgnoreNearIndex(rawCode, m.index),
    });
  }
  return routes;
}

function collectRustNestSpans(cleaned: string): GroupSpan[] {
  const spans: GroupSpan[] = [];
  const nestRe = /(?:\.nest|web::scope)\s*\(\s*"([^"]+)"/g;
  let m: RegExpExecArray | null;
  while ((m = nestRe.exec(cleaned)) !== null) {
    const openP = cleaned.indexOf('(', m.index);
    const closeEnd = findMatchingDelimiter(cleaned, openP, '(', ')');
    spans.push({ start: openP, end: closeEnd, prefix: pickAt(m, 1) });
  }
  spans.sort((a, b) => a.start - b.start || b.end - a.end);
  return spans;
}

export function extractRustRoutes(rawCode: string, relFile: string): CertifyBackendRoute[] {
  const cleaned = stripJsCommentsPreserveLines(rawCode);
  const nestSpans = collectRustNestSpans(cleaned);
  const routes: CertifyBackendRoute[] = [];
  const actixRe = /#\[(get|post|put|patch|delete)\(\s*"([^"]+)"\s*\)\]/gi;
  let m: RegExpExecArray | null;
  while ((m = actixRe.exec(cleaned)) !== null) {
    const pref = activeGroupPrefix(m.index, nestSpans);
    routes.push({
      verb: pickAt(m, 1).toUpperCase(),
      path: joinUrlPaths(pref, pickAt(m, 2)),
      relFile,
      ignoredInParity: hasParityIgnoreNearIndex(rawCode, m.index),
    });
  }
  const axumRe = /\.route\(\s*"([^"]+)"\s*,\s*([^;\n]{1,120})/g;
  while ((m = axumRe.exec(cleaned)) !== null) {
    const pref = activeGroupPrefix(m.index, nestSpans);
    const routePath = joinUrlPaths(pref, pickAt(m, 1));
    const expr = pickAt(m, 2);
    const verbs = Array.from(expr.matchAll(/\b(get|post|put|patch|delete)\s*\(/gi), (vm) =>
      pickAt(vm, 1).toUpperCase()
    );
    for (const verb of Array.from(new Set(verbs))) {
      routes.push({ verb, path: routePath, relFile, ignoredInParity: hasParityIgnoreNearIndex(rawCode, m.index) });
    }
  }
  return routes;
}

export function extractFlutterHttpCalls(
  rawCode: string,
  relFile: string
): Array<{ verb: string; url: string; relFile: string }> {
  const cleaned = stripJsCommentsPreserveLines(rawCode);
  const calls: Array<{ verb: string; url: string; relFile: string }> = [];
  const dioHeadRe = /\b(?:dio|client|api|_dio|_client)\.(get|post|put|patch|delete)\b/gi;
  let m: RegExpExecArray | null;
  while ((m = dioHeadRe.exec(cleaned)) !== null) {
    const tail = cleaned.slice(m.index + m[0].length, m.index + m[0].length + 140);
    const openP = tail.indexOf('(');
    if (openP < 0) continue;
    const urlM = /['"]([^'"\n]+)['"]/.exec(tail.slice(openP + 1));
    const rawUrl = urlM?.[1]?.trim() ?? '';
    if (rawUrl.startsWith('/api') || rawUrl.startsWith('api/') || rawUrl.startsWith('/health')) {
      calls.push({
        verb: pickAt(m, 1).toUpperCase(),
        url: rawUrl.startsWith('/') ? rawUrl : `/${rawUrl}`,
        relFile,
      });
    }
  }
  return calls;
}

export { evaluatePolyglotOrmParity } from './certifyPolyglotOrmParity.js';
