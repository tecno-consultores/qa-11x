// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

/**
 * Full-stack modern JS/TS route extractors for:
 * - Astro (`src/pages/api/**` exporting GET/POST/PUT/PATCH/DELETE/ALL)
 * - Remix & React Router v7 (`app/routes/**` resource routes exporting loader/action)
 * - TanStack Start (`src/routes/**` createAPIFileRoute / createFileRoute server.handlers)
 */

import { pickAt } from '../utils/diagnosticFormatter.js';
import type { CertifyBackendRoute } from './certifyFrameworkParity.js';

const JS_SERVER_EXT_RE = /\.[cm]?[jt]sx?$/i;
const ASTRO_API_DIR_RE = /(?:^|\/)src\/pages\/api\/.+\.[cm]?[jt]s$/i;
const REMIX_ROUTE_FILE_RE = /(?:^|\/)app\/routes\/.+\.[cm]?[jt]sx?$/i;
const TANSTACK_ROUTE_FILE_RE = /(?:^|\/)src\/routes\/.+\.[cm]?[jt]sx?$/i;
const TEST_SUFFIX_RE = /\.(?:unit|spec|test|e2e)\.[cm]?[jt]sx?$/i;

const ASTRO_EXPORT_VERB_RE =
  /\bexport\s+(?:async\s+function|function|const|let)\s+(GET|POST|PUT|PATCH|DELETE|ALL)\b/g;
const REMIX_LOADER_RE = /\bexport\s+(?:async\s+function|function|const|let)\s+loader\b/;
const REMIX_ACTION_RE = /\bexport\s+(?:async\s+function|function|const|let)\s+action\b/;
const REMIX_DEFAULT_EXPORT_RE = /\bexport\s+default\b/;

const TANSTACK_API_ROUTE_RE = /\bcreateAPIFileRoute\s*\(\s*['"`]([^'"`\r\n]+)['"`]\s*\)\s*\(\s*\{/g;
const TANSTACK_FILE_ROUTE_RE = /\bcreateFileRoute\s*\(\s*['"`]([^'"`\r\n]+)['"`]\s*\)\s*\(\s*\{/g;
const OBJECT_HTTP_HANDLER_RE =
  /(?:^|[{,\s])(GET|POST|PUT|PATCH|DELETE)\s*[:(]/gm;
const API_PREFIXES = ['/api', '/health', '/metrics'] as const;

export interface ModernJsHelpers {
  readonly stripComments: (raw: string) => string;
  readonly hasIgnoreNear: (raw: string, idx: number) => boolean;
}

function normalizePosix(filePath: string): string {
  return filePath.replace(/\\/g, '/');
}

function stripJsExt(name: string): string {
  return name.replace(JS_SERVER_EXT_RE, '');
}

function trimBracketParam(seg: string): string {
  let start = 0;
  while (start < seg.length && (seg[start] === '[' || seg[start] === '.')) start += 1;
  let end = seg.length;
  while (end > start && seg[end - 1] === ']') end -= 1;
  return seg.slice(start, end);
}

function normalizeAstroSegment(seg: string): string {
  if (seg.startsWith('[...') && seg.endsWith(']')) {
    return `{${trimBracketParam(seg)}:path}`;
  }
  if (seg.startsWith('[') && seg.endsWith(']')) {
    return `{${trimBracketParam(seg)}}`;
  }
  return seg;
}

export function isAstroLayoutFile(filePath: string): boolean {
  const norm = normalizePosix(filePath);
  return norm.endsWith('.astro') && norm.includes('/layouts/');
}

export function isAstroApiRouteFile(filePath: string): boolean {
  const norm = normalizePosix(filePath);
  return !TEST_SUFFIX_RE.test(norm) && ASTRO_API_DIR_RE.test(norm);
}

export function resolveAstroApiUrlPath(relFile: string): string | null {
  const norm = normalizePosix(relFile);
  const marker = 'src/pages/api/';
  const idx = norm.indexOf(marker);
  if (idx < 0 || !ASTRO_API_DIR_RE.test(norm)) return null;
  const subParts = norm.slice(idx + marker.length).split('/').filter(Boolean);
  if (subParts.length === 0) return null;
  const lastStem = stripJsExt(subParts.pop() ?? '');
  if (lastStem && lastStem !== 'index') {
    subParts.push(lastStem);
  }
  const normalized = subParts.map(normalizeAstroSegment);
  return normalized.length > 0 ? `/api/${normalized.join('/')}` : '/api';
}

export function extractAstroApiRoutes(
  rawCode: string,
  relFile: string,
  helpers: ModernJsHelpers
): CertifyBackendRoute[] {
  const urlPath = resolveAstroApiUrlPath(relFile);
  if (!urlPath) return [];
  const cleaned = helpers.stripComments(rawCode);
  const routes: CertifyBackendRoute[] = [];
  const seen = new Set<string>();
  ASTRO_EXPORT_VERB_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = ASTRO_EXPORT_VERB_RE.exec(cleaned)) !== null) {
    const rawVerb = pickAt(m, 1);
    const verb = rawVerb === 'ALL' ? '*' : rawVerb;
    if (seen.has(verb)) continue;
    seen.add(verb);
    routes.push({
      verb,
      path: urlPath,
      relFile,
      ignoredInParity: helpers.hasIgnoreNear(rawCode, m.index),
    });
  }
  return routes;
}

function normalizeRemixDotToken(token: string): string | null {
  if (!token || token === '_index' || token === 'index' || token.startsWith('_')) return null;
  if (token.startsWith('$') && token.length === 1) return '{splat:path}';
  if (token.startsWith('$')) return `{${token.slice(1)}}`;
  return token;
}

function splitRemixRouteSegments(relSub: string): string[] {
  const withoutExt = stripJsExt(relSub);
  const out: string[] = [];
  for (const dirOrFile of withoutExt.split('/').filter(Boolean)) {
    for (const part of dirOrFile.split('.')) {
      const norm = normalizeRemixDotToken(part);
      if (norm !== null) out.push(norm);
    }
  }
  return out;
}

function isApiPrefixedPath(urlPath: string): boolean {
  return API_PREFIXES.some((p) => urlPath === p || urlPath.startsWith(`${p}/`));
}

export function resolveRemixResourceUrlPath(relFile: string): string | null {
  const norm = normalizePosix(relFile);
  const marker = 'app/routes/';
  const idx = norm.indexOf(marker);
  if (idx < 0 || !REMIX_ROUTE_FILE_RE.test(norm) || TEST_SUFFIX_RE.test(norm)) return null;
  const segs = splitRemixRouteSegments(norm.slice(idx + marker.length));
  const urlPath = segs.length > 0 ? `/${segs.join('/')}` : '/';
  return isApiPrefixedPath(urlPath) ? urlPath : null;
}

export function extractRemixResourceRoutes(
  rawCode: string,
  relFile: string,
  helpers: ModernJsHelpers
): CertifyBackendRoute[] {
  const urlPath = resolveRemixResourceUrlPath(relFile);
  if (!urlPath) return [];
  const cleaned = helpers.stripComments(rawCode);
  if (REMIX_DEFAULT_EXPORT_RE.test(cleaned)) return [];
  const routes: CertifyBackendRoute[] = [];
  const loaderM = REMIX_LOADER_RE.exec(cleaned);
  if (loaderM) {
    routes.push({
      verb: 'GET',
      path: urlPath,
      relFile,
      ignoredInParity: helpers.hasIgnoreNear(rawCode, loaderM.index),
    });
  }
  const actionM = REMIX_ACTION_RE.exec(cleaned);
  if (actionM) {
    routes.push({
      verb: 'POST|PUT|PATCH|DELETE',
      path: urlPath,
      relFile,
      ignoredInParity: helpers.hasIgnoreNear(rawCode, actionM.index),
    });
  }
  return routes;
}

function findMatchingBraceClose(text: string, openIdx: number): number {
  let depth = 0;
  let quote: string | null = null;
  for (let i = openIdx; i < text.length; i += 1) {
    const ch = text.charAt(i);
    if (quote !== null) {
      if (ch === '\\') i += 1;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    else if (ch === '{') depth += 1;
    else if (ch === '}') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return Math.min(text.length, openIdx + 400);
}

function normalizeTanStackRoutePath(rawRoute: string): string {
  const segs = rawRoute
    .split('/')
    .filter(Boolean)
    .map((seg) => {
      if (seg === '$') return '{splat:path}';
      if (seg.startsWith('$')) return `{${seg.slice(1)}}`;
      return seg;
    });
  return segs.length > 0 ? `/${segs.join('/')}` : '/';
}

function pushObjectHandlerRoutes(params: {
  readonly block: string;
  readonly blockStart: number;
  readonly urlPath: string;
  readonly rawCode: string;
  readonly relFile: string;
  readonly helpers: ModernJsHelpers;
  readonly out: CertifyBackendRoute[];
}): void {
  const seen = new Set<string>();
  OBJECT_HTTP_HANDLER_RE.lastIndex = 0;
  let vm: RegExpExecArray | null;
  while ((vm = OBJECT_HTTP_HANDLER_RE.exec(params.block)) !== null) {
    const verb = pickAt(vm, 1);
    if (seen.has(verb)) continue;
    seen.add(verb);
    params.out.push({
      verb,
      path: params.urlPath,
      relFile: params.relFile,
      ignoredInParity: params.helpers.hasIgnoreNear(params.rawCode, params.blockStart + vm.index),
    });
  }
}

function extractTanStackFileRouteHandlers(
  rawCode: string,
  cleaned: string,
  relFile: string,
  helpers: ModernJsHelpers
): CertifyBackendRoute[] {
  const routes: CertifyBackendRoute[] = [];
  TANSTACK_FILE_ROUTE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = TANSTACK_FILE_ROUTE_RE.exec(cleaned)) !== null) {
    const urlPath = normalizeTanStackRoutePath(pickAt(m, 1));
    if (!isApiPrefixedPath(urlPath)) continue;
    const openBrace = m.index + m[0].length - 1;
    const closeBrace = findMatchingBraceClose(cleaned, openBrace);
    const body = cleaned.slice(openBrace + 1, closeBrace);
    const handlersM = /\bhandlers\s*:\s*\{/.exec(body);
    if (!handlersM) continue;
    const hOpen = openBrace + 1 + handlersM.index + handlersM[0].length - 1;
    const hClose = findMatchingBraceClose(cleaned, hOpen);
    pushObjectHandlerRoutes({
      block: cleaned.slice(hOpen + 1, hClose),
      blockStart: hOpen + 1,
      urlPath,
      rawCode,
      relFile,
      helpers,
      out: routes,
    });
  }
  return routes;
}

export function isTanStackApiRouteCode(filePath: string, code: string): boolean {
  const norm = normalizePosix(filePath);
  if (TEST_SUFFIX_RE.test(norm) || !TANSTACK_ROUTE_FILE_RE.test(norm)) return false;
  return code.includes('createAPIFileRoute(') || code.includes('createFileRoute(');
}

export function extractTanStackStartRoutes(
  rawCode: string,
  relFile: string,
  helpers: ModernJsHelpers
): CertifyBackendRoute[] {
  if (!isTanStackApiRouteCode(relFile, rawCode)) return [];
  const cleaned = helpers.stripComments(rawCode);
  const routes: CertifyBackendRoute[] = [];
  TANSTACK_API_ROUTE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = TANSTACK_API_ROUTE_RE.exec(cleaned)) !== null) {
    const urlPath = normalizeTanStackRoutePath(pickAt(m, 1));
    if (!isApiPrefixedPath(urlPath)) continue;
    const openBrace = m.index + m[0].length - 1;
    const closeBrace = findMatchingBraceClose(cleaned, openBrace);
    pushObjectHandlerRoutes({
      block: cleaned.slice(openBrace + 1, closeBrace),
      blockStart: openBrace + 1,
      urlPath,
      rawCode,
      relFile,
      helpers,
      out: routes,
    });
  }
  routes.push(...extractTanStackFileRouteHandlers(rawCode, cleaned, relFile, helpers));
  return routes;
}

export function isModernFullstackRouteFile(filePath: string): boolean {
  return isAstroApiRouteFile(filePath) || resolveRemixResourceUrlPath(filePath) !== null;
}

export function extractModernJsFileRoutes(
  rawCode: string,
  relFile: string,
  helpers: ModernJsHelpers
): CertifyBackendRoute[] {
  if (isAstroApiRouteFile(relFile)) {
    return extractAstroApiRoutes(rawCode, relFile, helpers);
  }
  const remix = extractRemixResourceRoutes(rawCode, relFile, helpers);
  if (remix.length > 0) return remix;
  return extractTanStackStartRoutes(rawCode, relFile, helpers);
}
