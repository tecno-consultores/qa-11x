// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { pickAt } from '../../utils/diagnosticFormatter.js';
import {
  extractFlutterHttpCalls,
  isFullstackServerRouteFile,
  stripJsCommentsPreserveLines,
} from '../certifyFrameworkParity.js';
import { hasNuxtConfigInDir } from '../certifyWebFrameworksParity.js';
import { FRONTEND_DIR, PACKAGE_JSON_FILE, REACT_FRONTEND_DIR } from './shared.js';

export const SUBPATH_INTERPOLATION_TOKEN = '__SUBPATH_PARAM__';

export interface FrontendApiCall {
  verb: string;
  url: string;
  relFile: string;
}

function isRouteParamSegment(rSeg: string): boolean {
  return rSeg.startsWith('{') || rSeg.startsWith(':');
}

export function trimTrailingSlashes(raw: string): string {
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

export function matchesRouteSegments(routePath: string, testUrl: string): boolean {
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

export function stripDynamicQuerySuffix(url: string): string {
  // Elimina ternarios con '?' o interpolaciones de query pegadas al final de un segmento (ej. `/routers${query}`)
  let cleaned = url.replace(/\$\{[^}?]*\?[^}]*\}/g, '');
  cleaned = pickAt(cleaned.split('?'), 0);
  cleaned = cleaned.replace(/([a-zA-Z0-9_}\]])\$\{[^}]+\}$/g, '$1');
  return trimTrailingSlashes(cleaned);
}

export function replaceFrontendInterpolations(url: string): string {
  const withSubpath = url.replace(
    /\/\$\{\s*(?:sub_?path|path|endpoint|route|rest|resource_?path)\b[^}]*\}/gi,
    `/${SUBPATH_INTERPOLATION_TOKEN}`
  );
  return withSubpath.replace(/\$\{[^}]+\}/g, 'test_param');
}

export function normalizeFrontendApiUrl(raw: string): string | null {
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

export function extractFetchCallsFromCode(code: string, relFile: string): FrontendApiCall[] {
  const calls: FrontendApiCall[] = [];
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

export function collectTypedClientCalls(code: string, relFile: string): FrontendApiCall[] {
  const calls: FrontendApiCall[] = [];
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

function extractBlazorHttpClientCalls(code: string, relFile: string): FrontendApiCall[] {
  const calls: FrontendApiCall[] = [];
  const headRe =
    /\b[a-z_]\w*\.(GetFromJsonAsync|PostAsJsonAsync|PutAsJsonAsync|PatchAsJsonAsync|GetAsync|GetStringAsync|PostAsync|PutAsync|PatchAsync|DeleteAsync)\b/gi;
  let m: RegExpExecArray | null;
  while ((m = headRe.exec(code)) !== null) {
    const rawArg = readFirstQuotedCallArg(code, m.index + m[0].length);
    const cleanUrl = rawArg !== null ? normalizeFrontendApiUrl(rawArg) : null;
    if (!cleanUrl) continue;
    const methodName = pickAt(m, 1).toLowerCase();
    let verb = 'GET';
    if (methodName.startsWith('post')) verb = 'POST';
    else if (methodName.startsWith('put')) verb = 'PUT';
    else if (methodName.startsWith('patch')) verb = 'PATCH';
    else if (methodName.startsWith('delete')) verb = 'DELETE';
    calls.push({ verb, url: cleanUrl, relFile });
  }
  return calls;
}

export function extractFrontendCallsFromFile(
  projectPath: string,
  filePath: string
): FrontendApiCall[] {
  if (
    /\.(unit|spec|test|e2e)\.(ts|tsx|js|jsx|vue|svelte|astro)$/.test(filePath) ||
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
  if (filePath.endsWith('.razor') || filePath.endsWith('.cshtml') || filePath.endsWith('.razor.cs')) {
    return extractBlazorHttpClientCalls(code, relFile);
  }
  return [...collectTypedClientCalls(code, relFile), ...extractFetchCallsFromCode(code, relFile)];
}

export function routeVerbAllowsCall(routeVerb: string, callVerb: string): boolean {
  return routeVerb === '*' || routeVerb.split('|').includes(callVerb);
}

export function matchesRouteWithOptionalTail(routePath: string, testUrl: string): boolean {
  if (matchesRouteSegments(routePath, testUrl)) return true;
  if (/\/\{[A-Za-z0-9_-]+\?\}$/.test(routePath)) {
    const stripped = routePath.replace(/\/\{[A-Za-z0-9_-]+\?\}$/, '') || '/';
    return matchesRouteSegments(stripped, testUrl);
  }
  return false;
}

export function matchesAnyRoute(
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

function appendBlazorFrontendDirs(projectPath: string, base: string[]): void {
  for (const razorDir of ['Pages', 'Components', 'Client', 'Shared']) {
    const abs = path.join(projectPath, razorDir);
    if (fs.existsSync(abs)) base.push(abs);
  }
}

export function collectApiParityFrontendDirs(
  projectPath: string,
  hasSubstackBackend: boolean
): string[] {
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
  appendBlazorFrontendDirs(projectPath, base);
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
