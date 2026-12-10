// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as path from 'node:path';
import { pickAt } from '../utils/diagnosticFormatter.js';
import {
  hasParityIgnoreNearIndex,
  joinUrlPaths,
  stripJsCommentsPreserveLines,
  type CertifyBackendRoute,
} from './certifyFrameworkParity.js';
import {
  collectLocalImportsMap,
  findMatchingDelimEnd,
  readUtf8Safe,
} from './certifyWebFrameworksParity.js';

const NODE_SOURCE_EXTS = ['.ts', '.tsx', '.js', '.jsx', '.mts', '.mjs'] as const;
const HTTP_VERBS_SET = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
const DEFAULT_FASTIFY_RECEIVERS = ['fastify', 'app', 'server'] as const;

const FASTIFY_CODE_MARKERS = [
  "from 'fastify'",
  'from "fastify"',
  "require('fastify')",
  'require("fastify")',
  'FastifyInstance',
  'FastifyPluginAsync',
  'FastifyPluginCallback',
  'autoPrefix',
] as const;

const FASTIFY_CTOR_RE = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:Fastify|fastify)\s*\(/g;
const FASTIFY_CALL_MARKER_RE = /\b(?:Fastify|fastify)\s*\(|\bfastify\.(?:register|route)\s*\(/;
const FASTIFY_INSTANCE_PARAM_RE = /\b([A-Za-z_$][\w$]*)\s*:\s*FastifyInstance\b/g;
const AUTO_PREFIX_RE = /\bexport\s+(?:const|let|var)\s+autoPrefix\s*=\s*['"`]([^'"`\r\n]+)['"`]/;
const REGISTER_CALL_RE = /\b([A-Za-z_$][\w$]*)\.register\s*\(/g;
const INLINE_PARAM_PAREN_RE = /^\(\s*([A-Za-z_$][\w$]*)/;
const PREFIX_PROP_RE = /\bprefix\s*:\s*['"`]([^'"`\r\n]+)['"`]/;
const FASTIFY_SHORTHAND_PATTERNS: readonly RegExp[] = [
  /\b([a-z_$][\w$]*)\.(get|post|put|patch|delete)\(\s*['"`]([^'"`\r\n]+)['"`]/gi,
  /\b([a-z_$][\w$]*)\.(get|post|put|patch|delete)<[^>\r\n]{1,160}>\(\s*['"`]([^'"`\r\n]+)['"`]/gi,
];
const FASTIFY_ROUTE_OBJ_RE = /\b([A-Za-z_$][\w$]*)\.route\s*\(\s*\{/g;
const ROUTE_URL_PROP_RE = /\burl\s*:\s*['"`]([^'"`\r\n]+)['"`]/;
const ROUTE_METHOD_SINGLE_RE = /\bmethod\s*:\s*['"`]([A-Za-z]+)['"`]/;
const ROUTE_METHOD_ARRAY_RE = /\bmethod\s*:\s*\[([^\]]{1,120})\]/;
const QUOTED_TOKEN_RE = /['"`]([A-Za-z]+)['"`]/g;
const IDENT_FIRST_ARG_RE = /^\s*([A-Za-z_$][\w$]*)\s*(?:,|\)|$)/;
const INLINE_KEYWORDS = new Set(['async', 'function']);

interface FastifyFileEntry {
  readonly absPath: string;
  readonly relFile: string;
  readonly rawCode: string;
  readonly cleaned: string;
}

interface FastifyInlineBlock {
  readonly start: number;
  readonly end: number;
  readonly prefix: string;
  readonly param: string;
}

interface FastifyFileScanContext {
  readonly entry: FastifyFileEntry;
  readonly basePrefixes: readonly string[];
  readonly receivers: ReadonlySet<string>;
  readonly inlineBlocks: readonly FastifyInlineBlock[];
}

export interface FastifyParityResult {
  readonly routes: CertifyBackendRoute[];
  readonly handledRelFiles: ReadonlySet<string>;
}

export function isFastifyCode(code: string): boolean {
  return (
    FASTIFY_CODE_MARKERS.some((tok) => code.includes(tok)) || FASTIFY_CALL_MARKER_RE.test(code)
  );
}

function isValidFastifyRoutePath(rawPath: string): boolean {
  return rawPath.startsWith('/') || rawPath === '*';
}

function normalizeFastifyRoutePath(rawPath: string): string {
  const trimmed = rawPath.trim();
  if (trimmed === '/*' || trimmed === '*') return '/{wildcard:path}';
  if (trimmed.endsWith('/*')) return `${trimmed.slice(0, -2)}/{wildcard:path}`;
  return trimmed;
}

function joinDistinctPrefix(outer: string, inner: string): string {
  if (!outer) return inner;
  if (!inner) return outer;
  if (inner === outer || inner.startsWith(`${outer}/`)) return inner;
  return joinUrlPaths(outer, inner);
}

function extractRegisterOptionPrefix(callBody: string): string {
  const pm = PREFIX_PROP_RE.exec(callBody);
  return pm?.[1] ? joinUrlPaths('/', pm[1]) : '';
}

function collectEntryRegisterMounts(
  entry: FastifyFileEntry,
  knownAbsToRel: ReadonlyMap<string, string>,
  mounts: Array<readonly [string, string, string]>
): void {
  if (!entry.cleaned.includes('.register(')) return;
  const imports = collectLocalImportsMap(entry.absPath, entry.cleaned, knownAbsToRel);
  REGISTER_CALL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = REGISTER_CALL_RE.exec(entry.cleaned)) !== null) {
    const openParen = m.index + m[0].length - 1;
    const closeParen = findMatchingDelimEnd(entry.cleaned, openParen, '(', ')');
    const body = entry.cleaned.slice(openParen + 1, closeParen);
    const firstArg = IDENT_FIRST_ARG_RE.exec(body)?.[1] ?? '';
    if (!firstArg || INLINE_KEYWORDS.has(firstArg)) continue;
    const targetRel = imports.get(firstArg);
    if (!targetRel) continue;
    mounts.push([entry.relFile, targetRel, extractRegisterOptionPrefix(body)]);
  }
}

function addUniquePrefix(filePrefixes: Map<string, string[]>, rel: string, pref: string): boolean {
  const list = filePrefixes.get(rel) ?? [];
  if (list.includes(pref)) return false;
  list.push(pref);
  filePrefixes.set(rel, list);
  return true;
}

function runFastifyPrefixHop(
  directMounts: ReadonlyArray<readonly [string, string, string]>,
  filePrefixes: Map<string, string[]>
): boolean {
  let changed = false;
  for (const [ownerRel, targetRel, pref] of directMounts) {
    for (const ownerPref of filePrefixes.get(ownerRel) ?? []) {
      if (addUniquePrefix(filePrefixes, targetRel, joinDistinctPrefix(ownerPref, pref))) {
        changed = true;
      }
    }
  }
  return changed;
}

function propagateFastifyMounts(
  directMounts: ReadonlyArray<readonly [string, string, string]>
): { readonly filePrefixes: Map<string, string[]>; readonly mountedFiles: Set<string> } {
  const mountedFiles = new Set<string>(directMounts.map(([, targetRel]) => targetRel));
  const filePrefixes = new Map<string, string[]>();
  for (const [ownerRel, targetRel, pref] of directMounts) {
    if (!mountedFiles.has(ownerRel)) {
      addUniquePrefix(filePrefixes, targetRel, pref);
    }
  }
  for (let hop = 0; hop < 4; hop += 1) {
    if (!runFastifyPrefixHop(directMounts, filePrefixes)) break;
  }
  for (const [, targetRel, pref] of directMounts) {
    if (!filePrefixes.has(targetRel)) {
      addUniquePrefix(filePrefixes, targetRel, pref);
    }
  }
  return { filePrefixes, mountedFiles };
}

function parseInlinePluginParam(body: string): string | null {
  let cursor = body.trimStart();
  if (cursor.startsWith('async')) {
    cursor = cursor.slice(5).trimStart();
  }
  if (cursor.startsWith('function')) {
    cursor = cursor.slice(8).trimStart().replace(/^\w+/, '').trimStart();
  }
  return INLINE_PARAM_PAREN_RE.exec(cursor)?.[1] ?? null;
}

function addRegexCaptureOne(target: Set<string>, re: RegExp, text: string): void {
  re.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    if (m[1]) target.add(m[1]);
  }
}

function extractExportedPluginParamFromLine(line: string): string | null {
  let cursor = line.trimStart();
  if (!cursor.startsWith('export ')) return null;
  cursor = cursor.slice(7).trimStart();
  if (cursor.startsWith('default ')) cursor = cursor.slice(8).trimStart();
  if (cursor.startsWith('async ')) cursor = cursor.slice(6).trimStart();
  if (!cursor.startsWith('function')) return null;
  cursor = cursor.slice(8).trimStart().replace(/^\w+/, '').trimStart();
  return INLINE_PARAM_PAREN_RE.exec(cursor)?.[1] ?? null;
}

function collectFastifyReceivers(cleaned: string, isMounted: boolean): Set<string> {
  const receivers = new Set<string>(DEFAULT_FASTIFY_RECEIVERS);
  addRegexCaptureOne(receivers, FASTIFY_CTOR_RE, cleaned);
  addRegexCaptureOne(receivers, FASTIFY_INSTANCE_PARAM_RE, cleaned);
  if (isMounted || cleaned.includes('FastifyPlugin')) {
    for (const ln of cleaned.split(/\r?\n/)) {
      const param = extractExportedPluginParamFromLine(ln);
      if (param) receivers.add(param);
    }
  }
  return receivers;
}

function findInlinePluginBodyBrace(body: string): number {
  const paramOpen = body.indexOf('(');
  const paramClose = findMatchingDelimEnd(body, paramOpen, '(', ')');
  return body.indexOf('{', paramClose + 1);
}

function collectFastifyInlineBlocks(cleaned: string): FastifyInlineBlock[] {
  const blocks: FastifyInlineBlock[] = [];
  REGISTER_CALL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = REGISTER_CALL_RE.exec(cleaned)) !== null) {
    const openParen = m.index + m[0].length - 1;
    const closeParen = findMatchingDelimEnd(cleaned, openParen, '(', ')');
    const body = cleaned.slice(openParen + 1, closeParen);
    const param = parseInlinePluginParam(body);
    if (!param) continue;
    const relBrace = findInlinePluginBodyBrace(body);
    if (relBrace < 0) continue;
    const openBrace = openParen + 1 + relBrace;
    const closeBrace = findMatchingDelimEnd(cleaned, openBrace, '{', '}');
    const optionsTail = cleaned.slice(closeBrace + 1, closeParen);
    const prefix = extractRegisterOptionPrefix(optionsTail);
    blocks.push({ start: openBrace, end: closeBrace, prefix, param });
  }
  return blocks;
}

function resolveRouteScopeAt(
  idx: number,
  recv: string,
  ctx: FastifyFileScanContext
): readonly string[] | null {
  const enclosing = ctx.inlineBlocks.filter((b) => b.start < idx && idx < b.end);
  const validReceiver = ctx.receivers.has(recv) || enclosing.some((b) => b.param === recv);
  if (!validReceiver) return null;
  const inlinePref = enclosing.reduce((acc, blk) => joinDistinctPrefix(acc, blk.prefix), '');
  const resolved = ctx.basePrefixes.map((bp) => joinDistinctPrefix(bp, inlinePref));
  return Array.from(new Set(resolved));
}

function parseFastifyRouteVerbs(objBody: string): string[] {
  const arrMatch = ROUTE_METHOD_ARRAY_RE.exec(objBody);
  if (arrMatch?.[1]) {
    const verbs: string[] = [];
    QUOTED_TOKEN_RE.lastIndex = 0;
    let tm: RegExpExecArray | null;
    while ((tm = QUOTED_TOKEN_RE.exec(arrMatch[1])) !== null) {
      const v = (tm[1] ?? '').toUpperCase();
      if (HTTP_VERBS_SET.has(v)) verbs.push(v);
    }
    return Array.from(new Set(verbs));
  }
  const singleMatch = ROUTE_METHOD_SINGLE_RE.exec(objBody);
  const single = singleMatch?.[1]?.toUpperCase() ?? '';
  return HTTP_VERBS_SET.has(single) ? [single] : [];
}

function pushScopedRoutes(
  out: CertifyBackendRoute[],
  prefixes: readonly string[],
  verb: string,
  meta: { readonly rawPath: string; readonly relFile: string; readonly ignored: boolean }
): void {
  const normSub = normalizeFastifyRoutePath(meta.rawPath);
  for (const pref of prefixes) {
    out.push({
      verb,
      path: joinUrlPaths(pref, normSub),
      relFile: meta.relFile,
      ignoredInParity: meta.ignored,
    });
  }
}

function extractFastifyShorthandByPattern(
  pattern: RegExp,
  ctx: FastifyFileScanContext,
  routes: CertifyBackendRoute[]
): void {
  pattern.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = pattern.exec(ctx.entry.cleaned)) !== null) {
    const recv = pickAt(m, 1);
    const verb = pickAt(m, 2).toUpperCase();
    const rawPath = pickAt(m, 3).trim();
    if (!isValidFastifyRoutePath(rawPath)) continue;
    const prefixes = resolveRouteScopeAt(m.index, recv, ctx);
    if (!prefixes) continue;
    pushScopedRoutes(routes, prefixes, verb, {
      rawPath,
      relFile: ctx.entry.relFile,
      ignored: hasParityIgnoreNearIndex(ctx.entry.rawCode, m.index),
    });
  }
}

function extractFastifyShorthandRoutes(ctx: FastifyFileScanContext): CertifyBackendRoute[] {
  const routes: CertifyBackendRoute[] = [];
  for (const pattern of FASTIFY_SHORTHAND_PATTERNS) {
    extractFastifyShorthandByPattern(pattern, ctx, routes);
  }
  return routes;
}

function extractFastifyRouteObjects(ctx: FastifyFileScanContext): CertifyBackendRoute[] {
  const routes: CertifyBackendRoute[] = [];
  FASTIFY_ROUTE_OBJ_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = FASTIFY_ROUTE_OBJ_RE.exec(ctx.entry.cleaned)) !== null) {
    const recv = pickAt(m, 1);
    const prefixes = resolveRouteScopeAt(m.index, recv, ctx);
    if (!prefixes) continue;
    const openBrace = m.index + m[0].length - 1;
    const closeBrace = findMatchingDelimEnd(ctx.entry.cleaned, openBrace, '{', '}');
    const objBody = ctx.entry.cleaned.slice(openBrace, closeBrace + 1);
    const urlMatch = ROUTE_URL_PROP_RE.exec(objBody);
    const rawPath = urlMatch?.[1]?.trim() ?? '';
    if (!isValidFastifyRoutePath(rawPath)) continue;
    const ignored = hasParityIgnoreNearIndex(ctx.entry.rawCode, m.index);
    for (const verb of parseFastifyRouteVerbs(objBody)) {
      pushScopedRoutes(routes, prefixes, verb, { rawPath, relFile: ctx.entry.relFile, ignored });
    }
  }
  return routes;
}

function buildFileBasePrefixes(cleaned: string, mountPrefixes: readonly string[] | undefined): string[] {
  const autoM = AUTO_PREFIX_RE.exec(cleaned);
  const autoPref = autoM?.[1] ? joinUrlPaths('/', autoM[1]) : '';
  const outerList = mountPrefixes && mountPrefixes.length > 0 ? mountPrefixes : [''];
  const combined = outerList.map((outer) => joinDistinctPrefix(outer, autoPref));
  return Array.from(new Set(combined));
}

export function extractFastifyRoutesWithHandled(
  projectPath: string,
  files: readonly string[]
): FastifyParityResult {
  const nodeFiles = files.filter((f) => NODE_SOURCE_EXTS.some((ext) => f.endsWith(ext)));
  if (nodeFiles.length === 0) return { routes: [], handledRelFiles: new Set() };

  const knownAbsToRel = new Map<string, string>();
  const entries: FastifyFileEntry[] = nodeFiles.map((filePath) => {
    const absPath = path.resolve(filePath);
    const relFile = path.relative(projectPath, filePath);
    knownAbsToRel.set(absPath, relFile);
    const rawCode = readUtf8Safe(filePath);
    return { absPath, relFile, rawCode, cleaned: stripJsCommentsPreserveLines(rawCode) };
  });

  const directMounts: Array<readonly [string, string, string]> = [];
  for (const entry of entries) {
    if (isFastifyCode(entry.cleaned)) {
      collectEntryRegisterMounts(entry, knownAbsToRel, directMounts);
    }
  }
  const { filePrefixes, mountedFiles } = propagateFastifyMounts(directMounts);

  const routes: CertifyBackendRoute[] = [];
  const handledRelFiles = new Set<string>();
  for (const entry of entries) {
    const isMounted = mountedFiles.has(entry.relFile);
    if (!isFastifyCode(entry.cleaned) && !isMounted) continue;
    handledRelFiles.add(entry.relFile);
    const ctx: FastifyFileScanContext = {
      entry,
      basePrefixes: buildFileBasePrefixes(entry.cleaned, filePrefixes.get(entry.relFile)),
      receivers: collectFastifyReceivers(entry.cleaned, isMounted),
      inlineBlocks: collectFastifyInlineBlocks(entry.cleaned),
    };
    routes.push(...extractFastifyShorthandRoutes(ctx), ...extractFastifyRouteObjects(ctx));
  }
  return { routes, handledRelFiles };
}

export function extractFastifyRoutesFromFiles(
  projectPath: string,
  files: readonly string[]
): CertifyBackendRoute[] {
  return extractFastifyRoutesWithHandled(projectPath, files).routes;
}
