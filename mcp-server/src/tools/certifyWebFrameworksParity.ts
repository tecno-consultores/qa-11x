// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { pickAt, reportDebugCatchError } from '../utils/diagnosticFormatter.js';
import {
  hasParityIgnoreNearIndex,
  joinUrlPaths,
  stripJsCommentsPreserveLines,
  type CertifyBackendRoute,
} from './certifyFrameworkParity.js';

const UTF8 = 'utf8';
const HTTP_VERBS_SET = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
const NODE_SOURCE_EXTS = ['.ts', '.tsx', '.js', '.jsx', '.mts', '.mjs'] as const;
const NUXT_CONFIG_FILES = ['nuxt.config.ts', 'nuxt.config.js', 'nuxt.config.mjs'] as const;
const FLASK_CONVERTER_RE = /<([A-Za-z0-9_:]+)>/g;
const FLASK_MARKER_TOKENS = ['from flask', 'import flask', 'Blueprint(', 'Flask(', '.add_url_rule('] as const;
const FASTAPI_MARKER_TOKENS = ['from fastapi', 'import fastapi', 'FastAPI(', 'APIRouter('] as const;
const KOA_HONO_MARKER_TOKENS = [
  'new Router(',
  'new KoaRouter(',
  '.prefix(',
  '.basePath(',
  '.openapi(',
] as const;
const HONO_STRING_ROUTE_RE = /\.route\(\s*['"`][^'"`\r\n]+['"`]\s*,/;
const PY_BLUEPRINT_ASSIGN_RE = /\b([A-Za-z_]\w*)\s*=\s*(?:flask\.)?Blueprint\(/g;
const PY_URL_PREFIX_KW_RE = /\burl_prefix\s*=\s*['"]([^'"]+)['"]/;
const PY_REGISTER_BP_RE = /\bregister_blueprint\(/g;
const PY_FROM_IMPORT_RE = /^[ \t]*from[ \t]+([A-Za-z0-9_.]+)[ \t]+import[ \t]+([^\r\n#]+)/gm;
const PY_ROUTE_DECO_RE = /@([a-z_]\w*)\.(route|get|post|put|patch|delete)\(/gi;
const PY_ADD_URL_RULE_RE = /\b([A-Za-z_]\w*)\.add_url_rule\(/g;
const PY_METHODS_KW_RE = /\bmethods\s*=\s*[[(]([^)\]]+)[)\]]/;
const PY_QUOTED_STR_RE = /['"]([^'"]*)['"]/g;

const NEST_GLOBAL_PREFIX_RE = /\bsetGlobalPrefix\(\s*['"`]([^'"`\r\n]+)['"`]/;
const NEST_VERSION_RE = /@Version\(([^)\r\n]*)\)/;
const NEST_METHOD_RE = /@(Get|Post|Put|Patch|Delete)\(([^)\r\n]*)\)/;
const OBJ_PATH_RE = /\bpath\s*:\s*['"`]([^'"`\r\n]*)['"`]/;
const OBJ_VERSION_RE = /\bversion\s*:\s*(\[[^\]]+\]|['"`][^'"`\r\n]+['"`])/;
const OBJ_METHOD_RE = /\bmethod\s*:\s*['"`](get|post|put|patch|delete)['"`]/i;
const QUOTED_TOKEN_RE = /['"`]([^'"`\r\n]*)['"`]/g;

const KOA_ROUTER_CTOR_RE = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*new\s+(?:Koa)?Router\(/g;
const KOA_PREFIX_PROP_RE = /\bprefix\s*:\s*['"`]([^'"`\r\n]+)['"`]/;
const KOA_PREFIX_CALL_RE = /\b([A-Za-z_$][\w$]*)\.prefix\(\s*['"`]([^'"`\r\n]+)['"`]\s*\)/g;
const HONO_BASEPATH_RE =
  /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\.basePath\(\s*['"`]([^'"`\r\n]+)['"`]\s*\)/g;
const HONO_ROUTE_MOUNT_RE =
  /\b([A-Za-z_$][\w$]*)\.route\(\s*['"`]([^'"`\r\n]+)['"`]\s*,\s*([A-Za-z_$][\w$]*)\s*\)/g;
const RECEIVER_VERB_RE = /\b([a-z_$][\w$]*)\.(get|post|put|patch|delete)\(/i;
const INLINE_BASEPATH_RECV_RE = /\b([a-z_$][\w$]*)\.basePath\(/i;
const CHAIN_VERB_RE = /\.(get|post|put|patch|delete)\(\s*['"`]([^'"`\r\n]+)['"`]/gi;
const HONO_CREATE_ROUTE_VAR_RE = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*createRoute\(/g;
const HONO_OPENAPI_CALL_RE = /\b([A-Za-z_$][\w$]*)\.openapi\(/g;
const NITRO_HANDLER_RE = /\b(?:defineEventHandler|eventHandler)\(/;
const NITRO_VERB_SUFFIX_RE = /\.(get|post|put|patch|delete)$/i;

export function readUtf8Safe(filePath: string): string {
  try {
    return fs.existsSync(filePath) && fs.statSync(filePath).isFile()
      ? fs.readFileSync(filePath, UTF8)
      : '';
  } catch (err: unknown) {
    reportDebugCatchError(`certifyWebFrameworksParity.readUtf8Safe(${filePath})`, err);
    return '';
  }
}

export function hasNuxtConfigInDir(dirPath: string): boolean {
  return NUXT_CONFIG_FILES.some((cfg) => fs.existsSync(path.join(dirPath, cfg)));
}

export function isNuxtLayoutVueFile(filePath: string): boolean {
  const norm = filePath.replace(/\\/g, '/');
  return norm.endsWith('.vue') && norm.includes('/layouts/');
}

export function isKoaOrHonoPrefixedCode(code: string): boolean {
  const cleaned = stripJsCommentsPreserveLines(code);
  return (
    KOA_HONO_MARKER_TOKENS.some((tok) => cleaned.includes(tok)) || HONO_STRING_ROUTE_RE.test(cleaned)
  );
}

export function isNuxtNitroRouteFile(filePath: string): boolean {
  const norm = filePath.replace(/\\/g, '/');
  const isNodeFile = NODE_SOURCE_EXTS.some((ext) => norm.endsWith(ext));
  return isNodeFile && (norm.includes('/server/api/') || norm.includes('/server/routes/'));
}

export function normalizeFlaskRoutePath(rawPath: string): string {
  return rawPath.replace(FLASK_CONVERTER_RE, (full, inner: string) => {
    const parts = inner.split(':');
    const name = parts[parts.length - 1] ?? '';
    if (!/^[A-Za-z_]\w*$/.test(name)) return full;
    const conv = parts.length > 1 ? parts[0] : '';
    return conv === 'path' ? `{${name}:path}` : `{${name}}`;
  });
}

export function isFlaskPythonCode(code: string): boolean {
  const cleaned = stripPythonCommentsKeepLines(code);
  if (FLASK_MARKER_TOKENS.some((tok) => cleaned.includes(tok))) {
    return true;
  }
  if (FASTAPI_MARKER_TOKENS.some((tok) => cleaned.includes(tok))) {
    return false;
  }
  return false;
}

export function findMatchingDelimEnd(
  code: string,
  openIdx: number,
  openCh: string,
  closeCh: string
): number {
  let depth = 0;
  let quote: string | null = null;
  for (let i = openIdx; i < code.length; i += 1) {
    const ch = code[i] ?? '';
    if (quote !== null) {
      if (ch === '\\') i += 1;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
    } else if (ch === openCh) {
      depth += 1;
    } else if (ch === closeCh) {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return Math.min(code.length, openIdx + 300);
}

function stripPythonCommentsKeepLines(raw: string): string {
  return raw
    .split('\n')
    .map((line) => {
      let quote: string | null = null;
      for (let i = 0; i < line.length; i += 1) {
        const ch = line[i] ?? '';
        if (quote !== null) {
          if (ch === '\\') i += 1;
          else if (ch === quote) quote = null;
          continue;
        }
        if (ch === '"' || ch === "'") quote = ch;
        else if (ch === '#') return line.slice(0, i);
      }
      return line;
    })
    .join('\n');
}

function parseFlaskMethodsList(callBody: string): string[] {
  const m = PY_METHODS_KW_RE.exec(callBody);
  if (!m?.[1]) return ['GET'];
  const verbs: string[] = [];
  PY_QUOTED_STR_RE.lastIndex = 0;
  let vm: RegExpExecArray | null;
  while ((vm = PY_QUOTED_STR_RE.exec(m[1])) !== null) {
    const v = (vm[1] ?? '').trim().toUpperCase();
    if (HTTP_VERBS_SET.has(v)) verbs.push(v);
  }
  return verbs.length > 0 ? Array.from(new Set(verbs)) : ['GET'];
}

function extractFirstFlaskRuleArg(callBody: string): string | null {
  const posM = /^\s*['"]([^'"]*)['"]/.exec(callBody);
  if (posM?.[1] !== undefined) return posM[1];
  const kwM = /\b(?:rule|path)\s*=\s*['"]([^'"]*)['"]/.exec(callBody);
  return kwM?.[1] ?? null;
}

interface FlaskFileContext {
  readonly filePath: string;
  readonly relFile: string;
  readonly rawCode: string;
  readonly cleaned: string;
  readonly ownPrefixes: Map<string, string>;
  readonly imports: Map<string, string>;
}

function collectBlueprintOwnPrefixes(cleaned: string): Map<string, string> {
  const own = new Map<string, string>();
  PY_BLUEPRINT_ASSIGN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = PY_BLUEPRINT_ASSIGN_RE.exec(cleaned)) !== null) {
    const varName = pickAt(m, 1);
    const openIdx = m.index + m[0].length - 1;
    const endIdx = findMatchingDelimEnd(cleaned, openIdx, '(', ')');
    const body = cleaned.slice(openIdx + 1, endIdx);
    const prefM = PY_URL_PREFIX_KW_RE.exec(body);
    own.set(varName, prefM?.[1] ?? '');
  }
  return own;
}

function collectPythonVarImports(cleaned: string): Map<string, string> {
  const map = new Map<string, string>();
  PY_FROM_IMPORT_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = PY_FROM_IMPORT_RE.exec(cleaned)) !== null) {
    const items = pickAt(m, 2).split(',');
    for (const rawItem of items) {
      const parts = rawItem.trim().split(' as ');
      const orig = (parts[0] ?? '').trim();
      const local = (parts[1] ?? orig).trim();
      if (/^[A-Za-z_]\w*$/.test(orig) && /^[A-Za-z_]\w*$/.test(local)) {
        map.set(local, orig);
      }
    }
  }
  return map;
}

function collectFlaskMountPrefixes(contexts: readonly FlaskFileContext[]): Map<string, string[]> {
  const mounted = new Map<string, string[]>();
  for (const ctx of contexts) {
    PY_REGISTER_BP_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = PY_REGISTER_BP_RE.exec(ctx.cleaned)) !== null) {
      const openIdx = m.index + m[0].length - 1;
      const endIdx = findMatchingDelimEnd(ctx.cleaned, openIdx, '(', ')');
      const body = ctx.cleaned.slice(openIdx + 1, endIdx);
      const trimmedBody = body.trimStart();
      const withoutKw = trimmedBody.startsWith('blueprint=')
        ? trimmedBody.slice('blueprint='.length).trimStart()
        : trimmedBody;
      const argM = /^([A-Za-z_][A-Za-z0-9_.]*)/.exec(withoutKw);
      if (!argM?.[1]) continue;
      const tailToken = argM[1].split('.').pop() ?? argM[1];
      const canonicalVar = ctx.imports.get(tailToken) ?? tailToken;
      const prefM = PY_URL_PREFIX_KW_RE.exec(body);
      const list = mounted.get(canonicalVar) ?? [];
      list.push(prefM?.[1] ?? '');
      mounted.set(canonicalVar, list);
    }
  }
  return mounted;
}

function resolveEffectiveFlaskPrefixes(
  varName: string,
  ownPrefixes: ReadonlyMap<string, string>,
  mounted: ReadonlyMap<string, string[]>
): string[] {
  const own = ownPrefixes.get(varName) ?? '';
  const mounts = mounted.get(varName);
  if (!mounts || mounts.length === 0) return [own];
  return Array.from(new Set(mounts.map((mp) => joinUrlPaths(mp, own))));
}

function pushFlaskExpandedRoutes(
  routes: CertifyBackendRoute[],
  params: {
    readonly varName: string;
    readonly subPath: string;
    readonly verbs: readonly string[];
    readonly ignored: boolean;
    readonly ctx: FlaskFileContext;
    readonly mounted: ReadonlyMap<string, string[]>;
  }
): void {
  const normSub = normalizeFlaskRoutePath(params.subPath);
  const prefixes = resolveEffectiveFlaskPrefixes(params.varName, params.ctx.ownPrefixes, params.mounted);
  for (const pref of prefixes) {
    const fullPath = joinUrlPaths(pref, normSub);
    for (const verb of params.verbs) {
      routes.push({ verb, path: fullPath, relFile: params.ctx.relFile, ignoredInParity: params.ignored });
    }
  }
}

function scanFlaskDecorators(
  ctx: FlaskFileContext,
  mounted: ReadonlyMap<string, string[]>,
  routes: CertifyBackendRoute[]
): void {
  PY_ROUTE_DECO_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = PY_ROUTE_DECO_RE.exec(ctx.cleaned)) !== null) {
    const varName = pickAt(m, 1);
    const attr = pickAt(m, 2).toLowerCase();
    const openIdx = m.index + m[0].length - 1;
    const body = ctx.cleaned.slice(openIdx + 1, findMatchingDelimEnd(ctx.cleaned, openIdx, '(', ')'));
    const subPath = extractFirstFlaskRuleArg(body);
    if (subPath === null) continue;
    const verbs = attr === 'route' ? parseFlaskMethodsList(body) : [attr.toUpperCase()];
    pushFlaskExpandedRoutes(routes, {
      varName,
      subPath,
      verbs,
      ignored: hasParityIgnoreNearIndex(ctx.rawCode, m.index),
      ctx,
      mounted,
    });
  }
}

function scanFlaskAddUrlRules(
  ctx: FlaskFileContext,
  mounted: ReadonlyMap<string, string[]>,
  routes: CertifyBackendRoute[]
): void {
  PY_ADD_URL_RULE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = PY_ADD_URL_RULE_RE.exec(ctx.cleaned)) !== null) {
    const varName = pickAt(m, 1);
    const openIdx = m.index + m[0].length - 1;
    const body = ctx.cleaned.slice(openIdx + 1, findMatchingDelimEnd(ctx.cleaned, openIdx, '(', ')'));
    const subPath = extractFirstFlaskRuleArg(body);
    if (subPath === null) continue;
    pushFlaskExpandedRoutes(routes, {
      varName,
      subPath,
      verbs: parseFlaskMethodsList(body),
      ignored: hasParityIgnoreNearIndex(ctx.rawCode, m.index),
      ctx,
      mounted,
    });
  }
}

export function extractFlaskRoutesFromFiles(
  projectPath: string,
  pyFiles: readonly string[]
): CertifyBackendRoute[] {
  const contexts: FlaskFileContext[] = [];
  for (const filePath of pyFiles) {
    if (!filePath.endsWith('.py')) continue;
    const rawCode = readUtf8Safe(filePath);
    if (!rawCode || !isFlaskPythonCode(rawCode)) continue;
    const cleaned = stripPythonCommentsKeepLines(rawCode);
    contexts.push({
      filePath,
      relFile: path.relative(projectPath, filePath),
      rawCode,
      cleaned,
      ownPrefixes: collectBlueprintOwnPrefixes(cleaned),
      imports: collectPythonVarImports(cleaned),
    });
  }
  if (contexts.length === 0) return [];
  const mounted = collectFlaskMountPrefixes(contexts);
  return contexts.flatMap((ctx) => {
    const routes: CertifyBackendRoute[] = [];
    scanFlaskDecorators(ctx, mounted, routes);
    scanFlaskAddUrlRules(ctx, mounted, routes);
    return routes;
  });
}

// ============================================================================
// 🚀 Hito 39: NestJS, Koa, Hono (HTTP/OpenAPI) & Nuxt 3-4 / Nitro
// ============================================================================

function parseQuotedTokens(raw: string): string[] {
  const out: string[] = [];
  QUOTED_TOKEN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = QUOTED_TOKEN_RE.exec(raw)) !== null) {
    if (m[1] !== undefined) out.push(m[1]);
  }
  return out;
}

function parseVersionPrefixes(rawVal: string): string[] {
  const tokens = parseQuotedTokens(rawVal).filter((t) => t.trim().length > 0);
  return tokens.map((t) => `/v${t.replace(/^[vV]/, '')}`);
}

function parseNestControllerArg(argBody: string): { path: string; versions: string[] } {
  const trimmed = argBody.trim();
  if (!trimmed) return { path: '', versions: [''] };
  if (trimmed.startsWith('{')) {
    const pathM = OBJ_PATH_RE.exec(trimmed);
    const verM = OBJ_VERSION_RE.exec(trimmed);
    const versions = verM?.[1] ? parseVersionPrefixes(verM[1]) : [''];
    return { path: pathM?.[1] ?? '', versions: versions.length > 0 ? versions : [''] };
  }
  const tokens = parseQuotedTokens(trimmed);
  return { path: tokens[0] ?? '', versions: [''] };
}

function scanAdjacentNestVersion(lines: readonly string[], start: number, step: number): string[] {
  let idx = start + step;
  while (idx >= 0 && idx < lines.length) {
    const trimmed = pickAt(lines, idx).trim();
    if (!trimmed.startsWith('@')) break;
    const vm = NEST_VERSION_RE.exec(trimmed);
    if (vm?.[1]) {
      const vers = parseVersionPrefixes(vm[1]);
      if (vers.length > 0) return vers;
    }
    idx += step;
  }
  return [];
}

function findNearbyNestMethodVersions(lines: readonly string[], idx: number): string[] {
  const up = scanAdjacentNestVersion(lines, idx, -1);
  return up.length > 0 ? up : scanAdjacentNestVersion(lines, idx, 1);
}

interface NestMethodPushInput {
  readonly routes: CertifyBackendRoute[];
  readonly verb: string;
  readonly sub: string;
  readonly versions: readonly string[];
  readonly globalPrefix: string;
  readonly ctrlPath: string;
  readonly relFile: string;
  readonly ignored: boolean;
}

function pushNestMethodRoutes(input: NestMethodPushInput): void {
  for (const ver of input.versions) {
    const base = joinUrlPaths(input.globalPrefix, ver);
    const fullPath = joinUrlPaths(joinUrlPaths(base, input.ctrlPath), input.sub);
    input.routes.push({
      verb: input.verb,
      path: fullPath,
      relFile: input.relFile,
      ignoredInParity: input.ignored,
    });
  }
}

function consumeControllerSegment(
  seg: string,
  state: { body: string; depth: number }
): boolean {
  for (const ch of seg) {
    if (ch === '(') {
      state.depth += 1;
    } else if (ch === ')') {
      if (state.depth === 0) return true;
      state.depth -= 1;
    }
    state.body += ch;
  }
  return false;
}

function readBalancedNestControllerArg(
  lines: readonly string[],
  startLine: number
): { readonly argBody: string; readonly endLine: number } | null {
  const first = pickAt(lines, startLine);
  const startIdx = first.indexOf('@Controller(');
  if (startIdx === -1) return null;
  const state = { body: '', depth: 0 };
  for (let i = startLine; i < Math.min(lines.length, startLine + 12); i += 1) {
    const seg = i === startLine ? first.slice(startIdx + '@Controller('.length) : pickAt(lines, i);
    if (consumeControllerSegment(seg, state)) {
      return { argBody: state.body, endLine: i };
    }
    state.body += ' ';
  }
  return null;
}

function resolveClassNestVersions(
  lines: readonly string[],
  ctrlStart: number,
  ctrlEnd: number,
  parsedVersions: string[]
): string[] {
  if (parsedVersions.some((v) => v.length > 0)) return parsedVersions;
  const above = scanAdjacentNestVersion(lines, ctrlStart, -1);
  if (above.length > 0) return above;
  const below = scanAdjacentNestVersion(lines, ctrlEnd, 1);
  return below.length > 0 ? below : [''];
}

function extractNestFileRoutes(
  rawCode: string,
  cleaned: string,
  relFile: string,
  globalPrefix: string
): CertifyBackendRoute[] {
  if (!cleaned.includes('@Controller')) return [];
  const lines = cleaned.split(/\r?\n/);
  const rawLines = rawCode.split(/\r?\n/);
  let ctrlPath = '';
  let ctrlVersions = [''];
  const routes: CertifyBackendRoute[] = [];
  let charOffset = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const line = pickAt(lines, i);
    const ctrlArg = readBalancedNestControllerArg(lines, i);
    if (ctrlArg) {
      const parsed = parseNestControllerArg(ctrlArg.argBody);
      ctrlPath = parsed.path;
      ctrlVersions = resolveClassNestVersions(lines, i, ctrlArg.endLine, parsed.versions);
      while (i < ctrlArg.endLine) {
        charOffset += pickAt(rawLines, i).length + 1;
        i += 1;
      }
    } else {
      const mm = NEST_METHOD_RE.exec(line);
      if (mm) {
        const methodVers = findNearbyNestMethodVersions(lines, i);
        pushNestMethodRoutes({
          routes,
          verb: pickAt(mm, 1).toUpperCase(),
          sub: parseQuotedTokens(pickAt(mm, 2))[0] ?? '',
          versions: methodVers.length > 0 ? methodVers : ctrlVersions,
          globalPrefix,
          ctrlPath,
          relFile,
          ignored: hasParityIgnoreNearIndex(rawCode, charOffset),
        });
      }
    }
    charOffset += pickAt(rawLines, i).length + 1;
  }
  return routes;
}

export function extractNestJsRoutesFromFiles(
  projectPath: string,
  files: readonly string[]
): CertifyBackendRoute[] {
  const nodeFiles = files.filter((f) => NODE_SOURCE_EXTS.some((ext) => f.endsWith(ext)));
  if (nodeFiles.length === 0) return [];
  const entries = nodeFiles.map((filePath) => {
    const rawCode = readUtf8Safe(filePath);
    return {
      relFile: path.relative(projectPath, filePath),
      rawCode,
      cleaned: stripJsCommentsPreserveLines(rawCode),
    };
  });
  let globalPrefix = '';
  for (const item of entries) {
    const gm = NEST_GLOBAL_PREFIX_RE.exec(item.cleaned);
    if (gm?.[1]) {
      globalPrefix = joinUrlPaths('/', gm[1]);
      break;
    }
  }
  return entries.flatMap((e) => extractNestFileRoutes(e.rawCode, e.cleaned, e.relFile, globalPrefix));
}

function resolveNodeRelImport(
  importerAbs: string,
  specifier: string,
  knownAbsToRel: ReadonlyMap<string, string>
): string | null {
  if (!specifier.startsWith('.')) return null;
  const noExt = specifier.replace(/\.[cm]?[jt]s$/, '');
  for (const ext of ['.ts', '.js', '.mts', '.mjs', '/index.ts', '/index.js']) {
    const cand = path.resolve(path.dirname(importerAbs), `${noExt}${ext}`);
    const rel = knownAbsToRel.get(cand);
    if (rel) return rel;
  }
  return null;
}

function collectLocalKoaHonoPrefixes(cleaned: string): Map<string, string> {
  const prefs = new Map<string, string>();
  KOA_ROUTER_CTOR_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = KOA_ROUTER_CTOR_RE.exec(cleaned)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    const body = cleaned.slice(openIdx + 1, findMatchingDelimEnd(cleaned, openIdx, '(', ')'));
    const pm = KOA_PREFIX_PROP_RE.exec(body);
    if (pm?.[1]) prefs.set(pickAt(m, 1), joinUrlPaths('/', pm[1]));
  }
  KOA_PREFIX_CALL_RE.lastIndex = 0;
  while ((m = KOA_PREFIX_CALL_RE.exec(cleaned)) !== null) {
    prefs.set(pickAt(m, 1), joinUrlPaths('/', pickAt(m, 2)));
  }
  HONO_BASEPATH_RE.lastIndex = 0;
  while ((m = HONO_BASEPATH_RE.exec(cleaned)) !== null) {
    const parentPref = prefs.get(pickAt(m, 2)) ?? '';
    prefs.set(pickAt(m, 1), joinUrlPaths(parentPref, pickAt(m, 3)));
  }
  return prefs;
}

function collectHonoCreateRouteDefs(cleaned: string): Map<string, readonly [string, string]> {
  const defs = new Map<string, readonly [string, string]>();
  HONO_CREATE_ROUTE_VAR_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = HONO_CREATE_ROUTE_VAR_RE.exec(cleaned)) !== null) {
    const openBrace = cleaned.indexOf('{', m.index + m[0].length);
    if (openBrace < 0) continue;
    const body = cleaned.slice(openBrace, findMatchingDelimEnd(cleaned, openBrace, '{', '}') + 1);
    const mm = OBJ_METHOD_RE.exec(body);
    const pm = OBJ_PATH_RE.exec(body);
    if (mm?.[1] && pm?.[1]) defs.set(pickAt(m, 1), [mm[1].toUpperCase(), pm[1]]);
  }
  return defs;
}

interface HonoOpenApiExtractInput {
  readonly rawCode: string;
  readonly cleaned: string;
  readonly relFile: string;
  readonly prefs: ReadonlyMap<string, string>;
  readonly outerPrefix: string;
}

function resolveHonoOpenApiPrefix(
  recv: string,
  prefs: ReadonlyMap<string, string>,
  outerPrefix: string
): string {
  const fallback = recv !== 'app' && recv !== 'server' ? outerPrefix : '';
  return prefs.get(recv) ?? fallback;
}

function extractHonoOpenApiRoutes(input: HonoOpenApiExtractInput): CertifyBackendRoute[] {
  const defs = collectHonoCreateRouteDefs(input.cleaned);
  const routes: CertifyBackendRoute[] = [];
  HONO_OPENAPI_CALL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = HONO_OPENAPI_CALL_RE.exec(input.cleaned)) !== null) {
    const recv = pickAt(m, 1);
    const pref = resolveHonoOpenApiPrefix(recv, input.prefs, input.outerPrefix);
    const tail = input.cleaned.slice(m.index + m[0].length, m.index + m[0].length + 400);
    const ignored = hasParityIgnoreNearIndex(input.rawCode, m.index);
    if (tail.trimStart().startsWith('createRoute')) {
      const openBrace = tail.indexOf('{');
      const body = openBrace >= 0 ? tail.slice(openBrace, findMatchingDelimEnd(tail, openBrace, '{', '}') + 1) : '';
      const mm = OBJ_METHOD_RE.exec(body);
      const pm = OBJ_PATH_RE.exec(body);
      if (mm?.[1] && pm?.[1]) {
        routes.push({
          verb: mm[1].toUpperCase(),
          path: joinUrlPaths(pref, pm[1]),
          relFile: input.relFile,
          ignoredInParity: ignored,
        });
      }
      continue;
    }
    const idM = /^\s*([A-Za-z_$][\w$]*)/.exec(tail);
    const def = idM?.[1] ? defs.get(idM[1]) : undefined;
    if (def) {
      routes.push({
        verb: def[0],
        path: joinUrlPaths(pref, def[1]),
        relFile: input.relFile,
        ignoredInParity: ignored,
      });
    }
  }
  return routes;
}

interface KoaHonoChainInput {
  readonly rawCode: string;
  readonly cleaned: string;
  readonly relFile: string;
  readonly prefs: ReadonlyMap<string, string>;
  readonly outerPrefix: string;
}

function resolveLineKoaHonoPrefix(
  recv: string,
  line: string,
  prefs: ReadonlyMap<string, string>,
  outerPrefix: string
): string {
  const fallback = recv !== 'app' && recv !== 'server' ? outerPrefix : '';
  const base = prefs.get(recv) ?? fallback;
  const bpM = /\.basePath\(\s*['"`]([^'"`\r\n]+)['"`]\s*\)/.exec(line);
  return bpM?.[1] ? joinUrlPaths(base, bpM[1]) : base;
}

function pushKoaHonoLineRoutes(
  routes: CertifyBackendRoute[],
  line: string,
  pref: string,
  meta: { readonly relFile: string; readonly ignored: boolean }
): void {
  CHAIN_VERB_RE.lastIndex = 0;
  let vm: RegExpExecArray | null;
  while ((vm = CHAIN_VERB_RE.exec(line)) !== null) {
    const sub = pickAt(vm, 2).trim();
    if (!sub.startsWith('/')) continue;
    routes.push({
      verb: pickAt(vm, 1).toUpperCase(),
      path: joinUrlPaths(pref, sub),
      relFile: meta.relFile,
      ignoredInParity: meta.ignored,
    });
  }
}

const BARE_CHAIN_RECV_RE = /^([a-z_$][\w$]*)$/i;
const CHAIN_CONTINUATION_RE = /^\.(?:get|post|put|patch|delete|basePath)\(/i;

function resolveChainStartReceiver(line: string, nextTrimmed: string): string | null {
  const direct = RECEIVER_VERB_RE.exec(line) ?? INLINE_BASEPATH_RECV_RE.exec(line);
  if (direct?.[1]) return direct[1];
  const bare = BARE_CHAIN_RECV_RE.exec(line.trim());
  if (bare?.[1] && CHAIN_CONTINUATION_RE.test(nextTrimmed)) {
    return bare[1];
  }
  return null;
}

function extractKoaHonoChainedRoutes(input: KoaHonoChainInput): CertifyBackendRoute[] {
  const routes: CertifyBackendRoute[] = [];
  const lines = input.cleaned.split(/\r?\n/);
  const rawLines = input.rawCode.split(/\r?\n/);
  let charOffset = 0;
  let activePref: string | null = null;
  for (let i = 0; i < lines.length; i += 1) {
    const line = pickAt(lines, i);
    const trimmed = line.trim();
    const nextTrimmed = (lines[i + 1] ?? '').trim();
    const startRecv = resolveChainStartReceiver(line, nextTrimmed);
    if (startRecv) {
      activePref = resolveLineKoaHonoPrefix(startRecv, line, input.prefs, input.outerPrefix);
      const ignored = hasParityIgnoreNearIndex(input.rawCode, charOffset);
      pushKoaHonoLineRoutes(routes, line, activePref, { relFile: input.relFile, ignored });
    } else if (activePref !== null && trimmed.startsWith('.')) {
      const bpM = /\.basePath\(\s*['"`]([^'"`\r\n]+)['"`]\s*\)/.exec(trimmed);
      if (bpM?.[1]) activePref = joinUrlPaths(activePref, bpM[1]);
      const ignored = hasParityIgnoreNearIndex(input.rawCode, charOffset);
      pushKoaHonoLineRoutes(routes, line, activePref, { relFile: input.relFile, ignored });
    } else if (trimmed) {
      activePref = null;
    }
    if (trimmed.endsWith(';')) activePref = null;
    charOffset += pickAt(rawLines, i).length + 1;
  }
  return routes;
}

function parseImportSymbolNames(clause: string): string[] {
  const names: string[] = [];
  for (const part of clause.replace(/[{}]/g, ' ').split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const asMatch = /\bas\s+([A-Za-z_$][\w$]*)/.exec(trimmed);
    const sym = asMatch?.[1] ?? /^([A-Za-z_$][\w$]*)/.exec(trimmed)?.[1] ?? '';
    if (sym) names.push(sym);
  }
  return names;
}

export function collectLocalImportsMap(
  absPath: string,
  cleaned: string,
  knownAbsToRel: ReadonlyMap<string, string>
): Map<string, string> {
  const imports = new Map<string, string>();
  for (const rawLine of cleaned.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed.startsWith('import ')) continue;
    const fromIdx = trimmed.indexOf(' from ');
    if (fromIdx < 0) continue;
    const clause = trimmed.slice('import '.length, fromIdx);
    const tail = trimmed.slice(fromIdx + ' from '.length).trim();
    const specMatch = /^['"]([^'"]+)['"]/.exec(tail);
    const resolved = specMatch?.[1] ? resolveNodeRelImport(absPath, specMatch[1], knownAbsToRel) : null;
    if (!resolved) continue;
    for (const sym of parseImportSymbolNames(clause)) {
      imports.set(sym, resolved);
    }
  }
  return imports;
}

function collectKoaHonoMounts(
  entries: ReadonlyArray<{ readonly absPath: string; readonly relFile: string; readonly cleaned: string }>,
  knownAbsToRel: ReadonlyMap<string, string>
): { fileMounts: Map<string, string>; localMounts: Map<string, Map<string, string>> } {
  const fileMounts = new Map<string, string>();
  const localMounts = new Map<string, Map<string, string>>();
  for (const item of entries) {
    const imports = collectLocalImportsMap(item.absPath, item.cleaned, knownAbsToRel);
    HONO_ROUTE_MOUNT_RE.lastIndex = 0;
    let mm: RegExpExecArray | null;
    while ((mm = HONO_ROUTE_MOUNT_RE.exec(item.cleaned)) !== null) {
      const mountPref = joinUrlPaths('/', pickAt(mm, 2));
      const target = pickAt(mm, 3);
      const importedFile = imports.get(target);
      if (importedFile) {
        fileMounts.set(importedFile, mountPref);
      } else {
        const map = localMounts.get(item.relFile) ?? new Map<string, string>();
        map.set(target, mountPref);
        localMounts.set(item.relFile, map);
      }
    }
  }
  return { fileMounts, localMounts };
}

export function extractKoaHonoRoutesFromFiles(
  projectPath: string,
  files: readonly string[]
): CertifyBackendRoute[] {
  const nodeFiles = files.filter((f) => NODE_SOURCE_EXTS.some((ext) => f.endsWith(ext)));
  if (nodeFiles.length === 0) return [];
  const knownAbsToRel = new Map<string, string>();
  const entries = nodeFiles.map((filePath) => {
    const absPath = path.resolve(filePath);
    const relFile = path.relative(projectPath, filePath);
    knownAbsToRel.set(absPath, relFile);
    const rawCode = readUtf8Safe(filePath);
    return { absPath, relFile, rawCode, cleaned: stripJsCommentsPreserveLines(rawCode) };
  });
  const { fileMounts, localMounts } = collectKoaHonoMounts(entries, knownAbsToRel);
  const routes: CertifyBackendRoute[] = [];
  for (const item of entries) {
    if (!isKoaOrHonoPrefixedCode(item.cleaned) && !fileMounts.has(item.relFile)) continue;
    const prefs = collectLocalKoaHonoPrefixes(item.cleaned);
    for (const [sym, mPref] of localMounts.get(item.relFile) ?? []) {
      prefs.set(sym, joinUrlPaths(mPref, prefs.get(sym) ?? ''));
    }
    const outerPrefix = fileMounts.get(item.relFile) ?? '';
    routes.push(
      ...extractHonoOpenApiRoutes({
        rawCode: item.rawCode,
        cleaned: item.cleaned,
        relFile: item.relFile,
        prefs,
        outerPrefix,
      })
    );
    routes.push(
      ...extractKoaHonoChainedRoutes({
        rawCode: item.rawCode,
        cleaned: item.cleaned,
        relFile: item.relFile,
        prefs,
        outerPrefix,
      })
    );
  }
  return routes;
}

function normalizeNitroSegment(seg: string): string {
  if (seg.startsWith('[...') && seg.endsWith(']')) {
    return `{${seg.slice(4, -1)}:path}`;
  }
  if (seg.startsWith('[') && seg.endsWith(']')) {
    return `{${seg.slice(1, -1)}}`;
  }
  return seg;
}

function parseNitroRouteFromRelPath(relFile: string): { verb: string; path: string } {
  const norm = relFile.replace(/\\/g, '/');
  const apiIdx = norm.indexOf('server/api/');
  const isApi = apiIdx >= 0;
  const startIdx = isApi
    ? apiIdx + 'server/api/'.length
    : norm.indexOf('server/routes/') + 'server/routes/'.length;
  const parts = norm.slice(startIdx).split('/').filter(Boolean);
  const lastFile = parts.pop() ?? '';
  const noExt = lastFile.replace(/\.[cm]?[jt]sx?$/i, '');
  const verbM = NITRO_VERB_SUFFIX_RE.exec(noExt);
  const verb = verbM?.[1] ? verbM[1].toUpperCase() : '*';
  const cleanStem = verbM ? noExt.slice(0, verbM.index) : noExt;
  if (cleanStem && cleanStem !== 'index') parts.push(cleanStem);
  const segs = parts.map(normalizeNitroSegment);
  const subPath = segs.length > 0 ? `/${segs.join('/')}` : '/';
  return { verb, path: isApi ? joinUrlPaths('/api', subPath) : subPath };
}

export function extractNuxtNitroRoutesFromFiles(
  projectPath: string,
  files: readonly string[]
): CertifyBackendRoute[] {
  const routes: CertifyBackendRoute[] = [];
  for (const filePath of files) {
    if (!isNuxtNitroRouteFile(filePath)) continue;
    const rawCode = readUtf8Safe(filePath);
    const cleaned = stripJsCommentsPreserveLines(rawCode);
    const hm = NITRO_HANDLER_RE.exec(cleaned);
    if (!hm) continue;
    const relFile = path.relative(projectPath, filePath);
    const parsed = parseNitroRouteFromRelPath(filePath);
    routes.push({
      verb: parsed.verb,
      path: parsed.path,
      relFile,
      ignoredInParity: hasParityIgnoreNearIndex(rawCode, hm.index),
    });
  }
  return routes;
}
