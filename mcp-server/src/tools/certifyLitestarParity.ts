// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

/**
 * Litestar (Python async ASGI) route extractor supporting:
 * - Top-level @get/@post/@put/@patch/@delete/@route decorators
 * - Controller subclasses (`class UsersController(Controller): path = "/users"`)
 * - Nested `Router(path="/api/v1", route_handlers=[...])` and `Litestar(route_handlers=[...])`
 * - Typed parameter normalization (`{user_id:uuid}` -> `{user_id}`, `{rest:path}` -> `{rest:path}`)
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { pickAt } from '../utils/diagnosticFormatter.js';
import {
  hasParityIgnoreNearIndex,
  joinUrlPaths,
  type CertifyBackendRoute,
} from './certifyFrameworkParity.js';

function readLitestarSourceSafe(filePath: string): string {
  try {
    return fs.readFileSync(filePath, 'utf8');
  } catch {
    return '';
  }
}

function findMatchingParenEnd(text: string, openIdx: number): number {
  let depth = 0;
  let quote: string | null = null;
  for (let i = openIdx; i < text.length; i += 1) {
    const ch = text.charAt(i);
    if (quote !== null) {
      if (ch === '\\') i += 1;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === '(') depth += 1;
    else if (ch === ')') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return text.length;
}

const HTTP_VERBS_SET = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
const LITESTAR_MARKERS = ['from litestar', 'import litestar', 'Litestar('] as const;
const LITESTAR_PARAM_RE = /\{([A-Za-z_]\w*):([A-Za-z_]\w*)\}/g;
const LITESTAR_DECO_RE = /^([ \t]*)@(get|post|put|patch|delete|route)\(/gim;
const LITESTAR_CTRL_CLASS_RE = /^class\s+([A-Za-z_]\w*)\s*\([^)]*\bController\b[^)]*\)\s*:/gm;
const LITESTAR_ROUTER_RE = /\b([A-Za-z_]\w*)\s*=\s*(?:litestar\.)?Router\(/g;
const LITESTAR_APP_RE = /\b(?:litestar\.)?Litestar\(/g;
const PY_FROM_IMPORT_RE = /^[ \t]*from[ \t]+([A-Za-z0-9_.]+)[ \t]+import[ \t]+([^\r\n#]+)/gm;
const QUOTED_STR_RE = /['"]([^'"]*)['"]/g;

function stripPythonComments(raw: string): string {
  return raw
    .split('\n')
    .map((line) => {
      let quote: string | null = null;
      for (let i = 0; i < line.length; i += 1) {
        const ch = line.charAt(i);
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

export function isLitestarPythonCode(code: string): boolean {
  const cleaned = stripPythonComments(code);
  return LITESTAR_MARKERS.some((tok) => cleaned.includes(tok));
}

export function normalizeLitestarRoutePath(rawPath: string): string {
  return rawPath.replace(LITESTAR_PARAM_RE, (_full, name: string, kind: string) =>
    kind === 'path' ? `{${name}:path}` : `{${name}}`
  );
}

function parseDecoratorPaths(callBody: string): string[] {
  const trimmed = callBody.trimStart();
  if (!trimmed) return [''];
  const withoutKw = trimmed.startsWith('path')
    ? trimmed.replace(/^path\s*=\s*/, '')
    : trimmed;
  if (withoutKw.startsWith('[')) {
    const closeIdx = withoutKw.indexOf(']');
    const inner = closeIdx > 0 ? withoutKw.slice(1, closeIdx) : '';
    const out: string[] = [];
    QUOTED_STR_RE.lastIndex = 0;
    let qm: RegExpExecArray | null;
    while ((qm = QUOTED_STR_RE.exec(inner)) !== null) {
      out.push(pickAt(qm, 1));
    }
    return out.length > 0 ? out : [''];
  }
  const posM = /^['"]([^'"]*)['"]/.exec(withoutKw);
  if (posM) return [pickAt(posM, 1)];
  const kwM = /\bpath\s*=\s*['"]([^'"]*)['"]/.exec(callBody);
  return kwM ? [pickAt(kwM, 1)] : [''];
}

function parseRouteHttpMethods(callBody: string): string[] {
  const m = /\bhttp_method\s*=\s*(?:\[([^\]]+)\]|HttpMethod\.([a-z]+)|['"]([a-z]+)['"])/i.exec(
    callBody
  );
  if (!m) return ['GET'];
  const single = m[2] || m[3];
  if (single) return [single.toUpperCase()].filter((v) => HTTP_VERBS_SET.has(v));
  const verbs = new Set<string>();
  const inner = pickAt(m, 1);
  for (const hm of inner.matchAll(/HttpMethod\.(GET|POST|PUT|PATCH|DELETE)\b/gi)) {
    verbs.add(pickAt(hm, 1).toUpperCase());
  }
  QUOTED_STR_RE.lastIndex = 0;
  let qm: RegExpExecArray | null;
  while ((qm = QUOTED_STR_RE.exec(inner)) !== null) {
    const v = pickAt(qm, 1).trim().toUpperCase();
    if (HTTP_VERBS_SET.has(v)) verbs.add(v);
  }
  return verbs.size > 0 ? Array.from(verbs) : ['GET'];
}

function parseDefNameAfter(cleaned: string, fromIdx: number): string | null {
  const tail = cleaned.slice(fromIdx, Math.min(cleaned.length, fromIdx + 260));
  const m = /\bdef\s+([A-Za-z_]\w*)\s*\(/.exec(tail);
  return m?.[1] ?? null;
}

interface ControllerSpan {
  readonly name: string;
  readonly pathPrefix: string;
  readonly start: number;
  readonly end: number;
}

function extractControllerPathAttr(body: string): string {
  for (const line of body.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed.startsWith('path')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx < 0) continue;
    const lhs = trimmed.slice(0, eqIdx).trim();
    if (lhs !== 'path' && !lhs.startsWith('path:')) continue;
    const qm = /^['"]([^'"]*)['"]/.exec(trimmed.slice(eqIdx + 1).trim());
    if (qm?.[1] !== undefined) return qm[1];
  }
  return '';
}

function collectControllerSpans(cleaned: string): ControllerSpan[] {
  const spans: ControllerSpan[] = [];
  LITESTAR_CTRL_CLASS_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = LITESTAR_CTRL_CLASS_RE.exec(cleaned)) !== null) {
    const name = pickAt(m, 1);
    const bodyStart = m.index + m[0].length;
    const rest = cleaned.slice(bodyStart);
    const nextTop = /\n(?=\S)/.exec(rest);
    const end = nextTop ? bodyStart + nextTop.index : cleaned.length;
    const body = cleaned.slice(bodyStart, end);
    spans.push({ name, pathPrefix: extractControllerPathAttr(body), start: m.index, end });
  }
  return spans;
}

function collectPythonImports(cleaned: string): Map<string, string> {
  const map = new Map<string, string>();
  PY_FROM_IMPORT_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = PY_FROM_IMPORT_RE.exec(cleaned)) !== null) {
    for (const rawItem of pickAt(m, 2).split(',')) {
      const parts = rawItem.trim().split(' as ');
      const orig = pickAt(parts, 0).trim();
      const local = (parts[1] ?? orig).trim();
      if (/^[A-Za-z_]\w*$/.test(orig) && /^[A-Za-z_]\w*$/.test(local)) {
        map.set(local, orig);
      }
    }
  }
  return map;
}

function parseRouteHandlerSymbols(callBody: string, imports: ReadonlyMap<string, string>): string[] {
  const hm = /\broute_handlers\s*=\s*[[(]([^)\]]+)[)\]]/.exec(callBody);
  if (!hm?.[1]) return [];
  const syms: string[] = [];
  for (const token of pickAt(hm, 1).split(',')) {
    const segs = token.trim().split('.');
    const clean = pickAt(segs, segs.length - 1);
    if (/^[A-Za-z_]\w*$/.test(clean)) {
      syms.push(imports.get(clean) ?? clean);
    }
  }
  return syms;
}

interface RouterNode {
  readonly varName: string;
  readonly pathPrefix: string;
  readonly children: readonly string[];
}

interface LitestarFileCtx {
  readonly relFile: string;
  readonly rawCode: string;
  readonly cleaned: string;
  readonly imports: Map<string, string>;
  readonly controllers: ControllerSpan[];
  readonly routers: RouterNode[];
}

function collectRoutersInFile(cleaned: string, imports: ReadonlyMap<string, string>): RouterNode[] {
  const routers: RouterNode[] = [];
  LITESTAR_ROUTER_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = LITESTAR_ROUTER_RE.exec(cleaned)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    const body = cleaned.slice(openIdx + 1, findMatchingParenEnd(cleaned, openIdx));
    const pathM = /\bpath\s*=\s*['"]([^'"]*)['"]/.exec(body);
    routers.push({
      varName: pickAt(m, 1),
      pathPrefix: pathM?.[1] ?? '',
      children: parseRouteHandlerSymbols(body, imports),
    });
  }
  LITESTAR_APP_RE.lastIndex = 0;
  while ((m = LITESTAR_APP_RE.exec(cleaned)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    const body = cleaned.slice(openIdx + 1, findMatchingParenEnd(cleaned, openIdx));
    const pathM = /\bpath\s*=\s*['"]([^'"]*)['"]/.exec(body);
    if (pathM?.[1]) {
      routers.push({
        varName: '__litestar_app__',
        pathPrefix: pathM[1],
        children: parseRouteHandlerSymbols(body, imports),
      });
    }
  }
  return routers;
}

function resolveHandlerMountPrefixes(contexts: readonly LitestarFileCtx[]): Map<string, string[]> {
  const allRouters = contexts.flatMap((c) => c.routers);
  const parentEdges = new Map<string, Array<{ readonly parent: string; readonly prefix: string }>>();
  for (const r of allRouters) {
    for (const child of r.children) {
      const list = parentEdges.get(child) ?? [];
      list.push({ parent: r.varName, prefix: r.pathPrefix });
      parentEdges.set(child, list);
    }
  }

  const resolve = (sym: string, depth: number): string[] => {
    const edges = parentEdges.get(sym);
    if (!edges || depth > 8) return [''];
    const out: string[] = [];
    for (const edge of edges) {
      const parentPrefs = resolve(edge.parent, depth + 1);
      for (const pp of parentPrefs) {
        out.push(joinUrlPaths(pp, edge.prefix));
      }
    }
    return Array.from(new Set(out));
  };

  const result = new Map<string, string[]>();
  for (const sym of parentEdges.keys()) {
    result.set(sym, resolve(sym, 0));
  }
  return result;
}

function findEnclosingController(
  offset: number,
  indentLen: number,
  controllers: readonly ControllerSpan[]
): ControllerSpan | null {
  if (indentLen === 0) return null;
  return controllers.find((c) => offset > c.start && offset < c.end) ?? null;
}

function emitLitestarDecoratorRoutes(
  input: {
    readonly basePrefixes: readonly string[];
    readonly subPaths: readonly string[];
    readonly verbs: readonly string[];
    readonly relFile: string;
    readonly ignored: boolean;
  },
  out: CertifyBackendRoute[]
): void {
  for (const base of input.basePrefixes) {
    for (const sub of input.subPaths) {
      const fullPath = joinUrlPaths(base, normalizeLitestarRoutePath(sub));
      for (const verb of input.verbs) {
        out.push({ verb, path: fullPath, relFile: input.relFile, ignoredInParity: input.ignored });
      }
    }
  }
}

function scanLitestarFileRoutes(
  ctx: LitestarFileCtx,
  mountMap: ReadonlyMap<string, string[]>,
  out: CertifyBackendRoute[]
): void {
  LITESTAR_DECO_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = LITESTAR_DECO_RE.exec(ctx.cleaned)) !== null) {
    const indentLen = pickAt(m, 1).length;
    const attr = pickAt(m, 2).toLowerCase();
    const openIdx = m.index + m[0].length - 1;
    const endIdx = findMatchingParenEnd(ctx.cleaned, openIdx);
    const body = ctx.cleaned.slice(openIdx + 1, endIdx);
    const ctrl = findEnclosingController(m.index, indentLen, ctx.controllers);
    const ownerSym = ctrl ? ctrl.name : (parseDefNameAfter(ctx.cleaned, endIdx + 1) ?? '');
    const mountPrefixes = mountMap.get(ownerSym) ?? [''];
    const basePrefixes = ctrl
      ? mountPrefixes.map((mp) => joinUrlPaths(mp, ctrl.pathPrefix))
      : mountPrefixes;
    emitLitestarDecoratorRoutes(
      {
        basePrefixes,
        subPaths: parseDecoratorPaths(body),
        verbs: attr === 'route' ? parseRouteHttpMethods(body) : [attr.toUpperCase()],
        relFile: ctx.relFile,
        ignored: hasParityIgnoreNearIndex(ctx.rawCode, m.index),
      },
      out
    );
  }
}

export function extractLitestarRoutesFromFiles(
  projectPath: string,
  backendFiles: readonly string[]
): CertifyBackendRoute[] {
  const contexts: LitestarFileCtx[] = [];
  for (const filePath of backendFiles) {
    if (!filePath.endsWith('.py')) continue;
    const rawCode = readLitestarSourceSafe(filePath);
    if (!rawCode || !isLitestarPythonCode(rawCode)) continue;
    const cleaned = stripPythonComments(rawCode);
    const imports = collectPythonImports(cleaned);
    contexts.push({
      relFile: path.relative(projectPath, filePath),
      rawCode,
      cleaned,
      imports,
      controllers: collectControllerSpans(cleaned),
      routers: collectRoutersInFile(cleaned, imports),
    });
  }
  if (contexts.length === 0) return [];
  const mountMap = resolveHandlerMountPrefixes(contexts);
  const routes: CertifyBackendRoute[] = [];
  for (const ctx of contexts) {
    scanLitestarFileRoutes(ctx, mountMap, routes);
  }
  return routes;
}
