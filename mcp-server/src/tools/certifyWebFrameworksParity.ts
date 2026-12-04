// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { pickAt, reportDebugCatchError } from '../utils/diagnosticFormatter.js';
import {
  hasParityIgnoreNearIndex,
  joinUrlPaths,
  type CertifyBackendRoute,
} from './certifyFrameworkParity.js';

const UTF8 = 'utf8';
const HTTP_VERBS_SET = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
const FLASK_CONVERTER_RE = /<([A-Za-z0-9_:]+)>/g;
const FLASK_MARKER_TOKENS = ['from flask', 'import flask', 'Blueprint(', 'Flask(', '.route(', '.add_url_rule('] as const;
const PY_BLUEPRINT_ASSIGN_RE = /\b([A-Za-z_]\w*)\s*=\s*(?:flask\.)?Blueprint\(/g;
const PY_URL_PREFIX_KW_RE = /\burl_prefix\s*=\s*['"]([^'"]+)['"]/;
const PY_REGISTER_BP_RE = /\bregister_blueprint\(/g;
const PY_FROM_IMPORT_RE = /^[ \t]*from[ \t]+([A-Za-z0-9_.]+)[ \t]+import[ \t]+([^\r\n#]+)/gm;
const PY_ROUTE_DECO_RE = /@([a-z_]\w*)\.(route|get|post|put|patch|delete)\(/gi;
const PY_ADD_URL_RULE_RE = /\b([A-Za-z_]\w*)\.add_url_rule\(/g;
const PY_METHODS_KW_RE = /\bmethods\s*=\s*[[(]([^)\]]+)[)\]]/;
const PY_QUOTED_STR_RE = /['"]([^'"]*)['"]/g;

function readUtf8Safe(filePath: string): string {
  try {
    return fs.existsSync(filePath) && fs.statSync(filePath).isFile()
      ? fs.readFileSync(filePath, UTF8)
      : '';
  } catch (err: unknown) {
    reportDebugCatchError(`certifyWebFrameworksParity.readUtf8Safe(${filePath})`, err);
    return '';
  }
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
  return FLASK_MARKER_TOKENS.some((tok) => code.includes(tok));
}

function findMatchingParenEnd(code: string, openIdx: number): number {
  let depth = 0;
  let quote: string | null = null;
  for (let i = openIdx; i < code.length; i += 1) {
    const ch = code[i] ?? '';
    if (quote !== null) {
      if (ch === '\\') i += 1;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '(') {
      depth += 1;
    } else if (ch === ')') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return Math.min(code.length, openIdx + 240);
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
    const endIdx = findMatchingParenEnd(cleaned, openIdx);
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
      const endIdx = findMatchingParenEnd(ctx.cleaned, openIdx);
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
      const mountPref = prefM?.[1] ?? '';
      const list = mounted.get(canonicalVar) ?? [];
      list.push(mountPref);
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
    const body = ctx.cleaned.slice(openIdx + 1, findMatchingParenEnd(ctx.cleaned, openIdx));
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
    const body = ctx.cleaned.slice(openIdx + 1, findMatchingParenEnd(ctx.cleaned, openIdx));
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

function extractFlaskRoutesFromContext(
  ctx: FlaskFileContext,
  mounted: ReadonlyMap<string, string[]>
): CertifyBackendRoute[] {
  const routes: CertifyBackendRoute[] = [];
  scanFlaskDecorators(ctx, mounted, routes);
  scanFlaskAddUrlRules(ctx, mounted, routes);
  return routes;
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
  return contexts.flatMap((ctx) => extractFlaskRoutesFromContext(ctx, mounted));
}
