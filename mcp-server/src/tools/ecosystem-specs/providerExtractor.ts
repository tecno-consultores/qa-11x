// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { findMatchingDelimEnd } from '../certifyWebFrameworksParity.js';
import { extractLitestarRoutesFromFiles } from '../certifyLitestarParity.js';
import { extractModernJsFileRoutes } from '../certifyModernJsParity.js';
import { hasParityIgnoreNearIndex, stripJsCommentsPreserveLines } from '../certifyFrameworkParity.js';
import { pickAt, reportDebugCatchError } from '../../utils/diagnosticFormatter.js';
import { STATIC_OPENAPI_FILENAMES, STATIC_OPENAPI_SUBDIRS } from './apiDocsDetector.js';
import { extractDotnetProviderArtifacts } from './dotnetExtractor.js';
import { extractPolyglotProviderArtifacts } from './polyglotExtractors.js';
import {
  extractBraceTokens,
  extractNodeEndpointMeta,
  extractOpenApiOpMeta,
  extractPhpEndpointMeta,
  extractPythonEndpointMeta,
  stripRouteQueryOrHash,
} from './endpointMetadataExtractor.js';
import { stripTrailingSlashes } from './envExtractor.js';
import { collectProjectSourceFiles, isSafeRegularFile } from './projectDiscovery.js';
import { extractSchemasAndEnums } from './schemaAndEnumExtractor.js';
import {
  UTF8_ENCODING,
  type DiscoveredProject,
  type DomainEnumSymbol,
  type DomainModelField,
  type DomainModelSymbol,
  type HttpVerb,
  type ProviderEndpoint,
} from './types.js';

const PY_EXTS: ReadonlySet<string> = new Set(['.py']);
const NODE_EXTS: ReadonlySet<string> = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs']);
const PHP_EXTS: ReadonlySet<string> = new Set(['.php']);

const HTTP_VERBS_SET: ReadonlySet<string> = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
const FW_FASTAPI = 'fastapi';
const FW_LITESTAR = 'litestar';
const FW_FLASK = 'flask';
const FW_DJANGO = 'django';
const FW_NODE = 'node-http';
const FW_FASTIFY = 'fastify';
const FW_KOA = 'koa';
const FW_HONO = 'hono';
const FW_NUXT = 'nuxt-nitro';
const FW_NEXTJS = 'nextjs';
const FW_SVELTEKIT = 'sveltekit';
const FW_ASTRO = 'astro';
const FW_REMIX = 'remix';
const FW_TANSTACK = 'tanstack-start';
const FW_NESTJS = 'nestjs';
const FW_PHP = 'php';
const FW_OPENAPI = 'openapi';

const PARAM_PLACEHOLDER = '{param}';
const TEMPLATE_PARAM_RE = /\$\{[^}]+\}/g;
const ANGLE_PARAM_SEG_RE = /^<[A-Za-z0-9_:-]+>$/;
const COLON_PARAM_SEG_RE = /^:[A-Za-z_][A-Za-z0-9_-]*\??$/;
const MULTI_SLASH_RE = /\/{2,}/g;
const FIRST_QUOTED_STR_RE = /['"]([^'"]*)['"]/;

const PY_ROUTER_ASSIGN_RE = /\b([A-Za-z_]\w*)\s*=\s*(?:APIRouter|Blueprint)\(/;
const PY_BLUEPRINT_CTOR_RE = /\b([A-Za-z_]\w*)\s*=\s*(?:flask\.)?(?:Blueprint|Flask)\(/;
const PY_PREFIX_KW_RE = /\b(?:url_)?prefix\s*=\s*['"]([^'"]+)['"]/;
const PY_INCLUDE_CALL_RE = /\b(?:include_router|register_blueprint)\(\s*([\w.]+)/;
const PY_FROM_IMPORT_RE = /^\s*from\s+([\w.]+)\s+import\s+([A-Za-z_]\w*)/;
const PY_IMPORT_AS_RE = /\bas\s+([A-Za-z_]\w*)/;
const PY_DECORATOR_HEAD_RE = /^@([a-z_]\w*)\.(get|post|put|patch|delete|route)\(/i;
const PY_METHODS_KW_RE = /\bmethods\s*=\s*[[(]([^)\]]+)[\])]/;
const PY_MODEL_CLASS_RE =
  /^\s*class\s+([A-Z]\w*)\s*\(([^)\r\n]{1,120})\)/;
const PY_MODEL_BASE_RE =
  /\b(?:BaseModel|SQLModel|Base|TypedDict|DeclarativeBase|models\.Model|Model|AbstractUser|Serializer|ModelSerializer)\b/;
const PY_DATACLASS_NAME_RE = /^\s*class\s+([A-Z]\w*)\b/;

const NODE_ROUTE_RE =
  /\b(app|router|fastify|server|[a-z_$][\w$]*(?:router|_router))\.(get|post|put|patch|delete)\(\s*['"`]([^'"`\r\n]+)['"`]/i;
const NODE_ROUTE_GENERIC_RE =
  /\b(app|router|fastify|server)\.(get|post|put|patch|delete)<[^>\r\n]{1,160}>\(\s*['"`]([^'"`\r\n]+)['"`]/i;
const NODE_GENERIC_ROUTE_RE =
  /\b([a-z_$][\w$]*)\.(get|post|put|patch|delete)\(\s*['"`]([^'"`\r\n]+)['"`]/i;
const NODE_GENERIC_ROUTE_TYPED_RE =
  /\b([a-z_$][\w$]*)\.(get|post|put|patch|delete)<[^>\r\n]{1,160}>\(\s*['"`]([^'"`\r\n]+)['"`]/i;
const NODE_ROUTER_CTOR_RE =
  /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*new\s+(?:Hono|OpenAPIHono|(?:Koa)?Router)\b/;
const NODE_FASTIFY_CTOR_RE =
  /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:Fastify|fastify)\s*\(/;
const NODE_FASTIFY_INSTANCE_PARAM_RE = /\b([A-Za-z_$][\w$]*)\s*:\s*FastifyInstance\b/g;
const NODE_FASTIFY_REGISTER_RE = /\b[A-Za-z_$][\w$]*\.register\s*\(/;
const NODE_REGISTER_FIRST_ARG_RE = /\.register\s*\(\s*([A-Za-z_$][\w$]*)\s*(?:,|\)|$)/;
const NODE_INLINE_PARAM_PAREN_RE = /^\(\s*([A-Za-z_$][\w$]*)/;
const NODE_PREFIX_PROP_RE = /\bprefix\s*:\s*['"`]([^'"`\r\n]+)['"`]/;
const NODE_AUTO_PREFIX_RE = /\bexport\s+(?:const|let|var)\s+autoPrefix\s*=\s*['"`]([^'"`\r\n]+)['"`]/;
const NODE_INLINE_KEYWORDS: ReadonlySet<string> = new Set(['async', 'function']);
const NODE_USE_PREFIX_RE =
  /\b(?:app|router)\.(?:use|route)\(\s*['"`](\/[^'"`\r\n]+)['"`]\s*,\s*([A-Za-z_$][\w$]*)/;
const NODE_KOA_CTOR_PREFIX_RE =
  /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*new\s+(?:Koa)?Router\([^)\n]*\bprefix\s*:\s*['"`]([^'"`\r\n]+)['"`]/;
const NODE_KOA_PREFIX_CALL_RE = /\b([A-Za-z_$][\w$]*)\.prefix\(\s*['"`]([^'"`\r\n]+)['"`]\s*\)/;
const NODE_HONO_BASEPATH_RE =
  /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\.basePath\(\s*['"`]([^'"`\r\n]+)['"`]\s*\)/;
const NODE_HONO_CREATE_ROUTE_VAR_RE =
  /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*createRoute\(/;
const NODE_HONO_OPENAPI_CALL_RE = /\b([A-Za-z_$][\w$]*)\.openapi\(/;
const NODE_CHAIN_VERB_RE = /\.(get|post|put|patch|delete)\(\s*['"`]([^'"`\r\n]+)['"`]/gi;
const NODE_OBJ_METHOD_RE = /\bmethod\s*:\s*['"`](get|post|put|patch|delete)['"`]/i;
const NODE_OBJ_PATH_RE = /\bpath\s*:\s*['"`]([^'"`\r\n]*)['"`]/;
const NODE_OBJ_VERSION_RE = /\bversion\s*:\s*['"`]([^'"`\r\n]+)['"`]/;
const NODE_NITRO_HANDLER_RE = /\b(?:defineEventHandler|eventHandler)\(/;
const NODE_NITRO_VERB_SUFFIX_RE = /\.(get|post|put|patch|delete)$/i;
const NODE_IMPORT_DEFAULT_RE = /^\s*import\s+([A-Za-z_$][\w$]*)\s+from\s+['"]([^'"]+)['"]/;
const NODE_IMPORT_NAMED_RE = /^\s*import\s*\{([^}\r\n]{1,200})\}\s*from\s+['"]([^'"]+)['"]/;
const NEST_GLOBAL_PREFIX_RE = /\bsetGlobalPrefix\(\s*['"`]([^'"`\r\n]+)['"`]/;
const FASTIFY_ROUTE_OBJ_HEAD_RE = /\b([A-Za-z_$][\w$]*)\.route\s*\(\s*\{/;
const FASTIFY_METHOD_SINGLE_RE = /\bmethod\s*:\s*['"`]([A-Za-z]+)['"`]/;
const FASTIFY_METHOD_ARRAY_RE = /\bmethod\s*:\s*\[([^\]]{1,120})\]/;
const FASTIFY_URL_RE = /\burl\s*:\s*['"`]([^'"`\r\n]+)['"`]/;
const NEST_CONTROLLER_RE = /^@Controller\(\s*['"`]([^'"`]*)['"`]\s*\)/;
const NEST_CONTROLLER_OBJ_RE = /^@Controller\(\s*\{/;
const NEST_CONTROLLER_EMPTY_RE = /^@Controller\(\s*\)/;
const NEST_VERSION_DECO_RE = /^@Version\(\s*['"`]([^'"`\r\n]+)['"`]\s*\)/;
const NEST_METHOD_HEAD_RE = /^@(Get|Post|Put|Patch|Delete)\(/;
const NEST_METHOD_ARG_RE = /\(\s*['"`]([^'"`]*)['"`]\s*\)/;
const NODE_EXPORT_TYPE_RE = /^export\s+(?:interface|type|class)\s+([A-Z]\w*)\b/;
const NODE_ZOD_SCHEMA_RE = /^const\s+([A-Z]\w*)\s*=\s*z\.object\(/;

const PHP_ROUTE_STATIC_RE = /\bRoute::(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]/i;
const PHP_ROUTE_CHAIN_VERB_RE = /->\s*(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]/i;
const PHP_ROUTE_API_RES_RE = /(?:\bRoute::|->\s*)(?:apiResource|resource)\(\s*['"]([^'"]+)['"]/i;
const PHP_ROUTE_PLURAL_RES_RE = /(?:\bRoute::|->\s*)(?:apiResources|resources)\(\s*\[([^\]]+)\]/i;
const PHP_ROUTE_PREFIX_RE = /\bprefix\(\s*['"]([^'"]+)['"]\)/;
const PHP_SLIM_ROUTE_RE = /\$(?:app|router|group)->(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]/i;
const PHP_ATTR_ROUTE_PATH_RE = /#\[Route\(\s*['"]([^'"]+)['"]/;
const PHP_ATTR_METHODS_RE = /\bmethods\s*:\s*\[([^\]]+)\]/;
const PHP_MODEL_CLASS_RE = /^class\s+([A-Z]\w*)\s+extends\s+Model\b/;

const YAML_PATH_KEY_RE = /^(\s{2,4})(['"]?)(\/[^'"\s:]+)\2\s*:\s*$/;
const YAML_VERB_KEY_RE = /^(\s{4,8})(get|post|put|patch|delete)\s*:\s*$/i;
const YAML_SCHEMA_KEY_RE = /^\s{4}([A-Z]\w*)\s*:\s*$/;
const QUOTED_VERB_RE = /['"]([A-Za-z]+)['"]/g;

export function toHttpVerb(raw: string): HttpVerb | null {
  const upper = raw.trim().toUpperCase();
  return HTTP_VERBS_SET.has(upper) ? (upper as HttpVerb) : null;
}

function stripLeadingSlashes(input: string): string {
  let start = 0;
  while (start < input.length && input[start] === '/') start += 1;
  return input.slice(start);
}

export function joinRoutePaths(prefix: string, subPath: string): string {
  const cleanPrefix = stripTrailingSlashes(prefix.trim());
  const cleanSub = subPath.trim();
  if (!cleanPrefix) return cleanSub.startsWith('/') ? cleanSub : `/${cleanSub}`;
  const leadingPrefix = cleanPrefix.startsWith('/') ? cleanPrefix : `/${cleanPrefix}`;
  if (!cleanSub || cleanSub === '/') return leadingPrefix;
  const combined = `${leadingPrefix}/${stripLeadingSlashes(cleanSub)}`;
  return combined.replace(MULTI_SLASH_RE, '/');
}

function replaceBraceSpansWithPlaceholder(seg: string): string {
  const tokens = extractBraceTokens(seg);
  if (tokens.length === 0) return seg;
  let out = '';
  let cursor = 0;
  for (const tok of tokens) {
    out += seg.slice(cursor, tok.start) + PARAM_PLACEHOLDER;
    cursor = tok.end + 1;
  }
  return out + seg.slice(cursor);
}

function normalizePathSegment(seg: string): string {
  if (seg.includes('{')) return replaceBraceSpansWithPlaceholder(seg);
  if (ANGLE_PARAM_SEG_RE.test(seg) || COLON_PARAM_SEG_RE.test(seg)) {
    return PARAM_PLACEHOLDER;
  }
  return seg;
}

export function normalizeEndpointPath(rawPath: string): string {
  const withoutQuery = stripRouteQueryOrHash(rawPath).trim();
  if (!withoutQuery) return '/';
  const withLead = (withoutQuery.startsWith('/') ? withoutQuery : `/${withoutQuery}`).replace(
    TEMPLATE_PARAM_RE,
    PARAM_PLACEHOLDER
  );
  const parameterized = withLead
    .split('/')
    .map(normalizePathSegment)
    .join('/')
    .replace(MULTI_SLASH_RE, '/');
  return parameterized.length > 1 ? stripTrailingSlashes(parameterized) || '/' : parameterized;
}

function readSourceLines(projectAbs: string, relFile: string): string[] {
  try {
    return fs.readFileSync(path.join(projectAbs, relFile), UTF8_ENCODING).split(/\r?\n/);
  } catch (err: unknown) {
    reportDebugCatchError(`providerExtractor.readSourceLines(${relFile})`, err);
    return [];
  }
}

interface ProviderCollector {
  readonly projectSlug: string;
  readonly endpoints: ProviderEndpoint[];
  readonly models: DomainModelSymbol[];
  readonly seenEndpoints: Set<string>;
  readonly seenModels: Set<string>;
}

function pushEndpoint(collector: ProviderCollector, item: Omit<ProviderEndpoint, 'project_slug' | 'normalized_path'>): void {
  const normalized = normalizeEndpointPath(item.path);
  const key = `${item.method}:${normalized}:${item.source_kind}`;
  if (collector.seenEndpoints.has(key)) return;
  collector.seenEndpoints.add(key);
  collector.endpoints.push({
    project_slug: collector.projectSlug,
    ...item,
    normalized_path: normalized,
  });
}

function pushModel(collector: ProviderCollector, item: Omit<DomainModelSymbol, 'project_slug'>): void {
  const key = `${item.name}:${item.file}`;
  if (collector.seenModels.has(key)) return;
  collector.seenModels.add(key);
  collector.models.push({ project_slug: collector.projectSlug, ...item });
}

function joinCallWindow(lines: readonly string[], startIdx: number): string {
  const end = Math.min(lines.length, startIdx + 5);
  const parts: string[] = [];
  for (let j = startIdx; j < end; j += 1) {
    const seg = (lines[j] ?? '').trim();
    parts.push(seg);
    if (seg.includes(')')) break;
  }
  return parts.join(' ');
}

function propagatePrefixHops(
  directEdges: ReadonlyArray<readonly [string, string, string]>
): Map<string, string> {
  const resolved = new Map<string, string>();
  for (let pass = 0; pass < 3; pass += 1) {
    for (const [parentFile, childTarget, edgePref] of directEdges) {
      const parentPref = resolved.get(parentFile) ?? '';
      resolved.set(childTarget, parentPref ? joinRoutePaths(parentPref, edgePref) : edgePref);
    }
  }
  return resolved;
}

function resolvePythonModuleToRelFile(
  modulePath: string,
  importerRel: string,
  pyFilesSet: ReadonlySet<string>
): string | null {
  let dotCount = 0;
  while (dotCount < modulePath.length && modulePath[dotCount] === '.') dotCount += 1;
  if (dotCount > 0) {
    const upCount = Math.max(0, dotCount - 1);
    let baseDir = path.posix.dirname(importerRel);
    for (let u = 0; u < upCount; u += 1) baseDir = path.posix.dirname(baseDir);
    const tail = modulePath.slice(dotCount).replace(/\./g, '/');
    const relCand = tail ? path.posix.join(baseDir, `${tail}.py`) : path.posix.join(baseDir, '__init__.py');
    if (pyFilesSet.has(relCand)) return relCand;
  }
  const asPath = modulePath.replace(/\./g, '/');
  for (const cand of [`${asPath}.py`, `src/${asPath}.py`, `app/${asPath}.py`, `${asPath}/__init__.py`]) {
    if (pyFilesSet.has(cand)) return cand;
  }
  for (const file of pyFilesSet) {
    if (file.endsWith(`/${asPath}.py`)) return file;
  }
  return null;
}

function collectPythonImportTargets(
  lines: readonly string[],
  importerRel: string,
  pyFilesSet: ReadonlySet<string>
): Map<string, string> {
  const aliasToTarget = new Map<string, string>();
  for (const line of lines) {
    const imp = PY_FROM_IMPORT_RE.exec(line);
    if (!imp?.[1] || !imp[2]) continue;
    const submoduleExpr = imp[1].endsWith('.') ? `${imp[1]}${imp[2]}` : `${imp[1]}.${imp[2]}`;
    const resolvedFile =
      resolvePythonModuleToRelFile(submoduleExpr, importerRel, pyFilesSet) ??
      resolvePythonModuleToRelFile(imp[1], importerRel, pyFilesSet);
    const fallbackStem = imp[2] !== 'router' ? imp[2] : imp[1].split('.').filter(Boolean).pop();
    const targetKey = resolvedFile ?? fallbackStem;
    if (!targetKey) continue;
    const asMatch = PY_IMPORT_AS_RE.exec(line.slice(imp.index + imp[0].length));
    aliasToTarget.set(asMatch?.[1] ?? imp[2], targetKey);
  }
  return aliasToTarget;
}

function collectDjangoLineIncludes(
  line: string,
  relFile: string,
  pyFilesSet: ReadonlySet<string>
): Array<readonly [string, string, string]> {
  const out: Array<readonly [string, string, string]> = [];
  const djIncRe = /\b(?:re_)?path\(\s*r?['"]([^'"]*)['"]\s*,\s*include\(\s*['"]([^'"]+)['"]/g;
  let djInc: RegExpExecArray | null;
  while ((djInc = djIncRe.exec(line)) !== null) {
    if (djInc[1] !== undefined && djInc[2]) {
      const modRel =
        resolvePythonModuleToRelFile(djInc[2], relFile, pyFilesSet) ??
        `${djInc[2].replace(/\./g, '/')}.py`;
      out.push([relFile, modRel, djInc[1]]);
    }
  }
  return out;
}

function collectFilePyIncludeLinks(
  lines: readonly string[],
  relFile: string,
  aliasToTarget: ReadonlyMap<string, string>,
  pyFilesSet: ReadonlySet<string>
): Array<readonly [string, string, string]> {
  const links: Array<readonly [string, string, string]> = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? '';
    if (line.includes('include_router(') || line.includes('register_blueprint(')) {
      const snippet = joinCallWindow(lines, i);
      const inc = PY_INCLUDE_CALL_RE.exec(snippet);
      const pref = inc ? PY_PREFIX_KW_RE.exec(snippet) : null;
      if (inc?.[1] && pref?.[1]) {
        const token = inc[1].split('.')[0] ?? inc[1];
        links.push([relFile, aliasToTarget.get(token) ?? token, pref[1]]);
      }
    }
    links.push(...collectDjangoLineIncludes(line, relFile, pyFilesSet));
  }
  return links;
}

export function collectPythonGlobalPrefixes(
  projectAbs: string,
  pyFiles: readonly string[]
): Map<string, string> {
  const pyFilesSet = new Set<string>(pyFiles);
  const directLinks: Array<readonly [string, string, string]> = [];
  for (const relFile of pyFiles) {
    const lines = readSourceLines(projectAbs, relFile);
    const aliasToTarget = collectPythonImportTargets(lines, relFile, pyFilesSet);
    directLinks.push(...collectFilePyIncludeLinks(lines, relFile, aliasToTarget, pyFilesSet));
  }
  return propagatePrefixHops(directLinks);
}

function parseQuotedMethods(rawList: string): HttpVerb[] {
  const verbs: HttpVerb[] = [];
  QUOTED_VERB_RE.lastIndex = 0;
  let m = QUOTED_VERB_RE.exec(rawList);
  while (m !== null) {
    const v = toHttpVerb(m[1] ?? '');
    if (v) verbs.push(v);
    m = QUOTED_VERB_RE.exec(rawList);
  }
  return verbs.length > 0 ? verbs : ['GET'];
}

interface PyScanState {
  readonly relFile: string;
  readonly outerPrefix: string;
  readonly localPrefixes: Map<string, string>;
  readonly flaskVars: Set<string>;
  readonly djangoViewVerbs: ReadonlyMap<string, readonly HttpVerb[]>;
  readonly collector: ProviderCollector;
  sawDataclass: boolean;
}

export function resolvePythonCombinedPrefix(outerPrefix: string, localPref: string): string {
  if (outerPrefix && !localPref.startsWith(outerPrefix)) {
    return joinRoutePaths(outerPrefix, localPref);
  }
  return localPref || outerPrefix;
}

function scanPythonAddApiRoute(line: string, lineNo: number, state: PyScanState): void {
  const isAddUrlRule = line.includes('add_url_rule(');
  const idx = isAddUrlRule ? line.indexOf('add_url_rule(') : line.indexOf('add_api_route(');
  if (idx === -1) return;
  const tail = line.slice(idx + (isAddUrlRule ? 13 : 14));
  const pathMatch = FIRST_QUOTED_STR_RE.exec(tail);
  if (!pathMatch?.[1]) return;
  const methodsMatch = PY_METHODS_KW_RE.exec(tail);
  if (!isAddUrlRule && !methodsMatch?.[1]) return;
  const verbs = methodsMatch?.[1] ? parseQuotedMethods(methodsMatch[1]) : (['GET'] as HttpVerb[]);
  for (const verb of verbs) {
    pushEndpoint(state.collector, {
      method: verb,
      path: joinRoutePaths(state.outerPrefix, pathMatch[1]),
      framework: isAddUrlRule ? FW_FLASK : FW_FASTAPI,
      source_kind: 'code',
      file: state.relFile,
      line: lineNo,
    });
  }
}

function normalizeDjangoPatternSubpath(raw: string): string {
  let start = 0;
  while (start < raw.length && raw[start] === '^') start += 1;
  let end = raw.length;
  while (end > start && raw[end - 1] === '$') end -= 1;
  const trimmed = raw.slice(start, end);
  let out = '';
  let cursor = 0;
  while (cursor < trimmed.length) {
    const open = trimmed.indexOf('<', cursor);
    const close = open >= 0 ? trimmed.indexOf('>', open + 1) : -1;
    if (open === -1 || close === -1) {
      out += trimmed.slice(cursor);
      break;
    }
    out += trimmed.slice(cursor, open);
    const inner = trimmed.slice(open + 1, close).trim();
    const parts = inner.split(':');
    const name = parts[parts.length - 1] ?? '';
    out += /^[A-Za-z_]\w*$/.test(name) ? `{${name}}` : trimmed.slice(open, close + 1);
    cursor = close + 1;
  }
  return out;
}

const PY_API_VIEW_VERBS_RE = /@api_view\(\s*\[([^\]]*)\]\s*\)/;
const PY_DEF_NAME_RE = /^def\s+([A-Za-z_]\w*)\s*\(/;
const PY_CBV_CLASS_RE = /^class\s+([A-Z]\w*)\s*\(([^)]+)\)\s*:/;

interface DjangoViewVerbAcc {
  pendingApiVerbs: HttpVerb[] | null;
  currentClass: string | null;
  readonly out: Map<string, HttpVerb[]>;
}

function stripLeadingAsyncKeyword(trimmed: string): string {
  return trimmed.startsWith('async ') ? trimmed.slice(6).trimStart() : trimmed;
}

function recordCbvMethodVerb(line: string, acc: DjangoViewVerbAcc): void {
  if (!acc.currentClass || !/^\s/.test(line)) return;
  const defM = PY_DEF_NAME_RE.exec(stripLeadingAsyncKeyword(line.trim()));
  const verb = defM?.[1] ? toHttpVerb(defM[1]) : null;
  if (!verb) return;
  const list = acc.out.get(acc.currentClass) ?? [];
  if (!list.includes(verb)) list.push(verb);
  acc.out.set(acc.currentClass, list);
}

function stepDjangoViewVerbLine(line: string, acc: DjangoViewVerbAcc): void {
  const trimmed = line.trim();
  const apiM = PY_API_VIEW_VERBS_RE.exec(trimmed);
  if (apiM?.[1] !== undefined) {
    acc.pendingApiVerbs = parseQuotedMethods(apiM[1]);
    return;
  }
  const defM = PY_DEF_NAME_RE.exec(stripLeadingAsyncKeyword(trimmed));
  if (defM?.[1] && acc.pendingApiVerbs) {
    acc.out.set(defM[1], acc.pendingApiVerbs);
    acc.pendingApiVerbs = null;
    return;
  }
  if (trimmed && !trimmed.startsWith('@') && !trimmed.startsWith('#')) {
    acc.pendingApiVerbs = null;
  }
  const clsM = PY_CBV_CLASS_RE.exec(line);
  if (clsM?.[1]) {
    acc.currentClass = clsM[1];
    return;
  }
  if (acc.currentClass && line.length > 0 && !/^\s/.test(line)) {
    acc.currentClass = null;
  }
  recordCbvMethodVerb(line, acc);
}

function indexDjangoViewVerbsInLines(
  lines: readonly string[],
  out: Map<string, HttpVerb[]>
): void {
  const acc: DjangoViewVerbAcc = { pendingApiVerbs: null, currentClass: null, out };
  for (const line of lines) {
    stepDjangoViewVerbLine(line, acc);
  }
}

function collectDjangoProjectViewVerbs(
  projectAbs: string,
  pyFiles: readonly string[]
): Map<string, readonly HttpVerb[]> {
  const map = new Map<string, HttpVerb[]>();
  for (const relFile of pyFiles) {
    const lines = readSourceLines(projectAbs, relFile);
    indexDjangoViewVerbsInLines(lines, map);
  }
  return map;
}

function resolveDjangoTargetVerbs(
  rawTarget: string,
  djangoViewVerbs: ReadonlyMap<string, readonly HttpVerb[]>
): readonly HttpVerb[] {
  const noAsView = rawTarget.endsWith('.as_view') ? rawTarget.slice(0, -'.as_view'.length) : rawTarget;
  const parts = noAsView.split('.');
  const sym = parts[parts.length - 1] ?? '';
  const found = djangoViewVerbs.get(sym);
  return found && found.length > 0 ? found : ['GET'];
}

function scanDjangoUrlLine(line: string, lineNo: number, state: PyScanState): void {
  if (!state.relFile.endsWith('urls.py')) return;
  const regM = /\b\w+\.register\(\s*r?['"]([^'"]+)['"]/.exec(line);
  if (regM?.[1]) {
    const base = joinRoutePaths(state.outerPrefix, regM[1]);
    const item = joinRoutePaths(base, '{id}');
    const drfOps: ReadonlyArray<readonly [HttpVerb, string]> = [
      ['GET', base],
      ['POST', base],
      ['GET', item],
      ['PUT', item],
      ['PATCH', item],
      ['DELETE', item],
    ];
    for (const [method, p] of drfOps) {
      pushEndpoint(state.collector, {
        method,
        path: p,
        framework: FW_DJANGO,
        source_kind: 'code',
        file: state.relFile,
        line: lineNo,
      });
    }
    return;
  }
  const pathRe = /\b(?:re_)?path\(\s*r?['"]([^'"]*)['"]\s*,\s*(?!include\b)([A-Za-z_][\w.]*)/g;
  let pathM: RegExpExecArray | null;
  while ((pathM = pathRe.exec(line)) !== null) {
    if (!pathM[2]?.includes('admin.site')) {
      const normSub = normalizeDjangoPatternSubpath(pathM[1] ?? '');
      const fullPath = joinRoutePaths(state.outerPrefix, normSub);
      const verbs = resolveDjangoTargetVerbs(pathM[2] ?? '', state.djangoViewVerbs);
      for (const method of verbs) {
        pushEndpoint(state.collector, {
          method,
          path: fullPath,
          framework: FW_DJANGO,
          source_kind: 'code',
          file: state.relFile,
          line: lineNo,
        });
      }
    }
  }
}

function resolvePythonDecoratorVerbs(rawAttr: string, tail: string): HttpVerb[] {
  if (rawAttr === 'route') {
    const methodsMatch = PY_METHODS_KW_RE.exec(tail);
    return methodsMatch?.[1] ? parseQuotedMethods(methodsMatch[1]) : ['GET'];
  }
  const single = toHttpVerb(rawAttr);
  return single ? [single] : [];
}

function scanPythonDecoratorRoute(
  lines: readonly string[],
  lineIdx: number,
  trimmed: string,
  state: PyScanState
): void {
  const decHead = PY_DECORATOR_HEAD_RE.exec(trimmed);
  if (!decHead?.[1] || !decHead[2]) return;
  const rawAttr = decHead[2].toLowerCase();
  const tail = joinCallWindow(lines, lineIdx).slice(decHead[0].length);
  const pathMatch = FIRST_QUOTED_STR_RE.exec(tail);
  if (!pathMatch) return;
  const verbs = resolvePythonDecoratorVerbs(rawAttr, tail);
  const combinedPref = resolvePythonCombinedPrefix(
    state.outerPrefix,
    state.localPrefixes.get(decHead[1]) ?? ''
  );
  const fullPath = joinRoutePaths(combinedPref, pathMatch[1] ?? '/');
  const meta = extractPythonEndpointMeta(lines, lineIdx, fullPath);
  const framework = rawAttr === 'route' || state.flaskVars.has(decHead[1]) ? FW_FLASK : FW_FASTAPI;
  for (const verb of verbs) {
    pushEndpoint(state.collector, {
      method: verb,
      path: fullPath,
      framework,
      source_kind: 'code',
      file: state.relFile,
      line: lineIdx + 1,
      ...meta,
    });
  }
}

function scanPythonRouteLine(lines: readonly string[], lineIdx: number, state: PyScanState): void {
  const line = lines[lineIdx] ?? '';
  const lineNo = lineIdx + 1;
  const bpCtor = PY_BLUEPRINT_CTOR_RE.exec(line);
  if (bpCtor?.[1]) state.flaskVars.add(bpCtor[1]);
  const routerAssign = PY_ROUTER_ASSIGN_RE.exec(line);
  if (routerAssign?.[1]) {
    const routerPref = PY_PREFIX_KW_RE.exec(joinCallWindow(lines, lineIdx));
    if (routerPref?.[1]) state.localPrefixes.set(routerAssign[1], routerPref[1]);
  }
  scanPythonDecoratorRoute(lines, lineIdx, line.trim(), state);
  scanPythonAddApiRoute(line, lineNo, state);
  scanDjangoUrlLine(line, lineNo, state);
}

function scanPythonModelLine(line: string, trimmed: string, lineNo: number, state: PyScanState): void {
  if (trimmed.startsWith('@dataclass')) {
    state.sawDataclass = true;
    return;
  }
  const modelMatch = PY_MODEL_CLASS_RE.exec(line);
  if (modelMatch?.[1] && modelMatch[2] && PY_MODEL_BASE_RE.test(modelMatch[2])) {
    pushModel(state.collector, { name: modelMatch[1], kind: 'python-model', file: state.relFile, line: lineNo });
  } else if (state.sawDataclass) {
    const dcMatch = PY_DATACLASS_NAME_RE.exec(line);
    if (dcMatch?.[1]) {
      pushModel(state.collector, { name: dcMatch[1], kind: 'dataclass', file: state.relFile, line: lineNo });
    }
  }
  state.sawDataclass = false;
}

interface PythonFileScanCtx {
  readonly projectAbs: string;
  readonly relFile: string;
  readonly globalPrefixes: ReadonlyMap<string, string>;
  readonly djangoViewVerbs: ReadonlyMap<string, readonly HttpVerb[]>;
  readonly collector: ProviderCollector;
}

function scanPythonFile(ctx: PythonFileScanCtx): void {
  const lines = readSourceLines(ctx.projectAbs, ctx.relFile);
  const fileStem = path.basename(ctx.relFile, '.py');
  const state: PyScanState = {
    relFile: ctx.relFile,
    outerPrefix: ctx.globalPrefixes.get(ctx.relFile) ?? ctx.globalPrefixes.get(fileStem) ?? '',
    localPrefixes: new Map<string, string>(),
    flaskVars: new Set<string>(),
    djangoViewVerbs: ctx.djangoViewVerbs,
    collector: ctx.collector,
    sawDataclass: false,
  };
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? '';
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    scanPythonRouteLine(lines, i, state);
    scanPythonModelLine(line, trimmed, i + 1, state);
  }
}

interface NodeProjectPrefixes {
  readonly globalNestPrefix: string;
  readonly routerFilePrefixes: ReadonlyMap<string, string>;
  readonly fastifyMountedFiles: ReadonlySet<string>;
}

interface InlineRegisterLineBlock {
  readonly startLine: number;
  readonly endLine: number;
  readonly prefix: string;
  readonly param: string;
}

interface NodeScanState {
  controllerPrefix: string;
  controllerVersion: string;
  pendingMethodVersion: string;
  readonly outerFilePrefix: string;
  readonly autoPrefix: string;
  readonly globalNestPrefix: string;
  readonly localMountPrefixes: Map<string, string>;
  readonly knownRouteReceivers: Set<string>;
  readonly inlineRegisterBlocks: readonly InlineRegisterLineBlock[];
  readonly honoCreateRoutes: Map<string, readonly [HttpVerb, string]>;
  readonly frameworkHint: string;
  readonly collector: ProviderCollector;
}

function resolveNodeRelativeImport(
  importerRel: string,
  specifier: string,
  nodeFilesSet: ReadonlySet<string>
): string | null {
  const baseNoExt = path.posix
    .normalize(path.posix.join(path.posix.dirname(importerRel), specifier))
    .replace(/\.[cm]?[jt]s$/, '');
  for (const ext of ['.ts', '.js', '.mts', '.mjs', '/index.ts', '/index.js']) {
    const cand = `${baseNoExt}${ext}`;
    if (nodeFilesSet.has(cand)) return cand;
  }
  return null;
}

function addNamedImportSymbols(
  clause: string,
  target: string,
  imports: Map<string, string>
): void {
  for (const part of clause.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const asMatch = /\bas\s+([A-Za-z_$][\w$]*)/.exec(trimmed);
    const sym = asMatch?.[1] ?? /^([A-Za-z_$][\w$]*)/.exec(trimmed)?.[1];
    if (sym) imports.set(sym, target);
  }
}

function collectNodeFileImports(
  lines: readonly string[],
  importerRel: string,
  nodeFilesSet: ReadonlySet<string>
): Map<string, string> {
  const imports = new Map<string, string>();
  for (const line of lines) {
    const defM = NODE_IMPORT_DEFAULT_RE.exec(line);
    if (defM?.[1] && defM[2]?.startsWith('.')) {
      const target = resolveNodeRelativeImport(importerRel, defM[2], nodeFilesSet) ?? path.posix.basename(defM[2]).replace(/\.[cm]?[jt]s$/, '');
      if (target) imports.set(defM[1], target);
      continue;
    }
    const namedM = NODE_IMPORT_NAMED_RE.exec(line);
    if (namedM?.[1] && namedM[2]?.startsWith('.')) {
      const target = resolveNodeRelativeImport(importerRel, namedM[2], nodeFilesSet) ?? path.posix.basename(namedM[2]).replace(/\.[cm]?[jt]s$/, '');
      if (target) addNamedImportSymbols(namedM[1], target, imports);
    }
  }
  return imports;
}

function scanFastifyRegisterMount(
  lines: readonly string[],
  lineIdx: number,
  relFile: string,
  imports: ReadonlyMap<string, string>
): { readonly mount: readonly [string, string, string]; readonly targetKey: string } | null {
  const line = lines[lineIdx] ?? '';
  if (!NODE_FASTIFY_REGISTER_RE.test(line)) return null;
  const snippet = joinCallWindow(lines, lineIdx);
  const sym = NODE_REGISTER_FIRST_ARG_RE.exec(snippet)?.[1] ?? '';
  if (!sym || NODE_INLINE_KEYWORDS.has(sym)) return null;
  const targetKey = imports.get(sym);
  if (!targetKey) return null;
  const pref = NODE_PREFIX_PROP_RE.exec(snippet)?.[1] ?? '';
  return { mount: [relFile, targetKey, pref ? joinRoutePaths('/', pref) : ''], targetKey };
}

function scanFileNodeMounts(
  lines: readonly string[],
  relFile: string,
  imports: ReadonlyMap<string, string>
): {
  readonly nestPrefix?: string;
  readonly mounts: Array<readonly [string, string, string]>;
  readonly fastifyTargets: string[];
} {
  let nestPrefix: string | undefined;
  const mounts: Array<readonly [string, string, string]> = [];
  const fastifyTargets: string[] = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? '';
    const nestPref = NEST_GLOBAL_PREFIX_RE.exec(line);
    if (nestPref?.[1] && !nestPrefix) {
      nestPrefix = joinRoutePaths('/', nestPref[1]);
    }
    const useMatch = NODE_USE_PREFIX_RE.exec(line);
    const targetKey = useMatch?.[2] ? imports.get(useMatch[2]) : undefined;
    if (useMatch?.[1] && targetKey) {
      mounts.push([relFile, targetKey, useMatch[1]]);
    }
    const fastifyMount = scanFastifyRegisterMount(lines, i, relFile, imports);
    if (fastifyMount) {
      mounts.push(fastifyMount.mount);
      fastifyTargets.push(fastifyMount.targetKey);
    }
  }
  return { ...(nestPrefix ? { nestPrefix } : {}), mounts, fastifyTargets };
}

function collectNodeProjectPrefixes(
  projectAbs: string,
  nodeFiles: readonly string[]
): NodeProjectPrefixes {
  const nodeFilesSet = new Set<string>(nodeFiles);
  let globalNestPrefix = '';
  const directMounts: Array<readonly [string, string, string]> = [];
  const fastifyMountedFiles = new Set<string>();
  for (const relFile of nodeFiles) {
    const lines = readSourceLines(projectAbs, relFile);
    const imports = collectNodeFileImports(lines, relFile, nodeFilesSet);
    const scanned = scanFileNodeMounts(lines, relFile, imports);
    if (scanned.nestPrefix && !globalNestPrefix) globalNestPrefix = scanned.nestPrefix;
    directMounts.push(...scanned.mounts);
    for (const target of scanned.fastifyTargets) fastifyMountedFiles.add(target);
  }
  return {
    globalNestPrefix,
    routerFilePrefixes: propagatePrefixHops(directMounts),
    fastifyMountedFiles,
  };
}

function resolveNestControllerPrefix(rawCtrlPath: string, globalNestPrefix: string): string {
  const local = rawCtrlPath ? joinRoutePaths('/', rawCtrlPath) : '/';
  if (!globalNestPrefix || local === globalNestPrefix || local.startsWith(`${globalNestPrefix}/`)) {
    return local;
  }
  return joinRoutePaths(globalNestPrefix, local);
}

function formatNestVersionSeg(rawVersion: string): string {
  const clean = rawVersion.trim().replace(/^[vV]/, '');
  return clean ? `/v${clean}` : '';
}

function resolveNestVersionedPath(
  globalNestPrefix: string,
  versionSeg: string,
  rawCtrlPath: string
): string {
  const base = versionSeg ? joinRoutePaths(globalNestPrefix, versionSeg) : globalNestPrefix;
  return resolveNestControllerPrefix(rawCtrlPath, base);
}

function tryApplyNestControllerOrVersion(
  lines: readonly string[],
  lineIdx: number,
  trimmed: string,
  state: NodeScanState
): boolean {
  const ctrlMatch = NEST_CONTROLLER_RE.exec(trimmed);
  if (ctrlMatch) {
    state.controllerPrefix = ctrlMatch[1] ?? '';
    state.controllerVersion = '';
    return true;
  }
  if (NEST_CONTROLLER_OBJ_RE.test(trimmed)) {
    const snippet = joinCallWindow(lines, lineIdx);
    state.controllerPrefix = NODE_OBJ_PATH_RE.exec(snippet)?.[1] ?? '';
    state.controllerVersion = formatNestVersionSeg(NODE_OBJ_VERSION_RE.exec(snippet)?.[1] ?? '');
    return true;
  }
  if (NEST_CONTROLLER_EMPTY_RE.test(trimmed)) {
    state.controllerPrefix = '';
    state.controllerVersion = '';
    return true;
  }
  const verMatch = NEST_VERSION_DECO_RE.exec(trimmed);
  if (verMatch?.[1]) {
    state.pendingMethodVersion = formatNestVersionSeg(verMatch[1]);
    return true;
  }
  return false;
}

function scanNodeNestDecorators(
  lines: readonly string[],
  lineIdx: number,
  relFile: string,
  state: NodeScanState
): boolean {
  const trimmed = (lines[lineIdx] ?? '').trim();
  if (tryApplyNestControllerOrVersion(lines, lineIdx, trimmed, state)) {
    return true;
  }
  const headMatch = NEST_METHOD_HEAD_RE.exec(trimmed);
  if (!headMatch?.[1]) return false;
  const verb = toHttpVerb(headMatch[1]);
  const argMatch = NEST_METHOD_ARG_RE.exec(trimmed);
  const verSeg = state.pendingMethodVersion || state.controllerVersion;
  state.pendingMethodVersion = '';
  if (verb) {
    const baseCtrl = resolveNestVersionedPath(state.globalNestPrefix, verSeg, state.controllerPrefix);
    const fullPath = joinRoutePaths(baseCtrl, argMatch?.[1] ?? '');
    const meta = extractNodeEndpointMeta(lines, lineIdx, fullPath, true);
    pushEndpoint(state.collector, {
      method: verb,
      path: fullPath,
      framework: FW_NESTJS,
      source_kind: 'code',
      file: relFile,
      line: lineIdx + 1,
      ...meta,
    });
  }
  return true;
}

function findLineIndexForOffset(lineStarts: readonly number[], offset: number): number {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if ((lineStarts[mid] ?? 0) <= offset) lo = mid + 1;
    else hi = mid - 1;
  }
  return Math.max(0, hi);
}

function parseInlineRegisterParam(body: string): string | null {
  let cursor = body.trimStart();
  if (cursor.startsWith('async')) cursor = cursor.slice(5).trimStart();
  if (cursor.startsWith('function')) {
    cursor = cursor.slice(8).trimStart().replace(/^\w+/, '').trimStart();
  }
  return NODE_INLINE_PARAM_PAREN_RE.exec(cursor)?.[1] ?? null;
}

function findInlineBodyBrace(body: string): number {
  const paramOpen = body.indexOf('(');
  if (paramOpen < 0) return body.indexOf('{');
  const paramClose = findMatchingDelimEnd(body, paramOpen, '(', ')');
  return body.indexOf('{', paramClose + 1);
}

function collectInlineRegisterBlocks(lines: readonly string[]): InlineRegisterLineBlock[] {
  const joined = lines.join('\n');
  if (!joined.includes('.register(')) return [];
  const lineStarts: number[] = [];
  let cursor = 0;
  for (const ln of lines) {
    lineStarts.push(cursor);
    cursor += ln.length + 1;
  }
  const blocks: InlineRegisterLineBlock[] = [];
  const regRe = /\b[A-Za-z_$][\w$]*\.register\s*\(/g;
  let m: RegExpExecArray | null;
  while ((m = regRe.exec(joined)) !== null) {
    const openParen = m.index + m[0].length - 1;
    const closeParen = findMatchingDelimEnd(joined, openParen, '(', ')');
    const body = joined.slice(openParen + 1, closeParen);
    const param = parseInlineRegisterParam(body);
    const relBrace = findInlineBodyBrace(body);
    if (!param || relBrace < 0) continue;
    const openBrace = openParen + 1 + relBrace;
    const closeBrace = findMatchingDelimEnd(joined, openBrace, '{', '}');
    const optionsTail = joined.slice(closeBrace + 1, closeParen);
    const pref = NODE_PREFIX_PROP_RE.exec(optionsTail)?.[1] ?? '';
    blocks.push({
      startLine: findLineIndexForOffset(lineStarts, openBrace),
      endLine: findLineIndexForOffset(lineStarts, closeBrace),
      prefix: pref ? joinRoutePaths('/', pref) : '',
      param,
    });
  }
  return blocks;
}

function isKnownNodeRouteReceiver(receiver: string, lineIdx: number, state: NodeScanState): boolean {
  if (state.knownRouteReceivers.has(receiver) || state.localMountPrefixes.has(receiver)) {
    return true;
  }
  return state.inlineRegisterBlocks.some(
    (b) => b.startLine <= lineIdx && lineIdx <= b.endLine && b.param === receiver
  );
}

function matchNodeRouteVerbAndPath(
  line: string,
  lineIdx: number,
  state: NodeScanState
): readonly [string, HttpVerb, string] | null {
  const direct = NODE_ROUTE_RE.exec(line) ?? NODE_ROUTE_GENERIC_RE.exec(line);
  if (direct?.[1] && direct[2] && direct[3]) {
    const v = toHttpVerb(direct[2]);
    return v ? [direct[1], v, direct[3]] : null;
  }
  const generic = NODE_GENERIC_ROUTE_RE.exec(line) ?? NODE_GENERIC_ROUTE_TYPED_RE.exec(line);
  if (generic?.[1] && generic[2] && generic[3] && isKnownNodeRouteReceiver(generic[1], lineIdx, state)) {
    const v = toHttpVerb(generic[2]);
    return v ? [generic[1], v, generic[3]] : null;
  }
  return null;
}

function appendDistinctPrefix(base: string, extra: string): string {
  if (!extra) return base;
  if (!base) return extra;
  if (extra === base || extra.startsWith(`${base}/`)) return extra;
  return joinRoutePaths(base, extra);
}

function resolveFastifyCombinedPrefix(lineIdx: number, state: NodeScanState): string {
  let acc = appendDistinctPrefix(state.outerFilePrefix, state.autoPrefix);
  for (const blk of state.inlineRegisterBlocks) {
    if (blk.startLine <= lineIdx && lineIdx <= blk.endLine) {
      acc = appendDistinctPrefix(acc, blk.prefix);
    }
  }
  return acc;
}

function resolveNodeRouteFullPath(
  receiver: string,
  rawPath: string,
  state: NodeScanState,
  lineIdx: number = -1
): string {
  if (state.frameworkHint === FW_FASTIFY) {
    const fastifyPref = lineIdx >= 0 ? resolveFastifyCombinedPrefix(lineIdx, state) : state.outerFilePrefix;
    return appendDistinctPrefix(fastifyPref, rawPath);
  }
  const mountPrefix =
    state.localMountPrefixes.get(receiver) ??
    (receiver !== 'app' && receiver !== 'fastify' && receiver !== 'server'
      ? state.outerFilePrefix
      : '');
  if (!mountPrefix || rawPath === mountPrefix || rawPath.startsWith(`${mountPrefix}/`)) {
    return rawPath;
  }
  return joinRoutePaths(mountPrefix, rawPath);
}

function parseFastifyObjectVerbs(objText: string): HttpVerb[] {
  const arr = FASTIFY_METHOD_ARRAY_RE.exec(objText);
  if (arr?.[1]) {
    const verbs: HttpVerb[] = [];
    QUOTED_VERB_RE.lastIndex = 0;
    let tm: RegExpExecArray | null;
    while ((tm = QUOTED_VERB_RE.exec(arr[1])) !== null) {
      const v = toHttpVerb(tm[1] ?? '');
      if (v && !verbs.includes(v)) verbs.push(v);
    }
    return verbs;
  }
  const single = toHttpVerb(FASTIFY_METHOD_SINGLE_RE.exec(objText)?.[1] ?? '');
  return single ? [single] : [];
}

function scanFastifyRouteObject(
  lines: readonly string[],
  lineIdx: number,
  relFile: string,
  state: NodeScanState
): boolean {
  const line = lines[lineIdx] ?? '';
  const head = FASTIFY_ROUTE_OBJ_HEAD_RE.exec(line);
  if (!head?.[1]) return false;
  const recv = head[1];
  const isBuiltinRecv = recv === 'fastify' || recv === 'app' || recv === 'server';
  if (!isBuiltinRecv && !isKnownNodeRouteReceiver(recv, lineIdx, state)) return false;
  const windowText = lines.slice(lineIdx, Math.min(lines.length, lineIdx + 16)).join('\n');
  const openBrace = windowText.indexOf('{', head.index);
  if (openBrace < 0) return false;
  const closeBrace = findMatchingDelimEnd(windowText, openBrace, '{', '}');
  const objText = windowText.slice(openBrace, closeBrace + 1);
  const rawUrl = FASTIFY_URL_RE.exec(objText)?.[1]?.trim() ?? '';
  if (!rawUrl.startsWith('/')) return false;
  const verbs = parseFastifyObjectVerbs(objText);
  if (verbs.length === 0) return false;
  const fullPath = resolveNodeRouteFullPath(recv, rawUrl, state, lineIdx);
  const meta = extractNodeEndpointMeta(lines, lineIdx, fullPath, false);
  for (const verb of verbs) {
    pushEndpoint(state.collector, {
      method: verb,
      path: fullPath,
      framework: FW_FASTIFY,
      source_kind: 'code',
      file: relFile,
      line: lineIdx + 1,
      ...meta,
    });
  }
  return true;
}

function recordSimpleLocalPrefix(line: string, state: NodeScanState): void {
  const ctorM = NODE_ROUTER_CTOR_RE.exec(line) ?? NODE_FASTIFY_CTOR_RE.exec(line);
  if (ctorM?.[1]) state.knownRouteReceivers.add(ctorM[1]);
  const useMatch = NODE_USE_PREFIX_RE.exec(line);
  if (useMatch?.[1] && useMatch[2]) {
    state.localMountPrefixes.set(useMatch[2], useMatch[1]);
    state.knownRouteReceivers.add(useMatch[2]);
  }
  const koaCtor = NODE_KOA_CTOR_PREFIX_RE.exec(line);
  if (koaCtor?.[1] && koaCtor[2]) {
    state.localMountPrefixes.set(koaCtor[1], koaCtor[2]);
    state.knownRouteReceivers.add(koaCtor[1]);
  }
  const koaPref = NODE_KOA_PREFIX_CALL_RE.exec(line);
  if (koaPref?.[1] && koaPref[2]) {
    state.localMountPrefixes.set(koaPref[1], koaPref[2]);
    state.knownRouteReceivers.add(koaPref[1]);
  }
}

function recordHonoCreateRouteVar(
  lines: readonly string[],
  lineIdx: number,
  line: string,
  state: NodeScanState
): void {
  const crVar = NODE_HONO_CREATE_ROUTE_VAR_RE.exec(line);
  if (!crVar?.[1]) return;
  const snippet = joinCallWindow(lines, lineIdx);
  const v = toHttpVerb(NODE_OBJ_METHOD_RE.exec(snippet)?.[1] ?? '');
  const p = NODE_OBJ_PATH_RE.exec(snippet)?.[1];
  if (v && p) state.honoCreateRoutes.set(crVar[1], [v, p]);
}

function recordKoaOrHonoLocalPrefixes(lines: readonly string[], lineIdx: number, state: NodeScanState): void {
  const line = lines[lineIdx] ?? '';
  recordSimpleLocalPrefix(line, state);
  const honoBp = NODE_HONO_BASEPATH_RE.exec(line);
  if (honoBp?.[1] && honoBp[2] && honoBp[3]) {
    const parent = state.localMountPrefixes.get(honoBp[2]) ?? '';
    state.localMountPrefixes.set(honoBp[1], joinRoutePaths(parent, honoBp[3]));
    state.knownRouteReceivers.add(honoBp[1]);
  }
  recordHonoCreateRouteVar(lines, lineIdx, line, state);
}

function scanHonoOpenApiLine(
  lines: readonly string[],
  lineIdx: number,
  relFile: string,
  state: NodeScanState
): void {
  const line = lines[lineIdx] ?? '';
  const oaM = NODE_HONO_OPENAPI_CALL_RE.exec(line);
  if (!oaM?.[1]) return;
  const snippet = joinCallWindow(lines, lineIdx);
  const tail = snippet.slice(snippet.indexOf('.openapi(') + 9).trimStart();
  let pair: readonly [HttpVerb, string] | undefined;
  if (tail.startsWith('createRoute')) {
    const v = toHttpVerb(NODE_OBJ_METHOD_RE.exec(tail)?.[1] ?? '');
    const p = NODE_OBJ_PATH_RE.exec(tail)?.[1];
    if (v && p) pair = [v, p];
  } else {
    const sym = /^([A-Za-z_$][\w$]*)/.exec(tail)?.[1];
    if (sym) pair = state.honoCreateRoutes.get(sym);
  }
  if (!pair) return;
  const fullPath = resolveNodeRouteFullPath(oaM[1], pair[1], state);
  const meta = extractNodeEndpointMeta(lines, lineIdx, fullPath, false);
  pushEndpoint(state.collector, {
    method: pair[0],
    path: fullPath,
    framework: FW_HONO,
    source_kind: 'code',
    file: relFile,
    line: lineIdx + 1,
    ...meta,
  });
}

function scanNodeExpressOrFastify(
  lines: readonly string[],
  lineIdx: number,
  relFile: string,
  state: NodeScanState
): void {
  recordKoaOrHonoLocalPrefixes(lines, lineIdx, state);
  scanHonoOpenApiLine(lines, lineIdx, relFile, state);
  if (scanFastifyRouteObject(lines, lineIdx, relFile, state)) return;
  const line = lines[lineIdx] ?? '';
  const matched = matchNodeRouteVerbAndPath(line, lineIdx, state);
  if (!matched) return;
  const [receiver] = matched;
  NODE_CHAIN_VERB_RE.lastIndex = 0;
  let vm: RegExpExecArray | null;
  let emitted = false;
  while ((vm = NODE_CHAIN_VERB_RE.exec(line)) !== null) {
    const verb = toHttpVerb(vm[1] ?? '');
    const rawPath = vm[2] ?? '';
    if (!verb || !rawPath.startsWith('/')) continue;
    const fullPath = resolveNodeRouteFullPath(receiver, rawPath, state, lineIdx);
    const meta = extractNodeEndpointMeta(lines, lineIdx, fullPath, false);
    pushEndpoint(state.collector, {
      method: verb,
      path: fullPath,
      framework: state.frameworkHint,
      source_kind: 'code',
      file: relFile,
      line: lineIdx + 1,
      ...meta,
    });
    emitted = true;
  }
  if (!emitted) {
    const [, verb, rawPath] = matched;
    const fullPath = resolveNodeRouteFullPath(receiver, rawPath, state, lineIdx);
    const meta = extractNodeEndpointMeta(lines, lineIdx, fullPath, false);
    pushEndpoint(state.collector, {
      method: verb,
      path: fullPath,
      framework: state.frameworkHint,
      source_kind: 'code',
      file: relFile,
      line: lineIdx + 1,
      ...meta,
    });
  }
}

function trimBracketRouteParam(raw: string): string {
  let start = 0;
  while (start < raw.length && (raw[start] === '[' || raw[start] === '.')) start += 1;
  let end = raw.length;
  while (end > start && raw[end - 1] === ']') end -= 1;
  return raw.slice(start, end);
}

function resolveFullstackJsRouteInfo(
  relFile: string
): { readonly path: string; readonly framework: string } | null {
  const parts = relFile.replace(/\\/g, '/').split('/');
  const last = parts[parts.length - 1] ?? '';
  const isNext = /^route\.(ts|tsx|js|jsx)$/.test(last);
  const isSvelte = last === '+server.ts' || last === '+server.js';
  if (!isNext && !isSvelte) return null;
  const rootIdx = isNext ? parts.indexOf('app') : parts.indexOf('routes');
  if (rootIdx < 0 || rootIdx >= parts.length - 1) return null;
  const segs = parts
    .slice(rootIdx + 1, -1)
    .filter((s) => !(s.startsWith('(') && s.endsWith(')')) && !s.startsWith('@'))
    .map((s) =>
      s.startsWith('[') && s.endsWith(']')
        ? `{${trimBracketRouteParam(s).split('=')[0] ?? 'param'}}`
        : s
    );
  return {
    path: segs.length > 0 ? `/${segs.join('/')}` : '/',
    framework: isNext ? FW_NEXTJS : FW_SVELTEKIT,
  };
}

function extractFinalExportedName(rawItem: string): string {
  const trimmed = rawItem.trim();
  const withoutType = trimmed.startsWith('type ') ? '' : trimmed;
  if (!withoutType) return '';
  const asIdx = withoutType.lastIndexOf(' as ');
  if (asIdx >= 0) return withoutType.slice(asIdx + 4).trim();
  const colonIdx = withoutType.lastIndexOf(':');
  return colonIdx >= 0 ? withoutType.slice(colonIdx + 1).trim() : withoutType;
}

function collectBraceExportVerbsInLine(line: string, out: HttpVerb[]): void {
  if (!line.includes('export') || /\bexport\s+type\b/.test(line)) return;
  const openIdx = line.indexOf('{');
  const closeIdx = line.indexOf('}', openIdx + 1);
  if (openIdx < 0 || closeIdx < 0) return;
  for (const part of line.slice(openIdx + 1, closeIdx).split(',')) {
    const token = extractFinalExportedName(part);
    if (HTTP_VERBS_SET.has(token) && !out.includes(token as HttpVerb)) {
      out.push(token as HttpVerb);
    }
  }
}

function collectExportedVerbsInLine(line: string): HttpVerb[] {
  const out: HttpVerb[] = [];
  const direct = /\bexport\s+(?:async\s+function|function|const|let)\s+(GET|POST|PUT|PATCH|DELETE)\b/.exec(
    line
  );
  if (direct?.[1]) {
    out.push(direct[1] as HttpVerb);
  }
  collectBraceExportVerbsInLine(line, out);
  return out;
}

function resolveNuxtNitroEndpoint(
  relFile: string
): { readonly path: string; readonly verb: HttpVerb } | null {
  const norm = relFile.replace(/\\/g, '/');
  const apiIdx = norm.indexOf('server/api/');
  const routesIdx = norm.indexOf('server/routes/');
  const isApi = apiIdx >= 0;
  let startIdx = -1;
  if (isApi) startIdx = apiIdx + 'server/api/'.length;
  else if (routesIdx >= 0) startIdx = routesIdx + 'server/routes/'.length;
  if (startIdx < 0) return null;
  const parts = norm.slice(startIdx).split('/').filter(Boolean);
  if (parts.length === 0) return null;
  const last = parts.pop() ?? '';
  const noExt = last.replace(/\.[cm]?[jt]sx?$/i, '');
  const verbM = NODE_NITRO_VERB_SUFFIX_RE.exec(noExt);
  const verb = (verbM?.[1] ? toHttpVerb(verbM[1]) : null) ?? 'GET';
  const cleanStem = verbM ? noExt.slice(0, verbM.index) : noExt;
  if (cleanStem && cleanStem !== 'index') parts.push(cleanStem);
  const segs = parts.map((s) =>
    s.startsWith('[') && s.endsWith(']') ? `{${trimBracketRouteParam(s).split('=')[0] ?? 'param'}}` : s
  );
  const sub = segs.length > 0 ? `/${segs.join('/')}` : '/';
  return { path: isApi ? joinRoutePaths('/api', sub) : sub, verb };
}

function scanFullstackJsServerLine(
  line: string,
  lineNo: number,
  relFile: string,
  collector: ProviderCollector
): void {
  const nitroInfo = NODE_NITRO_HANDLER_RE.test(line) ? resolveNuxtNitroEndpoint(relFile) : null;
  if (nitroInfo) {
    pushEndpoint(collector, {
      method: nitroInfo.verb,
      path: nitroInfo.path,
      framework: FW_NUXT,
      source_kind: 'code',
      file: relFile,
      line: lineNo,
    });
    return;
  }
  const info = resolveFullstackJsRouteInfo(relFile);
  if (!info) return;
  for (const verb of collectExportedVerbsInLine(line)) {
    pushEndpoint(collector, {
      method: verb,
      path: info.path,
      framework: info.framework,
      source_kind: 'code',
      file: relFile,
      line: lineNo,
    });
  }
}

function scanNodeLine(
  lines: readonly string[],
  lineIdx: number,
  relFile: string,
  state: NodeScanState
): void {
  if (scanNodeNestDecorators(lines, lineIdx, relFile, state)) return;
  scanNodeExpressOrFastify(lines, lineIdx, relFile, state);
  const line = lines[lineIdx] ?? '';
  scanFullstackJsServerLine(line, lineIdx + 1, relFile, state.collector);
  const trimmed = line.trim();
  const withoutExport = trimmed.startsWith('export ') ? trimmed.slice(7).trim() : trimmed;
  const modelMatch = NODE_EXPORT_TYPE_RE.exec(trimmed) ?? NODE_ZOD_SCHEMA_RE.exec(withoutExport);
  if (modelMatch?.[1]) {
    pushModel(state.collector, { name: modelMatch[1], kind: 'ts-type-or-schema', file: relFile, line: lineIdx + 1 });
  }
}

function isFastifySourceSnippet(joined: string): boolean {
  return (
    joined.includes("from 'fastify'") ||
    joined.includes('from "fastify"') ||
    joined.includes("require('fastify')") ||
    joined.includes('require("fastify")') ||
    joined.includes('FastifyInstance') ||
    joined.includes('FastifyPlugin') ||
    /\bfastify\s*\(/i.test(joined)
  );
}

function detectNodeFileFrameworkHint(lines: readonly string[], isFastifyMounted: boolean): string {
  const joined = lines.slice(0, 40).join('\n');
  if (isFastifyMounted || isFastifySourceSnippet(joined)) {
    return FW_FASTIFY;
  }
  if (joined.includes('hono') || joined.includes('createRoute(') || joined.includes('.basePath(')) {
    return FW_HONO;
  }
  if (joined.includes('@koa/router') || joined.includes('koa-router') || joined.includes('new Koa(')) {
    return FW_KOA;
  }
  return FW_NODE;
}

function extractNodeExportedPluginParam(line: string): string | null {
  let cursor = line.trimStart();
  if (!cursor.startsWith('export ')) return null;
  cursor = cursor.slice(7).trimStart();
  if (cursor.startsWith('default ')) cursor = cursor.slice(8).trimStart();
  if (cursor.startsWith('async ')) cursor = cursor.slice(6).trimStart();
  if (!cursor.startsWith('function')) return null;
  cursor = cursor.slice(8).trimStart().replace(/^\w+/, '').trimStart();
  return NODE_INLINE_PARAM_PAREN_RE.exec(cursor)?.[1] ?? null;
}

function collectInitialNodeReceivers(lines: readonly string[], isFastifyFile: boolean): Set<string> {
  const receivers = new Set<string>();
  const joined = lines.join('\n');
  NODE_FASTIFY_INSTANCE_PARAM_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = NODE_FASTIFY_INSTANCE_PARAM_RE.exec(joined)) !== null) {
    if (m[1]) receivers.add(m[1]);
  }
  if (isFastifyFile) {
    for (const ln of lines) {
      const param = extractNodeExportedPluginParam(ln);
      if (param) receivers.add(param);
    }
  }
  return receivers;
}

function scanNodeFile(
  projectAbs: string,
  relFile: string,
  prefixes: NodeProjectPrefixes,
  collector: ProviderCollector
): void {
  const lines = readSourceLines(projectAbs, relFile);
  const fileStem = path.basename(relFile, path.extname(relFile));
  const isFastifyMounted =
    prefixes.fastifyMountedFiles.has(relFile) || prefixes.fastifyMountedFiles.has(fileStem);
  const frameworkHint = detectNodeFileFrameworkHint(lines, isFastifyMounted);
  const autoPrefMatch = NODE_AUTO_PREFIX_RE.exec(lines.join('\n'));
  const state: NodeScanState = {
    controllerPrefix: '',
    controllerVersion: '',
    pendingMethodVersion: '',
    outerFilePrefix: prefixes.routerFilePrefixes.get(relFile) ?? prefixes.routerFilePrefixes.get(fileStem) ?? '',
    autoPrefix: autoPrefMatch?.[1] ? joinRoutePaths('/', autoPrefMatch[1]) : '',
    globalNestPrefix: prefixes.globalNestPrefix,
    localMountPrefixes: new Map<string, string>(),
    knownRouteReceivers: collectInitialNodeReceivers(lines, frameworkHint === FW_FASTIFY),
    inlineRegisterBlocks: collectInlineRegisterBlocks(lines),
    honoCreateRoutes: new Map<string, readonly [HttpVerb, string]>(),
    frameworkHint,
    collector,
  };
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? '';
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
    scanNodeLine(lines, i, relFile, state);
  }
  appendModernJsProviderEndpoints(relFile, lines, collector);
}

function resolveModernJsFrameworkLabel(relFile: string): string {
  const norm = relFile.replace(/\\/g, '/');
  if (/(?:^|\/)src\/pages\/api\//.test(norm)) return FW_ASTRO;
  if (/(?:^|\/)app\/routes\//.test(norm)) return FW_REMIX;
  return FW_TANSTACK;
}

function appendModernJsProviderEndpoints(
  relFile: string,
  lines: readonly string[],
  collector: ProviderCollector
): void {
  const rawCode = lines.join('\n');
  const extracted = extractModernJsFileRoutes(rawCode, relFile, {
    stripComments: stripJsCommentsPreserveLines,
    hasIgnoreNear: hasParityIgnoreNearIndex,
  });
  if (extracted.length === 0) return;
  const fw = resolveModernJsFrameworkLabel(relFile);
  for (const r of extracted) {
    const verbs = r.verb === '*' ? (['GET'] as const) : r.verb.split('|');
    for (const v of verbs) {
      const verb = toHttpVerb(v);
      if (verb) {
        pushEndpoint(collector, {
          method: verb,
          path: r.path,
          framework: fw,
          source_kind: 'code',
          file: relFile,
          line: 1,
        });
      }
    }
  }
}

function appendLitestarProviderEndpoints(
  projectAbs: string,
  pyRelFiles: readonly string[],
  collector: ProviderCollector
): void {
  const absFiles = pyRelFiles.map((rel) => path.join(projectAbs, rel));
  for (const r of extractLitestarRoutesFromFiles(projectAbs, absFiles)) {
    const verb = toHttpVerb(r.verb);
    if (!verb) continue;
    pushEndpoint(collector, {
      method: verb,
      path: r.path,
      framework: FW_LITESTAR,
      source_kind: 'code',
      file: r.relFile,
      line: 1,
    });
  }
}

function expandLaravelApiResource(
  basePath: string,
  relFile: string,
  lineNo: number,
  collector: ProviderCollector
): void {
  const itemPath = joinRoutePaths(basePath, '{id}');
  const specs: ReadonlyArray<readonly [HttpVerb, string]> = [
    ['GET', basePath],
    ['POST', basePath],
    ['GET', itemPath],
    ['PUT', itemPath],
    ['PATCH', itemPath],
    ['DELETE', itemPath],
  ];
  for (const [method, routePath] of specs) {
    pushEndpoint(collector, {
      method,
      path: routePath,
      framework: FW_PHP,
      source_kind: 'code',
      file: relFile,
      line: lineNo,
    });
  }
}

interface PhpPrefixGroup {
  readonly prefix: string;
  readonly depth: number;
}

interface PhpScanState {
  readonly basePrefix: string;
  readonly groupStack: PhpPrefixGroup[];
  classPrefix: string;
  braceDepth: number;
  readonly collector: ProviderCollector;
}

function resolveCurrentPhpPrefix(state: PhpScanState): string {
  let acc = state.basePrefix;
  for (const group of state.groupStack) {
    const clean = joinRoutePaths('/', group.prefix);
    acc =
      acc && (clean === acc || clean.startsWith(`${acc}/`))
        ? clean
        : joinRoutePaths(acc, clean);
  }
  return acc;
}

function countCharOccurrences(input: string, ch: string): number {
  let count = 0;
  for (let i = 0; i < input.length; i += 1) {
    if (input[i] === ch) count += 1;
  }
  return count;
}

function updatePhpScopeDepth(line: string, state: PhpScanState): void {
  const opens = countCharOccurrences(line, '{');
  const closes = countCharOccurrences(line, '}');
  state.braceDepth = Math.max(0, state.braceDepth + opens - closes);
  while (
    state.groupStack.length > 0 &&
    (state.groupStack[state.groupStack.length - 1]?.depth ?? 0) >= state.braceDepth
  ) {
    state.groupStack.pop();
  }
}

function matchPhpVerbLine(line: string): RegExpExecArray | null {
  const direct = PHP_ROUTE_STATIC_RE.exec(line) ?? PHP_SLIM_ROUTE_RE.exec(line);
  if (direct) return direct;
  return line.includes('Route::') ? PHP_ROUTE_CHAIN_VERB_RE.exec(line) : null;
}

function scanPhpResourceDeclarations(
  line: string,
  activePrefix: string,
  relFile: string,
  ctx: { readonly lineNo: number; readonly collector: ProviderCollector }
): void {
  if (!line.includes('Route::')) return;
  const apiResMatch = PHP_ROUTE_API_RES_RE.exec(line);
  if (apiResMatch?.[1]) {
    expandLaravelApiResource(
      joinRoutePaths(activePrefix, apiResMatch[1]),
      relFile,
      ctx.lineNo,
      ctx.collector
    );
  }
  const pluralMatch = PHP_ROUTE_PLURAL_RES_RE.exec(line);
  if (!pluralMatch?.[1]) return;
  for (const entry of pluralMatch[1].matchAll(/['"]([^'"]+)['"]\s*=>/g)) {
    expandLaravelApiResource(
      joinRoutePaths(activePrefix, pickAt(entry, 1)),
      relFile,
      ctx.lineNo,
      ctx.collector
    );
  }
}

function scanPhpDirectRoutes(
  lines: readonly string[],
  lineIdx: number,
  relFile: string,
  state: PhpScanState
): void {
  const line = lines[lineIdx] ?? '';
  const lineNo = lineIdx + 1;
  const prefMatch = line.includes('Route::') ? PHP_ROUTE_PREFIX_RE.exec(line) : null;
  const inlinePrefix = prefMatch?.[1] && !line.includes('{') ? prefMatch[1] : '';
  if (prefMatch?.[1] && line.includes('{')) {
    state.groupStack.push({ prefix: prefMatch[1], depth: state.braceDepth });
  }
  const baseActive = resolveCurrentPhpPrefix(state);
  const activePrefix = inlinePrefix ? joinRoutePaths(baseActive, inlinePrefix) : baseActive;
  const staticMatch = matchPhpVerbLine(line);
  const verb = staticMatch?.[1] ? toHttpVerb(staticMatch[1]) : null;
  if (verb && staticMatch?.[2]) {
    const fullPath = joinRoutePaths(activePrefix, staticMatch[2]);
    const meta = extractPhpEndpointMeta(lines, lineIdx, fullPath);
    pushEndpoint(state.collector, {
      method: verb,
      path: fullPath,
      framework: FW_PHP,
      source_kind: 'code',
      file: relFile,
      line: lineNo,
      ...meta,
    });
  }
  scanPhpResourceDeclarations(line, activePrefix, relFile, { lineNo, collector: state.collector });
}

const PHP_CLASS_MODIFIERS = new Set(['final', 'readonly', 'abstract']);

function isPhpClassLine(trimmedLine: string): boolean {
  const tokens = trimmedLine.split(/\s+/);
  let idx = 0;
  while (idx < tokens.length && PHP_CLASS_MODIFIERS.has(tokens[idx] ?? '')) {
    idx += 1;
  }
  return tokens[idx] === 'class' && /^\w+/.test(tokens[idx + 1] ?? '');
}

function isSymfonyClassFollowing(lines: readonly string[], lineIdx: number): boolean {
  for (let k = lineIdx + 1; k < Math.min(lines.length, lineIdx + 5); k += 1) {
    const nextTrim = (lines[k] ?? '').trim();
    if (!nextTrim || nextTrim.startsWith('#[')) continue;
    return isPhpClassLine(nextTrim);
  }
  return false;
}

function scanPhpAttributesAndModels(
  lines: readonly string[],
  lineIdx: number,
  relFile: string,
  state: PhpScanState
): void {
  const line = lines[lineIdx] ?? '';
  const lineNo = lineIdx + 1;
  const attrPath = PHP_ATTR_ROUTE_PATH_RE.exec(line);
  if (attrPath?.[1] !== undefined) {
    if (isSymfonyClassFollowing(lines, lineIdx)) {
      state.classPrefix = attrPath[1];
    } else {
      const attrMethods = PHP_ATTR_METHODS_RE.exec(line);
      const verbs: HttpVerb[] = attrMethods?.[1] ? parseQuotedMethods(attrMethods[1]) : ['GET'];
      const fullPath = joinRoutePaths(state.classPrefix, attrPath[1]);
      for (const verb of verbs) {
        pushEndpoint(state.collector, {
          method: verb,
          path: fullPath,
          framework: FW_PHP,
          source_kind: 'code',
          file: relFile,
          line: lineNo,
        });
      }
    }
  }
  const cleanLine = line.trim().replace(/^final\s+/, '');
  const modelMatch = PHP_MODEL_CLASS_RE.exec(cleanLine);
  if (modelMatch?.[1]) {
    pushModel(state.collector, { name: modelMatch[1], kind: 'php-model', file: relFile, line: lineNo });
  }
}

function scanPhpFile(projectAbs: string, relFile: string, collector: ProviderCollector): void {
  const lines = readSourceLines(projectAbs, relFile);
  const defaultPrefix = relFile.endsWith('routes/api.php') ? '/api' : '';
  const state: PhpScanState = {
    basePrefix: defaultPrefix,
    groupStack: [],
    classPrefix: '',
    braceDepth: 0,
    collector,
  };
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? '';
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('# ')) continue;
    const prevDepth = state.braceDepth;
    scanPhpDirectRoutes(lines, i, relFile, state);
    scanPhpAttributesAndModels(lines, i, relFile, state);
    updatePhpScopeDepth(line, state);
    if (prevDepth > 0 && state.braceDepth === 0) state.classPrefix = '';
  }
}

function recordOpenApiPathOps(
  routePath: string,
  ops: unknown,
  relFile: string,
  collector: ProviderCollector
): void {
  if (typeof ops !== 'object' || ops === null) return;
  for (const [methodKey, opVal] of Object.entries(ops)) {
    const verb = toHttpVerb(methodKey);
    if (!verb) continue;
    const meta = extractOpenApiOpMeta(routePath, opVal);
    pushEndpoint(collector, {
      method: verb,
      path: routePath,
      framework: FW_OPENAPI,
      source_kind: 'openapi',
      file: relFile,
      line: 1,
      ...meta,
    });
  }
}

function resolveOpenApiPropType(prop: Record<string, unknown> | undefined): string {
  if (typeof prop?.type === 'string') return prop.type;
  if (typeof prop?.$ref === 'string') return prop.$ref.split('/').pop() ?? 'object';
  return 'unknown';
}

function parseOpenApiSchemaFields(schemaVal: unknown): DomainModelField[] {
  if (typeof schemaVal !== 'object' || schemaVal === null) return [];
  const rec = schemaVal as { properties?: Record<string, Record<string, unknown>>; required?: unknown[] };
  if (!rec.properties || typeof rec.properties !== 'object') return [];
  const reqSet = new Set<string>(Array.isArray(rec.required) ? rec.required.map(String) : []);
  return Object.entries(rec.properties).map(([name, prop]) => ({
    name,
    type: resolveOpenApiPropType(prop),
    required: reqSet.has(name),
  }));
}

function parseOpenApiJsonFile(fullPath: string, relFile: string, collector: ProviderCollector): void {
  try {
    const parsed = JSON.parse(fs.readFileSync(fullPath, UTF8_ENCODING)) as {
      paths?: Record<string, unknown>;
      components?: { schemas?: Record<string, unknown> };
    };
    const paths = parsed.paths ?? {};
    for (const [routePath, ops] of Object.entries(paths)) {
      recordOpenApiPathOps(routePath, ops, relFile, collector);
    }
    const schemas = parsed.components?.schemas ?? {};
    for (const [schemaName, schemaVal] of Object.entries(schemas)) {
      const fields = parseOpenApiSchemaFields(schemaVal);
      pushModel(collector, {
        name: schemaName,
        kind: 'openapi-schema',
        file: relFile,
        line: 1,
        ...(fields.length > 0 ? { fields } : {}),
      });
    }
  } catch (err: unknown) {
    reportDebugCatchError(`providerExtractor.parseOpenApiJsonFile(${relFile})`, err);
  }
}

interface OpenApiYamlState {
  section: 'none' | 'paths' | 'schemas';
  currentPath: string;
  readonly relFile: string;
  readonly collector: ProviderCollector;
}

function stepOpenApiYamlSection(line: string, state: OpenApiYamlState): boolean {
  if (/^paths\s*:/.test(line)) {
    state.section = 'paths';
    state.currentPath = '';
    return true;
  }
  if (/^\s{2}schemas\s*:/.test(line)) {
    state.section = 'schemas';
    return true;
  }
  if (state.section === 'schemas' && /^\s{2}[A-Za-z_][\w-]*\s*:/.test(line)) {
    state.section = 'none';
    return true;
  }
  if (/^[A-Za-z]/.test(line)) {
    state.section = 'none';
    state.currentPath = '';
    return true;
  }
  return false;
}

function stepOpenApiYamlContent(line: string, lineNo: number, state: OpenApiYamlState): void {
  if (state.section === 'paths') {
    const pathMatch = YAML_PATH_KEY_RE.exec(line);
    if (pathMatch?.[3]) {
      state.currentPath = pathMatch[3];
      return;
    }
    const verbMatch = YAML_VERB_KEY_RE.exec(line);
    const verb = verbMatch?.[2] ? toHttpVerb(verbMatch[2]) : null;
    if (verb && state.currentPath) {
      pushEndpoint(state.collector, {
        method: verb,
        path: state.currentPath,
        framework: FW_OPENAPI,
        source_kind: 'openapi',
        file: state.relFile,
        line: lineNo,
      });
    }
    return;
  }
  if (state.section === 'schemas') {
    const schMatch = YAML_SCHEMA_KEY_RE.exec(line);
    if (schMatch?.[1]) {
      pushModel(state.collector, {
        name: schMatch[1],
        kind: 'openapi-schema',
        file: state.relFile,
        line: lineNo,
      });
    }
  }
}

function parseOpenApiYamlFile(fullPath: string, relFile: string, collector: ProviderCollector): void {
  let lines: string[];
  try {
    lines = fs.readFileSync(fullPath, UTF8_ENCODING).split(/\r?\n/);
  } catch (err: unknown) {
    reportDebugCatchError(`providerExtractor.parseOpenApiYamlFile(${relFile})`, err);
    return;
  }
  const state: OpenApiYamlState = { section: 'none', currentPath: '', relFile, collector };
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? '';
    if (!stepOpenApiYamlSection(line, state)) {
      stepOpenApiYamlContent(line, i + 1, state);
    }
  }
}

function scanOpenApiSpecs(projectAbs: string, collector: ProviderCollector): void {
  for (const sub of STATIC_OPENAPI_SUBDIRS) {
    for (const fileName of STATIC_OPENAPI_FILENAMES) {
      const rel = sub ? `${sub}/${fileName}` : fileName;
      const fullPath = path.join(projectAbs, rel);
      if (!isSafeRegularFile(fullPath)) continue;
      if (fileName.endsWith('.json')) {
        parseOpenApiJsonFile(fullPath, rel, collector);
      } else {
        parseOpenApiYamlFile(fullPath, rel, collector);
      }
    }
  }
}

function mergeExternalProviderResult(
  collector: ProviderCollector,
  res: {
    readonly endpoints: readonly ProviderEndpoint[];
    readonly models: readonly DomainModelSymbol[];
    readonly enums: readonly DomainEnumSymbol[];
  },
  extraEnums: DomainEnumSymbol[]
): void {
  for (const ep of res.endpoints) pushEndpoint(collector, ep);
  for (const model of res.models) pushModel(collector, model);
  extraEnums.push(...res.enums);
}

function collectExtraStackProviders(
  project: DiscoveredProject,
  collector: ProviderCollector,
  extraEnums: DomainEnumSymbol[]
): void {
  const helpers = { joinRoutePaths, normalizeEndpointPath, toHttpVerb };
  if (project.stacks.includes('dotnet')) {
    mergeExternalProviderResult(collector, extractDotnetProviderArtifacts(project, helpers), extraEnums);
  }
  if (['java', 'go', 'rust'].some((s) => project.stacks.includes(s as 'java' | 'go' | 'rust'))) {
    mergeExternalProviderResult(collector, extractPolyglotProviderArtifacts(project, helpers), extraEnums);
  }
}

export function extractProjectProviderArtifacts(project: DiscoveredProject): {
  readonly endpoints: ProviderEndpoint[];
  readonly models: DomainModelSymbol[];
  readonly enums: DomainEnumSymbol[];
} {
  const collector: ProviderCollector = {
    projectSlug: project.slug,
    endpoints: [],
    models: [],
    seenEndpoints: new Set<string>(),
    seenModels: new Set<string>(),
  };

  if (project.stacks.includes('fastapi') || project.stacks.includes('python')) {
    const pyFiles = collectProjectSourceFiles(project.absPath, PY_EXTS, false);
    const globalPrefixes = collectPythonGlobalPrefixes(project.absPath, pyFiles);
    const djangoViewVerbs = collectDjangoProjectViewVerbs(project.absPath, pyFiles);
    for (const relFile of pyFiles) {
      scanPythonFile({
        projectAbs: project.absPath,
        relFile,
        globalPrefixes,
        djangoViewVerbs,
        collector,
      });
    }
    appendLitestarProviderEndpoints(project.absPath, pyFiles, collector);
  }

  const hasNodeStack = ['node-backend', 'vue3', 'react-frontend', 'mobile-appium'].some((s) =>
    project.stacks.includes(s as 'node-backend')
  );
  if (hasNodeStack) {
    const nodeFiles = collectProjectSourceFiles(project.absPath, NODE_EXTS, false);
    const nodePrefixes = collectNodeProjectPrefixes(project.absPath, nodeFiles);
    for (const relFile of nodeFiles) {
      scanNodeFile(project.absPath, relFile, nodePrefixes, collector);
    }
  }

  if (project.stacks.includes('php')) {
    for (const relFile of collectProjectSourceFiles(project.absPath, PHP_EXTS, false)) {
      scanPhpFile(project.absPath, relFile, collector);
    }
  }

  const extraEnums: DomainEnumSymbol[] = [];
  collectExtraStackProviders(project, collector, extraEnums);
  scanOpenApiSpecs(project.absPath, collector);
  const { models, enums } = extractSchemasAndEnums(project, collector.models);
  return { endpoints: collector.endpoints, models, enums: [...enums, ...extraEnums] };
}
