// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { reportDebugCatchError } from '../../utils/diagnosticFormatter.js';
import { extractPathParams } from './endpointMetadataExtractor.js';
import { collectProjectSourceFiles, isSafeRegularFile } from './projectDiscovery.js';
import {
  REDACTED_ENV_VALUE,
  UTF8_ENCODING,
  type ConsumerChannel,
  type ConsumerHttpCall,
  type DiscoveredProject,
  type DomainEnumSymbol,
  type DomainModelField,
  type DomainModelRelation,
  type DomainModelSymbol,
  type EndpointAccessPolicy,
  type EnvCategory,
  type EnvVarEntry,
  type HttpVerb,
  type ProviderEndpoint,
  type UiViewEntry,
} from './types.js';

const CS_EXTS: ReadonlySet<string> = new Set(['.cs']);
const XAML_EXTS: ReadonlySet<string> = new Set(['.xaml']);
const RAZOR_EXTS: ReadonlySet<string> = new Set(['.razor', '.cshtml']);
const JSON_EXTS: ReadonlySet<string> = new Set(['.json']);
const RAZOR_PAGE_DIRECTIVE_RE = /^\s*@page\s+"([^"]+)"/i;
const EXEMPT_RAZOR_SHELLS: ReadonlySet<string> = new Set([
  '_imports.razor',
  'app.razor',
  'routes.razor',
  '_viewimports.cshtml',
  '_viewstart.cshtml',
  '_host.cshtml',
  '_layout.cshtml',
]);

const FW_ASPNET_CORE = 'aspnet-core';
const FW_ASPNET_MINIMAL = 'aspnet-minimal-api';
const CLIENT_KIND_DOTNET = 'dotnet-httpclient';
const APPSETTINGS_BASE_NAME = 'appsettings.json';
const MAX_BLOCK_LINES = 80;

const BIN_BUILD_RE = /(?:^|\/)bin\/(?:Debug|Release)\//i;
const GENERATED_CS_RE = /\.(?:Designer|g|g\.i)\.cs$/i;

const ROUTE_ATTR_RE = /\bRoute\(\s*"([^"]*)"\s*\)/;
const HTTP_ATTR_HEAD_RE = /\bHttp(Get|Post|Put|Patch|Delete)\b/i;
const FIRST_DQ_RE = /"([^"]*)"/;
const POSITIONAL_TEMPLATE_RE = /^\s*"([^"]*)"/;
const NAMED_TEMPLATE_RE = /\bTemplate\s*=\s*"([^"]*)"/;
const AUTHORIZE_HEAD_RE = /\bAuthorize\b/;
const ALLOW_ANON_RE = /\bAllowAnonymous\b/;
const PRODUCES_HEAD_RE = /\bProducesResponseType\b/;
const GENERIC_TYPE_ARG_RE = /<([A-Z]\w*)>/;
const TYPEOF_HEAD_RE = /\btypeof\(/;
const STATUS_CODE_NUM_RE = /(?:StatusCodes\.Status)?([1-5]\d{2})(?!\d)/;

const CLASS_CTRL_RE = /\bclass\s+([A-Z]\w*?)Controller\b/;
const FROM_BODY_RE = /\[FromBody\]\s*([A-Za-z_][\w<>,.?[\]]*)/;
const FROM_QUERY_NAME_RE = /\bName\s*=\s*"([^"]+)"/;

const MAP_GROUP_RE = /\b([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\.MapGroup\(\s*"([^"]*)"\s*\)/;
const MAP_VERB_RE = /\b([a-z_]\w*)\.Map(Get|Post|Put|Patch|Delete)\(\s*"([^"]*)"/i;
const REQUIRE_AUTH_HEAD_RE = /\.RequireAuthorization\(/;
const WITH_NAME_RE = /\.WithName\(\s*"([^"]+)"\s*\)/;
const MINIMAL_PRODUCES_HEAD_RE = /\.Produces\b/;

const DBSET_RE = /\bDbSet<([A-Z]\w*)>/g;
const FLUENT_ENTITY_HEAD_RE = /(?:\.Entity|IEntityTypeConfiguration)<([A-Z]\w*)>/g;
const TO_TABLE_CALL_RE = /\.ToTable\(\s*"([^"]+)"/;
const TO_TABLE_TWO_ARGS_RE = /\.ToTable\(\s*"([^"]+)"\s*,\s*"([^"]+)"/;
const TABLE_ATTR_HEAD_RE = /\[Table\(/;
const TABLE_SCHEMA_RE = /\bSchema\s*=\s*"([^"]+)"/;
const FK_ATTR_RE = /\[ForeignKey\(\s*"([^"]+)"\s*\)\]/;
const MODEL_TYPE_HEAD_RE = /^(?:class|record\s+class|record\s+struct|record)\s+([A-Z]\w*)/;
const CS_PROP_GETTER_RE = /^\{\s*get(?:\s*;|\s*=>)/;
const CS_PASCAL_IDENT_RE = /^[A-Z]\w*$/;
const CS_ENUM_DECL_RE = /^public\s+enum\s+([A-Z]\w*)/;
const CS_IDENT_RE = /^[A-Za-z_]\w*$/;

const BASE_ADDRESS_RE = /\bBaseAddress\s*=\s*new\s+Uri\(\s*"([^"]+)"\s*\)/;
const HTTP_CLIENT_CALL_RE =
  /\b([a-z_]\w*)\.(GetFromJsonAsync|PostAsJsonAsync|PutAsJsonAsync|PatchAsJsonAsync|GetAsync|GetStringAsync|PostAsync|PutAsync|PatchAsync|DeleteAsync)\b/i;
const HTTP_REQ_MSG_RE =
  /new\s+HttpRequestMessage\(\s*HttpMethod\.(Get|Post|Put|Patch|Delete)\s*,\s*\$?"([^"\r\n]+)"/i;
const CS_LEADING_INTERP_RE = /^\{\s*([a-zA-Z_][\w.]*)\s*\}(\/.*)$/;
const CS_ERROR_HANDLING_RE = /\b(?:try\s*\{|EnsureSuccessStatusCode|IsSuccessStatusCode|catch\s*\()/;

const XAML_MAUI_ROOT_RE = /<(?:ContentPage|Shell|TabbedPage|FlyoutPage)\b/;
const XAML_CLASS_ATTR_RE = /\bx:Class="([^"]+)"/;
const XAML_VIEW_DIR_RE = /(?:^|\/)(?:views|pages)\//i;

const ICONFIG_INDEX_RE = /\b(?:_?configuration|Configuration|config)\[\s*"([^"]+)"\s*\]/g;
const GET_CONN_STR_RE = /\.GetConnectionString\(\s*"([^"]+)"\s*\)/g;
const ENV_GET_VAR_RE = /\bEnvironment\.GetEnvironmentVariable\(\s*"([^"]+)"\s*\)/g;
const CONN_STR_VALUE_RE = /(?:Server|Data Source|Password|Pwd|User Id|Integrated Security)\s*=/i;
const DOTNET_SECRET_KEY_RE =
  /(?:ConnectionStrings|Password|Pwd|Secret|Token|ApiKey|Key|Credential|Jwt|Private|Cert)/i;

const NON_MODEL_CLASS_SUFFIXES: readonly string[] = [
  'Controller',
  'DbContext',
  'Program',
  'Startup',
  'Service',
  'Repository',
  'Middleware',
  'Extensions',
  'Page',
  'ViewModel',
  'AppShell',
  'MauiProgram',
  'Client',
  'Config',
  'Configuration',
  'Handler',
  'Validator',
  'Factory',
  'Provider',
  'Consumer',
  'Worker',
  'Job',
];
const IGNORED_RETURN_MODELS: ReadonlySet<string> = new Set([
  'IActionResult',
  'ActionResult',
  'Task',
  'Object',
  'String',
  'Boolean',
  'Int32',
  'Int64',
  'Void',
  'CancellationToken',
]);

const CS_MEMBER_MODIFIERS: readonly string[] = [
  'public ',
  'private ',
  'protected ',
  'internal ',
  'static ',
  'virtual ',
  'override ',
  'async ',
  'sealed ',
  'abstract ',
  'partial ',
  'required ',
  'new ',
];

const CONFIG_REF_PATTERNS: ReadonlyArray<readonly [RegExp, string]> = [
  [ICONFIG_INDEX_RE, ''],
  [GET_CONN_STR_RE, 'ConnectionStrings:'],
  [ENV_GET_VAR_RE, ''],
];

export interface DotnetProviderHelpers {
  readonly joinRoutePaths: (prefix: string, subPath: string) => string;
  readonly normalizeEndpointPath: (rawPath: string) => string;
  readonly toHttpVerb: (raw: string) => HttpVerb | null;
}

export interface DotnetConsumerContext {
  readonly channel: ConsumerChannel;
  readonly defaultPrefix: string;
  readonly envPrefixByKey: ReadonlyMap<string, string>;
  readonly parseConsumerCallUrl: (
    rawUrl: string,
    activePrefix: string,
    envPrefixByKey?: ReadonlyMap<string, string>
  ) => { readonly normalizedPath: string; readonly baseUrlVar?: string; readonly isExternal: boolean } | null;
  readonly extractUrlPathPrefix: (rawUrl: string) => string | null;
}

export interface DotnetEnvHelpers {
  readonly classifyEnvKey: (key: string) => EnvCategory;
  readonly sanitizeEnvSample: (
    key: string,
    rawValue: string
  ) => { readonly category: EnvCategory; readonly sanitizedSample?: string };
}

function headBeforeChar(text: string, ch: string): string {
  const idx = text.indexOf(ch);
  return idx >= 0 ? text.slice(0, idx) : text;
}

function tailAfterLastChar(text: string, ch: string): string {
  const idx = text.lastIndexOf(ch);
  return idx >= 0 ? text.slice(idx + 1) : text;
}

function stripCsModifiers(raw: string): string {
  let cur = raw.trimStart();
  let changed = true;
  while (changed) {
    changed = false;
    for (const kw of CS_MEMBER_MODIFIERS) {
      if (cur.startsWith(kw)) {
        cur = cur.slice(kw.length).trimStart();
        changed = true;
      }
    }
  }
  return cur;
}

function splitCsTypeAndName(prefix: string): { readonly typePart: string; readonly namePart: string } | null {
  const norm = prefix.trim().replace(/\s+/g, ' ');
  const lastSpace = norm.lastIndexOf(' ');
  if (lastSpace <= 0) return null;
  const typePart = norm.slice(0, lastSpace).trim();
  const namePart = norm.slice(lastSpace + 1).trim();
  if (!/^[A-Za-z_]/.test(typePart) || /[;={}]/.test(typePart)) return null;
  return { typePart, namePart };
}

function parseCsMethodHead(stripped: string): { readonly returnType: string; readonly name: string } | null {
  const open = stripped.indexOf('(');
  if (open <= 0) return null;
  const parsed = splitCsTypeAndName(stripped.slice(0, open));
  if (!parsed || !CS_IDENT_RE.test(parsed.namePart)) return null;
  return { returnType: parsed.typePart, name: parsed.namePart };
}

function parseCsPropHead(stripped: string): { readonly rawType: string; readonly propName: string } | null {
  const brace = stripped.indexOf('{');
  if (brace <= 0 || !CS_PROP_GETTER_RE.test(stripped.slice(brace))) return null;
  const parsed = splitCsTypeAndName(stripped.slice(0, brace));
  if (!parsed || !CS_PASCAL_IDENT_RE.test(parsed.namePart)) return null;
  return { rawType: parsed.typePart, propName: parsed.namePart };
}

function advanceCsQuotedLiteral(text: string, quoteIdx: number): number {
  const quote = text[quoteIdx];
  let i = quoteIdx + 1;
  while (i < text.length) {
    if (text[i] === '\\') {
      i += 2;
      continue;
    }
    if (text[i] === quote) return i;
    i += 1;
  }
  return text.length - 1;
}

function findMatchingParenClose(text: string, openIdx: number): number {
  let depth = 0;
  let i = openIdx;
  while (i < text.length) {
    const ch = text[i];
    if (ch === '"' || ch === "'") {
      i = advanceCsQuotedLiteral(text, i) + 1;
      continue;
    }
    if (ch === '(') depth += 1;
    else if (ch === ')') {
      depth -= 1;
      if (depth === 0) return i;
    }
    i += 1;
  }
  return -1;
}

function extractParenSegmentAfter(text: string, startIndex: number): string | null {
  const open = text.indexOf('(', startIndex);
  if (open < 0) return null;
  const close = findMatchingParenClose(text, open);
  return close > open ? text.slice(open + 1, close) : null;
}

function extractLastGenericArg(inner: string): string {
  let depth = 0;
  let lastComma = -1;
  for (let i = 0; i < inner.length; i += 1) {
    if (inner[i] === '<') depth += 1;
    else if (inner[i] === '>') depth -= 1;
    else if (inner[i] === ',' && depth === 0) lastComma = i;
  }
  return (lastComma >= 0 ? inner.slice(lastComma + 1) : inner).trim();
}

function unwrapInnermostModelName(rawType: string): string | undefined {
  let cur = rawType.replace(/\?$/, '').trim();
  while (cur.includes('<') && cur.endsWith('>')) {
    const open = cur.indexOf('<');
    cur = extractLastGenericArg(cur.slice(open + 1, -1));
  }
  const lastSeg = tailAfterLastChar(cur, '.').trim();
  return /^[A-Z]\w*$/.test(lastSeg) && !IGNORED_RETURN_MODELS.has(lastSeg) ? lastSeg : undefined;
}

function listFilteredCsFiles(projectAbs: string): string[] {
  return collectProjectSourceFiles(projectAbs, CS_EXTS, false).filter(
    (rel) => !BIN_BUILD_RE.test(rel) && !GENERATED_CS_RE.test(rel)
  );
}

function readFileLines(projectAbs: string, relFile: string): string[] {
  const full = path.join(projectAbs, relFile);
  if (!isSafeRegularFile(full)) return [];
  try {
    return fs.readFileSync(full, UTF8_ENCODING).replace(/^\uFEFF/, '').split(/\r?\n/);
  } catch (err: unknown) {
    reportDebugCatchError(`dotnetExtractor.readFileLines(${relFile})`, err);
    return [];
  }
}

function joinStatementLines(lines: readonly string[], startIdx: number, maxSpan: number): string {
  const parts: string[] = [];
  for (const raw of lines.slice(startIdx, startIdx + maxSpan)) {
    const seg = raw.trim();
    parts.push(seg);
    if (seg.includes(';') || seg.includes('{')) break;
  }
  return parts.join(' ');
}

function formatTableName(table: string, schema: string | undefined): string {
  return schema && !table.includes('.') ? `${schema}.${table}` : table;
}

function scanEfFluentTablesInContent(content: string, fluentTables: Map<string, string>): void {
  FLUENT_ENTITY_HEAD_RE.lastIndex = 0;
  let entMatch = FLUENT_ENTITY_HEAD_RE.exec(content);
  while (entMatch !== null) {
    const entityName = entMatch[1];
    const windowText = content.slice(entMatch.index, entMatch.index + 240);
    const twoArg = TO_TABLE_TWO_ARGS_RE.exec(windowText);
    const oneArg = twoArg ? null : TO_TABLE_CALL_RE.exec(windowText);
    if (entityName && twoArg?.[1]) {
      fluentTables.set(entityName, formatTableName(twoArg[1], twoArg[2]));
    } else if (entityName && oneArg?.[1]) {
      fluentTables.set(entityName, oneArg[1]);
    }
    entMatch = FLUENT_ENTITY_HEAD_RE.exec(content);
  }
}

function collectEfCoreProjectMetadata(
  projectAbs: string,
  csFiles: readonly string[]
): { readonly dbSetEntities: Set<string>; readonly fluentTables: Map<string, string> } {
  const dbSetEntities = new Set<string>();
  const fluentTables = new Map<string, string>();
  for (const relFile of csFiles) {
    const content = readFileLines(projectAbs, relFile).join('\n');
    DBSET_RE.lastIndex = 0;
    let dbMatch = DBSET_RE.exec(content);
    while (dbMatch !== null) {
      if (dbMatch[1]) dbSetEntities.add(dbMatch[1]);
      dbMatch = DBSET_RE.exec(content);
    }
    scanEfFluentTablesInContent(content, fluentTables);
  }
  return { dbSetEntities, fluentTables };
}

function parseAuthorizeGuard(rawArg: string | undefined): string {
  const cleaned = (rawArg ?? '').trim();
  return cleaned ? `Authorize(${cleaned})` : 'Authorize';
}

function buildDotnetAccessPolicy(
  classGuards: readonly string[],
  methodGuards: readonly string[],
  allowAnonymous: boolean
): EndpointAccessPolicy | undefined {
  if (allowAnonymous) {
    return { auth_required: false, guards_or_roles: ['AllowAnonymous'] };
  }
  const merged = Array.from(new Set([...classGuards, ...methodGuards])).sort((a, b) =>
    a.localeCompare(b)
  );
  return merged.length > 0 ? { auth_required: true, guards_or_roles: merged } : undefined;
}

interface PendingMethodAttrs {
  httpVerb?: HttpVerb;
  httpTemplate?: string;
  routeTemplate?: string;
  httpLine: number;
  authGuards: string[];
  allowAnonymous: boolean;
  statusCodes: number[];
  producesModel?: string;
}

function createEmptyPendingAttrs(): PendingMethodAttrs {
  return { httpLine: 0, authGuards: [], allowAnonymous: false, statusCodes: [] };
}

function applyProducesAttr(trimmed: string, pending: PendingMethodAttrs): boolean {
  const head = PRODUCES_HEAD_RE.exec(trimmed);
  if (!head) return false;
  const tail = trimmed.slice(head.index);
  const paren = extractParenSegmentAfter(tail, 0) ?? '';
  const codeM = STATUS_CODE_NUM_RE.exec(paren);
  if (codeM?.[1]) pending.statusCodes.push(Number(codeM[1]));
  const genM = GENERIC_TYPE_ARG_RE.exec(headBeforeChar(tail, '('));
  const typeofHead = TYPEOF_HEAD_RE.exec(paren);
  const typeofRaw = typeofHead ? extractParenSegmentAfter(paren, typeofHead.index) : null;
  const candidate = genM?.[1] ?? (typeofRaw ? unwrapInnermostModelName(typeofRaw) : undefined);
  if (candidate && !IGNORED_RETURN_MODELS.has(candidate)) {
    pending.producesModel = candidate;
  }
  return true;
}

function extractHttpRouteTemplate(paren: string): string {
  return POSITIONAL_TEMPLATE_RE.exec(paren)?.[1] ?? NAMED_TEMPLATE_RE.exec(paren)?.[1] ?? '';
}

function applyAttributeLine(
  trimmed: string,
  pending: PendingMethodAttrs,
  helpers: DotnetProviderHelpers
): boolean {
  if (!trimmed.startsWith('[')) return false;
  let matched = false;
  const routeArg = ROUTE_ATTR_RE.exec(trimmed)?.[1];
  if (routeArg !== undefined) {
    pending.routeTemplate = routeArg;
    matched = true;
  }
  const httpM = HTTP_ATTR_HEAD_RE.exec(trimmed);
  if (httpM?.[1]) {
    const verb = helpers.toHttpVerb(httpM[1]);
    if (verb) {
      pending.httpVerb = verb;
      const paren = extractParenSegmentAfter(trimmed, httpM.index) ?? '';
      pending.httpTemplate = extractHttpRouteTemplate(paren);
      matched = true;
    }
  }
  const authM = AUTHORIZE_HEAD_RE.exec(trimmed);
  if (authM) {
    const paren = extractParenSegmentAfter(trimmed, authM.index) ?? '';
    pending.authGuards.push(parseAuthorizeGuard(paren));
    matched = true;
  }
  if (ALLOW_ANON_RE.test(trimmed)) {
    pending.allowAnonymous = true;
    matched = true;
  }
  return applyProducesAttr(trimmed, pending) || matched;
}

function extractQueryParamsFromSig(paramsStr: string): string[] {
  const out: string[] = [];
  for (const rawSeg of paramsStr.split(',')) {
    if (!rawSeg.includes('[FromQuery')) continue;
    const named = FROM_QUERY_NAME_RE.exec(rawSeg)?.[1];
    const cleanTail = headBeforeChar(rawSeg, '=').trim().replace(/\s+/g, ' ');
    const lastToken = tailAfterLastChar(cleanTail, ' ');
    const candidate = named ?? (CS_IDENT_RE.test(lastToken) ? lastToken : '');
    if (candidate && !out.includes(candidate)) out.push(candidate);
  }
  return out;
}

function parseControllerMethodSignature(
  lines: readonly string[],
  sigLineIdx: number,
  producesModel?: string
): {
  readonly handlerName: string;
  readonly requestModel?: string;
  readonly responseModel?: string;
  readonly queryParams: string[];
} | null {
  const joined = joinStatementLines(lines, sigLineIdx, 6);
  const sigMatch = parseCsMethodHead(stripCsModifiers(joined));
  if (!sigMatch) return null;
  const openIdx = joined.indexOf('(');
  const closeIdx = findMatchingParenClose(joined, openIdx);
  const paramsStr = closeIdx > openIdx ? joined.slice(openIdx + 1, closeIdx) : '';
  const rawBodyType = FROM_BODY_RE.exec(paramsStr)?.[1];
  const requestModel = rawBodyType ? unwrapInnermostModelName(rawBodyType) : undefined;
  const responseModel = unwrapInnermostModelName(sigMatch.returnType) ?? producesModel;
  return {
    handlerName: sigMatch.name,
    ...(requestModel ? { requestModel } : {}),
    ...(responseModel ? { responseModel } : {}),
    queryParams: extractQueryParamsFromSig(paramsStr),
  };
}

interface ControllerFileState {
  readonly projectSlug: string;
  readonly relFile: string;
  readonly helpers: DotnetProviderHelpers;
  readonly endpoints: ProviderEndpoint[];
  readonly seenEndpoints: Set<string>;
  classRouteResolved: string;
  ctrlToken: string;
  classAuthGuards: string[];
  pending: PendingMethodAttrs;
  inController: boolean;
}

function recordDotnetEndpoint(
  state: ControllerFileState,
  item: Omit<ProviderEndpoint, 'project_slug' | 'normalized_path'>
): void {
  const normalized = state.helpers.normalizeEndpointPath(item.path);
  const key = `${item.method}:${normalized}:code`;
  if (state.seenEndpoints.has(key)) return;
  state.seenEndpoints.add(key);
  state.endpoints.push({
    project_slug: state.projectSlug,
    ...item,
    normalized_path: normalized,
  });
}

function resolveDotnetCombinedRawPath(
  rawTemplate: string,
  classRouteResolved: string,
  joinRoutePaths: DotnetProviderHelpers['joinRoutePaths']
): string {
  if (rawTemplate.startsWith('~/')) return rawTemplate.slice(1);
  if (rawTemplate.startsWith('/')) return rawTemplate;
  return joinRoutePaths(classRouteResolved, rawTemplate);
}

function emitControllerActionEndpoint(
  lines: readonly string[],
  sigIdx: number,
  verb: HttpVerb,
  state: ControllerFileState
): void {
  const parsedSig = parseControllerMethodSignature(lines, sigIdx, state.pending.producesModel);
  if (!parsedSig) return;
  const rawTemplate = state.pending.httpTemplate || state.pending.routeTemplate || '';
  const combinedRawPath = resolveDotnetCombinedRawPath(
    rawTemplate,
    state.classRouteResolved,
    state.helpers.joinRoutePaths
  );
  const combinedPath = combinedRawPath
    .replace(/\[controller\]/gi, state.ctrlToken)
    .replace(/\[action\]/gi, parsedSig.handlerName.toLowerCase());
  const pathParams = extractPathParams(combinedPath);
  const accessPolicy = buildDotnetAccessPolicy(
    state.classAuthGuards,
    state.pending.authGuards,
    state.pending.allowAnonymous
  );
  const uniqueStatus = Array.from(new Set(state.pending.statusCodes)).sort((a, b) => a - b);

  recordDotnetEndpoint(state, {
    method: verb,
    path: combinedPath,
    framework: FW_ASPNET_CORE,
    source_kind: 'code',
    file: state.relFile,
    line: state.pending.httpLine,
    handler_name: parsedSig.handlerName,
    ...(pathParams.length > 0 ? { path_params: pathParams } : {}),
    ...(parsedSig.queryParams.length > 0 ? { query_params: parsedSig.queryParams } : {}),
    ...(parsedSig.requestModel ? { request_model: parsedSig.requestModel } : {}),
    ...(parsedSig.responseModel ? { response_model: parsedSig.responseModel } : {}),
    ...(uniqueStatus.length > 0 ? { status_codes: uniqueStatus } : {}),
    ...(accessPolicy ? { access_policy: accessPolicy } : {}),
  });
  state.pending = createEmptyPendingAttrs();
}

function scanControllerLine(
  lines: readonly string[],
  idx: number,
  trimmed: string,
  state: ControllerFileState
): void {
  const ctrlM = CLASS_CTRL_RE.exec(trimmed);
  if (ctrlM?.[1]) {
    state.inController = true;
    const ctrlToken = ctrlM[1].toLowerCase();
    state.ctrlToken = ctrlToken;
    const classRouteTemplate = state.pending.routeTemplate ?? '';
    state.classRouteResolved = classRouteTemplate
      ? classRouteTemplate.replace(/\[controller\]/gi, ctrlToken)
      : `/api/${ctrlToken}`;
    state.classAuthGuards = [...state.pending.authGuards];
    state.pending = createEmptyPendingAttrs();
    return;
  }
  if (applyAttributeLine(trimmed, state.pending, state.helpers)) {
    if (HTTP_ATTR_HEAD_RE.test(trimmed)) state.pending.httpLine = idx + 1;
    return;
  }
  if (state.inController && state.pending.httpVerb && !trimmed.startsWith('[')) {
    emitControllerActionEndpoint(lines, idx, state.pending.httpVerb, state);
  }
}

interface MinimalGroupMeta {
  readonly prefix: string;
  readonly authGuard?: string;
}

function extractRequireAuthGuard(stmt: string): string | undefined {
  const m = REQUIRE_AUTH_HEAD_RE.exec(stmt);
  if (!m) return undefined;
  const paren = extractParenSegmentAfter(stmt, m.index) ?? '';
  const policy = FIRST_DQ_RE.exec(paren)?.[1];
  return parseAuthorizeGuard(policy);
}

function extractMinimalProducesInfo(stmt: string): {
  readonly responseModel?: string;
  readonly statusCode?: number;
} {
  const m = MINIMAL_PRODUCES_HEAD_RE.exec(stmt);
  if (!m) return {};
  const tail = stmt.slice(m.index);
  const head = headBeforeChar(tail, '(');
  const responseModel = GENERIC_TYPE_ARG_RE.exec(head)?.[1];
  const paren = extractParenSegmentAfter(tail, 0) ?? '';
  const codeM = STATUS_CODE_NUM_RE.exec(paren);
  return {
    ...(responseModel ? { responseModel } : {}),
    ...(codeM?.[1] ? { statusCode: Number(codeM[1]) } : {}),
  };
}

function buildMinimalOptionalMeta(
  stmt: string,
  fullPath: string,
  groupAuthGuard?: string
): Partial<ProviderEndpoint> {
  const guards = [groupAuthGuard, extractRequireAuthGuard(stmt)].filter((g): g is string =>
    Boolean(g)
  );
  const prod = extractMinimalProducesInfo(stmt);
  const withName = WITH_NAME_RE.exec(stmt)?.[1];
  const pathParams = extractPathParams(fullPath);
  return {
    ...(withName ? { handler_name: withName } : {}),
    ...(pathParams.length > 0 ? { path_params: pathParams } : {}),
    ...(prod.responseModel ? { response_model: prod.responseModel } : {}),
    ...(prod.statusCode ? { status_codes: [prod.statusCode] } : {}),
    ...(guards.length > 0 ? { access_policy: { auth_required: true, guards_or_roles: guards } } : {}),
  };
}

function emitMinimalApiRoute(
  lines: readonly string[],
  idx: number,
  line: string,
  ctx: {
    readonly groupPrefixes: ReadonlyMap<string, MinimalGroupMeta>;
    readonly state: ControllerFileState;
  }
): void {
  const verbM = MAP_VERB_RE.exec(line);
  const verb = verbM?.[2] ? ctx.state.helpers.toHttpVerb(verbM[2]) : null;
  if (!verbM?.[1] || verbM[3] === undefined || !verb) return;
  const stmt = joinStatementLines(lines, idx, 5);
  const grpInfo = ctx.groupPrefixes.get(verbM[1]);
  const fullPath = grpInfo ? ctx.state.helpers.joinRoutePaths(grpInfo.prefix, verbM[3]) : verbM[3];
  recordDotnetEndpoint(ctx.state, {
    method: verb,
    path: fullPath,
    framework: FW_ASPNET_MINIMAL,
    source_kind: 'code',
    file: ctx.state.relFile,
    line: idx + 1,
    ...buildMinimalOptionalMeta(stmt, fullPath, grpInfo?.authGuard),
  });
}

function scanMinimalApisInFile(lines: readonly string[], state: ControllerFileState): void {
  const groupPrefixes = new Map<string, MinimalGroupMeta>();
  for (const [i, line] of lines.entries()) {
    const grpM = MAP_GROUP_RE.exec(line);
    if (grpM?.[1] && grpM[2] && grpM[3] !== undefined) {
      const parent = groupPrefixes.get(grpM[2]);
      const prefix = parent ? state.helpers.joinRoutePaths(parent.prefix, grpM[3]) : grpM[3];
      const authGuard = extractRequireAuthGuard(joinStatementLines(lines, i, 4)) ?? parent?.authGuard;
      groupPrefixes.set(grpM[1], {
        prefix,
        ...(authGuard ? { authGuard } : {}),
      });
      continue;
    }
    emitMinimalApiRoute(lines, i, line, { groupPrefixes, state });
  }
}

function parsePositionalRecordFields(declLine: string): DomainModelField[] {
  const open = declLine.indexOf('(');
  if (open < 0) return [];
  const close = findMatchingParenClose(declLine, open);
  if (close <= open) return [];
  const fields: DomainModelField[] = [];
  for (const part of declLine.slice(open + 1, close).split(',')) {
    const clean = headBeforeChar(part, '=').trim().replace(/\s+/g, ' ');
    const lastSpace = clean.lastIndexOf(' ');
    if (lastSpace <= 0) continue;
    const rawType = clean.slice(0, lastSpace).trim();
    const name = clean.slice(lastSpace + 1).trim();
    if (!CS_IDENT_RE.test(name)) continue;
    const isNullable = rawType.endsWith('?') || rawType.startsWith('Nullable<');
    fields.push({ name, type: rawType, required: !isNullable });
  }
  return fields;
}

interface CsharpBodyScanState {
  nextRequired: boolean;
  nextFkTarget?: string;
  readonly fields: DomainModelField[];
  readonly relations: DomainModelRelation[];
}

function stepCsharpBodyLine(trimmed: string, acc: CsharpBodyScanState): void {
  if (trimmed.includes('[Required')) acc.nextRequired = true;
  const fkM = FK_ATTR_RE.exec(trimmed);
  if (fkM?.[1]) acc.nextFkTarget = fkM[1];
  if (!trimmed.startsWith('public ')) return;
  const propM = parseCsPropHead(stripCsModifiers(trimmed));
  if (!propM) return;
  const rawType = propM.rawType;
  const isNullable = rawType.endsWith('?') || rawType.startsWith('Nullable<');
  acc.fields.push({
    name: propM.propName,
    type: rawType,
    required: acc.nextRequired || trimmed.includes('required ') || !isNullable,
  });
  if (acc.nextFkTarget) {
    acc.relations.push({ kind: 'references', target: acc.nextFkTarget, field: propM.propName });
  }
  acc.nextRequired = false;
  acc.nextFkTarget = undefined;
}

function countBraceDelta(line: string): { readonly delta: number; readonly hasOpen: boolean } {
  let delta = 0;
  let hasOpen = false;
  for (const ch of line) {
    if (ch === '{') {
      delta += 1;
      hasOpen = true;
    } else if (ch === '}') {
      delta -= 1;
    }
  }
  return { delta, hasOpen };
}

function parseCsharpClassBody(
  lines: readonly string[],
  startIdx: number
): { readonly fields: DomainModelField[]; readonly relations: DomainModelRelation[] } {
  const acc: CsharpBodyScanState = { nextRequired: false, fields: [], relations: [] };
  let depth = 0;
  let opened = false;

  for (const [offset, line] of lines.slice(startIdx, startIdx + MAX_BLOCK_LINES).entries()) {
    const braces = countBraceDelta(line);
    depth += braces.delta;
    if (braces.hasOpen) opened = true;
    if (offset > 0 && depth >= 1) {
      stepCsharpBodyLine(line.trim(), acc);
    }
    if (opened && depth <= 0) break;
  }
  return { fields: acc.fields, relations: acc.relations };
}

function extractCsharpEnumValues(
  lines: readonly string[],
  headIdx: number,
  headLine: string
): string[] {
  const values: string[] = [];
  let opened = headLine.includes('{');
  for (const raw of lines.slice(headIdx + 1, headIdx + MAX_BLOCK_LINES)) {
    const trimmed = raw.trim();
    if (!opened) {
      if (trimmed.includes('{')) opened = true;
      continue;
    }
    if (trimmed.startsWith('}')) break;
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('[')) continue;
    const member = /^([A-Za-z_]\w*)/.exec(trimmed)?.[1];
    if (member) values.push(member);
  }
  return values;
}

function parseTableAttrLine(trimmed: string): string | undefined {
  const head = TABLE_ATTR_HEAD_RE.exec(trimmed);
  if (!head) return undefined;
  const paren = extractParenSegmentAfter(trimmed, head.index) ?? '';
  const tableName = FIRST_DQ_RE.exec(paren)?.[1];
  if (!tableName) return undefined;
  const schema = TABLE_SCHEMA_RE.exec(paren)?.[1];
  return formatTableName(tableName, schema);
}

interface CsharpModelScanContext {
  readonly projectSlug: string;
  readonly relFile: string;
  readonly dbSetEntities: ReadonlySet<string>;
  readonly fluentTables: ReadonlyMap<string, string>;
  readonly models: DomainModelSymbol[];
  readonly enums: DomainEnumSymbol[];
}

function mergeUniqueModelFields(
  first: readonly DomainModelField[],
  second: readonly DomainModelField[]
): DomainModelField[] {
  const seen = new Set<string>(first.map((f) => f.name));
  const merged = [...first];
  for (const f of second) {
    if (!seen.has(f.name)) {
      seen.add(f.name);
      merged.push(f);
    }
  }
  return merged;
}

function extractCsharpModelShape(
  lines: readonly string[],
  idx: number,
  trimmed: string
): { readonly fields: DomainModelField[]; readonly relations: DomainModelRelation[] } {
  const isRecord = /^record\b/.test(stripCsModifiers(trimmed));
  const positional = isRecord ? parsePositionalRecordFields(trimmed) : [];
  if (trimmed.includes(';') && !trimmed.includes('{')) {
    return { fields: positional, relations: [] };
  }
  const body = parseCsharpClassBody(lines, idx);
  return {
    fields: positional.length > 0 ? mergeUniqueModelFields(positional, body.fields) : body.fields,
    relations: body.relations,
  };
}

function tryRecordCsharpModel(
  lines: readonly string[],
  idx: number,
  meta: { readonly trimmed: string; readonly pendingTable?: string },
  ctx: CsharpModelScanContext
): boolean {
  if (!meta.trimmed.startsWith('public ')) return false;
  const typeM = MODEL_TYPE_HEAD_RE.exec(stripCsModifiers(meta.trimmed));
  if (!typeM?.[1]) return false;
  const modelName = typeM[1];
  const tableName = meta.pendingTable ?? ctx.fluentTables.get(modelName);
  const isEfEntity = Boolean(tableName) || ctx.dbSetEntities.has(modelName);
  if (!isEfEntity && NON_MODEL_CLASS_SUFFIXES.some((s) => modelName.endsWith(s))) return true;
  const { fields, relations } = extractCsharpModelShape(lines, idx, meta.trimmed);
  ctx.models.push({
    project_slug: ctx.projectSlug,
    name: modelName,
    kind: isEfEntity ? 'ef-entity' : 'csharp-dto',
    file: ctx.relFile,
    line: idx + 1,
    ...(tableName ? { table_name: tableName } : {}),
    ...(fields.length > 0 ? { fields } : {}),
    ...(relations.length > 0 ? { relations } : {}),
  });
  return true;
}

function scanCsharpModelsAndEnumsInFile(lines: readonly string[], ctx: CsharpModelScanContext): void {
  let pendingTable: string | undefined;
  for (const [i, line] of lines.entries()) {
    const trimmed = line.trim();
    const parsedTable = parseTableAttrLine(trimmed);
    if (parsedTable) {
      pendingTable = parsedTable;
      continue;
    }
    const enumM = CS_ENUM_DECL_RE.exec(trimmed);
    if (enumM?.[1]) {
      const values = extractCsharpEnumValues(lines, i, line);
      if (values.length > 0) {
        ctx.enums.push({
          project_slug: ctx.projectSlug,
          name: enumM[1],
          values,
          file: ctx.relFile,
          line: i + 1,
        });
      }
      pendingTable = undefined;
      continue;
    }
    if (tryRecordCsharpModel(lines, i, { trimmed, pendingTable }, ctx)) {
      pendingTable = undefined;
    }
  }
}

export function extractDotnetProviderArtifacts(
  project: DiscoveredProject,
  helpers: DotnetProviderHelpers
): {
  readonly endpoints: ProviderEndpoint[];
  readonly models: DomainModelSymbol[];
  readonly enums: DomainEnumSymbol[];
} {
  const csFiles = listFilteredCsFiles(project.absPath);
  const { dbSetEntities, fluentTables } = collectEfCoreProjectMetadata(project.absPath, csFiles);
  const endpoints: ProviderEndpoint[] = [];
  const models: DomainModelSymbol[] = [];
  const enums: DomainEnumSymbol[] = [];
  const seenEndpoints = new Set<string>();

  for (const relFile of csFiles) {
    const lines = readFileLines(project.absPath, relFile);
    const ctrlState: ControllerFileState = {
      projectSlug: project.slug,
      relFile,
      helpers,
      endpoints,
      seenEndpoints,
      classRouteResolved: '',
      ctrlToken: '',
      classAuthGuards: [],
      pending: createEmptyPendingAttrs(),
      inController: false,
    };
    for (const [i, rawLine] of lines.entries()) {
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
      scanControllerLine(lines, i, trimmed, ctrlState);
    }
    scanMinimalApisInFile(lines, ctrlState);
    scanCsharpModelsAndEnumsInFile(lines, {
      projectSlug: project.slug,
      relFile,
      dbSetEntities,
      fluentTables,
      models,
      enums,
    });
  }

  return { endpoints, models, enums };
}

function mapHttpClientMethodToVerb(methodName: string): HttpVerb {
  const lower = methodName.toLowerCase();
  if (lower.startsWith('post')) return 'POST';
  if (lower.startsWith('put')) return 'PUT';
  if (lower.startsWith('patch')) return 'PATCH';
  if (lower.startsWith('delete')) return 'DELETE';
  return 'GET';
}

function findEnclosingCsharpMethod(lines: readonly string[], idx: number): string | undefined {
  for (const raw of lines.slice(Math.max(0, idx - 30), idx + 1).reverse()) {
    const trimmed = raw.trim();
    if (!/^(?:public|private|protected|internal)\s/.test(trimmed)) continue;
    const m = parseCsMethodHead(stripCsModifiers(trimmed));
    if (m) return m.name;
  }
  return undefined;
}

function replaceCsharpInterpExprs(rawPath: string): string {
  let out = '';
  let idx = 0;
  while (idx < rawPath.length) {
    const open = rawPath.indexOf('{', idx);
    if (open < 0) return out + rawPath.slice(idx);
    const close = rawPath.indexOf('}', open + 1);
    if (close < 0) return out + rawPath.slice(idx);
    out += `${rawPath.slice(idx, open)}{param}`;
    idx = close + 1;
  }
  return out;
}

function normalizeDotnetCallUrl(
  rawUrl: string,
  filePrefix: string,
  ctx: DotnetConsumerContext
): { readonly normalizedPath: string; readonly baseUrlVar?: string; readonly isExternal: boolean } | null {
  const interp = CS_LEADING_INTERP_RE.exec(rawUrl.trim());
  if (interp?.[1] && interp[2]) {
    const parsed = ctx.parseConsumerCallUrl(
      replaceCsharpInterpExprs(interp[2]),
      filePrefix,
      ctx.envPrefixByKey
    );
    return parsed ? { ...parsed, baseUrlVar: interp[1] } : null;
  }
  return ctx.parseConsumerCallUrl(replaceCsharpInterpExprs(rawUrl), filePrefix, ctx.envPrefixByKey);
}

function extractMauiXamlViews(project: DiscoveredProject): UiViewEntry[] {
  const xamlFiles = collectProjectSourceFiles(project.absPath, XAML_EXTS, false).filter(
    (rel) => !BIN_BUILD_RE.test(rel) && path.basename(rel).toLowerCase() !== 'app.xaml'
  );
  const views: UiViewEntry[] = [];
  for (const relFile of xamlFiles) {
    const content = readFileLines(project.absPath, relFile).slice(0, 12).join('\n');
    if (!XAML_MAUI_ROOT_RE.test(content) && !XAML_VIEW_DIR_RE.test(relFile)) continue;
    const classAttr = XAML_CLASS_ATTR_RE.exec(content)?.[1];
    const fallbackName = path.basename(relFile, '.xaml');
    const name = classAttr ? tailAfterLastChar(classAttr, '.') : fallbackName;
    views.push({
      project_slug: project.slug,
      name,
      kind: 'screen',
      file: relFile,
      line: 1,
    });
  }
  return views;
}

function isHttpClientReceiver(receiverName: string): boolean {
  const lower = receiverName.toLowerCase();
  return lower.endsWith('client') || lower.endsWith('http');
}

function parseHttpClientInvocation(
  line: string,
  head: RegExpExecArray
): { readonly verb: HttpVerb; readonly rawUrl: string; readonly genericDto?: string } | null {
  if (!head[1] || !head[2] || !isHttpClientReceiver(head[1])) return null;
  const afterMethod = line.slice(head.index + head[0].length);
  const openIdx = afterMethod.indexOf('(');
  if (openIdx < 0) return null;
  const genericRaw = afterMethod.slice(0, openIdx).trim();
  const genericDto = genericRaw.startsWith('<')
    ? unwrapInnermostModelName(genericRaw.slice(1, -1))
    : undefined;
  const paren = extractParenSegmentAfter(afterMethod, openIdx) ?? '';
  const rawUrl = FIRST_DQ_RE.exec(paren)?.[1];
  if (!rawUrl) return null;
  return {
    verb: mapHttpClientMethodToVerb(head[2]),
    rawUrl,
    ...(genericDto ? { genericDto } : {}),
  };
}

function matchDotnetHttpCallLine(line: string): {
  readonly verb: HttpVerb;
  readonly rawUrl: string;
  readonly genericDto?: string;
} | null {
  const head = HTTP_CLIENT_CALL_RE.exec(line);
  const clientCall = head ? parseHttpClientInvocation(line, head) : null;
  if (clientCall) return clientCall;
  const reqMsgM = HTTP_REQ_MSG_RE.exec(line);
  if (reqMsgM?.[1] && reqMsgM[2]) {
    return { verb: mapHttpClientMethodToVerb(reqMsgM[1]), rawUrl: reqMsgM[2] };
  }
  return null;
}

function detectFileBaseAddressPrefix(
  lines: readonly string[],
  ctx: DotnetConsumerContext,
  basePrefixes: Set<string>
): string {
  let filePrefix = ctx.defaultPrefix;
  for (const line of lines) {
    const baseM = BASE_ADDRESS_RE.exec(line);
    const pref = baseM?.[1] ? ctx.extractUrlPathPrefix(baseM[1]) : null;
    if (pref) {
      filePrefix = pref;
      basePrefixes.add(pref);
    }
  }
  return filePrefix;
}

function buildDotnetConsumerCallRecord(
  lines: readonly string[],
  idx: number,
  filePrefix: string,
  meta: {
    readonly line: string;
    readonly projectSlug: string;
    readonly relFile: string;
    readonly ctx: DotnetConsumerContext;
  }
): ConsumerHttpCall | null {
  const matched = matchDotnetHttpCallLine(meta.line);
  if (!matched) return null;
  const parsed = normalizeDotnetCallUrl(matched.rawUrl, filePrefix, meta.ctx);
  if (!parsed) return null;
  const snippet = lines.slice(Math.max(0, idx - 6), Math.min(lines.length, idx + 6)).join('\n');
  const caller = findEnclosingCsharpMethod(lines, idx);
  const isReqGeneric =
    matched.verb === 'POST' || matched.verb === 'PUT' || matched.verb === 'PATCH';
  return {
    project_slug: meta.projectSlug,
    channel: meta.ctx.channel,
    method: matched.verb,
    raw_url: matched.rawUrl,
    normalized_path: parsed.normalizedPath,
    ...(parsed.baseUrlVar ? { base_url_var: parsed.baseUrlVar } : {}),
    client_kind: CLIENT_KIND_DOTNET,
    is_external: parsed.isExternal,
    file: meta.relFile,
    line: idx + 1,
    ...(caller ? { caller_function: caller } : {}),
    ...(matched.genericDto && isReqGeneric ? { request_type_arg: matched.genericDto } : {}),
    ...(matched.genericDto && !isReqGeneric ? { response_type_arg: matched.genericDto } : {}),
    has_error_handling: CS_ERROR_HANDLING_RE.test(snippet),
  };
}

function scanCsharpConsumerFile(
  projectSlug: string,
  relFile: string,
  lines: readonly string[],
  opts: {
    readonly ctx: DotnetConsumerContext;
    readonly basePrefixes: Set<string>;
    readonly calls: ConsumerHttpCall[];
  }
): void {
  const filePrefix = detectFileBaseAddressPrefix(lines, opts.ctx, opts.basePrefixes);
  for (const [i, line] of lines.entries()) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('//')) continue;
    const call = buildDotnetConsumerCallRecord(lines, i, filePrefix, {
      line,
      projectSlug,
      relFile,
      ctx: opts.ctx,
    });
    if (call) opts.calls.push(call);
  }
}

function extractRazorViews(project: DiscoveredProject): UiViewEntry[] {
  const views: UiViewEntry[] = [];
  const razorFiles = collectProjectSourceFiles(project.absPath, RAZOR_EXTS, false).filter(
    (rel) => !BIN_BUILD_RE.test(rel)
  );
  for (const relFile of razorFiles) {
    const base = path.basename(relFile);
    if (EXEMPT_RAZOR_SHELLS.has(base.toLowerCase())) continue;
    const stem = base.replace(/\.(?:razor|cshtml)$/i, '');
    const lines = readFileLines(project.absPath, relFile);
    let foundPage = false;
    for (const [i, line] of lines.entries()) {
      const pm = RAZOR_PAGE_DIRECTIVE_RE.exec(line);
      if (pm?.[1]) {
        foundPage = true;
        views.push({
          project_slug: project.slug,
          name: `${stem} (${pm[1]})`,
          kind: 'page',
          file: relFile,
          line: i + 1,
        });
      }
    }
    if (!foundPage) {
      views.push({
        project_slug: project.slug,
        name: stem,
        kind: 'view',
        file: relFile,
        line: 1,
      });
    }
  }
  return views;
}

export function extractDotnetConsumerArtifacts(
  project: DiscoveredProject,
  ctx: DotnetConsumerContext
): {
  readonly calls: ConsumerHttpCall[];
  readonly views: UiViewEntry[];
  readonly basePrefixes: string[];
} {
  const calls: ConsumerHttpCall[] = [];
  const basePrefixes = new Set<string>();
  for (const relFile of listFilteredCsFiles(project.absPath)) {
    const lines = readFileLines(project.absPath, relFile);
    scanCsharpConsumerFile(project.slug, relFile, lines, { ctx, basePrefixes, calls });
  }
  const razorFiles = collectProjectSourceFiles(project.absPath, RAZOR_EXTS, false).filter(
    (rel) => !BIN_BUILD_RE.test(rel)
  );
  for (const relFile of razorFiles) {
    const lines = readFileLines(project.absPath, relFile);
    scanCsharpConsumerFile(project.slug, relFile, lines, { ctx, basePrefixes, calls });
  }
  return {
    calls,
    views: [...extractMauiXamlViews(project), ...extractRazorViews(project)],
    basePrefixes: Array.from(basePrefixes).sort((a, b) => a.localeCompare(b)),
  };
}

function classifyDotnetConfigKey(
  key: string,
  classifyEnvKey: (key: string) => EnvCategory
): EnvCategory {
  if (DOTNET_SECRET_KEY_RE.test(key)) return 'secret_redacted';
  return classifyEnvKey(key.replace(/:/g, '_').toUpperCase());
}

function flattenJsonConfigEntries(
  obj: Record<string, unknown>,
  prefix: string,
  out: Array<readonly [string, string]>
): void {
  for (const [k, v] of Object.entries(obj)) {
    const fullKey = prefix ? `${prefix}:${k}` : k;
    if (typeof v === 'object' && v !== null && !Array.isArray(v)) {
      flattenJsonConfigEntries(v as Record<string, unknown>, fullKey, out);
    } else if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
      out.push([fullKey, String(v)]);
    }
  }
}

function findJsonKeyLine(lines: readonly string[], fullKey: string): number {
  const leaf = tailAfterLastChar(fullKey, ':');
  const idx = lines.findIndex((ln) => ln.includes(`"${leaf}"`));
  return idx >= 0 ? idx + 1 : 1;
}

function parseAppsettingsFile(
  project: DiscoveredProject,
  relFile: string,
  helpers: DotnetEnvHelpers,
  out: EnvVarEntry[]
): void {
  const full = path.join(project.absPath, relFile);
  if (!isSafeRegularFile(full)) return;
  let parsed: unknown;
  let raw: string;
  try {
    raw = fs.readFileSync(full, UTF8_ENCODING).replace(/^\uFEFF/, '');
    parsed = JSON.parse(raw);
  } catch {
    return;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return;
  const lines = raw.split(/\r?\n/);
  const flat: Array<readonly [string, string]> = [];
  flattenJsonConfigEntries(parsed as Record<string, unknown>, '', flat);
  const envFileKind =
    path.basename(relFile).toLowerCase() === APPSETTINGS_BASE_NAME ? 'example' : 'runtime';

  for (const [key, rawVal] of flat) {
    const isSecret = DOTNET_SECRET_KEY_RE.test(key) || CONN_STR_VALUE_RE.test(rawVal);
    const sanitized = isSecret
      ? { category: 'secret_redacted' as const, sanitizedSample: REDACTED_ENV_VALUE }
      : helpers.sanitizeEnvSample(key.replace(/:/g, '_').toUpperCase(), rawVal);
    out.push({
      project_slug: project.slug,
      key,
      source: 'env_file',
      env_file_kind: envFileKind,
      category: sanitized.category,
      ...(sanitized.sanitizedSample !== undefined ? { sanitized_sample: sanitized.sanitizedSample } : {}),
      file: relFile,
      line: findJsonKeyLine(lines, key),
    });
  }
}

function scanConfigLineRefs(
  line: string,
  lineNo: number,
  recordKey: (key: string, lineNumber: number) => void
): void {
  for (const [re, prefix] of CONFIG_REF_PATTERNS) {
    re.lastIndex = 0;
    let m = re.exec(line);
    while (m !== null) {
      if (m[1]) recordKey(`${prefix}${m[1]}`, lineNo);
      m = re.exec(line);
    }
  }
}

function scanCsharpConfigCodeRefs(
  project: DiscoveredProject,
  relFile: string,
  helpers: DotnetEnvHelpers,
  out: EnvVarEntry[]
): void {
  const lines = readFileLines(project.absPath, relFile);
  const seen = new Set<string>();
  const recordKey = (key: string, lineNo: number): void => {
    if (!key || seen.has(key)) return;
    seen.add(key);
    out.push({
      project_slug: project.slug,
      key,
      source: 'code_ref',
      category: classifyDotnetConfigKey(key, helpers.classifyEnvKey),
      file: relFile,
      line: lineNo,
    });
  };
  for (const [i, line] of lines.entries()) {
    scanConfigLineRefs(line, i + 1, recordKey);
  }
}

export function extractDotnetEnvVars(
  project: DiscoveredProject,
  helpers: DotnetEnvHelpers
): EnvVarEntry[] {
  const out: EnvVarEntry[] = [];
  const jsonFiles = collectProjectSourceFiles(project.absPath, JSON_EXTS, false).filter((rel) => {
    const base = path.basename(rel).toLowerCase();
    return (
      !BIN_BUILD_RE.test(rel) &&
      (base === APPSETTINGS_BASE_NAME || (base.startsWith('appsettings.') && base.endsWith('.json')))
    );
  });
  for (const relFile of jsonFiles) {
    parseAppsettingsFile(project, relFile, helpers, out);
  }
  for (const relFile of listFilteredCsFiles(project.absPath)) {
    scanCsharpConfigCodeRefs(project, relFile, helpers, out);
  }
  return out;
}
