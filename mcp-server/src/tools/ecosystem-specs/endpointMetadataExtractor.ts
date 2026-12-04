// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import type { EndpointAccessPolicy, ProviderEndpoint } from './types.js';

type EndpointMetaFields = Pick<
  ProviderEndpoint,
  | 'handler_name'
  | 'summary'
  | 'path_params'
  | 'query_params'
  | 'request_model'
  | 'response_model'
  | 'status_codes'
  | 'access_policy'
>;

const PATH_PARAM_RE = /^[A-Za-z_][A-Za-z0-9_-]*$/;
const PY_DEF_LINE_RE = /^def\s+([A-Za-z_]\w*)\s*\(/;
const PY_STATUS_CODE_RE = /\bstatus_code\s*=\s*(?:status\.HTTP_|HTTP_)?(\d{3})(?!\d)/;
const PY_RESPONSE_MODEL_RE = /\bresponse_model\s*=\s*(?:list\[)?([A-Z]\w*)\]?/;
const PY_RETURN_MODEL_RE = /\)\s*->\s*(?:list\[)?([A-Z]\w*)\]?\s*:/;
const PY_PARAM_MODEL_RE = /\b[a-z_]\w*\s*:\s*(?:Annotated\[)?([A-Z]\w*)(?:[,\s\]=]|$)/;
const PY_QUERY_ANNOTATED_RE = /\b([a-z_]\w*)\s*:\s*Annotated\[[^,\]]{1,80},\s*Query\(/g;
const PY_QUERY_DEFAULT_RE = /\b([a-z_]\w*)\s*:\s*[^=,\r\n]{1,60}=\s*Query\(/g;
const PY_DEPENDS_RE = /\bDepends\(\s*([A-Za-z_][\w.]*)/g;
const PY_DOCSTRING_RE = /^(?:"""|''')([^"'\r\n]{1,160})/;

const NODE_GUARD_RE = /@(?:UseGuards|Roles|RequirePermissions)\(([^)\r\n]{1,160})\)/;
const NODE_STATUS_RE = /@HttpCode\(\s*(?:HttpStatus\.\w+|(\d{3}))\s*\)/;
const NODE_METHOD_HEAD_RE = /^([a-zA-Z_$]\w*)\s*\(/;
const NODE_RETURN_TYPE_RE = /\)\s*:\s*(?:Promise<)?([A-Z]\w*)/;
const NODE_BODY_DTO_RE = /@Body\([^)\r\n]{0,60}\)\s*\w+\s*:\s*([A-Z]\w*)/;
const NODE_QUERY_PARAM_RE = /@Query\(\s*['"]([a-zA-Z_]\w*)['"]\s*\)/g;
const NODE_EXPRESS_MW_RE = /\b(auth\w*|require\w*|verify\w*|guard\w*|jwt\w*|rbac\w*)\b/gi;
const FASTIFY_HOOK_ARRAY_RE = /\b(?:preHandler|onRequest)\s*:\s*\[([^\]]{1,200})\]/g;
const FASTIFY_HOOK_SINGLE_RE = /\b(?:preHandler|onRequest)\s*:\s*([A-Za-z_$][\w$.]*)/g;
const NODE_JSDOC_SUMMARY_RE = /^\*\s+([^@\r\n*][^\r\n]{1,140})/;

const PHP_TUPLE_ACTION_RE = /\[\s*([A-Z]\w*)::class\s*,\s*['"]([a-zA-Z_]\w*)['"]\s*\]/;
const PHP_AT_ACTION_RE = /['"]([A-Z]\w*@[a-zA-Z_]\w*)['"]/;
const PHP_MIDDLEWARE_RE = /->middleware\(\s*(?:\[([^\]]{1,160})\]|['"]([^'"]{1,80})['"])/;
const PHP_IS_GRANTED_RE = /#\[IsGranted\(\s*['"]([^'"]+)['"]/;

const AUTH_KEYWORD_RE = /auth|user|token|jwt|session|role|perm|guard|tenant|claims|sanctum|verified/i;
const BUILTIN_PY_TYPES: ReadonlySet<string> = new Set([
  'Request',
  'Response',
  'BackgroundTasks',
  'UploadFile',
  'Header',
  'Query',
  'Path',
  'Cookie',
  'Depends',
  'Session',
  'AsyncSession',
  'HTTPAuthorizationCredentials',
]);

export function cleanRouteParamToken(raw: string): string {
  let start = 0;
  let end = raw.length;
  while (start < end && raw[start] === '*') start += 1;
  while (end > start && raw[end - 1] === '?') end -= 1;
  return raw.slice(start, end).trim();
}

export function stripRouteQueryOrHash(rawPath: string): string {
  let depth = 0;
  for (let i = 0; i < rawPath.length; i += 1) {
    const ch = rawPath[i];
    if (ch === '{') depth += 1;
    else if (ch === '}' && depth > 0) depth -= 1;
    else if (depth === 0 && (ch === '#' || (ch === '?' && rawPath[i + 1] !== '/'))) {
      return rawPath.slice(0, i);
    }
  }
  return rawPath;
}

export function isValidPathParamName(name: string): boolean {
  return PATH_PARAM_RE.test(name);
}

export interface BraceTokenSpan {
  readonly start: number;
  readonly end: number;
  readonly body: string;
}

export function extractBraceTokens(segment: string): BraceTokenSpan[] {
  const out: BraceTokenSpan[] = [];
  let depth = 0;
  let openIdx = -1;
  for (let i = 0; i < segment.length; i += 1) {
    const ch = segment[i];
    if (ch === '{') {
      if (depth === 0) openIdx = i;
      depth += 1;
    } else if (ch === '}' && depth > 0) {
      depth -= 1;
      if (depth === 0 && openIdx >= 0) {
        out.push({ start: openIdx, end: i, body: segment.slice(openIdx + 1, i) });
        openIdx = -1;
      }
    }
  }
  return out;
}

function extractBraceParamName(innerBody: string): string | null {
  const sepIdx = innerBody.search(/[:=]/);
  const raw = sepIdx >= 0 ? innerBody.slice(0, sepIdx) : innerBody;
  const name = cleanRouteParamToken(raw.trim());
  return PATH_PARAM_RE.test(name) ? name : null;
}

function extractBraceSegmentNames(segment: string): string[] {
  const names: string[] = [];
  for (const token of extractBraceTokens(segment)) {
    const name = extractBraceParamName(token.body);
    if (name) names.push(name);
  }
  return names;
}

function extractSegmentParamNames(segment: string): string[] {
  if (segment.includes('{')) {
    const braceNames = extractBraceSegmentNames(segment);
    if (braceNames.length > 0) return braceNames;
  }
  if (segment.startsWith('<') && segment.endsWith('>')) {
    const innerBody = segment.slice(1, -1);
    const colonIdx = innerBody.lastIndexOf(':');
    const raw = colonIdx >= 0 ? innerBody.slice(colonIdx + 1) : innerBody;
    const name = cleanRouteParamToken(raw.trim());
    return PATH_PARAM_RE.test(name) ? [name] : [];
  }
  if (segment.startsWith(':')) {
    const name = cleanRouteParamToken(segment.slice(1).trim());
    return PATH_PARAM_RE.test(name) ? [name] : [];
  }
  return [];
}

export function extractPathParams(routePath: string): string[] {
  const params: string[] = [];
  const seen = new Set<string>();
  for (const rawSeg of stripRouteQueryOrHash(routePath).split('/')) {
    for (const name of extractSegmentParamNames(rawSeg.trim())) {
      if (!seen.has(name)) {
        seen.add(name);
        params.push(name);
      }
    }
  }
  return params;
}

function buildAccessPolicy(guards: readonly string[]): EndpointAccessPolicy | undefined {
  if (guards.length === 0) return undefined;
  const sorted = Array.from(new Set(guards)).sort((a, b) => a.localeCompare(b));
  return {
    auth_required: sorted.some((g) => AUTH_KEYWORD_RE.test(g)),
    guards_or_roles: sorted,
  };
}

function assembleMetaFields(raw: {
  readonly handlerName?: string;
  readonly summary?: string;
  readonly pathParams?: readonly string[];
  readonly queryParams?: readonly string[];
  readonly requestModel?: string;
  readonly responseModel?: string;
  readonly statusCodes?: readonly number[];
  readonly accessPolicy?: EndpointAccessPolicy;
}): EndpointMetaFields {
  return {
    ...(raw.handlerName ? { handler_name: raw.handlerName } : {}),
    ...(raw.summary ? { summary: raw.summary } : {}),
    ...(raw.pathParams && raw.pathParams.length > 0 ? { path_params: [...raw.pathParams] } : {}),
    ...(raw.queryParams && raw.queryParams.length > 0 ? { query_params: [...raw.queryParams] } : {}),
    ...(raw.requestModel ? { request_model: raw.requestModel } : {}),
    ...(raw.responseModel ? { response_model: raw.responseModel } : {}),
    ...(raw.statusCodes && raw.statusCodes.length > 0 ? { status_codes: [...raw.statusCodes] } : {}),
    ...(raw.accessPolicy ? { access_policy: raw.accessPolicy } : {}),
  };
}

function collectPythonSignatureBlock(
  lines: readonly string[],
  defIdx: number
): { readonly sigText: string; readonly docSummary?: string } {
  const parts: string[] = [];
  let endIdx = defIdx;
  for (const [offset, rawLine] of lines.slice(defIdx, defIdx + 12).entries()) {
    const ln = rawLine.trim();
    parts.push(ln);
    endIdx = defIdx + offset;
    if (ln.endsWith(':')) break;
  }
  const nextLine = (lines[endIdx + 1] ?? '').trimStart();
  const docMatch = PY_DOCSTRING_RE.exec(nextLine);
  const docSummary = docMatch?.[1]?.replace(/(?:"""|''')\s*$/, '').trim();
  return { sigText: parts.join(' '), ...(docSummary ? { docSummary } : {}) };
}

function collectRegexGroupOne(text: string, re: RegExp): string[] {
  const items: string[] = [];
  re.lastIndex = 0;
  let m = re.exec(text);
  while (m !== null) {
    if (m[1]) items.push(m[1]);
    m = re.exec(text);
  }
  return items;
}

function extractPythonRequestModel(sigText: string): string | undefined {
  const open = sigText.indexOf('(');
  const close = sigText.lastIndexOf(')');
  if (open < 0 || close <= open) return undefined;
  for (const seg of sigText.slice(open + 1, close).split(',')) {
    if (seg.includes('Depends(') || seg.includes('Header(') || seg.includes('Query(') || seg.includes('Path(')) {
      continue;
    }
    const m = PY_PARAM_MODEL_RE.exec(seg);
    if (m?.[1] && !BUILTIN_PY_TYPES.has(m[1])) return m[1];
  }
  return undefined;
}

function resolvePythonResponseModel(decoratorBlock: string, sigText: string): string | undefined {
  const respDec = PY_RESPONSE_MODEL_RE.exec(decoratorBlock);
  if (respDec?.[1]) return respDec[1];
  const retModel = PY_RETURN_MODEL_RE.exec(sigText);
  return retModel?.[1] && !BUILTIN_PY_TYPES.has(retModel[1]) ? retModel[1] : undefined;
}

function stripPyAsync(line: string): string {
  const trimmed = line.trimStart();
  return trimmed.startsWith('async ') ? trimmed.slice(6).trimStart() : trimmed;
}

function stripTsMethodModifiers(line: string): string {
  let cur = line.trimStart();
  for (const kw of ['public ', 'private ', 'protected ', 'async ']) {
    if (cur.startsWith(kw)) cur = cur.slice(kw.length).trimStart();
  }
  return cur;
}

export function extractPythonEndpointMeta(
  lines: readonly string[],
  decoratorIdx: number,
  routePath: string
): EndpointMetaFields {
  const decParts: string[] = [];
  let defIdx = -1;
  let defLine = '';
  for (const [offset, ln] of lines.slice(decoratorIdx, decoratorIdx + 12).entries()) {
    if (PY_DEF_LINE_RE.test(stripPyAsync(ln))) {
      defIdx = decoratorIdx + offset;
      defLine = ln;
      break;
    }
    decParts.push(ln.trim());
  }
  const decoratorBlock = decParts.join(' ');
  const statusMatch = PY_STATUS_CODE_RE.exec(decoratorBlock);
  const handlerMatch = defLine ? PY_DEF_LINE_RE.exec(stripPyAsync(defLine)) : null;
  const sig = defIdx >= 0 ? collectPythonSignatureBlock(lines, defIdx) : { sigText: '' };
  const queryParams = sig.sigText
    ? Array.from(
        new Set([
          ...collectRegexGroupOne(sig.sigText, PY_QUERY_ANNOTATED_RE),
          ...collectRegexGroupOne(sig.sigText, PY_QUERY_DEFAULT_RE),
        ])
      )
    : [];
  const guards = collectRegexGroupOne(`${decoratorBlock} ${sig.sigText}`, PY_DEPENDS_RE);

  return assembleMetaFields({
    handlerName: handlerMatch?.[1],
    summary: sig.docSummary,
    pathParams: extractPathParams(routePath),
    queryParams,
    requestModel: sig.sigText ? extractPythonRequestModel(sig.sigText) : undefined,
    responseModel: resolvePythonResponseModel(decoratorBlock, sig.sigText),
    statusCodes: statusMatch?.[1] ? [Number(statusMatch[1])] : undefined,
    accessPolicy: buildAccessPolicy(guards),
  });
}

function findPrecedingJsDocSummary(lines: readonly string[], lineIdx: number): string | undefined {
  const windowLines = lines.slice(Math.max(0, lineIdx - 8), lineIdx).reverse();
  for (const raw of windowLines) {
    const trimmed = raw.trim();
    if (trimmed.startsWith('/**') || trimmed === '') continue;
    const m = NODE_JSDOC_SUMMARY_RE.exec(trimmed);
    if (m?.[1]) return m[1].trim();
    if (!trimmed.startsWith('*') && !trimmed.startsWith('@')) break;
  }
  return undefined;
}

interface ParsedNestMethodInfo {
  readonly handlerName: string;
  readonly requestModel?: string;
  readonly responseModel?: string;
  readonly queryParams: string[];
}

function parseNestMethodLine(line: string): ParsedNestMethodInfo | null {
  const trimmed = line.trimStart();
  if (trimmed.startsWith('@')) return null;
  const cleaned = stripTsMethodModifiers(trimmed);
  const nm = NODE_METHOD_HEAD_RE.exec(cleaned);
  if (!nm?.[1]) return null;
  const openIdx = cleaned.indexOf('(');
  const closeIdx = cleaned.lastIndexOf(')');
  const paramsStr = closeIdx > openIdx ? cleaned.slice(openIdx + 1, closeIdx) : '';
  const bodyDto = NODE_BODY_DTO_RE.exec(paramsStr)?.[1];
  const queryParams = collectRegexGroupOne(paramsStr, NODE_QUERY_PARAM_RE);
  const tailAfterParams = closeIdx > openIdx ? cleaned.slice(closeIdx) : cleaned;
  const retMatch = NODE_RETURN_TYPE_RE.exec(tailAfterParams)?.[1];
  const responseModel = retMatch && retMatch !== 'Promise' && retMatch !== 'Void' ? retMatch : undefined;
  return {
    handlerName: nm[1],
    ...(bodyDto ? { requestModel: bodyDto } : {}),
    ...(responseModel ? { responseModel } : {}),
    queryParams,
  };
}

function scanNestWindow(
  lines: readonly string[],
  lineIdx: number
): {
  readonly guards: string[];
  readonly statusCode?: number;
  readonly methodInfo?: ParsedNestMethodInfo;
} {
  const guards: string[] = [];
  let statusCode: number | undefined;
  let methodInfo: ParsedNestMethodInfo | undefined;
  const start = Math.max(0, lineIdx - 4);
  for (const [offset, ln] of lines.slice(start, lineIdx + 6).entries()) {
    const i = start + offset;
    const g = NODE_GUARD_RE.exec(ln);
    if (g?.[1]) guards.push(g[1].trim());
    const st = NODE_STATUS_RE.exec(ln);
    if (st?.[1]) statusCode = Number(st[1]);
    if (i > lineIdx && !methodInfo) {
      const parsed = parseNestMethodLine(ln);
      if (parsed) methodInfo = parsed;
    }
  }
  return { guards, ...(statusCode ? { statusCode } : {}), ...(methodInfo ? { methodInfo } : {}) };
}

function collectFastifyHookGuards(lines: readonly string[], lineIdx: number): string[] {
  const windowText = lines.slice(lineIdx, Math.min(lines.length, lineIdx + 8)).join(' ');
  const guards: string[] = [];
  FASTIFY_HOOK_ARRAY_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = FASTIFY_HOOK_ARRAY_RE.exec(windowText)) !== null) {
    for (const part of (m[1] ?? '').split(',')) {
      const cleaned = part.trim();
      if (cleaned) guards.push(cleaned);
    }
  }
  FASTIFY_HOOK_SINGLE_RE.lastIndex = 0;
  while ((m = FASTIFY_HOOK_SINGLE_RE.exec(windowText)) !== null) {
    if (m[1]) guards.push(m[1].trim());
  }
  return guards;
}

export function extractNodeEndpointMeta(
  lines: readonly string[],
  lineIdx: number,
  routePath: string,
  isNest: boolean
): EndpointMetaFields {
  const summary = findPrecedingJsDocSummary(lines, lineIdx);
  if (!isNest) {
    const guards = [
      ...collectRegexGroupOne(lines[lineIdx] ?? '', NODE_EXPRESS_MW_RE),
      ...collectFastifyHookGuards(lines, lineIdx),
    ];
    return assembleMetaFields({
      summary,
      pathParams: extractPathParams(routePath),
      accessPolicy: buildAccessPolicy(guards),
    });
  }
  const nest = scanNestWindow(lines, lineIdx);
  return assembleMetaFields({
    handlerName: nest.methodInfo?.handlerName,
    summary,
    pathParams: extractPathParams(routePath),
    queryParams: nest.methodInfo?.queryParams,
    requestModel: nest.methodInfo?.requestModel,
    responseModel: nest.methodInfo?.responseModel,
    statusCodes: nest.statusCode ? [nest.statusCode] : undefined,
    accessPolicy: buildAccessPolicy(nest.guards),
  });
}

function parsePhpHandlerName(windowText: string): string | undefined {
  const tuple = PHP_TUPLE_ACTION_RE.exec(windowText);
  if (tuple?.[1] && tuple[2]) return `${tuple[1]}::${tuple[2]}`;
  return PHP_AT_ACTION_RE.exec(windowText)?.[1];
}

function collectPhpGuards(windowText: string): string[] {
  const guards: string[] = [];
  const mw = PHP_MIDDLEWARE_RE.exec(windowText);
  const rawMw = mw?.[1] ?? mw?.[2];
  if (rawMw) {
    for (const part of rawMw.split(',')) {
      const cleaned = part.replace(/['"\s]/g, '');
      if (cleaned) guards.push(cleaned);
    }
  }
  const granted = PHP_IS_GRANTED_RE.exec(windowText);
  if (granted?.[1]) guards.push(granted[1]);
  return guards;
}

function collectPhpRouteStatement(lines: readonly string[], lineIdx: number): string {
  const parts: string[] = [];
  for (const raw of lines.slice(lineIdx, lineIdx + 4)) {
    const ln = raw.trim();
    parts.push(ln);
    if (ln.includes(';')) break;
  }
  return parts.join(' ');
}

function collectPrecedingPhpAttributes(lines: readonly string[], lineIdx: number): string {
  const attrs: string[] = [];
  for (const raw of lines.slice(Math.max(0, lineIdx - 2), lineIdx).reverse()) {
    const trimmed = raw.trim();
    if (trimmed.startsWith('#[')) {
      attrs.push(trimmed);
    } else if (trimmed.length > 0) {
      break;
    }
  }
  return attrs.join(' ');
}

export function extractPhpEndpointMeta(
  lines: readonly string[],
  lineIdx: number,
  routePath: string
): EndpointMetaFields {
  const stmtText = collectPhpRouteStatement(lines, lineIdx);
  const attrPrefix = collectPrecedingPhpAttributes(lines, lineIdx);
  const guardText = attrPrefix ? `${attrPrefix} ${stmtText}` : stmtText;
  return assembleMetaFields({
    handlerName: parsePhpHandlerName(stmtText),
    pathParams: extractPathParams(routePath),
    accessPolicy: buildAccessPolicy(collectPhpGuards(guardText)),
  });
}

function extractRefSchemaName(obj: unknown): string | undefined {
  if (typeof obj !== 'object' || obj === null) return undefined;
  const rec = obj as Record<string, unknown>;
  if (typeof rec.$ref === 'string') {
    return rec.$ref.split('/').pop();
  }
  if (rec.items && typeof rec.items === 'object') {
    return extractRefSchemaName(rec.items);
  }
  return undefined;
}

function extractOpenApiQueryParams(rawParams: unknown): string[] {
  if (!Array.isArray(rawParams)) return [];
  const out: string[] = [];
  for (const p of rawParams) {
    if (typeof p !== 'object' || p === null) continue;
    const prec = p as Record<string, unknown>;
    if (prec.in === 'query' && typeof prec.name === 'string') out.push(prec.name);
  }
  return out;
}

function extractFirstContentSchema(
  holder: { content?: Record<string, { schema?: unknown }> } | undefined
): string | undefined {
  const first = holder?.content ? Object.values(holder.content)[0]?.schema : undefined;
  return extractRefSchemaName(first);
}

export function extractOpenApiOpMeta(routePath: string, opObj: unknown): EndpointMetaFields {
  const pathParams = extractPathParams(routePath);
  if (typeof opObj !== 'object' || opObj === null) {
    return assembleMetaFields({ pathParams });
  }
  const op = opObj as Record<string, unknown>;
  const reqBody = op.requestBody as { content?: Record<string, { schema?: unknown }> } | undefined;
  const responses = (op.responses ?? {}) as Record<string, { content?: Record<string, { schema?: unknown }> }>;
  const statusCodes = Object.keys(responses)
    .map((k) => Number(k))
    .filter((n) => Number.isFinite(n) && n >= 100 && n < 600)
    .sort((a, b) => a - b);
  const hasSecurity = Array.isArray(op.security) && op.security.length > 0;

  return assembleMetaFields({
    handlerName: typeof op.operationId === 'string' ? op.operationId : undefined,
    summary: typeof op.summary === 'string' ? op.summary : undefined,
    pathParams,
    queryParams: extractOpenApiQueryParams(op.parameters),
    requestModel: extractFirstContentSchema(reqBody),
    responseModel: extractFirstContentSchema(responses['200'] ?? responses['201']),
    statusCodes,
    accessPolicy: hasSecurity ? { auth_required: true, guards_or_roles: ['openapi-security'] } : undefined,
  });
}
