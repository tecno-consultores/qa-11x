// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as path from 'node:path';
import { writeTextAtomicSafe } from './atomicWriter.js';
import {
  cleanRouteParamToken,
  extractBraceTokens,
  isValidPathParamName,
  stripRouteQueryOrHash,
} from './endpointMetadataExtractor.js';
import { toPosixRel } from './projectDiscovery.js';
import { serializeToYaml } from './yamlSerializer.js';
import {
  CONTRACTS_SUBDIR_NAME,
  DEFAULT_OPENAPI_GENERATION_MODE,
  ECOSYSTEM_INVENTORY_SCHEMA_VERSION,
  type DomainEnumSymbol,
  type DomainModelField,
  type DomainModelSymbol,
  type HttpVerb,
  type OpenApiGenerationMode,
  type OpenApiGenerationRecord,
  type OpenApiSkipReason,
  type ProjectAnalysisRecord,
  type ProviderEndpoint,
} from './types.js';

const JSON_MEDIA_TYPE = 'application/json';
const SCHEMA_REF_PREFIX = '#/components/schemas/';
const EXT_QA11X_SOURCE = 'x-qa11x-source';
const FMT_UUID = 'uuid';
const TYPE_STRING = 'string';
const TYPE_INTEGER = 'integer';
const TYPE_NUMBER = 'number';
const TYPE_BOOLEAN = 'boolean';
const TYPE_OBJECT = 'object';
const TYPE_ARRAY = 'array';
const TYPE_NULL = 'null';

const VERSION_SEGMENT_RE = /^(?:api|v\d+)$/i;
const MUTATING_VERBS: ReadonlySet<HttpVerb> = new Set(['POST', 'PUT', 'PATCH']);
const WRAPPER_OPTIONAL_RE = /^(?:Optional|Nullable)<(.+)>$|^Optional\[(.+)\]$/i;
const ANGLE_LIST_WRAPPERS: ReadonlySet<string> = new Set([
  'list',
  'ilist',
  'ireadonlylist',
  'ireadonlycollection',
  'ienumerable',
  'icollection',
  'hashset',
  'iset',
  'set',
  'sequence',
  'array',
  'readonlyarray',
]);
const BRACKET_LIST_WRAPPERS: ReadonlySet<string> = new Set(['list', 'sequence', 'set']);
const MAP_OBJECT_RE = /^(?:Dictionary|IDictionary|IReadOnlyDictionary|Record|Map|dict|Dict)[<[].+[>\]]$/;
const ZOD_TYPE_RE = /^z\.([a-zA-Z]+)\(/;
const UUID_TYPES: ReadonlySet<string> = new Set(['guid', 'uuid']);
const DATETIME_TYPES: ReadonlySet<string> = new Set(['datetime', 'datetimeoffset', 'date']);
const INTEGER_TYPES: ReadonlySet<string> = new Set([
  'int',
  'int32',
  'int64',
  'long',
  'short',
  'byte',
  'integer',
  'bigint',
]);
const NUMBER_TYPES: ReadonlySet<string> = new Set(['decimal', 'float', 'double', 'number']);
const BOOLEAN_TYPES: ReadonlySet<string> = new Set(['bool', 'boolean']);
const OBJECT_TYPES: ReadonlySet<string> = new Set([
  'object',
  'any',
  'unknown',
  'dict',
  'jsonelement',
  'jobject',
  'array',
]);
const STRING_TYPES: ReadonlySet<string> = new Set(['string', 'str', 'char', 'text']);

export interface GenerateOpenApiContractsInput {
  readonly workspaceReal: string;
  readonly outputRealDir: string;
  readonly projects: readonly ProjectAnalysisRecord[];
  readonly mode?: OpenApiGenerationMode;
}

function trimOuterUnderscores(raw: string): string {
  let start = 0;
  let end = raw.length;
  while (start < end && raw[start] === '_') start += 1;
  while (end > start && raw[end - 1] === '_') end -= 1;
  return raw.slice(start, end);
}

function sanitizePathParamName(raw: string): string {
  const cleaned = cleanRouteParamToken(raw);
  if (isValidPathParamName(cleaned)) return cleaned;
  const normalized = cleaned.replace(/[^A-Za-z0-9_-]+/g, '_');
  return isValidPathParamName(normalized) ? normalized : 'param';
}

function sanitizeSchemaName(raw: string): string {
  const cleaned = trimOuterUnderscores(raw.replace(/[^a-zA-Z0-9._-]+/g, '_'));
  return cleaned || 'Schema';
}

function trimTrailingPathSlashes(raw: string): string {
  let end = raw.length;
  while (end > 1 && raw[end - 1] === '/') end -= 1;
  return raw.slice(0, end);
}

const NULL_UNION_TOKENS: ReadonlySet<string> = new Set(['None', 'null', 'undefined']);

function allocateUniquePathParamName(baseName: string, usedNames: Set<string>): string {
  if (!usedNames.has(baseName)) {
    usedNames.add(baseName);
    return baseName;
  }
  let suffix = 2;
  while (usedNames.has(`${baseName}_${suffix}`)) suffix += 1;
  const unique = `${baseName}_${suffix}`;
  usedNames.add(unique);
  return unique;
}

function mapBraceTokensInSegment(seg: string, usedNames: Set<string>): string {
  const tokens = extractBraceTokens(seg);
  if (tokens.length === 0) return seg;
  let out = '';
  let cursor = 0;
  for (const tok of tokens) {
    const sepIdx = tok.body.search(/[:=]/);
    const rawInner = (sepIdx >= 0 ? tok.body.slice(0, sepIdx) : tok.body).trim();
    const paramName = allocateUniquePathParamName(sanitizePathParamName(rawInner), usedNames);
    out += `${seg.slice(cursor, tok.start)}{${paramName}}`;
    cursor = tok.end + 1;
  }
  return out + seg.slice(cursor);
}

function mapPathSegmentToOpenApi(seg: string, usedNames: Set<string>): string {
  if (seg.includes('{')) {
    return mapBraceTokensInSegment(seg, usedNames);
  }
  if (seg.startsWith('<') && seg.endsWith('>')) {
    const body = seg.slice(1, -1);
    const colonIdx = body.lastIndexOf(':');
    const rawInner = (colonIdx >= 0 ? body.slice(colonIdx + 1) : body).trim();
    return `{${allocateUniquePathParamName(sanitizePathParamName(rawInner), usedNames)}}`;
  }
  if (seg.startsWith(':') && seg.length > 1) {
    return `{${allocateUniquePathParamName(sanitizePathParamName(seg.slice(1)), usedNames)}}`;
  }
  return seg;
}

function toOpenApiPathTemplate(rawPath: string): string {
  const withoutQuery = stripRouteQueryOrHash(rawPath).trim();
  if (!withoutQuery) return '/';
  const withLead = withoutQuery.startsWith('/') ? withoutQuery : `/${withoutQuery}`;
  const usedNames = new Set<string>();
  const mapped = withLead
    .split('/')
    .map((seg) => mapPathSegmentToOpenApi(seg, usedNames))
    .join('/')
    .replace(/\/{2,}/g, '/');
  return trimTrailingPathSlashes(mapped);
}

function toPathHierarchyKey(openApiPath: string): string {
  const tokens = extractBraceTokens(openApiPath);
  if (tokens.length === 0) return openApiPath;
  let out = '';
  let cursor = 0;
  for (const tok of tokens) {
    out += `${openApiPath.slice(cursor, tok.start)}{}`;
    cursor = tok.end + 1;
  }
  return out + openApiPath.slice(cursor);
}

function assignCanonicalOpenApiPaths(
  endpoints: readonly ProviderEndpoint[]
): Array<{ readonly ep: ProviderEndpoint; readonly openApiPath: string }> {
  const byHierarchy = new Map<string, { value: string }>();
  const rows: Array<{ readonly ep: ProviderEndpoint; readonly cell: { value: string } }> = [];
  for (const ep of endpoints) {
    const tmpl = toOpenApiPathTemplate(ep.path);
    const hierarchy = toPathHierarchyKey(tmpl);
    let cell = byHierarchy.get(hierarchy);
    if (!cell) {
      cell = { value: tmpl };
      byHierarchy.set(hierarchy, cell);
    } else if (cell.value.includes('{param}') && !tmpl.includes('{param}')) {
      cell.value = tmpl;
    }
    rows.push({ ep, cell });
  }
  return rows.map((row) => ({ ep: row.ep, openApiPath: row.cell.value }));
}

function splitTopLevelUnion(typeStr: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < typeStr.length; i += 1) {
    const ch = typeStr[i];
    if (ch === '<' || ch === '[' || ch === '(') depth += 1;
    else if ((ch === '>' || ch === ']' || ch === ')') && depth > 0) depth -= 1;
    else if (ch === '|' && depth === 0) {
      parts.push(typeStr.slice(start, i).trim());
      start = i + 1;
    }
  }
  parts.push(typeStr.slice(start).trim());
  return parts;
}

function unwrapNullableType(rawType: string): { readonly baseType: string; readonly nullable: boolean } {
  const trimmed = rawType.trim();
  if (trimmed.startsWith('?') && trimmed.length > 1) {
    return { baseType: trimmed.slice(1).trim(), nullable: true };
  }
  if (trimmed.endsWith('?')) {
    return { baseType: trimmed.slice(0, -1).trim(), nullable: true };
  }
  const optM = WRAPPER_OPTIONAL_RE.exec(trimmed);
  const optInner = optM?.[1] ?? optM?.[2];
  if (optInner) {
    return { baseType: optInner.trim(), nullable: true };
  }
  const unionParts = splitTopLevelUnion(trimmed);
  if (unionParts.length > 1) {
    const nonNull = unionParts.filter((p) => !NULL_UNION_TOKENS.has(p));
    if (nonNull.length < unionParts.length) {
      return { baseType: nonNull.join(' | '), nullable: true };
    }
  }
  return { baseType: trimmed, nullable: false };
}

function unwrapListInnerType(baseType: string): string | null {
  if (baseType.endsWith('[]')) return baseType.slice(0, -2).trim();
  if (baseType.endsWith('>')) {
    const open = baseType.indexOf('<');
    if (open > 0 && ANGLE_LIST_WRAPPERS.has(baseType.slice(0, open).trim().toLowerCase())) {
      return baseType.slice(open + 1, -1).trim();
    }
  }
  if (baseType.endsWith(']')) {
    const open = baseType.indexOf('[');
    if (open > 0 && BRACKET_LIST_WRAPPERS.has(baseType.slice(0, open).trim().toLowerCase())) {
      return baseType.slice(open + 1, -1).trim();
    }
  }
  return null;
}

function isKnownPrimitiveOrObject(baseType: string): boolean {
  if (MAP_OBJECT_RE.test(baseType) || ZOD_TYPE_RE.test(baseType)) return true;
  const lower = baseType.trim().toLowerCase();
  return (
    UUID_TYPES.has(lower) ||
    lower === 'dateonly' ||
    DATETIME_TYPES.has(lower) ||
    INTEGER_TYPES.has(lower) ||
    NUMBER_TYPES.has(lower) ||
    BOOLEAN_TYPES.has(lower) ||
    OBJECT_TYPES.has(lower) ||
    STRING_TYPES.has(lower)
  );
}

function resolvePrimitiveSchema(baseType: string): Record<string, unknown> {
  if (MAP_OBJECT_RE.test(baseType)) return { type: TYPE_OBJECT };
  const zodM = ZOD_TYPE_RE.exec(baseType);
  const token = (zodM?.[1] ?? baseType).replace(/^string\b.*/i, TYPE_STRING).trim();
  const lower = token.toLowerCase();
  if (UUID_TYPES.has(lower)) return { type: TYPE_STRING, format: FMT_UUID };
  if (lower === 'dateonly') return { type: TYPE_STRING, format: 'date' };
  if (DATETIME_TYPES.has(lower)) return { type: TYPE_STRING, format: 'date-time' };
  if (INTEGER_TYPES.has(lower)) return { type: TYPE_INTEGER };
  if (NUMBER_TYPES.has(lower)) return { type: TYPE_NUMBER };
  if (BOOLEAN_TYPES.has(lower)) return { type: TYPE_BOOLEAN };
  if (OBJECT_TYPES.has(lower)) return { type: TYPE_OBJECT };
  return { type: TYPE_STRING };
}

function mapFieldTypeToSchema(
  rawType: string,
  knownSchemas: ReadonlySet<string>
): Record<string, unknown> {
  const { baseType, nullable } = unwrapNullableType(rawType);
  const listInner = unwrapListInnerType(baseType);
  if (listInner) {
    const inner = mapFieldTypeToSchema(listInner, knownSchemas);
    return nullable ? { type: [TYPE_ARRAY, TYPE_NULL], items: inner } : { type: TYPE_ARRAY, items: inner };
  }
  const safeRef = sanitizeSchemaName(baseType);
  if (knownSchemas.has(baseType) || knownSchemas.has(safeRef)) {
    const refObj = { $ref: `${SCHEMA_REF_PREFIX}${safeRef}` };
    return nullable ? { anyOf: [refObj, { type: TYPE_NULL }] } : refObj;
  }
  const prim = resolvePrimitiveSchema(baseType);
  if (!nullable) return prim;
  return { ...prim, type: [String(prim.type), TYPE_NULL] };
}

function resolvePayloadSchema(
  rawModel: string | undefined,
  schemas: Record<string, Record<string, unknown>>
): Record<string, unknown> {
  if (!rawModel) return { type: TYPE_OBJECT };
  const { baseType, nullable } = unwrapNullableType(rawModel);
  const listInner = unwrapListInnerType(baseType);
  if (listInner) {
    const inner = resolvePayloadSchema(listInner, schemas);
    return nullable ? { type: [TYPE_ARRAY, TYPE_NULL], items: inner } : { type: TYPE_ARRAY, items: inner };
  }
  if (isKnownPrimitiveOrObject(baseType)) {
    const prim = resolvePrimitiveSchema(baseType);
    return nullable ? { ...prim, type: [String(prim.type), TYPE_NULL] } : prim;
  }
  const safeName = sanitizeSchemaName(baseType);
  ensureResolvableSchema(safeName, schemas);
  const refObj = { $ref: `${SCHEMA_REF_PREFIX}${safeName}` };
  return nullable ? { anyOf: [refObj, { type: TYPE_NULL }] } : refObj;
}

interface ModelSchemaBuildCtx {
  readonly knownSchemas: ReadonlySet<string>;
  readonly modelsBySchema: ReadonlyMap<string, DomainModelSymbol>;
  readonly enumValuesByName: ReadonlyMap<string, readonly string[]>;
}

function buildSyntheticPrimitiveValue(baseType: string, fieldName: string): unknown {
  const prim = resolvePrimitiveSchema(baseType);
  if (prim.format === FMT_UUID) return '00000000-0000-4000-8000-000000000001';
  if (prim.format === 'date-time') return '2026-01-01T00:00:00Z';
  if (prim.format === 'date') return '2026-01-01';
  if (prim.type === TYPE_INTEGER) return 1;
  if (prim.type === TYPE_NUMBER) return 10.5;
  if (prim.type === TYPE_BOOLEAN) return true;
  if (prim.type === TYPE_OBJECT) return {};
  return `sample_${fieldName}`;
}

function buildSyntheticObjectForModel(
  model: DomainModelSymbol,
  ctx: ModelSchemaBuildCtx,
  visited: ReadonlySet<string>
): Record<string, unknown> {
  const nextVisited = new Set(visited);
  nextVisited.add(sanitizeSchemaName(model.name));
  const example: Record<string, unknown> = {};
  for (const field of model.fields ?? []) {
    example[field.name] = buildSyntheticValueForField(field, ctx, nextVisited);
  }
  return example;
}

function buildSyntheticValueForField(
  field: DomainModelField,
  ctx: ModelSchemaBuildCtx,
  visited: ReadonlySet<string>
): unknown {
  const { baseType, nullable } = unwrapNullableType(field.type);
  if (unwrapListInnerType(baseType)) return [];
  const safeRef = sanitizeSchemaName(baseType);
  const refModel = ctx.modelsBySchema.get(safeRef);
  if (refModel) {
    if (visited.has(safeRef)) return nullable ? null : {};
    return buildSyntheticObjectForModel(refModel, ctx, visited);
  }
  const enumVals = ctx.enumValuesByName.get(baseType) ?? ctx.enumValuesByName.get(safeRef);
  if (enumVals?.[0]) return enumVals[0];
  return buildSyntheticPrimitiveValue(baseType, field.name);
}

function buildSchemaForModel(
  projectSlug: string,
  model: DomainModelSymbol,
  ctx: ModelSchemaBuildCtx
): Record<string, unknown> {
  const properties: Record<string, Record<string, unknown>> = {};
  const required: string[] = [];
  for (const field of model.fields ?? []) {
    properties[field.name] = mapFieldTypeToSchema(field.type, ctx.knownSchemas);
    if (field.required) required.push(field.name);
  }
  const example = buildSyntheticObjectForModel(model, ctx, new Set());
  return {
    type: TYPE_OBJECT,
    ...(Object.keys(properties).length > 0 ? { properties } : {}),
    ...(required.length > 0 ? { required } : {}),
    ...(Object.keys(example).length > 0 ? { example } : {}),
    ...(model.table_name ? { 'x-qa11x-table': model.table_name } : {}),
    [EXT_QA11X_SOURCE]: `${projectSlug}/${model.file}:L${model.line}`,
  };
}

function buildSchemaForEnum(projectSlug: string, en: DomainEnumSymbol): Record<string, unknown> {
  return {
    type: TYPE_STRING,
    ...(en.values.length > 0 ? { enum: [...en.values] } : {}),
    [EXT_QA11X_SOURCE]: `${projectSlug}/${en.file}:L${en.line}`,
  };
}

function ensureResolvableSchema(
  schemaName: string,
  schemas: Record<string, Record<string, unknown>>
): void {
  if (!schemas[schemaName]) {
    schemas[schemaName] = {
      type: TYPE_OBJECT,
      'x-qa11x-inferred': true,
    };
  }
}

function deriveOperationTag(openApiPath: string): string {
  const segs = openApiPath.split('/').filter((s) => s.length > 0 && !s.startsWith('{'));
  const meaningful = segs.find((s) => !VERSION_SEGMENT_RE.test(s));
  return meaningful ?? 'default';
}

function allocateOperationId(
  ep: ProviderEndpoint,
  openApiPath: string,
  usedIds: Set<string>
): string {
  const rawBase =
    ep.handler_name ??
    `${ep.method.toLowerCase()}_${openApiPath.replace(/[^a-zA-Z0-9]+/g, '_').replace(/^_|_$/g, '') || 'root'}`;
  const cleanBase = rawBase.replace(/\W/g, '_');
  if (!usedIds.has(cleanBase)) {
    usedIds.add(cleanBase);
    return cleanBase;
  }
  let suffix = 2;
  while (usedIds.has(`${cleanBase}_${suffix}`)) suffix += 1;
  const unique = `${cleanBase}_${suffix}`;
  usedIds.add(unique);
  return unique;
}

function extractBraceConstraint(body: string): string {
  const colonIdx = body.indexOf(':');
  if (colonIdx < 0) return '';
  const rest = body.slice(colonIdx + 1);
  const cutIdx = rest.search(/[:=?]/);
  return (cutIdx >= 0 ? rest.slice(0, cutIdx) : rest).trim().toLowerCase();
}

function extractSegmentConstraints(seg: string): string[] {
  const braceTokens = seg.includes('{') ? extractBraceTokens(seg) : [];
  if (braceTokens.length > 0) {
    return braceTokens.map((tok) => extractBraceConstraint(tok.body));
  }
  if (seg.startsWith('<') && seg.endsWith('>')) {
    const body = seg.slice(1, -1);
    const colonIdx = body.indexOf(':');
    return [colonIdx >= 0 ? body.slice(0, colonIdx).trim().toLowerCase() : ''];
  }
  if (seg.startsWith(':') && seg.length > 1) return [''];
  return [];
}

function extractRouteConstraintsByPosition(rawPath: string): string[] {
  const out: string[] = [];
  for (const rawSeg of stripRouteQueryOrHash(rawPath).split('/')) {
    out.push(...extractSegmentConstraints(rawSeg.trim()));
  }
  return out;
}

function resolveConstraintSchema(constraint: string | undefined): Record<string, unknown> {
  if (constraint === 'guid' || constraint === 'uuid') {
    return { type: TYPE_STRING, format: FMT_UUID };
  }
  if (constraint === 'int' || constraint === 'long') {
    return { type: TYPE_INTEGER };
  }
  return { type: TYPE_STRING };
}

function buildOperationParameters(
  ep: ProviderEndpoint,
  openApiPath: string
): Array<Record<string, unknown>> {
  const params: Array<Record<string, unknown>> = [];
  const constraints = extractRouteConstraintsByPosition(ep.path);
  let paramPos = 0;
  for (const seg of openApiPath.split('/')) {
    if (!seg.includes('{')) continue;
    for (const tok of extractBraceTokens(seg)) {
      const constraint = constraints[paramPos];
      paramPos += 1;
      params.push({
        name: tok.body,
        in: 'path',
        required: true,
        schema: resolveConstraintSchema(constraint),
      });
    }
  }
  const seenQuery = new Set<string>();
  for (const rawQ of ep.query_params ?? []) {
    const qName = rawQ.trim();
    if (!qName || seenQuery.has(qName)) continue;
    seenQuery.add(qName);
    params.push({
      name: qName,
      in: 'query',
      required: false,
      schema: { type: TYPE_STRING },
    });
  }
  return params;
}

function resolveDefaultSuccessCode(method: HttpVerb): number {
  if (method === 'POST') return 201;
  if (method === 'DELETE') return 204;
  return 200;
}

function buildSingleResponseEntry(
  code: number,
  ep: ProviderEndpoint,
  schemas: Record<string, Record<string, unknown>>
): Record<string, unknown> {
  if (code >= 200 && code < 300 && code !== 204) {
    const schemaObj = resolvePayloadSchema(ep.response_model, schemas);
    return {
      description: code === 201 ? 'Created' : 'OK',
      content: { [JSON_MEDIA_TYPE]: { schema: schemaObj } },
    };
  }
  if (code === 204) return { description: 'No Content' };
  if (code === 401) return { description: 'Unauthorized' };
  if (code === 422) return { description: 'Validation Error' };
  return { description: `HTTP ${code}` };
}

function buildResponsesObject(
  ep: ProviderEndpoint,
  schemas: Record<string, Record<string, unknown>>,
  hasRequestBody: boolean
): Record<string, Record<string, unknown>> {
  const explicitCodes = ep.status_codes ?? [];
  const hasExplicit2xx = explicitCodes.some((c) => c >= 200 && c < 300);
  const codes = new Set<number>(explicitCodes);
  if (!hasExplicit2xx) codes.add(resolveDefaultSuccessCode(ep.method));
  if (ep.access_policy?.auth_required) codes.add(401);
  if (hasRequestBody) codes.add(422);

  const responses: Record<string, Record<string, unknown>> = {};
  for (const code of Array.from(codes).sort((a, b) => a - b)) {
    responses[String(code)] = buildSingleResponseEntry(code, ep, schemas);
  }
  return responses;
}

function buildOperationObject(
  projectSlug: string,
  ep: ProviderEndpoint,
  openApiPath: string,
  ctx: {
    readonly schemas: Record<string, Record<string, unknown>>;
    readonly usedIds: Set<string>;
  }
): { readonly operation: Record<string, unknown>; readonly usesAuth: boolean } {
  const params = buildOperationParameters(ep, openApiPath);
  const hasRequestBody = Boolean(ep.request_model) || MUTATING_VERBS.has(ep.method);
  const reqBodyObj = hasRequestBody
    ? {
        required: true,
        content: { [JSON_MEDIA_TYPE]: { schema: resolvePayloadSchema(ep.request_model, ctx.schemas) } },
      }
    : undefined;
  const usesAuth = ep.access_policy?.auth_required === true;
  const operation: Record<string, unknown> = {
    operationId: allocateOperationId(ep, openApiPath, ctx.usedIds),
    tags: [deriveOperationTag(openApiPath)],
    summary: ep.summary ?? `${ep.method} ${openApiPath}`,
    [EXT_QA11X_SOURCE]: `${projectSlug}/${ep.file}:L${ep.line}`,
    ...(params.length > 0 ? { parameters: params } : {}),
    ...(reqBodyObj ? { requestBody: reqBodyObj } : {}),
    ...(usesAuth ? { security: [{ bearerAuth: [] }] } : {}),
    responses: buildResponsesObject(ep, ctx.schemas, hasRequestBody),
  };
  return { operation, usesAuth };
}

export function buildOpenApi31Document(project: ProjectAnalysisRecord): {
  readonly document: Record<string, unknown>;
  readonly endpointsCount: number;
  readonly schemasCount: number;
} {
  const codeEndpoints = project.endpoints.filter((ep) => ep.source_kind === 'code');
  const knownSchemas = new Set<string>([
    ...project.models.flatMap((m) => [m.name, sanitizeSchemaName(m.name)]),
    ...project.enums.flatMap((e) => [e.name, sanitizeSchemaName(e.name)]),
  ]);
  const modelsBySchema = new Map<string, DomainModelSymbol>(
    project.models.map((m) => [sanitizeSchemaName(m.name), m])
  );
  const enumValuesByName = new Map<string, readonly string[]>();
  for (const en of project.enums) {
    enumValuesByName.set(en.name, en.values);
    enumValuesByName.set(sanitizeSchemaName(en.name), en.values);
  }
  const modelCtx: ModelSchemaBuildCtx = { knownSchemas, modelsBySchema, enumValuesByName };
  const schemas: Record<string, Record<string, unknown>> = {};
  for (const en of project.enums) {
    schemas[sanitizeSchemaName(en.name)] = buildSchemaForEnum(project.slug, en);
  }
  for (const model of project.models) {
    schemas[sanitizeSchemaName(model.name)] = buildSchemaForModel(project.slug, model, modelCtx);
  }

  const paths: Record<string, Record<string, Record<string, unknown>>> = {};
  const usedIds = new Set<string>();
  let anyAuth = false;
  let emittedOps = 0;
  for (const { ep, openApiPath } of assignCanonicalOpenApiPaths(codeEndpoints)) {
    const methodKey = ep.method.toLowerCase();
    const pathItem = paths[openApiPath] ?? {};
    const { operation, usesAuth } = buildOperationObject(project.slug, ep, openApiPath, {
      schemas,
      usedIds,
    });
    if (usesAuth) anyAuth = true;
    if (!pathItem[methodKey]) emittedOps += 1;
    pathItem[methodKey] = operation;
    paths[openApiPath] = pathItem;
  }

  const components: Record<string, unknown> = { schemas };
  if (anyAuth) {
    components.securitySchemes = {
      bearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' },
    };
  }

  const document: Record<string, unknown> = {
    openapi: '3.1.0',
    info: {
      title: `${project.name} API`,
      version: '1.0.0',
      description: `Deterministic OpenAPI 3.1.0 contract skeleton generated from static analysis of '${project.slug}' (analyze_ecosystem_specs v${ECOSYSTEM_INVENTORY_SCHEMA_VERSION}).`,
      'x-qa11x-generated': true,
      'x-qa11x-project-slug': project.slug,
    },
    servers: [{ url: 'http://localhost', description: 'Local inferred server' }],
    paths,
    components,
  };

  return {
    document,
    endpointsCount: emittedOps,
    schemasCount: Object.keys(schemas).length,
  };
}

function resolveSkipReason(
  project: ProjectAnalysisRecord,
  codeEndpointsCount: number,
  mode: OpenApiGenerationMode
): OpenApiSkipReason | null {
  if (mode === 'never') return 'generation_disabled';
  if (codeEndpointsCount === 0) return 'no_code_endpoints';
  if (mode === 'always') return null;
  if (project.api_docs.status === 'static_spec') return 'existing_static_spec';
  if (project.api_docs.status === 'runtime_swagger') return 'existing_runtime_swagger';
  return null;
}

export function generateProjectOpenApiContracts(input: GenerateOpenApiContractsInput): {
  readonly records: OpenApiGenerationRecord[];
  readonly generatedFiles: string[];
} {
  const mode = input.mode ?? DEFAULT_OPENAPI_GENERATION_MODE;
  const contractsDir = path.join(input.outputRealDir, CONTRACTS_SUBDIR_NAME);
  const records: OpenApiGenerationRecord[] = [];
  const generatedFiles: string[] = [];

  for (const project of input.projects) {
    const codeEndpointsCount = project.endpoints.filter((e) => e.source_kind === 'code').length;
    const skipReason = resolveSkipReason(project, codeEndpointsCount, mode);
    if (skipReason !== null) {
      records.push({
        project_slug: project.slug,
        status: 'SKIPPED',
        skip_reason: skipReason,
        endpoints_count: codeEndpointsCount,
        schemas_count: 0,
        api_docs_status: project.api_docs.status,
        ...(project.api_docs.runtime_frameworks.length > 0
          ? { runtime_frameworks: project.api_docs.runtime_frameworks }
          : {}),
        ...(project.api_docs.static_spec_files.length > 0
          ? { static_spec_files: project.api_docs.static_spec_files }
          : {}),
      });
      continue;
    }

    const built = buildOpenApi31Document(project);
    const targetAbs = path.join(contractsDir, `${project.slug}.openapi.yaml`);
    writeTextAtomicSafe(input.workspaceReal, targetAbs, serializeToYaml(built.document));
    const relPath = toPosixRel(input.workspaceReal, targetAbs);
    generatedFiles.push(relPath);
    records.push({
      project_slug: project.slug,
      status: 'GENERATED',
      output_rel_path: relPath,
      endpoints_count: built.endpointsCount,
      schemas_count: built.schemasCount,
      api_docs_status: project.api_docs.status,
    });
  }

  return { records, generatedFiles };
}
