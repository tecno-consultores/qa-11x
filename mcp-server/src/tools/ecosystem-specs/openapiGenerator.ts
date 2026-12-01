// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as path from 'node:path';
import { writeTextAtomicSafe } from './atomicWriter.js';
import { extractPathParams } from './endpointMetadataExtractor.js';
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

function cleanPathParamToken(raw: string): string {
  let start = 0;
  let end = raw.length;
  while (start < end && raw[start] === '*') start += 1;
  while (end > start && raw[end - 1] === '?') end -= 1;
  return raw.slice(start, end).trim();
}

function sanitizeSchemaName(raw: string): string {
  const cleaned = trimOuterUnderscores(raw.replace(/[^a-zA-Z0-9._-]+/g, '_'));
  return cleaned || 'Schema';
}

function stripQueryOrHashOutsideBraces(rawPath: string): string {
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

function trimTrailingPathSlashes(raw: string): string {
  let end = raw.length;
  while (end > 1 && raw[end - 1] === '/') end -= 1;
  return raw.slice(0, end);
}

function mapPathSegmentToOpenApi(seg: string): string {
  if (seg.startsWith('{') && seg.endsWith('}')) {
    const rawInner = seg.slice(1, -1).split(':')[0]?.trim() ?? '';
    const inner = cleanPathParamToken(rawInner);
    return `{${inner || 'param'}}`;
  }
  if (seg.startsWith('<') && seg.endsWith('>')) {
    const parts = seg.slice(1, -1).split(':');
    const name = cleanPathParamToken((parts[parts.length - 1] ?? '').trim());
    return `{${name || 'param'}}`;
  }
  if (seg.startsWith(':') && seg.length > 1) {
    const name = cleanPathParamToken(seg.slice(1));
    return `{${name || 'param'}}`;
  }
  return seg;
}

function toOpenApiPathTemplate(rawPath: string): string {
  const withoutQuery = stripQueryOrHashOutsideBraces(rawPath).trim();
  if (!withoutQuery) return '/';
  const withLead = withoutQuery.startsWith('/') ? withoutQuery : `/${withoutQuery}`;
  const mapped = withLead
    .split('/')
    .map(mapPathSegmentToOpenApi)
    .join('/')
    .replace(/\/{2,}/g, '/');
  return trimTrailingPathSlashes(mapped);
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
  if (optM?.[1] || optM?.[2]) {
    return { baseType: (optM[1] ?? optM[2] ?? '').trim(), nullable: true };
  }
  if (/\|\s*(?:None|null|undefined)\b/.test(trimmed)) {
    return { baseType: trimmed.replace(/\|\s*(?:None|null|undefined)\b/g, '').trim(), nullable: true };
  }
  if (/^(?:None|null|undefined)\s*\|/.test(trimmed)) {
    return { baseType: trimmed.replace(/^(?:None|null|undefined)\s*\|/, '').trim(), nullable: true };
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

function buildSyntheticValueForField(
  field: DomainModelField,
  enumValuesByName: ReadonlyMap<string, readonly string[]>
): unknown {
  const { baseType } = unwrapNullableType(field.type);
  const enumVals = enumValuesByName.get(baseType);
  if (enumVals?.[0]) return enumVals[0];
  if (unwrapListInnerType(baseType)) return [];
  const prim = resolvePrimitiveSchema(baseType);
  if (prim.format === FMT_UUID) return '00000000-0000-4000-8000-000000000001';
  if (prim.format === 'date-time') return '2026-01-01T00:00:00Z';
  if (prim.format === 'date') return '2026-01-01';
  if (prim.type === TYPE_INTEGER) return 1;
  if (prim.type === TYPE_NUMBER) return 10.5;
  if (prim.type === TYPE_BOOLEAN) return true;
  if (prim.type === TYPE_OBJECT) return {};
  return `sample_${field.name}`;
}

function buildSchemaForModel(
  projectSlug: string,
  model: DomainModelSymbol,
  knownSchemas: ReadonlySet<string>,
  enumValuesByName: ReadonlyMap<string, readonly string[]>
): Record<string, unknown> {
  const properties: Record<string, Record<string, unknown>> = {};
  const required: string[] = [];
  const example: Record<string, unknown> = {};
  for (const field of model.fields ?? []) {
    properties[field.name] = mapFieldTypeToSchema(field.type, knownSchemas);
    if (field.required) required.push(field.name);
    example[field.name] = buildSyntheticValueForField(field, enumValuesByName);
  }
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

function extractRouteParamConstraint(lowerPath: string, lowerName: string): string {
  const curlyPrefix = `{${lowerName}:`;
  const curlyIdx = lowerPath.indexOf(curlyPrefix);
  if (curlyIdx >= 0) {
    const rest = lowerPath.slice(curlyIdx + curlyPrefix.length);
    return rest.split(/[}:?]/, 1)[0]?.trim() ?? '';
  }
  const angleSuffix = `:${lowerName}>`;
  const angleIdx = lowerPath.indexOf(angleSuffix);
  if (angleIdx >= 0) {
    const start = lowerPath.lastIndexOf('<', angleIdx);
    if (start >= 0) return lowerPath.slice(start + 1, angleIdx).trim();
  }
  return '';
}

function resolvePathParamSchema(rawPath: string, paramName: string): Record<string, unknown> {
  const constraint = extractRouteParamConstraint(rawPath.toLowerCase(), paramName.toLowerCase());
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
  for (const name of extractPathParams(openApiPath)) {
    params.push({
      name,
      in: 'path',
      required: true,
      schema: resolvePathParamSchema(ep.path, name),
    });
  }
  for (const qName of ep.query_params ?? []) {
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
  const enumValuesByName = new Map<string, readonly string[]>(
    project.enums.map((e) => [e.name, e.values])
  );
  const schemas: Record<string, Record<string, unknown>> = {};
  for (const en of project.enums) {
    schemas[sanitizeSchemaName(en.name)] = buildSchemaForEnum(project.slug, en);
  }
  for (const model of project.models) {
    schemas[sanitizeSchemaName(model.name)] = buildSchemaForModel(
      project.slug,
      model,
      knownSchemas,
      enumValuesByName
    );
  }

  const paths: Record<string, Record<string, Record<string, unknown>>> = {};
  const usedIds = new Set<string>();
  let anyAuth = false;
  let emittedOps = 0;
  for (const ep of codeEndpoints) {
    const openApiPath = toOpenApiPathTemplate(ep.path);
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
