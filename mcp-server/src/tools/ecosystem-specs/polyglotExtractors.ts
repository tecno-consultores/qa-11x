// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

/**
 * Zero-footprint, read-only reverse-spec extractors for Java Spring Boot, Go,
 * Rust (Axum/Actix-web/SQLx/Diesel), and Flutter/Dart (GoRouter/Dio/Widgets).
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { pickAt, reportDebugCatchError } from '../../utils/diagnosticFormatter.js';
import {
  extractJaxRsRoutes,
  extractKtorRoutes,
  extractMicronautRoutes,
} from '../certifyJvmRoutesParity.js';
import { stripJsCommentsPreserveLines } from '../certifyFrameworkParity.js';
import { collectProjectSourceFiles, isSafeRegularFile } from './projectDiscovery.js';
import {
  UTF8_ENCODING,
  type ConsumerChannel,
  type ConsumerHttpCall,
  type DiscoveredProject,
  type DomainEnumSymbol,
  type DomainModelField,
  type DomainModelSymbol,
  type HttpVerb,
  type ProviderEndpoint,
  type UiViewEntry,
} from './types.js';

export interface PolyglotProviderHelpers {
  readonly joinRoutePaths: (prefix: string, subPath: string) => string;
  readonly normalizeEndpointPath: (rawPath: string) => string;
  readonly toHttpVerb: (raw: string) => HttpVerb | null;
}

export interface PolyglotConsumerHelpers {
  readonly channel: ConsumerChannel;
  readonly defaultPrefix: string;
  readonly envPrefixByKey: ReadonlyMap<string, string>;
  readonly parseConsumerCallUrl: (
    rawUrl: string,
    activePrefix: string,
    envPrefixByKey?: ReadonlyMap<string, string>
  ) => { readonly normalizedPath: string; readonly baseUrlVar?: string; readonly isExternal: boolean } | null;
}

const JAVA_EXTS: ReadonlySet<string> = new Set(['.java', '.kt']);
const GO_EXTS: ReadonlySet<string> = new Set(['.go']);
const RUST_EXTS: ReadonlySet<string> = new Set(['.rs']);
const DART_EXTS: ReadonlySet<string> = new Set(['.dart']);

function readLinesSafe(fullPath: string): string[] {
  try {
    return isSafeRegularFile(fullPath) ? fs.readFileSync(fullPath, UTF8_ENCODING).split(/\r?\n/) : [];
  } catch (err: unknown) {
    reportDebugCatchError(`polyglotExtractors.readLinesSafe(${fullPath})`, err);
    return [];
  }
}

function readLeadingSpringQuotedValue(raw: string): string {
  let cursor = raw.trimStart();
  if (cursor.startsWith('{')) cursor = cursor.slice(1).trimStart();
  if (!cursor.startsWith('"')) return '';
  const endQuote = cursor.indexOf('"', 1);
  return endQuote > 0 ? cursor.slice(1, endQuote) : '';
}

function readSpringMappingPathInParens(line: string, fromIdx: number): string {
  const open = line.indexOf('(', fromIdx);
  if (open < 0) return '';
  const close = line.indexOf(')', open + 1);
  if (close < 0) return '';
  const inner = line.slice(open + 1, close);
  const named = /\b(?:value|path)\s*=/.exec(inner);
  if (named) {
    return readLeadingSpringQuotedValue(inner.slice(named.index + named[0].length));
  }
  return readLeadingSpringQuotedValue(inner);
}

interface PolyglotProviderCollector {
  readonly projectSlug: string;
  readonly helpers: PolyglotProviderHelpers;
  readonly endpoints: ProviderEndpoint[];
  readonly models: DomainModelSymbol[];
  readonly enums: DomainEnumSymbol[];
  readonly seenEndpoints: Set<string>;
  readonly seenModels: Set<string>;
  readonly seenEnums: Set<string>;
}

function addEndpoint(
  col: PolyglotProviderCollector,
  item: Omit<ProviderEndpoint, 'project_slug' | 'normalized_path'>
): void {
  const normalized = col.helpers.normalizeEndpointPath(item.path);
  const key = `${item.method}:${normalized}:code`;
  if (col.seenEndpoints.has(key)) return;
  col.seenEndpoints.add(key);
  col.endpoints.push({ project_slug: col.projectSlug, ...item, normalized_path: normalized });
}

function addModel(col: PolyglotProviderCollector, item: Omit<DomainModelSymbol, 'project_slug'>): void {
  const key = `${item.name}:${item.file}`;
  if (col.seenModels.has(key)) return;
  col.seenModels.add(key);
  col.models.push({ project_slug: col.projectSlug, ...item });
}

function addEnum(col: PolyglotProviderCollector, item: Omit<DomainEnumSymbol, 'project_slug'>): void {
  const key = `${item.name}:${item.file}`;
  if (col.seenEnums.has(key)) return;
  col.seenEnums.add(key);
  col.enums.push({ project_slug: col.projectSlug, ...item });
}

const JAVA_METHOD_MAPPING_RE = /@(Get|Post|Put|Patch|Delete)Mapping\b/;
const JAVA_ENTITY_CLASS_RE = /\b(?:class|record|interface)\s+([A-Z]\w*)\b/;
const JAVA_ENUM_RE = /\benum\s+([A-Z]\w*)\s*\{/;
const KOTLIN_ENUM_RE = /\benum\s+class\s+([A-Z]\w*)\s*\{/;
const JAVA_FIELD_BODY_RE = /^([A-Za-z0-9_<>?.,[\]]+)\s+([a-zA-Z_]\w*)\s*[;=]/;
const KT_VAL_PARAM_RE = /\b(?:val|var)\s+([a-zA-Z_]\w*)\s*:\s*([A-Za-z0-9_<>?.,[\]]+)/g;

function collectKotlinDataFields(lines: readonly string[], startIdx: number): DomainModelField[] {
  const fields: DomainModelField[] = [];
  const joined = lines.slice(startIdx, Math.min(lines.length, startIdx + 20)).join(' ');
  const open = joined.indexOf('(');
  if (open < 0) return fields;
  const close = joined.indexOf(')', open + 1);
  if (close < 0) return fields;
  const inner = joined.slice(open + 1, close);
  KT_VAL_PARAM_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = KT_VAL_PARAM_RE.exec(inner)) !== null) {
    const name = pickAt(m, 1);
    const typeName = pickAt(m, 2);
    fields.push({ name, type: typeName, required: !typeName.endsWith('?') });
  }
  return fields;
}

function collectJavaFields(lines: readonly string[], startIdx: number): DomainModelField[] {
  const fields: DomainModelField[] = [];
  const limit = Math.min(lines.length, startIdx + 40);
  for (let i = startIdx + 1; i < limit; i += 1) {
    const trimmed = (lines[i] ?? '').trim();
    if (trimmed === '}') break;
    if (!trimmed.startsWith('private ')) continue;
    let body = trimmed.slice(8).trimStart();
    if (body.startsWith('final ')) body = body.slice(6).trimStart();
    const m = JAVA_FIELD_BODY_RE.exec(body);
    if (m?.[1] && m[2]) {
      fields.push({ name: m[2], type: m[1], required: !trimmed.includes('@Nullable') });
    }
  }
  return fields;
}

function collectEnumMembers(lines: readonly string[], startIdx: number): string[] {
  const members: string[] = [];
  const limit = Math.min(lines.length, startIdx + 25);
  for (let i = startIdx; i < limit; i += 1) {
    const line = lines[i] ?? '';
    const slice = i === startIdx ? line.slice(line.indexOf('{') + 1) : line;
    for (const m of slice.matchAll(/\b([A-Z][A-Z0-9_]{1,40})\b/g)) {
      if (m[1] && !members.includes(m[1])) members.push(m[1]);
    }
    if (slice.includes('}') || slice.includes(';')) break;
  }
  return members;
}

interface JavaFileScanState {
  readonly relFile: string;
  readonly col: PolyglotProviderCollector;
  classPrefix: string;
  sawEntity: boolean;
  pendingTable?: string;
}

function parseJavaTableName(trimmed: string): string | undefined {
  const tblIdx = trimmed.indexOf('@Table(');
  if (tblIdx < 0) return undefined;
  const inside = trimmed.slice(tblIdx + 7);
  const nameM = /name\s*=\s*"([^"]+)"/.exec(inside);
  return nameM?.[1];
}

function scanJavaMappingLine(trimmed: string, lineNo: number, state: JavaFileScanState): void {
  if (trimmed.includes('@RequestMapping(')) {
    const reqIdx = trimmed.indexOf('@RequestMapping');
    const reqVerbs = Array.from(
      trimmed.matchAll(/RequestMethod\.(GET|POST|PUT|PATCH|DELETE)\b/g),
      (vm) => state.col.helpers.toHttpVerb(pickAt(vm, 1))
    ).filter((v): v is HttpVerb => v !== null);
    if (reqVerbs.length > 0) {
      const subPath = readSpringMappingPathInParens(trimmed, reqIdx);
      for (const verb of Array.from(new Set(reqVerbs))) {
        addEndpoint(state.col, {
          method: verb,
          path: state.col.helpers.joinRoutePaths(state.classPrefix, subPath),
          framework: 'spring-boot',
          source_kind: 'code',
          file: state.relFile,
          line: lineNo,
        });
      }
      return;
    }
    if (!state.classPrefix) {
      state.classPrefix = readSpringMappingPathInParens(trimmed, reqIdx);
    }
  }
  const verbM = JAVA_METHOD_MAPPING_RE.exec(trimmed);
  if (!verbM?.[1]) return;
  const verb = state.col.helpers.toHttpVerb(verbM[1]);
  if (!verb) return;
  const subPath = readSpringMappingPathInParens(trimmed, verbM.index + verbM[0].length);
  addEndpoint(state.col, {
    method: verb,
    path: state.col.helpers.joinRoutePaths(state.classPrefix, subPath),
    framework: 'spring-boot',
    source_kind: 'code',
    file: state.relFile,
    line: lineNo,
  });
}

function isJvmModelDeclaration(trimmed: string, className: string, sawEntity: boolean): boolean {
  if (sawEntity || trimmed.includes('record ')) return true;
  if (
    trimmed.includes('data class ') ||
    trimmed.includes('sealed class ') ||
    trimmed.includes('sealed interface ')
  ) {
    return true;
  }
  return /(?:Dto|Request|Response)$/.test(className);
}

function resolveJvmModelKind(sawEntity: boolean, isKotlinFile: boolean): string {
  if (sawEntity) return 'jpa-entity';
  return isKotlinFile ? 'kotlin-dto' : 'java-dto';
}

function scanJavaTypeLine(
  lines: readonly string[],
  idx: number,
  trimmed: string,
  state: JavaFileScanState
): void {
  if (trimmed.includes('@Entity')) state.sawEntity = true;
  const tbl = parseJavaTableName(trimmed);
  if (tbl) state.pendingTable = tbl;

  const enumM = KOTLIN_ENUM_RE.exec(trimmed) ?? JAVA_ENUM_RE.exec(trimmed);
  if (enumM?.[1]) {
    addEnum(state.col, { name: enumM[1], values: collectEnumMembers(lines, idx), file: state.relFile, line: idx + 1 });
    return;
  }
  const clsM = JAVA_ENTITY_CLASS_RE.exec(trimmed);
  if (!clsM?.[1] || !isJvmModelDeclaration(trimmed, clsM[1], state.sawEntity)) return;
  const isKt = state.relFile.endsWith('.kt');
  const fields = isKt ? collectKotlinDataFields(lines, idx) : collectJavaFields(lines, idx);
  addModel(state.col, {
    name: clsM[1],
    kind: resolveJvmModelKind(state.sawEntity, isKt),
    file: state.relFile,
    line: idx + 1,
    ...(state.pendingTable ? { table_name: state.pendingTable } : {}),
    ...(fields.length > 0 ? { fields } : {}),
  });
  state.sawEntity = false;
  state.pendingTable = undefined;
}

function appendJvmFrameworkEndpoints(
  rawCode: string,
  relFile: string,
  col: PolyglotProviderCollector
): void {
  const cleaned = stripJsCommentsPreserveLines(rawCode);
  const jvmHelpers = {
    joinUrlPaths: col.helpers.joinRoutePaths,
    hasIgnoreNear: () => false,
  };
  const batches: ReadonlyArray<readonly [string, ReturnType<typeof extractJaxRsRoutes>]> = [
    ['quarkus-jaxrs', extractJaxRsRoutes(rawCode, cleaned, relFile, jvmHelpers)],
    ['micronaut', extractMicronautRoutes(rawCode, cleaned, relFile, jvmHelpers)],
    ['ktor', extractKtorRoutes(rawCode, cleaned, relFile, jvmHelpers)],
  ];
  for (const [framework, routes] of batches) {
    for (const r of routes) {
      const verb = col.helpers.toHttpVerb(r.verb);
      if (!verb) continue;
      addEndpoint(col, {
        method: verb,
        path: r.path,
        framework,
        source_kind: 'code',
        file: relFile,
        line: 1,
      });
    }
  }
}

function scanJavaFile(projectAbs: string, relFile: string, col: PolyglotProviderCollector): void {
  const lines = readLinesSafe(path.join(projectAbs, relFile));
  const state: JavaFileScanState = { relFile, col, classPrefix: '', sawEntity: false };
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = (lines[i] ?? '').trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
    scanJavaMappingLine(trimmed, i + 1, state);
    scanJavaTypeLine(lines, i, trimmed, state);
  }
  appendJvmFrameworkEndpoints(lines.join('\n'), relFile, col);
}

const GO_STD_HANDLE_RE = /\.HandleFunc\(\s*"(GET|POST|PUT|PATCH|DELETE) ([^"]+)"/;
const GO_ROUTER_METHOD_RE = /\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete)\(\s*"([^"]+)"/;
const GO_STRUCT_RE = /^type\s+([A-Z]\w*)\s+struct\s*\{/;
const GO_FIELD_HEAD_RE = /^([A-Z]\w*)\s+([*[\]\w.]+)/;
const GO_JSON_TAG_RE = /json:"([^",]+)/;

function collectGoStructFields(lines: readonly string[], startIdx: number): DomainModelField[] {
  const fields: DomainModelField[] = [];
  const limit = Math.min(lines.length, startIdx + 40);
  for (let i = startIdx + 1; i < limit; i += 1) {
    const trimmed = (lines[i] ?? '').trim();
    if (trimmed === '}') break;
    const head = GO_FIELD_HEAD_RE.exec(trimmed);
    if (!head?.[1] || !head[2]) continue;
    const jsonName = GO_JSON_TAG_RE.exec(trimmed)?.[1];
    fields.push({
      name: jsonName && jsonName !== '-' ? jsonName : head[1],
      type: head[2],
      required: !trimmed.includes('omitempty') && !head[2].startsWith('*'),
    });
  }
  return fields;
}

function scanGoFile(projectAbs: string, relFile: string, col: PolyglotProviderCollector): void {
  const lines = readLinesSafe(path.join(projectAbs, relFile));
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = (lines[i] ?? '').trim();
    if (!trimmed || trimmed.startsWith('//')) continue;

    const routeM = GO_STD_HANDLE_RE.exec(trimmed) ?? GO_ROUTER_METHOD_RE.exec(trimmed);
    if (routeM?.[1] && routeM[2]) {
      const verb = col.helpers.toHttpVerb(routeM[1]);
      if (verb) {
        addEndpoint(col, {
          method: verb,
          path: col.helpers.joinRoutePaths('', routeM[2]),
          framework: 'go-http',
          source_kind: 'code',
          file: relFile,
          line: i + 1,
        });
      }
    }

    const structM = GO_STRUCT_RE.exec(trimmed);
    if (structM?.[1]) {
      const fields = collectGoStructFields(lines, i);
      addModel(col, {
        name: structM[1],
        kind: 'go-struct',
        file: relFile,
        line: i + 1,
        ...(fields.length > 0 ? { fields } : {}),
      });
    }
  }
}

const RUST_ACTIX_RE = /^#\[(get|post|put|patch|delete)\(\s*"([^"]+)"\s*\)\]/i;
const RUST_AXUM_RE = /\.route\(\s*"([^"]+)"\s*,\s*([^;\r\n]{1,120})/;
const RUST_STRUCT_NAME_RE = /\bstruct\s+([A-Z]\w*)\s*\{/;
const RUST_ENUM_NAME_RE = /\benum\s+([A-Z]\w*)\s*\{/;

function stripRustVisibility(trimmed: string): string {
  if (!trimmed.startsWith('pub')) return trimmed;
  if (trimmed.startsWith('pub(')) {
    const close = trimmed.indexOf(')');
    return close > 0 ? trimmed.slice(close + 1).trimStart() : trimmed;
  }
  return trimmed.startsWith('pub ') ? trimmed.slice(4).trimStart() : trimmed;
}

function collectRustFields(lines: readonly string[], startIdx: number): DomainModelField[] {
  const fields: DomainModelField[] = [];
  const limit = Math.min(lines.length, startIdx + 40);
  for (let i = startIdx + 1; i < limit; i += 1) {
    const trimmed = stripRustVisibility((lines[i] ?? '').trim());
    if (trimmed === '}') break;
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx <= 0) continue;
    const name = trimmed.slice(0, colonIdx).trim();
    if (!/^[a-z_]\w*$/.test(name)) continue;
    const typeStr = pickAt(trimmed.slice(colonIdx + 1).split(','), 0).trim();
    if (typeStr) {
      fields.push({ name, type: typeStr, required: !typeStr.startsWith('Option<') });
    }
  }
  return fields;
}

function scanRustRouteLine(trimmed: string, lineNo: number, relFile: string, col: PolyglotProviderCollector): void {
  const actix = RUST_ACTIX_RE.exec(trimmed);
  if (actix?.[1] && actix[2]) {
    const verb = col.helpers.toHttpVerb(actix[1]);
    if (verb) {
      addEndpoint(col, {
        method: verb,
        path: col.helpers.joinRoutePaths('', actix[2]),
        framework: 'actix-web',
        source_kind: 'code',
        file: relFile,
        line: lineNo,
      });
    }
    return;
  }
  const axum = RUST_AXUM_RE.exec(trimmed);
  if (!axum?.[1] || !axum[2]) return;
  const verbs = Array.from(axum[2].matchAll(/\b(get|post|put|patch|delete)\s*\(/gi), (m) =>
    col.helpers.toHttpVerb(pickAt(m, 1))
  ).filter((v): v is HttpVerb => v !== null);
  for (const verb of Array.from(new Set(verbs))) {
    addEndpoint(col, {
      method: verb,
      path: col.helpers.joinRoutePaths('', axum[1]),
      framework: 'axum',
      source_kind: 'code',
      file: relFile,
      line: lineNo,
    });
  }
}

function scanRustFile(projectAbs: string, relFile: string, col: PolyglotProviderCollector): void {
  const lines = readLinesSafe(path.join(projectAbs, relFile));
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = (lines[i] ?? '').trim();
    if (!trimmed || trimmed.startsWith('//')) continue;

    scanRustRouteLine(trimmed, i + 1, relFile, col);
    const cleaned = stripRustVisibility(trimmed);

    const structM = RUST_STRUCT_NAME_RE.exec(cleaned);
    if (structM?.[1]) {
      const fields = collectRustFields(lines, i);
      addModel(col, {
        name: structM[1],
        kind: 'rust-struct',
        file: relFile,
        line: i + 1,
        ...(fields.length > 0 ? { fields } : {}),
      });
      continue;
    }

    const enumM = RUST_ENUM_NAME_RE.exec(cleaned);
    if (enumM?.[1]) {
      addEnum(col, {
        name: enumM[1],
        values: collectEnumMembers(lines, i),
        file: relFile,
        line: i + 1,
      });
    }
  }
}

export function extractPolyglotProviderArtifacts(
  project: DiscoveredProject,
  helpers: PolyglotProviderHelpers
): {
  readonly endpoints: ProviderEndpoint[];
  readonly models: DomainModelSymbol[];
  readonly enums: DomainEnumSymbol[];
} {
  const col: PolyglotProviderCollector = {
    projectSlug: project.slug,
    helpers,
    endpoints: [],
    models: [],
    enums: [],
    seenEndpoints: new Set<string>(),
    seenModels: new Set<string>(),
    seenEnums: new Set<string>(),
  };

  if (project.stacks.includes('java')) {
    for (const relFile of collectProjectSourceFiles(project.absPath, JAVA_EXTS, false)) {
      scanJavaFile(project.absPath, relFile, col);
    }
  }
  if (project.stacks.includes('go')) {
    for (const relFile of collectProjectSourceFiles(project.absPath, GO_EXTS, false)) {
      scanGoFile(project.absPath, relFile, col);
    }
  }
  if (project.stacks.includes('rust')) {
    for (const relFile of collectProjectSourceFiles(project.absPath, RUST_EXTS, false)) {
      scanRustFile(project.absPath, relFile, col);
    }
  }
  return { endpoints: col.endpoints, models: col.models, enums: col.enums };
}

const DART_CLIENT_HEAD_RE = /\b(?:dio|_dio|client|_client|api|http)\.(get|post|put|patch|delete)\b/i;
const DART_QUOTED_URL_RE = /['"]([^'"\r\n]+)['"]/;
const DART_GOROUTE_PATH_RE = /\bpath\s*:\s*['"](\/[^'"\r\n]*)['"]/;
const DART_WIDGET_CLASS_RE = /\bclass\s+([A-Z]\w*)\s+extends\s+(?:StatelessWidget|StatefulWidget)\b/;

interface FlutterScanTarget {
  readonly projectSlug: string;
  readonly helpers: PolyglotConsumerHelpers;
  readonly calls: Array<Omit<ConsumerHttpCall, 'project_slug' | 'channel'>>;
  readonly views: UiViewEntry[];
}

const DART_ERROR_HANDLING_RE = /\b(?:try\s*\{|catch\s*\(|on\s+[A-Z]\w*Exception\b|\.catchError\()/;

function detectDartErrorHandling(lines: readonly string[], lineIdx: number): boolean {
  const start = Math.max(0, lineIdx - 4);
  const end = Math.min(lines.length, lineIdx + 6);
  const windowText = lines.slice(start, end).join('\n');
  return DART_ERROR_HANDLING_RE.test(windowText);
}

function scanDartHttpLine(
  lines: readonly string[],
  lineIdx: number,
  relFile: string,
  target: FlutterScanTarget
): void {
  const trimmed = (lines[lineIdx] ?? '').trim();
  const headM = DART_CLIENT_HEAD_RE.exec(trimmed);
  if (!headM?.[1]) return;
  const openP = trimmed.indexOf('(', headM.index + headM[0].length);
  if (openP < 0) return;
  const rawUrl = DART_QUOTED_URL_RE.exec(trimmed.slice(openP + 1))?.[1];
  if (!rawUrl) return;
  const parsed = target.helpers.parseConsumerCallUrl(
    rawUrl,
    target.helpers.defaultPrefix,
    target.helpers.envPrefixByKey
  );
  if (!parsed) return;
  target.calls.push({
    method: headM[1].toUpperCase() as HttpVerb,
    raw_url: rawUrl,
    normalized_path: parsed.normalizedPath,
    ...(parsed.baseUrlVar ? { base_url_var: parsed.baseUrlVar } : {}),
    client_kind: 'flutter-dio-http',
    is_external: parsed.isExternal,
    has_error_handling: detectDartErrorHandling(lines, lineIdx),
    file: relFile,
    line: lineIdx + 1,
  });
}

function scanDartFile(projectAbs: string, relFile: string, target: FlutterScanTarget): void {
  const lines = readLinesSafe(path.join(projectAbs, relFile));
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = (lines[i] ?? '').trim();
    if (!trimmed || trimmed.startsWith('//')) continue;
    scanDartHttpLine(lines, i, relFile, target);
    const routeM = DART_GOROUTE_PATH_RE.exec(trimmed);
    if (routeM?.[1]) {
      target.views.push({ project_slug: target.projectSlug, name: routeM[1], kind: 'route', file: relFile, line: i + 1 });
    }
    const widgetM = DART_WIDGET_CLASS_RE.exec(trimmed);
    if (widgetM?.[1]) {
      target.views.push({ project_slug: target.projectSlug, name: widgetM[1], kind: 'screen', file: relFile, line: i + 1 });
    }
  }
}

export function extractFlutterConsumerArtifacts(
  project: DiscoveredProject,
  helpers: PolyglotConsumerHelpers
): {
  readonly calls: Array<Omit<ConsumerHttpCall, 'project_slug' | 'channel'>>;
  readonly views: UiViewEntry[];
} {
  if (!project.stacks.includes('flutter')) {
    return { calls: [], views: [] };
  }
  const target: FlutterScanTarget = { projectSlug: project.slug, helpers, calls: [], views: [] };
  for (const relFile of collectProjectSourceFiles(project.absPath, DART_EXTS, false)) {
    scanDartFile(project.absPath, relFile, target);
  }
  return { calls: target.calls, views: target.views };
}
