// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { writeJsonAtomicSafe } from './atomicWriter.js';
import { collectProjectSourceFiles, isSafeRegularFile, toPosixRel } from './projectDiscovery.js';
import {
  ECOSYSTEM_INVENTORY_SCHEMA_VERSION,
  IMPACT_GRAPH_FILENAME,
  UTF8_ENCODING,
  type EcosystemImpactGraphDocument,
  type FunctionalFlowTrace,
  type ImpactEdgeKind,
  type ImpactGraphEdge,
  type ImpactGraphNode,
  type ImpactNodeKind,
  type IntegrationEdge,
  type ProjectAnalysisRecord,
  type ProviderEndpoint,
  type SharedIntegrationEdge,
  type SharedIntegrationKind,
} from './types.js';

const SQL_SCAN_EXTS: ReadonlySet<string> = new Set([
  '.cs',
  '.py',
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.svelte',
  '.php',
  '.sql',
  '.java',
  '.kt',
  '.go',
  '.rs',
]);
const SQL_TABLE_REF_RE = /\b(?:FROM|JOIN|INTO|UPDATE)\s+([[\]`"\w.]{1,120})/gi;
const SQL_CLAUSE_RE = /\b(?:SELECT|DELETE|JOIN)\b|\bINSERT\s+INTO\b/i;
const SQL_UPDATE_SET_RE = /\bUPDATE\s+[[\]`"\w.]{1,120}\s+SET\b/i;
const PY_IMPORT_FROM_RE = /\bfrom\s+[A-Za-z_][\w.]*\s+import\b/;
const JS_IMPORT_FROM_RE = /\b(?:import|export)\b[^\n;]*\bfrom\s+['"]/;
const TABLE_PART_RE = /^[a-z_][a-z0-9_]*$/;
const SQL_KEYWORD_NOISE: ReadonlySet<string> = new Set([
  'select',
  'where',
  'set',
  'values',
  'dual',
  'into',
  'from',
  'join',
  'table',
  'temp',
]);
const CRON_LIKE_RE = /[*?]/;
const SHARED_SLUG = 'shared';
const NODE_KIND_SERVICE: ImpactNodeKind = 'service';
const SQL_BIN_BUILD_RE = /(?:^|\/)bin\/(?:Debug|Release)\//i;

interface ResourceUsageBucket {
  displayName: string;
  readonly projects: Set<string>;
  readonly locations: Set<string>;
}

interface TableRegistry {
  readonly byNorm: Map<string, ResourceUsageBucket>;
  readonly shortToFullNorm: Map<string, string>;
}

function cleanTableDisplay(raw: string): string {
  return raw.replaceAll('[', '').replaceAll(']', '').replaceAll('`', '').replaceAll('"', '').trim();
}

function normalizeTableToken(raw: string): string {
  return cleanTableDisplay(raw).toLowerCase();
}

function extractShortTableName(norm: string): string {
  const dotIdx = norm.lastIndexOf('.');
  return dotIdx >= 0 ? norm.slice(dotIdx + 1) : '';
}

function upgradeBareTableBucket(
  registry: TableRegistry,
  spec: {
    readonly bareNorm: string;
    readonly bare: ResourceUsageBucket;
    readonly qualifiedNorm: string;
    readonly qualifiedDisplay: string;
  }
): ResourceUsageBucket {
  registry.byNorm.delete(spec.bareNorm);
  const upgraded: ResourceUsageBucket = {
    displayName: spec.qualifiedDisplay,
    projects: new Set(spec.bare.projects),
    locations: new Set(spec.bare.locations),
  };
  registry.byNorm.set(spec.qualifiedNorm, upgraded);
  registry.shortToFullNorm.set(spec.bareNorm, spec.qualifiedNorm);
  return upgraded;
}

function addTableUsage(
  registry: TableRegistry,
  rawTable: string,
  slug: string,
  location: string
): void {
  const display = cleanTableDisplay(rawTable);
  const norm = display.toLowerCase();
  if (!norm) return;
  const shortName = extractShortTableName(norm);
  const bareBucket =
    shortName && !registry.byNorm.has(norm) ? registry.byNorm.get(shortName) : undefined;
  if (bareBucket) {
    const upgraded = upgradeBareTableBucket(registry, {
      bareNorm: shortName,
      bare: bareBucket,
      qualifiedNorm: norm,
      qualifiedDisplay: display,
    });
    upgraded.projects.add(slug);
    upgraded.locations.add(location);
    return;
  }
  const canonicalNorm = registry.byNorm.has(norm)
    ? norm
    : (registry.shortToFullNorm.get(norm) ?? norm);
  const existing = registry.byNorm.get(canonicalNorm);
  if (existing) {
    existing.projects.add(slug);
    existing.locations.add(location);
    return;
  }
  registry.byNorm.set(canonicalNorm, {
    displayName: display,
    projects: new Set([slug]),
    locations: new Set([location]),
  });
  if (shortName && !registry.shortToFullNorm.has(shortName)) {
    registry.shortToFullNorm.set(shortName, canonicalNorm);
  }
}

function isNonSqlCodeLine(trimmed: string): boolean {
  if (
    !trimmed ||
    trimmed.startsWith('//') ||
    trimmed.startsWith('#') ||
    trimmed.startsWith('/*') ||
    trimmed.startsWith('*') ||
    trimmed.startsWith('--')
  ) {
    return true;
  }
  return PY_IMPORT_FROM_RE.test(trimmed) || JS_IMPORT_FROM_RE.test(trimmed);
}

function isValidTableNorm(norm: string): boolean {
  const parts = norm.split('.');
  return parts.length >= 1 && parts.length <= 2 && parts.every((seg) => TABLE_PART_RE.test(seg));
}

function isKnownOrQualifiedSqlTable(
  norm: string,
  registry: TableRegistry,
  hasSqlContext: boolean
): boolean {
  if (!isValidTableNorm(norm) || SQL_KEYWORD_NOISE.has(norm)) return false;
  if (registry.byNorm.has(norm) || registry.shortToFullNorm.has(norm)) return true;
  const shortName = extractShortTableName(norm);
  if (shortName && registry.byNorm.has(shortName)) return true;
  return Boolean(shortName && hasSqlContext);
}

function scanSqlLinesForTables(
  lines: readonly string[],
  ctx: { readonly slug: string; readonly relFile: string; readonly registry: TableRegistry }
): void {
  const isSqlFile = ctx.relFile.toLowerCase().endsWith('.sql');
  for (const [i, line] of lines.entries()) {
    const trimmed = line.trim();
    if (isNonSqlCodeLine(trimmed)) continue;
    const hasSqlContext = isSqlFile || SQL_CLAUSE_RE.test(line) || SQL_UPDATE_SET_RE.test(line);
    SQL_TABLE_REF_RE.lastIndex = 0;
    let m = SQL_TABLE_REF_RE.exec(line);
    while (m !== null) {
      const rawToken = m[0].slice(m[0].search(/\s/) + 1).trim();
      const norm = normalizeTableToken(rawToken);
      if (isKnownOrQualifiedSqlTable(norm, ctx.registry, hasSqlContext)) {
        addTableUsage(ctx.registry, rawToken, ctx.slug, `${ctx.slug}/${ctx.relFile}:L${i + 1}`);
      }
      m = SQL_TABLE_REF_RE.exec(line);
    }
  }
}

function scanProjectSqlTableRefs(
  workspaceReal: string,
  proj: ProjectAnalysisRecord,
  registry: TableRegistry
): void {
  const projAbs = path.join(workspaceReal, proj.relative_path);
  const files = collectProjectSourceFiles(projAbs, SQL_SCAN_EXTS, false).filter(
    (rel) => !SQL_BIN_BUILD_RE.test(rel)
  );
  for (const relFile of files) {
    const full = path.join(projAbs, relFile);
    if (!isSafeRegularFile(full)) continue;
    let lines: string[];
    try {
      lines = fs.readFileSync(full, UTF8_ENCODING).split(/\r?\n/);
    } catch {
      continue;
    }
    scanSqlLinesForTables(lines, { slug: proj.slug, relFile, registry });
  }
}

function addChannelUsage(
  buckets: Map<string, ResourceUsageBucket>,
  rawName: string,
  slug: string,
  location: string
): void {
  const display = rawName.trim();
  const norm = display.toLowerCase();
  if (!norm) return;
  const bucket = buckets.get(norm) ?? {
    displayName: display,
    projects: new Set<string>(),
    locations: new Set<string>(),
  };
  bucket.projects.add(slug);
  bucket.locations.add(location);
  buckets.set(norm, bucket);
}

function bucketsToSharedEdges(
  buckets: ReadonlyMap<string, ResourceUsageBucket>,
  kind: SharedIntegrationKind,
  label: string
): SharedIntegrationEdge[] {
  const out: SharedIntegrationEdge[] = [];
  for (const bucket of buckets.values()) {
    if (bucket.projects.size < 2) continue;
    const projects = Array.from(bucket.projects).sort((a, b) => a.localeCompare(b));
    const locations = Array.from(bucket.locations).sort((a, b) => a.localeCompare(b));
    out.push({
      kind,
      resource_name: bucket.displayName,
      projects,
      locations,
      detail: `${label} '${bucket.displayName}' shared across [${projects.join(', ')}].`,
    });
  }
  return out.sort((a, b) => a.resource_name.localeCompare(b.resource_name));
}

function collectSharedTables(
  workspaceReal: string,
  projects: readonly ProjectAnalysisRecord[]
): SharedIntegrationEdge[] {
  const registry: TableRegistry = {
    byNorm: new Map<string, ResourceUsageBucket>(),
    shortToFullNorm: new Map<string, string>(),
  };
  for (const proj of projects) {
    for (const model of proj.models) {
      if (model.table_name) {
        addTableUsage(registry, model.table_name, proj.slug, `${proj.slug}/${model.file}:L${model.line}`);
      }
    }
  }
  for (const proj of projects) {
    scanProjectSqlTableRefs(workspaceReal, proj, registry);
  }
  return bucketsToSharedEdges(registry.byNorm, 'SHARED_TABLE', 'Database table');
}

function normalizeAsyncChannelName(name: string, queueOrSchedule?: string): string | null {
  const candidate = (queueOrSchedule ?? name).trim();
  if (
    !candidate ||
    candidate.startsWith('cron:') ||
    candidate === 'anonymous_task' ||
    CRON_LIKE_RE.test(candidate)
  ) {
    return null;
  }
  return candidate;
}

function recordProjectRealtimeChannels(
  proj: ProjectAnalysisRecord,
  rtBuckets: Map<string, ResourceUsageBucket>
): void {
  for (const rt of proj.realtime_channels) {
    const loc = `${proj.slug}/${rt.file}:L${rt.line}`;
    if (rt.channel_or_path && rt.channel_or_path !== rt.file) {
      addChannelUsage(rtBuckets, rt.channel_or_path, proj.slug, loc);
    }
    for (const ev of rt.events) {
      if (ev !== 'stream') addChannelUsage(rtBuckets, ev, proj.slug, loc);
    }
  }
}

function collectSharedAsyncAndRealtime(projects: readonly ProjectAnalysisRecord[]): {
  readonly asyncEdges: SharedIntegrationEdge[];
  readonly realtimeEdges: SharedIntegrationEdge[];
} {
  const asyncBuckets = new Map<string, ResourceUsageBucket>();
  const rtBuckets = new Map<string, ResourceUsageBucket>();
  for (const proj of projects) {
    for (const job of proj.async_jobs) {
      const ch = normalizeAsyncChannelName(job.name, job.schedule_or_queue);
      if (ch) addChannelUsage(asyncBuckets, ch, proj.slug, `${proj.slug}/${job.file}:L${job.line}`);
    }
    recordProjectRealtimeChannels(proj, rtBuckets);
  }
  return {
    asyncEdges: bucketsToSharedEdges(asyncBuckets, 'SHARED_ASYNC_CHANNEL', 'Async queue/channel'),
    realtimeEdges: bucketsToSharedEdges(rtBuckets, 'SHARED_REALTIME_CHANNEL', 'Realtime channel/event'),
  };
}

export function correlateSharedIntegrations(
  workspaceReal: string,
  projects: readonly ProjectAnalysisRecord[]
): SharedIntegrationEdge[] {
  const tableEdges = collectSharedTables(workspaceReal, projects);
  const { asyncEdges, realtimeEdges } = collectSharedAsyncAndRealtime(projects);
  return [...tableEdges, ...asyncEdges, ...realtimeEdges];
}

interface SharedTableAlias {
  readonly norm: string;
  readonly display: string;
}

interface GraphBuilderAcc {
  readonly nodes: Map<string, ImpactGraphNode>;
  readonly edges: Map<string, ImpactGraphEdge>;
  readonly modelFileTables: Set<string>;
}

function upsertNode(acc: GraphBuilderAcc, node: ImpactGraphNode): string {
  if (!acc.nodes.has(node.id)) {
    acc.nodes.set(node.id, node);
  }
  return node.id;
}

function upsertEdge(acc: GraphBuilderAcc, edge: Omit<ImpactGraphEdge, 'id'>): void {
  const id = `${edge.source}=>${edge.kind}=>${edge.target}`;
  if (!acc.edges.has(id)) {
    acc.edges.set(id, { id, ...edge });
  }
}

function deduplicateProjectEndpoints(endpoints: readonly ProviderEndpoint[]): ProviderEndpoint[] {
  const map = new Map<string, ProviderEndpoint>();
  for (const ep of endpoints) {
    const key = `${ep.method}:${ep.normalized_path}`;
    const existing = map.get(key);
    if (!existing || (existing.source_kind === 'openapi' && ep.source_kind === 'code')) {
      map.set(key, ep);
    }
  }
  return Array.from(map.values());
}

function normalizeStem(raw: string): string {
  return path.posix
    .basename(raw)
    .replace(/\.(?:xaml\.cs|xaml|vue|tsx|jsx|ts|js|cs|py|php)$/i, '')
    .replace(/(?:Page|Screen|View|ViewModel|Service|Client|Api|Controller)$/i, '')
    .toLowerCase();
}

function findRelatedUiNodeForCall(
  proj: ProjectAnalysisRecord,
  callFile: string,
  flowUiByCallLoc: ReadonlyMap<string, string>,
  callLoc: string
): string | null {
  const fromFlow = flowUiByCallLoc.get(callLoc);
  if (fromFlow) {
    const matched = proj.ui_views.find((v) => `${proj.slug}/${v.file}` === fromFlow);
    if (matched) return `ui:${proj.slug}:${matched.file}:${matched.name}`;
  }
  const direct = proj.ui_views.find((v) => v.file === callFile || `${v.file}.cs` === callFile);
  if (direct) return `ui:${proj.slug}:${direct.file}:${direct.name}`;

  const callStem = normalizeStem(callFile);
  if (callStem.length >= 3) {
    const stemView = proj.ui_views.find((v) => {
      const vStem = normalizeStem(v.name);
      return vStem.length >= 3 && (vStem === callStem || callStem.includes(vStem) || vStem.includes(callStem));
    });
    if (stemView) return `ui:${proj.slug}:${stemView.file}:${stemView.name}`;
  }
  return null;
}

function populateEndpointDownstream(
  proj: ProjectAnalysisRecord,
  ep: ProviderEndpoint,
  epId: string,
  acc: GraphBuilderAcc
): void {
  let parentId = epId;
  if (ep.handler_name) {
    const svcId = upsertNode(acc, {
      id: `svc:${proj.slug}:${ep.file}:${ep.handler_name}`,
      label: ep.handler_name,
      kind: NODE_KIND_SERVICE,
      layer: 2,
      project_slug: proj.slug,
      file: ep.file,
      line: ep.line,
      citation: `${proj.slug}/${ep.file}:L${ep.line}`,
    });
    upsertEdge(acc, {
      source: epId,
      target: svcId,
      kind: 'endpoint_to_service',
      label: 'handler',
      cross_repo: false,
    });
    parentId = svcId;
  }
  const modelNames = new Set<string>(
    [ep.request_model, ep.response_model].filter((n): n is string => Boolean(n))
  );
  for (const modelName of modelNames) {
    const found = proj.models.find((m) => m.name === modelName);
    if (!found) continue;
    const modelId = upsertNode(acc, {
      id: `model:${proj.slug}:${found.name}`,
      label: found.name,
      kind: 'model',
      layer: 3,
      project_slug: proj.slug,
      file: found.file,
      line: found.line,
      citation: `${proj.slug}/${found.file}:L${found.line}`,
    });
    upsertEdge(acc, {
      source: parentId,
      target: modelId,
      kind: 'service_to_model',
      label: 'DTO/model',
      cross_repo: false,
    });
  }
}

function populateProjectBaseNodes(
  proj: ProjectAnalysisRecord,
  sharedTableAliases: ReadonlyMap<string, SharedTableAlias>,
  acc: GraphBuilderAcc
): void {
  for (const view of proj.ui_views) {
    upsertNode(acc, {
      id: `ui:${proj.slug}:${view.file}:${view.name}`,
      label: view.name,
      kind: 'ui_view',
      layer: 0,
      project_slug: proj.slug,
      file: view.file,
      line: view.line,
      citation: `${proj.slug}/${view.file}:L${view.line}`,
    });
  }
  for (const ep of deduplicateProjectEndpoints(proj.endpoints)) {
    const epId = upsertNode(acc, {
      id: `ep:${proj.slug}:${ep.method}:${ep.normalized_path}`,
      label: `${ep.method} ${ep.normalized_path}`,
      kind: 'endpoint',
      layer: 1,
      project_slug: proj.slug,
      file: ep.file,
      line: ep.line,
      citation: `${proj.slug}/${ep.file}:L${ep.line}`,
    });
    populateEndpointDownstream(proj, ep, epId, acc);
  }
  for (const model of proj.models) {
    const modelId = upsertNode(acc, {
      id: `model:${proj.slug}:${model.name}`,
      label: model.name,
      kind: 'model',
      layer: 3,
      project_slug: proj.slug,
      file: model.file,
      line: model.line,
      citation: `${proj.slug}/${model.file}:L${model.line}`,
    });
    if (!model.table_name) continue;
    const rawNorm = normalizeTableToken(model.table_name);
    const alias = sharedTableAliases.get(rawNorm) ?? sharedTableAliases.get(extractShortTableName(rawNorm));
    const canonicalNorm = alias ? alias.norm : rawNorm;
    const isShared = Boolean(alias);
    const tblId = upsertNode(acc, {
      id: `table:${canonicalNorm}`,
      label: alias ? alias.display : cleanTableDisplay(model.table_name),
      kind: 'table',
      layer: 4,
      project_slug: isShared ? SHARED_SLUG : proj.slug,
      citation: `${proj.slug}/${model.file}:L${model.line}`,
    });
    acc.modelFileTables.add(`${proj.slug}/${model.file}=>${tblId}`);
    upsertEdge(acc, {
      source: modelId,
      target: tblId,
      kind: isShared ? 'shared_table' : 'model_to_table',
      label: isShared ? 'SHARED TABLE' : 'table',
      cross_repo: isShared,
    });
  }
}

function stripConsumerSlugLocation(location: string, slug: string): string {
  const prefix = `${slug}/`;
  const noSlug = location.startsWith(prefix) ? location.slice(prefix.length) : location;
  return noSlug.replace(/:L\d+$/, '');
}

function extractTrailingParenContent(text: string): string | null {
  if (!text.endsWith(')')) return null;
  const openIdx = text.lastIndexOf('(');
  if (openIdx < 0 || openIdx >= text.length - 2) return null;
  return text.slice(openIdx + 1, -1);
}

function populateHttpAndFlowEdges(
  projects: readonly ProjectAnalysisRecord[],
  edges: readonly IntegrationEdge[],
  flows: readonly FunctionalFlowTrace[],
  acc: GraphBuilderAcc
): void {
  const bySlug = new Map(projects.map((p) => [p.slug, p]));
  const flowUiByCall = new Map<string, string>();
  for (const flow of flows) {
    if (!flow.ui_entry) continue;
    const loc = extractTrailingParenContent(flow.consumer_call);
    if (loc) flowUiByCall.set(loc, flow.ui_entry);
  }
  for (const edge of edges) {
    const consumer = bySlug.get(edge.consumer_slug);
    const provider = bySlug.get(edge.provider_slug);
    if (!consumer || !provider) continue;
    const rawRel = stripConsumerSlugLocation(edge.consumer_location, consumer.slug);
    const callerSvcId = upsertNode(acc, {
      id: `svc:${consumer.slug}:${rawRel}`,
      label: path.posix.basename(rawRel),
      kind: NODE_KIND_SERVICE,
      layer: 2,
      project_slug: consumer.slug,
      file: rawRel,
      citation: edge.consumer_location,
    });
    const uiId = findRelatedUiNodeForCall(consumer, rawRel, flowUiByCall, edge.consumer_location);
    if (uiId) {
      upsertEdge(acc, {
        source: uiId,
        target: callerSvcId,
        kind: 'ui_to_call',
        label: 'invokes',
        cross_repo: false,
      });
    }
    const epId = `ep:${provider.slug}:${edge.method}:${edge.normalized_path}`;
    if (acc.nodes.has(epId)) {
      upsertEdge(acc, {
        source: callerSvcId,
        target: epId,
        kind: 'http_call',
        label: `${edge.method} ${edge.normalized_path}`,
        cross_repo: consumer.slug !== provider.slug,
      });
    }
  }
}

function resolveSharedKindMeta(kind: SharedIntegrationKind): {
  readonly idPrefix: string;
  readonly nodeKind: ImpactNodeKind;
  readonly edgeKind: ImpactEdgeKind;
} {
  if (kind === 'SHARED_TABLE') {
    return { idPrefix: 'table', nodeKind: 'table', edgeKind: 'shared_table' };
  }
  if (kind === 'SHARED_ASYNC_CHANNEL') {
    return { idPrefix: 'async', nodeKind: 'async_channel', edgeKind: 'shared_async' };
  }
  return { idPrefix: 'rt', nodeKind: 'realtime_channel', edgeKind: 'shared_realtime' };
}

function populateSharedEdgesLayer(
  sharedEdges: readonly SharedIntegrationEdge[],
  acc: GraphBuilderAcc
): void {
  for (const sh of sharedEdges) {
    const norm = normalizeTableToken(sh.resource_name);
    const meta = resolveSharedKindMeta(sh.kind);
    const resId = upsertNode(acc, {
      id: `${meta.idPrefix}:${norm}`,
      label: sh.resource_name,
      kind: meta.nodeKind,
      layer: 4,
      project_slug: SHARED_SLUG,
      citation: sh.locations[0],
    });
    for (const loc of sh.locations) {
      const slashIdx = loc.indexOf('/');
      const slug = slashIdx > 0 ? loc.slice(0, slashIdx) : SHARED_SLUG;
      const filePart = slashIdx > 0 ? loc.slice(slashIdx + 1).replace(/:L\d+$/, '') : loc;
      if (sh.kind === 'SHARED_TABLE' && acc.modelFileTables.has(`${slug}/${filePart}=>${resId}`)) {
        continue;
      }
      const srcId = upsertNode(acc, {
        id: `svc:${slug}:${filePart}`,
        label: path.posix.basename(filePart),
        kind: NODE_KIND_SERVICE,
        layer: 2,
        project_slug: slug,
        file: filePart,
        citation: loc,
      });
      upsertEdge(acc, {
        source: srcId,
        target: resId,
        kind: meta.edgeKind,
        label: sh.kind.toLowerCase(),
        cross_repo: true,
      });
    }
  }
}

function populateExternalIntegrationsLayer(
  projects: readonly ProjectAnalysisRecord[],
  acc: GraphBuilderAcc
): void {
  for (const proj of projects) {
    for (const ext of proj.external_integrations) {
      const extId = upsertNode(acc, {
        id: `ext:${ext.provider_name.toLowerCase()}`,
        label: ext.provider_name,
        kind: 'external',
        layer: 4,
        project_slug: 'external',
        citation: `${proj.slug}/${ext.file}:L${ext.line}`,
      });
      const srcId = upsertNode(acc, {
        id: `svc:${proj.slug}:${ext.file}`,
        label: path.posix.basename(ext.file),
        kind: NODE_KIND_SERVICE,
        layer: 2,
        project_slug: proj.slug,
        file: ext.file,
        line: ext.line,
        citation: `${proj.slug}/${ext.file}:L${ext.line}`,
      });
      upsertEdge(acc, {
        source: srcId,
        target: extId,
        kind: 'external_call',
        label: ext.kind,
        cross_repo: true,
      });
    }
  }
}

export interface BuildImpactGraphInput {
  readonly workspaceReal: string;
  readonly outputRealDir: string;
  readonly generatedAtUtc: string;
  readonly projects: readonly ProjectAnalysisRecord[];
  readonly integrationEdges: readonly IntegrationEdge[];
  readonly sharedIntegrationEdges: readonly SharedIntegrationEdge[];
  readonly functionalFlows: readonly FunctionalFlowTrace[];
}

function buildSharedTableAliasMap(
  sharedEdges: readonly SharedIntegrationEdge[]
): Map<string, SharedTableAlias> {
  const aliases = new Map<string, SharedTableAlias>();
  for (const edge of sharedEdges) {
    if (edge.kind !== 'SHARED_TABLE') continue;
    const norm = normalizeTableToken(edge.resource_name);
    const entry: SharedTableAlias = { norm, display: edge.resource_name };
    aliases.set(norm, entry);
    const shortName = extractShortTableName(norm);
    if (shortName && !aliases.has(shortName)) {
      aliases.set(shortName, entry);
    }
  }
  return aliases;
}

export function buildAndWriteEcosystemImpactGraph(input: BuildImpactGraphInput): {
  readonly document: EcosystemImpactGraphDocument;
  readonly outputRelPath: string;
} {
  const acc: GraphBuilderAcc = {
    nodes: new Map<string, ImpactGraphNode>(),
    edges: new Map<string, ImpactGraphEdge>(),
    modelFileTables: new Set<string>(),
  };
  const sharedTableAliases = buildSharedTableAliasMap(input.sharedIntegrationEdges);

  for (const proj of input.projects) {
    populateProjectBaseNodes(proj, sharedTableAliases, acc);
  }
  populateHttpAndFlowEdges(input.projects, input.integrationEdges, input.functionalFlows, acc);
  populateSharedEdgesLayer(input.sharedIntegrationEdges, acc);
  populateExternalIntegrationsLayer(input.projects, acc);

  const nodes = Array.from(acc.nodes.values()).sort(
    (a, b) =>
      a.layer - b.layer ||
      a.project_slug.localeCompare(b.project_slug) ||
      a.id.localeCompare(b.id)
  );
  const edges = Array.from(acc.edges.values()).sort((a, b) => a.id.localeCompare(b.id));
  const crossRepoCount = edges.filter((e) => e.cross_repo).length;

  const document: EcosystemImpactGraphDocument = {
    schema_version: ECOSYSTEM_INVENTORY_SCHEMA_VERSION,
    generated_at_utc: input.generatedAtUtc,
    workspace_root_name: path.basename(input.workspaceReal),
    nodes,
    edges,
    stats: {
      nodes_count: nodes.length,
      edges_count: edges.length,
      cross_repo_edges_count: crossRepoCount,
      projects_count: input.projects.length,
    },
  };

  const targetAbs = path.join(input.outputRealDir, IMPACT_GRAPH_FILENAME);
  writeJsonAtomicSafe(input.workspaceReal, targetAbs, document);
  return { document, outputRelPath: toPosixRel(input.workspaceReal, targetAbs) };
}
