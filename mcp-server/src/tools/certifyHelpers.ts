// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { reportDebugCatchError } from '../utils/diagnosticFormatter.js';

export interface BoundaryRuleEntry {
  readonly kind: 'layers' | 'independence' | 'forbidden';
  readonly root?: string;
  readonly layers?: readonly string[];
  readonly modules?: readonly string[];
  readonly shared?: readonly string[];
  readonly rules?: ReadonlyArray<{
    readonly source?: string;
    readonly forbidden?: readonly string[];
  }>;
}

const KIND_LAYERS = 'layers' as const;
const KIND_INDEPENDENCE = 'independence' as const;
const KIND_FORBIDDEN = 'forbidden' as const;
const LABEL_FORBIDDEN_RULE = "regla 'forbidden'";
const LABEL_FORBIDDEN_BLOCK = "bloque 'forbidden'";
const VALID_BOUNDARY_KINDS = new Set<string>([KIND_LAYERS, KIND_INDEPENDENCE, KIND_FORBIDDEN]);
const LAYERS_ALLOWED_KEYS = new Set<string>(['kind', 'root', 'layers', 'shared']);
const INDEPENDENCE_ALLOWED_KEYS = new Set<string>(['kind', 'root', 'modules', 'shared']);
const FORBIDDEN_ALLOWED_KEYS = new Set<string>(['kind', 'root', 'rules']);
const FORBIDDEN_ITEM_ALLOWED_KEYS = new Set<string>(['source', 'forbidden']);
const BOUNDARIES_REL_PATH = path.join('.agents', 'boundaries.json');

function normRelPath(raw: string): string {
  let cleaned = raw.trim().replace(/\\/g, '/');
  while (cleaned.startsWith('./')) {
    cleaned = cleaned.slice(2);
  }
  while (cleaned.startsWith('/')) {
    cleaned = cleaned.slice(1);
  }
  while (cleaned.endsWith('/')) {
    cleaned = cleaned.slice(0, -1);
  }
  return cleaned;
}

function matchesPrefix(pathStr: string, prefix: string): boolean {
  const normPath = normRelPath(pathStr);
  const normPref = normRelPath(prefix);
  if (!normPath || !normPref) {
    return false;
  }
  return normPath === normPref || normPath.startsWith(`${normPref}/`);
}

function joinRootPrefix(root: string, item: string): string {
  const cleanRoot = normRelPath(root);
  const cleanItem = normRelPath(item);
  if (!cleanRoot) {
    return cleanItem;
  }
  return cleanItem ? `${cleanRoot}/${cleanItem}` : cleanRoot;
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function assertAllowedBoundaryKeys(
  obj: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  label: string
): void {
  const extra = Object.keys(obj)
    .filter((key) => !allowed.has(key))
    .sort((a, b) => a.localeCompare(b));
  if (extra.length > 0) {
    throw new Error(
      `Clave(s) legacy o no permitida(s) en ${label} de .agents/boundaries.json: ${extra.join(', ')}`
    );
  }
}

function assertOptionalStringField(
  obj: Record<string, unknown>,
  field: string,
  label: string
): void {
  if (Object.hasOwn(obj, field) && typeof obj[field] !== 'string') {
    throw new Error(`'${field}' debe ser cadena en ${label} de .agents/boundaries.json.`);
  }
}

function assertStringArrayField(
  val: unknown,
  field: string,
  label: string,
  requireNonEmpty = false
): void {
  if (!Array.isArray(val) || !val.every((item) => typeof item === 'string')) {
    throw new Error(`'${field}' debe ser arreglo de cadenas en ${label} de .agents/boundaries.json.`);
  }
  if (requireNonEmpty && (val.length === 0 || val.some((item) => item.trim().length === 0))) {
    throw new Error(
      `'${field}' debe contener al menos una cadena no vacía en ${label} de .agents/boundaries.json.`
    );
  }
}

function validateForbiddenRuleItem(entry: unknown): void {
  if (!isPlainRecord(entry)) {
    throw new Error("Cada elemento de 'forbidden.rules' en .agents/boundaries.json debe ser un objeto JSON.");
  }
  assertAllowedBoundaryKeys(entry, FORBIDDEN_ITEM_ALLOWED_KEYS, LABEL_FORBIDDEN_RULE);
  if (typeof entry.source !== 'string' || entry.source.trim().length === 0) {
    throw new Error(
      "Regla 'forbidden' en .agents/boundaries.json requiere 'source' no vacío (no use 'from'/'to')."
    );
  }
  assertStringArrayField(entry.forbidden, KIND_FORBIDDEN, LABEL_FORBIDDEN_RULE, true);
}

function validateBoundaryRuleItem(item: unknown): BoundaryRuleEntry {
  if (!isPlainRecord(item) || typeof item.kind !== 'string' || !VALID_BOUNDARY_KINDS.has(item.kind)) {
    throw new Error('Regla declarativa inválida o kind desconocido en .agents/boundaries.json.');
  }
  if (item.kind === KIND_FORBIDDEN) {
    assertAllowedBoundaryKeys(item, FORBIDDEN_ALLOWED_KEYS, LABEL_FORBIDDEN_BLOCK);
    assertOptionalStringField(item, 'root', LABEL_FORBIDDEN_BLOCK);
    if (!Array.isArray(item.rules)) {
      throw new Error("Bloque 'forbidden' en .agents/boundaries.json requiere arreglo 'rules'.");
    }
    for (const entry of item.rules) {
      validateForbiddenRuleItem(entry);
    }
    return item as unknown as BoundaryRuleEntry;
  }
  const allowed = item.kind === KIND_LAYERS ? LAYERS_ALLOWED_KEYS : INDEPENDENCE_ALLOWED_KEYS;
  const listKey = item.kind === KIND_LAYERS ? KIND_LAYERS : 'modules';
  const label = `bloque '${item.kind}'`;
  assertAllowedBoundaryKeys(item, allowed, label);
  assertOptionalStringField(item, 'root', label);
  if (Object.hasOwn(item, 'shared')) {
    assertStringArrayField(item.shared, 'shared', label);
  }
  assertStringArrayField(item[listKey], listKey, label);
  return item as unknown as BoundaryRuleEntry;
}

function resolveRawBoundaryList(parsed: unknown): unknown[] {
  if (Array.isArray(parsed)) {
    return parsed;
  }
  if (!isPlainRecord(parsed)) {
    throw new Error('boundaries.json debe ser objeto o arreglo JSON.');
  }
  if (typeof parsed.kind === 'string') {
    return [parsed];
  }
  if (Array.isArray(parsed.rules_sets)) {
    return parsed.rules_sets;
  }
  if (Array.isArray(parsed.rules)) {
    return parsed.rules;
  }
  throw new Error("boundaries.json debe definir 'kind', 'rules' o 'rules_sets'.");
}

function extractBoundaryRuleList(parsed: unknown): BoundaryRuleEntry[] {
  return resolveRawBoundaryList(parsed).map((item) => validateBoundaryRuleItem(item));
}

export function loadProjectBoundaryRules(projectPath: string): {
  readonly rules: readonly BoundaryRuleEntry[];
  readonly error?: string;
} {
  const boundariesPath = path.join(projectPath, BOUNDARIES_REL_PATH);
  if (!fs.existsSync(boundariesPath)) {
    return { rules: [] };
  }
  try {
    const parsed: unknown = JSON.parse(fs.readFileSync(boundariesPath, 'utf8'));
    return { rules: extractBoundaryRuleList(parsed) };
  } catch (err: unknown) {
    reportDebugCatchError('certifyHelpers.loadProjectBoundaryRules', err);
    return {
      rules: [],
      error: `Archivo .agents/boundaries.json inválido: ${(err as Error).message}`,
    };
  }
}

function isSharedBoundaryTarget(tgt: string, shared: readonly string[] | undefined): boolean {
  if (!shared || shared.length === 0) {
    return false;
  }
  return shared.some((pref) => matchesPrefix(tgt, pref));
}

function checkLayerBoundaryRule(
  rule: BoundaryRuleEntry,
  src: string,
  tgt: string
): string | null {
  if (isSharedBoundaryTarget(tgt, rule.shared)) {
    return null;
  }
  const layers = rule.layers ?? [];
  const root = rule.root ?? '';
  const prefixes = layers.map((layer) => joinRootPrefix(root, layer));
  const srcIdx = prefixes.findIndex((p) => matchesPrefix(src, p));
  const tgtIdx = prefixes.findIndex((p) => matchesPrefix(tgt, p));
  if (srcIdx !== -1 && tgtIdx !== -1 && srcIdx > tgtIdx) {
    return `Violación de capa declarativa (.agents/boundaries.json): '${src}' no puede importar '${tgt}'`;
  }
  return null;
}

function checkIndependenceBoundaryRule(
  rule: BoundaryRuleEntry,
  src: string,
  tgt: string
): string | null {
  if (isSharedBoundaryTarget(tgt, rule.shared)) {
    return null;
  }
  const modules = rule.modules ?? [];
  const root = rule.root ?? '';
  const prefixes = modules.map((mod) => joinRootPrefix(root, mod));
  const srcIdx = prefixes.findIndex((p) => matchesPrefix(src, p));
  const tgtIdx = prefixes.findIndex((p) => matchesPrefix(tgt, p));
  if (srcIdx !== -1 && tgtIdx !== -1 && srcIdx !== tgtIdx) {
    return `Violación de independencia declarativa (.agents/boundaries.json): '${src}' acoplado a '${tgt}'`;
  }
  return null;
}

function checkForbiddenBoundaryRule(
  rule: BoundaryRuleEntry,
  src: string,
  tgt: string
): string | null {
  const root = rule.root ?? '';
  for (const entry of rule.rules ?? []) {
    if (!entry.source || !Array.isArray(entry.forbidden)) continue;
    const srcPref = joinRootPrefix(root, entry.source);
    if (!matchesPrefix(src, srcPref)) continue;
    for (const forb of entry.forbidden) {
      if (
        typeof forb === 'string' &&
        (matchesPrefix(tgt, joinRootPrefix(root, forb)) || matchesPrefix(tgt, forb))
      ) {
        return `Dependencia prohibida (.agents/boundaries.json): '${src}' -> '${tgt}'`;
      }
    }
  }
  return null;
}

function verifyPrefixesNonEmpty(
  prefixes: readonly string[],
  nodeFiles: readonly string[],
  graphLabel: string,
  scopePrefix = ''
): string[] {
  const blockers: string[] = [];
  for (const pref of prefixes) {
    if (!pref) continue;
    if (scopePrefix && !matchesPrefix(pref, scopePrefix)) continue;
    if (!nodeFiles.some((sf) => matchesPrefix(sf, pref))) {
      blockers.push(
        `[${graphLabel}] Regla declarativa sin coincidencias ('${pref}' = 0 nodos en graph.json; posible prefijo obsoleto o mal configurado)`
      );
    }
  }
  return blockers;
}

function collectRuleCoverageBlockers(
  rule: BoundaryRuleEntry,
  nodeFiles: readonly string[],
  graphLabel: string,
  scopePrefix: string
): string[] {
  const root = rule.root ?? '';
  if (rule.kind === KIND_LAYERS) {
    const layers = (rule.layers ?? []).filter((x) => normRelPath(x).length > 0);
    if (layers.length === 0) {
      return [`[${graphLabel}] Regla declarativa 'layers' sin capas definidas.`];
    }
    const prefixes = layers.map((l) => joinRootPrefix(root, l));
    return verifyPrefixesNonEmpty(prefixes, nodeFiles, graphLabel, scopePrefix);
  }
  if (rule.kind === KIND_INDEPENDENCE) {
    const modules = (rule.modules ?? []).filter((x) => normRelPath(x).length > 0);
    if (modules.length === 0) {
      return [`[${graphLabel}] Regla declarativa '${KIND_INDEPENDENCE}' sin módulos definidos.`];
    }
    const prefixes = modules.map((m) => joinRootPrefix(root, m));
    return verifyPrefixesNonEmpty(prefixes, nodeFiles, graphLabel, scopePrefix);
  }
  const srcPrefixes = (rule.rules ?? [])
    .map((entry) => joinRootPrefix(root, entry.source ?? ''))
    .filter((pref) => pref.length > 0);
  return verifyPrefixesNonEmpty(srcPrefixes, nodeFiles, graphLabel, scopePrefix);
}

/** Verifies fail-closed that every declared layer/module/forbidden-source matches >= 1 AST node. */
export function validateBoundaryRuleCoverage(
  rules: readonly BoundaryRuleEntry[],
  nodeFiles: readonly string[],
  graphLabel: string,
  scopePrefix = ''
): string[] {
  const blockers: string[] = [];
  for (const rule of rules) {
    blockers.push(...collectRuleCoverageBlockers(rule, nodeFiles, graphLabel, scopePrefix));
  }
  return Array.from(new Set(blockers));
}

export function evaluateDeclarativeBoundaryEdge(
  rules: readonly BoundaryRuleEntry[],
  srcRef: string,
  tgtRef: string,
  relGraph: string
): string[] {
  const src = normRelPath(srcRef);
  const tgt = normRelPath(tgtRef);
  if (!src || !tgt || src === tgt) {
    return [];
  }
  const blockers: string[] = [];
  for (const rule of rules) {
    let violation: string | null = null;
    if (rule.kind === KIND_LAYERS) {
      violation = checkLayerBoundaryRule(rule, src, tgt);
    } else if (rule.kind === KIND_INDEPENDENCE) {
      violation = checkIndependenceBoundaryRule(rule, src, tgt);
    } else if (rule.kind === KIND_FORBIDDEN) {
      violation = checkForbiddenBoundaryRule(rule, src, tgt);
    }
    if (violation) {
      blockers.push(`${violation} (en ${relGraph})`);
    }
  }
  return blockers;
}

// ============================================================================
// 🗺️ Paridad Completa ROADMAP.md / ROADMAP.es.md (vs verify_roadmap_consistency.py)
// ============================================================================

interface RoadmapTableRow {
  readonly hitoNum: string;
  readonly estadoRaw: string;
  readonly isCompleted: boolean;
  readonly isPending: boolean;
  readonly progresoPct: number;
}

interface RoadmapSectionStats {
  readonly hitoNum: string;
  readonly headerIcon: string;
  readonly totalTasks: number;
  readonly completedTasks: number;
  readonly calculatedPct: number;
  readonly isAllCompleted: boolean;
  readonly isAllPending: boolean;
  readonly isPartial: boolean;
}

const ROADMAP_HEADER_ICONS = new Set(['✅', '⏳', '🚧']);

function parseMilestoneNumberToken(raw: string): string | null {
  const cleaned = raw.endsWith('.') ? raw.slice(0, -1) : raw;
  const parts = cleaned.split('.');
  if (parts.length > 2) return null;
  for (const part of parts) {
    if (part.length === 0) return null;
    for (let i = 0; i < part.length; i += 1) {
      const code = part.charCodeAt(i);
      if (code < 48 || code > 57) return null;
    }
  }
  return cleaned;
}

function parseHitoLabelNumber(cellText: string): string | null {
  const tokens = cellText.trim().split(/\s+/);
  if (tokens.length !== 2) return null;
  const keyword = (tokens[0] ?? '').toLowerCase();
  if (keyword !== 'hito' && keyword !== 'milestone') return null;
  return parseMilestoneNumberToken(tokens[1] ?? '');
}

function parseRoadmapSectionHeader(
  trimmedLine: string
): { readonly icon: string; readonly hitoNum: string } | null {
  if (!trimmedLine.startsWith('## ')) return null;
  const rest = trimmedLine.slice(3).trim();
  const sepIdx = rest.search(/[:—-]/);
  if (sepIdx <= 0) return null;
  const headTokens = rest.slice(0, sepIdx).trim().split(/\s+/);
  let icon = '';
  let idx = 0;
  if (headTokens[0] && ROADMAP_HEADER_ICONS.has(headTokens[0])) {
    icon = headTokens[0];
    idx = 1;
  }
  const keyword = (headTokens[idx] ?? '').toLowerCase();
  if (keyword !== 'hito' && keyword !== 'milestone') return null;
  const hitoNum = parseMilestoneNumberToken(headTokens[idx + 1] ?? '');
  if (!hitoNum || headTokens.length !== idx + 2) return null;
  return { icon, hitoNum };
}

function parseRoadmapTableLine(clean: string): RoadmapTableRow | null {
  if (!clean.startsWith('|')) return null;
  const rawCells = clean.split('|').slice(1);
  const cells = clean.endsWith('|') ? rawCells.slice(0, -1) : rawCells;
  if (cells.length < 3) return null;
  const hitoCell = (cells[0] ?? '').replace(/\*/g, '').trim();
  const hitoNum = parseHitoLabelNumber(hitoCell);
  if (!hitoNum) return null;
  const estadoRaw = (cells[cells.length - 2] ?? '').trim();
  const estadoLow = estadoRaw.toLowerCase();
  const pctStr = (cells[cells.length - 1] ?? '').trim().replace(/[`%]/g, '').trim();
  const pctParsed = Number.parseFloat(pctStr);
  return {
    hitoNum,
    estadoRaw,
    isCompleted:
      estadoLow.includes('completado') ||
      estadoLow.includes('completed') ||
      estadoLow === 'done' ||
      estadoRaw.includes('✅'),
    isPending:
      estadoLow.includes('pendiente') || estadoLow.includes('pending') || estadoRaw.includes('⏳'),
    progresoPct: Number.isFinite(pctParsed) ? Math.trunc(pctParsed) : -1,
  };
}

function parseRoadmapTableRows(content: string): RoadmapTableRow[] {
  const rows: RoadmapTableRow[] = [];
  for (const line of content.split(/\r?\n/)) {
    const row = parseRoadmapTableLine(line.trim());
    if (row) rows.push(row);
  }
  return rows;
}

function buildSectionStats(
  hitoNum: string,
  headerIcon: string,
  lines: readonly string[]
): RoadmapSectionStats {
  let totalTasks = 0;
  let completedTasks = 0;
  for (const line of lines) {
    const trimmed = line.trim();
    if (/^-\s*\[x\]/i.test(trimmed)) {
      totalTasks += 1;
      completedTasks += 1;
    } else if (/^-\s*\[\s*\]/.test(trimmed)) {
      totalTasks += 1;
    }
  }
  const calculatedPct = totalTasks > 0 ? Math.trunc((completedTasks / totalTasks) * 100) : 0;
  return {
    hitoNum,
    headerIcon,
    totalTasks,
    completedTasks,
    calculatedPct,
    isAllCompleted: totalTasks > 0 && completedTasks === totalTasks,
    isAllPending: totalTasks > 0 && completedTasks === 0,
    isPartial: totalTasks > 0 && completedTasks > 0 && completedTasks < totalTasks,
  };
}

function parseRoadmapSections(content: string): Map<string, RoadmapSectionStats> {
  const sections = new Map<string, RoadmapSectionStats>();
  let currentNum: string | null = null;
  let currentIcon = '';
  let currentLines: string[] = [];

  const flush = (): void => {
    if (currentNum !== null) {
      sections.set(currentNum, buildSectionStats(currentNum, currentIcon, currentLines));
    }
  };

  for (const line of content.split(/\r?\n/)) {
    const trimmed = line.trim();
    const header = parseRoadmapSectionHeader(trimmed);
    if (header) {
      flush();
      currentIcon = header.icon;
      currentNum = header.hitoNum;
      currentLines = [];
    } else if (currentNum !== null && trimmed.startsWith('## ') && !trimmed.startsWith('## ---')) {
      flush();
      currentNum = null;
      currentLines = [];
    } else if (currentNum !== null) {
      currentLines.push(line);
    }
  }
  flush();
  return sections;
}

function validateCompletedRoadmapRow(
  row: RoadmapTableRow,
  sec: RoadmapSectionStats,
  label: string,
  requireLiving: boolean
): string[] {
  const errors: string[] = [];
  if (requireLiving) {
    errors.push(
      `[ROADMAP-GRADUATE-01] ${label}: Milestone/Hito ${row.hitoNum} está al 100%; gradúa el resumen en CHANGELOG.md (## [Unreleased]) y retíralo de ${label}.`
    );
    return errors;
  }
  if (!row.isCompleted || row.progresoPct !== 100) {
    errors.push(
      `${label}: Milestone/Hito ${row.hitoNum} tiene ${sec.completedTasks}/${sec.totalTasks} tareas [x] pero la tabla indica '${row.estadoRaw} | ${row.progresoPct}%'.`
    );
  }
  if (sec.headerIcon && sec.headerIcon !== '✅') {
    errors.push(`${label}: Milestone/Hito ${row.hitoNum} completado tiene icono '${sec.headerIcon}' en vez de '✅'.`);
  }
  return errors;
}

function validatePendingRoadmapRow(
  row: RoadmapTableRow,
  sec: RoadmapSectionStats,
  label: string
): string[] {
  const errors: string[] = [];
  if (!row.isPending || row.progresoPct !== 0) {
    errors.push(
      `${label}: Milestone/Hito ${row.hitoNum} tiene 0/${sec.totalTasks} tareas completadas pero la tabla indica '${row.estadoRaw} | ${row.progresoPct}%'.`
    );
  }
  if (sec.headerIcon && sec.headerIcon !== '⏳') {
    errors.push(`${label}: Milestone/Hito ${row.hitoNum} pendiente tiene icono '${sec.headerIcon}' en vez de '⏳'.`);
  }
  return errors;
}

function validatePartialRoadmapRow(
  row: RoadmapTableRow,
  sec: RoadmapSectionStats,
  label: string
): string[] {
  const errors: string[] = [];
  if (row.isCompleted || row.progresoPct === 100) {
    errors.push(`${label} declara Milestone/Hito ${row.hitoNum} al 100% pero contiene tareas pendientes (- [ ]).`);
  } else if (row.isPending || row.progresoPct === 0) {
    errors.push(
      `${label}: Milestone/Hito ${row.hitoNum} figura Pendiente/0% pero ya tiene ${sec.completedTasks}/${sec.totalTasks} tareas [x].`
    );
  } else if (row.progresoPct > 0 && row.progresoPct < 100 && Math.abs(row.progresoPct - sec.calculatedPct) > 1) {
    errors.push(
      `${label}: Milestone/Hito ${row.hitoNum} indica ${row.progresoPct}% en tabla pero equivale a ${sec.calculatedPct}%.`
    );
  }
  if (sec.headerIcon === '✅' || sec.headerIcon === '⏳') {
    errors.push(`${label}: Milestone/Hito ${row.hitoNum} en progreso tiene icono '${sec.headerIcon}' en vez de '🚧'.`);
  }
  return errors;
}

function validateRoadmapRowAgainstSection(
  row: RoadmapTableRow,
  sec: RoadmapSectionStats,
  label: string,
  requireLiving: boolean
): string[] {
  if (sec.totalTasks === 0) {
    if (requireLiving && row.isCompleted && row.progresoPct === 100) {
      return [
        `[ROADMAP-GRADUATE-01] ${label}: Milestone/Hito ${row.hitoNum} está al 100%; gradúa el resumen en CHANGELOG.md (## [Unreleased]) y retíralo de ${label}.`,
      ];
    }
    return [];
  }
  if (sec.isAllCompleted) return validateCompletedRoadmapRow(row, sec, label, requireLiving);
  if (sec.isAllPending) return validatePendingRoadmapRow(row, sec, label);
  return validatePartialRoadmapRow(row, sec, label);
}

export function validateSingleRoadmapFile(
  roadmapPath: string,
  label: string,
  requireLiving = false
): string[] {
  if (!fs.existsSync(roadmapPath)) return [];
  const content = fs.readFileSync(roadmapPath, 'utf8');
  const tableRows = parseRoadmapTableRows(content);
  const sections = parseRoadmapSections(content);
  const errors: string[] = [];

  if (tableRows.length === 0) {
    for (const orphanNum of Array.from(sections.keys()).sort((a, b) => a.localeCompare(b))) {
      errors.push(`${label}: Hito huérfano ${orphanNum} en cuerpo sin fila en tabla de resumen.`);
    }
    return errors;
  }

  const tableIds = new Set<string>();
  for (const row of tableRows) {
    tableIds.add(row.hitoNum);
    const sec = sections.get(row.hitoNum);
    if (!sec) {
      errors.push(`${label}: Hito/Milestone ${row.hitoNum} figura en tabla pero carece de sección en cuerpo.`);
      continue;
    }
    errors.push(...validateRoadmapRowAgainstSection(row, sec, label, requireLiving));
  }
  for (const orphanNum of Array.from(sections.keys()).sort((a, b) => a.localeCompare(b))) {
    if (!tableIds.has(orphanNum)) {
      errors.push(`${label}: Hito huérfano ${orphanNum} en cuerpo sin fila en tabla de resumen.`);
    }
  }
  return errors;
}

export function collectRoadmapGraduationWarnings(roadmapPath: string, label: string): string[] {
  if (!fs.existsSync(roadmapPath)) return [];
  const content = fs.readFileSync(roadmapPath, 'utf8');
  const sections = parseRoadmapSections(content);
  const warnings: string[] = [];
  for (const row of parseRoadmapTableRows(content)) {
    const sec = sections.get(row.hitoNum);
    if (sec && (sec.isAllCompleted || (row.isCompleted && row.progresoPct === 100))) {
      warnings.push(
        `[ROADMAP-GRADUATE-01] ${label}: Milestone/Hito ${row.hitoNum} al 100% pendiente de graduarse a CHANGELOG.md (--graduate ${row.hitoNum} --apply).`
      );
    }
  }
  return warnings;
}

export function validateBilingualRoadmapFiles(enPath: string, esPath: string): string[] {
  if (!fs.existsSync(enPath) || !fs.existsSync(esPath)) return [];
  const enRows = parseRoadmapTableRows(fs.readFileSync(enPath, 'utf8'));
  const esRows = parseRoadmapTableRows(fs.readFileSync(esPath, 'utf8'));
  if (enRows.length === 0 && esRows.length === 0) return [];
  const enMap = new Map(enRows.map((r) => [r.hitoNum, r]));
  const esMap = new Map(esRows.map((r) => [r.hitoNum, r]));
  const errors: string[] = [];
  const missingEs = Array.from(enMap.keys()).filter((k) => !esMap.has(k));
  const missingEn = Array.from(esMap.keys()).filter((k) => !enMap.has(k));
  if (missingEs.length > 0 || missingEn.length > 0) {
    errors.push(`Desfase bilingüe ROADMAP.md vs ROADMAP.es.md (faltan ES=${missingEs.join(',')}, EN=${missingEn.join(',')}).`);
  }
  for (const [num, enItem] of enMap.entries()) {
    const esItem = esMap.get(num);
    if (esItem && (enItem.progresoPct !== esItem.progresoPct || enItem.isCompleted !== esItem.isCompleted)) {
      errors.push(
        `Desfase bilingüe en Hito/Milestone ${num}: ROADMAP.md (${enItem.progresoPct}%) != ROADMAP.es.md (${esItem.progresoPct}%).`
      );
    }
  }
  return errors;
}
