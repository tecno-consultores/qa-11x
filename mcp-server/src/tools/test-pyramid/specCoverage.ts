// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { DEFAULT_SPECS_DIR, readQa11xConfig } from '../../services/qa11xConfig.js';
import type { SpecCoverageSummary } from '../../types.js';
import { reportDebugCatchError } from '../../utils/diagnosticFormatter.js';

const UTF8 = 'utf8' as const;

const PROD_SOURCE_EXT_RE =
  /\.(?:py|ts|tsx|js|jsx|mjs|cjs|vue|svelte|php|go|rs|java|kt|cs|dart)$/i;
const TEST_OR_CONFIG_PATTERNS: readonly RegExp[] = [
  /(?:^|\/)(?:tests?|__tests__|e2e|fixtures|docs|catalogs|\.agents|\.github)\//i,
  /\.(?:unit|spec|test|e2e|config)\.[a-z0-9]+$/i,
  /(?:^|\/)test_[^/]+\.(?:py|php)$/i,
  /_test\.(?:py|go|dart|rs)$/i,
  /(?:Test|Tests)\.(?:php|cs|java|kt)$/,
  /\.d\.ts$/i,
];
const MODULE_CONTAINER_DIRS = new Set(['src', 'app', 'apps', 'packages', 'lib', 'pkg', 'internal', 'server']);

interface ParsedSpecMeta {
  readonly status: string;
  readonly origin: string;
  readonly scopes: readonly string[];
}

function stripTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charAt(end - 1) === '/') {
    end -= 1;
  }
  return value.slice(0, end);
}

function extractHeaderValue(line: string, fieldName: string): string | null {
  let trimmed = line.trim();
  if (trimmed.startsWith('- ') || trimmed.startsWith('* ')) {
    trimmed = trimmed.slice(2).trim();
  }
  const normalized = trimmed.replaceAll('*', '');
  const colonIdx = normalized.indexOf(':');
  if (colonIdx <= 0) return null;
  if (normalized.slice(0, colonIdx).trim().toLowerCase() !== fieldName) return null;
  const val = normalized.slice(colonIdx + 1).trim();
  return val.length > 0 ? val : null;
}

function parseScopeEntries(rawScope: string): string[] {
  return rawScope
    .split(',')
    .map((item) => stripTrailingSlashes(item.trim().replace(/^`|`$/g, '').replace(/\\/g, '/').replace(/^\.\//, '')))
    .filter((item) => item.length > 0 && !item.includes('..'));
}

function extractHeaderToken(line: string, fieldName: string): string | null {
  const val = extractHeaderValue(line, fieldName);
  if (!val) return null;
  const tok = /^[a-z_]+/i.exec(val.replace(/^`/, ''));
  return tok ? tok[0].toUpperCase() : null;
}

function stripFencedCodeLines(lines: readonly string[]): string[] {
  const visible: string[] = [];
  let inFence = false;
  for (const line of lines) {
    if (line.trim().startsWith('```')) {
      inFence = !inFence;
      continue;
    }
    if (!inFence) visible.push(line);
  }
  return visible;
}

function parseSpecHeader(filePath: string): ParsedSpecMeta | null {
  try {
    const stat = fs.lstatSync(filePath, { throwIfNoEntry: false });
    if (!stat || stat.isSymbolicLink() || !stat.isFile()) return null;
    const lines = stripFencedCodeLines(fs.readFileSync(filePath, UTF8).split(/\r?\n/)).slice(0, 40);
    let status: string | null = null;
    let origin = 'FORWARD';
    let scopes: string[] = [];
    for (const line of lines) {
      if (status === null) status = extractHeaderToken(line, 'status');
      origin = extractHeaderToken(line, 'origin') ?? origin;
      const scVal = extractHeaderValue(line, 'scope');
      if (scVal) scopes = parseScopeEntries(scVal);
    }
    return { status: status ?? 'DRAFT', origin, scopes };
  } catch (err: unknown) {
    reportDebugCatchError(`specCoverage.parseSpecHeader(${filePath})`, err);
    return null;
  }
}

function deriveModuleKey(relFile: string): string | null {
  const clean = relFile.replace(/\\/g, '/').replace(/^\.\//, '');
  if (!PROD_SOURCE_EXT_RE.test(clean) || TEST_OR_CONFIG_PATTERNS.some((re) => re.test(clean))) {
    return null;
  }
  const parts = clean.split('/');
  if (parts.length >= 3 && MODULE_CONTAINER_DIRS.has(parts[0]!)) {
    return `${parts[0]}/${parts[1]}`;
  }
  if (parts.length >= 2) {
    return parts[0]!;
  }
  return clean;
}

function isFileCoveredByScopes(normFile: string, approvedScopes: readonly string[]): boolean {
  return approvedScopes.some((scope) => {
    const normScope = stripTrailingSlashes(scope);
    return normFile === normScope || normFile.startsWith(`${normScope}/`);
  });
}

function isModuleCoveredByScopes(
  moduleKey: string,
  moduleFiles: readonly string[],
  approvedScopes: readonly string[]
): boolean {
  const coveredAsDir = approvedScopes.some((scope) => {
    const normScope = stripTrailingSlashes(scope);
    if (moduleKey === normScope || moduleKey.startsWith(`${normScope}/`)) {
      return true;
    }
    const isFileScoped = /\.[A-Za-z0-9]{1,6}$/.test(normScope);
    return !isFileScoped && normScope.startsWith(`${moduleKey}/`);
  });
  if (coveredAsDir) {
    return true;
  }
  return moduleFiles.length > 0 && moduleFiles.every((f) => isFileCoveredByScopes(f, approvedScopes));
}

function buildRecommendedAction(
  specsDir: string,
  draftCount: number,
  unspeccedCount: number
): string {
  if (draftCount > 0 && unspeccedCount > 0) {
    return `Revisa y aprueba las ${draftCount} spec(s) DRAFT en ${specsDir}/ y usa qa-11x-spec-driven (backfill Just-In-Time -> DRAFT) al modificar los módulos sin spec.`;
  }
  if (draftCount > 0) {
    return `Revisa y promueve a Status: APPROVED las ${draftCount} spec(s) DRAFT pendientes en ${specsDir}/ antes de certificar cambios de código.`;
  }
  if (unspeccedCount > 0) {
    return `Usa qa-11x-spec-driven (modo backfill Just-In-Time -> DRAFT + revisión humana) solo cuando modifiques alguno de los ${unspeccedCount} módulo(s) sin spec aprobada.`;
  }
  return `Cobertura de specs aprobadas al día en ${specsDir}/.`;
}

export function evaluateSpecCoverage(
  projectPath: string,
  files: readonly string[],
  maxItems?: number
): SpecCoverageSummary {
  const cfg = readQa11xConfig(projectPath);
  const specsDir = stripTrailingSlashes(cfg.specsDir || DEFAULT_SPECS_DIR) || DEFAULT_SPECS_DIR;
  const specPrefix = `${specsDir}/`;
  const specFiles = files.filter((f) => {
    const norm = f.replace(/\\/g, '/');
    return norm.startsWith(specPrefix) && norm.endsWith('.spec.md');
  });

  let approvedCount = 0;
  let draftCount = 0;
  let backfillDraftCount = 0;
  const approvedScopes: string[] = [];

  for (const relSpec of specFiles) {
    const meta = parseSpecHeader(path.join(projectPath, relSpec));
    if (!meta) continue;
    if (meta.status === 'APPROVED') {
      approvedCount += 1;
      approvedScopes.push(...meta.scopes);
    } else if (meta.status === 'DRAFT') {
      draftCount += 1;
      if (meta.origin === 'BACKFILL_AS_BUILT') {
        backfillDraftCount += 1;
      }
    }
  }

  const prodModules = new Map<string, string[]>();
  for (const relFile of files) {
    const modKey = deriveModuleKey(relFile);
    if (!modKey) continue;
    const normFile = relFile.replace(/\\/g, '/').replace(/^\.\//, '');
    const list = prodModules.get(modKey) ?? [];
    list.push(normFile);
    prodModules.set(modKey, list);
  }
  const allUnspecced = Array.from(prodModules.entries())
    .filter(([modKey, modFiles]) => !isModuleCoveredByScopes(modKey, modFiles, approvedScopes))
    .map(([modKey]) => modKey)
    .sort((a, b) => a.localeCompare(b));
  const cappedUnspecced =
    typeof maxItems === 'number' && maxItems > 0
      ? allUnspecced.slice(0, maxItems)
      : allUnspecced;

  return {
    specs_dir: specsDir,
    spec_files_count: specFiles.length,
    approved_specs_count: approvedCount,
    draft_specs_count: draftCount,
    backfill_draft_count: backfillDraftCount,
    unspecced_modules: cappedUnspecced,
    total_unspecced_modules_count: allUnspecced.length,
    recommended_action: buildRecommendedAction(specsDir, draftCount, allUnspecced.length),
  };
}
