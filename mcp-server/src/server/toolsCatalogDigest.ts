// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import type { ToolAnnotations } from '@modelcontextprotocol/sdk/types.js';
import { resolveSafeHomeDir } from '../services/github-fetcher.js';
import { reportDebugCatchError } from '../utils/diagnosticFormatter.js';

export interface CanonicalToolCatalogEntry {
  readonly name: string;
  readonly description: string;
  readonly annotations: ToolAnnotations;
}

export type McpToolsCatalogStatus = 'VERIFIED' | 'MISMATCH' | 'MISSING_PIN' | 'NO_MANIFEST';

export interface McpToolsCatalogVerificationResult {
  readonly status: McpToolsCatalogStatus;
  readonly tool_count: number;
  readonly live_sha256: string;
  readonly expected_sha256: string | null;
  readonly manifest_source: string | null;
}

const TOOLS_CATALOG_URL = new URL('../../tools-catalog.json', import.meta.url);
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

let cachedCatalog: readonly CanonicalToolCatalogEntry[] | null = null;

function normalizeAnnotations(ann?: ToolAnnotations): {
  readonly destructiveHint: boolean;
  readonly idempotentHint: boolean;
  readonly openWorldHint: boolean;
  readonly readOnlyHint: boolean;
} {
  return {
    destructiveHint: Boolean(ann?.destructiveHint),
    idempotentHint: Boolean(ann?.idempotentHint),
    openWorldHint: Boolean(ann?.openWorldHint),
    readOnlyHint: Boolean(ann?.readOnlyHint),
  };
}

export function parseToolsCatalogJson(raw: string): readonly CanonicalToolCatalogEntry[] {
  const parsed = JSON.parse(raw) as unknown;
  if (!Array.isArray(parsed)) {
    throw new Error('tools-catalog.json inválido: se esperaba un arreglo JSON.');
  }
  return parsed as CanonicalToolCatalogEntry[];
}

export function loadCanonicalToolsCatalog(): readonly CanonicalToolCatalogEntry[] {
  if (cachedCatalog) {
    return cachedCatalog;
  }
  const raw = fs.readFileSync(TOOLS_CATALOG_URL, 'utf8');
  cachedCatalog = parseToolsCatalogJson(raw);
  return cachedCatalog;
}

export function getCanonicalToolDescription(toolName: string): string {
  const entry = loadCanonicalToolsCatalog().find((item) => item.name === toolName);
  if (!entry) {
    throw new Error(`Herramienta '${toolName}' ausente en tools-catalog.json.`);
  }
  return entry.description;
}

function compareToolNameAsc(a: CanonicalToolCatalogEntry, b: CanonicalToolCatalogEntry): number {
  if (a.name < b.name) return -1;
  if (a.name > b.name) return 1;
  return 0;
}

export function computeCanonicalToolsCatalogSha256(
  entries: readonly CanonicalToolCatalogEntry[]
): string {
  const canonical = [...entries]
    .sort(compareToolNameAsc)
    .map((entry) => ({
      annotations: normalizeAnnotations(entry.annotations),
      description: entry.description,
      name: entry.name,
    }));
  const payload = JSON.stringify(canonical);
  return crypto.createHash('sha256').update(payload, 'utf8').digest('hex');
}

export function computeLiveRegisteredToolsCatalogSha256(
  entries?: readonly CanonicalToolCatalogEntry[]
): string {
  return computeCanonicalToolsCatalogSha256(entries ?? loadCanonicalToolsCatalog());
}

function readManifestPinCandidate(manifestPath: string): {
  readonly exists: boolean;
  readonly pin: string | null;
} {
  try {
    if (!fs.existsSync(manifestPath) || fs.lstatSync(manifestPath).isSymbolicLink()) {
      return { exists: false, pin: null };
    }
    const parsed = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as {
      mcp_tools_catalog_sha256?: unknown;
    };
    const rawPin = parsed.mcp_tools_catalog_sha256;
    return {
      exists: true,
      pin: typeof rawPin === 'string' && SHA256_HEX_RE.test(rawPin) ? rawPin : null,
    };
  } catch (err: unknown) {
    reportDebugCatchError('toolsCatalogDigest.readManifestPinCandidate', err);
    return { exists: false, pin: null };
  }
}

function resolveManifestCandidatePath(
  projectPath: string,
  homeDir?: string
): { readonly path: string; readonly isUpstreamRepo: boolean } | null {
  const localManifest = path.join(projectPath, 'manifest.json');
  const isUpstream =
    fs.existsSync(localManifest) &&
    (fs.existsSync(path.join(projectPath, 'scripts', 'generar-manifiesto.py')) ||
      fs.existsSync(path.join(projectPath, '.agents', 'scripts', 'sync_governance.py')));
  if (isUpstream) {
    return { path: localManifest, isUpstreamRepo: true };
  }
  const safeHome = resolveSafeHomeDir(homeDir);
  const cachedManifest = path.join(safeHome, '.qa-11x', 'cache', 'manifest.json');
  if (fs.existsSync(cachedManifest)) {
    return { path: cachedManifest, isUpstreamRepo: false };
  }
  return null;
}

export function verifyMcpToolsCatalogIntegrity(
  projectPath: string,
  homeDir?: string,
  liveEntries?: readonly CanonicalToolCatalogEntry[]
): McpToolsCatalogVerificationResult {
  const catalog = liveEntries ?? loadCanonicalToolsCatalog();
  const liveSha256 = computeCanonicalToolsCatalogSha256(catalog);
  const candidate = resolveManifestCandidatePath(projectPath, homeDir);
  if (!candidate) {
    return {
      status: 'NO_MANIFEST',
      tool_count: catalog.length,
      live_sha256: liveSha256,
      expected_sha256: null,
      manifest_source: null,
    };
  }
  const { exists, pin } = readManifestPinCandidate(candidate.path);
  if (!exists) {
    return {
      status: 'NO_MANIFEST',
      tool_count: catalog.length,
      live_sha256: liveSha256,
      expected_sha256: null,
      manifest_source: null,
    };
  }
  if (!pin) {
    return {
      status: 'MISSING_PIN',
      tool_count: catalog.length,
      live_sha256: liveSha256,
      expected_sha256: null,
      manifest_source: candidate.path,
    };
  }
  return {
    status: liveSha256 === pin ? 'VERIFIED' : 'MISMATCH',
    tool_count: catalog.length,
    live_sha256: liveSha256,
    expected_sha256: pin,
    manifest_source: candidate.path,
  };
}
