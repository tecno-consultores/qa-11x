// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  buildLiveCanonicalToolsCatalog,
  verifyMcpToolsCatalogIntegrity,
} from '../../services/toolsCatalogDigest.js';
import { resolveSafeChildPath } from '../../services/github-fetcher.js';
import {
  findFirstCalmArchitectureRelPath,
  isUpstreamBlueprintsRepo,
} from '../../services/projectContextDetector.js';
import { TIER_ENTERPRISE, type LoadedQa11xConfig } from '../../services/qa11xConfig.js';
import { reportDebugCatchError } from '../../utils/diagnosticFormatter.js';
import { hasAnalyzableRuntimeAppCode } from '../standardReadiness.js';
import { validateCalmArchitecture } from '../validateCalmArchitecture.js';
import {
  GRAPHIFY_OUT_DIR,
  GRAPH_JSON_FILE,
  type CertifyTierContext,
} from './shared.js';

const NON_RUNTIME_APP_STACKS = new Set<string>(['bash-scripts']);
const MANIFEST_JSON_FILE = 'manifest.json';

function isDocsOnlyControlPlaneRepo(
  projectPath: string,
  loadedConfig: LoadedQa11xConfig
): boolean {
  if (isUpstreamBlueprintsRepo(projectPath) || hasAnalyzableRuntimeAppCode(projectPath)) {
    return false;
  }
  const rawHasStacks =
    loadedConfig.exists &&
    loadedConfig.raw !== null &&
    Array.isArray(loadedConfig.raw.stacks);
  const declaredRuntimeStacks = loadedConfig.stacks.filter(
    (stack) => !NON_RUNTIME_APP_STACKS.has(stack)
  );
  if (rawHasStacks && declaredRuntimeStacks.length === 0) {
    return true;
  }
  const calmDeclined = loadedConfig.governanceDocs['architecture/calm.json'] === 'declined';
  return (
    calmDeclined &&
    !fs.existsSync(path.join(projectPath, GRAPHIFY_OUT_DIR, GRAPH_JSON_FILE))
  );
}

export function checkCalmForTier(projectPath: string, tierCtx: CertifyTierContext): string[] {
  const calmRel = findFirstCalmArchitectureRelPath(projectPath);
  if (calmRel) {
    const res = validateCalmArchitecture({ workspaceRoot: projectPath, architecturePath: calmRel });
    if (res.valid) {
      return [];
    }
    return res.violations.map((v) => `[CALM] ${v.code} (${v.subject}): ${v.message}`);
  }
  if (tierCtx.effectiveTier === TIER_ENTERPRISE) {
    if (isDocsOnlyControlPlaneRepo(projectPath, tierCtx.loadedConfig)) {
      return [];
    }
    return [
      'Falta archivo de arquitectura FINOS CALM (architecture/*.calm.json) requerido en tier enterprise.',
    ];
  }
  return [];
}

interface ManifestDigestEntry {
  readonly path: string;
  readonly sha256: string;
}

interface ManifestStackDigestSpec {
  readonly files?: ManifestDigestEntry[];
  readonly readme?: string;
  readonly readme_sha256?: string;
  readonly readme_es?: string;
  readonly readme_es_sha256?: string;
}

function collectManifestDigestEntries(manifest: {
  common_files?: ManifestDigestEntry[];
  agent_governance_files?: ManifestDigestEntry[];
  stacks?: Record<string, ManifestStackDigestSpec>;
}): ManifestDigestEntry[] {
  const rawEntries: ManifestDigestEntry[] = [
    ...(manifest.common_files ?? []),
    ...(manifest.agent_governance_files ?? []),
  ];
  for (const stack of Object.values(manifest.stacks ?? {})) {
    rawEntries.push(...(stack.files ?? []));
    if (stack.readme && stack.readme_sha256) {
      rawEntries.push({ path: stack.readme, sha256: stack.readme_sha256 });
    }
    if (stack.readme_es && stack.readme_es_sha256) {
      rawEntries.push({ path: stack.readme_es, sha256: stack.readme_es_sha256 });
    }
  }
  const seen = new Set<string>();
  return rawEntries.filter((entry) => {
    const key = `${entry.path}|${entry.sha256}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function verifyManifestEntrySafe(
  projectPath: string,
  entry: ManifestDigestEntry
): string | null {
  let full: string;
  try {
    full = resolveSafeChildPath(projectPath, entry.path);
    if (fs.lstatSync(full, { throwIfNoEntry: false })?.isSymbolicLink()) {
      return `Symlink no permitido en entrada del manifiesto: ${entry.path}`;
    }
  } catch (err: unknown) {
    return `Ruta insegura en manifiesto (${entry.path}): ${(err as Error).message}`;
  }
  if (!fs.existsSync(full)) {
    return `Archivo referenciado en manifest.json no existe en disco: ${entry.path}`;
  }
  const actualSha = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex');
  if (actualSha !== entry.sha256) {
    return `Desfase SHA-256 en manifest.json para '${entry.path}' (ejecute scripts/generar-manifiesto.py o .agents/scripts/sync_governance.py).`;
  }
  return null;
}

function checkMcpToolsCatalogPin(projectPath: string, isUpstreamRepo: boolean): string[] {
  const toolsCheck = verifyMcpToolsCatalogIntegrity(
    projectPath,
    undefined,
    buildLiveCanonicalToolsCatalog()
  );
  const blockers: string[] = [];
  if (toolsCheck.status === 'MISMATCH') {
    blockers.push(
      `[MCP-ANTI-RUG-PULL] Desfase mcp_tools_catalog_sha256 en ${toolsCheck.manifest_source ?? MANIFEST_JSON_FILE} (esperado=${toolsCheck.expected_sha256}, vivo=${toolsCheck.live_sha256}). Ejecute .agents/scripts/sync_governance.py.`
    );
  }
  if (toolsCheck.schema_status === 'MISMATCH') {
    blockers.push(
      `[MCP-ANTI-RUG-PULL] Desfase mcp_tools_schema_sha256 en ${String(toolsCheck.manifest_source)} (esperado=${toolsCheck.expected_schema_sha256}, vivo=${toolsCheck.live_schema_sha256}). Ejecute .agents/scripts/sync_governance.py.`
    );
  }
  if (
    isUpstreamRepo &&
    toolsCheck.status === 'MISSING_PIN' &&
    fs.existsSync(path.join(projectPath, 'mcp-server', 'tools-catalog.json'))
  ) {
    blockers.push(
      '[MCP-ANTI-RUG-PULL] Falta mcp_tools_catalog_sha256 en manifest.json. Ejecute .agents/scripts/sync_governance.py.'
    );
  }
  if (
    isUpstreamRepo &&
    toolsCheck.schema_status === 'MISSING_PIN' &&
    fs.existsSync(path.join(projectPath, 'mcp-server', 'tools-schemas.json'))
  ) {
    blockers.push(
      '[MCP-ANTI-RUG-PULL] Falta mcp_tools_schema_sha256 en manifest.json. Ejecute .agents/scripts/sync_governance.py.'
    );
  }
  return blockers;
}

export function checkManifestCryptographicParity(projectPath: string): string[] {
  const manifestPath = path.join(projectPath, MANIFEST_JSON_FILE);
  const genScript = path.join(projectPath, 'scripts', 'generar-manifiesto.py');
  const syncGovScript = path.join(projectPath, '.agents', 'scripts', 'sync_governance.py');
  const isUpstreamRepo =
    fs.existsSync(manifestPath) && (fs.existsSync(genScript) || fs.existsSync(syncGovScript));
  if (!isUpstreamRepo) {
    return checkMcpToolsCatalogPin(projectPath, false);
  }

  const blockers: string[] = [];
  try {
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as {
      common_files?: ManifestDigestEntry[];
      agent_governance_files?: ManifestDigestEntry[];
      stacks?: Record<string, ManifestStackDigestSpec>;
    };
    for (const entry of collectManifestDigestEntries(manifest)) {
      const issue = verifyManifestEntrySafe(projectPath, entry);
      if (issue) blockers.push(issue);
    }
    blockers.push(...checkMcpToolsCatalogPin(projectPath, true));
  } catch (err: unknown) {
    reportDebugCatchError('certifyGate.checkManifestCryptographicParity', err);
    blockers.push('No se pudo validar la integridad criptográfica de manifest.json.');
  }
  return blockers;
}
