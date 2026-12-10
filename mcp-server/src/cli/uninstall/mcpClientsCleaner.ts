// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertNoSymlinkSegments, assertNotSymlinkPath } from '../../security/pathRealResolver.js';
import {
  CODEX_MCP_REL_PATH,
  CONTINUE_MCP_REL_PATH,
  HERMES_FALLBACK_MCP_REL_PATH,
  OPENCODE_CANONICAL_MCP_REL_PATH,
  OPENCODE_FALLBACK_MCP_REL_PATH,
  detectInstalledMcpClients,
  getDoctorIdeMcpTargets,
  resolveGooseMcpRelPath,
  resolveZedMcpRelPath,
} from '../../utils/ideConfigPaths.js';
import { type ResolvedCliLang, parseJsonOrJsonc } from '../cliArgHelpers.js';
import { SUPPORTED_MCP_CLIENTS } from '../mcp-config.js';
import type { UninstallItemOutcome } from './types.js';

const UTF8 = 'utf-8';
const QA_SERVER_KEY = 'qa-11x';
const UNINSTALL_BACKUP_SUFFIX = '.11x-uninstall-backup';
const SECURE_FILE_MODE = 0o600;
const CODEX_SECTION_HEADER = '[mcp_servers.qa-11x]';
const TOML_SECTION_HEADER_RE = /^\s*\[{1,2}[^[\]]+\]{1,2}/;
const GOOSE_QA_ENTRY_RE = /^\s{2}qa-11x\s*:/;

function isGooseExtensionsHeader(line: string): boolean {
  if (/^\s/.test(line)) {
    return false;
  }
  const hashIdx = line.indexOf('#');
  const withoutComment = (hashIdx === -1 ? line : line.slice(0, hashIdx)).trim();
  if (!withoutComment.startsWith('extensions')) {
    return false;
  }
  const rest = withoutComment.slice('extensions'.length).trimStart();
  return rest === ':' || rest.startsWith(':') && rest.slice(1).trim() === '';
}
const CAT_MCP = 'mcp-client-config' as const;

export interface McpCleanupContext {
  readonly homeDir: string;
  readonly platform: NodeJS.Platform;
  readonly dryRun: boolean;
  readonly noBackup: boolean;
  readonly lang: ResolvedCliLang;
}

export interface McpCleanupAggregate {
  readonly items: UninstallItemOutcome[];
  readonly warnings: string[];
  readonly manualCommands: string[];
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function createBackupAndWriteAtomic(
  targetPath: string,
  content: string,
  noBackup: boolean
): string | undefined {
  let backupPath: string | undefined;
  if (!noBackup) {
    backupPath = `${targetPath}${UNINSTALL_BACKUP_SUFFIX}`;
    assertNotSymlinkPath(backupPath);
    fs.copyFileSync(targetPath, backupPath);
    fs.chmodSync(backupPath, SECURE_FILE_MODE);
  }
  const tmpPath = `${targetPath}.tmp.${crypto.randomBytes(8).toString('hex')}`;
  assertNotSymlinkPath(tmpPath);
  try {
    fs.writeFileSync(tmpPath, content, { encoding: UTF8, mode: SECURE_FILE_MODE, flag: 'wx' });
    fs.chmodSync(tmpPath, SECURE_FILE_MODE);
    fs.renameSync(tmpPath, targetPath);
  } catch (err: unknown) {
    fs.rmSync(tmpPath, { force: true });
    throw err;
  }
  return backupPath;
}

function backupAndDeleteFile(
  targetPath: string,
  noBackup: boolean
): string | undefined {
  let backupPath: string | undefined;
  if (!noBackup) {
    backupPath = `${targetPath}${UNINSTALL_BACKUP_SUFFIX}`;
    assertNotSymlinkPath(backupPath);
    fs.copyFileSync(targetPath, backupPath);
    fs.chmodSync(backupPath, SECURE_FILE_MODE);
  }
  fs.rmSync(targetPath, { force: true });
  return backupPath;
}

function omitQaKey(record: Record<string, unknown>): {
  readonly cleaned: Record<string, unknown>;
  readonly removed: boolean;
} {
  if (!Object.hasOwn(record, QA_SERVER_KEY)) {
    return { cleaned: record, removed: false };
  }
  const cleaned: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(record)) {
    if (k !== QA_SERVER_KEY) {
      cleaned[k] = v;
    }
  }
  return { cleaned, removed: true };
}

function removeKeyFromJsonSection(
  doc: Record<string, unknown>,
  sectionKey: string
): { readonly updatedDoc: Record<string, unknown>; readonly removed: boolean } {
  const section = doc[sectionKey];
  if (!isPlainObject(section)) {
    return { updatedDoc: doc, removed: false };
  }
  const direct = omitQaKey(section);
  let nextSection = direct.cleaned;
  let removed = direct.removed;
  if (sectionKey === 'mcp' && isPlainObject(nextSection.servers)) {
    const legacy = omitQaKey(nextSection.servers);
    if (legacy.removed) {
      removed = true;
      nextSection = { ...nextSection };
      if (Object.keys(legacy.cleaned).length > 0) {
        nextSection.servers = legacy.cleaned;
      } else {
        delete nextSection.servers;
      }
    }
  }
  if (!removed) {
    return { updatedDoc: doc, removed: false };
  }
  return {
    updatedDoc: { ...doc, [sectionKey]: nextSection },
    removed: true,
  };
}

function cleanSingleJsonFile(
  relPath: string,
  sectionKey: string,
  ctx: McpCleanupContext,
  agg: McpCleanupAggregate
): void {
  const targetPath = path.join(ctx.homeDir, relPath);
  assertNoSymlinkSegments(ctx.homeDir, relPath);
  assertNotSymlinkPath(targetPath);
  if (!fs.existsSync(targetPath)) {
    agg.items.push({ category: CAT_MCP, target: targetPath, status: 'not_found' });
    return;
  }
  const raw = fs.readFileSync(targetPath, UTF8).replace(/^\uFEFF/, '');
  let parsed: unknown;
  try {
    parsed = parseJsonOrJsonc(raw);
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    const msg =
      ctx.lang === 'en'
        ? `Skipped malformed JSON config (${targetPath}): ${detail}`
        : `Configuración JSON malformada omitida (${targetPath}): ${detail}`;
    agg.warnings.push(msg);
    agg.items.push({ category: CAT_MCP, target: targetPath, status: 'skipped_malformed_json', detail });
    return;
  }
  if (!isPlainObject(parsed)) {
    agg.items.push({ category: CAT_MCP, target: targetPath, status: 'unchanged' });
    return;
  }
  const { updatedDoc, removed } = removeKeyFromJsonSection(parsed, sectionKey);
  if (!removed) {
    agg.items.push({ category: CAT_MCP, target: targetPath, status: 'unchanged' });
    return;
  }
  const nextContent = `${JSON.stringify(updatedDoc, null, 2)}\n`;
  if (ctx.dryRun) {
    agg.items.push({
      category: CAT_MCP,
      target: targetPath,
      status: 'cleaned',
      ...(ctx.noBackup ? {} : { backupPath: `${targetPath}${UNINSTALL_BACKUP_SUFFIX}` }),
    });
    return;
  }
  const backupPath = createBackupAndWriteAtomic(targetPath, nextContent, ctx.noBackup);
  agg.items.push({
    category: CAT_MCP,
    target: targetPath,
    status: 'cleaned',
    ...(backupPath ? { backupPath } : {}),
  });
}

function stripCodexTomlSection(existing: string): { readonly content: string; readonly removed: boolean } {
  const lines = existing.replaceAll('\r\n', '\n').split('\n');
  const startIdx = lines.findIndex((line) => {
    const trimmed = line.trim();
    return trimmed === CODEX_SECTION_HEADER || trimmed.startsWith(`${CODEX_SECTION_HEADER} `);
  });
  if (startIdx === -1) {
    return { content: existing, removed: false };
  }
  const relEndIdx = lines
    .slice(startIdx + 1)
    .findIndex((line) => TOML_SECTION_HEADER_RE.test(line));
  const endIdx = relEndIdx === -1 ? lines.length : startIdx + 1 + relEndIdx;
  const before = lines.slice(0, startIdx);
  const after = lines.slice(endIdx);
  while (before.length > 0 && before[before.length - 1]?.trim() === '' && after.length === 0) {
    before.pop();
  }
  const merged = [...before, ...after].join('\n').trimEnd();
  return { content: merged.length > 0 ? `${merged}\n` : '', removed: true };
}

function cleanCodexToml(ctx: McpCleanupContext, agg: McpCleanupAggregate): void {
  const targetPath = path.join(ctx.homeDir, CODEX_MCP_REL_PATH);
  assertNoSymlinkSegments(ctx.homeDir, CODEX_MCP_REL_PATH);
  assertNotSymlinkPath(targetPath);
  if (!fs.existsSync(targetPath)) {
    agg.items.push({ category: CAT_MCP, target: targetPath, status: 'not_found' });
    return;
  }
  const existing = fs.readFileSync(targetPath, UTF8);
  const res = stripCodexTomlSection(existing);
  if (!res.removed) {
    agg.items.push({ category: CAT_MCP, target: targetPath, status: 'unchanged' });
    return;
  }
  if (ctx.dryRun) {
    agg.items.push({
      category: CAT_MCP,
      target: targetPath,
      status: 'cleaned',
      ...(ctx.noBackup ? {} : { backupPath: `${targetPath}${UNINSTALL_BACKUP_SUFFIX}` }),
    });
    return;
  }
  const backupPath = createBackupAndWriteAtomic(targetPath, res.content, ctx.noBackup);
  agg.items.push({
    category: CAT_MCP,
    target: targetPath,
    status: 'cleaned',
    ...(backupPath ? { backupPath } : {}),
  });
}

function findGooseExtensionsBlockEnd(lines: readonly string[], extIdx: number): number {
  for (let i = extIdx + 1; i < lines.length; i += 1) {
    const ln = lines[i] ?? '';
    const trimmed = ln.trim();
    if (trimmed !== '' && !/^\s/.test(ln) && !trimmed.startsWith('#')) {
      return i;
    }
  }
  return lines.length;
}

function stripGooseYamlEntry(existing: string): { readonly content: string; readonly removed: boolean } {
  const lines = existing.replaceAll('\r\n', '\n').split('\n');
  const extIdx = lines.findIndex(isGooseExtensionsHeader);
  if (extIdx === -1) {
    return { content: existing, removed: false };
  }
  const extEndIdx = findGooseExtensionsBlockEnd(lines, extIdx);
  const qaIdx = lines.slice(extIdx + 1, extEndIdx).findIndex((line) => GOOSE_QA_ENTRY_RE.test(line));
  if (qaIdx === -1) {
    return { content: existing, removed: false };
  }
  const absQaIdx = extIdx + 1 + qaIdx;
  let endIdx = absQaIdx + 1;
  while (
    endIdx < extEndIdx &&
    (/^\s{4,}/.test(lines[endIdx] ?? '') || (lines[endIdx] ?? '').trim() === '')
  ) {
    endIdx += 1;
  }
  const merged = [...lines.slice(0, absQaIdx), ...lines.slice(endIdx)].join('\n').trimEnd();
  return { content: merged.length > 0 ? `${merged}\n` : '', removed: true };
}

function cleanGooseYaml(ctx: McpCleanupContext, agg: McpCleanupAggregate): void {
  const relPath = resolveGooseMcpRelPath(ctx.platform);
  const targetPath = path.join(ctx.homeDir, relPath);
  assertNoSymlinkSegments(ctx.homeDir, relPath);
  assertNotSymlinkPath(targetPath);
  if (!fs.existsSync(targetPath)) {
    agg.items.push({ category: CAT_MCP, target: targetPath, status: 'not_found' });
    return;
  }
  const res = stripGooseYamlEntry(fs.readFileSync(targetPath, UTF8));
  if (!res.removed) {
    agg.items.push({ category: CAT_MCP, target: targetPath, status: 'unchanged' });
    return;
  }
  if (ctx.dryRun) {
    agg.items.push({
      category: CAT_MCP,
      target: targetPath,
      status: 'cleaned',
      ...(ctx.noBackup ? {} : { backupPath: `${targetPath}${UNINSTALL_BACKUP_SUFFIX}` }),
    });
    return;
  }
  const backupPath = createBackupAndWriteAtomic(targetPath, res.content, ctx.noBackup);
  agg.items.push({
    category: CAT_MCP,
    target: targetPath,
    status: 'cleaned',
    ...(backupPath ? { backupPath } : {}),
  });
}

function cleanContinueYaml(ctx: McpCleanupContext, agg: McpCleanupAggregate): void {
  const targetPath = path.join(ctx.homeDir, CONTINUE_MCP_REL_PATH);
  assertNoSymlinkSegments(ctx.homeDir, CONTINUE_MCP_REL_PATH);
  assertNotSymlinkPath(targetPath);
  if (!fs.existsSync(targetPath)) {
    agg.items.push({ category: CAT_MCP, target: targetPath, status: 'not_found' });
    return;
  }
  if (ctx.dryRun) {
    agg.items.push({
      category: CAT_MCP,
      target: targetPath,
      status: 'deleted',
      ...(ctx.noBackup ? {} : { backupPath: `${targetPath}${UNINSTALL_BACKUP_SUFFIX}` }),
    });
    return;
  }
  const backupPath = backupAndDeleteFile(targetPath, ctx.noBackup);
  agg.items.push({
    category: CAT_MCP,
    target: targetPath,
    status: 'deleted',
    ...(backupPath ? { backupPath } : {}),
  });
}

function checkHermesYamlNotice(ctx: McpCleanupContext, agg: McpCleanupAggregate): void {
  const yamlPath = path.join(ctx.homeDir, HERMES_FALLBACK_MCP_REL_PATH);
  assertNoSymlinkSegments(ctx.homeDir, HERMES_FALLBACK_MCP_REL_PATH);
  if (!fs.existsSync(yamlPath)) {
    return;
  }
  const text = fs.readFileSync(yamlPath, UTF8);
  if (!text.includes(QA_SERVER_KEY)) {
    return;
  }
  const msg =
    ctx.lang === 'en'
      ? `Review '${yamlPath}' manually to remove 'mcp_servers.qa-11x'.`
      : `Revisa '${yamlPath}' manualmente para remover 'mcp_servers.qa-11x'.`;
  agg.manualCommands.push(msg);
}

const MANUAL_CLIENT_INSTRUCTIONS: Readonly<Record<string, readonly string[]>> = {
  'claude-code': ['claude mcp remove qa-11x'],
  'gemini-cli': ['gemini mcp remove qa-11x', 'gemini extensions uninstall qa-11x'],
  vscode: ['code --remove-mcp qa-11x'],
};

function cleanSingleClient(
  client: string,
  relPathsByClient: ReadonlyMap<string, readonly string[]>,
  ctx: McpCleanupContext,
  agg: McpCleanupAggregate
): void {
  if (Object.hasOwn(MANUAL_CLIENT_INSTRUCTIONS, client)) {
    const cmds = MANUAL_CLIENT_INSTRUCTIONS[client]!;
    for (const cmd of cmds) {
      agg.manualCommands.push(cmd);
    }
    agg.items.push({
      category: CAT_MCP,
      target: client,
      status: 'manual_required',
      detail: cmds.join(' / '),
    });
    return;
  }
  if (client === 'codex') {
    cleanCodexToml(ctx, agg);
    return;
  }
  if (client === 'continue') {
    cleanContinueYaml(ctx, agg);
    return;
  }
  if (client === 'goose') {
    cleanGooseYaml(ctx, agg);
    return;
  }
  if (client === 'opencode') {
    for (const rel of [OPENCODE_CANONICAL_MCP_REL_PATH, OPENCODE_FALLBACK_MCP_REL_PATH]) {
      cleanSingleJsonFile(rel, 'mcp', ctx, agg);
    }
    return;
  }
  if (client === 'zed') {
    cleanSingleJsonFile(resolveZedMcpRelPath(ctx.platform), 'context_servers', ctx, agg);
    return;
  }
  if (client === 'hermes') {
    checkHermesYamlNotice(ctx, agg);
  }
  const rels = relPathsByClient.get(client) ?? [];
  for (const rel of rels.filter((r) => !r.endsWith('.yaml'))) {
    cleanSingleJsonFile(rel, 'mcpServers', ctx, agg);
  }
}

function buildRelPathsMap(platform: NodeJS.Platform): Map<string, readonly string[]> {
  const map = new Map<string, readonly string[]>();
  for (const spec of getDoctorIdeMcpTargets(platform)) {
    const id = spec.client === 'claude' ? 'claude-code' : spec.client;
    map.set(id, spec.relPaths);
  }
  return map;
}

function resolveClientsToClean(clientsArg: string, homeDir: string, platform: NodeJS.Platform): string[] {
  if (clientsArg === 'all') {
    return SUPPORTED_MCP_CLIENTS.filter((c) => c !== 'auto' && c !== 'all');
  }
  if (clientsArg === 'auto') {
    return detectInstalledMcpClients(homeDir, platform);
  }
  return clientsArg.split(',').map((s) => s.trim()).filter((s) => s.length > 0);
}

/** Surgically removes `qa-11x` entries from global IDE/CLI MCP configurations. */
export function cleanGlobalMcpClients(
  clientsArg: string,
  ctx: McpCleanupContext
): McpCleanupAggregate {
  const agg: McpCleanupAggregate = { items: [], warnings: [], manualCommands: [] };
  const relPathsByClient = buildRelPathsMap(ctx.platform);
  const clients = resolveClientsToClean(clientsArg, ctx.homeDir, ctx.platform);
  for (const client of clients) {
    cleanSingleClient(client, relPathsByClient, ctx, agg);
  }
  return agg;
}
