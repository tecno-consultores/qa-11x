// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import { parseJsonOrJsonc } from './jsoncParser.js';
import { resolveSafeChildPath, resolveSafeHomeDir } from '../security/pathGuards.js';
import type {
  CompanionMcpAdvisory,
  CompanionMcpCapabilitySummary,
  CompanionMcpDiscoverySummary,
} from '../types.js';
import { reportDebugCatchError } from './diagnosticFormatter.js';
import { getDoctorIdeMcpTargets, type IdeMcpTargetSpec } from './ideConfigPaths.js';

interface CapabilityRuleSpec {
  readonly category: CompanionMcpCapabilitySummary['category'];
  readonly serverMatchers: ReadonlyArray<{ readonly id: string; readonly tokens: readonly string[] }>;
  readonly delegationDirective: string;
}

interface ActiveMcpServerEntry {
  readonly key: string;
  readonly searchText: string;
  readonly commandTokens: readonly string[];
  readonly engramProfileEnv?: string;
}

interface LoadedIdeConfig {
  readonly path: string;
  readonly entries: readonly ActiveMcpServerEntry[];
}

const MAX_CONFIG_BYTES = 2 * 1024 * 1024;
const UTF8_ENCODING = 'utf-8';
const CATEGORY_PERSISTENT_MEMORY = 'persistent_memory' as const;
const ENGRAM_SERVER_ID = 'engram' as const;
const ENGRAM_TOKENS: readonly string[] = [
  'engram-mcp',
  'gentleman-programming/engram',
  ENGRAM_SERVER_ID,
];
const ENGRAM_RECOMMENDED_COMMAND =
  'engram mcp --tools=core,mem_session_summary,mem_session_start';
const BROAD_ENGRAM_PROFILES = new Set(['all', 'agent', 'admin']);
const MAX_LEAN_ENGRAM_CORE_EXTRAS = 2;
const MAX_LEAN_ENGRAM_EXPLICIT_TOOLS = 8;
const CMD_ARG_KEYS = new Set(['command', 'cmd', 'args']);
const YAML_CONTAINER_KEYS = new Set([
  'mcp',
  'mcpservers',
  'mcp_servers',
  'servers',
  'context_servers',
  'extensions',
]);
const TOML_SECTION_HEADER_RE = /^\[([A-Za-z0-9_.-]+)\]$/;
const QUOTED_TOKEN_RE = /"([^"]*)"|'([^']*)'/g;

const CAPABILITY_RULES: readonly CapabilityRuleSpec[] = [
  {
    category: 'browser_live',
    serverMatchers: [
      { id: 'playwright', tokens: ['@playwright/mcp', 'playwright-mcp', 'playwright'] },
      { id: 'chrome-devtools', tokens: ['chrome-devtools-mcp', 'chrome-devtools'] },
    ],
    delegationDirective:
      'Browser MCP detectado: delega inspección DOM viva, consola, red y capturas al Browser MCP; conserva qa-11x para contratos E2E Screenplay/axe-core en Docker.',
  },
  {
    category: 'sast_taint',
    serverMatchers: [
      { id: 'semgrep', tokens: ['semgrep-mcp', 'semgrep/mcp', 'semgrep'] },
      { id: 'sonarqube', tokens: ['sonarqube-mcp', 'sonarqube', 'sonarcloud'] },
      { id: 'snyk', tokens: ['snyk-mcp', 'snyk'] },
    ],
    delegationDirective:
      'SAST MCP detectado: delega taint analysis inter-archivo al SAST MCP y conserva audit_security_stig_owasp para las 47 invariantes 11X STIG/ASVS 5.0/RLS/Docker.',
  },
  {
    category: 'sca_container',
    serverMatchers: [{ id: 'trivy', tokens: ['trivy-mcp', 'aquasec/trivy', 'trivy'] }],
    delegationDirective:
      'Trivy MCP detectado: delega escaneo SCA/IaC/CVE a Trivy MCP o exporta SARIF en .agents/.cache/sarif/trivy.sarif para bloqueo en certify_11x_gate.',
  },
  {
    category: 'lsp_symbolic',
    serverMatchers: [{ id: 'serena', tokens: ['serena-mcp', 'oraios/serena', 'serena'] }],
    delegationDirective:
      'Serena MCP detectado: delega edición simbólica LSP exacta a Serena MCP y conserva inspect_ast_blast_radius para triage multi-salto y topología.',
  },
  {
    category: 'mobile_live',
    serverMatchers: [{ id: 'appium', tokens: ['appium-mcp', 'appium'] }],
    delegationDirective:
      'Appium MCP detectado: delega exploración viva de sesiones móviles a Appium MCP y conserva el blueprint mobile-appium en Docker para CI.',
  },
  {
    category: CATEGORY_PERSISTENT_MEMORY,
    serverMatchers: [{ id: ENGRAM_SERVER_ID, tokens: ENGRAM_TOKENS }],
    delegationDirective:
      'Engram MCP detectado: delega memoria persistente cross-repo a Engram y conserva session_flight_recorder para el estado vivo del repo (.agents/ACTIVE_TASK.md).',
  },
];

function stripHashComments(raw: string): string {
  return raw
    .split(/\r?\n/)
    .map((line) => {
      const hashIdx = line.indexOf('#');
      return hashIdx === -1 ? line : line.slice(0, hashIdx);
    })
    .join('\n');
}

function stripOuterQuotes(raw: string): string {
  const trimmed = raw.trim();
  const isDouble = trimmed.startsWith('"') && trimmed.endsWith('"');
  const isSingle = trimmed.startsWith("'") && trimmed.endsWith("'");
  return (isDouble || isSingle) && trimmed.length >= 2 ? trimmed.slice(1, -1).trim() : trimmed;
}

function parseDelimitedPair(trimmed: string, sep: '=' | ':'): readonly [string, string] | null {
  const idx = trimmed.indexOf(sep);
  if (idx <= 0) {
    return null;
  }
  const key = stripOuterQuotes(trimmed.slice(0, idx));
  const value = trimmed.slice(idx + 1).trim();
  return key.length > 0 ? [key, value] : null;
}

function isDisabledPair(key: string, value: string): boolean {
  const lowerKey = key.toLowerCase();
  const lowerVal = value.toLowerCase();
  return (lowerKey === 'disabled' && lowerVal === 'true') || (lowerKey === 'enabled' && lowerVal === 'false');
}

function extractQuotedTokens(raw: string): string[] {
  const tokens: string[] = [];
  for (const match of raw.matchAll(QUOTED_TOKEN_RE)) {
    const token = (match[1] ?? match[2] ?? '').trim();
    if (token) {
      tokens.push(token);
    }
  }
  return tokens;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isDisabledServerEntry(entry: unknown): boolean {
  if (!isPlainRecord(entry)) {
    return false;
  }
  return entry.disabled === true || entry.enabled === false;
}

function extractStringTokens(value: unknown): string[] {
  if (typeof value === 'string') {
    return value.trim().split(/\s+/).filter(Boolean);
  }
  if (Array.isArray(value)) {
    return value
      .filter((item): item is string => typeof item === 'string')
      .map((item) => item.trim())
      .filter(Boolean);
  }
  return [];
}

function extractEngramProfileEnv(envValue: unknown): string | undefined {
  if (!isPlainRecord(envValue)) {
    return undefined;
  }
  const raw = envValue.ENGRAM_PROFILE;
  return typeof raw === 'string' && raw.trim().length > 0 ? raw.trim() : undefined;
}

function buildJsonServerEntry(key: string, entry: unknown): ActiveMcpServerEntry | null {
  if (key === 'servers' || isDisabledServerEntry(entry)) {
    return null;
  }
  if (!isPlainRecord(entry)) {
    return { key, searchText: key.toLowerCase(), commandTokens: [] };
  }
  const commandTokens = [
    ...extractStringTokens(entry.command),
    ...extractStringTokens(entry.cmd),
    ...extractStringTokens(entry.args),
  ];
  const urlPart = typeof entry.url === 'string' ? entry.url : '';
  const engramProfileEnv = extractEngramProfileEnv(entry.env);
  return {
    key,
    searchText: `${key} ${commandTokens.join(' ')} ${urlPart}`.toLowerCase(),
    commandTokens,
    ...(engramProfileEnv ? { engramProfileEnv } : {}),
  };
}

function appendJsonMapEntries(
  serverMap: Record<string, unknown>,
  entries: ActiveMcpServerEntry[]
): void {
  for (const [key, value] of Object.entries(serverMap)) {
    const built = buildJsonServerEntry(key, value);
    if (built) {
      entries.push(built);
    }
  }
}

function collectJsonActiveServerEntries(raw: string): ActiveMcpServerEntry[] | null {
  try {
    const parsed = parseJsonOrJsonc(raw);
    if (!isPlainRecord(parsed)) {
      return [];
    }
    const mcpObj = isPlainRecord(parsed.mcp) ? parsed.mcp : undefined;
    const legacyMcpServers = mcpObj && isPlainRecord(mcpObj.servers) ? mcpObj.servers : undefined;
    const maps = [
      parsed.mcpServers,
      parsed.servers,
      parsed.context_servers,
      mcpObj,
      legacyMcpServers,
    ].filter(isPlainRecord);
    const entries: ActiveMcpServerEntry[] = [];
    for (const serverMap of maps) {
      appendJsonMapEntries(serverMap, entries);
    }
    return entries;
  } catch {
    return null;
  }
}

interface TomlSectionAccumulator {
  readonly leafKey: string;
  readonly bodyLines: string[];
  readonly envLines: string[];
}

function parseTomlHeader(
  trimmed: string
): { readonly serverId: string; readonly leafKey: string; readonly isEnv: boolean } | null {
  const match = TOML_SECTION_HEADER_RE.exec(trimmed);
  if (!match?.[1]) {
    return null;
  }
  const parts = match[1].split('.');
  if (parts.length < 2) {
    return null;
  }
  const isEnv = parts[parts.length - 1]?.toLowerCase() === 'env' && parts.length >= 3;
  const serverParts = isEnv ? parts.slice(0, -1) : parts;
  return {
    serverId: serverParts.join('.'),
    leafKey: serverParts[serverParts.length - 1] ?? serverParts.join('.'),
    isEnv,
  };
}

function extractTomlSectionBody(bodyLines: readonly string[]): {
  readonly disabled: boolean;
  readonly commandTokens: string[];
} {
  let disabled = false;
  let inArray = false;
  const commandTokens: string[] = [];
  for (const line of bodyLines) {
    const trimmed = line.trim();
    if (inArray) {
      commandTokens.push(...extractQuotedTokens(trimmed));
      if (trimmed.includes(']')) {
        inArray = false;
      }
      continue;
    }
    const pair = parseDelimitedPair(trimmed, '=');
    if (!pair) {
      continue;
    }
    const [key, value] = pair;
    if (isDisabledPair(key, value)) {
      disabled = true;
    } else if (CMD_ARG_KEYS.has(key.toLowerCase())) {
      commandTokens.push(...extractQuotedTokens(value));
      inArray = value.startsWith('[') && !value.includes(']');
    }
  }
  return { disabled, commandTokens };
}

function extractTomlEngramProfileEnv(envLines: readonly string[]): string | undefined {
  for (const line of envLines) {
    const pair = parseDelimitedPair(line.trim(), '=');
    if (pair && pair[0].toUpperCase() === 'ENGRAM_PROFILE') {
      const value = stripOuterQuotes(pair[1]);
      return value.length > 0 ? value : undefined;
    }
  }
  return undefined;
}

function parseTomlActiveServerEntries(raw: string): ActiveMcpServerEntry[] {
  const sections = new Map<string, TomlSectionAccumulator>();
  let current: { readonly section: TomlSectionAccumulator; readonly isEnv: boolean } | null = null;
  for (const line of stripHashComments(raw).split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) {
      continue;
    }
    const header = parseTomlHeader(trimmed);
    if (header) {
      const existing = sections.get(header.serverId) ?? {
        leafKey: header.leafKey,
        bodyLines: [],
        envLines: [],
      };
      sections.set(header.serverId, existing);
      current = { section: existing, isEnv: header.isEnv };
      continue;
    }
    if (current) {
      (current.isEnv ? current.section.envLines : current.section.bodyLines).push(line);
    }
  }
  const entries: ActiveMcpServerEntry[] = [];
  for (const sec of sections.values()) {
    const { disabled, commandTokens } = extractTomlSectionBody(sec.bodyLines);
    if (disabled) {
      continue;
    }
    const engramProfileEnv = extractTomlEngramProfileEnv(sec.envLines);
    entries.push({
      key: sec.leafKey,
      searchText: `${sec.leafKey} ${commandTokens.join(' ')}`.toLowerCase(),
      commandTokens,
      ...(engramProfileEnv ? { engramProfileEnv } : {}),
    });
  }
  return entries;
}

interface YamlServerAccumulator {
  readonly key: string;
  readonly serverIndent: number;
  disabled: boolean;
  readonly tokens: string[];
  inArgs: boolean;
  argsIndent: number;
  inEnv: boolean;
  envIndent: number;
  engramProfileEnv?: string;
}

function parseYamlInlineTokens(rawValue: string): string[] {
  const trimmed = rawValue.trim();
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    return trimmed
      .slice(1, -1)
      .split(',')
      .map(stripOuterQuotes)
      .filter(Boolean);
  }
  return stripOuterQuotes(trimmed).split(/\s+/).filter(Boolean);
}

function applyYamlEnvLine(server: YamlServerAccumulator, trimmed: string): void {
  const pair = parseDelimitedPair(trimmed, ':');
  if (pair && pair[0] === 'ENGRAM_PROFILE') {
    const val = stripOuterQuotes(pair[1]);
    if (val) {
      server.engramProfileEnv = val;
    }
  }
}

function applyYamlCommandProperty(
  server: YamlServerAccumulator,
  indent: number,
  rhs: string
): void {
  if (!rhs) {
    server.inArgs = true;
    server.argsIndent = indent;
    return;
  }
  server.inArgs = false;
  server.tokens.push(...parseYamlInlineTokens(rhs));
}

function applyYamlServerProperty(
  server: YamlServerAccumulator,
  indent: number,
  trimmed: string
): void {
  if (server.inEnv && indent > server.envIndent) {
    applyYamlEnvLine(server, trimmed);
    return;
  }
  server.inEnv = false;
  if (server.inArgs && indent > server.argsIndent && trimmed.startsWith('- ')) {
    const item = stripOuterQuotes(trimmed.slice(2));
    if (item) {
      server.tokens.push(item);
    }
    return;
  }
  const pair = parseDelimitedPair(trimmed, ':');
  if (!pair) {
    server.inArgs = false;
    return;
  }
  const [key, rhs] = pair;
  const lowerKey = key.toLowerCase();
  if (lowerKey === 'env' && !rhs) {
    server.inEnv = true;
    server.envIndent = indent;
    server.inArgs = false;
  } else if (isDisabledPair(key, rhs)) {
    server.disabled = true;
    server.inArgs = false;
  } else if (CMD_ARG_KEYS.has(lowerKey)) {
    applyYamlCommandProperty(server, indent, rhs);
  } else {
    server.inArgs = false;
  }
}

function countLeadingSpaces(line: string): number {
  let count = 0;
  while (count < line.length && line[count] === ' ') {
    count += 1;
  }
  return count;
}

interface YamlParseState {
  containerIndent: number | null;
  serverIndent: number | null;
  currentServer: YamlServerAccumulator | null;
  readonly servers: YamlServerAccumulator[];
}

function advanceYamlParseState(state: YamlParseState, indent: number, trimmed: string): void {
  if (state.containerIndent !== null && indent <= state.containerIndent) {
    state.containerIndent = null;
    state.serverIndent = null;
    state.currentServer = null;
  }
  const pair = parseDelimitedPair(trimmed, ':');
  if (state.containerIndent === null) {
    if (pair && YAML_CONTAINER_KEYS.has(pair[0].toLowerCase())) {
      state.containerIndent = indent;
    }
    return;
  }
  if (state.currentServer && indent > state.currentServer.serverIndent) {
    applyYamlServerProperty(state.currentServer, indent, trimmed);
    return;
  }
  if (pair && (state.serverIndent === null || indent === state.serverIndent)) {
    state.serverIndent = indent;
    const nextServer: YamlServerAccumulator = {
      key: pair[0],
      serverIndent: indent,
      disabled: false,
      tokens: [],
      inArgs: false,
      argsIndent: indent,
      inEnv: false,
      envIndent: indent,
    };
    state.servers.push(nextServer);
    state.currentServer = nextServer;
  }
}

function parseYamlActiveServerEntries(raw: string): ActiveMcpServerEntry[] {
  const state: YamlParseState = {
    containerIndent: null,
    serverIndent: null,
    currentServer: null,
    servers: [],
  };
  for (const line of stripHashComments(raw).split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) {
      continue;
    }
    advanceYamlParseState(state, countLeadingSpaces(line), trimmed);
  }
  return state.servers
    .filter((srv) => !srv.disabled)
    .map((srv) => ({
      key: srv.key,
      searchText: `${srv.key} ${srv.tokens.join(' ')}`.toLowerCase(),
      commandTokens: srv.tokens,
      ...(srv.engramProfileEnv ? { engramProfileEnv: srv.engramProfileEnv } : {}),
    }));
}

function readNormalizedConfigEntriesSafe(filePath: string): ActiveMcpServerEntry[] | null {
  try {
    if (!fs.existsSync(filePath)) {
      return null;
    }
    const stat = fs.lstatSync(filePath);
    if (stat.isSymbolicLink() || !stat.isFile() || stat.size > MAX_CONFIG_BYTES) {
      return null;
    }
    const raw = fs.readFileSync(filePath, UTF8_ENCODING);
    const lowerPath = filePath.toLowerCase();
    if (lowerPath.endsWith('.json') || lowerPath.endsWith('.jsonc')) {
      return collectJsonActiveServerEntries(raw);
    }
    if (lowerPath.endsWith('.toml')) {
      return parseTomlActiveServerEntries(raw);
    }
    return parseYamlActiveServerEntries(raw);
  } catch (err: unknown) {
    reportDebugCatchError(`companionMcpDetector.readNormalizedConfigEntriesSafe(${filePath})`, err);
    return null;
  }
}

function resolveIdeConfigPathSafe(homeDir: string, relPath: string): string | null {
  try {
    return resolveSafeChildPath(homeDir, relPath);
  } catch (err: unknown) {
    reportDebugCatchError(`companionMcpDetector.resolveSafeChildPath(${relPath})`, err);
    return null;
  }
}

function loadIdeConfigs(homeDir: string, targets: readonly IdeMcpTargetSpec[]): LoadedIdeConfig[] {
  const loaded: LoadedIdeConfig[] = [];
  for (const target of targets) {
    for (const relPath of target.relPaths) {
      const fullPath = resolveIdeConfigPathSafe(homeDir, relPath);
      if (!fullPath) {
        continue;
      }
      const entries = readNormalizedConfigEntriesSafe(fullPath);
      if (entries !== null) {
        loaded.push({ path: fullPath, entries });
      }
    }
  }
  return loaded;
}

function extractToolsFlagFromArgs(tokens: readonly string[]): string | undefined {
  for (let i = 0; i < tokens.length; i += 1) {
    const token = tokens[i] ?? '';
    if (token.startsWith('--tools=')) {
      return token.slice('--tools='.length).trim();
    }
    const next = tokens[i + 1];
    if (token === '--tools' && next && !next.startsWith('-')) {
      return next.trim();
    }
  }
  return undefined;
}

function parseNormalizedProfileTokens(rawProfile: string | undefined): string[] {
  if (!rawProfile) {
    return [];
  }
  return Array.from(
    new Set(
      rawProfile
        .split(',')
        .map((item) => item.trim().toLowerCase())
        .filter(Boolean)
    )
  );
}

function isLeanEngramProfile(rawProfile: string | undefined): boolean {
  const tokens = parseNormalizedProfileTokens(rawProfile);
  if (tokens.length === 0 || tokens.some((tok) => BROAD_ENGRAM_PROFILES.has(tok))) {
    return false;
  }
  if (tokens.includes('core')) {
    return tokens.length - 1 <= MAX_LEAN_ENGRAM_CORE_EXTRAS;
  }
  return tokens.length <= MAX_LEAN_ENGRAM_EXPLICIT_TOOLS;
}

function isEngramEntry(entry: ActiveMcpServerEntry): boolean {
  return ENGRAM_TOKENS.some((tok) => entry.searchText.includes(tok));
}

function buildPersistentMemoryAdvisories(
  configs: readonly LoadedIdeConfig[]
): CompanionMcpAdvisory[] {
  const activeEngramEntries = configs.flatMap((cfg) => cfg.entries.filter(isEngramEntry));
  if (activeEngramEntries.length === 0) {
    return [
      {
        code: 'COMPANION_MEMORY_INSTALL',
        category: CATEGORY_PERSISTENT_MEMORY,
        severity: 'info',
        message:
          'Engram MCP no detectado: opcional para memoria persistente cross-repo (usa perfil compacto de 8 tools).',
        recommended_command: ENGRAM_RECOMMENDED_COMMAND,
      },
    ];
  }
  const hasBroadEntry = activeEngramEntries.some((entry) => {
    const configuredProfile = extractToolsFlagFromArgs(entry.commandTokens) ?? entry.engramProfileEnv;
    return !isLeanEngramProfile(configuredProfile);
  });
  if (hasBroadEntry) {
    return [
      {
        code: 'COMPANION_MEMORY_TRIM_PROFILE',
        category: CATEGORY_PERSISTENT_MEMORY,
        severity: 'info',
        message:
          'Engram MCP usa un perfil amplio (>8 tools / agent / all): recórtalo al perfil compacto para ahorrar tokens.',
        recommended_command: ENGRAM_RECOMMENDED_COMMAND,
      },
    ];
  }
  return [];
}

function evaluateCapability(
  spec: CapabilityRuleSpec,
  configs: readonly LoadedIdeConfig[]
): CompanionMcpCapabilitySummary {
  const matchedServers = new Set<string>();
  const configFiles = new Set<string>();

  for (const cfg of configs) {
    for (const matcher of spec.serverMatchers) {
      const matched = cfg.entries.some((entry) =>
        matcher.tokens.some((tok) => entry.searchText.includes(tok))
      );
      if (matched) {
        matchedServers.add(matcher.id);
        configFiles.add(cfg.path);
      }
    }
  }

  return {
    category: spec.category,
    detected: matchedServers.size > 0,
    matched_servers: Array.from(matchedServers).sort((a, b) => a.localeCompare(b)),
    config_files: Array.from(configFiles).sort((a, b) => a.localeCompare(b)),
    delegation_directive: spec.delegationDirective,
  };
}

/**
 * Safely detects installed Companion MCP servers across canonical IDE config files
 * (JSON/JSONC/TOML/YAML, ignoring `#` comments and disabled entries) without exposing
 * raw secrets or env vars (`SEC-06`).
 */
export function detectCompanionMcps(
  homeDir?: string,
  platform: NodeJS.Platform = process.platform
): CompanionMcpDiscoverySummary {
  const baseHome = resolveSafeHomeDir(homeDir);
  const configs = loadIdeConfigs(baseHome, getDoctorIdeMcpTargets(platform));
  const capabilities = CAPABILITY_RULES.map((spec) => evaluateCapability(spec, configs));
  const delegationDirectives = capabilities
    .filter((item) => item.detected)
    .map((item) => item.delegation_directive);
  const advisories = buildPersistentMemoryAdvisories(configs);

  return {
    detected_any: delegationDirectives.length > 0,
    capabilities,
    delegation_directives: delegationDirectives,
    advisories,
  };
}
