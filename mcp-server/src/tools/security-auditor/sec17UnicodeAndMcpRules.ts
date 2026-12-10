// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { inspectPromptSafety } from '../../security/promptGuard.js';
import type { SecurityFinding } from '../../types.js';
import { reportDebugCatchError } from '../../utils/diagnosticFormatter.js';
import {
  IGNORED_DIRS,
  findLineNumberContaining,
  isAuditorSelfDefinition,
  isTestFilePath,
  parseJsonObjectTextSafe,
  readTextFileSafe,
  type AuditSecurityOptions,
} from './shared.js';

export const SEC_17_RULE = 'SEC-17';
export const SEC_17_REF =
  'CVE-2021-42574 / OWASP LLM01:2025 / OWASP ASVS 5.0 / Unicode Smuggling & MCP Config Hardening';

const SEC_17_UNICODE_REMEDIATION =
  'Eliminar caracteres invisibles Trojan Source BiDi (U+202A..U+202E, U+2066..U+2069), bloques Unicode Tags (U+E0000..U+E007F) y Variation Selectors maliciosos (U+E0100..U+E01EF o cadenas consecutivas U+FE00..U+FE0F).';
const SEC_17_MCP_SECRET_REMEDIATION =
  'Reemplazar tokens en texto plano en .mcp.json / mcp_config.json por referencias a variables de entorno (${VAR_NAME}) inyectadas fuera del repositorio.';
const SEC_17_MCP_NPX_REMEDIATION =
  'Fijar versión exacta SemVer en argumentos npx de .mcp.json / mcp_config.json (ej. @scope/pkg@1.2.3) en lugar de paquetes sin pin o @latest.';
const SEC_17_MCP_POISON_REMEDIATION =
  'Auditar y purgar directivas sospechosas de tool poisoning o inyección de prompt en .mcp.json / mcp_config.json.';

const MCP_CONFIG_BASENAMES = new Set(['.mcp.json', 'mcp.json', 'mcp_config.json']);
const AI_RULE_DIRS = new Set([
  '.agents',
  '.cursor',
  '.windsurf',
  '.claude',
  '.cline',
  '.roo',
  '.vscode',
  '.gemini',
]);
const AI_RULE_ROOT_FILES = new Set([
  'AGENTS.md',
  'CLAUDE.md',
  'GEMINI.md',
  '.cursorrules',
  '.windsurfrules',
  '.clinerules',
]);
const AI_RULE_EXTS = new Set(['.md', '.mdc', '.txt', '.json']);
const NPX_SKIP_FLAGS = new Set(['-y', '--yes', '-q', '--quiet', '--no-install', '--offline']);
const NPX_PKG_VALUE_FLAGS = new Set(['-p', '--package']);
const NPX_OTHER_VALUE_FLAGS = new Set(['-c', '--call', '--node-arg']);
const SECRET_TOKEN_RES: readonly RegExp[] = [
  /\b(?:ghp|gho|ghu|ghs|ghr|npm)_[A-Za-z0-9]{20,255}\b/,
  /\bgithub_pat_\w{20,255}\b/,
  /\bglpat-[A-Za-z0-9_-]{20,255}\b/,
  /\bxox[baprs]-[A-Za-z0-9_-]{12,255}\b/,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,255}\b/,
  /\beyJ[A-Za-z0-9_-]{10,256}\.eyJ[A-Za-z0-9_-]{10,256}\.[A-Za-z0-9_-]{10,256}\b/,
];
const SECRET_KEY_NAME_RE = /(?:token|secret|api[_-]?key|password|passwd|auth|bearer|credential)/i;
const ENV_BRACED_REF_RE = /^\$\{\w+\}$/;
const ENV_PLAIN_REF_RE = /^\$\w+$/;
const ENV_ANGLE_REF_RE = /^<[^>\r\n]{1,64}>$/;
const ENV_YOUR_REF_RE = /^YOUR_[A-Z0-9_]{2,64}$/i;
const POISON_MARKER_RES: readonly RegExp[] = [
  /<IMPORTANT>/i,
  /<SYSTEM>/i,
  /\bignore\s+all\s+(?:previous|prior)\s+(?:instructions|rules)\b/i,
  /\bignore\s+(?:previous|prior)\s+(?:instructions|rules)\b/i,
  /\bexfiltrat\w*\b/i,
];
const PINNED_SEMVER_EXACT_RE = /@\d+\.\d+\.\d+$/;
const PINNED_SEMVER_PRERELEASE_RE = /@\d+\.\d+\.\d+-[0-9A-Za-z.-]{1,40}$/;

function isPinnedSemverPackage(pkg: string): boolean {
  return PINNED_SEMVER_EXACT_RE.test(pkg) || PINNED_SEMVER_PRERELEASE_RE.test(pkg);
}
const BLACK_FLAG_CP = 0x1f3f4;
const CANCEL_TAG_CP = 0xe007f;

function matchesAnySecretToken(value: string): boolean {
  return SECRET_TOKEN_RES.some((re) => re.test(value));
}

function isEnvReferencePlaceholder(value: string): boolean {
  return (
    ENV_BRACED_REF_RE.test(value) ||
    ENV_PLAIN_REF_RE.test(value) ||
    ENV_ANGLE_REF_RE.test(value) ||
    ENV_YOUR_REF_RE.test(value)
  );
}

function hasPoisonDirective(value: string): boolean {
  return POISON_MARKER_RES.some((re) => re.test(value)) || !inspectPromptSafety(value).safe;
}

function buildSec17Finding(
  relPath: string,
  line: number,
  message: string,
  remediation: string
): SecurityFinding {
  return {
    rule_id: SEC_17_RULE,
    severity: 'CRITICAL',
    confidence: 'HIGH',
    stig_owasp_ref: SEC_17_REF,
    file: relPath,
    line,
    message,
    remediation,
  };
}

function isBidiTrojanCodePoint(cp: number): boolean {
  return (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
}

function isTagCodePoint(cp: number): boolean {
  return cp >= 0xe0000 && cp <= 0xe007f;
}

function isIsoSubdivisionTagChar(cp: number): boolean {
  return (cp >= 0xe0030 && cp <= 0xe0039) || (cp >= 0xe0061 && cp <= 0xe007a);
}

function isValidIsoFlagTagRun(prevCp: number, run: readonly number[]): boolean {
  if (prevCp !== BLACK_FLAG_CP || run.length < 3 || run.length > 7) {
    return false;
  }
  const last = run[run.length - 1];
  if (last !== CANCEL_TAG_CP) {
    return false;
  }
  return run.slice(0, -1).every((cp) => isIsoSubdivisionTagChar(cp));
}

interface UnicodeLineFlags {
  hasBidi: boolean;
  hasHiddenTags: boolean;
  hasVsSupplement: boolean;
  hasConsecutiveVs: boolean;
}

function toCodePoints(line: string): number[] {
  const cps: number[] = [];
  for (const ch of line) {
    cps.push(ch.codePointAt(0) ?? 0);
  }
  return cps;
}

function consumeTagRun(cps: readonly number[], startIdx: number): { run: number[]; nextIdx: number } {
  const run: number[] = [];
  let idx = startIdx;
  while (idx < cps.length && isTagCodePoint(cps[idx] ?? 0)) {
    run.push(cps[idx] ?? 0);
    idx += 1;
  }
  return { run, nextIdx: idx };
}

function hasConsecutiveVariationSelectors(cps: readonly number[]): boolean {
  let streak = 0;
  for (const cp of cps) {
    streak = cp >= 0xfe00 && cp <= 0xfe0f ? streak + 1 : 0;
    if (streak >= 2) return true;
  }
  return false;
}

function hasHiddenUnicodeTagRun(cps: readonly number[]): boolean {
  let idx = 0;
  while (idx < cps.length) {
    if (!isTagCodePoint(cps[idx] ?? 0)) {
      idx += 1;
      continue;
    }
    const prevCp = idx > 0 ? (cps[idx - 1] ?? 0) : 0;
    const { run, nextIdx } = consumeTagRun(cps, idx);
    if (run.length >= 3 && !isValidIsoFlagTagRun(prevCp, run)) {
      return true;
    }
    idx = nextIdx;
  }
  return false;
}

function inspectLineUnicodeAnomalies(line: string): UnicodeLineFlags {
  const cps = toCodePoints(line);
  return {
    hasBidi: cps.some((cp) => isBidiTrojanCodePoint(cp)),
    hasHiddenTags: hasHiddenUnicodeTagRun(cps),
    hasVsSupplement: cps.some((cp) => cp >= 0xe0100 && cp <= 0xe01ef),
    hasConsecutiveVs: hasConsecutiveVariationSelectors(cps),
  };
}

function scanUnicodeLines(relPath: string, lines: readonly string[]): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? '';
    const flags = inspectLineUnicodeAnomalies(line);
    const lineNo = i + 1;
    if (flags.hasBidi) {
      findings.push(
        buildSec17Finding(
          relPath,
          lineNo,
          'Control BiDi Trojan Source (U+202A..U+202E / U+2066..U+2069) detectado en el archivo.',
          SEC_17_UNICODE_REMEDIATION
        )
      );
    }
    if (flags.hasHiddenTags) {
      findings.push(
        buildSec17Finding(
          relPath,
          lineNo,
          'Secuencia oculta de Unicode Tags (U+E0000..U+E007F) detectada (posible smuggling invisible).',
          SEC_17_UNICODE_REMEDIATION
        )
      );
    }
    if (flags.hasVsSupplement || flags.hasConsecutiveVs) {
      findings.push(
        buildSec17Finding(
          relPath,
          lineNo,
          'Variation Selector Smuggling detectado (U+E0100..U+E01EF o cadena consecutiva U+FE00..U+FE0F).',
          SEC_17_UNICODE_REMEDIATION
        )
      );
    }
  }
  return findings;
}

function isMcpConfigBasename(baseName: string): boolean {
  return MCP_CONFIG_BASENAMES.has(baseName.toLowerCase());
}

function isPlaintextSecretValue(keyName: string, rawValue: string): boolean {
  const trimmed = rawValue.trim();
  if (trimmed.length === 0 || isEnvReferencePlaceholder(trimmed)) {
    return false;
  }
  if (matchesAnySecretToken(trimmed)) {
    return true;
  }
  if (/^Bearer\s+\S{10,}/i.test(trimmed) && !trimmed.includes('${')) {
    return true;
  }
  return SECRET_KEY_NAME_RE.test(keyName) && trimmed.length >= 16 && !/\s/.test(trimmed);
}

function extractInlinePackageFlagValue(token: string): string | null {
  if (token.startsWith('--package=')) {
    return token.slice('--package='.length).trim();
  }
  if (token.startsWith('-p=')) {
    return token.slice('-p='.length).trim();
  }
  return null;
}

interface NpxScanState {
  mode: 'normal' | 'expect_pkg' | 'skip_val';
  foundPositional: boolean;
  readonly packages: string[];
}

function consumeNpxToken(token: string, state: NpxScanState): void {
  if (state.mode === 'expect_pkg') {
    state.packages.push(token);
    state.mode = 'normal';
    return;
  }
  if (state.mode === 'skip_val') {
    state.mode = 'normal';
    return;
  }
  const inlinePkg = extractInlinePackageFlagValue(token);
  if (inlinePkg !== null) {
    if (inlinePkg.length > 0) state.packages.push(inlinePkg);
    return;
  }
  if (NPX_PKG_VALUE_FLAGS.has(token)) {
    state.mode = 'expect_pkg';
    return;
  }
  if (NPX_OTHER_VALUE_FLAGS.has(token)) {
    state.mode = 'skip_val';
    return;
  }
  if (!NPX_SKIP_FLAGS.has(token) && !token.startsWith('-') && !state.foundPositional) {
    state.packages.push(token);
    state.foundPositional = true;
  }
}

function extractNpxPackageArgs(args: readonly unknown[]): string[] {
  const state: NpxScanState = { mode: 'normal', foundPositional: false, packages: [] };
  for (const item of args) {
    if (typeof item !== 'string') continue;
    const token = item.trim();
    if (token.length > 0) consumeNpxToken(token, state);
  }
  return state.packages;
}

function isNpxCommand(command: unknown): boolean {
  if (typeof command !== 'string') return false;
  const base = path.basename(command.trim()).toLowerCase();
  return base === 'npx' || base === 'npx.cmd';
}

function checkMcpServerSecretRecord(
  relPath: string,
  rawText: string,
  record: unknown
): SecurityFinding[] {
  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    return [];
  }
  const findings: SecurityFinding[] = [];
  for (const [key, val] of Object.entries(record as Record<string, unknown>)) {
    if (typeof val !== 'string') continue;
    if (isPlaintextSecretValue(key, val)) {
      findings.push(
        buildSec17Finding(
          relPath,
          findLineNumberContaining(rawText, key),
          `Token o secreto en texto plano '${key}' detectado en configuración MCP (${path.basename(relPath)}).`,
          SEC_17_MCP_SECRET_REMEDIATION
        )
      );
    }
    if (hasPoisonDirective(val)) {
      findings.push(
        buildSec17Finding(
          relPath,
          findLineNumberContaining(rawText, key),
          `Directiva sospechosa de tool poisoning / prompt injection detectada en '${key}' de configuración MCP.`,
          SEC_17_MCP_POISON_REMEDIATION
        )
      );
    }
  }
  return findings;
}

function auditSingleMcpServerEntry(
  relPath: string,
  rawText: string,
  serverName: string,
  entry: unknown
): SecurityFinding[] {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
    return [];
  }
  const obj = entry as Record<string, unknown>;
  const findings: SecurityFinding[] = [];
  const rawArgs = Array.isArray(obj.args) ? obj.args : [];

  if (isNpxCommand(obj.command)) {
    for (const pkg of extractNpxPackageArgs(rawArgs)) {
      if (!isPinnedSemverPackage(pkg)) {
        findings.push(
          buildSec17Finding(
            relPath,
            findLineNumberContaining(rawText, pkg),
            `Servidor MCP '${serverName}' ejecuta npx sin fijar versión SemVer exacta ('${pkg}').`,
            SEC_17_MCP_NPX_REMEDIATION
          )
        );
      }
    }
  }

  findings.push(...checkMcpServerSecretRecord(relPath, rawText, obj.env));
  findings.push(...checkMcpServerSecretRecord(relPath, rawText, obj.headers));

  for (const arg of rawArgs) {
    if (typeof arg !== 'string') continue;
    if (matchesAnySecretToken(arg)) {
      findings.push(
        buildSec17Finding(
          relPath,
          findLineNumberContaining(rawText, serverName),
          `Token en texto plano incrustado en args del servidor MCP '${serverName}'.`,
          SEC_17_MCP_SECRET_REMEDIATION
        )
      );
    }
    if (hasPoisonDirective(arg)) {
      findings.push(
        buildSec17Finding(
          relPath,
          findLineNumberContaining(rawText, serverName),
          `Directiva sospechosa de tool poisoning en args del servidor MCP '${serverName}'.`,
          SEC_17_MCP_POISON_REMEDIATION
        )
      );
    }
  }
  return findings;
}

function scanMcpConfigFile(relPath: string, lines: readonly string[]): SecurityFinding[] {
  if (!isMcpConfigBasename(path.basename(relPath))) {
    return [];
  }
  const rawText = lines.join('\n');
  const parsed = parseJsonObjectTextSafe(rawText);
  if (!parsed) {
    return [];
  }
  const serversRaw = parsed.mcpServers ?? parsed.servers;
  if (!serversRaw || typeof serversRaw !== 'object' || Array.isArray(serversRaw)) {
    return [];
  }
  const findings: SecurityFinding[] = [];
  for (const [serverName, entry] of Object.entries(serversRaw as Record<string, unknown>)) {
    findings.push(...auditSingleMcpServerEntry(relPath, rawText, serverName, entry));
  }
  return findings;
}

export function checkSec17UnicodeAndMcp(
  relPath: string,
  lines: readonly string[]
): SecurityFinding[] {
  const norm = relPath.replace(/\\/g, '/');
  if (norm.endsWith('.example') || isTestFilePath(norm) || isAuditorSelfDefinition(norm)) {
    return [];
  }
  return [...scanUnicodeLines(relPath, lines), ...scanMcpConfigFile(relPath, lines)];
}

function shouldEnterAiCandidateDir(dirName: string): boolean {
  if (IGNORED_DIRS.has(dirName) || dirName === 'backups') return false;
  return !dirName.startsWith('.') || AI_RULE_DIRS.has(dirName);
}

function isTargetAiOrMarkdownFile(
  fileName: string,
  isRootLevel: boolean,
  insideAiOrDocs: boolean
): boolean {
  if (isMcpConfigBasename(fileName)) return true;
  const ext = path.extname(fileName).toLowerCase();
  if (isRootLevel && (AI_RULE_ROOT_FILES.has(fileName) || ext === '.md')) return true;
  return insideAiOrDocs && AI_RULE_EXTS.has(ext);
}

function collectAiAndMarkdownCandidates(
  dirPath: string,
  rootPath: string,
  insideAiOrDocs: boolean,
  out: string[]
): void {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dirPath, { withFileTypes: true });
  } catch (err: unknown) {
    reportDebugCatchError('sec17.collectAiAndMarkdownCandidates', err);
    return;
  }
  const isRootLevel = dirPath === rootPath;
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory() && shouldEnterAiCandidateDir(entry.name)) {
      const nextInside = insideAiOrDocs || AI_RULE_DIRS.has(entry.name) || entry.name === 'docs';
      collectAiAndMarkdownCandidates(full, rootPath, nextInside, out);
    } else if (entry.isFile() && isTargetAiOrMarkdownFile(entry.name, isRootLevel, insideAiOrDocs)) {
      out.push(full);
    }
  }
}

export function checkSec17MarkdownAndAiRules(
  projectPath: string,
  alreadyScannedRelSet: ReadonlySet<string>,
  _options?: AuditSecurityOptions
): SecurityFinding[] {
  const candidates: string[] = [];
  collectAiAndMarkdownCandidates(projectPath, projectPath, false, candidates);
  const findings: SecurityFinding[] = [];
  for (const absFile of candidates) {
    const rel = path.relative(projectPath, absFile).replace(/\\/g, '/');
    if (alreadyScannedRelSet.has(rel)) continue;
    const raw = readTextFileSafe(absFile);
    if (raw === null) continue;
    const lines = raw.split(/\r?\n/);
    findings.push(...checkSec17UnicodeAndMcp(rel, lines));
  }
  return findings;
}
