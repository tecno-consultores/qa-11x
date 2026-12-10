// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import type { CallToolResult, Tool } from '@modelcontextprotocol/sdk/types.js';
import { pickAt } from '../utils/diagnosticFormatter.js';
import { CANONICAL_IGNORED_DIRS } from '../utils/ignoredDirs.js';
import {
  MINIMAL_FIX_BY_RULE,
  SKIP_IMPACT_BY_RULE,
  type ScanCoverageStats,
  buildNotCheckedItems,
  buildRescuePlanMarkdown,
  formatVibeSummary,
} from './vibeRescueReport.js';

export const VIBE_RULE_SEC = 'VIBE-SEC-001' as const;
export const VIBE_RULE_RLS = 'VIBE-RLS-002' as const;
export const VIBE_RULE_TYPE = 'VIBE-TYPE-003' as const;
export const VIBE_RULE_ARCH = 'VIBE-ARCH-004' as const;
export const VIBE_RULE_QA = 'VIBE-QA-005' as const;

export const VIBE_SEVERITY_CRITICAL = 'CRITICAL' as const;
export const VIBE_SEVERITY_HIGH = 'HIGH' as const;
export const VIBE_SEVERITY_MEDIUM = 'MEDIUM' as const;

export const VIBE_VERDICT_READY = 'ENTERPRISE_READY' as const;
export const VIBE_VERDICT_RESCUE = 'RESCUE_REQUIRED' as const;

export const RLS_TEMPLATE_REL_PATH = 'vibe-rescue/templates/rls_hardening.sql' as const;
const RLS_TEMPLATE_ROOT_REL_PATH = 'templates/rls_hardening.sql' as const;
export const REDACTION_MARKER = '[REDACTED_SECRET]' as const;
export const DEFAULT_MAX_LINES = 500;

const STAGE_SEC = 'Stage 1: Secret Quarantine';
const STAGE_RLS = 'Stage 2: PostgreSQL RLS & RBAC';
const STAGE_TYPE = 'Stage 3: Strict Typing & Borders';

const STAGE_ARCH = 'Stage 3: Modularization (CC <= 5)';
const STAGE_QA = 'Stage 4: Rule Zero & Test Net';

const UTF8_ENCODING = 'utf8' as const;

const IGNORED_DIRS = new Set([...CANONICAL_IGNORED_DIRS, 'qa11x-rescue']);
const CODE_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.jsx', '.vue', '.svelte', '.py', '.php']);
const CLIENT_CODE_EXTENSIONS = new Set(['.tsx', '.jsx', '.vue', '.svelte']);
const TEST_DIR_NAMES = new Set(['tests', 'test', '__tests__']);
const DEFAULT_ENV_KEYS = ['DATABASE_URL', 'APP_ENCRYPTION_KEY', 'AUDIT_HMAC_KEY'] as const;

const CLIENT_SECRET_VAR_RE =
  /\b((?:VITE|NEXT_PUBLIC|NUXT_PUBLIC|EXPO_PUBLIC|REACT_APP|NG_APP|PUBLIC)_[A-Z0-9_]*(?:SERVICE_ROLE|SECRET|PRIVATE|API_KEY|DATABASE_URL)[A-Z0-9_]*)\b/;
const LITERAL_KEY_PATTERNS: readonly RegExp[] = [
  /\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b/,
  /\b(?:ghp|gho|ghs|npm)_[A-Za-z0-9]{20,}\b/,
  /\bgithub_pat_\w{20,}\b/,
  /\bAIza[0-9A-Za-z_-]{20,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bglpat-[A-Za-z0-9_-]{20,}\b/,
];
const ENV_KEY_NAME_RE = /^[A-Za-z_]\w*$/;
const SENSITIVE_ENV_KEY_RE =
  /(?:SECRET|SERVICE_ROLE|PRIVATE|KEY|TOKEN|PASSWORD|PASSWD|DATABASE_URL)/i;
const PLACEHOLDER_VAL_RE =
  /(?:example|placeholder|changeme|change_me|your_|redacted)|<[^<>\n]+>/i;
const REDACT_ASSIGN_RE =
  /(\b\w*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|DATABASE_URL)\w*[ \t]*[=:][ \t]*["']?)([^"'\s]+)/gi;
const REDACT_BEARER_RE = /\b(Bearer|Basic)\s+[a-z0-9._+/=-]+/gi;
const REDACT_LITERAL_PATTERNS: readonly RegExp[] = [
  /\bsk-(?:proj-)?[A-Za-z0-9_-]{12,}\b/g,
  /\b(?:ghp|gho|ghs|npm)_[A-Za-z0-9]{16,}\b/g,
  /\bgithub_pat_\w{16,}\b/g,
  /\bAIza[0-9A-Za-z_-]{16,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bglpat-[A-Za-z0-9_-]{16,}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
];

const SQL_BLOCK_COMMENT_RE = /\/\*[\s\S]*?\*\//g;
const SQL_LINE_COMMENT_RE = /--[^\n]*/g;
const SQL_PERMISSIVE_RE = /\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/i;
const SQL_CREATE_PREFIX_RE = /\bCREATE[ \t]+TABLE\b|\bCREATE[ \t]+UNLOGGED[ \t]+TABLE\b/gi;
const SQL_ALTER_PREFIX_RE = /\bALTER\b\s+\bTABLE\b/i;
const SQL_RLS_ACTION_RE =
  /\b(ENABLE|DISABLE|NO[ \t]+FORCE|FORCE)[ \t]+ROW[ \t]+LEVEL[ \t]+SECURITY\b/gi;
const SQL_BYPASSRLS_RE = /\bBYPASSRLS\b/i;
const CLIENT_SERVICE_ROLE_RE = /\b(?:service_role|supabaseAdmin)\b/;

const WEAK_TYPE_RE = /(?::\s*any\b|\bas\s+any\b|@ts-ignore|@ts-nocheck|#\s*type:\s*ignore)/;
const TS_STRICT_FALSE_RE = /"strict"\s*:\s*false/;
const MUTATING_ROUTE_PATTERNS: readonly RegExp[] = [
  /@(?:app|router)\.(?:post|put|patch|delete)\s*\(/,
  /@(?:Post|Put|Patch|Delete)\s*\(/,
  /\b(?:app|router|fastify|server|instance)\.(?:post|put|patch|delete)\s*\(/,
  /\b(?:app|router|fastify|server|instance)\.(?:post|put|patch|delete)<[^>\r\n]{1,120}>\s*\(/,
  /export\s+async\s+function\s+(?:POST|PUT|PATCH|DELETE)\b/,
  /export\s+function\s+(?:POST|PUT|PATCH|DELETE)\b/,
  /export\s+const\s+(?:POST|PUT|PATCH|DELETE)\b[^=\n]{0,80}=\s*async\s*\(/,
  /export\s+const\s+(?:POST|PUT|PATCH|DELETE)\b[^=\n]{0,80}=\s*\(/,
];
const FASTIFY_MUTATING_ROUTE_OBJ_RE =
  /\b(?:app|router|fastify|server|instance)\.route\s*\(\s*\{[^}]{0,220}\bmethod\s*:\s*['"`](?:POST|PUT|PATCH|DELETE)['"`]/;
const IDEMPOTENCY_RE = /Idempotency-Key|idempotency_key/i;

const TEST_FILE_RE =
  /(?:\.(?:test|spec|unit|int|e2e)\.[a-z0-9]+$|^test_.*\.py$|_test\.py$|Test\.php$|\.(?:feature|bats)$)/i;
const FIXED_WAIT_RE = /\b(?:waitForTimeout|time\.sleep)\s*\(|\bcy\.wait\s*\(\s*\d+/;
const DOCKER_USER_LINE_RE = /^[ \t]*USER[ \t]+(\S+)/i;
const DOCKER_ROOT_VALUE_RE = /^(?:root|0(?::0)?)$/i;
const DOCKER_FROM_LATEST_RE = /:latest(?:@|$)/i;

const EMBEDDED_RLS_TEMPLATE = [
  '-- Plantilla minima QA-PG17-RLS (respaldo embebido)',
  'DO $$ BEGIN',
  "  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_runtime_user') THEN",
  '    CREATE ROLE app_runtime_user WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;',
  '  END IF;',
  'END $$;',
  'ALTER TABLE tenant_records ENABLE ROW LEVEL SECURITY;',
  'ALTER TABLE tenant_records FORCE ROW LEVEL SECURITY;',
  'CREATE POLICY tenant_isolation_policy ON tenant_records FOR ALL TO app_runtime_user',
  "  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)",
  "  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);",
  '',
].join('\n');

const STAGE_BY_RULE: Readonly<Record<VibeRuleId, string>> = {
  [VIBE_RULE_SEC]: STAGE_SEC,
  [VIBE_RULE_RLS]: STAGE_RLS,
  [VIBE_RULE_TYPE]: STAGE_TYPE,
  [VIBE_RULE_ARCH]: STAGE_ARCH,
  [VIBE_RULE_QA]: STAGE_QA,
};

export type VibeSeverity =
  | typeof VIBE_SEVERITY_CRITICAL
  | typeof VIBE_SEVERITY_HIGH
  | typeof VIBE_SEVERITY_MEDIUM;

export type VibeRuleId =
  | typeof VIBE_RULE_SEC
  | typeof VIBE_RULE_RLS
  | typeof VIBE_RULE_TYPE
  | typeof VIBE_RULE_ARCH
  | typeof VIBE_RULE_QA;

export type VibeVerdict = typeof VIBE_VERDICT_READY | typeof VIBE_VERDICT_RESCUE;

export interface VibeFinding {
  readonly ruleId: VibeRuleId;
  readonly stage: string;
  readonly severity: VibeSeverity;
  readonly file: string;
  readonly line: number;
  readonly message: string;
  readonly minimalFix?: string;
  readonly skipImpact?: string;
}

export interface AuditVibeCounts {
  readonly critical: number;
  readonly high: number;
  readonly medium: number;
}

export interface AuditVibePrototypeArgs {
  readonly targetDir?: string;
  readonly workspaceRoot?: string;
  readonly dryRun?: boolean;
  readonly remediationSubdir?: string;
  readonly maxLines?: number;
  readonly enforce?: boolean;
}

export interface AuditVibePrototypeOptions {
  readonly workspaceRoot?: string;
  readonly templatePath?: string;
}

export interface AuditVibePrototypeResult {
  readonly targetDir: string;
  readonly dryRun: boolean;
  readonly score: number;
  readonly verdict: VibeVerdict;
  readonly counts: AuditVibeCounts;
  readonly rlsTemplate: string;
  readonly findings: readonly VibeFinding[];
  readonly writtenFiles: readonly string[];
  readonly skippedExistingFiles: readonly string[];
  readonly notChecked: readonly string[];
  readonly hasSecurityOrInputError: boolean;
  readonly summary: string;
}

export const AUDIT_VIBE_PROTOTYPE_TOOL: Pick<Tool, 'name' | 'description'> = {
  name: 'audit_vibe_prototype',
  description:
    'Audits and hardens vibe-coded prototypes (Bolt.new, Lovable, v0, Replit Agent) under the 5-stage QA-11X protocol (VIBE-SEC-001..VIBE-QA-005), with secret redaction, PostgreSQL 15-17+ RLS template, and optional non-destructive dryRun=false emission.',
};

export function redactVibeSecrets(text: string): string {
  let withoutLiterals = text;
  for (const literalPattern of REDACT_LITERAL_PATTERNS) {
    withoutLiterals = withoutLiterals.replace(literalPattern, REDACTION_MARKER);
  }
  const withoutBearer = withoutLiterals.replace(REDACT_BEARER_RE, `$1 ${REDACTION_MARKER}`);
  return withoutBearer.replace(REDACT_ASSIGN_RE, `$1${REDACTION_MARKER}`);
}

function hasUnsafeRawPath(raw: string): boolean {
  const trimmed = raw.trim();
  const lowered = trimmed.toLowerCase();
  return (
    trimmed.length === 0 ||
    trimmed.includes('\0') ||
    lowered.includes('%2e') ||
    lowered.includes('%2f') ||
    lowered.includes('%5c') ||
    trimmed.split(/[\\/]/).includes('..')
  );
}

function isContainedPath(rootDir: string, candidatePath: string): boolean {
  const rel = path.relative(rootDir, candidatePath);
  return rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
}

function resolveContainedTargetDir(rawTarget: string, workspaceRoot: string): string {
  if (hasUnsafeRawPath(rawTarget)) {
    throw new Error(`Ruta objetivo insegura o vacía: "${rawTarget}"`);
  }
  const rootResolved = path.resolve(workspaceRoot);
  if (!fs.existsSync(rootResolved) || !fs.statSync(rootResolved).isDirectory()) {
    throw new Error(`workspaceRoot inexistente o inválido: "${rootResolved}"`);
  }
  const rootReal = fs.realpathSync(rootResolved);
  const candidateResolved = path.resolve(rootReal, rawTarget.trim());
  if (!isContainedPath(rootReal, candidateResolved)) {
    throw new Error(`Path traversal rechazado fuera de workspaceRoot: "${rawTarget}"`);
  }
  if (!fs.existsSync(candidateResolved) || !fs.statSync(candidateResolved).isDirectory()) {
    throw new Error(`targetDir no existe o no es directorio: "${candidateResolved}"`);
  }
  const targetReal = fs.realpathSync(candidateResolved);
  if (!isContainedPath(rootReal, targetReal)) {
    throw new Error(`Symlink fuera de workspaceRoot rechazado: "${rawTarget}"`);
  }
  return targetReal;
}

function assertNoSymlinkSubdirSegments(
  targetReal: string,
  candidate: string,
  rawSubdir: string,
): void {
  const rel = path.relative(targetReal, candidate);
  let cur = targetReal;
  for (const segment of rel.split(path.sep).filter(Boolean)) {
    cur = path.join(cur, segment);
    const stat = fs.lstatSync(cur, { throwIfNoEntry: false });
    if (stat === undefined) break;
    if (stat.isSymbolicLink() || !isContainedPath(targetReal, fs.realpathSync(cur))) {
      throw new Error(`Symlink en remediationSubdir fuera de targetDir: "${rawSubdir}"`);
    }
  }
}

function resolveContainedSubdir(rawSubdir: string, targetReal: string): string {
  if (hasUnsafeRawPath(rawSubdir) || path.isAbsolute(rawSubdir.trim())) {
    throw new Error(`remediationSubdir inseguro o absoluto: "${rawSubdir}"`);
  }
  const candidate = path.resolve(targetReal, rawSubdir.trim());
  if (!isContainedPath(targetReal, candidate) || candidate === targetReal) {
    throw new Error(`remediationSubdir debe estar contenido dentro de targetDir: "${rawSubdir}"`);
  }
  assertNoSymlinkSubdirSegments(targetReal, candidate, rawSubdir);
  return candidate;
}

interface VibeFindingSpec {
  readonly ruleId: VibeRuleId;
  readonly severity: VibeSeverity;
  readonly file: string;
  readonly line: number;
  readonly message: string;
  readonly minimalFix?: string;
  readonly skipImpact?: string;
}

function addFinding(findings: VibeFinding[], spec: VibeFindingSpec): void {
  findings.push({
    ruleId: spec.ruleId,
    stage: STAGE_BY_RULE[spec.ruleId],
    severity: spec.severity,
    file: spec.file,
    line: spec.line,
    message: redactVibeSecrets(spec.message),
    minimalFix: spec.minimalFix ?? MINIMAL_FIX_BY_RULE[spec.ruleId],
    skipImpact: spec.skipImpact ?? SKIP_IMPACT_BY_RULE[spec.ruleId],
  });
}

function findMatchingLine(lines: readonly string[], pattern: RegExp): number {
  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx];
    if (line !== undefined && pattern.test(line)) {
      return idx + 1;
    }
  }
  return 1;
}

function isTestPath(relPosix: string): boolean {
  const segments = relPosix.split('/');
  const baseName = segments[segments.length - 1] ?? '';
  if (baseName.startsWith('.')) {
    return false;
  }
  const ext = path.posix.extname(baseName);
  if (!CODE_EXTENSIONS.has(ext) && !TEST_FILE_RE.test(baseName)) {
    return false;
  }
  const hasTestDir = segments.slice(0, -1).some((seg) => TEST_DIR_NAMES.has(seg));
  return hasTestDir || TEST_FILE_RE.test(baseName);
}

interface CollectedPrototypeFiles {
  readonly files: string[];
  readonly stats: ScanCoverageStats;
}

interface DirectoryEntryInput {
  readonly fullPath: string;
  readonly name: string;
  readonly excludedResolvedDir: string | undefined;
  readonly stats: ScanCoverageStats;
  readonly walk: (dir: string) => void;
}

function handleDirectoryEntry(input: DirectoryEntryInput): void {
  const { fullPath, name, excludedResolvedDir, stats, walk } = input;
  if (IGNORED_DIRS.has(name)) {
    stats.ignoredDirCount += 1;
    return;
  }
  if (path.resolve(fullPath) !== excludedResolvedDir) {
    walk(fullPath);
  }
}

function collectFiles(
  rootDir: string,
  excludedResolvedDir: string | undefined,
): CollectedPrototypeFiles {
  const out: string[] = [];
  const stats: ScanCoverageStats = {
    ignoredDirCount: 0,
    skippedNonScannableCount: 0,
    symlinkSkippedCount: 0,
    sqlFileCount: 0,
  };
  const walk = (currentDir: string): void => {
    const entries = fs.readdirSync(currentDir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    );
    for (const entry of entries) {
      if (entry.isSymbolicLink()) {
        stats.symlinkSkippedCount += 1;
        continue;
      }
      const fullPath = path.join(currentDir, entry.name);
      if (entry.isDirectory()) {
        handleDirectoryEntry({ fullPath, name: entry.name, excludedResolvedDir, stats, walk });
      } else if (entry.isFile()) {
        out.push(fullPath);
      }
    }
  };
  walk(rootDir);
  return { files: out, stats };
}

function readGitignorePatterns(targetDir: string): readonly string[] {
  const giPath = path.join(targetDir, '.gitignore');
  if (!fs.existsSync(giPath) || fs.lstatSync(giPath).isSymbolicLink()) {
    return [];
  }
  return fs
    .readFileSync(giPath, UTF8_ENCODING)
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'));
}

function matchWildcardEnv(name: string, pat: string): boolean {
  if (pat === '.env*') return name.startsWith('.env');
  if (pat === '.env.*') return name.startsWith('.env.');
  if (pat === '*.env') return name.endsWith('.env');
  return false;
}

function envPatternMatches(rel: string, baseName: string, pat: string): boolean {
  if (pat.startsWith('/')) {
    const target = pat.slice(1);
    if (rel.includes('/')) return rel === target;
    return rel === target || matchWildcardEnv(rel, target);
  }
  return baseName === pat || rel === pat || matchWildcardEnv(baseName, pat);
}

function isEnvFileIgnored(
  rel: string,
  baseName: string,
  patterns: readonly string[],
): boolean {
  let ignored = false;
  for (const pat of patterns) {
    const isNeg = pat.startsWith('!');
    const body = isNeg ? pat.slice(1) : pat;
    if (envPatternMatches(rel, baseName, body)) {
      ignored = !isNeg;
    }
  }
  return ignored;
}

function parseEnvAssignment(rawLine: string): { key: string; value: string } | null {
  const trimmed = rawLine.trim();
  if (trimmed.length === 0 || trimmed.startsWith('#')) {
    return null;
  }
  const body = trimmed.startsWith('export ') ? trimmed.slice('export '.length).trim() : trimmed;
  const eqIdx = body.indexOf('=');
  if (eqIdx <= 0) {
    return null;
  }
  const key = body.slice(0, eqIdx).trim();
  if (!ENV_KEY_NAME_RE.test(key)) {
    return null;
  }
  const value = body.slice(eqIdx + 1).trim().replace(/^["']|["']$/g, '');
  return { key, value };
}

interface ScanEnvContext {
  readonly rel: string;
  readonly lines: readonly string[];
  readonly envIgnored: boolean;
  readonly findings: VibeFinding[];
  readonly envKeys: Set<string>;
}

function scanEnvLines(ctx: ScanEnvContext): void {
  const { rel, lines, envIgnored, findings, envKeys } = ctx;
  for (const [idx, rawLine] of lines.entries()) {
    const parsed = parseEnvAssignment(rawLine);
    if (!parsed) {
      continue;
    }
    const { key, value } = parsed;
    envKeys.add(key);
    const isPlaceholder = value.length === 0 || PLACEHOLDER_VAL_RE.test(value);
    if (CLIENT_SECRET_VAR_RE.test(key)) {
      addFinding(findings, {
        ruleId: VIBE_RULE_SEC,
        severity: VIBE_SEVERITY_CRITICAL,
        file: rel,
        line: idx + 1,
        message: `Variable cliente privilegiada: ${key}=${REDACTION_MARKER}`,
      });
    } else if (!envIgnored && SENSITIVE_ENV_KEY_RE.test(key) && !isPlaceholder) {
      addFinding(findings, {
        ruleId: VIBE_RULE_SEC,
        severity: VIBE_SEVERITY_CRITICAL,
        file: rel,
        line: idx + 1,
        message: `Secreto en .env sin .gitignore: ${key}=${REDACTION_MARKER}`,
      });
    }
  }
}

function scanSourceSecrets(
  rel: string,
  lines: readonly string[],
  findings: VibeFinding[],
): void {
  for (const [idx, line] of lines.entries()) {
    const clientMatch = CLIENT_SECRET_VAR_RE.exec(line);
    if (clientMatch) {
      addFinding(findings, {
        ruleId: VIBE_RULE_SEC,
        severity: VIBE_SEVERITY_CRITICAL,
        file: rel,
        line: idx + 1,
        message: `Credencial privilegiada en cliente: ${pickAt(clientMatch, 1, 'SECRET')}`,
      });
    }
    if (LITERAL_KEY_PATTERNS.some((re) => re.test(line))) {
      addFinding(findings, {
        ruleId: VIBE_RULE_SEC,
        severity: VIBE_SEVERITY_CRITICAL,
        file: rel,
        line: idx + 1,
        message: `Literal de llave API detectado en código: ${REDACTION_MARKER}`,
      });
    }
  }
}

function normalizeSqlTableName(rawName: string): string {
  const compact = rawName.replace(/\s+/g, '').replace(/"/g, '').toLowerCase();
  return compact.startsWith('public.') ? compact.slice('public.'.length) : compact;
}

function applyRlsActions(
  tableName: string,
  clause: string,
  enabled: Set<string>,
  forced: Set<string>,
): void {
  const actionMap: Readonly<Record<string, () => void>> = {
    ENABLE: () => enabled.add(tableName),
    DISABLE: () => enabled.delete(tableName),
    FORCE: () => forced.add(tableName),
    'NO FORCE': () => forced.delete(tableName),
  };
  for (const match of clause.matchAll(SQL_RLS_ACTION_RE)) {
    const raw = (match[1] ?? '').replace(/\s+/g, ' ').trim().toUpperCase();
    actionMap[raw]?.();
  }
}

function extractSqlTableToken(tail: string, skipKeywords: readonly string[]): string {
  const words = tail.trim().split(/\s+/);
  let idx = 0;
  for (const kw of skipKeywords) {
    if (words[idx]?.toUpperCase() === kw) {
      idx += 1;
    }
  }
  const rawToken = (words[idx] ?? '').split('(')[0]?.split(';')[0] ?? '';
  return normalizeSqlTableName(rawToken);
}

function collectSqlRlsTables(cleaned: string): { enabled: Set<string>; forced: Set<string> } {
  const enabled = new Set<string>();
  const forced = new Set<string>();
  for (const stmt of cleaned.split(';')) {
    const match = SQL_ALTER_PREFIX_RE.exec(stmt);
    if (match) {
      const tail = stmt.slice(match.index + match[0].length);
      const tableName = extractSqlTableToken(tail, ['IF', 'EXISTS', 'ONLY']);
      if (tableName) {
        applyRlsActions(tableName, tail, enabled, forced);
      }
    }
  }
  return { enabled, forced };
}

const SQL_VIEW_HEADER_RE = /\bCREATE\b/i;
const SQL_VIEW_KEYWORD_RE = /\bVIEW\b/i;
const SQL_VIEW_EXCLUDED_RE = /\b(?:MATERIALIZED|TEMP|TEMPORARY)\s+VIEW\b/i;
const SQL_VIEW_SECURITY_INVOKER_RE = /\bsecurity_invoker\s*=\s*(?:true|on|1)\b/i;
const SQL_MULTI_TENANT_RE = /\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b|\btenant_id\b|app\.current_tenant/i;

function hasSqlViewIgnoreMarker(rawLines: readonly string[], lineNo: number): boolean {
  const cur = (rawLines[lineNo - 1] ?? '').toLowerCase();
  const prev = (rawLines[lineNo - 2] ?? '').toLowerCase();
  return cur.includes('qa-11x-ignore') || prev.includes('qa-11x-ignore');
}

function extractSqlViewNameFromHeader(header: string): string {
  const viewMatch = SQL_VIEW_KEYWORD_RE.exec(header);
  if (!viewMatch) return 'view';
  const after = header.slice(viewMatch.index + viewMatch[0].length);
  return extractSqlTableToken(after, ['IF', 'NOT', 'EXISTS']) || 'view';
}

interface ScanSqlViewsInput {
  readonly rel: string;
  readonly rawText: string;
  readonly cleaned: string;
  readonly workspaceHasRls: boolean;
  readonly findings: VibeFinding[];
}

function scanSqlViewsForRls(input: ScanSqlViewsInput): void {
  const { rel, rawText, cleaned, workspaceHasRls, findings } = input;
  if (!workspaceHasRls && !SQL_MULTI_TENANT_RE.test(cleaned)) {
    return;
  }
  const rawLines = rawText.split(/\r?\n/);
  let offset = 0;
  for (const stmt of cleaned.split(';')) {
    const createMatch = SQL_VIEW_HEADER_RE.exec(stmt);
    const asMatch = /\bAS\b/i.exec(stmt);
    if (createMatch && asMatch && SQL_VIEW_KEYWORD_RE.test(stmt.slice(createMatch.index, asMatch.index))) {
      const header = stmt.slice(createMatch.index, asMatch.index);
      const lineNo = (cleaned.slice(0, offset + createMatch.index).match(/\n/g) ?? []).length + 1;
      if (
        !SQL_VIEW_EXCLUDED_RE.test(header) &&
        !SQL_VIEW_SECURITY_INVOKER_RE.test(header) &&
        !hasSqlViewIgnoreMarker(rawLines, lineNo)
      ) {
        addFinding(findings, {
          ruleId: VIBE_RULE_RLS,
          severity: VIBE_SEVERITY_HIGH,
          file: rel,
          line: lineNo,
          message: `CREATE VIEW '${extractSqlViewNameFromHeader(header)}' sin WITH (security_invoker = true) en esquema multi-tenant`,
        });
      }
    }
    offset += stmt.length + 1;
  }
}

function scanSqlFile(
  rel: string,
  rawText: string,
  findings: VibeFinding[],
  workspaceHasRls = false
): void {
  const cleaned = rawText
    .replace(SQL_BLOCK_COMMENT_RE, (m) => '\n'.repeat((m.match(/\n/g) ?? []).length))
    .replace(SQL_LINE_COMMENT_RE, '');
  const lines = cleaned.split(/\r?\n/);
  if (SQL_PERMISSIVE_RE.test(cleaned)) {
    addFinding(findings, {
      ruleId: VIBE_RULE_RLS,
      severity: VIBE_SEVERITY_CRITICAL,
      file: rel,
      line: findMatchingLine(lines, SQL_PERMISSIVE_RE),
      message: `Política SQL permisiva detectada; aplicar ${RLS_TEMPLATE_REL_PATH}`,
    });
  }
  if (SQL_BYPASSRLS_RE.test(cleaned)) {
    addFinding(findings, {
      ruleId: VIBE_RULE_RLS,
      severity: VIBE_SEVERITY_CRITICAL,
      file: rel,
      line: findMatchingLine(lines, SQL_BYPASSRLS_RE),
      message: 'Uso inseguro de BYPASSRLS detectado en definición SQL',
    });
  }
  const { enabled, forced } = collectSqlRlsTables(cleaned);
  for (const match of cleaned.matchAll(SQL_CREATE_PREFIX_RE)) {
    const startIdx = (match.index ?? 0) + match[0].length;
    const tableName = extractSqlTableToken(cleaned.slice(startIdx, startIdx + 160), [
      'IF',
      'NOT',
      'EXISTS',
    ]);
    if (tableName && (!enabled.has(tableName) || !forced.has(tableName))) {
      const lineNo = (cleaned.slice(0, match.index ?? 0).match(/\n/g) ?? []).length + 1;
      addFinding(findings, {
        ruleId: VIBE_RULE_RLS,
        severity: VIBE_SEVERITY_CRITICAL,
        file: rel,
        line: lineNo,
        message: `CREATE TABLE '${tableName}' sin ENABLE + FORCE ROW LEVEL SECURITY`,
      });
    }
  }
  scanSqlViewsForRls({ rel, rawText, cleaned, workspaceHasRls, findings });
}

interface NonTestCodeScanInput {
  readonly rel: string;
  readonly ext: string;
  readonly text: string;
  readonly lines: readonly string[];
  readonly maxLines: number;
  readonly findings: VibeFinding[];
}

const CLIENT_LAYER_PATH_RE = /(?:^|\/)(?:client|frontend|web|ui|components|pages|views)\//i;
const CLIENT_COMPOUND_FILE_RE = /\.(?:component\.ts|svelte\.[jt]s)$/i;

function isClientSourceFile(rel: string, ext: string): boolean {
  return (
    CLIENT_CODE_EXTENSIONS.has(ext) ||
    CLIENT_COMPOUND_FILE_RE.test(rel) ||
    CLIENT_LAYER_PATH_RE.test(rel)
  );
}

function findMutatingRouteLine(lines: readonly string[], text: string): number {
  const lineIdx = lines.findIndex((line) => MUTATING_ROUTE_PATTERNS.some((re) => re.test(line)));
  if (lineIdx !== -1) return lineIdx + 1;
  const objMatch = FASTIFY_MUTATING_ROUTE_OBJ_RE.exec(text);
  if (!objMatch) return -1;
  return text.slice(0, objMatch.index).split('\n').length;
}

const VIBE_USE_SERVER_DIRECTIVES = new Set([
  "'use server'",
  "'use server';",
  '"use server"',
  '"use server";',
]);

function hasVibeUseServerDirective(lines: readonly string[]): boolean {
  return lines.some((line) => {
    const commentIdx = line.indexOf('//');
    const codePart = (commentIdx === -1 ? line : line.slice(0, commentIdx)).trim();
    return VIBE_USE_SERVER_DIRECTIVES.has(codePart);
  });
}
const VIBE_EXPORT_FN_RES: readonly RegExp[] = [
  /^\s*export\s+async\s+function\s+([A-Za-z_$]\w*)\s*\(/,
  /^\s*export\s+function\s+([A-Za-z_$]\w*)\s*\(/,
  /^\s*export\s+const\s+([A-Za-z_$]\w*)\s*=\s*async\s*\(/,
  /^\s*export\s+const\s+([A-Za-z_$]\w*)\s*=\s*\(/,
];
const VIBE_PREAUTH_ACTION_RE =
  /^(?:login|signIn|signUp|register|logout|forgotPassword|resetPassword)/i;
const VIBE_SCHEMA_CALLS = ['.parse(', '.safeParse(', '.safeParseAsync(', '.parseAsync(', 'v.parse(', 'v.safeParse('];
const VIBE_SCHEMA_LIBS = ['zod', 'valibot', 'arktype', 'superstruct', ...VIBE_SCHEMA_CALLS];
const VIBE_SESSION_GUARDS = ['auth(', 'getServerSession', 'getUser(', 'verifySession', 'requireRole', 'requireSession', 'cookies('];
const VIBE_WEBHOOK_ROUTE_RE = /['"`][^'"`\r\n]{0,80}\/webhooks?\b/i;
const VIBE_WEBHOOK_PROVIDER_RE = /\b(?:stripe|svix|clerk)\b/i;
const VIBE_HMAC_MARKERS = [
  'constructEvent',
  'webhooks.verify',
  'timingSafeEqual',
  'createHmac',
  'hmac.compare_digest',
  'hmac.new',
  'verifyWebhook',
];

function extractVibeExportedFn(line: string): string | null {
  for (const re of VIBE_EXPORT_FN_RES) {
    const match = re.exec(line);
    if (match?.[1]) return match[1];
  }
  return null;
}

function sliceVibeFunctionBody(lines: readonly string[], startIdx: number): string {
  const out: string[] = [];
  let depth = 0;
  let opened = false;
  for (let i = startIdx; i < Math.min(lines.length, startIdx + 80); i += 1) {
    const cur = lines[i] ?? '';
    out.push(cur);
    for (const ch of cur) {
      if (ch === '{') {
        depth += 1;
        opened = true;
      } else if (ch === '}') {
        depth -= 1;
      }
    }
    if (opened && depth <= 0) break;
  }
  return out.join('\n');
}

function scanVibeUseServerActions(
  rel: string,
  text: string,
  lines: readonly string[],
  findings: VibeFinding[]
): void {
  if (!hasVibeUseServerDirective(lines)) return;
  const fileHasSchema = VIBE_SCHEMA_LIBS.some((m) => text.includes(m));
  for (const [idx, line] of lines.entries()) {
    const fnName = extractVibeExportedFn(line);
    if (!fnName) continue;
    const body = sliceVibeFunctionBody(lines, idx);
    const hasSchema = fileHasSchema && VIBE_SCHEMA_CALLS.some((m) => body.includes(m));
    const hasSession = VIBE_SESSION_GUARDS.some((m) => body.includes(m));
    const isPreAuth = VIBE_PREAUTH_ACTION_RE.test(fnName);
    if (!hasSchema) {
      addFinding(findings, {
        ruleId: VIBE_RULE_TYPE,
        severity: VIBE_SEVERITY_HIGH,
        file: rel,
        line: idx + 1,
        message: `Server Action '${fnName}' ('use server') sin validación Zod/esquema (SEC-RSC-01)`,
      });
    }
    if (!isPreAuth && !hasSession) {
      addFinding(findings, {
        ruleId: VIBE_RULE_TYPE,
        severity: VIBE_SEVERITY_HIGH,
        file: rel,
        line: idx + 1,
        message: `Server Action privada '${fnName}' ('use server') sin guardia de sesión/rol (SEC-RSC-01)`,
      });
    }
  }
}

function scanVibeWebhookHmac(
  rel: string,
  text: string,
  lines: readonly string[],
  findings: VibeFinding[]
): void {
  const isWebhookPath = /webhook/i.test(rel);
  const hasWebhookRoute = VIBE_WEBHOOK_ROUTE_RE.test(text);
  const hasProviderHandler =
    VIBE_WEBHOOK_PROVIDER_RE.test(text) && (isWebhookPath || /webhook/i.test(text));
  if (!isWebhookPath && !hasWebhookRoute && !hasProviderHandler) {
    return;
  }
  const hasVerification =
    VIBE_HMAC_MARKERS.some((m) => text.includes(m)) ||
    (text.includes('Webhook(') && text.includes('.verify('));
  if (hasVerification) return;
  const line = hasWebhookRoute ? findMatchingLine(lines, VIBE_WEBHOOK_ROUTE_RE) : 1;
  addFinding(findings, {
    ruleId: VIBE_RULE_SEC,
    severity: VIBE_SEVERITY_CRITICAL,
    file: rel,
    line,
    message:
      'Handler webhook sin verificación criptográfica de firma HMAC (constructEvent/webhooks.verify/timingSafeEqual/createHmac)',
  });
}

function scanNonTestCode(input: NonTestCodeScanInput): void {
  const { rel, ext, text, lines, maxLines, findings } = input;
  const isClient = isClientSourceFile(rel, ext);
  if (isClient && CLIENT_SERVICE_ROLE_RE.test(text)) {
    addFinding(findings, {
      ruleId: VIBE_RULE_RLS,
      severity: VIBE_SEVERITY_CRITICAL,
      file: rel,
      line: findMatchingLine(lines, CLIENT_SERVICE_ROLE_RE),
      message: 'Uso de service_role/supabaseAdmin en capa cliente',
    });
  }
  if (WEAK_TYPE_RE.test(text)) {
    addFinding(findings, {
      ruleId: VIBE_RULE_TYPE,
      severity: VIBE_SEVERITY_HIGH,
      file: rel,
      line: findMatchingLine(lines, WEAK_TYPE_RE),
      message: 'Escape de tipado estricto (: any / @ts-ignore / # type: ignore)',
    });
  }
  const mutatingLine = findMutatingRouteLine(lines, text);
  if (mutatingLine !== -1 && !IDEMPOTENCY_RE.test(text)) {
    addFinding(findings, {
      ruleId: VIBE_RULE_TYPE,
      severity: VIBE_SEVERITY_HIGH,
      file: rel,
      line: mutatingLine,
      message: 'Endpoint mutador sin verificación de cabecera Idempotency-Key',
    });
  }
  scanVibeUseServerActions(rel, text, lines, findings);
  scanVibeWebhookHmac(rel, text, lines, findings);
  if (lines.length > maxLines) {
    addFinding(findings, {
      ruleId: VIBE_RULE_ARCH,
      severity: VIBE_SEVERITY_MEDIUM,
      file: rel,
      line: 1,
      message: `Archivo monolítico (${lines.length} > ${maxLines} líneas); modularizar CC <= 5`,
    });
  }
}

function parseDockerFromSpec(line: string): { imageRef: string; alias?: string } | null {
  const trimmed = line.trimStart();
  if (trimmed.length < 6 || !/^FROM[ \t]/i.test(trimmed)) {
    return null;
  }
  const tokens = trimmed
    .slice(4)
    .trim()
    .split(/\s+/)
    .filter((t) => !t.startsWith('--'));
  const imageRef = tokens[0];
  if (!imageRef) return null;
  const alias = tokens.length >= 3 && tokens[1]?.toLowerCase() === 'as' ? tokens[2] : undefined;
  return { imageRef, alias };
}

function isUnpinnedDockerImage(imageRef: string, stageAliases: ReadonlySet<string>): boolean {
  const lower = imageRef.toLowerCase();
  if (lower === 'scratch' || stageAliases.has(lower) || imageRef.startsWith('$')) {
    return false;
  }
  if (DOCKER_FROM_LATEST_RE.test(lower)) {
    return true;
  }
  return !lower.includes('@sha256:');
}

function scanDockerfile(
  rel: string,
  lines: readonly string[],
  findings: VibeFinding[],
): void {
  const aliases = new Set<string>();
  let lastFromLine = 1;
  for (const [idx, line] of lines.entries()) {
    const spec = parseDockerFromSpec(line);
    if (!spec) continue;
    lastFromLine = idx + 1;
    if (isUnpinnedDockerImage(spec.imageRef, aliases)) {
      addFinding(findings, {
        ruleId: VIBE_RULE_QA,
        severity: VIBE_SEVERITY_HIGH,
        file: rel,
        line: lastFromLine,
        message: 'Dockerfile usa etiqueta mutable :latest o imagen sin digest @sha256',
      });
    }
    if (spec.alias) aliases.add(spec.alias.toLowerCase());
  }
  const stageUsers = lines
    .slice(lastFromLine - 1)
    .map((line, off) => ({ lineNo: lastFromLine + off, match: DOCKER_USER_LINE_RE.exec(line) }))
    .filter((entry) => entry.match !== null);
  const lastUser = stageUsers[stageUsers.length - 1];
  const lastUserVal = lastUser?.match?.[1] ?? '';
  if (!lastUser || DOCKER_ROOT_VALUE_RE.test(lastUserVal)) {
    addFinding(findings, {
      ruleId: VIBE_RULE_QA,
      severity: VIBE_SEVERITY_HIGH,
      file: rel,
      line: lastUser?.lineNo ?? lastFromLine,
      message: 'Dockerfile ejecuta como root o carece de directiva USER no-root',
    });
  }
}

function isEnvFile(baseName: string): boolean {
  return baseName === '.env' || (baseName.startsWith('.env.') && !baseName.endsWith('.example'));
}

interface ProcessSingleFileInput {
  readonly filePath: string;
  readonly targetReal: string;
  readonly gitignorePatterns: readonly string[];
  readonly maxLines: number;
  readonly workspaceHasRls: boolean;
  readonly findings: VibeFinding[];
  readonly envKeys: Set<string>;
  readonly stats: ScanCoverageStats;
}

function isScannableVibeFile(baseName: string, ext: string): boolean {
  if (isEnvFile(baseName) || ext === '.sql' || CODE_EXTENSIONS.has(ext)) {
    return true;
  }
  if (baseName.startsWith('tsconfig') && baseName.endsWith('.json')) {
    return true;
  }
  return baseName === 'Dockerfile' || baseName.startsWith('Dockerfile.');
}

function scanDecodedVibeFile(
  input: ProcessSingleFileInput,
  relPosix: string,
  baseName: string,
  ext: string
): void {
  const { filePath, gitignorePatterns, maxLines, findings, envKeys } = input;
  const isTest = isTestPath(relPosix);
  const text = fs.readFileSync(filePath, UTF8_ENCODING);
  const lines = text.split(/\r?\n/);

  if (isEnvFile(baseName)) {
    const envIgnored = isEnvFileIgnored(relPosix, baseName, gitignorePatterns);
    scanEnvLines({ rel: relPosix, lines, envIgnored, findings, envKeys });
  } else if (ext === '.sql') {
    scanSqlFile(relPosix, text, findings, input.workspaceHasRls);
  } else if (CODE_EXTENSIONS.has(ext)) {
    if (FIXED_WAIT_RE.test(text)) {
      addFinding(findings, {
        ruleId: VIBE_RULE_QA,
        severity: VIBE_SEVERITY_HIGH,
        file: relPosix,
        line: findMatchingLine(lines, FIXED_WAIT_RE),
        message: 'Espera fija bloqueante detectada (waitForTimeout/sleep); usar espera por condición',
      });
    }
    if (!isTest) {
      scanSourceSecrets(relPosix, lines, findings);
      scanNonTestCode({ rel: relPosix, ext, text, lines, maxLines, findings });
    }
  } else if (baseName.startsWith('tsconfig') && baseName.endsWith('.json') && TS_STRICT_FALSE_RE.test(text)) {
    addFinding(findings, {
      ruleId: VIBE_RULE_TYPE,
      severity: VIBE_SEVERITY_HIGH,
      file: relPosix,
      line: findMatchingLine(lines, TS_STRICT_FALSE_RE),
      message: 'tsconfig con strict=false; habilitar strict: true',
    });
  } else if (baseName === 'Dockerfile' || baseName.startsWith('Dockerfile.')) {
    scanDockerfile(relPosix, lines, findings);
  }
}

function processSingleFile(input: ProcessSingleFileInput): boolean {
  const { filePath, targetReal, stats } = input;
  const relPosix = path.relative(targetReal, filePath).split(path.sep).join('/');
  const baseName = path.basename(filePath);
  const ext = path.extname(filePath);
  if (ext === '.sql') {
    stats.sqlFileCount += 1;
  }
  if (isScannableVibeFile(baseName, ext)) {
    scanDecodedVibeFile(input, relPosix, baseName, ext);
  } else {
    stats.skippedNonScannableCount += 1;
  }
  return isTestPath(relPosix);
}

function loadRlsTemplateContent(workspaceRoot: string, templatePath?: string): string {
  const candidates = [
    ...(templatePath ? [path.resolve(templatePath)] : []),
    path.resolve(workspaceRoot, RLS_TEMPLATE_REL_PATH),
    path.resolve(workspaceRoot, RLS_TEMPLATE_ROOT_REL_PATH),
    path.resolve(import.meta.dirname, '..', '..', '..', RLS_TEMPLATE_REL_PATH),
    `/${RLS_TEMPLATE_REL_PATH}`,
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      return fs.readFileSync(candidate, UTF8_ENCODING);
    }
  }
  return EMBEDDED_RLS_TEMPLATE;
}

function writeIfAbsent(
  destPath: string,
  content: string,
  written: string[],
  skipped: string[],
): void {
  const existing = fs.lstatSync(destPath, { throwIfNoEntry: false });
  if (existing !== undefined) {
    if (existing.isSymbolicLink()) {
      throw new Error(`Symlink rechazado por seguridad en destino de remediación: ${destPath}`);
    }
    skipped.push(destPath);
    return;
  }
  const dir = path.dirname(destPath);
  const tmpPath = path.join(dir, `.${path.basename(destPath)}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`);
  fs.writeFileSync(tmpPath, content, { encoding: UTF8_ENCODING, mode: 0o644, flag: 'wx' });
  fs.renameSync(tmpPath, destPath);
  written.push(destPath);
}

interface RemediationBundleInput {
  readonly outDir: string;
  readonly targetReal: string;
  readonly workspaceRoot: string;
  readonly envKeys: ReadonlySet<string>;
  readonly score: number;
  readonly verdict: VibeVerdict;
  readonly findings: readonly VibeFinding[];
  readonly notChecked: readonly string[];
  readonly templatePath?: string;
}

function emitRemediationBundle(
  input: RemediationBundleInput,
): { readonly writtenFiles: string[]; readonly skippedExistingFiles: string[] } {
  const { outDir, targetReal, workspaceRoot, envKeys, score, verdict, findings, notChecked, templatePath } =
    input;
  fs.mkdirSync(outDir, { recursive: true });
  const writtenFiles: string[] = [];
  const skippedExistingFiles: string[] = [];

  writeIfAbsent(
    path.join(outDir, 'rls_hardening.sql'),
    loadRlsTemplateContent(workspaceRoot, templatePath),
    writtenFiles,
    skippedExistingFiles,
  );
  const sortedKeys =
    envKeys.size > 0
      ? Array.from(envKeys).sort((a, b) => a.localeCompare(b))
      : [...DEFAULT_ENV_KEYS];
  const envExample = sortedKeys.map((key) => `${key}=<CHANGE_ME_IN_VAULT>\n`).join('');
  writeIfAbsent(path.join(outDir, '.env.example'), envExample, writtenFiles, skippedExistingFiles);
  writeIfAbsent(
    path.join(outDir, 'RESCUE_PLAN.md'),
    buildRescuePlanMarkdown({
      targetReal,
      score,
      verdict,
      rlsTemplateRelPath: RLS_TEMPLATE_REL_PATH,
      findings,
      notChecked,
    }),
    writtenFiles,
    skippedExistingFiles,
  );
  return { writtenFiles, skippedExistingFiles };
}

function computeSummary(findings: readonly VibeFinding[]): {
  readonly counts: AuditVibeCounts;
  readonly score: number;
  readonly verdict: VibeVerdict;
} {
  let critical = 0;
  let high = 0;
  let medium = 0;
  for (const item of findings) {
    if (item.severity === VIBE_SEVERITY_CRITICAL) {
      critical += 1;
    } else if (item.severity === VIBE_SEVERITY_HIGH) {
      high += 1;
    } else {
      medium += 1;
    }
  }
  const penalty = critical * 25 + high * 12 + medium * 5;
  const score = Math.max(0, 100 - penalty);
  const verdict: VibeVerdict =
    critical === 0 && high === 0 && score >= 90 ? VIBE_VERDICT_READY : VIBE_VERDICT_RESCUE;
  return { counts: { critical, high, medium }, score, verdict };
}

function buildSecurityErrorResult(
  rawTarget: string,
  dryRun: boolean,
  err: unknown,
): AuditVibePrototypeResult {
  const detail = redactVibeSecrets(err instanceof Error ? err.message : String(err));
  return {
    targetDir: rawTarget,
    dryRun,
    score: 0,
    verdict: VIBE_VERDICT_RESCUE,
    counts: { critical: 1, high: 0, medium: 0 },
    rlsTemplate: RLS_TEMPLATE_REL_PATH,
    findings: [],
    writtenFiles: [],
    skippedExistingFiles: [],
    notChecked: ['Static prototype scan aborted due to path/input security validation error'],
    hasSecurityOrInputError: true,
    summary: `❌ [VIBE-RESCUE] ERROR_DE_SEGURIDAD: ${detail}`,
  };
}

const JS_LOCKFILES = ['pnpm-lock.yaml', 'package-lock.json', 'yarn.lock', 'bun.lock', 'bun.lockb'] as const;
const PY_LOCKFILES = ['uv.lock', 'poetry.lock', 'pdm.lock', 'Pipfile.lock'] as const;
const PACKAGE_JSON_NAME = 'package.json';

function scanDependencyVersionEntries(
  deps: Record<string, unknown>,
  lines: readonly string[],
  findings: VibeFinding[]
): void {
  for (const [pkgName, ver] of Object.entries(deps)) {
    if (typeof ver !== 'string') continue;
    const cleanVer = ver.trim().toLowerCase();
    if (cleanVer !== '*' && cleanVer !== 'latest' && cleanVer !== '') continue;
    const lineIdx = lines.findIndex((l) => l.includes(`"${pkgName}"`));
    addFinding(findings, {
      ruleId: VIBE_RULE_QA,
      severity: VIBE_SEVERITY_HIGH,
      file: PACKAGE_JSON_NAME,
      line: Math.max(1, lineIdx + 1),
      message: `Dependencia no fijada '${pkgName}': '${ver}' (* o latest prohibido; riesgo de slopsquatting/supply-chain)`,
    });
  }
}

function scanPackageJsonDependencies(pkgPath: string, findings: VibeFinding[]): void {
  try {
    const raw = fs.readFileSync(pkgPath, UTF8_ENCODING);
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    const lines = raw.split(/\r?\n/);
    for (const section of ['dependencies', 'devDependencies']) {
      const deps = parsed[section];
      if (deps && typeof deps === 'object' && !Array.isArray(deps)) {
        scanDependencyVersionEntries(deps as Record<string, unknown>, lines, findings);
      }
    }
  } catch {
    // Malformed package.json is handled elsewhere without crashing vibe scan
  }
}

function scanWorkspaceSupplyChainLockfiles(targetReal: string, findings: VibeFinding[]): void {
  const pkgPath = path.join(targetReal, PACKAGE_JSON_NAME);
  if (fs.existsSync(pkgPath) && fs.statSync(pkgPath).isFile()) {
    scanPackageJsonDependencies(pkgPath, findings);
    const hasJsLock = JS_LOCKFILES.some((lf) => fs.existsSync(path.join(targetReal, lf)));
    if (!hasJsLock) {
      addFinding(findings, {
        ruleId: VIBE_RULE_QA,
        severity: VIBE_SEVERITY_HIGH,
        file: PACKAGE_JSON_NAME,
        line: 1,
        message:
          'Ausencia de lockfile (pnpm-lock.yaml/package-lock.json/yarn.lock/bun.lock) en proyecto JS/TS (anti-slopsquatting)',
      });
    }
  }
  const pyPath = path.join(targetReal, 'pyproject.toml');
  if (fs.existsSync(pyPath) && fs.statSync(pyPath).isFile()) {
    const hasPyLock = PY_LOCKFILES.some((lf) => fs.existsSync(path.join(targetReal, lf)));
    if (!hasPyLock) {
      addFinding(findings, {
        ruleId: VIBE_RULE_QA,
        severity: VIBE_SEVERITY_HIGH,
        file: 'pyproject.toml',
        line: 1,
        message:
          'Ausencia de lockfile Python (uv.lock/poetry.lock/pdm.lock) en proyecto con pyproject.toml (anti-slopsquatting)',
      });
    }
  }
}

function detectWorkspaceHasRlsSql(files: readonly string[]): boolean {
  for (const fpath of files) {
    if (path.extname(fpath) !== '.sql') continue;
    try {
      const content = fs.readFileSync(fpath, UTF8_ENCODING);
      if (SQL_MULTI_TENANT_RE.test(content)) return true;
    } catch {
      // skip unreadable file
    }
  }
  return false;
}

function scanPrototypeFiles(
  targetReal: string,
  emitDir: string | undefined,
  maxLines: number
): {
  readonly findings: VibeFinding[];
  readonly envKeys: Set<string>;
  readonly stats: ScanCoverageStats;
} {
  const findings: VibeFinding[] = [];
  const envKeys = new Set<string>();
  const gitignorePatterns = readGitignorePatterns(targetReal);
  const { files, stats } = collectFiles(targetReal, emitDir);
  const workspaceHasRls = detectWorkspaceHasRlsSql(files);
  let hasAnyTest = false;
  for (const fpath of files) {
    if (
      processSingleFile({
        filePath: fpath,
        targetReal,
        gitignorePatterns,
        maxLines,
        workspaceHasRls,
        findings,
        envKeys,
        stats,
      })
    ) {
      hasAnyTest = true;
    }
  }
  scanWorkspaceSupplyChainLockfiles(targetReal, findings);
  if (!hasAnyTest) {
    addFinding(findings, {
      ruleId: VIBE_RULE_QA,
      severity: VIBE_SEVERITY_HIGH,
      file: '.',
      line: 1,
      message: 'Cero archivos de prueba detectados; exigir >= 95% cobertura en Docker no-root',
    });
  }
  return { findings, envKeys, stats };
}

function resolveRequestedRemediationSubdir(
  remediationSubdir: string | undefined,
  dryRun: boolean
): string | undefined {
  if (remediationSubdir !== undefined) {
    return remediationSubdir;
  }
  return dryRun ? undefined : 'qa11x-rescue';
}

export function auditVibePrototype(
  args: AuditVibePrototypeArgs = {},
  options: AuditVibePrototypeOptions = {},
): AuditVibePrototypeResult {
  const dryRun = args.dryRun ?? true;
  const maxLines = args.maxLines ?? DEFAULT_MAX_LINES;
  const workspaceRoot = options.workspaceRoot ?? args.workspaceRoot ?? process.cwd();
  const rawTarget = args.targetDir ?? '.';

  if (!Number.isFinite(maxLines) || maxLines <= 0) {
    return buildSecurityErrorResult(
      rawTarget,
      dryRun,
      new Error(`maxLines inválido: ${String(maxLines)}`),
    );
  }

  let targetReal: string;
  let emitDir: string | undefined;
  try {
    targetReal = resolveContainedTargetDir(rawTarget, workspaceRoot);
    const requestedSubdir = resolveRequestedRemediationSubdir(args.remediationSubdir, dryRun);
    if (requestedSubdir !== undefined) {
      emitDir = resolveContainedSubdir(requestedSubdir, targetReal);
    }
  } catch (err: unknown) {
    return buildSecurityErrorResult(rawTarget, dryRun, err);
  }

  const { findings, envKeys, stats } = scanPrototypeFiles(targetReal, emitDir, maxLines);
  const notChecked = buildNotCheckedItems(stats, dryRun);

  const { counts, score, verdict } = computeSummary(findings);
  const emitted =
    !dryRun && emitDir !== undefined
      ? emitRemediationBundle({
          outDir: emitDir,
          targetReal,
          workspaceRoot,
          envKeys,
          score,
          verdict,
          findings,
          notChecked,
          templatePath: options.templatePath,
        })
      : { writtenFiles: [], skippedExistingFiles: [] };

  return {
    targetDir: targetReal,
    dryRun,
    score,
    verdict,
    counts,
    rlsTemplate: RLS_TEMPLATE_REL_PATH,
    findings,
    writtenFiles: emitted.writtenFiles,
    skippedExistingFiles: emitted.skippedExistingFiles,
    notChecked,
    hasSecurityOrInputError: false,
    summary: formatVibeSummary({
      verdict,
      score,
      dryRun,
      rlsTemplateRelPath: RLS_TEMPLATE_REL_PATH,
      counts,
      findings,
      writtenFiles: emitted.writtenFiles,
      skippedExistingFiles: emitted.skippedExistingFiles,
      notChecked,
    }),
  };
}

export function handleAuditVibePrototype(
  args: AuditVibePrototypeArgs = {},
  options: AuditVibePrototypeOptions = {},
): CallToolResult {
  const result = auditVibePrototype(args, options);
  const isError =
    result.hasSecurityOrInputError ||
    (Boolean(args.enforce) && result.verdict === VIBE_VERDICT_RESCUE);
  return {
    isError,
    content: [{ type: 'text', text: result.summary }],
    structuredContent: JSON.parse(JSON.stringify(result)) as Record<string, unknown>,
  };
}
