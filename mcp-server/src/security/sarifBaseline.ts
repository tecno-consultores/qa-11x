// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import type { SecurityFinding } from '../types.js';
import {
  computeSarifPrimaryLocationLineHash,
  normalizeArtifactUri,
} from './sarifHash.js';
import { redactPiiAndSecrets } from './promptGuard.js';

export const SARIF_BASELINE_SCHEMA_VERSION = '1.0';
export const DEFAULT_SARIF_BASELINE_REL = '.agents/sarif-baseline.json';
export const MAX_BASELINE_TTL_DAYS = 90;
export const MAX_BASELINE_TTL_MS = MAX_BASELINE_TTL_DAYS * 86_400_000;
export const MIN_BASELINE_REASON_LENGTH = 8;

export const BASELINE_DIAG_INVALID = 'QA-BASELINE-INVALID';
export const BASELINE_DIAG_FORBIDDEN = 'QA-BASELINE-FORBIDDEN';
export const BASELINE_DIAG_EXPIRED = 'QA-BASELINE-EXPIRED';

const OPS_SECRET_RULE = 'OPS-SEC-001';
const FORBIDDEN_BASELINE_RULES = new Set([
  'SEC-03',
  'SEC-04',
  'SEC-06',
  'SEC-10',
  'SEC-12',
  'SEC-13',
  'SEC-17',
  'SEC-CI-INJECT-01',
  'SEC-FAIL-CLOSED-HTTP',
  OPS_SECRET_RULE,
]);
const CRITICAL_SECRET_EXACT_RULES = new Set([OPS_SECRET_RULE]);
const CRITICAL_SECRET_PREFIXES = ['GITLEAKS', 'TRUFFLEHOG'] as const;
const FORBIDDEN_BASELINE_SEVERITIES = new Set(['CRITICAL']);
const ALLOWED_BASELINE_SEVERITIES = new Set(['HIGH', 'MEDIUM', 'LOW']);

export function isForbiddenSuppressionRule(ruleId: string, severity: string): boolean {
  const upperRule = ruleId.trim().toUpperCase();
  const upperSev = severity.trim().toUpperCase();
  if (FORBIDDEN_BASELINE_SEVERITIES.has(upperSev)) {
    return true;
  }
  if (FORBIDDEN_BASELINE_RULES.has(upperRule) || CRITICAL_SECRET_EXACT_RULES.has(upperRule)) {
    return true;
  }
  return CRITICAL_SECRET_PREFIXES.some((prefix) => upperRule.startsWith(prefix));
}
const HEX64_RE = /^[0-9a-f]{64}$/;
const ISO_BASE_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/;
const ISO_FRAC_RE = /^\.\d{1,9}/;
const ISO_TZ_SUFFIX_RE = /^(?:Z|[+-]\d{2}:\d{2})$/;
const ROOT_KEYS = new Set(['schema_version', 'entries']);
const ENTRY_KEYS = new Set([
  'fingerprint',
  'rule_id',
  'severity',
  'owner',
  'reason',
  'created_at',
  'expires_at',
]);

export interface SarifBaselineEntry {
  readonly fingerprint: string;
  readonly rule_id: string;
  readonly severity: 'HIGH' | 'MEDIUM' | 'LOW';
  readonly owner: string;
  readonly reason: string;
  readonly created_at: string;
  readonly expires_at: string;
}

export interface SarifBaselineSummary {
  readonly present: boolean;
  readonly valid: boolean;
  readonly baselined_count: number;
  readonly resolved_count: number;
  readonly resolved_fingerprints: string[];
  readonly diagnostics: string[];
}

export interface SarifBaselineOutcome {
  readonly present: boolean;
  readonly activeFindings: SecurityFinding[];
  readonly baselinedFindings: SecurityFinding[];
  readonly summary?: SarifBaselineSummary;
}

interface BaselineEvalCtx {
  readonly nowMs: number;
  readonly relPath: string;
}

interface EntryCheckResult {
  readonly entry?: SarifBaselineEntry;
  readonly active: boolean;
  readonly diagFindings: SecurityFinding[];
  readonly diags: string[];
}

function extractRuleIdTokens(ruleId: string): string[] {
  const upper = ruleId.trim().toUpperCase();
  const parts = upper
    .split(':')
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
  return [upper, ...parts];
}

export function isCriticalSecretRule(ruleId: string): boolean {
  return extractRuleIdTokens(ruleId).some(
    (token) =>
      CRITICAL_SECRET_EXACT_RULES.has(token) ||
      CRITICAL_SECRET_PREFIXES.some((prefix) => token.startsWith(prefix))
  );
}

export function isForbiddenBaselineRule(ruleId: string): boolean {
  if (isCriticalSecretRule(ruleId)) return true;
  return extractRuleIdTokens(ruleId).some((token) => FORBIDDEN_BASELINE_RULES.has(token));
}

function isCriticalSecretFinding(finding: SecurityFinding): boolean {
  if (isCriticalSecretRule(finding.rule_id)) return true;
  return typeof finding.source === 'string' && isCriticalSecretRule(finding.source);
}

function normalizeFindingPolicySeverity(finding: SecurityFinding): SecurityFinding {
  if (finding.severity !== 'CRITICAL' && isCriticalSecretFinding(finding)) {
    return { ...finding, severity: 'CRITICAL' };
  }
  return finding;
}

function makeDiagnosticFinding(
  code: string,
  message: string,
  relPath: string
): SecurityFinding {
  return {
    rule_id: code,
    severity: code === BASELINE_DIAG_FORBIDDEN ? 'CRITICAL' : 'HIGH',
    confidence: 'HIGH',
    source: 'sarif-baseline',
    stig_owasp_ref: 'QA-11X Day-1 Brownfield SARIF Baseline Governance (M45)',
    file: relPath,
    line: 1,
    message: redactPiiAndSecrets(message),
    remediation:
      'Fix or remove invalid, forbidden (CRITICAL/SEC-03/SEC-04/SEC-06/SEC-10/gitleaks*/trufflehog*/OPS-SEC-001), or expired (>90d) entries in .agents/sarif-baseline.json.',
  };
}

function failEntry(code: string, msg: string, relPath: string): EntryCheckResult {
  return {
    active: false,
    diagFindings: [makeDiagnosticFinding(code, msg, relPath)],
    diags: [msg],
  };
}

function skipWs(src: string, idx: number): number {
  let cursor = idx;
  while (cursor < src.length && /\s/.test(src.charAt(cursor))) cursor += 1;
  return cursor;
}

function scanJsonStringEnd(src: string, start: number): number {
  let cursor = start + 1;
  while (src.charAt(cursor) !== '"') {
    cursor += src.charAt(cursor) === '\\' ? 2 : 1;
  }
  return cursor + 1;
}

function scanJsonValue(src: string, idx: number): number {
  const pos = skipWs(src, idx);
  const ch = src.charAt(pos);
  if (ch === '{') return scanJsonObjectForDuplicates(src, pos);
  if (ch === '[') return scanJsonArrayForDuplicates(src, pos);
  if (ch === '"') return scanJsonStringEnd(src, pos);
  let cursor = pos;
  while (cursor < src.length && !/[\s,\]}]/.test(src.charAt(cursor))) cursor += 1;
  return cursor;
}

function scanJsonArrayForDuplicates(src: string, start: number): number {
  let cursor = skipWs(src, start + 1);
  while (src.charAt(cursor) !== ']') {
    cursor = skipWs(src, scanJsonValue(src, cursor));
    if (src.charAt(cursor) === ',') cursor = skipWs(src, cursor + 1);
  }
  return cursor + 1;
}

function readNextObjectMember(src: string, start: number, seen: Set<string>): number {
  const keyEnd = scanJsonStringEnd(src, start);
  const key = JSON.parse(src.slice(start, keyEnd)) as string;
  if (seen.has(key)) throw new Error(`Duplicate JSON key detected: ${key}`);
  seen.add(key);
  const colonPos = skipWs(src, keyEnd);
  return skipWs(src, scanJsonValue(src, colonPos + 1));
}

function scanJsonObjectForDuplicates(src: string, start: number): number {
  let cursor = skipWs(src, start + 1);
  const seen = new Set<string>();
  while (src.charAt(cursor) !== '}') {
    cursor = readNextObjectMember(src, cursor, seen);
    if (src.charAt(cursor) === ',') cursor = skipWs(src, cursor + 1);
  }
  return cursor + 1;
}

function parseJsonStrictObject(rawText: string): Record<string, unknown> {
  const parsed: unknown = JSON.parse(rawText);
  scanJsonValue(rawText, 0);
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('Baseline JSON root must be an object');
  }
  return parsed as Record<string, unknown>;
}

function hasValidIsoUtcShape(text: string): boolean {
  if (!ISO_BASE_RE.test(text)) return false;
  let rest = text.slice(19);
  const frac = ISO_FRAC_RE.exec(rest);
  if (frac) rest = rest.slice(frac[0].length);
  return ISO_TZ_SUFFIX_RE.test(rest);
}

function parseIsoUtcMs(raw: unknown): number | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!hasValidIsoUtcShape(trimmed)) return null;
  const ms = Date.parse(trimmed);
  return Number.isFinite(ms) ? ms : null;
}

function collectInvalidFieldReasons(obj: Record<string, unknown>): string[] {
  const reasons: string[] = [];
  if (typeof obj.fingerprint !== 'string' || !HEX64_RE.test(obj.fingerprint)) {
    reasons.push('fingerprint must be 64-hex');
  }
  if (typeof obj.rule_id !== 'string' || !obj.rule_id.trim()) {
    reasons.push('rule_id must be non-empty');
  }
  if (typeof obj.owner !== 'string' || !obj.owner.trim()) {
    reasons.push('owner must be non-empty');
  }
  if (typeof obj.reason !== 'string' || obj.reason.trim().length < MIN_BASELINE_REASON_LENGTH) {
    reasons.push(`reason must be >= ${MIN_BASELINE_REASON_LENGTH} chars`);
  }
  return reasons;
}

function asSafeString(val: unknown): string {
  if (typeof val === 'string') return val;
  if (typeof val === 'number' || typeof val === 'boolean') return String(val);
  return '';
}

function collectPolicyViolations(
  obj: Record<string, unknown>,
  createdMs: number,
  expiresMs: number
): string[] {
  const sev = asSafeString(obj.severity).trim().toUpperCase();
  const ruleUpper = asSafeString(obj.rule_id).trim().toUpperCase();
  const violations: string[] = [];
  if (FORBIDDEN_BASELINE_SEVERITIES.has(sev) || !ALLOWED_BASELINE_SEVERITIES.has(sev)) {
    violations.push(`forbidden severity '${sev}'`);
  }
  if (isForbiddenBaselineRule(ruleUpper)) {
    violations.push(`forbidden rule '${ruleUpper}'`);
  }
  const ttlMs = expiresMs - createdMs;
  if (ttlMs <= 0 || ttlMs > MAX_BASELINE_TTL_MS) {
    violations.push(`TTL must be > 0 and <= ${MAX_BASELINE_TTL_DAYS} days`);
  }
  return violations;
}

function buildEntryFromObject(obj: Record<string, unknown>): SarifBaselineEntry {
  return {
    fingerprint: asSafeString(obj.fingerprint),
    rule_id: asSafeString(obj.rule_id).trim(),
    severity: asSafeString(obj.severity).trim().toUpperCase() as 'HIGH' | 'MEDIUM' | 'LOW',
    owner: asSafeString(obj.owner).trim(),
    reason: asSafeString(obj.reason).trim(),
    created_at: asSafeString(obj.created_at).trim(),
    expires_at: asSafeString(obj.expires_at).trim(),
  };
}

function validateBaselineEntryFields(
  obj: Record<string, unknown>,
  idx: number,
  ctx: BaselineEvalCtx
): EntryCheckResult {
  const invalidReasons = collectInvalidFieldReasons(obj);
  const createdMs = parseIsoUtcMs(obj.created_at);
  const expiresMs = parseIsoUtcMs(obj.expires_at);
  if (createdMs === null || expiresMs === null) {
    invalidReasons.push('invalid ISO-8601 UTC date');
  }
  if (invalidReasons.length > 0) {
    return failEntry(
      BASELINE_DIAG_INVALID,
      `entries[${idx}] invalid: ${invalidReasons.join('; ')}`,
      ctx.relPath
    );
  }
  const violations = collectPolicyViolations(obj, createdMs as number, expiresMs as number);
  if (violations.length > 0) {
    return failEntry(
      BASELINE_DIAG_FORBIDDEN,
      `entries[${idx}] policy violation: ${violations.join('; ')}`,
      ctx.relPath
    );
  }
  const entry = buildEntryFromObject(obj);
  if (ctx.nowMs > (expiresMs as number)) {
    const msg = `Baseline entry ${entry.rule_id} (${entry.fingerprint.slice(0, 12)}) expired at ${entry.expires_at}`;
    return {
      entry,
      active: false,
      diagFindings: [makeDiagnosticFinding(BASELINE_DIAG_EXPIRED, msg, ctx.relPath)],
      diags: [msg],
    };
  }
  return { entry, active: true, diagFindings: [], diags: [] };
}

function validateBaselineEntry(
  raw: unknown,
  idx: number,
  ctx: BaselineEvalCtx
): EntryCheckResult {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return failEntry(BASELINE_DIAG_INVALID, `entries[${idx}] must be an object`, ctx.relPath);
  }
  const obj = raw as Record<string, unknown>;
  const extras = Object.keys(obj).filter((k) => !ENTRY_KEYS.has(k));
  const missing = [...ENTRY_KEYS].filter((k) => !(k in obj));
  if (extras.length > 0 || missing.length > 0) {
    const msg = `entries[${idx}] schema mismatch (missing=${missing.join(',')}, extra=${extras.join(',')})`;
    return failEntry(BASELINE_DIAG_INVALID, msg, ctx.relPath);
  }
  return validateBaselineEntryFields(obj, idx, ctx);
}

function hasBaselineSymlinkSegment(projectPath: string, relPath: string): boolean {
  const parts = relPath.split('/').filter((p) => p && p !== '.');
  let cursor = projectPath;
  for (const part of parts) {
    cursor = path.join(cursor, part);
    try {
      if (fs.lstatSync(cursor).isSymbolicLink()) return true;
    } catch {
      return false;
    }
  }
  return false;
}

function resolveContainedBaselinePath(projectPath: string, relPath: string): string {
  const cleaned = relPath.normalize('NFKC').trim();
  if (!cleaned || cleaned.includes('\0') || path.isAbsolute(cleaned)) {
    throw new Error(`[SEC-PATH-01] Invalid baseline relative path: ${relPath}`);
  }
  if (cleaned.split(/[/\\]+/).includes('..')) {
    throw new Error(`[SEC-PATH-01] Traversal segment rejected: ${relPath}`);
  }
  const resolvedBase = path.resolve(projectPath);
  return path.resolve(resolvedBase, cleaned);
}

function loadBaselineFile(
  projectPath: string,
  relPath: string
): { exists: boolean; doc?: Record<string, unknown>; error?: string } {
  if (hasBaselineSymlinkSegment(projectPath, relPath)) {
    return { exists: true, error: `SEC-PATH-01 symlink rejected: ${relPath}` };
  }
  let safePath: string;
  try {
    safePath = resolveContainedBaselinePath(projectPath, relPath);
  } catch (err) {
    return { exists: true, error: err instanceof Error ? err.message : String(err) };
  }
  if (!fs.existsSync(safePath)) {
    return { exists: false };
  }
  try {
    return { exists: true, doc: parseJsonStrictObject(fs.readFileSync(safePath, 'utf8')) };
  } catch (err) {
    return { exists: true, error: err instanceof Error ? err.message : String(err) };
  }
}

function validateRootDoc(
  doc: Record<string, unknown>,
  relPath: string
): { diags: string[]; diagFindings: SecurityFinding[] } {
  const diags: string[] = [];
  const diagFindings: SecurityFinding[] = [];
  const pushInvalid = (msg: string): void => {
    diags.push(msg);
    diagFindings.push(makeDiagnosticFinding(BASELINE_DIAG_INVALID, msg, relPath));
  };
  const extras = Object.keys(doc).filter((k) => !ROOT_KEYS.has(k));
  if (extras.length > 0) pushInvalid(`Unexpected root keys: ${extras.join(', ')}`);
  if (doc.schema_version !== SARIF_BASELINE_SCHEMA_VERSION) {
    pushInvalid(`Unsupported schema_version: ${asSafeString(doc.schema_version)}`);
  }
  if (!Array.isArray(doc.entries)) pushInvalid("Root field 'entries' must be an array");
  return { diags, diagFindings };
}

function collectEntries(
  rawEntries: unknown[],
  ctx: BaselineEvalCtx
): {
  entries: SarifBaselineEntry[];
  activeMap: Map<string, SarifBaselineEntry>;
  diags: string[];
  diagFindings: SecurityFinding[];
} {
  const entries: SarifBaselineEntry[] = [];
  const activeMap = new Map<string, SarifBaselineEntry>();
  const seen = new Set<string>();
  const diags: string[] = [];
  const diagFindings: SecurityFinding[] = [];

  for (const [idx, item] of rawEntries.entries()) {
    const res = validateBaselineEntry(item, idx, ctx);
    diags.push(...res.diags);
    diagFindings.push(...res.diagFindings);
    if (!res.entry) continue;
    if (seen.has(res.entry.fingerprint)) {
      const msg = `Duplicate fingerprint in baseline: ${res.entry.fingerprint}`;
      diags.push(msg);
      diagFindings.push(makeDiagnosticFinding(BASELINE_DIAG_INVALID, msg, ctx.relPath));
      continue;
    }
    seen.add(res.entry.fingerprint);
    entries.push(res.entry);
    if (res.active) activeMap.set(res.entry.fingerprint, res.entry);
  }
  return { entries, activeMap, diags, diagFindings };
}

function invalidBaselineOutcome(
  findings: readonly SecurityFinding[],
  diagFindings: readonly SecurityFinding[],
  diags: readonly string[]
): SarifBaselineOutcome {
  return {
    present: true,
    activeFindings: [...diagFindings, ...findings],
    baselinedFindings: [],
    summary: {
      present: true,
      valid: false,
      baselined_count: 0,
      resolved_count: 0,
      resolved_fingerprints: [],
      diagnostics: [...diags],
    },
  };
}

function isForbiddenActiveFinding(finding: SecurityFinding): boolean {
  return (
    FORBIDDEN_BASELINE_SEVERITIES.has(finding.severity) ||
    isCriticalSecretFinding(finding) ||
    isForbiddenBaselineRule(finding.rule_id)
  );
}

function partitionFindingsAgainstBaseline(
  findings: readonly SecurityFinding[],
  rawEntries: unknown[],
  ctx: BaselineEvalCtx
): SarifBaselineOutcome {
  const { entries, activeMap, diags, diagFindings } = collectEntries(rawEntries, ctx);
  const activeFindings: SecurityFinding[] = [...diagFindings];
  const baselinedFindings: SecurityFinding[] = [];
  const seenActiveFps = new Set<string>();

  for (const finding of findings) {
    const fp = computeFindingFingerprint(finding);
    seenActiveFps.add(fp);
    if (!activeMap.has(fp)) {
      activeFindings.push(finding);
      continue;
    }
    if (isForbiddenActiveFinding(finding)) {
      const msg = `Cannot baseline active ${finding.severity} finding ${finding.rule_id}`;
      diags.push(msg);
      activeFindings.push(makeDiagnosticFinding(BASELINE_DIAG_FORBIDDEN, msg, ctx.relPath));
      activeFindings.push(finding);
      continue;
    }
    baselinedFindings.push(finding);
  }

  const resolvedFingerprints = entries
    .filter((entry) => !seenActiveFps.has(entry.fingerprint))
    .map((entry) => entry.fingerprint);

  return {
    present: true,
    activeFindings,
    baselinedFindings,
    summary: {
      present: true,
      valid: diags.length === 0,
      baselined_count: baselinedFindings.length,
      resolved_count: resolvedFingerprints.length,
      resolved_fingerprints: resolvedFingerprints,
      diagnostics: diags,
    },
  };
}

export function computeFindingFingerprint(finding: SecurityFinding): string {
  if (finding.fingerprint && HEX64_RE.test(finding.fingerprint)) {
    return finding.fingerprint;
  }
  return computeSarifPrimaryLocationLineHash(
    finding.rule_id,
    normalizeArtifactUri(finding.file),
    finding.line
  );
}

export function applySarifBaseline(
  projectPath: string,
  findings: readonly SecurityFinding[],
  referenceDate?: Date,
  relPath: string = DEFAULT_SARIF_BASELINE_REL
): SarifBaselineOutcome {
  const normalizedFindings = findings.map(normalizeFindingPolicySeverity);
  const loaded = loadBaselineFile(projectPath, relPath);
  if (!loaded.exists) {
    return { present: false, activeFindings: normalizedFindings, baselinedFindings: [] };
  }
  if (loaded.error || !loaded.doc) {
    const msg = loaded.error ?? 'Malformed baseline file';
    return invalidBaselineOutcome(
      normalizedFindings,
      [makeDiagnosticFinding(BASELINE_DIAG_INVALID, msg, relPath)],
      [msg]
    );
  }
  const rootCheck = validateRootDoc(loaded.doc, relPath);
  if (rootCheck.diags.length > 0) {
    return invalidBaselineOutcome(normalizedFindings, rootCheck.diagFindings, rootCheck.diags);
  }
  return partitionFindingsAgainstBaseline(normalizedFindings, loaded.doc.entries as unknown[], {
    nowMs: (referenceDate ?? new Date()).getTime(),
    relPath,
  });
}
