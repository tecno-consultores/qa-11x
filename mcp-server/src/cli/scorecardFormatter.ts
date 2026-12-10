// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import type { CalmValidationResult } from '../tools/validateCalmArchitecture.js';
import type { AuditVibePrototypeResult } from '../tools/auditVibePrototype.js';
import type { SecurityAuditResult, TestPyramidGapResult } from '../types.js';
import { reportDebugCatchError } from '../utils/diagnosticFormatter.js';
import type { ResolvedCliLang } from './cliArgHelpers.js';

export const QA11X_REPO_URL = 'https://github.com/tecno-consultores/qa-11x';
const BADGE_URL_PREFIX = 'https://img.shields.io/badge/QA--11X-';
const SHA_PATTERN = /^[0-9a-f]{12,64}$/i;

const ANSI_RESET = '\u001b[0m';
const ANSI_BOLD = '\u001b[1m';
const ANSI_CYAN = '\u001b[36m';
const ANSI_GREEN = '\u001b[32m';
const ANSI_YELLOW = '\u001b[33m';
const ANSI_RED = '\u001b[31m';

export interface AuditScoreInputs {
  readonly security?: SecurityAuditResult;
  readonly pyramid?: TestPyramidGapResult;
  readonly vibe?: AuditVibePrototypeResult;
  readonly calm?: CalmValidationResult;
  readonly calm_status?: 'PASSED' | 'FAILED' | 'SKIPPED';
}

export interface CertifyScoreInput {
  readonly checkStatuses?: Readonly<Record<string, string>>;
  readonly exitCode: number;
  readonly strict: boolean;
}

export interface BadgeInput {
  readonly tier: string;
  readonly score: number;
  readonly passed: boolean;
  readonly command: 'audit' | 'certify';
}

export interface ScorecardRenderInput {
  readonly command: 'audit' | 'certify';
  readonly tier: string;
  readonly score: number;
  readonly passed: boolean;
  readonly exitCode: number;
  readonly metricsLines: readonly string[];
  readonly verdictSha?: string;
  readonly lang: ResolvedCliLang;
  readonly useColor: boolean;
  readonly mode: 'share' | 'badge';
}

function clampScore(value: number): number {
  return Math.max(0, Math.min(100, Math.round(value)));
}

function isSafeRegularPath(targetPath: string): boolean {
  try {
    const stat = fs.lstatSync(targetPath);
    return !stat.isSymbolicLink() && stat.isFile();
  } catch {
    return false;
  }
}

function isSafeDirectory(dirPath: string): boolean {
  try {
    const stat = fs.lstatSync(dirPath);
    return !stat.isSymbolicLink() && stat.isDirectory();
  } catch {
    return false;
  }
}

/** Reads short 12-hex PR verdict SHA-256 only if non-symlink attestation exists. */
export function readPrVerdictShortSha(projectPath: string): string | undefined {
  const agentsDir = path.join(projectPath, '.agents');
  const artifactsDir = path.join(agentsDir, 'artifacts');
  const attestationPath = path.join(artifactsDir, 'pr_verdict_attestation.json');
  if (
    !isSafeDirectory(agentsDir) ||
    !isSafeDirectory(artifactsDir) ||
    !isSafeRegularPath(attestationPath)
  ) {
    return undefined;
  }
  try {
    const raw = fs.readFileSync(attestationPath, 'utf8');
    const parsed = JSON.parse(raw) as { attestation_sha256?: unknown };
    if (
      typeof parsed.attestation_sha256 === 'string' &&
      SHA_PATTERN.test(parsed.attestation_sha256)
    ) {
      return parsed.attestation_sha256.slice(0, 12).toLowerCase();
    }
  } catch (err: unknown) {
    reportDebugCatchError('scorecardFormatter.readPrVerdictShortSha', err);
  }
  return undefined;
}

/** Computes a deterministic 0-100 security sub-score from severity counts. */
export function computeSecurityScore(counts: {
  readonly CRITICAL: number;
  readonly HIGH: number;
  readonly MEDIUM: number;
}): number {
  return clampScore(100 - counts.CRITICAL * 35 - counts.HIGH * 15 - counts.MEDIUM * 5);
}

/** Computes deterministic 0-100 health score across executed audit modules. */
export function computeAuditHealthScore(audits: AuditScoreInputs): number {
  const scores: number[] = [];
  if (audits.security) {
    scores.push(computeSecurityScore(audits.security.findings_count));
  }
  if (audits.pyramid) {
    scores.push(clampScore(audits.pyramid.pyramid_score_pct));
  }
  if (audits.vibe) {
    scores.push(clampScore(audits.vibe.score));
  }
  if (audits.calm && audits.calm_status !== 'SKIPPED') {
    const calmScore = audits.calm.valid
      ? 100
      : clampScore(100 - audits.calm.violations.length * 20);
    scores.push(calmScore);
  }
  if (scores.length === 0) {
    return 100;
  }
  const sum = scores.reduce((acc, item) => acc + item, 0);
  return clampScore(sum / scores.length);
}

/** Computes deterministic 0-100 health score from certify gate statuses. */
export function computeCertifyHealthScore(input: CertifyScoreInput): number {
  let passed = 0;
  let failed = 0;
  let skipped = 0;
  for (const status of Object.values(input.checkStatuses ?? {})) {
    if (status === 'PASSED') passed += 1;
    else if (status === 'FAILED') failed += 1;
    else if (status === 'SKIPPED') skipped += 1;
  }
  const denom = input.strict ? passed + failed + skipped : passed + failed;
  if (denom === 0) {
    return input.exitCode === 0 ? 100 : 0;
  }
  const rawScore = clampScore((passed / denom) * 100);
  return input.exitCode === 0 ? rawScore : Math.min(rawScore, 59);
}

function capitalizeTier(tier: string): string {
  const normalized = tier.trim().toLowerCase();
  if (normalized === 'starter') return 'Starter';
  if (normalized === 'enterprise') return 'Enterprise';
  return 'Standard';
}

/** Builds a copy-ready shields.io Markdown badge reflecting real score & status. */
export function buildShieldsBadgeMarkdown(input: BadgeInput): string {
  const tierCap = capitalizeTier(input.tier);
  const score = clampScore(input.score);
  let statusPart: string;
  let color: string;
  if (input.passed) {
    const verb = input.command === 'certify' ? 'Certified' : 'Passed';
    statusPart = `${tierCap}%20${verb}%20(${score}%2F100)`;
    color = score >= 95 ? 'brightgreen' : '0db7ed';
  } else {
    statusPart = `${tierCap}%20Score%20${score}%2F100`;
    color = score >= 70 ? 'yellow' : 'red';
  }
  return `[![QA-11X](${BADGE_URL_PREFIX}${statusPart}-${color})](${QA11X_REPO_URL})`;
}

/** Determines whether ANSI colors should be emitted based on TTY and NO_COLOR. */
export function shouldUseAnsiColor(deps?: {
  readonly isStdoutTty?: boolean;
  readonly noColor?: boolean;
}): boolean {
  if (deps?.noColor === true || process.env['NO_COLOR'] !== undefined) {
    return false;
  }
  return deps?.isStdoutTty ?? Boolean(process.stdout.isTTY);
}

function paintText(text: string, code: string, useColor: boolean): string {
  return useColor ? `${code}${text}${ANSI_RESET}` : text;
}

function resolveScoreColor(passed: boolean, score: number): string {
  if (passed && score >= 90) return ANSI_GREEN;
  if (score >= 70) return ANSI_YELLOW;
  return ANSI_RED;
}

function buildScorecardBodyLines(input: ScorecardRenderInput): string[] {
  const tierCap = capitalizeTier(input.tier);
  const statusLabel = resolveStatusLabel(input.passed, input.lang);
  const scoreText = `${clampScore(input.score)}/100`;
  const lines: string[] = [
    input.lang === 'en'
      ? `Score: ${scoreText} | Tier: ${tierCap} | Status: ${statusLabel} (exit ${input.exitCode})`
      : `Puntaje: ${scoreText} | Tier: ${tierCap} | Estado: ${statusLabel} (exit ${input.exitCode})`,
    'Rule Zero: Ephemeral Non-Root Docker',
  ];
  for (const metric of input.metricsLines) {
    lines.push(metric);
  }
  lines.push(`PR Verdict SHA-256: ${input.verdictSha ?? 'n/a'}`);
  return lines;
}

function resolveStatusLabel(passed: boolean, lang: ResolvedCliLang): string {
  if (lang === 'en') {
    return passed ? 'PASSED' : 'FAILED';
  }
  return passed ? 'APROBADO' : 'FALLIDO';
}

function renderBoxLines(
  title: string,
  bodyLines: readonly string[],
  input: ScorecardRenderInput
): string[] {
  const innerWidth = Math.max(title.length, ...bodyLines.map((line) => line.length));
  const bar = '─'.repeat(innerWidth + 2);
  const topBorder = paintText(`┌${bar}┐`, ANSI_CYAN, input.useColor);
  const bottomBorder = paintText(`└${bar}┘`, ANSI_CYAN, input.useColor);
  const titleCell = title.padEnd(innerWidth, ' ');
  const coloredTitle = paintText(titleCell, `${ANSI_BOLD}${ANSI_CYAN}`, input.useColor);
  const sep = paintText(`├${bar}┤`, ANSI_CYAN, input.useColor);

  const out: string[] = [topBorder, `│ ${coloredTitle} │`, sep];
  for (let idx = 0; idx < bodyLines.length; idx += 1) {
    const raw = bodyLines[idx] ?? '';
    const padded = raw.padEnd(innerWidth, ' ');
    const rendered =
      idx === 0
        ? paintText(padded, resolveScoreColor(input.passed, input.score), input.useColor)
        : padded;
    out.push(`│ ${rendered} │`);
  }
  out.push(bottomBorder);
  return out;
}

/** Formats either a 1-line Markdown badge or a shareable CLI Scorecard + badge. */
export function formatScorecardOutput(input: ScorecardRenderInput): string {
  const badge = buildShieldsBadgeMarkdown({
    tier: input.tier,
    score: input.score,
    passed: input.passed,
    command: input.command,
  });
  if (input.mode === 'badge') {
    return badge;
  }
  const title =
    input.lang === 'en'
      ? 'QA-11X Agentic Health Scorecard'
      : 'QA-11X Tarjeta de Salud Agéntica';
  const boxLines = renderBoxLines(title, buildScorecardBodyLines(input), input);
  const hint =
    input.lang === 'en' ? 'README / PR Badge:' : 'Badge para README / PR:';
  return [...boxLines, '', hint, badge].join('\n');
}
