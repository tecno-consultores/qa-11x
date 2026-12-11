// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { redactPiiAndSecrets } from '../security/promptGuard.js';
import { sanitizeProposalTextForEmail } from '../tools/propose-evolution-pr.js';
import { sanitizeDiagnosticText } from '../utils/diagnosticFormatter.js';

export type RedactionLevel = 'skeleton' | 'evidence' | 'full';

export type ForensicDimension =
  | 'skill_timeline'
  | 'rule_zero_violations'
  | 'repeated_work'
  | 'token_and_turn_stats'
  | 'plan_and_evidence_gaps';

export interface TranscriptRecord {
  readonly lineNumber: number;
  readonly rawLine: string;
  readonly eventType: string;
  readonly timestamp?: string;
  readonly toolName?: string;
  readonly targetPath?: string;
  readonly command?: string;
  readonly exitCode?: number;
  readonly textBody: string;
}

export interface ForensicFinding {
  readonly dimension: ForensicDimension;
  readonly severity: 'INFO' | 'MEDIUM' | 'HIGH';
  readonly citation: string;
  readonly lineNumber: number;
  readonly message: string;
}

export interface TokenAndTurnStats {
  readonly total_events: number;
  readonly tool_calls: number;
  readonly approx_tokens: number;
  readonly top_tools: readonly { readonly tool: string; readonly count: number }[];
}

export interface SessionDiagnosisReport {
  readonly transcript_path: string;
  readonly findings: readonly ForensicFinding[];
  readonly skill_timeline: readonly { readonly skill: string; readonly citation: string }[];
  readonly token_and_turn_stats: TokenAndTurnStats;
  readonly dimensions_summary: Readonly<Record<ForensicDimension, number>>;
}

const SKILL_NAME_RE = /\b(qa-11x-[a-z0-9-]+|docker-trivy-keydb-hardening|graphify-ast-navigator|refactoring-ui|tactical-patterns-11x)\b/g;
const HOST_CMD_RE =
  /(?:^|[;&|]\s*)(?:pytest|ruff|mypy|vitest|stryker|playwright|npm\s+test|pnpm\s+test|uv\s+run\s+pytest)\b/i;
const DOCKER_WRAP_RE = /\b(?:docker\s+(?:run|compose)|make\s+|run_ephemeral_qa)\b/i;
const CLAIM_DONE_RE = /\b(?:100%\s*(?:done|ready|pass)|all\s+tests\s+pass|certif(?:ied|icado)|listo\s+para\s+merge)\b/i;
const CERTIFY_EVIDENCE_RE = /\b(?:certify_11x_gate|certify_task_completion|make\s+certify|run_ephemeral_qa)\b/i;
const READ_TOOL_NAMES = new Set(['read_file', 'Read', 'view_file']);

export function sanitizeForensicText(raw: string): string {
  const afterPii = redactPiiAndSecrets(raw);
  const afterDiag = sanitizeDiagnosticText(afterPii);
  return sanitizeProposalTextForEmail(afterDiag);
}

function readOptionalString(obj: Record<string, unknown>, keys: readonly string[]): string | undefined {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'string' && val.trim().length > 0) {
      return val.trim();
    }
  }
  return undefined;
}

function readNestedArgs(obj: Record<string, unknown>): Record<string, unknown> {
  for (const key of ['args', 'arguments', 'input', 'params']) {
    const val = obj[key];
    if (val && typeof val === 'object' && !Array.isArray(val)) {
      return val as Record<string, unknown>;
    }
  }
  return {};
}

function buildRecordFromObject(
  obj: Record<string, unknown>,
  rawLine: string,
  lineNumber: number
): TranscriptRecord {
  const args = readNestedArgs(obj);
  const exitRaw = obj.exitCode ?? obj.exit_code;
  const targetPath =
    readOptionalString(args, ['Path', 'path', 'file_path', 'target']) ??
    readOptionalString(obj, ['path', 'file_path']);
  const command =
    readOptionalString(args, ['CommandLine', 'command', 'cmd']) ??
    readOptionalString(obj, ['command', 'cmd']);
  return {
    lineNumber,
    rawLine,
    eventType: readOptionalString(obj, ['type', 'role', 'event']) ?? 'event',
    timestamp: readOptionalString(obj, ['timestamp', 'ts', 'created_at']),
    toolName: readOptionalString(obj, ['tool', 'toolName', 'tool_name', 'name']),
    targetPath,
    command,
    exitCode: typeof exitRaw === 'number' ? exitRaw : undefined,
    textBody: rawLine,
  };
}

function parseJsonLine(rawLine: string, lineNumber: number): TranscriptRecord {
  try {
    const parsed: unknown = JSON.parse(rawLine);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { lineNumber, rawLine, eventType: 'text', textBody: rawLine };
    }
    return buildRecordFromObject(parsed as Record<string, unknown>, rawLine, lineNumber);
  } catch {
    return { lineNumber, rawLine, eventType: 'raw', textBody: rawLine };
  }
}

function tryParseJsonArray(trimmed: string): readonly TranscriptRecord[] | null {
  if (!trimmed.startsWith('[')) {
    return null;
  }
  try {
    const arr: unknown = JSON.parse(trimmed);
    return Array.isArray(arr)
      ? arr.map((item, idx) => parseJsonLine(JSON.stringify(item), idx + 1))
      : null;
  } catch {
    return null;
  }
}

export function parseTranscriptContent(rawContent: string): readonly TranscriptRecord[] {
  const trimmed = rawContent.trim();
  if (trimmed.length === 0) {
    return [];
  }
  const fromArray = tryParseJsonArray(trimmed);
  if (fromArray !== null) {
    return fromArray;
  }
  const records: TranscriptRecord[] = [];
  const lines = rawContent.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]?.trim() ?? '';
    if (line.length > 0) {
      records.push(parseJsonLine(line, i + 1));
    }
  }
  return records;
}

function formatCitation(displayPath: string, lineNumber: number): string {
  return `${displayPath}:${lineNumber}`;
}

function collectSkillTimeline(
  records: readonly TranscriptRecord[],
  displayPath: string
): {
  readonly timeline: readonly { readonly skill: string; readonly citation: string }[];
  readonly findings: readonly ForensicFinding[];
} {
  const seen = new Set<string>();
  const timeline: { readonly skill: string; readonly citation: string }[] = [];
  const findings: ForensicFinding[] = [];
  for (const rec of records) {
    const matches = rec.textBody.match(SKILL_NAME_RE) ?? [];
    for (const skill of matches) {
      if (seen.has(skill)) {
        continue;
      }
      seen.add(skill);
      const citation = formatCitation(displayPath, rec.lineNumber);
      timeline.push({ skill, citation });
      findings.push({
        dimension: 'skill_timeline',
        severity: 'INFO',
        citation,
        lineNumber: rec.lineNumber,
        message: `Skill '${skill}' referenced or loaded.`,
      });
    }
  }
  return { timeline, findings };
}

function collectRuleZeroViolations(
  records: readonly TranscriptRecord[],
  displayPath: string
): readonly ForensicFinding[] {
  const findings: ForensicFinding[] = [];
  for (const rec of records) {
    const cmd = rec.command ?? '';
    if (cmd.length > 0 && HOST_CMD_RE.test(cmd) && !DOCKER_WRAP_RE.test(cmd)) {
      findings.push({
        dimension: 'rule_zero_violations',
        severity: 'HIGH',
        citation: formatCitation(displayPath, rec.lineNumber),
        lineNumber: rec.lineNumber,
        message: `Possible host QA execution outside Docker Rule Zero: '${sanitizeForensicText(cmd).slice(0, 90)}'`,
      });
    }
  }
  return findings;
}

function collectRepeatedWork(
  records: readonly TranscriptRecord[],
  displayPath: string
): readonly ForensicFinding[] {
  const readCounts = new Map<string, number>();
  const findings: ForensicFinding[] = [];
  for (const rec of records) {
    const isRead = rec.toolName !== undefined && READ_TOOL_NAMES.has(rec.toolName);
    if (!isRead || !rec.targetPath) {
      continue;
    }
    const next = (readCounts.get(rec.targetPath) ?? 0) + 1;
    readCounts.set(rec.targetPath, next);
    if (next === 2) {
      findings.push({
        dimension: 'repeated_work',
        severity: 'MEDIUM',
        citation: formatCitation(displayPath, rec.lineNumber),
        lineNumber: rec.lineNumber,
        message: `Redundant re-read of '${sanitizeForensicText(rec.targetPath)}' (2+ reads in session).`,
      });
    }
  }
  return findings;
}

function collectPlanAndEvidenceGaps(
  records: readonly TranscriptRecord[],
  displayPath: string
): readonly ForensicFinding[] {
  let sawCertify = false;
  const findings: ForensicFinding[] = [];
  for (const rec of records) {
    if (CERTIFY_EVIDENCE_RE.test(rec.textBody)) {
      sawCertify = true;
    }
    if (CLAIM_DONE_RE.test(rec.textBody) && !sawCertify) {
      findings.push({
        dimension: 'plan_and_evidence_gaps',
        severity: 'HIGH',
        citation: formatCitation(displayPath, rec.lineNumber),
        lineNumber: rec.lineNumber,
        message: 'Completion/PASS claim detected before any certify_11x_gate or Docker QA evidence.',
      });
    }
  }
  return findings;
}

function computeTokenAndTurnStats(records: readonly TranscriptRecord[]): TokenAndTurnStats {
  const toolCounts = new Map<string, number>();
  let totalChars = 0;
  let toolCalls = 0;
  for (const rec of records) {
    totalChars += rec.rawLine.length;
    if (rec.toolName) {
      toolCalls += 1;
      toolCounts.set(rec.toolName, (toolCounts.get(rec.toolName) ?? 0) + 1);
    }
  }
  const topTools = [...toolCounts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 5)
    .map(([tool, count]) => ({ tool, count }));
  return {
    total_events: records.length,
    tool_calls: toolCalls,
    approx_tokens: Math.ceil(totalChars / 4),
    top_tools: topTools,
  };
}

export function filterVerifiedCitations(
  findings: readonly ForensicFinding[]
): readonly ForensicFinding[] {
  return findings.filter((item) => item.lineNumber > 0 && /^.+:\d+$/.test(item.citation));
}

export function analyzeTranscriptRecords(
  records: readonly TranscriptRecord[],
  displayPath: string
): SessionDiagnosisReport {
  const { timeline, findings: skillFindings } = collectSkillTimeline(records, displayPath);
  const ruleZero = collectRuleZeroViolations(records, displayPath);
  const repeated = collectRepeatedWork(records, displayPath);
  const evidenceGaps = collectPlanAndEvidenceGaps(records, displayPath);
  const stats = computeTokenAndTurnStats(records);
  const statsFindings: ForensicFinding[] =
    records.length > 0
      ? [
          {
            dimension: 'token_and_turn_stats',
            severity: 'INFO',
            citation: formatCitation(displayPath, records.length),
            lineNumber: records.length,
            message: `Session stats: ${stats.total_events} events, ${stats.tool_calls} tool calls, ~${stats.approx_tokens} tokens.`,
          },
        ]
      : [];

  const allFindings = filterVerifiedCitations([
    ...skillFindings,
    ...ruleZero,
    ...repeated,
    ...evidenceGaps,
    ...statsFindings,
  ]);

  const summary: Record<ForensicDimension, number> = {
    skill_timeline: skillFindings.length,
    rule_zero_violations: ruleZero.length,
    repeated_work: repeated.length,
    token_and_turn_stats: statsFindings.length,
    plan_and_evidence_gaps: evidenceGaps.length,
  };

  return {
    transcript_path: sanitizeForensicText(displayPath),
    findings: allFindings,
    skill_timeline: timeline,
    token_and_turn_stats: stats,
    dimensions_summary: summary,
  };
}

function buildSkeletonEntry(rec: TranscriptRecord): Record<string, unknown> {
  return {
    line: rec.lineNumber,
    eventType: rec.eventType,
    ...(rec.timestamp ? { timestamp: rec.timestamp } : {}),
    ...(rec.toolName ? { tool: rec.toolName } : {}),
    ...(rec.exitCode !== undefined ? { exitCode: rec.exitCode } : {}),
  };
}

export function redactTranscriptRecords(
  records: readonly TranscriptRecord[],
  level: RedactionLevel,
  citedLines: ReadonlySet<number>
): string {
  const outLines: string[] = [];
  for (const rec of records) {
    if (level === 'skeleton') {
      outLines.push(JSON.stringify(buildSkeletonEntry(rec)));
      continue;
    }
    const includeBody = level === 'full' || citedLines.has(rec.lineNumber);
    const entry = includeBody
      ? { ...buildSkeletonEntry(rec), body: sanitizeForensicText(rec.rawLine) }
      : buildSkeletonEntry(rec);
    outLines.push(JSON.stringify(entry));
  }
  return outLines.length > 0 ? `${outLines.join('\n')}\n` : '';
}
