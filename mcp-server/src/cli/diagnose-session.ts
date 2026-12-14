// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { resolveSafeHomeDir } from '../services/github-fetcher.js';
import {
  type CliCommandOutput,
  type ResolvedCliLang,
  formatCliJson,
  hasHelpFlag,
  matchFlagValue,
} from './cliArgHelpers.js';
import { renderSubcommandHelpText, resolveCliHelpLang } from './commandCatalog.js';
import {
  type RedactionLevel,
  type SessionDiagnosisReport,
  analyzeTranscriptRecords,
  parseTranscriptContent,
  redactTranscriptRecords,
  sanitizeForensicText,
} from './diagnose-session-analyzer.js';

const SUBCMD_DIAGNOSE = 'diagnose-session' as const;
const ERROR_PREFIX = `❌ [${SUBCMD_DIAGNOSE}]`;
const SEC_PATH_PREFIX = '[SEC-PATH-01]';
const VALID_REDACTION_LEVELS = new Set<string>(['skeleton', 'evidence', 'full']);
const SECURE_FILE_MODE = 0o600;
const SECURE_DIR_MODE = 0o700;
export const SESSION_DIAGNOSIS_SCHEMA_VERSION = '1.0.0' as const;

export const DIAGNOSE_SESSION_HELP_TEXT = renderSubcommandHelpText(SUBCMD_DIAGNOSE, 'en');

export interface DiagnoseSessionDeps {
  readonly cwd?: string;
  readonly homeDir?: string;
}

export interface DiscoveredSessionCandidate {
  readonly harness: 'antigravity' | 'claude-code' | 'codex';
  readonly path: string;
  readonly mtime_iso: string;
  readonly preview: string;
}

export interface ParsedDiagnoseArgs {
  readonly transcript?: string;
  readonly discover: boolean;
  readonly redact: RedactionLevel;
  readonly exportDir?: string;
  readonly json: boolean;
  readonly lang: ResolvedCliLang;
}

interface FlagState {
  transcript?: string;
  discover: boolean;
  redact: RedactionLevel;
  exportDir?: string;
  json: boolean;
  rawLang?: string;
}

const CONTROL_CHAR_RE = /[\0\r\n]/;

function assertNoPathInjection(raw: string, flagName: string): string {
  const cleaned = raw.trim();
  if (cleaned.length === 0 || CONTROL_CHAR_RE.test(cleaned)) {
    throw new Error(`${SEC_PATH_PREFIX} Invalid path for ${flagName}.`);
  }
  const segments = cleaned.replace(/\\/g, '/').split('/');
  if (segments.includes('..')) {
    throw new Error(`${SEC_PATH_PREFIX} Path traversal ('..') rejected for ${flagName}.`);
  }
  return cleaned;
}

function resolveExistingAnchor(targetPath: string, fallbackDir: string): string {
  if (fs.existsSync(targetPath)) {
    return fs.realpathSync(targetPath);
  }
  const parent = path.dirname(targetPath);
  return fs.existsSync(parent) ? fs.realpathSync(parent) : fallbackDir;
}

function resolveSafeExportDir(rawDir: string, cwd: string): string {
  const cleaned = assertNoPathInjection(rawDir, '--export-dir');
  const resolvedCwd = fs.realpathSync(path.resolve(cwd));
  const resolvedTarget = path.resolve(resolvedCwd, cleaned);
  const anchor = resolveExistingAnchor(resolvedTarget, resolvedCwd);
  const insideWorkspace = anchor === resolvedCwd || anchor.startsWith(`${resolvedCwd}${path.sep}`);
  if (!insideWorkspace) {
    throw new Error(`${SEC_PATH_PREFIX} Export directory escapes workspace root.`);
  }
  return resolvedTarget;
}

function applyRedactLevel(rawValue: string): RedactionLevel {
  const level = rawValue.trim().toLowerCase();
  if (!VALID_REDACTION_LEVELS.has(level)) {
    throw new Error(`Invalid --redact level '${rawValue}'. Expected: skeleton | evidence | full.`);
  }
  return level as RedactionLevel;
}

const VALUE_FLAG_SPECS: Readonly<
  Record<string, (val: string, state: FlagState) => void>
> = Object.freeze({
  '--transcript': (val, st) => {
    st.transcript = assertNoPathInjection(val, '--transcript');
  },
  '--export-dir': (val, st) => {
    st.exportDir = assertNoPathInjection(val, '--export-dir');
  },
  '--redact': (val, st) => {
    st.redact = applyRedactLevel(val);
  },
  '--lang': (val, st) => {
    st.rawLang = val;
  },
  '-l': (val, st) => {
    st.rawLang = val;
  },
});

const VALUE_FLAG_KEYS = new Set<string>(Object.keys(VALUE_FLAG_SPECS));

function consumeDiagnoseFlag(args: readonly string[], idx: number, state: FlagState): number {
  const arg = args[idx] ?? '';
  if (arg === '--discover') {
    state.discover = true;
    return idx + 1;
  }
  if (arg === '--json') {
    state.json = true;
    return idx + 1;
  }
  const matched = matchFlagValue(args, idx, VALUE_FLAG_KEYS);
  const handler = matched ? VALUE_FLAG_SPECS[matched.flag] : undefined;
  if (matched && handler) {
    handler(matched.value, state);
    return idx + 1 + matched.consumed;
  }
  throw new Error(`Unknown option in ${SUBCMD_DIAGNOSE}: '${arg}'.`);
}

function normalizeLangFlag(raw: string | undefined): ResolvedCliLang {
  return raw?.trim().toLowerCase() === 'es' ? 'es' : 'en';
}

export function parseDiagnoseSessionArgs(args: readonly string[]): ParsedDiagnoseArgs {
  const state: FlagState = { discover: false, redact: 'skeleton', json: false };
  let cursor = 0;
  while (cursor < args.length) {
    cursor = consumeDiagnoseFlag(args, cursor, state);
  }
  if (!state.discover && !state.transcript) {
    throw new Error('Provide either --transcript <path> or --discover.');
  }
  return {
    transcript: state.transcript,
    discover: state.discover,
    redact: state.redact,
    exportDir: state.exportDir,
    json: state.json,
    lang: normalizeLangFlag(state.rawLang),
  };
}

function readFirstLinePreview(filePath: string): string {
  try {
    const content = fs.readFileSync(filePath, 'utf8');
    const first = content.split(/\r?\n/, 1)[0] ?? '';
    return sanitizeForensicText(first).slice(0, 120);
  } catch {
    return '';
  }
}

interface ScanContext {
  readonly harness: DiscoveredSessionCandidate['harness'];
  readonly out: DiscoveredSessionCandidate[];
  readonly depth: number;
}

function visitDirectoryEntry(dirPath: string, entry: fs.Dirent, ctx: ScanContext): void {
  if (entry.isSymbolicLink()) {
    return;
  }
  const full = path.join(dirPath, entry.name);
  if (entry.isDirectory()) {
    scanJsonlUnderDir(full, { ...ctx, depth: ctx.depth + 1 });
    return;
  }
  if (entry.isFile() && entry.name.endsWith('.jsonl')) {
    const stat = fs.statSync(full);
    ctx.out.push({
      harness: ctx.harness,
      path: sanitizeForensicText(full),
      mtime_iso: stat.mtime.toISOString(),
      preview: readFirstLinePreview(full),
    });
  }
}

function scanJsonlUnderDir(dirPath: string, ctx: ScanContext): void {
  if (ctx.depth > 3 || !fs.existsSync(dirPath)) {
    return;
  }
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    visitDirectoryEntry(dirPath, entry, ctx);
  }
}

export function discoverLocalSessionTranscripts(
  homeDir: string
): readonly DiscoveredSessionCandidate[] {
  const candidates: DiscoveredSessionCandidate[] = [];
  scanJsonlUnderDir(path.join(homeDir, '.gemini', 'antigravity', 'brain'), {
    harness: 'antigravity',
    out: candidates,
    depth: 0,
  });
  scanJsonlUnderDir(path.join(homeDir, '.claude', 'projects'), {
    harness: 'claude-code',
    out: candidates,
    depth: 0,
  });
  scanJsonlUnderDir(path.join(homeDir, '.codex', 'sessions'), {
    harness: 'codex',
    out: candidates,
    depth: 0,
  });
  candidates.sort((a, b) => b.mtime_iso.localeCompare(a.mtime_iso));
  return candidates.slice(0, 20);
}

function renderMarkdownReport(report: SessionDiagnosisReport, redactLevel: RedactionLevel): string {
  const lines: string[] = [
    '# QA-11X Forensic Session Diagnosis Report',
    '',
    `- **Transcript:** \`${report.transcript_path}\``,
    `- **Redaction Level:** \`${redactLevel}\``,
    `- **Events:** ${report.token_and_turn_stats.total_events} | **Tool Calls:** ${report.token_and_turn_stats.tool_calls} | **Approx Tokens:** ~${report.token_and_turn_stats.approx_tokens}`,
    '',
    '## Findings (Cited `path:line`)',
    '',
  ];
  if (report.findings.length === 0) {
    lines.push('- No anomalies or events detected.');
  } else {
    for (const item of report.findings) {
      lines.push(`- **[${item.severity}]** \`${item.dimension}\` (\`${item.citation}\`): ${item.message}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

function writeSecureFile(filePath: string, content: string): void {
  fs.writeFileSync(filePath, content, { encoding: 'utf8', mode: SECURE_FILE_MODE });
  fs.chmodSync(filePath, SECURE_FILE_MODE);
}

function exportForensicBundle(
  exportDir: string,
  report: SessionDiagnosisReport,
  redactedTranscript: string,
  redactLevel: RedactionLevel
): readonly string[] {
  fs.mkdirSync(exportDir, { recursive: true, mode: SECURE_DIR_MODE });
  fs.chmodSync(exportDir, SECURE_DIR_MODE);
  const reportFile = path.join(exportDir, 'report.md');
  const caseFile = path.join(exportDir, 'case.json');
  const transcriptFile = path.join(exportDir, 'transcript.redacted.jsonl');
  writeSecureFile(reportFile, renderMarkdownReport(report, redactLevel));
  writeSecureFile(
    caseFile,
    `${JSON.stringify({ schema_version: SESSION_DIAGNOSIS_SCHEMA_VERSION, redact: redactLevel, report }, null, 2)}\n`
  );
  writeSecureFile(transcriptFile, redactedTranscript);
  return [reportFile, caseFile, transcriptFile];
}

function formatTextDiagnosis(
  report: SessionDiagnosisReport,
  exportedFiles: readonly string[],
  lang: ResolvedCliLang
): string {
  const header =
    lang === 'en'
      ? `✔ [${SUBCMD_DIAGNOSE}] events=${report.token_and_turn_stats.total_events} | findings=${report.findings.length} | rule_zero=${report.dimensions_summary.rule_zero_violations} | repeated=${report.dimensions_summary.repeated_work}`
      : `✔ [${SUBCMD_DIAGNOSE}] eventos=${report.token_and_turn_stats.total_events} | hallazgos=${report.findings.length} | rule_zero=${report.dimensions_summary.rule_zero_violations} | repetidos=${report.dimensions_summary.repeated_work}`;
  const lines = [header];
  for (const item of report.findings) {
    lines.push(`  - [${item.severity}] (${item.citation}) ${item.dimension}: ${item.message}`);
  }
  if (exportedFiles.length > 0) {
    lines.push(`  📦 Bundle (0600): ${exportedFiles.join(', ')}`);
  }
  return lines.join('\n');
}

function executeDiscoverMode(parsed: ParsedDiagnoseArgs, homeDir: string): CliCommandOutput {
  const candidates = discoverLocalSessionTranscripts(homeDir);
  if (parsed.json) {
    return {
      exitCode: 0,
      output: formatCliJson({ mode: 'discover', candidates_count: candidates.length, candidates }),
      isError: false,
    };
  }
  const header =
    parsed.lang === 'en'
      ? `✔ [${SUBCMD_DIAGNOSE}] Discovered ${candidates.length} local session transcript(s):`
      : `✔ [${SUBCMD_DIAGNOSE}] Se descubrieron ${candidates.length} transcripciones locales:`;
  const body = candidates.map((c) => `  - [${c.harness}] ${c.mtime_iso} ${c.path}`);
  return { exitCode: 0, output: [header, ...body].join('\n'), isError: false };
}

function executeAnalyzeMode(parsed: ParsedDiagnoseArgs, cwd: string): CliCommandOutput {
  const rawTranscript = parsed.transcript ?? '';
  const targetPath = path.resolve(cwd, rawTranscript);
  if (!fs.existsSync(targetPath) || !fs.statSync(targetPath).isFile()) {
    throw new Error(`Transcript file not found: '${rawTranscript}'.`);
  }
  const records = parseTranscriptContent(fs.readFileSync(targetPath, 'utf8'));
  const report = analyzeTranscriptRecords(records, rawTranscript);
  const citedLines = new Set<number>(report.findings.map((f) => f.lineNumber));
  const redacted = redactTranscriptRecords(records, parsed.redact, citedLines);
  const exportedFiles = parsed.exportDir
    ? exportForensicBundle(resolveSafeExportDir(parsed.exportDir, cwd), report, redacted, parsed.redact)
    : [];
  const output = parsed.json
    ? formatCliJson({
        schema_version: SESSION_DIAGNOSIS_SCHEMA_VERSION,
        mode: 'analyze',
        redact: parsed.redact,
        report,
        exported_files: exportedFiles.map((f) => sanitizeForensicText(f)),
      })
    : formatTextDiagnosis(report, exportedFiles, parsed.lang);
  return { exitCode: 0, output, isError: false };
}

export function runDiagnoseSessionCli(
  args: readonly string[],
  deps: DiagnoseSessionDeps = {}
): CliCommandOutput {
  if (hasHelpFlag(args)) {
    return {
      exitCode: 0,
      output: renderSubcommandHelpText(SUBCMD_DIAGNOSE, resolveCliHelpLang(args)),
      isError: false,
    };
  }
  try {
    const parsed = parseDiagnoseSessionArgs(args);
    const cwd = deps.cwd ?? process.cwd();
    if (parsed.discover && !parsed.transcript) {
      return executeDiscoverMode(parsed, resolveSafeHomeDir(deps.homeDir));
    }
    return executeAnalyzeMode(parsed, cwd);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { exitCode: 1, output: `${ERROR_PREFIX} ${msg}`, isError: true };
  }
}
