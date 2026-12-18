// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import {
  QaExecutionResult,
  QaCoverageSummary,
  QaCoverageFile,
  QaFailedTest,
  QaLinterIssue,
  QaSecurityAlerts,
  QaMutationSummary,
} from '../types.js';
import { pickAt } from '../utils/diagnosticFormatter.js';

/**
 * Elimina secuencias de escape ANSI (CSI y OSC) de una cadena de texto.
 */
export function stripAnsi(text: string): string {
  // eslint-disable-next-line no-control-regex, sonarjs/no-control-regex
  return text.replace(/\x1B\][^\x07\x1B]*(?:\x07|\x1B\\)|\x1B\[[0-?]*[ -/]*[@-~]/g, '');
}

/**
 * Extrae las últimas N líneas limpias y legibles del log combinado.
 */
export function parseTailLog(rawLog: string, maxLines = 15): string {
  const clean = stripAnsi(rawLog);
  const lines = clean
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);

  return lines.slice(-maxLines).join('\n');
}

const VITEST_ALL_FILES_RE =
  /All files\s*\|\s*([0-9.]+)\s*\|\s*([0-9.]+)\s*\|\s*([0-9.]+)\s*\|\s*([0-9.]+)/;
const NODE_TEST_ALL_FILES_RE =
  /\ball files\s*\|\s*([0-9.]+)\s*\|\s*([0-9.]+)\s*\|\s*([0-9.]+)\s*\|/i;
const VITEST_FILE_COL_RE = /^[\w./\\[\]()$@+-]+\.[a-zA-Z0-9]+$/;
const NUMERIC_COL_RE = /^[0-9.]+$/;
const DIGITS_ONLY_RE = /^\d+$/;

function isLineRangeToken(tok: string): boolean {
  if (tok === '...') return true;
  const parts = tok.split('-');
  return parts.length <= 2 && parts.every((p) => DIGITS_ONLY_RE.test(p));
}

function isMissingLinesCell(cell: string): boolean {
  const trimmed = cell.trim();
  if (!trimmed) return false;
  return trimmed
    .split(',')
    .map((part) => part.trim())
    .every(isLineRangeToken);
}

function parseVitestCoverageRow(line: string): QaCoverageFile | null {
  const cols = line.split('|').map((c) => c.trim());
  if (cols.length < 6) return null;
  const fileName = pickAt(cols, 0);
  if (!fileName || fileName.toLowerCase() === 'all files' || !VITEST_FILE_COL_RE.test(fileName)) {
    return null;
  }
  const c1 = pickAt(cols, 1);
  const c2 = pickAt(cols, 2);
  const c3 = pickAt(cols, 3);
  const c4 = pickAt(cols, 4);
  const missingLines = pickAt(cols, 5);
  if (
    !NUMERIC_COL_RE.test(c1) ||
    !NUMERIC_COL_RE.test(c2) ||
    !NUMERIC_COL_RE.test(c3) ||
    !NUMERIC_COL_RE.test(c4) ||
    !isMissingLinesCell(missingLines)
  ) {
    return null;
  }
  const fileCover = parseFloat(c4);
  return {
    file: fileName,
    coverage_percent: isNaN(fileCover) ? 0 : fileCover,
    missing_lines: missingLines,
  };
}

function parseVitestCoverage(clean: string): { detected: boolean; percent: number; uncovered: QaCoverageFile[] } {
  const vitestAllFilesMatch = VITEST_ALL_FILES_RE.exec(clean);

  if (!vitestAllFilesMatch) {
    return { detected: false, percent: 0, uncovered: [] };
  }

  const linesCover = parseFloat(pickAt(vitestAllFilesMatch, 4));
  const fallbackCover = parseFloat(pickAt(vitestAllFilesMatch, 1));
  const percent = isNaN(linesCover) ? fallbackCover : linesCover;
  const uncovered: QaCoverageFile[] = [];

  for (const line of clean.split(/\r?\n/)) {
    const row = parseVitestCoverageRow(line);
    if (row) {
      uncovered.push(row);
    }
  }

  return { detected: true, percent: isNaN(percent) ? 0 : percent, uncovered };
}

function isIntegerCell(token: string): boolean {
  return /^\d+$/.test(token);
}

function isPercentCell(token: string): boolean {
  if (!token.endsWith('%')) return false;
  const numPart = token.slice(0, -1);
  if (!numPart) return false;
  const parts = numPart.split('.');
  return parts.length <= 2 && parts.every(isIntegerCell);
}

function parsePytestTotalPercent(cols: readonly string[]): number | null {
  if (cols[0] !== 'TOTAL' || cols.length < 4) return null;
  const pctIdx = cols.findIndex((col, idx) => idx >= 3 && idx <= 5 && isPercentCell(col));
  if (pctIdx === -1 || !cols.slice(1, pctIdx).every(isIntegerCell)) {
    return null;
  }
  return parseFloat(pickAt(cols, pctIdx, '0%').slice(0, -1));
}

function parsePytestRow(line: string): QaCoverageFile | null {
  const cols = line.trim().split(/\s+/);
  const fileName = pickAt(cols, 0);
  if (!fileName.endsWith('.py') || cols.length < 4) return null;
  const pctIdx = cols.findIndex(
    (col, idx) => (idx === 3 || idx === 5) && isPercentCell(col)
  );
  if (pctIdx === -1 || !cols.slice(1, pctIdx).every(isIntegerCell)) {
    return null;
  }
  const missedStmts = parseInt(pickAt(cols, 2, '0'), 10);
  const fileCover = parseFloat(pickAt(cols, pctIdx, '0%').slice(0, -1));
  const missing = cols.slice(pctIdx + 1).join(' ');
  if (missedStmts === 0 && (isNaN(fileCover) || fileCover >= 100) && missing.length === 0) {
    return null;
  }
  return {
    file: fileName,
    coverage_percent: isNaN(fileCover) ? 0 : fileCover,
    missing_lines: missing || 'Uncovered lines',
  };
}

function parsePytestCoverage(clean: string): { detected: boolean; percent: number; uncovered: QaCoverageFile[] } {
  const lines = clean.split(/\r?\n/);
  let detectedPercent: number | null = null;
  const uncovered: QaCoverageFile[] = [];

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith('TOTAL')) {
      const parsedTotal = parsePytestTotalPercent(trimmed.split(/\s+/));
      if (parsedTotal !== null) detectedPercent = parsedTotal;
      continue;
    }
    const row = parsePytestRow(trimmed);
    if (row) uncovered.push(row);
  }

  if (detectedPercent === null) {
    return { detected: false, percent: 0, uncovered: [] };
  }
  return { detected: true, percent: detectedPercent, uncovered };
}

function parsePhpCoverage(clean: string): { detected: boolean; percent: number; uncovered: QaCoverageFile[] } {
  const linesMatch = /^[ \t]*Lines:\s+([0-9.]+)%/im.exec(clean);
  if (linesMatch?.[1]) {
    return { detected: true, percent: parseFloat(linesMatch[1]), uncovered: [] };
  }
  const hasPhpCovContext =
    /\b(?:Code Coverage|Coverage Report|Classes:|Methods:|Pest|PHPUnit)\b/i.test(clean) ||
    /\.php\b/.test(clean);
  if (!hasPhpCovContext) {
    return { detected: false, percent: 0, uncovered: [] };
  }
  const totalMatch = /^[ \t]*Total:\s+([0-9.]+)\s*%/im.exec(clean);
  if (!totalMatch?.[1]) {
    return { detected: false, percent: 0, uncovered: [] };
  }
  return { detected: true, percent: parseFloat(totalMatch[1]), uncovered: [] };
}

const POLYGLOT_COVERAGE_PATTERNS: readonly RegExp[] = [
  /total:\s+\(statements\)\s+([0-9.]+)%/i,
  /coverage:\s+([0-9.]+)%\s+of\s+statements/i,
  /\|\s*Total\s*\|\s*([0-9.]+)%/i,
  /(?:Instruction|Line)\s+coverage:\s*([0-9.]+)%/i,
  /\blines\.+:\s*([0-9.]+)%/i,
];

function parsePolyglotCoverage(
  clean: string
): { detected: boolean; percent: number; uncovered: QaCoverageFile[] } {
  for (const pattern of POLYGLOT_COVERAGE_PATTERNS) {
    const match = pattern.exec(clean);
    if (match?.[1]) {
      return { detected: true, percent: parseFloat(match[1]), uncovered: [] };
    }
  }
  return { detected: false, percent: 0, uncovered: [] };
}

function buildCoverageSummary(
  percent: number,
  threshold: number,
  uncovered: QaCoverageFile[]
): QaCoverageSummary {
  return {
    detected: true,
    percent: Math.round(percent * 100) / 100,
    threshold,
    passed: percent >= threshold,
    uncovered_files: uncovered.slice(0, 20),
  };
}

function parseNodeTestCoverage(
  clean: string
): { detected: boolean; percent: number; uncovered: QaCoverageFile[] } {
  const match = NODE_TEST_ALL_FILES_RE.exec(clean);
  if (!match?.[1]) {
    return { detected: false, percent: 0, uncovered: [] };
  }
  const percent = parseFloat(match[1]);
  return { detected: true, percent: isNaN(percent) ? 0 : percent, uncovered: [] };
}

const DEFAULT_COVERAGE_THRESHOLD = 95.0;
const DEFAULT_MUTATION_THRESHOLD = 80.0;

/**
 * Parsea métricas de cobertura de código (pytest-cov, vitest/v8, node --test, kcov, Go, .NET, Java, Flutter, Rust).
 */
export function parseCoverage(rawLog: string, threshold = DEFAULT_COVERAGE_THRESHOLD): QaCoverageSummary {
  const clean = stripAnsi(rawLog);

  const parsers = [
    parseVitestCoverage,
    parseNodeTestCoverage,
    parsePytestCoverage,
    parsePolyglotCoverage,
    parsePhpCoverage,
  ];
  for (const parser of parsers) {
    const parsed = parser(clean);
    if (parsed.detected) {
      return buildCoverageSummary(parsed.percent, threshold, parsed.uncovered);
    }
  }

  const genericCoverageMatch = /(?:Total coverage|Cobertura kcov|Cobertura|Coverage):\s*([0-9.]+)%/i.exec(clean);
  if (genericCoverageMatch) {
    return buildCoverageSummary(parseFloat(pickAt(genericCoverageMatch, 1, '0')), threshold, []);
  }

  return {
    detected: false,
    percent: 0,
    threshold,
    passed: false,
    uncovered_files: [],
  };
}

function parsePytestFailedItem(lines: string[], i: number): { item: QaFailedTest; nextIdx: number } {
  const line = pickAt(lines, i).trim();
  const rest = line.substring(7).trim();
  const sepIdx = rest.indexOf(' - ');
  const testName = (sepIdx !== -1 ? rest.slice(0, sepIdx) : rest).trim() || rest;
  let errorSummary = sepIdx !== -1 ? rest.slice(sepIdx + 3).trim() : '';

  if (!errorSummary && i + 1 < lines.length) {
    const nextLines = lines.slice(i + 1, i + 4).map((l) => l.trim()).filter(Boolean);
    errorSummary = nextLines.join('; ');
  }

  return {
    item: {
      test_name: testName,
      error_summary: (errorSummary || 'Assertion failed').substring(0, 250),
    },
    nextIdx: i,
  };
}

function parseVitestFailedItem(lines: string[], i: number): QaFailedTest {
  const line = pickAt(lines, i).trim();
  const testName = line.replace(/^FAIL\s+/, '').trim();
  const errorLines = lines
    .slice(i + 1, i + 5)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith('❯') && !l.startsWith('·'));

  return {
    test_name: testName,
    error_summary: (errorLines.join('; ') || 'Test assertion failed').substring(0, 250),
  };
}

function parseBatsFailedItem(lines: string[], i: number): QaFailedTest {
  const line = pickAt(lines, i).trim();
  const testName = line.replace(/^not ok\s+\d+\s*-?\s*/, '').trim();
  let errorSummary = '';
  const nextRaw = lines[i + 1];
  if (nextRaw !== undefined && nextRaw.trim().startsWith('#')) {
    errorSummary = nextRaw.trim().replace(/^#\s*/, '');
  }

  return {
    test_name: testName,
    error_summary: (errorSummary || 'BATS assertion failed').substring(0, 250),
  };
}

const POLYGLOT_FAILED_TEST_PATTERNS: ReadonlyArray<{
  readonly pattern: RegExp;
  readonly fallbackMsg: string;
}> = [
  { pattern: /^--- FAIL:\s+(\S+)/, fallbackMsg: 'Go test failed' },
  { pattern: /^test\s+(\S+)\s+\.\.\.\s+FAILED$/, fallbackMsg: 'Rust test failed' },
  { pattern: /^Failed\s+([^\s[]+)\s+\[/, fallbackMsg: '.NET xUnit/VSTest failed' },
  { pattern: /^([A-Za-z0-9_.$-]+ > [^\r\n]{1,160}) FAILED$/, fallbackMsg: 'Java JUnit/Gradle test failed' },
  { pattern: /^\d{2}:\d{2} \+\d+ -\d+: ([^\r\n]{1,160}) \[E\]$/, fallbackMsg: 'Flutter test failed' },
];

function parsePolyglotFailedLine(line: string): QaFailedTest | null {
  for (const { pattern, fallbackMsg } of POLYGLOT_FAILED_TEST_PATTERNS) {
    const match = pattern.exec(line);
    if (match?.[1]) {
      return {
        test_name: match[1].trim(),
        error_summary: fallbackMsg,
      };
    }
  }
  return null;
}

/**
 * Parsea pruebas fallidas de Pytest, Vitest, BATS-core, Go, Rust, .NET, Java y Flutter.
 */
export function parseFailedTests(rawLog: string): QaFailedTest[] {
  const clean = stripAnsi(rawLog);
  const failedTests: QaFailedTest[] = [];
  const lines = clean.split(/\r?\n/);

  for (const [i, rawLine] of lines.entries()) {
    if (failedTests.length >= 20) {
      break;
    }
    const line = rawLine.trim();

    if (line.startsWith('FAILED ')) {
      failedTests.push(parsePytestFailedItem(lines, i).item);
    } else if (line.startsWith('FAIL ') || line.includes('FAIL  tests/')) {
      failedTests.push(parseVitestFailedItem(lines, i));
    } else if (line.startsWith('not ok ')) {
      failedTests.push(parseBatsFailedItem(lines, i));
    } else {
      const polyglot = parsePolyglotFailedLine(line);
      if (polyglot) {
        failedTests.push(polyglot);
      }
    }
  }

  return failedTests;
}

function parseRadonIssue(line: string): QaLinterIssue | null {
  const parts = line.split(':');
  if (parts.length < 3) return null;
  const file = pickAt(parts, 0).trim();
  if (!file.endsWith('.py')) return null;
  const lineNum = parseInt(pickAt(parts, 1).trim(), 10);
  const rest = parts.slice(2).join(':').trim();
  const firstSpace = rest.indexOf(' ');
  if (firstSpace === -1) return null;
  const grade = rest.substring(0, firstSpace).trim();
  if (grade.length !== 1 || !['C', 'D', 'E', 'F'].includes(grade)) return null;
  const message = rest.substring(firstSpace + 1).trim();

  return {
    file,
    line: isNaN(lineNum) ? 1 : lineNum,
    rule: `radon-${grade}`,
    message,
  };
}

function parseMypyIssue(line: string): QaLinterIssue | null {
  if (!line.includes(': error:') || (!line.includes('.py:') && !line.includes('.pyi:'))) return null;
  const parts = line.split(': error:');
  const loc = pickAt(parts, 0).split(':');
  if (loc.length < 2) return null;
  const file = pickAt(loc, 0).trim();
  const lineNum = parseInt(pickAt(loc, 1).trim(), 10);
  const msgPart = parts.slice(1).join(': error:').trim();
  const ruleMatch = /\[([a-z-]+)\]$/.exec(msgPart);
  const rule = ruleMatch && ruleMatch[1] ? `mypy-${ruleMatch[1]}` : 'mypy-error';
  const message = ruleMatch ? msgPart.slice(0, ruleMatch.index).trimEnd() : msgPart;

  return {
    file,
    line: isNaN(lineNum) ? 1 : lineNum,
    rule,
    message,
  };
}

function parseRuffIssue(line: string): QaLinterIssue | null {
  const parts = line.split(':');
  if (parts.length < 4) return null;
  const file = pickAt(parts, 0).trim();
  const lineToken = pickAt(parts, 1).trim();
  const colToken = pickAt(parts, 2).trim();
  if (!/^\d+$/.test(lineToken) || !/^\d+$/.test(colToken)) return null;
  const codeAndMsg = parts.slice(3).join(':').trim();
  const ruffCodeMatch = /^([A-Z]{1,6}\d+)\s+(\S[^\r\n]*)$/.exec(codeAndMsg);
  if (!ruffCodeMatch?.[1]) return null;

  return {
    file,
    line: parseInt(lineToken, 10),
    rule: `ruff-${ruffCodeMatch[1]}`,
    message: pickAt(ruffCodeMatch, 2).trim(),
  };
}

function parseEslintStylishLine(trimmed: string, currentFile: string): QaLinterIssue | null {
  const headMatch = /^(\d+):(\d+)[ \t]+(error|warning)[ \t]+/.exec(trimmed);
  if (!headMatch) return null;
  const rest = trimmed.slice(headMatch[0].length).trim();
  const sepIdx = rest.lastIndexOf('  ');
  if (sepIdx < 0) return null;
  const ruleToken = rest.slice(sepIdx + 2).trim();
  if (!/^[\w/@-]+$/.test(ruleToken)) return null;
  return {
    file: currentFile || 'eslint',
    line: parseInt(pickAt(headMatch, 1, '1'), 10),
    rule: `eslint-${ruleToken}`,
    message: rest.slice(0, sepIdx).trim(),
  };
}

const JS_TS_VUE_FILE_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs|mts|cts|vue)$/i;

function parseEslintIssue(line: string, currentFile = ''): QaLinterIssue | null {
  if (!line.includes('error') && !line.includes('warning')) return null;
  const stylish = parseEslintStylishLine(line.trim(), currentFile);
  if (stylish) return stylish;
  const parts = line.split(':');
  if (parts.length < 4) return null;
  const file = pickAt(parts, 0).trim();
  const lineToken = pickAt(parts, 1).trim();
  const colToken = pickAt(parts, 2).trim();
  if (!JS_TS_VUE_FILE_RE.test(file) || !/^\d+$/.test(lineToken) || !/^\d+$/.test(colToken)) {
    return null;
  }
  const msgPart = parts.slice(3).join(':').trim();
  if (!/^(?:error|warning)\b/i.test(msgPart)) return null;
  const ruleMatch = /\[([\w/@-]+)\]$/.exec(msgPart);

  return {
    file,
    line: parseInt(lineToken, 10),
    rule: ruleMatch?.[1] ? `eslint-${ruleMatch[1]}` : 'eslint-issue',
    message: ruleMatch ? msgPart.slice(0, ruleMatch.index).trimEnd() : msgPart,
  };
}

function parseShellcheckGccIssue(line: string): QaLinterIssue | null {
  const scMatch = /(SC\d+)/.exec(line);
  if (!scMatch || !scMatch[1]) return null;
  const parts = line.split(':');
  if (parts.length < 3) return null;
  const file = pickAt(parts, 0).trim();
  const lineNum = parseInt(pickAt(parts, 1).trim(), 10);
  if (isNaN(lineNum)) return null;

  return {
    file,
    line: lineNum,
    rule: `shellcheck-${scMatch[1]}`,
    message: line,
  };
}

function parseShellcheckHeaderLine(line: string): { file: string; line: number } | null {
  if (!line.startsWith('In ') || !line.includes(' line ')) {
    return null;
  }
  const match = /^In\s+(\S+)\s+line\s+(\d+):/.exec(line);
  if (!match?.[1] || !match[2]) {
    return null;
  }
  return { file: match[1], line: parseInt(match[2], 10) };
}

function parseShellcheckBlocks(lines: string[]): QaLinterIssue[] {
  const issues: QaLinterIssue[] = [];
  let currentFile = '';
  let currentLine = 1;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) {
      currentFile = '';
      continue;
    }
    const header = parseShellcheckHeaderLine(line);
    if (header) {
      currentFile = header.file;
      currentLine = header.line;
      continue;
    }
    const scMatch = currentFile && line.includes('SC') ? /(SC\d+)/.exec(line) : null;
    if (scMatch?.[1]) {
      issues.push({
        file: currentFile,
        line: currentLine,
        rule: `shellcheck-${scMatch[1]}`,
        message: line,
      });
    }
  }

  return issues;
}

function parsePsalmIssue(line: string): QaLinterIssue | null {
  if (!line.startsWith('ERROR:')) return null;
  const parts = line.slice('ERROR:'.length).split(' - ');
  if (parts.length < 3) return null;
  const ruleCode = pickAt(parts, 0).trim();
  const locMatch = /^([^:\r\n]+):(\d+):\d+$/.exec(pickAt(parts, 1).trim());
  if (!/^[\w-]+$/.test(ruleCode) || !locMatch) return null;
  const message = parts.slice(2).join(' - ').trim();
  return {
    file: pickAt(locMatch, 1).trim(),
    line: parseInt(pickAt(locMatch, 2, '1'), 10),
    rule: `psalm-${ruleCode}`,
    message,
  };
}

function parsePhpstanIssue(line: string): QaLinterIssue | null {
  const match = /^([^:]+\.php):(\d+):(.+)$/.exec(line);
  if (match) {
    return {
      file: pickAt(match, 1).trim(),
      line: parseInt(pickAt(match, 2, '1'), 10),
      rule: 'phpstan-error',
      message: pickAt(match, 3).trim(),
    };
  }
  return null;
}

function parseGolangciIssue(line: string): QaLinterIssue | null {
  const goIdx = line.indexOf('.go:');
  if (goIdx <= 0 || !line.endsWith(')')) return null;
  const openParen = line.lastIndexOf(' (');
  if (openParen <= goIdx) return null;
  const linter = line.slice(openParen + 2, -1);
  if (!/^[a-z0-9_-]+$/.test(linter)) return null;
  const head = line.slice(0, openParen);
  const loc = /^([^:\s]+\.go):(\d+):/.exec(head);
  if (!loc?.[1] || !loc[2]) return null;
  const msg = head.slice(loc[0].length).replace(/^\d+:/, '').trim();
  return msg ? { file: loc[1], line: parseInt(loc[2], 10), rule: `golangci-${linter}`, message: msg } : null;
}

function parseRoslynIssue(line: string): QaLinterIssue | null {
  const csIdx = line.indexOf('.cs(');
  if (csIdx <= 0) return null;
  const closeIdx = line.indexOf('):', csIdx);
  if (closeIdx <= csIdx) return null;
  const file = line.slice(0, csIdx + 3).trim();
  const lineStr = pickAt(line.slice(csIdx + 4, closeIdx).split(','), 0).trim();
  if (!/^\d+$/.test(lineStr)) return null;
  const body = line.slice(closeIdx + 2).trim();
  const codeM = /^(?:error|warning) ([A-Z]{2,8}\d+): (.+)$/.exec(body);
  if (!codeM?.[1] || !codeM[2]) return null;
  return { file, line: parseInt(lineStr, 10), rule: `roslyn-${codeM[1]}`, message: codeM[2].trim() };
}

function parseDartAnalyzeIssue(line: string): QaLinterIssue | null {
  const sep = line.includes(' • ') ? ' • ' : ' - ';
  const parts = line.split(sep).map((p) => p.trim());
  if (parts.length !== 4 || !/^(?:error|warning|info)$/i.test(pickAt(parts, 0))) return null;
  const locParts = pickAt(parts, 2).split(':');
  const file = pickAt(locParts, 0);
  const lineTok = pickAt(locParts, 1);
  const rule = pickAt(parts, 3);
  if (!file.endsWith('.dart') || !/^\d+$/.test(lineTok) || !/^[a-z0-9_]+$/.test(rule)) return null;
  return { file, line: parseInt(lineTok, 10), rule: `dart-${rule}`, message: pickAt(parts, 1) };
}

function parseJavaLinterIssue(line: string): QaLinterIssue | null {
  if (!line.startsWith('[ERROR] ') && !line.startsWith('[WARN] ')) return null;
  if (!line.endsWith(']')) return null;
  const lastBr = line.lastIndexOf(' [');
  if (lastBr <= 8) return null;
  const rule = line.slice(lastBr + 2, -1);
  if (!/^[A-Za-z0-9_.-]+$/.test(rule)) return null;
  const body = line.slice(line.indexOf(' ') + 1, lastBr).trim();
  const locM = /^([^:\s]+\.(?:java|kt)):\[(\d+)/.exec(body);
  if (!locM?.[1] || !locM[2]) return null;
  const closeBr = body.indexOf(']', locM[0].length);
  if (closeBr < 0) return null;
  const msg = body.slice(closeBr + 1).trim();
  return msg ? { file: locM[1], line: parseInt(locM[2], 10), rule: `java-${rule}`, message: msg } : null;
}

function parsePolyglotSingleLineIssue(line: string): QaLinterIssue | null {
  return (
    parseGolangciIssue(line) ||
    parseRoslynIssue(line) ||
    parseDartAnalyzeIssue(line) ||
    parseJavaLinterIssue(line)
  );
}

function parseSingleLineIssue(line: string, currentFile = ''): QaLinterIssue | null {
  return (
    parseRadonIssue(line) ||
    parseMypyIssue(line) ||
    parseRuffIssue(line) ||
    parseShellcheckGccIssue(line) ||
    parseEslintIssue(line, currentFile) ||
    parsePsalmIssue(line) ||
    parsePhpstanIssue(line) ||
    parsePolyglotSingleLineIssue(line)
  );
}

const RUFF_FULL_HEADER_RE = /^([A-Z]{1,6}\d+)\s+(\S[^\r\n]*)$/;

function parseRuffFullLocation(line: string): { file: string; line: number } | null {
  if (!line.startsWith('-->')) return null;
  const rest = line.slice(3).trimStart();
  const lastColon = rest.lastIndexOf(':');
  if (lastColon <= 0 || !/^\d+$/.test(rest.slice(lastColon + 1))) {
    return null;
  }
  const beforeCol = rest.slice(0, lastColon);
  const lineColon = beforeCol.lastIndexOf(':');
  if (lineColon <= 0 || !/^\d+$/.test(beforeCol.slice(lineColon + 1))) {
    return null;
  }
  const file = beforeCol.slice(0, lineColon).trim();
  return file ? { file, line: parseInt(beforeCol.slice(lineColon + 1), 10) } : null;
}

function parseRuffFullBlocks(lines: readonly string[]): QaLinterIssue[] {
  const issues: QaLinterIssue[] = [];
  let pendingRule = '';
  let pendingMsg = '';
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) {
      pendingRule = '';
      pendingMsg = '';
      continue;
    }
    const loc = pendingRule ? parseRuffFullLocation(line) : null;
    if (loc) {
      issues.push({
        file: loc.file,
        line: loc.line,
        rule: `ruff-${pendingRule}`,
        message: pendingMsg,
      });
      pendingRule = '';
      pendingMsg = '';
      continue;
    }
    const headerMatch = RUFF_FULL_HEADER_RE.exec(line);
    if (headerMatch?.[1] && !line.includes('eslint') && !/^\d+:\d+/.test(line)) {
      pendingRule = headerMatch[1];
      pendingMsg = pickAt(headerMatch, 2).trim();
    } else if (!line.startsWith('|') && !line.startsWith('^') && !/^\d+\s*\|/.test(line)) {
      pendingRule = '';
      pendingMsg = '';
    }
  }
  return issues;
}

function parseRustDiagHeader(line: string): { rule: string; msg: string } | null {
  const colonIdx = line.indexOf(': ');
  if (colonIdx <= 0) return null;
  const head = line.slice(0, colonIdx);
  const msg = line.slice(colonIdx + 2).trim();
  if (!msg) return null;
  if (head === 'error' || head === 'warning') {
    return { rule: `clippy-${head}`, msg };
  }
  const codeM = /^(?:error|warning)\[([A-Za-z0-9_:-]+)\]$/.exec(head);
  return codeM?.[1] ? { rule: `rustc-${codeM[1]}`, msg } : null;
}

function parseRustClippyBlocks(lines: readonly string[]): QaLinterIssue[] {
  const issues: QaLinterIssue[] = [];
  let pendingRule = '';
  let pendingMsg = '';
  for (const rawLine of lines) {
    const line = rawLine.trim();
    const loc = pendingMsg ? parseRuffFullLocation(line) : null;
    if (loc && loc.file.endsWith('.rs')) {
      issues.push({
        file: loc.file,
        line: loc.line,
        rule: pendingRule || 'clippy-issue',
        message: pendingMsg,
      });
      pendingRule = '';
      pendingMsg = '';
      continue;
    }
    const header = parseRustDiagHeader(line);
    if (header) {
      pendingRule = header.rule;
      pendingMsg = header.msg;
    } else if (!line) {
      pendingRule = '';
      pendingMsg = '';
    }
  }
  return issues;
}

function isEslintFileHeader(line: string): boolean {
  if (!line || /\s/.test(line) || line.startsWith('-')) return false;
  const withoutWinDrive = /^[a-zA-Z]:\\/.test(line) ? line.slice(2) : line;
  if (withoutWinDrive.includes(':')) return false;
  return JS_TS_VUE_FILE_RE.test(line);
}

/**
 * Parsea problemas de linters y complejidad ciclomática / cognitiva.
 */
export function parseLinterAndComplexity(rawLog: string): QaLinterIssue[] {
  const clean = stripAnsi(rawLog);
  const lines = clean.split(/\r?\n/);
  const issues: QaLinterIssue[] = [];
  let currentEslintFile = '';

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    if (isEslintFileHeader(line)) {
      currentEslintFile = line;
      continue;
    }
    const issue = parseSingleLineIssue(line, currentEslintFile);
    if (issue) issues.push(issue);
  }

  issues.push(
    ...parseRuffFullBlocks(lines),
    ...parseRustClippyBlocks(lines),
    ...parseShellcheckBlocks(lines)
  );

  return issues.slice(0, 25);
}

/**
 * Parsea alertas de seguridad de Trivy y Bandit.
 */
const SEVERITY_PATTERNS: Record<'CRITICAL' | 'HIGH', RegExp> = {
  CRITICAL: /(?:Severity:\s*CRITICAL|\bCRITICAL\s+(?:severity|risk|vulnerability|vulnerabilities)\b|\[CRITICAL\])/i,
  HIGH: /(?:Severity:\s*HIGH|\bHIGH\s+(?:severity|risk|vulnerability|vulnerabilities)\b|\[HIGH\])/i,
};

function countSeverityHits(clean: string, level: 'CRITICAL' | 'HIGH'): number {
  const severityRe = SEVERITY_PATTERNS[level];
  let hits = 0;
  for (const line of clean.split(/\r?\n/)) {
    if (severityRe.test(line) || (line.includes(level) && /\bCVE-\d{4}-\d+\b/.test(line))) {
      hits += 1;
    }
  }
  return Math.min(hits, 10);
}

export function parseSecurityAlerts(rawLog: string): QaSecurityAlerts {
  const clean = stripAnsi(rawLog);
  let critical = 0;
  let high = 0;

  let summaryFound = false;
  for (const line of clean.split(/\r?\n/)) {
    const critSummary = /\bCRITICAL:\s*(\d+)/i.exec(line);
    const highSummary = /\bHIGH:\s*(\d+)/i.exec(line);
    if (critSummary?.[1] && highSummary?.[1]) {
      critical += parseInt(critSummary[1], 10);
      high += parseInt(highSummary[1], 10);
      summaryFound = true;
    }
  }
  if (summaryFound) {
    return { critical, high };
  }

  const critCountMatch = /CRITICAL\s*\|\s*(\d+)/i.exec(clean) || /CRITICAL:\s*(\d+)/i.exec(clean);
  const highCountMatch = /HIGH\s*\|\s*(\d+)/i.exec(clean) || /HIGH:\s*(\d+)/i.exec(clean);

  if (critCountMatch) {
    critical = parseInt(pickAt(critCountMatch, 1, '0'), 10);
  } else if (!clean.includes('no security findings')) {
    critical = countSeverityHits(clean, 'CRITICAL');
  }

  if (highCountMatch) {
    high = parseInt(pickAt(highCountMatch, 1, '0'), 10);
  } else if (!clean.includes('no security findings')) {
    high = countSeverityHits(clean, 'HIGH');
  }

  return { critical, high };
}

const MUTATION_SCORE_PATTERNS: readonly RegExp[] = [
  /Mutation Score Indicator \(MSI\):\s*([0-9.]+)%/i,
  /Mutation score:\s*([0-9.]+)%/i,
  /The final mutation score is\s+([0-9.]+)\s*%/i,
  /Generated\s+\d+\s+mutations\s+Killed\s+\d+\s+\(([0-9.]+)%\)/i,
  /Mutation efficacy:\s*([0-9.]+)%/i,
];

const MUTATION_SURVIVED_PATTERNS: readonly RegExp[] = [
  /Mutants survived:\s*(\d+)/i,
  /survived:\s*(\d+)/i,
  /\bLived:\s*(\d+)/i,
  /\bUndetected:\s*(\d+)/i,
  /\b(\d+)[ \t]+missed\b/i,
  /\b(\d+)[ \t]+escaped/i,
  /\b(\d+)[ \t]+mutants were not covered/i,
];

function matchFirstPattern(clean: string, patterns: readonly RegExp[]): RegExpExecArray | null {
  for (const pattern of patterns) {
    const found = pattern.exec(clean);
    if (found) return found;
  }
  return null;
}

const CARGO_MUTANTS_RATIO_RE = /\b(\d+)[ \t]+caught,[ \t]+(\d+)[ \t]+missed\b/i;

function computeMutationScore(clean: string, scoreMatch: RegExpExecArray | null): number {
  if (scoreMatch) return parseFloat(pickAt(scoreMatch, 1, '0'));
  const ratioMatch = CARGO_MUTANTS_RATIO_RE.exec(clean);
  if (!ratioMatch) return 0;
  const caught = parseInt(pickAt(ratioMatch, 1, '0'), 10);
  const missed = parseInt(pickAt(ratioMatch, 2, '0'), 10);
  const total = caught + missed;
  return total > 0 ? (caught / total) * 100 : 0;
}

/**
 * Parsea resúmenes de pruebas de mutación (Mutmut, Stryker, PITest, gremlins, mutation_test, cargo-mutants).
 */
export function parseMutation(rawLog: string): QaMutationSummary | null {
  const clean = stripAnsi(rawLog);
  const scoreMatch = matchFirstPattern(clean, MUTATION_SCORE_PATTERNS);
  const survivedMatch = matchFirstPattern(clean, MUTATION_SURVIVED_PATTERNS);
  if (!scoreMatch && !survivedMatch) {
    return null;
  }
  const mutationScore = computeMutationScore(clean, scoreMatch);
  const mutantsSurvived = survivedMatch ? parseInt(pickAt(survivedMatch, 1, '0'), 10) : 0;
  return {
    mutation_score: Math.round(mutationScore * 100) / 100,
    mutants_survived: mutantsSurvived,
  };
}

const STATUS_PASSED = 'PASSED' as const;
const STATUS_FAILED = 'FAILED' as const;
const STATUS_SKIPPED = 'SKIPPED' as const;
export type QaStageStatus = typeof STATUS_PASSED | typeof STATUS_FAILED | typeof STATUS_SKIPPED;

const TEST_STAGE_NAMES = new Set([
  'integration',
  'bdd',
  'e2e',
  'contracts',
  'ci',
  'mutation',
  'migration',
]);

const MIGRATION_EVIDENCE_RE =
  /\b(?:alembic|running upgrade|no new upgrade operations detected|doctrine:migrations|artisan migrate|verify_alembic_orm_parity|paridad orm|dotnet ef|ef migrations|database update|flyway|liquibase|goose|golang-migrate|sqlx migrate|diesel migration|sqlc)\b/i;

const EXPLICIT_TEST_COUNT_RULES: ReadonlyArray<{ readonly pattern: RegExp; readonly sumTwoGroups?: true }> = [
  { pattern: /\bTests:?\s+(\d+)\s+failed\s*\|\s*(\d+)\s+passed\b/i, sumTwoGroups: true },
  { pattern: /\b(\d+)\s+failed,\s+(\d+)\s+passed\b/i, sumTwoGroups: true },
  { pattern: /\b(?:Passed|Failed)!\s*-\s*Failed:\s*(\d+),\s*Passed:\s*(\d+)/i, sumTwoGroups: true },
  { pattern: /\bTest summary:\s*total:\s*(\d+)/i },
  { pattern: /\btest result:\s*(?:ok|FAILED)\.\s*(\d+)\s+passed;\s*(\d+)\s+failed/i, sumTwoGroups: true },
  { pattern: /\bTests run:\s*(\d+),\s*Failures:/i },
  { pattern: /\b(\d+)\s+tests?\s+completed\b/i },
  { pattern: /^\d{2}:\d{2}\s+\+(\d+)\s+-(\d+):\s+Some tests failed\./m, sumTwoGroups: true },
  { pattern: /^\d{2}:\d{2}\s+\+(\d+):\s+All tests passed!/m },
  { pattern: /\bTests:?\s+(\d+)\s+(?:passed|failed)\b/i },
  { pattern: /\bTests:\s*(\d+)\b/i },
  { pattern: /\bOK\s*\((\d+)\s+tests?\b/i },
  { pattern: /[ℹ#]\s*tests\s+(\d+)\b/i },
  { pattern: /^[ \t]*1\.\.(\d+)[ \t]*$/m },
  { pattern: /\bscenarios:\s*(\d+)\b/i },
  { pattern: /\bRan\s+(\d+)\s+tests?\s+in\b/i },
  { pattern: /\b(\d+)\s+failed\s+in\s+[0-9.]+s\b/i },
  { pattern: /\b(\d+)\s+passed\b/i },
];

const ZERO_TEST_INDICATOR_PATTERNS: readonly RegExp[] = [
  /\bcollected\s+0\s+items?\b/i,
  /\bno tests ran\b/i,
  /\b0\s+selected\b/i,
  /\bno test files found\b/i,
  /\bno tests found\b/i,
  /\bno tests executed\b/i,
  /> Task :test[ \t]+(?:NO-SOURCE|SKIPPED)\b/i,
];

export interface QaTestsDetected {
  detected: boolean;
  count: number;
}

function parseFallbackTestCount(clean: string): QaTestsDetected {
  const pytestCollectedMatch = /\bcollected\s+(\d+)\s+items?\b/i.exec(clean);
  if (pytestCollectedMatch) {
    return { detected: true, count: parseInt(pickAt(pytestCollectedMatch, 1, '0'), 10) };
  }

  const tapOkMatches = clean.match(/^ok\s+\d+\b/gm);
  if (tapOkMatches && tapOkMatches.length > 0) {
    return { detected: true, count: tapOkMatches.length };
  }

  const goPassMatches = clean.match(/^--- (?:PASS|FAIL):/gm) ?? clean.match(/^ok\t\S+\t/gm);
  if (goPassMatches && goPassMatches.length > 0) {
    return { detected: true, count: goPassMatches.length };
  }

  if (/^> Task :test[ \t]*$/m.test(clean) && /\bBUILD SUCCESSFUL\b/.test(clean)) {
    return { detected: true, count: 1 };
  }

  return { detected: false, count: 0 };
}

/**
 * Detecta la cantidad de pruebas ejecutadas a partir de resúmenes de pytest,
 * Vitest, node --test, BATS, Pest/PHPUnit, Gradle, .NET, Go, Rust, Flutter y Karate.
 */
export function parseTestsDetected(rawLog: string): QaTestsDetected {
  const clean = stripAnsi(rawLog);

  for (const rule of EXPLICIT_TEST_COUNT_RULES) {
    const match = rule.pattern.exec(clean);
    if (match) {
      const first = parseInt(pickAt(match, 1, '0'), 10);
      const second = rule.sumTwoGroups ? parseInt(pickAt(match, 2, '0'), 10) : 0;
      return { detected: true, count: first + second };
    }
  }

  for (const zeroPattern of ZERO_TEST_INDICATOR_PATTERNS) {
    if (zeroPattern.test(clean)) {
      return { detected: true, count: 0 };
    }
  }

  return parseFallbackTestCount(clean);
}

/**
 * Determina el estado PASSED, FAILED o SKIPPED a partir de los datos parseados.
 */
export interface EvaluateQaStatusInput {
  readonly exitCode: number;
  readonly stage: string;
  readonly failedTestsCount: number;
  readonly coverage: QaCoverageSummary;
  readonly linterIssuesCount: number;
  readonly testsDetected: QaTestsDetected;
  readonly blockingSecurityAlertsCount?: number;
  readonly hasStageEvidence?: boolean;
  readonly mutationSummary?: QaMutationSummary | null;
  readonly mutationThreshold?: number;
}

function evaluateUnitStageStatus(
  coverage: QaCoverageSummary,
  testsDetected: QaTestsDetected
): QaStageStatus {
  if (testsDetected.detected && testsDetected.count === 0) {
    return STATUS_SKIPPED;
  }
  if (!coverage.detected || !coverage.passed) {
    return STATUS_FAILED;
  }
  if (!testsDetected.detected) {
    return STATUS_SKIPPED;
  }
  return STATUS_PASSED;
}

function evaluateAllStageStatus(
  coverage: QaCoverageSummary,
  linterIssuesCount: number,
  testsDetected: QaTestsDetected
): QaStageStatus {
  if ((coverage.detected && !coverage.passed) || linterIssuesCount > 0) {
    return STATUS_FAILED;
  }
  return !testsDetected.detected || testsDetected.count === 0 ? STATUS_SKIPPED : STATUS_PASSED;
}

function evaluateMutationStageStatus(
  mutationSummary: QaMutationSummary | null | undefined,
  mutationThreshold: number,
  testsDetected: QaTestsDetected
): QaStageStatus {
  if (!mutationSummary) {
    return !testsDetected.detected || testsDetected.count === 0 ? STATUS_SKIPPED : STATUS_PASSED;
  }
  return mutationSummary.mutation_score < mutationThreshold ? STATUS_FAILED : STATUS_PASSED;
}

function evaluateStageSpecificStatus(input: EvaluateQaStatusInput): QaStageStatus | null {
  const { stage, coverage, linterIssuesCount, testsDetected, mutationSummary, mutationThreshold } = input;
  if (stage === 'unit') {
    return evaluateUnitStageStatus(coverage, testsDetected);
  }
  if (stage === 'all') {
    return evaluateAllStageStatus(coverage, linterIssuesCount, testsDetected);
  }
  if (stage === 'lint') {
    return linterIssuesCount > 0 ? STATUS_FAILED : STATUS_PASSED;
  }
  if (stage === 'mutation') {
    return evaluateMutationStageStatus(
      mutationSummary,
      mutationThreshold ?? DEFAULT_MUTATION_THRESHOLD,
      testsDetected
    );
  }
  return null;
}

function evaluateQaStatus(input: EvaluateQaStatusInput): QaStageStatus {
  const {
    exitCode,
    stage,
    failedTestsCount,
    testsDetected,
    blockingSecurityAlertsCount = 0,
    hasStageEvidence = false,
  } = input;
  if (exitCode !== 0 || failedTestsCount > 0 || blockingSecurityAlertsCount > 0) {
    return STATUS_FAILED;
  }

  const stageStatus = evaluateStageSpecificStatus(input);
  if (stageStatus !== null) {
    return stageStatus;
  }
  if (
    TEST_STAGE_NAMES.has(stage) &&
    !hasStageEvidence &&
    (!testsDetected.detected || testsDetected.count === 0)
  ) {
    return STATUS_SKIPPED;
  }

  return STATUS_PASSED;
}

/**
 * Función unificada que orquesta todos los parsers ahorradores de tokens,
 * transformando miles de líneas de salida de Docker en un JSON compacto de menos de 40 líneas.
 */
export interface ParseQaOutputOptions {
  readonly durationMs?: number;
  readonly exitCode?: number;
  readonly coverageThreshold?: number;
  readonly mutationThreshold?: number;
}

export function parseQaOutput(
  stdout: string,
  stderr: string,
  stage: string,
  options: ParseQaOutputOptions = {}
): QaExecutionResult {
  const {
    durationMs = 0,
    exitCode = 0,
    coverageThreshold = DEFAULT_COVERAGE_THRESHOLD,
    mutationThreshold = DEFAULT_MUTATION_THRESHOLD,
  } = options;
  const combinedLog = `${stdout}\n${stderr}`;

  const coverage = parseCoverage(combinedLog, coverageThreshold);
  const failedTests = parseFailedTests(combinedLog);
  const linterIssues = parseLinterAndComplexity(combinedLog);
  const securityAlerts = parseSecurityAlerts(combinedLog);
  const mutationSummary = parseMutation(combinedLog);
  const testsDetected = parseTestsDetected(combinedLog);
  const tailLog = parseTailLog(combinedLog, 15);

  const blockingSecurityAlertsCount = securityAlerts.critical + securityAlerts.high;
  const hasStageEvidence =
    (stage === 'mutation' && mutationSummary !== null) ||
    (stage === 'migration' && MIGRATION_EVIDENCE_RE.test(combinedLog));

  const status = evaluateQaStatus({
    exitCode,
    stage,
    failedTestsCount: failedTests.length,
    coverage,
    linterIssuesCount: linterIssues.length,
    testsDetected,
    blockingSecurityAlertsCount,
    hasStageEvidence,
    mutationSummary,
    mutationThreshold,
  });

  return {
    status,
    stage,
    exit_code: exitCode,
    duration_ms: durationMs,
    tests_detected: testsDetected.count,
    coverage,
    failed_tests: failedTests,
    linter_and_complexity_issues: linterIssues,
    security_alerts: securityAlerts,
    mutation_summary: mutationSummary,
    tail_log: tailLog,
  };
}
