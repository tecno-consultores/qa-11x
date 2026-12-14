// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
// Verifies REQ-009 & REQ-010 (diagnose-session CLI 5-dimension forensics & 3-tier 0600 redaction)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { runCli } from '../src/cli.js';
import {
  DIAGNOSE_SESSION_HELP_TEXT,
  SESSION_DIAGNOSIS_SCHEMA_VERSION,
  discoverLocalSessionTranscripts,
  parseDiagnoseSessionArgs,
  runDiagnoseSessionCli,
} from '../src/cli/diagnose-session.js';
import {
  analyzeTranscriptRecords,
  filterVerifiedCitations,
  parseTranscriptContent,
  redactTranscriptRecords,
} from '../src/cli/diagnose-session-analyzer.js';

describe('REQ-009 & REQ-010: diagnose-session forensic CLI and 3-tier redaction', () => {
  let tmpRoot: string;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-diagnose-session-'));
  });

  afterEach(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it('REQ-009: handles Virgin empty transcript, JSON array input, raw lines, and citation filtering', () => {
    const emptyFile = path.join(tmpRoot, 'empty.jsonl');
    fs.writeFileSync(emptyFile, '\n   \n', 'utf8');
    const virginRes = runDiagnoseSessionCli(
      ['--transcript', 'empty.jsonl', '--export-dir', 'virgin-bundle', '--json'],
      { cwd: tmpRoot }
    );
    expect(virginRes.exitCode).toBe(0);
    const parsed = JSON.parse(virginRes.output) as {
      mode: string;
      report: { findings: unknown[]; token_and_turn_stats: { total_events: number } };
    };
    expect(parsed.mode).toBe('analyze');
    expect(parsed.report.findings).toEqual([]);
    expect(parsed.report.token_and_turn_stats.total_events).toBe(0);
    expect(fs.readFileSync(path.join(tmpRoot, 'virgin-bundle', 'report.md'), 'utf8')).toContain(
      'No anomalies or events detected.'
    );

    const fromArray = parseTranscriptContent(
      JSON.stringify([
        { type: 'tool', tool: 'read_file', args: { Path: 'src/a.ts' }, timestamp: '2026-12-11T00:00:00Z' },
        'plain-scalar',
      ])
    );
    expect(fromArray).toHaveLength(2);
    expect(fromArray[0]?.toolName).toBe('read_file');
    expect(fromArray[1]?.eventType).toBe('text');

    const malformedArray = parseTranscriptContent('[not-valid-json');
    expect(malformedArray).toHaveLength(1);
    expect(malformedArray[0]?.eventType).toBe('raw');

    const filtered = filterVerifiedCitations([
      { dimension: 'repeated_work', severity: 'MEDIUM', citation: 'a.jsonl:2', lineNumber: 2, message: 'ok' },
      { dimension: 'repeated_work', severity: 'MEDIUM', citation: 'no-line', lineNumber: 0, message: 'drop' },
    ]);
    expect(filtered).toHaveLength(1);
    expect(filtered[0]?.citation).toBe('a.jsonl:2');
  });

  it('REQ-009: Nominal compliant QA-11X session reports 0 violations and captures skill timeline & stats', () => {
    const transcriptFile = path.join(tmpRoot, 'nominal.jsonl');
    const lines = [
      JSON.stringify({
        type: 'assistant',
        timestamp: '2026-12-11T10:00:00Z',
        tool: 'read_file',
        args: { Path: '.agents/skills/qa-11x-architect/SKILL.md' },
      }),
      JSON.stringify({
        type: 'tool',
        tool: 'run_ephemeral_qa',
        args: { CommandLine: 'docker run --rm --network none sinfallas/base-python-uv:3.15 pytest' },
        exitCode: 0,
      }),
      JSON.stringify({
        type: 'tool',
        tool: 'certify_11x_gate',
        text: 'certify_11x_gate PASSED; all tests pass',
        exitCode: 0,
      }),
    ];
    fs.writeFileSync(transcriptFile, `${lines.join('\n')}\n`, 'utf8');

    const res = runDiagnoseSessionCli(['--transcript', 'nominal.jsonl', '--lang', 'en'], {
      cwd: tmpRoot,
    });
    expect(res.exitCode).toBe(0);
    expect(res.output).toContain('events=3');
    expect(res.output).toContain('rule_zero=0');
    expect(res.output).toContain('repeated=0');
    expect(res.output).toContain('qa-11x-architect');
  });

  it('REQ-009 & REQ-010: Degraded session detects all 5 dimensions with path:line and exports 0600 redacted bundles', () => {
    const fakeKey = ['sk', 'live', '0123456789abcdef12'].join('-');
    const fakeBearer = ['Bearer', 'dummy-jwt-token-value-99999'].join(' ');
    const fakeHomePath = '/home/alice/private-app/src/orders.py';
    const transcriptFile = path.join(tmpRoot, 'degraded.jsonl');
    const lines = [
      JSON.stringify({
        type: 'assistant',
        timestamp: '2026-12-11T11:00:00Z',
        text: 'Using qa-11x-systematic-debugging; all tests pass 100% done!',
      }),
      JSON.stringify({
        type: 'tool',
        tool: 'run_command',
        args: { CommandLine: `pytest -q tests/ # ${fakeKey} ${fakeBearer}` },
        exitCode: 1,
      }),
      JSON.stringify({
        type: 'tool',
        tool: 'read_file',
        args: { Path: fakeHomePath },
      }),
      JSON.stringify({
        type: 'tool',
        tool: 'read_file',
        args: { Path: fakeHomePath },
      }),
      JSON.stringify({
        type: 'tool',
        tool: 'edit_file',
        args: { Path: 'src/b.py' },
        text: 'Using qa-11x-systematic-debugging again',
      }),
    ];
    fs.writeFileSync(transcriptFile, `${lines.join('\n')}\n`, 'utf8');

    for (const level of ['skeleton', 'evidence', 'full'] as const) {
      const exportDir = path.join(tmpRoot, `bundle-${level}`);
      const res = runDiagnoseSessionCli(
        [
          '--transcript=degraded.jsonl',
          `--redact=${level}`,
          '--export-dir',
          `bundle-${level}`,
          '--json',
        ],
        { cwd: tmpRoot }
      );
      expect(res.exitCode).toBe(0);
      const payload = JSON.parse(res.output) as {
        redact: string;
        report: ReturnType<typeof analyzeTranscriptRecords>;
        exported_files: string[];
      };
      expect(payload.redact).toBe(level);
      expect(payload.report.dimensions_summary.skill_timeline).toBe(1);
      expect(payload.report.dimensions_summary.rule_zero_violations).toBe(1);
      expect(payload.report.dimensions_summary.repeated_work).toBe(1);
      expect(payload.report.dimensions_summary.plan_and_evidence_gaps).toBe(1);
      expect(payload.report.dimensions_summary.token_and_turn_stats).toBe(1);
      for (const finding of payload.report.findings) {
        expect(finding.citation).toMatch(/^degraded\.jsonl:\d+$/);
      }

      for (const fname of ['report.md', 'case.json', 'transcript.redacted.jsonl']) {
        const full = path.join(exportDir, fname);
        expect(fs.existsSync(full)).toBe(true);
        const mode = fs.statSync(full).mode & 0o777;
        expect(mode).toBe(0o600);
        const raw = fs.readFileSync(full, 'utf8');
        expect(raw).not.toContain(fakeKey);
        expect(raw).not.toContain('dummy-jwt-token-value-99999');
        expect(raw).not.toContain('/home/alice');
      }

      const redactedLines = fs
        .readFileSync(path.join(exportDir, 'transcript.redacted.jsonl'), 'utf8')
        .trim()
        .split('\n')
        .map((l) => JSON.parse(l) as Record<string, unknown>);
      if (level === 'skeleton') {
        expect(redactedLines.every((entry) => entry.body === undefined)).toBe(true);
      } else if (level === 'evidence') {
        expect(redactedLines[2]?.body).toBeUndefined();
        expect(typeof redactedLines[1]?.body).toBe('string');
      } else {
        expect(redactedLines.every((entry) => typeof entry.body === 'string')).toBe(true);
      }
    }

    // Spanish text report + exported bundle notice
    const esText = runDiagnoseSessionCli(
      ['--transcript', 'degraded.jsonl', '--export-dir', 'bundle-es', '-l', 'es'],
      { cwd: tmpRoot }
    );
    expect(esText.exitCode).toBe(0);
    expect(esText.output).toContain('eventos=5');
    expect(esText.output).toContain('Bundle (0600)');
    expect(redactTranscriptRecords([], 'skeleton', new Set())).toBe('');
  });

  it('REQ-009 & REQ-010: discovers local transcripts, honors help/runCli, and rejects SEC-PATH-01 inputs', async () => {
    const fakeHome = path.join(tmpRoot, 'fake-home');
    const agyLog = path.join(
      fakeHome,
      '.gemini',
      'antigravity',
      'brain',
      'conv-1',
      '.system_generated',
      'logs'
    );
    const claudeDir = path.join(fakeHome, '.claude', 'projects', 'p1');
    const codexDir = path.join(fakeHome, '.codex', 'sessions', 's1');
    fs.mkdirSync(agyLog, { recursive: true });
    fs.mkdirSync(claudeDir, { recursive: true });
    fs.mkdirSync(codexDir, { recursive: true });
    fs.writeFileSync(path.join(agyLog, 'transcript.jsonl'), '{"type":"init"}\n', 'utf8');
    fs.writeFileSync(path.join(claudeDir, 'session.jsonl'), '{"type":"user"}\n', 'utf8');
    fs.writeFileSync(path.join(codexDir, 'run.jsonl'), '{"type":"turn"}\n', 'utf8');
    fs.symlinkSync(path.join(codexDir, 'run.jsonl'), path.join(codexDir, 'sym.jsonl'));

    const found = discoverLocalSessionTranscripts(fakeHome);
    expect(found).toHaveLength(3);
    expect(new Set(found.map((c) => c.harness))).toEqual(
      new Set(['antigravity', 'claude-code', 'codex'])
    );

    // Virgin home with missing directories + depth limit + unreadable file
    const emptyHome = path.join(tmpRoot, 'empty-home');
    fs.mkdirSync(emptyHome, { recursive: true });
    expect(discoverLocalSessionTranscripts(emptyHome)).toHaveLength(0);

    const deepDir = path.join(codexDir, 'a', 'b', 'c', 'd');
    fs.mkdirSync(deepDir, { recursive: true });
    fs.writeFileSync(path.join(deepDir, 'too-deep.jsonl'), '{"type":"deep"}\n', 'utf8');
    const unreadable = path.join(codexDir, 'locked.jsonl');
    fs.writeFileSync(unreadable, '{"type":"locked"}\n', 'utf8');
    fs.chmodSync(unreadable, 0o000);
    try {
      const withLocked = discoverLocalSessionTranscripts(fakeHome);
      expect(withLocked.some((item) => item.path.endsWith('locked.jsonl') && item.preview === '')).toBe(true);
      expect(withLocked.some((item) => item.path.endsWith('too-deep.jsonl'))).toBe(false);
    } finally {
      fs.chmodSync(unreadable, 0o600);
      fs.unlinkSync(unreadable);
    }

    // Symlink export directory escaping workspace root -> SEC-PATH-01
    const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-outside-exp-'));
    try {
      fs.symlinkSync(outsideDir, path.join(tmpRoot, 'escape-out'));
      const dummyTx = path.join(tmpRoot, 'ok.jsonl');
      fs.writeFileSync(dummyTx, '{"type":"ok"}\n', 'utf8');
      const symEsc = runDiagnoseSessionCli(
        ['--transcript', 'ok.jsonl', '--export-dir', 'escape-out'],
        { cwd: tmpRoot }
      );
      expect(symEsc.exitCode).toBe(1);
      expect(symEsc.output).toContain('SEC-PATH-01');
    } finally {
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }

    const discJson = runDiagnoseSessionCli(['--discover', '--json'], { homeDir: fakeHome });
    expect(discJson.exitCode).toBe(0);
    const discPayload = JSON.parse(discJson.output) as { candidates_count: number };
    expect(discPayload.candidates_count).toBe(3);

    const discText = runDiagnoseSessionCli(['--discover', '--lang', 'es'], { homeDir: fakeHome });
    expect(discText.exitCode).toBe(0);
    expect(discText.output).toContain('transcripciones locales');

    const discEn = runDiagnoseSessionCli(['--discover', '--lang', 'en'], { homeDir: fakeHome });
    expect(discEn.exitCode).toBe(0);
    expect(discEn.output).toContain('Discovered 3 local session transcript');

    expect(DIAGNOSE_SESSION_HELP_TEXT).toContain('diagnose-session');
    const helpRes = runDiagnoseSessionCli(['--help', '--lang', 'es']);
    expect(helpRes.exitCode).toBe(0);
    expect(helpRes.output).toContain('--redact');

    // Integration via runCli
    const logs: string[] = [];
    const cliRes = await runCli(['diagnose-session', '--discover', '--json'], {
      cwd: tmpRoot,
      homeDir: fakeHome,
      log: (line) => logs.push(line),
    });
    expect(cliRes.exitCode).toBe(0);
    expect(cliRes.command).toBe('diagnose-session');
    expect(logs.join('\n')).toContain('"candidates_count": 3');

    // Error & SEC-PATH-01 cases
    expect(() => parseDiagnoseSessionArgs([])).toThrow('Provide either --transcript');
    expect(() => parseDiagnoseSessionArgs(['--unknown'])).toThrow('Unknown option');
    expect(() => parseDiagnoseSessionArgs(['--transcript', '../evil.jsonl'])).toThrow('SEC-PATH-01');
    expect(() => parseDiagnoseSessionArgs(['--transcript', 'a\x00b.jsonl'])).toThrow('SEC-PATH-01');
    expect(() =>
      parseDiagnoseSessionArgs(['--transcript', 'x.jsonl', '--redact', 'invalid'])
    ).toThrow('Invalid --redact level');

    const missingRes = runDiagnoseSessionCli(['--transcript', 'missing.jsonl'], { cwd: tmpRoot });
    expect(missingRes.exitCode).toBe(1);
    expect(missingRes.isError).toBe(true);
    expect(missingRes.output).toContain('Transcript file not found');

    const travExport = runDiagnoseSessionCli(
      ['--transcript', 'missing.jsonl', '--export-dir', '../escape'],
      { cwd: tmpRoot }
    );
    expect(travExport.exitCode).toBe(1);
    expect(travExport.output).toContain('SEC-PATH-01');
  });

  it('REQ-003 & REQ-005: emits additive schema_version "1.0.0" in case.json (0600) and --json analyze stdout preserving existing keys (R3)', () => {
    // Virgin: empty transcript still emits versioned envelopes
    const emptyTx = path.join(tmpRoot, 'virgin.jsonl');
    fs.writeFileSync(emptyTx, '\n', 'utf8');
    const virginOut = runDiagnoseSessionCli(
      ['--transcript', 'virgin.jsonl', '--export-dir', '.agents/.cache/forensics-virgin', '--json'],
      { cwd: tmpRoot }
    );
    expect(virginOut.exitCode).toBe(0);
    const virginStdout = JSON.parse(virginOut.output) as {
      schema_version: string;
      mode: string;
      redact: string;
      report: { findings: unknown[] };
      exported_files: string[];
    };
    expect(virginStdout.schema_version).toBe(SESSION_DIAGNOSIS_SCHEMA_VERSION);
    expect(virginStdout.schema_version).toBe('1.0.0');
    expect(virginStdout.mode).toBe('analyze');
    expect(virginStdout.redact).toBe('skeleton');
    expect(virginStdout.exported_files).toHaveLength(3);

    // Nominal: canonical .agents/.cache/forensics/case.json (0600) + --json analyze stdout
    const nominalTx = path.join(tmpRoot, 'nominal-r3.jsonl');
    fs.writeFileSync(
      nominalTx,
      `${JSON.stringify({ type: 'tool', tool: 'run_command', args: { CommandLine: 'pytest tests/' }, exitCode: 1 })}\n`,
      'utf8'
    );
    const nominalOut = runDiagnoseSessionCli(
      [
        '--transcript',
        'nominal-r3.jsonl',
        '--redact',
        'evidence',
        '--export-dir',
        '.agents/.cache/forensics',
        '--json',
      ],
      { cwd: tmpRoot }
    );
    expect(nominalOut.exitCode).toBe(0);
    const stdoutPayload = JSON.parse(nominalOut.output) as {
      schema_version: string;
      mode: string;
      redact: string;
      report: { findings: unknown[]; dimensions_summary: { rule_zero_violations: number } };
      exported_files: string[];
    };
    expect(stdoutPayload.schema_version).toBe('1.0.0');
    expect(stdoutPayload.mode).toBe('analyze');
    expect(stdoutPayload.redact).toBe('evidence');
    expect(stdoutPayload.report.dimensions_summary.rule_zero_violations).toBe(1);

    const caseFile = path.join(tmpRoot, '.agents', '.cache', 'forensics', 'case.json');
    expect(fs.statSync(caseFile).mode & 0o777).toBe(0o600);
    expect(fs.statSync(path.dirname(caseFile)).mode & 0o777).toBe(0o700);
    const casePayload = JSON.parse(fs.readFileSync(caseFile, 'utf8')) as {
      schema_version: string;
      redact: string;
      report: {
        findings: unknown[];
        dimensions_summary: { rule_zero_violations: number; token_and_turn_stats: number };
      };
    };
    expect(Object.keys(casePayload).sort((a, b) => a.localeCompare(b))).toEqual([
      'redact',
      'report',
      'schema_version',
    ]);
    expect(casePayload.schema_version).toBe('1.0.0');
    expect(casePayload.redact).toBe('evidence');
    expect(casePayload.report.findings).toHaveLength(2);
    expect(casePayload.report.dimensions_summary.rule_zero_violations).toBe(1);
    expect(casePayload.report.dimensions_summary.token_and_turn_stats).toBe(1);

    // Degraded: path traversal fails closed with [SEC-PATH-01] without creating case.json
    const badRes = runDiagnoseSessionCli(
      ['--transcript', 'nominal-r3.jsonl', '--export-dir', '../outside-forensics', '--json'],
      { cwd: tmpRoot }
    );
    expect(badRes.exitCode).toBe(1);
    expect(badRes.output).toContain('[SEC-PATH-01]');
  });
});
