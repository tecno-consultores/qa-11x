// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import type { execFile, execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { runDoctorCli, type DoctorReport } from '../src/cli/doctor.js';
import { createConfiguredMcpServer } from '../src/index.js';
import { inspectProjectConfig } from '../src/tools/inspect-project.js';
import { runSessionFlightRecorder } from '../src/tools/sessionFlightRecorder.js';
import { detectCompanionMcps } from '../src/utils/companionMcpDetector.js';

const RECOMMENDED_ENGRAM_CMD =
  'engram mcp --tools=core,mem_session_summary,mem_session_start';

function writeFile(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, 'utf8');
}

describe('Milestone 50: Engram Persistent Memory Companion MCP & SEC-06 Flight-Recorder Handoff', () => {
  let tmpRoot: string;
  let homeDir: string;
  let projDir: string;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-m50-engram-'));
    homeDir = path.join(tmpRoot, 'home');
    projDir = path.join(tmpRoot, 'proj');
    fs.mkdirSync(homeDir, { recursive: true });
    fs.mkdirSync(projDir, { recursive: true });
  });

  afterEach(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it('REQ-001: evaluates 6th persistent_memory category with trimodal Engram profiles across JSON/JSONC/TOML/YAML, disabled entries & zero SEC-06 env leakage', () => {
    // 1. Virgin state: no engram server -> COMPANION_MEMORY_INSTALL
    const virgin = detectCompanionMcps(homeDir, 'linux');
    const virginMem = virgin.capabilities.find((c) => c.category === 'persistent_memory');
    expect(virgin.capabilities).toHaveLength(6);
    expect(virginMem?.detected).toBe(false);
    expect(virginMem?.delegation_directive).toContain('session_flight_recorder');
    expect(virgin.advisories).toEqual([
      expect.objectContaining({
        code: 'COMPANION_MEMORY_INSTALL',
        category: 'persistent_memory',
        severity: 'info',
        recommended_command: RECOMMENDED_ENGRAM_CMD,
      }),
    ]);

    // 2. Disabled entries & comments across JSONC, TOML, YAML -> treated as absent
    writeFile(
      path.join(homeDir, '.config', 'kilo', 'kilo.jsonc'),
      '// engram commented out\n{ "mcp": { "engram": { "command": "engram", "enabled": false }, "nonobj": "raw-entry" } }\n'
    );
    writeFile(
      path.join(homeDir, '.cursor', 'mcp.json'),
      JSON.stringify({
        mcpServers: {
          engram: {
            command: 'engram',
            args: ['mcp', '--tools=agent'],
            disabled: true,
            env: { TOP_SECRET_KEY: 'super-secret-json-value' },
          },
        },
      })
    );
    writeFile(
      path.join(homeDir, '.codex', 'config.toml'),
      [
        '# [mcp_servers.engram]',
        '[standalone_header]',
        '[mcp_servers.engram]',
        'command = "engram"',
        'enabled = false',
        '[mcp_servers.engram.env]',
        'TOP_SECRET_TOML = "super-secret-toml-value"',
      ].join('\n')
    );
    writeFile(
      path.join(homeDir, '.hermes', 'config.yaml'),
      [
        'other_root: true',
        'mcp:',
        '  engram:',
        '    command: engram',
        '    disabled: true',
        '    env:',
        '      TOP_SECRET_YAML: super-secret-yaml-value',
        'trailing_key: done',
      ].join('\n')
    );
    const allDisabled = detectCompanionMcps(homeDir, 'linux');
    expect(allDisabled.capabilities.find((c) => c.category === 'persistent_memory')?.detected).toBe(
      false
    );
    expect(allDisabled.advisories?.map((a) => a.code)).toEqual(['COMPANION_MEMORY_INSTALL']);
    const disabledSerialized = JSON.stringify(allDisabled);
    expect(disabledSerialized).not.toContain('super-secret-json-value');
    expect(disabledSerialized).not.toContain('super-secret-toml-value');
    expect(disabledSerialized).not.toContain('super-secret-yaml-value');

    // 3. Broad / Degraded profiles -> COMPANION_MEMORY_TRIM_PROFILE
    const broadCases: Array<{ readonly label: string; readonly config: Record<string, unknown> }> = [
      {
        label: 'missing --tools and ENGRAM_PROFILE',
        config: { command: '/usr/local/bin/engram', args: ['mcp'], env: { LEAK_GUARD: 'never-echo-1' } },
      },
      {
        label: 'profile all',
        config: { command: 'engram', args: ['mcp', '--tools=all'] },
      },
      {
        label: 'profile agent',
        config: { command: 'engram', args: ['mcp', '--tools=agent', '--project=general'] },
      },
      {
        label: 'profile admin + agent',
        config: { command: 'engram', args: ['mcp', '--tools', 'admin,agent'] },
      },
      {
        label: 'core plus > 2 extras',
        config: { command: 'engram', args: ['mcp', '--tools=core,mem_a,mem_b,mem_c'] },
      },
      {
        label: 'explicit list > 8 tools',
        config: { command: 'engram', args: ['mcp', '--tools=t1,t2,t3,t4,t5,t6,t7,t8,t9'] },
      },
      {
        label: 'ENGRAM_PROFILE=agent via env without --tools',
        config: { command: 'engram', args: ['mcp'], env: { ENGRAM_PROFILE: 'agent', SECRET: 'never-echo-2' } },
      },
    ];

    for (const tc of broadCases) {
      const caseHome = path.join(tmpRoot, `broad-${tc.label.replace(/[^a-z0-9]/gi, '-')}`);
      writeFile(
        path.join(caseHome, '.gemini', 'config', 'mcp_config.json'),
        JSON.stringify({ mcpServers: { engram: tc.config } })
      );
      const res = detectCompanionMcps(caseHome, 'linux');
      const memCap = res.capabilities.find((c) => c.category === 'persistent_memory');
      expect(memCap?.detected, tc.label).toBe(true);
      expect(memCap?.matched_servers, tc.label).toEqual(['engram']);
      expect(res.advisories, tc.label).toEqual([
        expect.objectContaining({
          code: 'COMPANION_MEMORY_TRIM_PROFILE',
          category: 'persistent_memory',
          severity: 'info',
          recommended_command: RECOMMENDED_ENGRAM_CMD,
        }),
      ]);
      expect(JSON.stringify(res)).not.toContain('never-echo-');
    }

    // 4. Lean / Nominal profiles -> 0 persistent_memory advisories (JSON, OpenCode array, TOML, YAML)
    const leanHomeJson = path.join(tmpRoot, 'lean-json');
    writeFile(
      path.join(leanHomeJson, '.gemini', 'config', 'mcp_config.json'),
      JSON.stringify({
        mcpServers: {
          engram: {
            command: '/home/user/.local/bin/engram',
            args: ['mcp', '--tools=core,mem_session_summary,mem_session_start', '--project=general'],
            env: { API_TOKEN: 'dummy-never-emitted-json' },
          },
        },
      })
    );
    const leanJsonRes = detectCompanionMcps(leanHomeJson, 'linux');
    expect(leanJsonRes.capabilities.find((c) => c.category === 'persistent_memory')?.detected).toBe(
      true
    );
    expect(leanJsonRes.advisories).toEqual([]);
    expect(JSON.stringify(leanJsonRes)).not.toContain('dummy-never-emitted-json');

    // Space-separated --tools core + 8 explicit tools via array command + ENGRAM_PROFILE=core
    const leanHomeVariants = path.join(tmpRoot, 'lean-variants');
    writeFile(
      path.join(leanHomeVariants, '.cursor', 'mcp.json'),
      JSON.stringify({ mcpServers: { engram: { command: 'engram', args: ['mcp', '--tools', 'core'] } } })
    );
    writeFile(
      path.join(leanHomeVariants, '.config', 'opencode', 'opencode.json'),
      JSON.stringify({
        mcp: {
          engram: {
            type: 'local',
            command: ['engram', 'mcp', '--tools=t1,t2,t3,t4,t5,t6,t7,t8'],
            enabled: true,
          },
        },
      })
    );
    writeFile(
      path.join(leanHomeVariants, '.codex', 'config.toml'),
      [
        '[mcp_servers.engram]',
        'malformed_bare_line_without_equals',
        'command = "engram"',
        'args = [',
        '  "mcp",',
        ']',
        '[mcp_servers.engram.env]',
        'ENGRAM_PROFILE = "core"',
        'SECRET_KEY = "secret-never-emitted-toml"',
      ].join('\n')
    );
    writeFile(
      path.join(leanHomeVariants, '.config', 'goose', 'config.yaml'),
      [
        'extensions:',
        '  engram:',
        '    cmd: engram',
        '    args:',
        '      - mcp',
        '      - "--tools=core,mem_session_summary"',
        '    description: ignored-non-cmd-field',
        '    stray_non_colon_yaml_line',
        '    env:',
        '      ENGRAM_PROFILE: core',
        '      SECRET_GOOSE: secret-never-emitted-goose',
      ].join('\n')
    );
    writeFile(
      path.join(leanHomeVariants, '.hermes', 'config.yaml'),
      [
        'mcp:',
        '  engram:',
        '    command: "engram"',
        '    args: ["mcp", "--tools=core"]',
      ].join('\n')
    );
    const leanVarRes = detectCompanionMcps(leanHomeVariants, 'linux');
    expect(leanVarRes.advisories).toEqual([]);
    const leanVarStr = JSON.stringify(leanVarRes);
    expect(leanVarStr).not.toContain('secret-never-emitted-toml');
    expect(leanVarStr).not.toContain('secret-never-emitted-goose');
  });

  it('REQ-002: surfaces persistent_memory & optional EN/ES tips in doctor and inspect_project_config without blocking exitCode or displacing <=3 next steps', async () => {
    // 1. Missing Engram: doctor returns exitCode=0, 0 blockers, EN & ES tips rendered, JSON includes advisories
    const missingEn = await runDoctorCli([projDir, '--offline', '--lang', 'en'], {
      cwd: projDir,
      homeDir,
      dockerProbeFn: () => '28.0.1',
    });
    expect(missingEn.exitCode).toBe(0);
    expect(missingEn.output).toContain('Optional Companion MCP tips:');
    expect(missingEn.output).toContain('[COMPANION_MEMORY_INSTALL]');
    expect(missingEn.output).toContain(RECOMMENDED_ENGRAM_CMD);

    const missingEs = await runDoctorCli([projDir, '--offline', '--lang', 'es'], {
      cwd: projDir,
      homeDir,
      dockerProbeFn: () => '28.0.1',
    });
    expect(missingEs.exitCode).toBe(0);
    expect(missingEs.output).toContain('Consejos opcionales de Companion MCP:');
    expect(missingEs.output).toContain('[COMPANION_MEMORY_INSTALL]');

    const missingJson = await runDoctorCli([projDir, '--offline', '--json'], {
      cwd: projDir,
      homeDir,
      dockerProbeFn: () => '28.0.1',
    });
    expect(missingJson.exitCode).toBe(0);
    const parsedMissing = JSON.parse(missingJson.output) as DoctorReport;
    expect(parsedMissing.blockers).toEqual([]);
    expect(parsedMissing.companion_mcps.advisories?.[0]?.code).toBe('COMPANION_MEMORY_INSTALL');

    // 2. Broad Engram profile: EN & ES trim tips rendered, exitCode=0, 0 blockers, does not displace 3 mandatory next steps
    writeFile(
      path.join(homeDir, '.gemini', 'config', 'mcp_config.json'),
      JSON.stringify({
        mcpServers: {
          engram: { command: 'engram', args: ['mcp', '--tools=agent'] },
        },
      })
    );
    // Seed 2 _npx caches so missing Docker + multiple _npx caches + missing global skills occupy all 3 mandatory next steps
    writeFile(
      path.join(homeDir, '.npm', '_npx', 'hashA', 'node_modules', '@sinfallas', 'mcp-qa-11x', 'package.json'),
      '{"version":"3.26.0"}'
    );
    writeFile(
      path.join(homeDir, '.npm', '_npx', 'hashB', 'node_modules', '@sinfallas', 'mcp-qa-11x', 'package.json'),
      '{"version":"3.27.0"}'
    );

    const broadHealthyEn = await runDoctorCli([projDir, '--offline', '--lang', 'en'], {
      cwd: projDir,
      homeDir,
      dockerProbeFn: () => '28.0.1',
    });
    expect(broadHealthyEn.exitCode).toBe(0);
    expect(broadHealthyEn.output).toContain('Companion MCPs: engram');
    expect(broadHealthyEn.output).toContain('[COMPANION_MEMORY_TRIM_PROFILE]');

    const broadHealthyEs = await runDoctorCli([projDir, '--offline', '--lang', 'es'], {
      cwd: projDir,
      homeDir,
      dockerProbeFn: () => '28.0.1',
    });
    expect(broadHealthyEs.exitCode).toBe(0);
    expect(broadHealthyEs.output).toContain('[COMPANION_MEMORY_TRIM_PROFILE]');

    // With 3 mandatory issues (Docker down + multiple _npx + no global skills), next steps stay capped at 3 mandatory items
    const broadWithMandatory = await runDoctorCli([projDir, '--offline', '--lang', 'en'], {
      cwd: projDir,
      homeDir,
      dockerProbeFn: () => null,
    });
    expect(broadWithMandatory.exitCode).toBe(1);
    const nextStepsIdx = broadWithMandatory.output.indexOf('  Next steps:');
    const nextStepLines = broadWithMandatory.output
      .slice(nextStepsIdx)
      .split('\n')
      .filter((line) => line.startsWith('    - '));
    expect(nextStepLines).toHaveLength(3);
    expect(nextStepLines.join('\n')).not.toContain('engram');

    // 3. Lean Engram profile: 0 tips section in doctor, detected in inspect_project_config
    writeFile(
      path.join(homeDir, '.gemini', 'config', 'mcp_config.json'),
      JSON.stringify({
        mcpServers: {
          engram: {
            command: 'engram',
            args: ['mcp', '--tools=core,mem_session_summary,mem_session_start'],
          },
        },
      })
    );
    const leanText = await runDoctorCli([projDir, '--offline', '--lang', 'en'], {
      cwd: projDir,
      homeDir,
      dockerProbeFn: () => '28.0.1',
    });
    expect(leanText.exitCode).toBe(0);
    expect(leanText.output).not.toContain('Optional Companion MCP tips:');

    const inspection = await inspectProjectConfig(projDir, homeDir, { allowNetworkCheck: false });
    const memCap = inspection.companion_mcps?.capabilities.find(
      (c) => c.category === 'persistent_memory'
    );
    expect(memCap?.detected).toBe(true);
    expect(inspection.companion_mcps?.advisories).toEqual([]);
  });

  it('REQ-003: emits SEC-06-redacted memory_handoff_hint on clear across native-ts & python-ctl while preserving frozen v1.0 checkpoint schema on disk', async () => {
    const fakeGitExec = ((_bin: string, args: readonly string[]) => {
      const cmd = args.join(' ');
      if (cmd.includes('rev-parse --abbrev-ref')) return 'feat/m50-engram\n';
      if (cmd.includes('rev-parse --short')) return 'cafebabe\n';
      return '';
    }) as unknown as typeof execFileSync;

    // 1. save & recover must NOT emit memory_handoff_hint
    const secretToken = ['ghp_', '1234567890abcdef1234567890'].join('');
    const saved = await runSessionFlightRecorder(
      {
        project_path: projDir,
        action: 'save',
        task_id: 'M50-SEC06',
        active_step: 'STEP-2',
        completed_steps: ['STEP-1'],
        planned_steps: Array.from({ length: 20 }, (_, i) => `LONG_COMPLETED_STEP_${i + 1}_VERIFIED`),
        spec_path: 'docs/specs/features/engram-companion-mcp-and-handoff.spec.md',
        intent_140chars: `Ship handoff for user@example.com with ${secretToken}`,
      },
      { execFileSyncFn: fakeGitExec, preferPythonCtl: false }
    );
    expect(saved.status).toBe('PASSED');
    expect(saved.memory_handoff_hint).toBeUndefined();

    const recovered = await runSessionFlightRecorder(
      { project_path: projDir, action: 'recover' },
      { execFileSyncFn: fakeGitExec, preferPythonCtl: false }
    );
    expect(recovered.status).toBe('PASSED');
    expect(recovered.memory_handoff_hint).toBeUndefined();

    // 2. native-ts clear with PEM block, URL credentials, SSN, ANSI escapes, newlines & >500-char clamping
    const pemHeader = ['-----BEGIN ', 'PRIVATE KEY-----'].join('');
    const pemFooter = ['-----END ', 'PRIVATE KEY-----'].join('');
    const pemSnippet = `${pemHeader}\nMIIEvQIBADANBg==\n${pemFooter}`;
    const clearReason = `\u001b[32mDone\u001b[0m\nhttps://admin:s3cr3tPass@db.local/app SSN 123-45-6789 ${pemSnippet} auth: topsecret`;
    const clearedNative = await runSessionFlightRecorder(
      { project_path: projDir, action: 'clear', reason: clearReason },
      { execFileSyncFn: fakeGitExec, preferPythonCtl: false }
    );
    expect(clearedNative.status).toBe('PASSED');
    expect(clearedNative.memory_handoff_hint).toBeDefined();
    const hint = clearedNative.memory_handoff_hint!;
    expect(hint.recommended_tool).toBe('mem_session_summary');
    expect(hint.task_id).toBe('M50-SEC06');
    expect(hint.branch).toBe('feat/m50-engram');
    expect(hint.spec_path).toBe('docs/specs/features/engram-companion-mcp-and-handoff.spec.md');
    expect(hint.completed_steps.length).toBeGreaterThanOrEqual(2);
    expect(hint.summary_text.length).toBeLessThanOrEqual(500);
    expect(hint.summary_text.endsWith('...')).toBe(true);

    const hintJson = JSON.stringify(hint);
    expect(hintJson).not.toContain(secretToken);
    expect(hintJson).not.toContain('user@example.com');
    expect(hintJson).not.toContain('s3cr3tPass');
    expect(hintJson).not.toContain('123-45-6789');
    expect(hintJson).not.toContain('MIIEvQIBADANBg==');
    expect(hintJson).not.toContain('topsecret');
    expect(hintJson).not.toContain('\u001b[');
    expect(hint.reason).not.toMatch(/[\r\n]/);

    // On-disk session_checkpoint.json MUST strictly preserve frozen v1.0 keys (zero added keys)
    const onDisk = JSON.parse(
      fs.readFileSync(path.join(projDir, '.agents', '.cache', 'session_checkpoint.json'), 'utf8')
    ) as Record<string, unknown>;
    const allowedSchemaKeys = new Set([
      'schema_version',
      'status',
      'updated_at',
      'git_available',
      'branch',
      'base_sha',
      'task_id',
      'completed_steps',
      'active_step',
      'planned_steps',
      'allowed_globs',
      'forbidden_globs',
      'intent_140chars',
      'last_script_run',
      'spec_path',
    ]);
    expect(onDisk.schema_version).toBe('1.0');
    expect(Object.keys(onDisk).every((k) => allowedSchemaKeys.has(k))).toBe(true);
    expect(onDisk.memory_handoff_hint).toBeUndefined();
    expect(onDisk.spec_path).toBeUndefined();

    // 3. python-ctl clear backend emits memory_handoff_hint with pre-clear spec_path & omits when no prior checkpoint
    const pyProj = path.join(tmpRoot, 'py-ctl-handoff');
    const ctlPath = path.join(pyProj, '.agents', 'scripts', 'checkpoint_ctl.py');
    writeFile(ctlPath, '# stub\n');
    const ctlSha = crypto.createHash('sha256').update('# stub\n').digest('hex');

    const okPyClear = ((
      _f: string,
      _a: readonly string[],
      _o: unknown,
      cb: (e: null, out: string, err: string) => void
    ) => {
      fs.rmSync(path.join(pyProj, '.agents', '.cache', 'session_checkpoint.json'), { force: true });
      cb(null, '[PASS] CLEAR', '');
    }) as unknown as typeof execFile;

    // Clear with no prior checkpoint -> omitted
    const pyEmptyClear = await runSessionFlightRecorder(
      { project_path: pyProj, action: 'clear' },
      { execFileFn: okPyClear, execFileSyncFn: fakeGitExec, preferPythonCtl: true, expectedScriptSha256: ctlSha }
    );
    expect(pyEmptyClear.status).toBe('PASSED');
    expect(pyEmptyClear.memory_handoff_hint).toBeUndefined();

    // Seed checkpoint with spec_path then clear via python-ctl -> emits hint with pre-clear spec_path
    await runSessionFlightRecorder(
      {
        project_path: pyProj,
        action: 'save',
        task_id: 'PY-HANDOFF-1',
        active_step: 'FINISH',
        completed_steps: ['BUILD'],
        spec_path: 'docs/specs/features/engram-companion-mcp-and-handoff.spec.md',
        intent_140chars: 'Verify python-ctl clear handoff parity',
      },
      { execFileSyncFn: fakeGitExec, preferPythonCtl: false }
    );
    const pySeededClear = await runSessionFlightRecorder(
      { project_path: pyProj, action: 'clear', reason: 'Certified via python-ctl' },
      { execFileFn: okPyClear, execFileSyncFn: fakeGitExec, preferPythonCtl: true, expectedScriptSha256: ctlSha }
    );
    expect(pySeededClear.status).toBe('PASSED');
    expect(pySeededClear.backend).toBe('python-ctl');
    expect(pySeededClear.memory_handoff_hint).toMatchObject({
      recommended_tool: 'mem_session_summary',
      task_id: 'PY-HANDOFF-1',
      branch: 'feat/m50-engram',
      spec_path: 'docs/specs/features/engram-companion-mcp-and-handoff.spec.md',
      reason: 'Certified via python-ctl',
    });
  });

  it('REQ-004 & REQ-005: preserves canonical 20/20 MCP tools, 13/13 resources, and 2 runtime npm dependencies', () => {
    const server = createConfiguredMcpServer({ toolset: 'full', projectPath: projDir });
    expect(server.counts.tools).toBe(20);
    expect(server.counts.resources).toBe(13);

    const pkgPath = path.resolve(import.meta.dirname, '..', 'package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
      dependencies?: Record<string, string>;
    };
    expect(Object.keys(pkg.dependencies ?? {})).toHaveLength(2);
  });
});
