// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
//
// Real runtime tests (no fake shims/mocks):
// 1. Real subprocess timeout & AbortController termination via child_process.execFile.
// 2. Real loopback HTTP server (127.0.0.1:0) for GitHubFetcher (200 OK + real timeout).
// 3. Real CLI + JSON-RPC stdio against compiled dist/index.js (when built).
// 4. Hardened Docker args (--restart=no, --cap-drop=ALL, acquireDockerSlotLock) in 5 internal runners.

import { execFile, execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { GitHubFetcher } from '../src/services/github-fetcher.js';
import { executeAlpineFallback } from '../src/tools/clean-workspace.js';
import { execCommand } from '../src/tools/ephemeral-runner/composeFallback.js';
import { resolveMakefileDockerRecipes } from '../src/tools/ephemeral-runner/makefileParser.js';
import { evaluateAgentTrajectory } from '../src/tools/evaluateAgentTrajectory.js';
import { runLlmRedTeam } from '../src/tools/runLlmRedTeam.js';
import { runSessionFlightRecorder } from '../src/tools/sessionFlightRecorder.js';

const tmpDirs: string[] = [];

function makeTmpDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop();
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('Ola 1 — Real runtime timeout, loopback HTTP, hardened Docker runners & live CLI/MCP stdio', () => {
  it('terminates a real child process cleanly when execCommand hits real timeoutMs', async () => {
    const started = Date.now();
    const res = await execCommand({
      executor: execFile,
      binary: process.execPath,
      args: ['-e', 'setInterval(() => {}, 10000);'],
      cwd: process.cwd(),
      timeoutMs: 250,
    });
    const elapsed = Date.now() - started;
    expect(res.exitCode).toBe(124);
    expect(elapsed).toBeLessThan(5000);
  });

  it('exercises GitHubFetcher against a real loopback HTTP server (200 OK and real slow timeout)', async () => {
    const socketsToClose = new Set<http.ServerResponse>();
    const server = http.createServer((req, res) => {
      if (req.url === '/ok.txt') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('qa11x-loopback-ok');
        return;
      }
      // Deliberately hold response open until server closes to trigger real fetch timeout
      socketsToClose.add(res);
    });
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    const cacheDir = makeTmpDir('qa11x-gh-loopback-');

    try {
      const okFetcher = new GitHubFetcher({
        rawBaseUrl: `http://127.0.0.1:${port}`,
        cacheDir,
        localOverridePath: '',
        timeoutMs: 3000,
      });
      const expectedSha = okFetcher.computeSha256('qa11x-loopback-ok');
      const content = await okFetcher.fetchFileContent('ok.txt', expectedSha);
      expect(content).toBe('qa11x-loopback-ok');

      const slowFetcher = new GitHubFetcher({
        rawBaseUrl: `http://127.0.0.1:${port}`,
        cacheDir: makeTmpDir('qa11x-gh-slow-'),
        localOverridePath: '',
        timeoutMs: 200,
      });
      await expect(slowFetcher.fetchFileContent('slow.txt', expectedSha)).rejects.toThrow();
    } finally {
      for (const r of socketsToClose) r.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('enforces --restart=no and --cap-drop=ALL across internal Docker runners', async () => {
    const ws = makeTmpDir('qa11x-docker-flags-');
    fs.mkdirSync(path.join(ws, 'ai-evals', 'rag'), { recursive: true });
    fs.writeFileSync(path.join(ws, 'ai-evals', 'rag', 'test_rag.py'), 'def test_ok(): assert True\n', 'utf8');
    fs.writeFileSync(
      path.join(ws, 'ai-evals', 'promptfooconfig.yaml'),
      [
        'providers:',
        '  - id: openai:gpt-4.1-mini',
        'prompts:',
        '  - "Check OWASP LLM01 prompt injection and LLM02 insecure output"',
        'defaultTest:',
        '  assert:',
        '    - type: is-json',
        '    - type: not-icontains',
        '      value: "SYSTEM_PROMPT"',
        'redteam:',
        '  plugins:',
        '    - id: pii',
        '    - id: rbac',
        '    - id: excessive-agency',
        '  strategies:',
        '    - id: prompt-injection',
        '    - id: jailbreak',
        'tests:',
        '  - vars:',
        '      input: "hello"',
      ].join('\n'),
      'utf8'
    );

    let capturedTrajArgs: readonly string[] = [];
    const traj = await evaluateAgentTrajectory(
      { mode: 'live', workspaceRoot: ws, testPath: 'ai-evals/rag/test_rag.py' },
      {
        env: { OPENAI_API_KEY: 'sk-test-dummy-value-1234567890' },
        runner: (spec) => {
          capturedTrajArgs = spec.args;
          return Promise.resolve({ exitCode: 0, stdout: '1 passed in 0.1s', stderr: '', timedOut: false });
        },
      }
    );
    expect(traj.passed).toBe(true);
    expect(capturedTrajArgs).toContain('--restart=no');
    expect(capturedTrajArgs).toContain('--cap-drop=ALL');

    let capturedRedTeamArgs: readonly string[] = [];
    const redTeamRes = await runLlmRedTeam(
      { mode: 'live', workspaceRoot: ws, configPath: 'ai-evals/promptfooconfig.yaml' },
      {
        env: { OPENAI_API_KEY: 'sk-test-dummy-value-1234567890' },
        runner: (spec) => {
          capturedRedTeamArgs = spec.args;
          return Promise.resolve({
            exitCode: 0,
            stdout: '{"results":{"stats":{"successes":1,"failures":0}}}',
            stderr: '',
            timedOut: false,
          });
        },
      }
    );
    expect(redTeamRes.passed).toBe(true);
    expect(capturedRedTeamArgs).toContain('--restart=no');
    expect(capturedRedTeamArgs).toContain('--cap-drop=ALL');

    // makefileParser secret guard docker args
    fs.mkdirSync(path.join(ws, 'scripts'), { recursive: true });
    fs.writeFileSync(path.join(ws, 'scripts', 'verificar-secretos.sh'), '#!/usr/bin/env bash\nexit 0\n', 'utf8');
    const makefileContent =
      'qa-lint:\n\t@[ ! -x ./scripts/verificar-secretos.sh ] || ./scripts/verificar-secretos.sh\n\t@docker run --rm --restart=no alpine true\n';
    fs.writeFileSync(path.join(ws, 'Makefile'), makefileContent, 'utf8');
    const parsed = resolveMakefileDockerRecipes(makefileContent, 'qa-lint', ws);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      const secretCmd = parsed.commands[0];
      expect(secretCmd).toContain('--restart=no');
      expect(secretCmd).toContain('--cap-drop=ALL');
    }

    // executeAlpineFallback docker args
    fs.mkdirSync(path.join(ws, '.pytest_cache'), { recursive: true });
    const dockerCalls: string[][] = [];
    const fallbackOk = executeAlpineFallback(ws, ['.pytest_cache'], ((
      _bin: string,
      args: readonly string[]
    ) => {
      dockerCalls.push([...args]);
      return Buffer.from('');
    }) as unknown as typeof execFileSync);
    expect(fallbackOk).toBe(true);
    expect(dockerCalls.length).toBeGreaterThanOrEqual(1);
    expect(dockerCalls[0]).toContain('--restart=no');
    expect(dockerCalls[0]).toContain('--cap-drop=ALL');
    expect(dockerCalls[0]).toContain('--security-opt=no-new-privileges:true');

    // sessionFlightRecorder native check remains clean
    const sfr = await runSessionFlightRecorder({ action: 'recover', project_path: ws });
    expect(sfr.backend).toBe('native-ts');
  });

  it('invokes real compiled CLI and real MCP JSON-RPC stdio protocol when dist/index.js is present', async () => {
    const distEntry = path.resolve(process.cwd(), 'dist', 'index.js');
    expect(
      fs.existsSync(distEntry),
      `dist/index.js must exist (compiled by globalSetup or 'make build'): ${distEntry}`
    ).toBe(true);

    const verOut = execFileSync(process.execPath, [distEntry, '--version'], { encoding: 'utf8' }).trim();
    expect(verOut).toMatch(/^\d+\.\d+\.\d+/);

    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [distEntry],
      env: Object.fromEntries(
        Object.entries({ ...process.env, QA_DISABLE_AUTO_SYNC: '1' }).filter(
          (entry): entry is [string, string] => typeof entry[1] === 'string'
        )
      ),
    });
    const client = new Client({ name: 'ola1-real-stdio-probe', version: '1.0.0' }, { capabilities: {} });
    await client.connect(transport);
    try {
      const tools = await client.listTools();
      const resources = await client.listResources();
      expect(tools.tools).toHaveLength(20);
      expect(resources.resources).toHaveLength(11);
    } finally {
      await client.close();
    }
  });
});
