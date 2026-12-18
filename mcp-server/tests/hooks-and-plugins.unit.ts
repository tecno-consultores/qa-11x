// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { execFileSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  buildGlobalConnectorBlock,
  CONNECTOR_END_MARKER,
  CONNECTOR_START_MARKER,
  GLOBAL_CONNECTOR_MAX_BYTES,
} from '../src/services/agents-connector.js';

interface HookModuleApi {
  readonly emitGuardrails: (writeFn?: (text: string) => void) => void;
  readonly isDisabled: () => boolean;
  readonly matchWildcardPattern: (pattern: string, target: string) => boolean;
  readonly parseMatcherPatterns: (raw: string) => string[];
  readonly matchesAgentType: (patterns: readonly string[], rawInput: string) => boolean;
  readonly runSubagentGuard: (deps?: {
    exit?: (code: number) => void;
    stdin?: EventEmitter & { setEncoding: (enc: string) => void };
    write?: (text: string) => void;
    timeoutMs?: number;
  }) => void;
}

function resolveRepoRoot(): string {
  const candidates = [path.resolve(import.meta.dirname, '../..'), '/'];
  const hit = candidates.find((candidate) =>
    fs.existsSync(path.join(candidate, 'hooks', 'qa-11x-subagent-guard.cjs'))
  );
  if (!hit) {
    throw new Error('Could not resolve repository root containing hooks/qa-11x-subagent-guard.cjs');
  }
  return hit;
}

describe('SubagentStart hook & native extension manifests (Wave 2)', () => {
  const repoRoot = resolveRepoRoot();
  const hookPath = path.join(repoRoot, 'hooks', 'qa-11x-subagent-guard.cjs');

  it('emits compact SubagentStart JSON guardrails synchronously without reading stdin', () => {
    const start = Date.now();
    const stdout = execFileSync(process.execPath, [hookPath], {
      encoding: 'utf-8',
      timeout: 3000,
      env: { ...process.env, QA_11X_HOOKS: '', QA_11X_SUBAGENT_MATCHER: '' },
    });
    const elapsedMs = Date.now() - start;
    expect(elapsedMs).toBeLessThan(1500);

    const parsed = JSON.parse(stdout) as {
      hookSpecificOutput?: { hookEventName?: string; additionalContext?: string };
    };
    const ctx = parsed.hookSpecificOutput?.additionalContext ?? '';
    expect(parsed.hookSpecificOutput?.hookEventName).toBe('SubagentStart');
    expect(Buffer.byteLength(ctx, 'utf-8')).toBeLessThanOrEqual(450);
    expect(ctx).toContain('Rule Zero');
    expect(ctx).toContain('inspect_ast_blast_radius');
    expect(ctx).toContain('QA-GIT-GATE-01');
  });

  it('respects QA_11X_HOOKS=0 and QA_11X_HOOKS=false opt-out flags', () => {
    for (const disabled of ['0', 'false']) {
      const stdout = execFileSync(process.execPath, [hookPath], {
        encoding: 'utf-8',
        timeout: 3000,
        env: { ...process.env, QA_11X_HOOKS: disabled },
      });
      expect(stdout.trim()).toBe('');
    }
  });

  it('filters subagents in O(n) via QA_11X_SUBAGENT_MATCHER (incl. UTF-8 BOM & wildcard) and fails open on malformed stdin', () => {
    const parseHookOut = (raw: string): { hookSpecificOutput?: { hookEventName?: string } } =>
      JSON.parse(raw) as { hookSpecificOutput?: { hookEventName?: string } };

    const matched = execFileSync(process.execPath, [hookPath], {
      encoding: 'utf-8',
      timeout: 3000,
      input: '\uFEFF{"agent_type":"explore"}',
      env: { ...process.env, QA_11X_HOOKS: '1', QA_11X_SUBAGENT_MATCHER: 'explore,code-*' },
    });
    expect(parseHookOut(matched).hookSpecificOutput?.hookEventName).toBe('SubagentStart');

    const wildcardMatched = execFileSync(process.execPath, [hookPath], {
      encoding: 'utf-8',
      timeout: 3000,
      input: '{"subagent_type":"code-reviewer"}',
      env: { ...process.env, QA_11X_HOOKS: '1', QA_11X_SUBAGENT_MATCHER: 'explore,code-*' },
    });
    expect(parseHookOut(wildcardMatched).hookSpecificOutput?.hookEventName).toBe('SubagentStart');

    const unmatched = execFileSync(process.execPath, [hookPath], {
      encoding: 'utf-8',
      timeout: 3000,
      input: '{"agent_type":"docs"}',
      env: { ...process.env, QA_11X_HOOKS: '1', QA_11X_SUBAGENT_MATCHER: 'explore,code-*' },
    });
    expect(unmatched.trim()).toBe('');

    const failOpen = execFileSync(process.execPath, [hookPath], {
      encoding: 'utf-8',
      timeout: 3000,
      input: '{not-valid-json',
      env: { ...process.env, QA_11X_HOOKS: '1', QA_11X_SUBAGENT_MATCHER: 'explore' },
    });
    expect(parseHookOut(failOpen).hookSpecificOutput?.hookEventName).toBe('SubagentStart');
  });

  it('keeps plugin manifests, hooks.json, gemini-extension.json, and GEMINI_EXTENSION.md valid and version-synced', () => {
    const pkgPath = path.resolve(import.meta.dirname, '../package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf-8')) as { version: string };

    const hooksJson = JSON.parse(
      fs.readFileSync(path.join(repoRoot, 'hooks', 'qa-11x-hooks.json'), 'utf-8')
    ) as { hooks: { SubagentStart: Array<{ hooks: Array<{ command: string }> }> } };
    expect(hooksJson.hooks.SubagentStart.length).toBeGreaterThan(0);
    expect(hooksJson.hooks.SubagentStart[0]?.hooks[0]?.command).toContain(
      'qa-11x-subagent-guard.cjs'
    );

    const claudePlugin = JSON.parse(
      fs.readFileSync(path.join(repoRoot, '.claude-plugin', 'plugin.json'), 'utf-8')
    ) as { version: string; skills: string; hooks: string };
    expect(claudePlugin.version).toBe(pkg.version);
    expect(claudePlugin.skills).toBe('./.agents/skills');
    expect(claudePlugin.hooks).toBe('./hooks/qa-11x-hooks.json');

    const marketplace = JSON.parse(
      fs.readFileSync(path.join(repoRoot, '.claude-plugin', 'marketplace.json'), 'utf-8')
    ) as { plugins: Array<{ version: string }> };
    expect(marketplace.plugins[0]?.version).toBe(pkg.version);

    const geminiExt = JSON.parse(
      fs.readFileSync(path.join(repoRoot, 'gemini-extension.json'), 'utf-8')
    ) as {
      name: string;
      version: string;
      contextFileName: string;
      mcpServers: { 'qa-11x'?: { command: string; args: string[] } };
    };
    expect(geminiExt.name).toBe('qa-11x');
    expect(geminiExt.version).toBe(pkg.version);
    expect(geminiExt.contextFileName).toBe('GEMINI_EXTENSION.md');
    expect(geminiExt.mcpServers['qa-11x']?.args).toContain(`@sinfallas/mcp-qa-11x@${pkg.version}`);

    const geminiContextPath = path.join(repoRoot, 'GEMINI_EXTENSION.md');
    const geminiContext = fs.readFileSync(geminiContextPath, 'utf-8');
    expect(Buffer.byteLength(geminiContext, 'utf-8')).toBeLessThanOrEqual(
      GLOBAL_CONNECTOR_MAX_BYTES
    );
    expect(geminiContext).toContain(CONNECTOR_START_MARKER);
    expect(geminiContext).toContain(CONNECTOR_END_MARKER);
    expect(geminiContext).toContain('inspect_project_config');
    expect(geminiContext.trim()).toBe(
      `# SPDX-License-Identifier: MIT\n> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](GEMINI_EXTENSION.es.md)\n${buildGlobalConnectorBlock('auto').trim()}`
    );
  });

  it('covers in-process matcher, fail-open, timeout, error stream, and EPIPE paths on qa-11x-subagent-guard.cjs', async () => {
    const imported = (await import(pathToFileURL(hookPath).href)) as { default?: HookModuleApi } & HookModuleApi;
    const mod = imported.default ?? imported;

    // 1. matchWildcardPattern & parseMatcherPatterns & matchesAgentType edge branches
    expect(mod.matchWildcardPattern('**', 'anything')).toBe(true);
    expect(mod.matchWildcardPattern('code-*', 'docs-agent')).toBe(false);
    expect(mod.matchWildcardPattern('explore', 'explore')).toBe(true);
    expect(mod.parseMatcherPatterns(' , , ')).toEqual([]);
    expect(mod.matchesAgentType([], '{}')).toBe(true);
    expect(mod.matchesAgentType(['explore'], '   ')).toBe(true);
    expect(mod.matchesAgentType(['explore'], 'null')).toBe(true);
    expect(mod.matchesAgentType(['explore'], '{}')).toBe(true);
    expect(mod.matchesAgentType(['explore'], '{bad-json')).toBe(true);
    expect(mod.matchesAgentType(['explore'], '{"agent_type":"explore"}')).toBe(true);
    expect(mod.matchesAgentType(['explore'], '{"agent_type":"docs"}')).toBe(false);

    // 2. emitGuardrails broken stdout pipe (EPIPE catch)
    expect(() =>
      mod.emitGuardrails(() => {
        throw new Error('EPIPE');
      })
    ).not.toThrow();

    // 3. runSubagentGuard branches with env save/restore & EventEmitter stdin mocks
    const prevHooks = process.env.QA_11X_HOOKS;
    const prevMatcher = process.env.QA_11X_SUBAGENT_MATCHER;
    const makeStream = (): EventEmitter & { setEncoding: (enc: string) => void } =>
      Object.assign(new EventEmitter(), { setEncoding: () => undefined });
    try {
      process.env.QA_11X_HOOKS = '0';
      const codes: number[] = [];
      mod.runSubagentGuard({ exit: (c) => codes.push(c) });
      expect(codes).toEqual([0]);

      process.env.QA_11X_HOOKS = '1';
      process.env.QA_11X_SUBAGENT_MATCHER = ' , ';
      const emptyMatcherOut: string[] = [];
      mod.runSubagentGuard({
        exit: (c) => codes.push(c),
        write: (s) => emptyMatcherOut.push(s),
      });
      expect(emptyMatcherOut).toHaveLength(1);

      process.env.QA_11X_SUBAGENT_MATCHER = 'explore';
      const dataOut: string[] = [];
      const streamData = makeStream();
      mod.runSubagentGuard({
        stdin: streamData,
        exit: (c) => codes.push(c),
        write: (s) => dataOut.push(s),
        timeoutMs: 200,
      });
      streamData.emit('data', '{"agent_type":"explore"}');
      streamData.emit('end');
      streamData.emit('error');
      expect(dataOut).toHaveLength(1);

      const errOut: string[] = [];
      const streamErr = makeStream();
      mod.runSubagentGuard({
        stdin: streamErr,
        exit: (c) => codes.push(c),
        write: (s) => errOut.push(s),
        timeoutMs: 200,
      });
      streamErr.emit('error');
      expect(errOut).toHaveLength(1);

      const timeoutOut: string[] = [];
      const streamTimeout = makeStream();
      await new Promise<void>((resolve) => {
        mod.runSubagentGuard({
          stdin: streamTimeout,
          exit: (c) => codes.push(c),
          write: (s) => {
            timeoutOut.push(s);
            resolve();
          },
          timeoutMs: 15,
        });
      });
      expect(timeoutOut).toHaveLength(1);
    } finally {
      if (prevHooks === undefined) delete process.env.QA_11X_HOOKS;
      else process.env.QA_11X_HOOKS = prevHooks;
      if (prevMatcher === undefined) delete process.env.QA_11X_SUBAGENT_MATCHER;
      else process.env.QA_11X_SUBAGENT_MATCHER = prevMatcher;
    }
  });
});
