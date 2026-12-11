// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
// Verifies REQ-002 & REQ-003 (SessionStart cross-platform hook & coverage gate)
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  isDisabled,
  parseHarnessArg,
  detectHarness,
  readTierFromConfig,
  buildSessionContext,
  buildPayload,
  emitSessionGuard,
  runSessionStartHook,
} = require('./qa-11x-session-start.cjs');

const HOOK_PATH = path.join(__dirname, 'qa-11x-session-start.cjs');

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'qa-11x-session-hook-'));
}

test('REQ-002: CLI subprocess emits compact JSON for Claude, Cursor, Copilot, and honors opt-out', () => {
  const tmpDir = makeTempDir();
  try {
    fs.writeFileSync(path.join(tmpDir, '.qa-11x.json'), JSON.stringify({ tier: 'enterprise' }), 'utf8');
    fs.mkdirSync(path.join(tmpDir, '.agents'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, '.agents', 'ACTIVE_TASK.md'), '# Active\n', 'utf8');

    const claudeRaw = execFileSync(process.execPath, [HOOK_PATH], {
      cwd: tmpDir,
      env: { PATH: process.env.PATH, QA_11X_HOOKS: '1' },
      encoding: 'utf8',
      timeout: 5000,
    });
    const claude = JSON.parse(claudeRaw);
    assert.equal(claude.hookSpecificOutput.hookEventName, 'SessionStart');
    const ctx = claude.hookSpecificOutput.additionalContext;
    assert.ok(ctx.includes('Tier: enterprise'));
    assert.ok(ctx.includes('Resume `.agents/ACTIVE_TASK.md`'));
    assert.ok(ctx.split('\n').length <= 8);
    assert.ok(Buffer.byteLength(ctx, 'utf8') <= 600);

    const cursorRaw = execFileSync(process.execPath, [HOOK_PATH, '--harness', 'cursor'], {
      cwd: tmpDir,
      env: { PATH: process.env.PATH },
      encoding: 'utf8',
      timeout: 5000,
    });
    const cursor = JSON.parse(cursorRaw);
    assert.equal(typeof cursor.additional_context, 'string');
    assert.equal(cursor.hookSpecificOutput, undefined);

    const copilotRaw = execFileSync(process.execPath, [HOOK_PATH, '--harness=copilot'], {
      cwd: tmpDir,
      env: { PATH: process.env.PATH },
      encoding: 'utf8',
      timeout: 5000,
    });
    const copilot = JSON.parse(copilotRaw);
    assert.equal(typeof copilot.additionalContext, 'string');
    assert.equal(copilot.additional_context, undefined);

    const disabledRaw = execFileSync(process.execPath, [HOOK_PATH], {
      cwd: tmpDir,
      env: { PATH: process.env.PATH, QA_11X_HOOKS: '0' },
      encoding: 'utf8',
      timeout: 5000,
    });
    assert.equal(disabledRaw, '');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('REQ-002 & REQ-003: unit helpers cover harness detection, tier fallbacks, EPIPE absorption, and runSessionStartHook', () => {
  const tmpDir = makeTempDir();
  try {
    assert.equal(isDisabled({}), false);
    assert.equal(isDisabled({ QA_11X_HOOKS: 'false' }), true);
    assert.equal(isDisabled({ QA_11X_HOOKS: '0' }), true);

    assert.equal(parseHarnessArg([]), 'auto');
    assert.equal(parseHarnessArg(['--harness', 'cursor']), 'cursor');
    assert.equal(parseHarnessArg(['--harness=sdk']), 'sdk');
    assert.equal(parseHarnessArg(['--other']), 'auto');

    assert.equal(detectHarness(['--harness', 'sdk'], {}), 'copilot');
    assert.equal(detectHarness(['--harness', 'claude'], { CURSOR_PLUGIN_ROOT: '/x' }), 'claude');
    assert.equal(detectHarness([], { CURSOR_PLUGIN_ROOT: '/x' }), 'cursor');
    assert.equal(detectHarness([], { COPILOT_CLI: '1' }), 'copilot');
    assert.equal(detectHarness([], { MUSE_PLUGIN_ROOT: '/m' }), 'copilot');
    assert.equal(detectHarness([], {}), 'claude');

    assert.equal(readTierFromConfig(tmpDir), 'standard');
    fs.writeFileSync(path.join(tmpDir, '.qa-11x.json'), '{broken', 'utf8');
    assert.equal(readTierFromConfig(tmpDir), 'standard');
    fs.writeFileSync(path.join(tmpDir, '.qa-11x.json'), JSON.stringify({ tier: 'unknown' }), 'utf8');
    assert.equal(readTierFromConfig(tmpDir), 'standard');
    fs.writeFileSync(path.join(tmpDir, '.qa-11x.json'), JSON.stringify({ tier: 'starter' }), 'utf8');
    assert.equal(readTierFromConfig(tmpDir), 'starter');

    const ctxNoActive = buildSessionContext(tmpDir);
    assert.ok(ctxNoActive.includes('Tier: starter'));
    assert.ok(ctxNoActive.includes('route via `qa-11x-architect`'));

    assert.deepEqual(buildPayload('cursor', 'hi'), { additional_context: 'hi' });
    assert.deepEqual(buildPayload('copilot', 'hi'), { additionalContext: 'hi' });
    assert.equal(buildPayload('claude', 'hi').hookSpecificOutput.hookEventName, 'SessionStart');

    const chunks = [];
    emitSessionGuard({ cwd: tmpDir, write: (c) => chunks.push(c) });
    assert.equal(chunks.length, 1);
    assert.doesNotThrow(() => {
      emitSessionGuard({
        cwd: tmpDir,
        write: () => {
          throw new Error('EPIPE');
        },
      });
    });

    const disabledEvents = [];
    runSessionStartHook({
      env: { QA_11X_HOOKS: 'false' },
      cwd: tmpDir,
      write: () => disabledEvents.push('write'),
      exit: (code) => disabledEvents.push(`exit:${code}`),
    });
    assert.deepEqual(disabledEvents, ['exit:0']);

    const activeEvents = [];
    runSessionStartHook({
      env: {},
      argv: ['--harness', 'cursor'],
      cwd: tmpDir,
      write: (out) => activeEvents.push(JSON.parse(out)),
      exit: (code) => activeEvents.push(`exit:${code}`),
    });
    assert.equal(activeEvents.length, 2);
    assert.equal(typeof activeEvents[0].additional_context, 'string');
    assert.equal(activeEvents[1], 'exit:0');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
