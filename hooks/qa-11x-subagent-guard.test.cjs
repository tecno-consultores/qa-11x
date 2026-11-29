// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { EventEmitter } = require('node:events');
const path = require('node:path');

const {
  GUARDRAILS,
  emitGuardrails,
  isDisabled,
  matchWildcardPattern,
  parseMatcherPatterns,
  matchesAgentType,
  runSubagentGuard,
} = require('./qa-11x-subagent-guard.cjs');

const HOOK_PATH = path.join(__dirname, 'qa-11x-subagent-guard.cjs');

class FakeStdin extends EventEmitter {
  constructor() {
    super();
    this.encoding = null;
  }
  setEncoding(enc) {
    this.encoding = enc;
  }
}

test('CLI subprocess honors default emission, opt-out, and wildcard matcher', () => {
  const defaultOut = execFileSync(process.execPath, [HOOK_PATH], {
    env: { ...process.env, QA_11X_HOOKS: '1', QA_11X_SUBAGENT_MATCHER: '' },
    encoding: 'utf8',
    timeout: 5000,
  });
  const parsedDefault = JSON.parse(defaultOut);
  assert.equal(parsedDefault.hookSpecificOutput.hookEventName, 'SubagentStart');
  assert.equal(parsedDefault.hookSpecificOutput.additionalContext, GUARDRAILS);

  const disabledOut = execFileSync(process.execPath, [HOOK_PATH], {
    env: { ...process.env, QA_11X_HOOKS: '0' },
    encoding: 'utf8',
    timeout: 5000,
  });
  assert.equal(disabledOut, '');

  const matchOut = execFileSync(process.execPath, [HOOK_PATH], {
    env: { ...process.env, QA_11X_HOOKS: '1', QA_11X_SUBAGENT_MATCHER: 'research,*coder*' },
    input: JSON.stringify({ agent_type: 'backend-coder-1' }),
    encoding: 'utf8',
    timeout: 5000,
  });
  assert.ok(matchOut.includes('SubagentStart'));

  const skipOut = execFileSync(process.execPath, [HOOK_PATH], {
    env: { ...process.env, QA_11X_HOOKS: '1', QA_11X_SUBAGENT_MATCHER: 'research,*coder*' },
    input: JSON.stringify({ agent_type: 'planner' }),
    encoding: 'utf8',
    timeout: 5000,
  });
  assert.equal(skipOut, '');
});

test('unit helpers cover emitGuardrails, isDisabled, pattern matching, and fail-open inputs', () => {
  const written = [];
  emitGuardrails((chunk) => written.push(chunk));
  assert.equal(written.length, 1);
  assert.doesNotThrow(() => {
    emitGuardrails(() => {
      throw new Error('EPIPE');
    });
  });

  const prevHooks = process.env.QA_11X_HOOKS;
  try {
    delete process.env.QA_11X_HOOKS;
    assert.equal(isDisabled(), false);
    process.env.QA_11X_HOOKS = '0';
    assert.equal(isDisabled(), true);
    process.env.QA_11X_HOOKS = 'FALSE';
    assert.equal(isDisabled(), true);
  } finally {
    if (prevHooks === undefined) delete process.env.QA_11X_HOOKS;
    else process.env.QA_11X_HOOKS = prevHooks;
  }

  assert.equal(matchWildcardPattern('res', 'researcher'), true);
  assert.equal(matchWildcardPattern('***', 'anything'), true);
  assert.equal(matchWildcardPattern('qa*guard', 'qa-11x-guard'), true);
  assert.equal(matchWildcardPattern('qa*guard', 'qa-11x-other'), false);
  assert.deepEqual(parseMatcherPatterns(' Research , , *Coder* '), ['research', '*coder*']);

  assert.equal(matchesAgentType([], '{}'), true);
  assert.equal(matchesAgentType(['qa'], '   '), true);
  assert.equal(matchesAgentType(['qa'], '{malformed'), true);
  assert.equal(matchesAgentType(['qa'], '42'), true);
  assert.equal(matchesAgentType(['qa'], JSON.stringify({ agent_type: '  ' })), true);
  assert.equal(matchesAgentType(['qa'], JSON.stringify({ subagent_type: 'qa-worker' })), true);
  assert.equal(matchesAgentType(['qa'], `\uFEFF${JSON.stringify({ agent_type: 'docs' })}`), false);
});

test('runSubagentGuard() handles disabled, empty/comma matchers, stdin events, errors, double settle, and timeout', async () => {
  const prevHooks = process.env.QA_11X_HOOKS;
  const prevMatcher = process.env.QA_11X_SUBAGENT_MATCHER;
  try {
    process.env.QA_11X_HOOKS = 'false';
    delete process.env.QA_11X_SUBAGENT_MATCHER;
    const disabledCalls = [];
    runSubagentGuard({
      write: () => disabledCalls.push('write'),
      exit: (code) => disabledCalls.push(`exit:${code}`),
    });
    assert.deepEqual(disabledCalls, ['exit:0']);

    process.env.QA_11X_HOOKS = '1';
    delete process.env.QA_11X_SUBAGENT_MATCHER;
    const emptyCalls = [];
    runSubagentGuard({
      write: () => emptyCalls.push('write'),
      exit: (code) => emptyCalls.push(`exit:${code}`),
    });
    assert.deepEqual(emptyCalls, ['write', 'exit:0']);

    process.env.QA_11X_SUBAGENT_MATCHER = ' , , ';
    const commaCalls = [];
    runSubagentGuard({
      write: () => commaCalls.push('write'),
      exit: (code) => commaCalls.push(`exit:${code}`),
    });
    assert.deepEqual(commaCalls, ['write', 'exit:0']);

    process.env.QA_11X_SUBAGENT_MATCHER = 'coder';
    const stdinMatch = new FakeStdin();
    const matchCalls = [];
    runSubagentGuard({
      stdin: stdinMatch,
      write: () => matchCalls.push('write'),
      exit: (code) => matchCalls.push(`exit:${code}`),
      timeoutMs: 500,
    });
    stdinMatch.emit('data', '{"agent_type":');
    stdinMatch.emit('data', '"backend-coder"}');
    stdinMatch.emit('end');
    stdinMatch.emit('end');
    assert.deepEqual(matchCalls, ['write', 'exit:0']);

    const stdinSkip = new FakeStdin();
    const skipCalls = [];
    runSubagentGuard({
      stdin: stdinSkip,
      write: () => skipCalls.push('write'),
      exit: (code) => skipCalls.push(`exit:${code}`),
      timeoutMs: 500,
    });
    stdinSkip.emit('data', '{"agent_type":"reviewer"}');
    stdinSkip.emit('end');
    assert.deepEqual(skipCalls, ['exit:0']);

    const stdinErr = new FakeStdin();
    const errCalls = [];
    runSubagentGuard({
      stdin: stdinErr,
      write: () => errCalls.push('write'),
      exit: (code) => errCalls.push(`exit:${code}`),
      timeoutMs: 500,
    });
    stdinErr.emit('error', new Error('stream failure'));
    assert.deepEqual(errCalls, ['write', 'exit:0']);

    const stdinTimeout = new FakeStdin();
    const timeoutCalls = [];
    await new Promise((resolve) => {
      runSubagentGuard({
        stdin: stdinTimeout,
        write: () => timeoutCalls.push('write'),
        exit: (code) => {
          timeoutCalls.push(`exit:${code}`);
          resolve();
        },
        timeoutMs: 15,
      });
    });
    assert.deepEqual(timeoutCalls, ['write', 'exit:0']);
  } finally {
    if (prevHooks === undefined) delete process.env.QA_11X_HOOKS;
    else process.env.QA_11X_HOOKS = prevHooks;
    if (prevMatcher === undefined) delete process.env.QA_11X_SUBAGENT_MATCHER;
    else process.env.QA_11X_SUBAGENT_MATCHER = prevMatcher;
  }
});
