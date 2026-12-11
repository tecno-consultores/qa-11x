// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const VALID_TIERS = new Set(['starter', 'standard', 'enterprise']);
const VALID_HARNESSES = new Set(['claude', 'cursor', 'copilot', 'sdk']);

function isDisabled(env = process.env) {
  const flag = String(env.QA_11X_HOOKS ?? '').trim().toLowerCase();
  return flag === '0' || flag === 'false';
}

function parseHarnessArg(argv = process.argv.slice(2)) {
  for (let i = 0; i < argv.length; i += 1) {
    const arg = String(argv[i] ?? '').trim();
    if (arg === '--harness' && i + 1 < argv.length) {
      return String(argv[i + 1]).trim().toLowerCase();
    }
    if (arg.startsWith('--harness=')) {
      return arg.slice('--harness='.length).trim().toLowerCase();
    }
  }
  return 'auto';
}

function detectHarness(argv = process.argv.slice(2), env = process.env) {
  const explicit = parseHarnessArg(argv);
  if (VALID_HARNESSES.has(explicit)) {
    return explicit === 'sdk' ? 'copilot' : explicit;
  }
  if (env.CURSOR_PLUGIN_ROOT) {
    return 'cursor';
  }
  if (env.COPILOT_CLI || env.MUSE_PLUGIN_ROOT) {
    return 'copilot';
  }
  return 'claude';
}

function readTierFromConfig(cwd) {
  const configPath = path.join(cwd, '.qa-11x.json');
  if (!fs.existsSync(configPath)) {
    return 'standard';
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    const tier = String(parsed?.tier ?? '').trim().toLowerCase();
    return VALID_TIERS.has(tier) ? tier : 'standard';
  } catch {
    return 'standard';
  }
}

function buildSessionContext(cwd = process.cwd()) {
  const tier = readTierFromConfig(cwd);
  const hasActiveTask = fs.existsSync(path.join(cwd, '.agents', 'ACTIVE_TASK.md'));
  const stateLine = hasActiveTask
    ? '4. Active State: Resume `.agents/ACTIVE_TASK.md` first before continuing.'
    : '4. Active State: Read `.qa-11x.json` and route via `qa-11x-architect` on mutating tasks.';
  return [
    `[QA-11X Session Guard | Tier: ${tier}]`,
    '1. Rule Zero: Run tests/linters/installs in serialized non-root Docker (`run_ephemeral_qa`/`make`; 1 container; `--rm --restart=no --network none`).',
    '2. AST-First & Economy: Query `inspect_ast_blast_radius` before grep/edits; keep reads windowed (40-80L).',
    '3. Fresh Evidence & Git Gate (`QA-GIT-GATE-01`): Verify fresh output before claiming PASS; stop at local certified commit (NEVER auto `git push`).',
    stateLine,
  ].join('\n');
}

function buildPayload(harness, contextText) {
  if (harness === 'cursor') {
    return { additional_context: contextText };
  }
  if (harness === 'copilot') {
    return { additionalContext: contextText };
  }
  return {
    hookSpecificOutput: {
      hookEventName: 'SessionStart',
      additionalContext: contextText,
    },
  };
}

function emitSessionGuard(options = {}) {
  const harness = options.harness || 'claude';
  const contextText = options.contextText || buildSessionContext(options.cwd);
  const payload = buildPayload(harness, contextText);
  const out = `${JSON.stringify(payload)}\n`;
  try {
    if (options.write) {
      options.write(out);
    } else {
      fs.writeSync(1, out);
    }
  } catch {
    // Absorb broken stdout pipes (EPIPE)
  }
}

function runSessionStartHook(io = {}) {
  const env = io.env || process.env;
  const argv = io.argv || process.argv.slice(2);
  const cwd = io.cwd || process.cwd();
  const exitFn = io.exit || ((code) => process.exit(code));

  if (isDisabled(env)) {
    exitFn(0);
    return;
  }
  const harness = detectHarness(argv, env);
  const contextText = buildSessionContext(cwd);
  emitSessionGuard({ harness, contextText, write: io.write });
  exitFn(0);
}

if (require.main === module) {
  runSessionStartHook();
}

module.exports = {
  isDisabled,
  parseHarnessArg,
  detectHarness,
  readTierFromConfig,
  buildSessionContext,
  buildPayload,
  emitSessionGuard,
  runSessionStartHook,
};
