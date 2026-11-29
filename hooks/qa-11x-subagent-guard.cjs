// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
'use strict';

const fs = require('node:fs');

const GUARDRAILS = [
  '[QA-11X Subagent Guardrails]',
  '1. Rule Zero: NEVER run tests/linters/installs on host OS and NEVER run parallel `docker run` across subagents (strictly 1 container at a time, non-root, `--rm --restart=no --network none`; prefer MCP `run_ephemeral_qa`).',
  '2. AST-First: query `inspect_ast_blast_radius` before grep/edits; keep reads windowed (40-80L).',
  '3. Git Gate (`QA-GIT-GATE-01`): NEVER run `git push`; return concise summaries (<=20L).',
].join('\n');

const STDIN_TIMEOUT_MS = 800;

function emitGuardrails(writeFn) {
  const payload = {
    hookSpecificOutput: {
      hookEventName: 'SubagentStart',
      additionalContext: GUARDRAILS,
    },
  };
  const out = `${JSON.stringify(payload)}\n`;
  try {
    if (writeFn) {
      writeFn(out);
    } else {
      fs.writeSync(1, out);
    }
  } catch {
    // Ignore broken stdout pipes (EPIPE)
  }
}

function isDisabled() {
  const flag = String(process.env.QA_11X_HOOKS ?? '').trim().toLowerCase();
  return flag === '0' || flag === 'false';
}

function matchWildcardPattern(pattern, target) {
  if (!pattern.includes('*')) {
    return target.includes(pattern);
  }
  const segments = pattern.split('*').filter((seg) => seg.length > 0);
  if (segments.length === 0) {
    return true;
  }
  let cursor = 0;
  for (const seg of segments) {
    const idx = target.indexOf(seg, cursor);
    if (idx === -1) {
      return false;
    }
    cursor = idx + seg.length;
  }
  return true;
}

function parseMatcherPatterns(rawMatcher) {
  return String(rawMatcher)
    .split(',')
    .map((entry) => entry.trim().toLowerCase())
    .filter((entry) => entry.length > 0);
}

function matchesAgentType(patterns, rawInput) {
  if (patterns.length === 0) {
    return true;
  }
  const clean = String(rawInput).replace(/^\uFEFF/, '').trim();
  if (!clean) {
    return true;
  }
  let parsed;
  try {
    parsed = JSON.parse(clean);
  } catch {
    return true;
  }
  if (!parsed || typeof parsed !== 'object') {
    return true;
  }
  const rawType = parsed.agent_type ?? parsed.subagent_type;
  if (typeof rawType !== 'string' || rawType.trim().length === 0) {
    return true;
  }
  const normalizedType = rawType.trim().toLowerCase();
  return patterns.some((pat) => matchWildcardPattern(pat, normalizedType));
}

function runSubagentGuard(deps) {
  const io = deps || {};
  const exitFn = io.exit || ((code) => process.exit(code));
  const stdinStream = io.stdin || process.stdin;
  const writeFn = io.write;
  const timeoutMs = io.timeoutMs ?? STDIN_TIMEOUT_MS;

  if (isDisabled()) {
    exitFn(0);
    return;
  }
  const rawMatcher = String(process.env.QA_11X_SUBAGENT_MATCHER ?? '').trim();
  if (!rawMatcher) {
    emitGuardrails(writeFn);
    exitFn(0);
    return;
  }

  const patterns = parseMatcherPatterns(rawMatcher);
  if (patterns.length === 0) {
    emitGuardrails(writeFn);
    exitFn(0);
    return;
  }

  let settled = false;
  let chunks = '';

  const finish = (shouldEmit) => {
    if (settled) {
      return;
    }
    settled = true;
    clearTimeout(timer);
    if (shouldEmit) {
      emitGuardrails(writeFn);
    }
    exitFn(0);
  };

  const timer = setTimeout(() => finish(true), timeoutMs);

  stdinStream.setEncoding('utf8');
  stdinStream.on('data', (chunk) => {
    chunks += chunk;
  });
  stdinStream.on('end', () => {
    finish(matchesAgentType(patterns, chunks));
  });
  stdinStream.on('error', () => {
    finish(true);
  });
}

if (require.main === module) {
  runSubagentGuard();
}

module.exports = {
  GUARDRAILS,
  emitGuardrails,
  isDisabled,
  matchWildcardPattern,
  parseMatcherPatterns,
  matchesAgentType,
  runSubagentGuard,
};
