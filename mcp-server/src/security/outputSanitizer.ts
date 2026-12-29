// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { sanitizeUntrustedOutput, type PromptGuardOptions } from './promptGuard.js';

const MAX_SANITIZE_DEPTH = 14;

/** Tools whose payloads intentionally return test-prompt or governance source excerpts. */
const EXEMPT_OUTPUT_TOOLS: ReadonlySet<string> = new Set([
  'fetch_blueprint_bundle',
  'run_llm_red_team',
  'evaluate_agent_trajectory',
]);

/** Structural metadata keys that must stay exact (never altered by prose redaction). */
const STRUCTURAL_EXEMPT_KEYS: ReadonlySet<string> = new Set([
  'action',
  'active_step',
  'algorithm',
  'branch',
  'category',
  'code',
  'command',
  'confidence',
  'decision',
  'effective_tier',
  'expected_sha256',
  'file',
  'fingerprint',
  'gate_id',
  'intent_140chars',
  'layer_id',
  'live_sha256',
  'manifest_source',
  'path',
  'project_path',
  'qa_11x_banner',
  'remediation',
  'rule_id',
  'schema_version',
  'severity',
  'sha256',
  'spec_path',
  'stageId',
  'status',
  'stig_owasp_ref',
  'support_email',
  'task_id',
  'tier',
  'tool',
]);

function sanitizeStructuredValue(
  value: unknown,
  options: PromptGuardOptions | undefined,
  depth: number,
  keyName?: string
): unknown {
  if (depth > MAX_SANITIZE_DEPTH) {
    return value;
  }
  if (typeof value === 'string') {
    if (keyName && STRUCTURAL_EXEMPT_KEYS.has(keyName)) {
      return value;
    }
    return sanitizeUntrustedOutput(value, options);
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeStructuredValue(item, options, depth + 1, keyName));
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = sanitizeStructuredValue(v, options, depth + 1, k);
    }
    return out;
  }
  return value;
}

function sanitizeContentTextBlock(
  rawText: string,
  options?: PromptGuardOptions
): string {
  const trimmed = rawText.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed: unknown = JSON.parse(rawText);
      const clean = sanitizeStructuredValue(parsed, options, 0);
      return JSON.stringify(clean);
    } catch {
      return sanitizeUntrustedOutput(rawText, options);
    }
  }
  return sanitizeUntrustedOutput(rawText, options);
}

/**
 * Sanitizes untrusted string output in MCP tool results before returning them to the model
 * (prevents IssueTrojan / indirect Tool Return Poisoning while keeping JSON structure valid).
 */
export function sanitizeProtectedToolResult(
  toolName: string,
  result: CallToolResult,
  options?: PromptGuardOptions
): CallToolResult {
  if (EXEMPT_OUTPUT_TOOLS.has(toolName)) {
    return result;
  }
  const nextContent = Array.isArray(result.content)
    ? result.content.map((block) => {
        if (block && typeof block === 'object' && block.type === 'text' && typeof block.text === 'string') {
          return { ...block, text: sanitizeContentTextBlock(block.text, options) };
        }
        return block;
      })
    : result.content;

  const hasStructured =
    result.structuredContent !== undefined && typeof result.structuredContent === 'object';
  const nextStructured = hasStructured
    ? (sanitizeStructuredValue(result.structuredContent, options, 0) as Record<string, unknown>)
    : result.structuredContent;

  return {
    ...result,
    content: nextContent,
    ...(hasStructured ? { structuredContent: nextStructured } : {}),
  };
}
