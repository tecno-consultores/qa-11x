// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

/** Canonical Python agentic AI & eval dependency tokens shared across stack detectors and --toolset=auto. */
export const AI_PYTHON_TOKENS: readonly string[] = Object.freeze([
  'deepeval',
  'promptfoo',
  'langchain',
  'langchain-core',
  'langgraph',
  'llama-index',
  'llama_index',
  'crewai',
  'pyautogen',
  'autogen-agentchat',
  'autogen_agentchat',
]);

/** Workspace paths indicating an AI evaluation suite or Promptfoo config. */
export const AI_EVALS_WORKSPACE_MARKERS: readonly string[] = Object.freeze([
  'ai-evals',
  'promptfooconfig.yaml',
  'promptfooconfig.yml',
]);

/** Returns true when dependency manifest text references any canonical Python AI framework token. */
export function hasAiPythonToken(rawText: string): boolean {
  if (!rawText) return false;
  const lower = rawText.toLowerCase();
  return AI_PYTHON_TOKENS.some((tok) => lower.includes(tok));
}
