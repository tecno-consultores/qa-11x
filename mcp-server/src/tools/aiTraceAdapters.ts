// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

export interface AgentTrajectoryStep {
  tool: string;
  args?: unknown;
  status?: 'passed' | 'failed' | 'error';
  output?: string;
  retries?: number;
  compiled?: boolean;
  durationMs?: number;
}

export type AiTraceFormat =
  | 'auto'
  | 'langchain'
  | 'langgraph'
  | 'llamaindex'
  | 'crewai'
  | 'autogen';

export type DetectedAiTraceFormat = Exclude<AiTraceFormat, 'auto'> | 'canonical';

export interface NormalizedAiTrace {
  readonly detectedFormat: DetectedAiTraceFormat;
  readonly steps: AgentTrajectoryStep[];
  readonly actualOutput?: string;
  readonly retrievalContext?: string[];
}

type JsonRecord = Record<string, unknown>;
type StepStatus = 'passed' | 'failed' | 'error';
type ToolReplyEntry = { output?: string; status: StepStatus };

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : undefined;
}

function readRecordArray(record: JsonRecord, key: string): JsonRecord[] {
  const raw = record[key];
  if (!Array.isArray(raw)) return [];
  return raw.filter(isRecord);
}

function extractRecordSnippet(item: JsonRecord): string | null {
  const text = readString(item.page_content) ?? readString(item.text) ?? readString(item.content);
  if (!text) return null;
  const docId = readString(item.id) ?? readString(item.doc_id);
  return docId && !text.includes(`[${docId}]`) ? `[${docId}] ${text}` : text;
}

function extractContextSnippets(raw: unknown): string[] {
  if (typeof raw === 'string' && raw.trim().length > 0) return [raw.trim()];
  if (!Array.isArray(raw)) return [];
  const snippets: string[] = [];
  for (const item of raw) {
    if (typeof item === 'string' && item.trim().length > 0) {
      snippets.push(item.trim());
    } else if (isRecord(item)) {
      const snippet = extractRecordSnippet(item);
      if (snippet) snippets.push(snippet);
    }
  }
  return snippets;
}

function collectSharedContext(rawTrace: JsonRecord): string[] {
  const keys = ['retrievalContext', 'retrieval_context', 'context', 'documents'];
  const collected: string[] = [];
  for (const key of keys) {
    collected.push(...extractContextSnippets(rawTrace[key]));
  }
  return collected;
}

function normalizeStepStatus(raw: unknown): StepStatus {
  if (raw === false) return 'failed';
  const text = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  if (text === 'error') return 'error';
  if (text === 'failed' || text === 'false') return 'failed';
  return 'passed';
}

function parseToolCallDescriptor(call: JsonRecord): { id?: string; tool: string; args?: unknown } | null {
  const fnObj = isRecord(call.function) ? call.function : null;
  const tool = readString(call.name) ?? readString(call.tool) ?? (fnObj ? readString(fnObj.name) : undefined);
  if (!tool) return null;
  const id = readString(call.id) ?? readString(call.tool_call_id);
  const rawArgs = call.args ?? call.arguments ?? fnObj?.arguments;
  let parsedArgs: unknown = rawArgs;
  if (typeof rawArgs === 'string') {
    try {
      parsedArgs = JSON.parse(rawArgs) as unknown;
    } catch {
      parsedArgs = rawArgs;
    }
  }
  return { ...(id ? { id } : {}), tool, ...(parsedArgs !== undefined ? { args: parsedArgs } : {}) };
}

function buildToolResponseIndex(messages: readonly JsonRecord[]): Map<string, ToolReplyEntry> {
  const index = new Map<string, ToolReplyEntry>();
  for (const msg of messages) {
    const role = (readString(msg.role) ?? readString(msg.type) ?? '').toLowerCase();
    if (role !== 'tool') continue;
    const callId = readString(msg.tool_call_id) ?? readString(msg.id);
    if (!callId) continue;
    const output = readString(msg.content) ?? readString(msg.output);
    const status = normalizeStepStatus(msg.status ?? (msg.is_error === true ? 'error' : undefined));
    index.set(callId, { ...(output ? { output } : {}), status });
  }
  return index;
}

function appendStepsFromToolCalls(
  toolCalls: readonly JsonRecord[],
  responseIndex: ReadonlyMap<string, ToolReplyEntry>,
  steps: AgentTrajectoryStep[]
): void {
  for (const rawCall of toolCalls) {
    const desc = parseToolCallDescriptor(rawCall);
    if (!desc) continue;
    const matched = desc.id ? responseIndex.get(desc.id) : undefined;
    const explicitStatus = rawCall.status !== undefined ? normalizeStepStatus(rawCall.status) : undefined;
    const explicitOutput = readString(rawCall.output);
    steps.push({
      tool: desc.tool,
      ...(desc.args !== undefined ? { args: desc.args } : {}),
      status: explicitStatus ?? matched?.status ?? 'passed',
      ...(explicitOutput ?? matched?.output ? { output: explicitOutput ?? matched?.output } : {}),
    });
  }
}

function normalizeMessageBasedTrace(
  rawTrace: JsonRecord,
  messagesKey: 'messages' | 'chat_history',
  format: 'langchain' | 'langgraph' | 'autogen'
): NormalizedAiTrace {
  const messages = readRecordArray(rawTrace, messagesKey);
  const responseIndex = buildToolResponseIndex(messages);
  const steps: AgentTrajectoryStep[] = [];
  let lastAssistantText: string | undefined;

  for (const msg of messages) {
    const role = (readString(msg.role) ?? readString(msg.type) ?? '').toLowerCase();
    const calls = readRecordArray(msg, 'tool_calls');
    if (calls.length > 0) {
      appendStepsFromToolCalls(calls, responseIndex, steps);
    }
    if (role === 'ai' || role === 'assistant') {
      const content = readString(msg.content);
      if (content) lastAssistantText = content;
    }
  }

  const fallbackOutput = readString(rawTrace.actualOutput) ?? readString(rawTrace.actual_output) ?? readString(rawTrace.output);
  const actualOutput = lastAssistantText ?? fallbackOutput;
  const retrievalContext = collectSharedContext(rawTrace);
  return {
    detectedFormat: format,
    steps,
    ...(actualOutput ? { actualOutput } : {}),
    ...(retrievalContext.length > 0 ? { retrievalContext } : {}),
  };
}

function resolveEntryMetadata(inner: JsonRecord, entry: JsonRecord): JsonRecord | null {
  if (isRecord(inner.metadata)) return inner.metadata;
  if (isRecord(entry.metadata)) return entry.metadata;
  return null;
}

function extractLlamaIndexSourceNode(entry: JsonRecord): string | null {
  const inner = isRecord(entry.node) ? entry.node : entry;
  const text = readString(inner.text) ?? readString(inner.content) ?? readString(entry.text);
  if (!text) return null;
  const meta = resolveEntryMetadata(inner, entry);
  const docId =
    readString(inner.id_) ??
    readString(inner.doc_id) ??
    readString(entry.id_) ??
    (meta ? readString(meta.doc_id) : undefined);
  return docId && !text.includes(`[${docId}]`) ? `[${docId}] ${text}` : text;
}

function normalizeLlamaIndexTrace(rawTrace: JsonRecord): NormalizedAiTrace {
  const nodes = readRecordArray(rawTrace, 'source_nodes');
  const retrievalContext = [...collectSharedContext(rawTrace)];
  for (const node of nodes) {
    const snippet = extractLlamaIndexSourceNode(node);
    if (snippet) retrievalContext.push(snippet);
  }
  const steps: AgentTrajectoryStep[] = [];
  const rawCalls = readRecordArray(rawTrace, 'tool_calls');
  appendStepsFromToolCalls(rawCalls, new Map(), steps);
  if (steps.length === 0 && nodes.length > 0) {
    steps.push({
      tool: 'llamaindex_retrieve',
      args: {
        query: readString(rawTrace.query) ?? readString(rawTrace.input) ?? 'rag-query',
        sourceNodeCount: nodes.length,
      },
      status: 'passed',
      output: `Retrieved ${nodes.length} source node(s).`,
    });
  }
  const actualOutput =
    readString(rawTrace.response) ??
    readString(rawTrace.actualOutput) ??
    readString(rawTrace.actual_output) ??
    readString(rawTrace.output);
  return {
    detectedFormat: 'llamaindex',
    steps,
    ...(actualOutput ? { actualOutput } : {}),
    ...(retrievalContext.length > 0 ? { retrievalContext } : {}),
  };
}

function normalizeCrewAiTrace(rawTrace: JsonRecord): NormalizedAiTrace {
  const tasks = readRecordArray(rawTrace, 'tasks_output');
  const steps: AgentTrajectoryStep[] = [];
  let lastRaw: string | undefined;

  for (const task of tasks) {
    const calls = readRecordArray(task, 'tool_calls');
    if (calls.length > 0) {
      appendStepsFromToolCalls(calls, new Map(), steps);
    } else {
      const agent = readString(task.agent) ?? 'worker';
      const output = readString(task.raw) ?? readString(task.summary);
      steps.push({
        tool: `crewai:${agent}`,
        args: { description: readString(task.description) ?? '' },
        status: normalizeStepStatus(task.status),
        ...(output ? { output } : {}),
      });
    }
    const rawOut = readString(task.raw) ?? readString(task.summary);
    if (rawOut) lastRaw = rawOut;
  }

  const actualOutput =
    lastRaw ?? readString(rawTrace.raw) ?? readString(rawTrace.actualOutput) ?? readString(rawTrace.actual_output);
  const retrievalContext = collectSharedContext(rawTrace);
  return {
    detectedFormat: 'crewai',
    steps,
    ...(actualOutput ? { actualOutput } : {}),
    ...(retrievalContext.length > 0 ? { retrievalContext } : {}),
  };
}

function detectAiTraceFormat(rawTrace: JsonRecord, requested?: AiTraceFormat): DetectedAiTraceFormat {
  if (requested && requested !== 'auto') return requested;
  if (Array.isArray(rawTrace.tasks_output)) return 'crewai';
  if (Array.isArray(rawTrace.chat_history)) return 'autogen';
  if (Array.isArray(rawTrace.source_nodes)) return 'llamaindex';
  if (Array.isArray(rawTrace.messages)) {
    const isGraph =
      'graph_state' in rawTrace ||
      'checkpoint_id' in rawTrace ||
      'thread_id' in rawTrace ||
      'nodes' in rawTrace;
    return isGraph ? 'langgraph' : 'langchain';
  }
  return 'canonical';
}

function readFiniteNumber(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

function normalizeCanonicalStep(step: JsonRecord): AgentTrajectoryStep | null {
  const tool = readString(step.tool);
  if (!tool) return null;
  const out = readString(step.output);
  const retries = readFiniteNumber(step.retries);
  const durationMs = readFiniteNumber(step.durationMs);
  return {
    tool,
    ...(step.args !== undefined ? { args: step.args } : {}),
    status: normalizeStepStatus(step.status),
    ...(out ? { output: out } : {}),
    ...(retries !== undefined ? { retries } : {}),
    ...(typeof step.compiled === 'boolean' ? { compiled: step.compiled } : {}),
    ...(durationMs !== undefined ? { durationMs } : {}),
  };
}

export function normalizeRawAiTrace(
  rawTrace: Record<string, unknown>,
  traceFormat: AiTraceFormat = 'auto'
): NormalizedAiTrace {
  const format = detectAiTraceFormat(rawTrace, traceFormat);
  if (format === 'langchain' || format === 'langgraph') {
    return normalizeMessageBasedTrace(rawTrace, 'messages', format);
  }
  if (format === 'autogen') {
    return normalizeMessageBasedTrace(rawTrace, 'chat_history', 'autogen');
  }
  if (format === 'llamaindex') {
    return normalizeLlamaIndexTrace(rawTrace);
  }
  if (format === 'crewai') {
    return normalizeCrewAiTrace(rawTrace);
  }
  const canonicalSteps = readRecordArray(rawTrace, 'steps')
    .map(normalizeCanonicalStep)
    .filter((s): s is AgentTrajectoryStep => s !== null);
  const actualOutput = readString(rawTrace.actualOutput) ?? readString(rawTrace.actual_output);
  const retrievalContext = collectSharedContext(rawTrace);
  return {
    detectedFormat: 'canonical',
    steps: canonicalSteps,
    ...(actualOutput ? { actualOutput } : {}),
    ...(retrievalContext.length > 0 ? { retrievalContext } : {}),
  };
}
