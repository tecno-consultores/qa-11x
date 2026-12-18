// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { pickAt, reportDebugCatchError } from '../../utils/diagnosticFormatter.js';
import {
  buildCheckOutcome,
  GATE_STATUS_FAILED,
  GATE_STATUS_PASSED,
  GATE_STATUS_SKIPPED,
  IGNORED_SCAN_DIRS,
  type GateCheckOutcome,
} from './shared.js';

const ALLOWED_ENV_EXAMPLES = new Set(['.env.example', 'env.example']);
const ENV_VARIANT_EXAMPLE_RE = /^(?:\.?env\.[a-z0-9_-]+|[a-z0-9][a-z0-9._-]*\.env)\.example$/i;

export function isDeploymentEnvTemplate(fileName: string): boolean {
  return ALLOWED_ENV_EXAMPLES.has(fileName) || ENV_VARIANT_EXAMPLE_RE.test(fileName);
}

export function checkUnmergedExamples(
  projectPath: string,
  allowUnmergedExamples?: boolean
): GateCheckOutcome {
  const optIn =
    allowUnmergedExamples === true || process.env.QA11X_BLUEPRINT_SOURCE_REPO === '1';
  if (optIn) {
    return buildCheckOutcome(GATE_STATUS_SKIPPED);
  }

  const blockers: string[] = [];
  try {
    const files = fs.readdirSync(projectPath);
    for (const file of files) {
      if (isDeploymentEnvTemplate(file)) continue;
      if (file.endsWith('.example') && !file.startsWith('.git')) {
        blockers.push(`Archivo .example sin fusionar en la raíz: ${file}`);
      }
    }
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
      // Missing target workspace directory yields SKIPPED rather than crashing pre-creation probes
      return buildCheckOutcome(GATE_STATUS_SKIPPED);
    }
    reportDebugCatchError('certifyGate.checkUnmergedExamples', err);
    return buildCheckOutcome(GATE_STATUS_FAILED, [
      'No se pudo enumerar el directorio raíz para verificar archivos .example sin fusionar.',
    ]);
  }

  return buildCheckOutcome(blockers.length === 0 ? GATE_STATUS_PASSED : GATE_STATUS_FAILED, blockers);
}

interface JsonStringResult {
  value: string;
  endIdx: number;
}

function readJsonQuotedString(text: string, startQuoteIdx: number): JsonStringResult {
  let i = startQuoteIdx + 1;
  let out = '';
  while (i < text.length) {
    const ch = text[i];
    if (ch === '\\') {
      out += text.slice(i, i + 2);
      i += 2;
      continue;
    }
    if (ch === '"') {
      return { value: out, endIdx: i };
    }
    out += ch;
    i++;
  }
  return { value: out, endIdx: text.length - 1 };
}

function skipWhitespace(text: string, idx: number): number {
  let i = idx;
  while (i < text.length) {
    const ch = text[i];
    if (ch === undefined || !/\s/.test(ch)) {
      break;
    }
    i++;
  }
  return i;
}

interface JsonScopeFrame {
  type: 'object' | 'array';
  keys: Set<string>;
  expectingKey: boolean;
}

function handleJsonStringToken(
  jsonText: string,
  startIdx: number,
  top: JsonScopeFrame | undefined,
  duplicates: string[]
): number {
  const parsed = readJsonQuotedString(jsonText, startIdx);
  const afterQuote = skipWhitespace(jsonText, parsed.endIdx + 1);
  if (top?.type === 'object' && top.expectingKey && jsonText[afterQuote] === ':') {
    if (top.keys.has(parsed.value)) {
      duplicates.push(parsed.value);
    } else {
      top.keys.add(parsed.value);
    }
    top.expectingKey = false;
  }
  return parsed.endIdx + 1;
}

function updateJsonScopeStack(ch: string, scopeStack: JsonScopeFrame[]): void {
  const top = scopeStack[scopeStack.length - 1];
  if (ch === '{') {
    scopeStack.push({ type: 'object', keys: new Set(), expectingKey: true });
  } else if (ch === '[') {
    scopeStack.push({ type: 'array', keys: new Set(), expectingKey: false });
  } else if ((ch === '}' || ch === ']') && scopeStack.length > 0) {
    scopeStack.pop();
  } else if (ch === ',' && top?.type === 'object') {
    top.expectingKey = true;
  }
}

export function findDuplicateKeysInText(jsonText: string): string[] {
  const duplicates: string[] = [];
  const scopeStack: JsonScopeFrame[] = [];
  let i = 0;

  while (i < jsonText.length) {
    const ch = pickAt(jsonText, i);
    if (ch === '"') {
      i = handleJsonStringToken(jsonText, i, scopeStack[scopeStack.length - 1], duplicates);
    } else {
      updateJsonScopeStack(ch, scopeStack);
      i++;
    }
  }

  return duplicates;
}

const JSONC_BASENAMES = new Set(['tsconfig.json', 'jsconfig.json', 'settings.json', 'tasks.json', 'launch.json']);

function consumeJsonString(raw: string, start: number): { chunk: string; nextIdx: number } {
  let i = start + 1;
  let escaped = false;
  while (i < raw.length) {
    const ch = raw.charAt(i);
    i += 1;
    if (escaped) {
      escaped = false;
    } else if (ch === '\\') {
      escaped = true;
    } else if (ch === '"') {
      break;
    }
  }
  return { chunk: raw.slice(start, i), nextIdx: i };
}

function skipJsoncComment(raw: string, start: number): number {
  const next = raw.charAt(start + 1);
  if (next === '/') {
    const nl = raw.indexOf('\n', start + 2);
    return nl === -1 ? raw.length : nl;
  }
  if (next === '*') {
    const end = raw.indexOf('*/', start + 2);
    return end === -1 ? raw.length : end + 2;
  }
  return -1;
}

function nextNonWhitespaceChar(raw: string, start: number): string {
  let idx = start;
  while (idx < raw.length && /\s/.test(raw.charAt(idx))) {
    idx += 1;
  }
  return raw.charAt(idx);
}

function stripTrailingCommasOutsideStrings(raw: string): string {
  let out = '';
  let i = 0;
  while (i < raw.length) {
    const ch = raw.charAt(i);
    if (ch === '"') {
      const token = consumeJsonString(raw, i);
      out += token.chunk;
      i = token.nextIdx;
      continue;
    }
    if (ch === ',' && (nextNonWhitespaceChar(raw, i + 1) === '}' || nextNonWhitespaceChar(raw, i + 1) === ']')) {
      i += 1;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

export function stripJsoncCommentsAndTrailingCommas(raw: string): string {
  let out = '';
  let i = 0;
  while (i < raw.length) {
    const ch = raw.charAt(i);
    if (ch === '"') {
      const token = consumeJsonString(raw, i);
      out += token.chunk;
      i = token.nextIdx;
      continue;
    }
    const commentEnd = ch === '/' ? skipJsoncComment(raw, i) : -1;
    if (commentEnd !== -1) {
      i = commentEnd;
      continue;
    }
    out += ch;
    i += 1;
  }
  return stripTrailingCommasOutsideStrings(out);
}

export function isJsoncFile(rel: string): boolean {
  const base = path.basename(rel);
  const norm = rel.replace(/\\/g, '/');
  return (
    JSONC_BASENAMES.has(base) ||
    base.startsWith('tsconfig.') ||
    norm.startsWith('.vscode/') ||
    norm.includes('/.vscode/')
  );
}

export function inspectSingleJsonFile(projectPath: string, file: string): string[] {
  const rel = path.relative(projectPath, file);
  const blockers: string[] = [];
  try {
    const rawText = fs.readFileSync(file, 'utf8');
    const text = isJsoncFile(rel) ? stripJsoncCommentsAndTrailingCommas(rawText) : rawText;
    const dups = findDuplicateKeysInText(text);
    if (dups.length > 0) {
      blockers.push(`Claves duplicadas detectadas en ${rel}: ${dups.join(', ')}`);
    }
    JSON.parse(text);
  } catch (err: unknown) {
    reportDebugCatchError(`certifyGate.inspectSingleJsonFile(${rel})`, err);
    blockers.push(`INVALID_JSON: JSON inválido o ilegible en ${rel}`);
  }
  return blockers;
}

export function checkJsonIntegrity(projectPath: string): GateCheckOutcome {
  const blockers: string[] = [];
  const jsonFiles: string[] = [];

  function collectJson(dir: string): void {
    try {
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const entry of entries) {
        if (IGNORED_SCAN_DIRS.has(entry.name)) continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          collectJson(full);
        } else if (
          entry.isFile() &&
          (entry.name.endsWith('.json') || entry.name.endsWith('.json.example'))
        ) {
          jsonFiles.push(full);
        }
      }
    } catch (err: unknown) {
      reportDebugCatchError(`certifyGate.collectJson(${dir})`, err);
      if (dir === projectPath && (err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
        blockers.push(`No se pudo enumerar el directorio raíz para validar integridad JSON: ${dir}`);
      }
    }
  }

  collectJson(projectPath);
  if (jsonFiles.length === 0 && blockers.length === 0) {
    return buildCheckOutcome(GATE_STATUS_SKIPPED);
  }

  for (const file of jsonFiles) {
    blockers.push(...inspectSingleJsonFile(projectPath, file));
  }

  return buildCheckOutcome(blockers.length === 0 ? GATE_STATUS_PASSED : GATE_STATUS_FAILED, blockers);
}
