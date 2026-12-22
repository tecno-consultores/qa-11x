// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

interface JsonScanCursor {
  readonly text: string;
  index: number;
}

function skipJsonWhitespace(cursor: JsonScanCursor): void {
  while (cursor.index < cursor.text.length) {
    const ch = cursor.text.charCodeAt(cursor.index);
    if (ch === 32 || ch === 9 || ch === 10 || ch === 13) {
      cursor.index += 1;
    } else {
      break;
    }
  }
}

function readJsonStringToken(cursor: JsonScanCursor): string {
  const start = cursor.index;
  cursor.index += 1;
  while (cursor.index < cursor.text.length) {
    const ch = cursor.text[cursor.index];
    if (ch === '\\') {
      cursor.index += 2;
      continue;
    }
    if (ch === '"') {
      cursor.index += 1;
      return JSON.parse(cursor.text.slice(start, cursor.index)) as string;
    }
    cursor.index += 1;
  }
  throw new Error('Unterminated JSON string');
}

function scanJsonObjectForDuplicates(cursor: JsonScanCursor): string | null {
  cursor.index += 1;
  skipJsonWhitespace(cursor);
  if (cursor.text[cursor.index] === '}') {
    cursor.index += 1;
    return null;
  }
  const seen = new Set<string>();
  while (cursor.index < cursor.text.length) {
    skipJsonWhitespace(cursor);
    if (cursor.text[cursor.index] !== '"') {
      throw new Error('Expected JSON object key');
    }
    const key = readJsonStringToken(cursor);
    if (seen.has(key)) {
      return key;
    }
    seen.add(key);
    skipJsonWhitespace(cursor);
    if (cursor.text[cursor.index] !== ':') {
      throw new Error('Expected colon after JSON key');
    }
    cursor.index += 1;
    const nestedDup = scanJsonValueForDuplicates(cursor);
    if (nestedDup !== null) {
      return nestedDup;
    }
    skipJsonWhitespace(cursor);
    const delim = cursor.text[cursor.index];
    if (delim === ',') {
      cursor.index += 1;
      continue;
    }
    if (delim === '}') {
      cursor.index += 1;
      return null;
    }
    throw new Error('Expected comma or closing brace in JSON object');
  }
  throw new Error('Unterminated JSON object');
}

function scanJsonArrayForDuplicates(cursor: JsonScanCursor): string | null {
  cursor.index += 1;
  skipJsonWhitespace(cursor);
  if (cursor.text[cursor.index] === ']') {
    cursor.index += 1;
    return null;
  }
  while (cursor.index < cursor.text.length) {
    const nestedDup = scanJsonValueForDuplicates(cursor);
    if (nestedDup !== null) {
      return nestedDup;
    }
    skipJsonWhitespace(cursor);
    const delim = cursor.text[cursor.index];
    if (delim === ',') {
      cursor.index += 1;
      continue;
    }
    if (delim === ']') {
      cursor.index += 1;
      return null;
    }
    throw new Error('Expected comma or closing bracket in JSON array');
  }
  throw new Error('Unterminated JSON array');
}

function skipJsonPrimitive(cursor: JsonScanCursor): void {
  while (cursor.index < cursor.text.length) {
    const ch = cursor.text[cursor.index];
    if (
      ch === ',' ||
      ch === '}' ||
      ch === ']' ||
      ch === ' ' ||
      ch === '\n' ||
      ch === '\r' ||
      ch === '\t'
    ) {
      break;
    }
    cursor.index += 1;
  }
}

function scanJsonValueForDuplicates(cursor: JsonScanCursor): string | null {
  skipJsonWhitespace(cursor);
  const ch = cursor.text[cursor.index];
  if (ch === '{') {
    return scanJsonObjectForDuplicates(cursor);
  }
  if (ch === '[') {
    return scanJsonArrayForDuplicates(cursor);
  }
  if (ch === '"') {
    readJsonStringToken(cursor);
    return null;
  }
  skipJsonPrimitive(cursor);
  return null;
}

/** Detects duplicate object keys in valid JSON text (QA-JSON-DUP-01). */
export function findDuplicateJsonKey(rawJson: string): string | null {
  const cursor: JsonScanCursor = { text: rawJson, index: 0 };
  return scanJsonValueForDuplicates(cursor);
}
