// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

function readJsonStringEnd(text: string, quoteStart: number): number {
  let pos = quoteStart + 1;
  while (pos < text.length) {
    const ch = text[pos];
    if (ch === '\\') {
      pos += 2;
      continue;
    }
    if (ch === '"') {
      return pos + 1;
    }
    pos += 1;
  }
  return text.length;
}

function scanJsoncCommentEnd(text: string, idx: number): number | null {
  if (text[idx] !== '/') {
    return null;
  }
  if (text[idx + 1] === '/') {
    const nl = text.indexOf('\n', idx + 2);
    return nl === -1 ? text.length : nl;
  }
  if (text[idx + 1] === '*') {
    const close = text.indexOf('*/', idx + 2);
    return close === -1 ? text.length : close + 2;
  }
  return null;
}

function isTrailingCommaBeforeCloser(text: string, commaIdx: number): boolean {
  let probe = commaIdx + 1;
  while (probe < text.length && /\s/.test(text.charAt(probe))) {
    probe += 1;
  }
  const next = text[probe];
  return next === '}' || next === ']';
}

function stripJsoncTrailingCommas(text: string): string {
  let out = '';
  let pos = 0;
  while (pos < text.length) {
    const ch = text.charAt(pos);
    if (ch === '"') {
      const end = readJsonStringEnd(text, pos);
      out += text.slice(pos, end);
      pos = end;
      continue;
    }
    if (ch === ',' && isTrailingCommaBeforeCloser(text, pos)) {
      pos += 1;
      continue;
    }
    out += ch;
    pos += 1;
  }
  return out;
}

/** Parses JSON or JSONC (`//`, `/* *\/` comments and trailing commas) safely. */
export function parseJsonOrJsonc(raw: string): unknown {
  const noBom = raw.replace(/^\uFEFF/, '');
  let stripped = '';
  let pos = 0;
  while (pos < noBom.length) {
    const ch = noBom.charAt(pos);
    if (ch === '"') {
      const end = readJsonStringEnd(noBom, pos);
      stripped += noBom.slice(pos, end);
      pos = end;
      continue;
    }
    const commentEnd = scanJsoncCommentEnd(noBom, pos);
    if (commentEnd !== null) {
      pos = commentEnd;
      continue;
    }
    stripped += ch;
    pos += 1;
  }
  return JSON.parse(stripJsoncTrailingCommas(stripped)) as unknown;
}
