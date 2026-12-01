// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

const YAML_RESERVED_SCALARS: ReadonlySet<string> = new Set([
  'true',
  'false',
  'null',
  '~',
  'yes',
  'no',
  'on',
  'off',
  'y',
  'n',
  '=',
  '<<',
]);

const YAML_DEC_MANTISSA_RE = /^[-+]?(?:\d[\d_]*|\d[\d_]*\.[\d_]*|\.\d[\d_]*)$/;
const YAML_EXP_PART_RE = /^[-+]?\d[\d_]*$/;
const YAML_RADIX_NUM_RE = /^[-+]?0(?:x[0-9a-f_]+|o[0-7_]+|b[01_]+)$/i;
const YAML_SPECIAL_NUM_RE = /^[-+]?\.(?:inf|nan)$/i;
const YAML_ISO_DATE_RE = /^\d{4}-\d{1,2}-\d{1,2}(?:$|(?:[Tt]|[ \t]+)\d{1,2}:\d{2})/;
const YAML_DIGITS_RE = /^\d[\d_]*$/;
const YAML_FRAC_DIGITS_RE = /^[\d_]*$/;
const YAML_DOC_MARKER_RE = /^(?:---|\.\.\.)$/;
const YAML_UNSAFE_START_RE = /^[-?:,[\]{}#&*!|>'"%@`]/;
const YAML_UNSAFE_BODY_RE = /(?::\s|:\s*$|\s#|["'\\{}[\],\r\t\u0085\u2028\u2029]|\p{Cc})/u;
const YAML_SIMPLE_KEY_RE = /^[A-Za-z_][A-Za-z0-9_./-]*$/;
const YAML_CTRL_OR_LINE_SEP_RE = /[\u2028\u2029]|\p{Cc}/gu;
const YAML_NON_LF_BLOCK_UNSAFE_RE = /[\r\t\u0085\u2028\u2029]|\p{Cc}/u;

const YAML_CTRL_ESCAPES: Readonly<Record<string, string>> = {
  '\0': '\\0',
  '\b': '\\b',
  '\f': '\\f',
  '\r': '\\r',
  '\n': '\\n',
  '\t': '\\t',
  '\u0085': '\\N',
  '\u2028': '\\L',
  '\u2029': '\\P',
};

interface YamlEntryCtx {
  readonly prefix: string;
  readonly indent: number;
  readonly lines: string[];
}

function isYamlDecimalNumber(value: string): boolean {
  const eIdx = value.search(/[eE]/);
  if (eIdx < 0) return YAML_DEC_MANTISSA_RE.test(value);
  return (
    YAML_DEC_MANTISSA_RE.test(value.slice(0, eIdx)) &&
    YAML_EXP_PART_RE.test(value.slice(eIdx + 1))
  );
}

function isYamlSexaLastPart(part: string): boolean {
  const dotIdx = part.indexOf('.');
  if (dotIdx < 0) return YAML_DIGITS_RE.test(part);
  return YAML_DIGITS_RE.test(part.slice(0, dotIdx)) && YAML_FRAC_DIGITS_RE.test(part.slice(dotIdx + 1));
}

function isYamlSexagesimal(value: string): boolean {
  const unsigned = value.startsWith('+') || value.startsWith('-') ? value.slice(1) : value;
  const parts = unsigned.split(':');
  if (parts.length < 2) return false;
  return parts.every((p, idx) =>
    idx === parts.length - 1 ? isYamlSexaLastPart(p) : YAML_DIGITS_RE.test(p)
  );
}

function isYamlNumericString(value: string): boolean {
  return (
    isYamlDecimalNumber(value) ||
    YAML_RADIX_NUM_RE.test(value) ||
    YAML_SPECIAL_NUM_RE.test(value) ||
    YAML_ISO_DATE_RE.test(value) ||
    isYamlSexagesimal(value) ||
    YAML_DOC_MARKER_RE.test(value)
  );
}

function escapeYamlControlChar(ch: string): string {
  return YAML_CTRL_ESCAPES[ch] ?? `\\x${ch.charCodeAt(0).toString(16).padStart(2, '0')}`;
}

function quoteYamlDouble(raw: string): string {
  const escaped = raw
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(YAML_CTRL_OR_LINE_SEP_RE, escapeYamlControlChar);
  return `"${escaped}"`;
}

function needsYamlScalarQuotes(value: string): boolean {
  if (value.length === 0 || value.trim() !== value) return true;
  if (YAML_RESERVED_SCALARS.has(value.toLowerCase())) return true;
  if (isYamlNumericString(value)) return true;
  return YAML_UNSAFE_START_RE.test(value) || YAML_UNSAFE_BODY_RE.test(value);
}

export function formatYamlKey(key: string): string {
  if (YAML_SIMPLE_KEY_RE.test(key) && !YAML_RESERVED_SCALARS.has(key.toLowerCase())) {
    return key;
  }
  return quoteYamlDouble(key);
}

function formatScalarValue(value: unknown): string {
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') return Number.isFinite(value) ? String(value) : 'null';
  if (typeof value === 'string') {
    return needsYamlScalarQuotes(value) ? quoteYamlDouble(value) : value;
  }
  return 'null';
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isMultilineBlockEligible(value: unknown): value is string {
  if (typeof value !== 'string' || !value.includes('\n')) return false;
  if (YAML_NON_LF_BLOCK_UNSAFE_RE.test(value.replace(/\n/g, ''))) return false;
  if (value.endsWith('\n\n')) return false;
  const firstNonEmpty = value.split('\n').find((ln) => ln.length > 0);
  return Boolean(firstNonEmpty && !firstNonEmpty.startsWith(' '));
}

function renderMultilineBlock(
  text: string,
  indent: number
): { readonly indicator: '|' | '|-'; readonly bodyLines: string[] } {
  const endsWithLf = text.endsWith('\n');
  const trimmed = endsWithLf ? text.slice(0, -1) : text;
  const pad = ' '.repeat(indent);
  return {
    indicator: endsWithLf ? '|' : '|-',
    bodyLines: trimmed.split('\n').map((line) => (line.length > 0 ? `${pad}${line}` : '')),
  };
}

function renderArrayNode(items: readonly unknown[], indent: number, lines: string[]): void {
  const pad = ' '.repeat(indent);
  for (const item of items) {
    if (isPlainObject(item)) {
      const entries = Object.entries(item).filter(([, v]) => v !== undefined);
      if (entries.length === 0) {
        lines.push(`${pad}- {}`);
      } else {
        renderObjectEntries(entries, indent + 2, lines, `${pad}- `);
      }
      continue;
    }
    if (Array.isArray(item)) {
      if (item.length === 0) {
        lines.push(`${pad}- []`);
      } else {
        lines.push(`${pad}-`);
        renderArrayNode(item, indent + 2, lines);
      }
      continue;
    }
    if (isMultilineBlockEligible(item)) {
      const block = renderMultilineBlock(item, indent + 2);
      lines.push(`${pad}- ${block.indicator}`, ...block.bodyLines);
      continue;
    }
    lines.push(`${pad}- ${formatScalarValue(item)}`);
  }
}

function renderObjectEntry(key: string, val: unknown, ctx: YamlEntryCtx): void {
  const k = formatYamlKey(key);
  if (isPlainObject(val)) {
    const childEntries = Object.entries(val).filter(([, v]) => v !== undefined);
    if (childEntries.length === 0) {
      ctx.lines.push(`${ctx.prefix}${k}: {}`);
      return;
    }
    ctx.lines.push(`${ctx.prefix}${k}:`);
    renderObjectEntries(childEntries, ctx.indent + 2, ctx.lines);
    return;
  }
  if (Array.isArray(val)) {
    if (val.length === 0) {
      ctx.lines.push(`${ctx.prefix}${k}: []`);
      return;
    }
    ctx.lines.push(`${ctx.prefix}${k}:`);
    renderArrayNode(val, ctx.indent + 2, ctx.lines);
    return;
  }
  if (isMultilineBlockEligible(val)) {
    const block = renderMultilineBlock(val, ctx.indent + 2);
    ctx.lines.push(`${ctx.prefix}${k}: ${block.indicator}`, ...block.bodyLines);
    return;
  }
  ctx.lines.push(`${ctx.prefix}${k}: ${formatScalarValue(val)}`);
}

function renderObjectEntries(
  entries: ReadonlyArray<readonly [string, unknown]>,
  indent: number,
  lines: string[],
  firstLinePrefix?: string
): void {
  const pad = ' '.repeat(indent);
  for (const [i, [key, val]] of entries.entries()) {
    const prefix = i === 0 && firstLinePrefix !== undefined ? firstLinePrefix : pad;
    renderObjectEntry(key, val, { prefix, indent, lines });
  }
}

export function serializeToYaml(value: unknown): string {
  const lines: string[] = [];
  if (isPlainObject(value)) {
    const entries = Object.entries(value).filter(([, v]) => v !== undefined);
    if (entries.length === 0) return '{}\n';
    renderObjectEntries(entries, 0, lines);
    return `${lines.join('\n')}\n`;
  }
  if (Array.isArray(value)) {
    if (value.length === 0) return '[]\n';
    renderArrayNode(value, 0, lines);
    return `${lines.join('\n')}\n`;
  }
  return `${formatScalarValue(value)}\n`;
}
