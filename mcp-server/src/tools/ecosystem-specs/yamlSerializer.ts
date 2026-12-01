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
]);

const YAML_DEC_NUM_RE = /^[-+]?(?:\d+|\d+\.\d*|\.\d+)$/;
const YAML_RADIX_NUM_RE = /^0[xo][0-9a-f]+$/i;
const YAML_SPECIAL_NUM_RE = /^[-+]?\.(?:inf|nan)$/i;
const YAML_UNSAFE_START_RE = /^[-?:,[\]{}#&*!|>'"%@`]/;
const YAML_UNSAFE_BODY_RE = /(?::\s|:\s*$|\s#|["'\\{}[\],\r\t]|\p{Cc})/u;
const YAML_SIMPLE_KEY_RE = /^[A-Za-z_][A-Za-z0-9_./-]*$/;

interface YamlEntryCtx {
  readonly prefix: string;
  readonly indent: number;
  readonly lines: string[];
}

function isYamlNumericString(value: string): boolean {
  return (
    YAML_DEC_NUM_RE.test(value) ||
    YAML_RADIX_NUM_RE.test(value) ||
    YAML_SPECIAL_NUM_RE.test(value)
  );
}

function quoteYamlDouble(raw: string): string {
  return `"${raw
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\t/g, '\\t')}"`;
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
  return typeof value === 'string' && value.includes('\n') && !/[\r\t]/.test(value);
}

function renderMultilineBlock(text: string, indent: number): string[] {
  const pad = ' '.repeat(indent);
  return text.split('\n').map((line) => (line.length > 0 ? `${pad}${line}` : ''));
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
      lines.push(`${pad}- |`, ...renderMultilineBlock(item, indent + 2));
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
    ctx.lines.push(`${ctx.prefix}${k}: |`, ...renderMultilineBlock(val, ctx.indent + 2));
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
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (!entry) continue;
    const prefix = i === 0 && firstLinePrefix !== undefined ? firstLinePrefix : pad;
    renderObjectEntry(entry[0], entry[1], { prefix, indent, lines });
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
