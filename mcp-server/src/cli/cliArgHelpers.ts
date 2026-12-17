// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { stripVTControlCharacters } from 'node:util';
import { redactPiiAndSecrets } from '../security/promptGuard.js';
import { resolveSafeProjectPath } from '../security/workspacePathValidator.js';
import { reportDebugCatchError } from '../utils/diagnosticFormatter.js';

export function resolveComparablePath(targetPath: string): string {
  const abs = path.resolve(targetPath);
  try {
    return fs.realpathSync(abs);
  } catch (err: unknown) {
    reportDebugCatchError('cliArgHelpers.resolveComparablePath', err);
    return abs;
  }
}

export function isSameResolvedDir(dirA: string, dirB: string): boolean {
  return resolveComparablePath(dirA) === resolveComparablePath(dirB);
}

export interface CliCommandOutput {
  readonly exitCode: number;
  readonly output: string;
  readonly isError?: boolean;
}

export interface FlagValueMatch {
  readonly flag: string;
  readonly value: string;
  readonly consumed: number;
}

export function hasHelpFlag(args: readonly string[]): boolean {
  return args.includes('--help') || args.includes('-h');
}

function defaultMissingFlagError(flagName: string): string {
  return `El flag ${flagName} requiere un valor válido.`;
}

/** Returns a localized missing-flag-value error formatter for `matchFlagValue`. */
export function createMissingFlagErrorFormatter(
  lang: ResolvedCliLang
): (flag: string) => string {
  return lang === 'en'
    ? (flagName: string) => `Flag ${flagName} requires a valid value.`
    : defaultMissingFlagError;
}

export function readNextFlagValue(
  args: readonly string[],
  index: number,
  flagName: string,
  formatError: (flag: string) => string = defaultMissingFlagError
): string {
  const value = args[index + 1];
  if (value === undefined || value.length === 0 || value.startsWith('-')) {
    throw new Error(formatError(flagName));
  }
  return value;
}

function hasFlagName(
  allowedFlags: ReadonlySet<string> | readonly string[],
  flag: string
): boolean {
  return Array.isArray(allowedFlags)
    ? allowedFlags.includes(flag)
    : (allowedFlags as ReadonlySet<string>).has(flag);
}

function matchEqualsFlag(
  rawArg: string,
  allowedFlags: ReadonlySet<string> | readonly string[],
  formatError: (flag: string) => string
): FlagValueMatch | null {
  const eqIdx = rawArg.indexOf('=');
  if (eqIdx === -1) {
    return null;
  }
  const flag = rawArg.slice(0, eqIdx);
  if (!hasFlagName(allowedFlags, flag)) {
    return null;
  }
  const value = rawArg.slice(eqIdx + 1);
  if (value.length === 0) {
    throw new Error(formatError(flag));
  }
  return { flag, value, consumed: 0 };
}

/** Matches `--flag value`, `-x value`, `--flag=value`, and `-x=value` consistently. */
export function matchFlagValue(
  args: readonly string[],
  index: number,
  allowedFlags: ReadonlySet<string> | readonly string[],
  formatError: (flag: string) => string = defaultMissingFlagError
): FlagValueMatch | null {
  const rawArg = args[index];
  if (rawArg === undefined) {
    return null;
  }
  const eqMatch = matchEqualsFlag(rawArg, allowedFlags, formatError);
  if (eqMatch) {
    return eqMatch;
  }
  if (!hasFlagName(allowedFlags, rawArg)) {
    return null;
  }
  return {
    flag: rawArg,
    value: readNextFlagValue(args, index, rawArg, formatError),
    consumed: 1,
  };
}

const TRAVERSAL_SEGMENT_RE = /(?:^|[\\/])\.\.(?:[\\/]|$)/;

export function resolveCliProjectPath(rawDir: string | undefined, cwd: string): string {
  const candidate = rawDir && rawDir.trim().length > 0 ? rawDir.trim() : cwd;
  if (candidate === '.') {
    return resolveSafeProjectPath(cwd);
  }
  if (path.isAbsolute(candidate) || TRAVERSAL_SEGMENT_RE.test(candidate)) {
    return resolveSafeProjectPath(candidate);
  }
  return resolveSafeProjectPath(path.resolve(cwd, candidate));
}

const LANG_FLAGS = new Set(['--lang', '-l']);
const VALID_CLI_LANG_LIST = ['en', 'es', 'auto'] as const;
const VALID_CLI_LANGS = new Set<string>(VALID_CLI_LANG_LIST);

export type ResolvedCliLang = 'en' | 'es';
export type CliLangFlagValue = 'auto' | ResolvedCliLang;

export interface ExtractLangOptions {
  readonly env?: NodeJS.ProcessEnv;
  readonly defaultLang?: ResolvedCliLang;
}

export interface ExtractedLangResult {
  readonly cleanArgs: string[];
  readonly explicitLang: CliLangFlagValue | undefined;
  readonly resolvedLang: ResolvedCliLang;
}

function parseLocaleLang(raw: string | undefined): ResolvedCliLang | undefined {
  if (!raw) {
    return undefined;
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized === 'es' || normalized.startsWith('es_') || normalized.startsWith('es-')) {
    return 'es';
  }
  if (normalized === 'en' || normalized.startsWith('en_') || normalized.startsWith('en-')) {
    return 'en';
  }
  return undefined;
}

/**
 * Normalizes `QA_OUTPUT_LANG` / POSIX locale env values into `'auto' | 'es' | 'en' | undefined`.
 * Blank values and POSIX `C` / `POSIX` locales return `undefined` instead of crashing CLI parsers.
 */
export function normalizeEnvLangInput(
  raw: string | undefined
): CliLangFlagValue | undefined {
  if (!raw) {
    return undefined;
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized.length === 0 || normalized === 'undefined') {
    return undefined;
  }
  if (normalized === 'auto') {
    return 'auto';
  }
  return parseLocaleLang(normalized);
}

function resolveEffectiveLangFromEnv(
  explicitLang: CliLangFlagValue | undefined,
  env: NodeJS.ProcessEnv,
  defaultLang: ResolvedCliLang
): ResolvedCliLang {
  if (explicitLang === 'en' || explicitLang === 'es') {
    return explicitLang;
  }
  return (
    parseLocaleLang(env.QA_OUTPUT_LANG) ??
    parseLocaleLang(env.LC_ALL) ??
    parseLocaleLang(env.LANG) ??
    defaultLang
  );
}

/**
 * Extracts and validates optional `--lang|-l <auto|en|es>` tokens and resolves the effective
 * CLI output language using priority: `--lang` > `QA_OUTPUT_LANG` > `LC_ALL`/`LANG` > default.
 */
export function extractValidatedLangFlag(
  args: readonly string[],
  options: ExtractLangOptions = {}
): ExtractedLangResult {
  const env = options.env ?? process.env;
  const defaultLang = options.defaultLang ?? 'en';
  const fallbackLang = resolveEffectiveLangFromEnv(undefined, env, defaultLang);
  const missingLangFmt = createMissingFlagErrorFormatter(fallbackLang);
  const filtered: string[] = [];
  let explicitLang: CliLangFlagValue | undefined;
  for (let i = 0; i < args.length; i++) {
    const langMatch = matchFlagValue(args, i, LANG_FLAGS, missingLangFmt);
    if (langMatch) {
      const norm = langMatch.value.trim().toLowerCase();
      if (!VALID_CLI_LANGS.has(norm)) {
        throw new Error(
          formatInvalidChoiceError({
            label: langMatch.flag,
            value: langMatch.value,
            allowed: VALID_CLI_LANG_LIST,
            lang: fallbackLang,
          })
        );
      }
      explicitLang = norm as CliLangFlagValue;
      i += langMatch.consumed;
      continue;
    }
    const argVal = args[i];
    if (argVal !== undefined) {
      filtered.push(argVal);
    }
  }
  return {
    cleanArgs: filtered,
    explicitLang,
    resolvedLang: resolveEffectiveLangFromEnv(explicitLang, env, defaultLang),
  };
}

/**
 * Strips and validates optional `--lang|-l <auto|en|es>` tokens so any CLI subcommand
 * documented with `[--lang|-l en|es]` accepts it consistently without failing on unknown option.
 */
export function stripValidatedLangFlags(args: readonly string[]): string[] {
  return extractValidatedLangFlag(args, { defaultLang: 'es' }).cleanArgs;
}

function computeLevenshteinRow(
  prev: readonly number[],
  charA: string,
  target: string
): { readonly row: number[]; readonly rowMin: number } {
  const row: number[] = [(prev[0] ?? 0) + 1];
  let rowMin = row[0] ?? 0;
  for (let j = 1; j <= target.length; j += 1) {
    const cost = charA === target[j - 1] ? 0 : 1;
    const cell = Math.min(
      (prev[j] ?? 0) + 1,
      (row[j - 1] ?? 0) + 1,
      (prev[j - 1] ?? 0) + cost
    );
    row.push(cell);
    if (cell < rowMin) {
      rowMin = cell;
    }
  }
  return { row, rowMin };
}

function boundedLevenshtein(a: string, b: string, maxDistance: number): number {
  if (Math.abs(a.length - b.length) > maxDistance) {
    return maxDistance + 1;
  }
  let prev = Array.from({ length: b.length + 1 }, (_, idx) => idx);
  for (let i = 0; i < a.length; i += 1) {
    const { row, rowMin } = computeLevenshteinRow(prev, a[i] ?? '', b);
    if (rowMin > maxDistance) {
      return maxDistance + 1;
    }
    prev = row;
  }
  return prev[b.length] ?? maxDistance + 1;
}

function isShortDashFlag(token: string): boolean {
  return token.length === 2 && token.startsWith('-') && !token.startsWith('--');
}

function resolveEffectiveMaxDistance(
  needle: string,
  candidateLower: string,
  maxDistance: number
): number {
  if (isShortDashFlag(needle) && isShortDashFlag(candidateLower)) {
    return 0;
  }
  const minLen = Math.min(needle.length, candidateLower.length);
  return Math.min(maxDistance, Math.max(0, minLen - 1));
}

function findPrefixSuggestion(needle: string, candidates: readonly string[]): string | null {
  if (needle.replace(/^-+/, '').length < 2) {
    return null;
  }
  let bestPrefix: string | null = null;
  for (const candidate of candidates) {
    if (!candidate.toLowerCase().startsWith(needle)) {
      continue;
    }
    if (bestPrefix === null || candidate.length < bestPrefix.length) {
      bestPrefix = candidate;
    }
  }
  return bestPrefix;
}

/** Suggests the closest valid token using bounded Levenshtein distance with prefix fallback. */
export function suggestClosestToken(
  input: string,
  candidates: Iterable<string>,
  maxDistance: number = 2
): string | null {
  const needle = input.trim().toLowerCase();
  if (needle.length === 0) {
    return null;
  }
  const list = Array.from(candidates);
  let bestMatch: string | null = null;
  let bestDistance = maxDistance + 1;
  for (const candidate of list) {
    const candidateLower = candidate.toLowerCase();
    const effMax = resolveEffectiveMaxDistance(needle, candidateLower, maxDistance);
    const dist = boundedLevenshtein(needle, candidateLower, effMax);
    if (dist <= effMax && dist < bestDistance) {
      bestDistance = dist;
      bestMatch = candidate;
    }
  }
  return bestMatch ?? findPrefixSuggestion(needle, list);
}

export interface InvalidChoiceErrorOptions {
  readonly label: string;
  readonly value: string;
  readonly allowed: readonly string[];
  readonly lang?: ResolvedCliLang;
}

/** Formats a bilingual invalid-choice CLI error with allowed values, suggestion, and --help hint. */
export function formatInvalidChoiceError(options: InvalidChoiceErrorOptions): string {
  const lang = options.lang ?? 'es';
  const suggestion = suggestClosestToken(options.value, options.allowed);
  const allowedText = options.allowed.join(', ');
  if (lang === 'en') {
    const hint = suggestion ? ` Did you mean '${suggestion}'?` : '';
    return `Invalid value for ${options.label}: '${options.value}'.${hint} Valid values: ${allowedText}. Run with --help to view usage.`;
  }
  const hint = suggestion ? ` ¿Quisiste decir '${suggestion}'?` : '';
  return `Valor inválido para ${options.label}: '${options.value}'.${hint} Valores válidos: ${allowedText}. Ejecuta con --help para ver las opciones.`;
}

/** Extracts the flag name portion before `=` so `--mod=sec` matches `--mode`. */
export function normalizeFlagSuggestionToken(token: string): string {
  if (token.startsWith('-')) {
    const eqIdx = token.indexOf('=');
    if (eqIdx > 0) {
      return token.slice(0, eqIdx);
    }
  }
  return token;
}

/** Formats a bilingual unknown-option CLI error with closest flag suggestion and --help hint. */
export function formatUnknownOptionError(
  subcommand: string,
  token: string,
  candidates: readonly string[],
  lang: ResolvedCliLang = 'es'
): string {
  const suggestion = suggestClosestToken(normalizeFlagSuggestionToken(token), candidates);
  if (lang === 'en') {
    const hint = suggestion ? ` Did you mean '${suggestion}'?` : '';
    return `Unknown option in ${subcommand}: '${token}'.${hint} Run with --help to view valid options.`;
  }
  const hint = suggestion ? ` ¿Quisiste decir '${suggestion}'?` : '';
  return `Opción desconocida en ${subcommand}: '${token}'.${hint} Ejecuta con --help para ver las opciones válidas.`;
}

export { parseJsonOrJsonc } from '../utils/jsoncParser.js';

export function stripAnsiSequences(text: string): string {
  return stripVTControlCharacters(text);
}

export function formatCliJson(payload: unknown): string {
  const serialized = JSON.stringify(payload, (_key: string, val: unknown) =>
    typeof val === 'string' ? stripAnsiSequences(val) : val
  );
  return stripAnsiSequences(redactPiiAndSecrets(serialized));
}
