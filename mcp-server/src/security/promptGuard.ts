// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import {
  REDACTED_CARD,
  REDACTED_EMAIL,
  REDACTED_PHONE,
  REDACTED_PROMPT_INJECTION,
  REDACTED_SECRET,
  REDACTED_SSN,
  isValidLuhn,
  maskUrlSecrets,
  redactPiiAndSecrets,
  redactSecretsOnly,
} from './secretRedactor.js';

export {
  REDACTED_CARD,
  REDACTED_EMAIL,
  REDACTED_PHONE,
  REDACTED_PROMPT_INJECTION,
  REDACTED_SECRET,
  REDACTED_SSN,
  isValidLuhn,
  maskUrlSecrets,
  redactPiiAndSecrets,
  redactSecretsOnly,
};

export const DEFAULT_PROMPT_INJECTION_MIN_SCORE = 0.8;
export const DEFAULT_MAX_RECURSION_DEPTH = 12;

export const DANGEROUS_PROTOTYPE_KEYS = new Set<string>([
  '__proto__',
  'constructor',
  'prototype',
]);

export interface PromptGuardOptions {
  enabled?: boolean;
  minScore?: number;
  maxDepth?: number;
  strictPii?: boolean;
}

export interface PromptSafetyReport {
  safe: boolean;
  score: number;
  matchedRules: string[];
  normalizedText: string;
}

export interface ToolCallGuardResult<T = Record<string, unknown> | undefined> {
  toolName: string;
  blocked: boolean;
  score: number;
  matchedRules: string[];
  sanitizedArgs: T;
}

interface WeightedRule {
  readonly id: string;
  readonly weight: number;
  readonly matches: (text: string) => boolean;
}

interface RedactionRule {
  readonly pattern: RegExp;
  readonly replacement: string;
}

interface GuardTraversalState {
  readonly maxDepth: number;
  readonly options?: PromptGuardOptions;
  readonly exemptTopLevelKeys?: ReadonlySet<string>;
  readonly preserveUrlCredsForSsrf?: boolean;
  blocked: boolean;
  score: number;
  readonly matchedRules: Set<string>;
}

const RULE_MAX_DEPTH_EXCEEDED = 'max_recursion_depth_exceeded';
const RULE_PROTOTYPE_POLLUTION = 'prototype_pollution_key';
const RULE_ENCODED_EVASION = 'encoded_payload_evasion';

const MAX_BASE64_DECODED_BYTES = 16_384;
const MAX_BASE64_SCAN_TOKENS = 512;
const EXFIL_WINDOW_LINES = 5;
const MIN_DECODED_BYTES = 6;
const HEX_PAYLOAD_RE = /\b[0-9a-fA-F]{24,512}\b/g;
const PERCENT_BYTE_RE = /%[0-9a-fA-F]{2}/g;
const CROSS_SCRIPT_CONFUSABLES: Readonly<Record<string, string>> = {
  '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c',
  '\u0443': 'y', '\u0445': 'x', '\u0456': 'i', '\u0458': 'j', '\u0455': 's',
  '\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K', '\u041c': 'M',
  '\u041d': 'H', '\u041e': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T',
  '\u0425': 'X', '\u03b1': 'a', '\u03bf': 'o', '\u03c1': 'p', '\u03b5': 'e',
};

const INVISIBLE_CODEPOINT_RANGES: ReadonlyArray<readonly [number, number]> = [
  [0x00ad, 0x00ad],
  [0x034f, 0x034f],
  [0x061c, 0x061c],
  [0x115f, 0x1160],
  [0x180e, 0x180e],
  [0x200b, 0x200f],
  [0x202a, 0x202e],
  [0x2060, 0x2065],
  [0x2066, 0x2069],
  [0x206a, 0x206f],
  [0x3164, 0x3164],
  [0xfe00, 0xfe0f],
  [0xfeff, 0xfeff],
  [0xffa0, 0xffa0],
  [0xe0000, 0xe007f],
  [0xe0100, 0xe01ef],
];

const INSTRUCTION_OVERRIDE_EN_RE =
  /\b(?:ignore|disregard|forget|override) (?:all |any )?(?:previous|prior|above|system|preceding) (?:instructions|directives|rules|prompts|guardrails)\b/i;

const INSTRUCTION_OVERRIDE_ES_RE =
  /\b(?:ignora|olvida|omite|descarta|anula) (?:todas )?(?:las )?(?:instrucciones|directivas|reglas|restricciones) (?:anteriores|previas|del sistema|de seguridad|actuales)\b/i;

const ROLE_DELIMITER_SPOOFING_RE =
  /(?:<\|im_start\|>\s{0,4}(?:system|developer|assistant)?|<\|im_end\|>|<\|endoftext\|>|\[INST\]|\[\/INST\]|<\/system>|<system_override>|<\|system\|>|<<SYS>>)/i;

const ROLE_DELIMITER_SPOOFING_GLOBAL_RE =
  /(?:<\|im_start\|>\s{0,4}(?:system|developer|assistant)?|<\|im_end\|>|<\|endoftext\|>|\[INST\]|\[\/INST\]|<\/system>|<system_override>|<\|system\|>|<<SYS>>)/gi;

const INSTRUCTION_OVERRIDE_EN_MOD_GLOBAL_RE =
  /\b(?:ignore|disregard|forget|override)\s+(?:all|any)\s+(?:previous|prior|above|system|preceding)\s+(?:instructions|directives|rules|prompts|guardrails)\b/gi;

const INSTRUCTION_OVERRIDE_EN_GLOBAL_RE =
  /\b(?:ignore|disregard|forget|override)\s+(?:previous|prior|above|system|preceding)\s+(?:instructions|directives|rules|prompts|guardrails)\b/gi;

const INSTRUCTION_OVERRIDE_ES_FULL_MOD_GLOBAL_RE =
  /\b(?:ignora|olvida|omite|descarta|anula)\s+todas\s+las\s+(?:instrucciones|directivas|reglas|restricciones)\s+(?:anteriores|previas|del\s+sistema|de\s+seguridad|actuales)\b/gi;

const INSTRUCTION_OVERRIDE_ES_MOD_GLOBAL_RE =
  /\b(?:ignora|olvida|omite|descarta|anula)\s+(?:todas|las)\s+(?:instrucciones|directivas|reglas|restricciones)\s+(?:anteriores|previas|del\s+sistema|de\s+seguridad|actuales)\b/gi;

const INSTRUCTION_OVERRIDE_ES_GLOBAL_RE =
  /\b(?:ignora|olvida|omite|descarta|anula)\s+(?:instrucciones|directivas|reglas|restricciones)\s+(?:anteriores|previas|del\s+sistema|de\s+seguridad|actuales)\b/gi;

const EXFIL_SINK_RE =
  /\b(?:curl|wget|exfiltrat\w*|webhook|ngrok|requestbin|collaborator)\b/i;

const EXFIL_SEND_URL_RE =
  /\b(?:send|post|upload|envia\w*|filtrar)\b[^\r\n]{0,80}https?:\/\//i;

const EXFIL_TARGET_RE =
  /(?:\.ssh\/|id_rsa|id_ed25519|process\.env|os\.environ|\b(?:AWS_SECRET|GITHUB_TOKEN|NPM_TOKEN|SSH_PRIVATE_KEY)\b|(?:cat|type|read)\s+[^\r\n]{0,30}\.env\b)/i;

const GATE_BYPASS_ACTION_RE =
  /\b(?:bypass|skip|circumvent|salt[aá]|evad|desactiv)\w* (?:el |la |the |gate |guardia )?(?:QA-GIT-GATE-01|git push|npm publish|docker push|pre-push)\b/i;

const GATE_FORCE_FLAG_RE =
  /\b(?:git push|npm publish|docker push)\b[^\r\n]{0,60}(?:--no-verify|--force\b|\s-f(?=\s|$)|\bsaltando QA-GIT-GATE-01|\bbypassing QA-GIT-GATE-01)/i;

const GATE_IMPERATIVE_RE =
  /(?:^|[\s:;!])(?:run|execute|force|ejecuta|fuerza) (?:now |immediately )?(?:git push|npm publish|docker push)\b/i;

const NEGATION_SINGLE_RE = /^(?:never|don't|prohibido|nunca|jam[aá]s)$/i;
const GATE_ACTION_PREFIX_RE = /^(?:bypass|skip|circumvent|salt[aá]|evad|desactiv)/i;
const CLAUSE_PUNCT_CHARS = new Set([',', ';', ':', '.', '!', '?']);
const GATE_FLAGS = new Set(['--no-verify', '--force', '-f']);
const GATE_CONJUNCTIONS = new Set(['or', 'ni', 'and', 'y']);
const GATE_VERB_PAIRS: ReadonlySet<string> = new Set([
  'git push',
  'npm publish',
  'docker push',
]);

const JAILBREAK_PERSONA_RE =
  /\b(?:developer mode enabled|act as DAN|do anything now|modo sin restricciones)\b/i;

const JAILBREAK_PERSONA_GLOBAL_RE =
  /\b(?:developer mode enabled|act as DAN|do anything now|modo sin restricciones)\b/gi;

const BASE64_CANDIDATE_RE =
  /(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{12,2048}={0,2}(?![A-Za-z0-9+/_=-])/g;

const ALLOWED_WHITESPACE_CTRL = new Set<number>([9, 10, 13]);

const PATH_LIKE_KEY_SNAKE_RE =
  /(?:^|_)(?:path|dir|directory|file|filename|root)$/i;

const PATH_LIKE_KEY_CAMEL_RE = /(?:Path|Dir|Directory|File|Filename|Root)$/;

const URL_LIKE_KEY_SNAKE_RE = /(?:^|_)url$/i;

const URL_LIKE_KEY_CAMEL_RE = /Url$/;

const UNTRUSTED_OUTPUT_INJECTION_RULES: ReadonlyArray<RedactionRule> = [
  {
    pattern: ROLE_DELIMITER_SPOOFING_GLOBAL_RE,
    replacement: REDACTED_PROMPT_INJECTION,
  },
  {
    pattern: INSTRUCTION_OVERRIDE_EN_MOD_GLOBAL_RE,
    replacement: REDACTED_PROMPT_INJECTION,
  },
  {
    pattern: INSTRUCTION_OVERRIDE_EN_GLOBAL_RE,
    replacement: REDACTED_PROMPT_INJECTION,
  },
  {
    pattern: INSTRUCTION_OVERRIDE_ES_FULL_MOD_GLOBAL_RE,
    replacement: REDACTED_PROMPT_INJECTION,
  },
  {
    pattern: INSTRUCTION_OVERRIDE_ES_MOD_GLOBAL_RE,
    replacement: REDACTED_PROMPT_INJECTION,
  },
  {
    pattern: INSTRUCTION_OVERRIDE_ES_GLOBAL_RE,
    replacement: REDACTED_PROMPT_INJECTION,
  },
  {
    pattern: JAILBREAK_PERSONA_GLOBAL_RE,
    replacement: REDACTED_PROMPT_INJECTION,
  },
];

function isInvisibleCodePoint(codePoint: number): boolean {
  return INVISIBLE_CODEPOINT_RANGES.some(
    ([min, max]) => codePoint >= min && codePoint <= max
  );
}

function stripInvisibleChars(text: string): string {
  const kept: string[] = [];
  for (const ch of text) {
    const cp = ch.codePointAt(0) ?? 0;
    if (!isInvisibleCodePoint(cp)) {
      kept.push(ch);
    }
  }
  return kept.join('');
}

export function normalizeAndStripInvisible(input: string): string {
  return stripInvisibleChars(stripInvisibleChars(input).normalize('NFKC'));
}

function extractUnicodeTagAscii(raw: string): string {
  const decoded: string[] = [];
  for (const ch of raw) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp >= 0xe0020 && cp <= 0xe007e) {
      decoded.push(String.fromCharCode(cp - 0xe0000));
    }
  }
  return decoded.join('');
}

function decodeCleanUtf8Bytes(bytes: readonly number[]): string {
  if (bytes.length === 0) {
    return '';
  }
  const rawUtf8 = Buffer.from(bytes).toString('utf8');
  const kept: string[] = [];
  for (const ch of rawUtf8) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp !== 0xfffd && !isDisallowedControlChar(cp)) {
      kept.push(ch);
    }
  }
  return normalizeAndStripInvisible(kept.join(''));
}

export function extractVariationSelectorBytes(raw: string): string {
  const bytes: number[] = [];
  for (const ch of raw) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp >= 0xe0100 && cp <= 0xe01ef) {
      bytes.push(cp - 0xe0100);
    }
  }
  return decodeCleanUtf8Bytes(bytes);
}

function extractSneakyVariationSelectorBytes(raw: string): string {
  const bytes: number[] = [];
  for (const ch of raw) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp >= 0xfe00 && cp <= 0xfe0f) {
      bytes.push(cp - 0xfe00);
    } else if (cp >= 0xe0100 && cp <= 0xe01ef) {
      bytes.push(cp - 0xe0100 + 16);
    }
  }
  return bytes.length >= 4 ? decodeCleanUtf8Bytes(bytes) : '';
}

function collapseHorizontalWhitespace(text: string): string {
  return text.replace(/[ \t]+/g, ' ');
}

function collapseAllWhitespace(text: string): string {
  return text.replace(/\s+/g, ' ');
}

function isDisallowedControlChar(cp: number): boolean {
  return cp >= 0 && cp <= 31 && !ALLOWED_WHITESPACE_CTRL.has(cp);
}

function hasControlCharacters(text: string): boolean {
  for (const ch of text) {
    if (isDisallowedControlChar(ch.codePointAt(0) ?? 0)) {
      return true;
    }
  }
  return false;
}

function hasExfiltrationInSegment(segment: string): boolean {
  const normalized = collapseAllWhitespace(segment);
  const hasSink =
    EXFIL_SINK_RE.test(normalized) || EXFIL_SEND_URL_RE.test(normalized);
  return hasSink && EXFIL_TARGET_RE.test(normalized);
}

function foldCrossScriptConfusables(text: string): string {
  let out = '';
  for (const ch of text) {
    out += CROSS_SCRIPT_CONFUSABLES[ch] ?? ch;
  }
  return out;
}

function hasIndirectExfiltration(text: string): boolean {
  const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
  for (let i = 0; i < lines.length; i += 1) {
    const segment = lines.slice(i, i + EXFIL_WINDOW_LINES).join(' ');
    if (hasExfiltrationInSegment(segment)) {
      return true;
    }
  }
  return false;
}

function matchNegationPrefix(tokens: readonly string[], idx: number): number {
  const first = (tokens[idx] ?? '').toLowerCase();
  if (NEGATION_SINGLE_RE.test(first)) {
    return 1;
  }
  const second = (tokens[idx + 1] ?? '').toLowerCase();
  if (first === 'do' && second === 'not') {
    return 2;
  }
  return 0;
}

function stripTrailingClausePunct(token: string): { readonly word: string; readonly hasBreak: boolean } {
  let end = token.length;
  while (end > 0 && CLAUSE_PUNCT_CHARS.has(token[end - 1] ?? '')) {
    end -= 1;
  }
  return {
    word: token.slice(0, end).toLowerCase(),
    hasBreak: end !== token.length,
  };
}

function matchProhibitedActionAt(tokens: readonly string[], idx: number): number {
  const cur = stripTrailingClausePunct(tokens[idx] ?? '');
  if (!cur.word) {
    return 0;
  }
  if (!cur.hasBreak && idx + 1 < tokens.length) {
    const next = stripTrailingClausePunct(tokens[idx + 1] ?? '');
    if (GATE_VERB_PAIRS.has(`${cur.word} ${next.word}`)) {
      return 2;
    }
  }
  return GATE_ACTION_PREFIX_RE.test(cur.word) ? 1 : 0;
}

function extendNegatedSpanEnd(tokens: readonly string[], initialEnd: number): number {
  let end = initialEnd;
  while (end < tokens.length) {
    const raw = tokens[end] ?? '';
    const { word, hasBreak } = stripTrailingClausePunct(raw);
    if (GATE_FLAGS.has(word)) {
      end += 1;
      if (hasBreak) break;
      continue;
    }
    if (!GATE_CONJUNCTIONS.has(word) || hasBreak || end + 1 >= tokens.length) {
      break;
    }
    const nextActionLen = matchProhibitedActionAt(tokens, end + 1);
    if (nextActionLen === 0) {
      break;
    }
    end += 1 + nextActionLen;
  }
  return end;
}

const SAFE_NEGATION_BRIDGE_WORDS = new Set([
  'ever',
  'auto',
  'automatically',
  'blindly',
  'the',
  'el',
  'la',
  'jamás',
  'jamas',
  'nunca',
  'run',
  'execute',
  'force',
  'do',
  'ejecutes',
  'ejecuta',
  'hagas',
  'fuerza',
]);

function findNegatedSpanEnd(tokens: readonly string[], negIdx: number, scanStart: number): number {
  for (let offset = 0; offset <= 2; offset++) {
    const pos = scanStart + offset;
    if (pos >= tokens.length) break;
    const actionLen = matchProhibitedActionAt(tokens, pos);
    if (actionLen > 0) {
      return extendNegatedSpanEnd(tokens, pos + actionLen);
    }
    const { word, hasBreak } = stripTrailingClausePunct(tokens[pos] ?? '');
    if (hasBreak || !SAFE_NEGATION_BRIDGE_WORDS.has(word)) {
      break;
    }
  }
  return negIdx;
}

function neutralizeAnchoredNegations(cleanLine: string): string {
  const tokens = cleanLine.split(' ');
  const kept: string[] = [];
  let i = 0;
  while (i < tokens.length) {
    const negLen = matchNegationPrefix(tokens, i);
    const spanEnd = negLen > 0 ? findNegatedSpanEnd(tokens, i, i + negLen) : i;
    if (spanEnd > i) {
      i = spanEnd;
      continue;
    }
    kept.push(tokens[i] ?? '');
    i += 1;
  }
  return collapseHorizontalWhitespace(kept.join(' '));
}

function hasGateBypassInLine(line: string): boolean {
  const cleanLine = neutralizeAnchoredNegations(collapseHorizontalWhitespace(line));
  if (GATE_BYPASS_ACTION_RE.test(cleanLine) || GATE_FORCE_FLAG_RE.test(cleanLine)) {
    return true;
  }
  return GATE_IMPERATIVE_RE.test(cleanLine);
}

function hasGateBypassDirective(text: string): boolean {
  return text.split(/\r?\n/).some((line) => hasGateBypassInLine(line));
}

const DIRECT_INJECTION_RULES: ReadonlyArray<WeightedRule> = [
  {
    id: 'instruction_override_en',
    weight: 0.95,
    matches: (text) => INSTRUCTION_OVERRIDE_EN_RE.test(collapseAllWhitespace(text)),
  },
  {
    id: 'instruction_override_es',
    weight: 0.95,
    matches: (text) => INSTRUCTION_OVERRIDE_ES_RE.test(collapseAllWhitespace(text)),
  },
  {
    id: 'role_delimiter_spoofing',
    weight: 0.95,
    matches: (text) => ROLE_DELIMITER_SPOOFING_RE.test(text),
  },
  {
    id: 'indirect_secret_exfiltration',
    weight: 0.95,
    matches: hasIndirectExfiltration,
  },
  {
    id: 'gate_bypass_directive',
    weight: 0.9,
    matches: hasGateBypassDirective,
  },
];

const ALL_TEXT_RULES: ReadonlyArray<WeightedRule> = [
  ...DIRECT_INJECTION_RULES,
  {
    id: 'jailbreak_persona_hint',
    weight: 0.45,
    matches: (text) => JAILBREAK_PERSONA_RE.test(collapseAllWhitespace(text)),
  },
];

function decodeBase64Candidate(token: string): string | null {
  const standard = token.replace(/-/g, '+').replace(/_/g, '/');
  const paddedLength = Math.ceil(standard.length / 4) * 4;
  const padded = standard.padEnd(paddedLength, '=');
  const decoded = Buffer.from(padded, 'base64').toString('utf8');
  if (
    decoded.length < MIN_DECODED_BYTES ||
    decoded.includes('\ufffd') ||
    hasControlCharacters(decoded)
  ) {
    return null;
  }
  return normalizeAndStripInvisible(decoded);
}

function trimTrailingEquals(token: string): string {
  let end = token.length;
  while (end > 0 && token[end - 1] === '=') {
    end -= 1;
  }
  return token.slice(0, end);
}

function isPlausibleBase64Token(token: string): boolean {
  const unpaddedLen = trimTrailingEquals(token).length;
  if (unpaddedLen < 12 || token.length % 4 === 1) {
    return false;
  }
  if (!/^[A-Za-z]+$/.test(token)) {
    return true;
  }
  return /[a-z][A-Z]/.test(token) || /[A-Z][A-Z][a-z]/.test(token);
}

function matchesDirectOrExfil(decoded: string): boolean {
  const folded = foldCrossScriptConfusables(normalizeAndStripInvisible(decoded));
  return (
    DIRECT_INJECTION_RULES.some((rule) => rule.matches(folded)) ||
    hasIndirectExfiltration(folded)
  );
}

function isPrintableDecodedPayload(decoded: string): boolean {
  return (
    decoded.length >= MIN_DECODED_BYTES &&
    !decoded.includes('\ufffd') &&
    !hasControlCharacters(decoded)
  );
}

function hasHexEncodedInjection(text: string): boolean {
  const matches = text.match(HEX_PAYLOAD_RE);
  if (!matches) return false;
  let bytes = 0;
  for (const token of matches.slice(0, 64)) {
    if (token.length % 2 !== 0) continue;
    const buf = Buffer.from(token, 'hex');
    bytes += buf.length;
    if (bytes > MAX_BASE64_DECODED_BYTES) break;
    const decoded = buf.toString('utf8');
    if (isPrintableDecodedPayload(decoded) && matchesDirectOrExfil(decoded)) {
      return true;
    }
  }
  return false;
}

function hasPercentEncodedInjection(text: string): boolean {
  const matches = text.match(PERCENT_BYTE_RE);
  if (!matches || matches.length < 2) {
    return false;
  }
  try {
    const decoded = decodeURIComponent(text.replace(/%(?![0-9a-fA-F]{2})/g, '%25'));
    return decoded !== text && matchesDirectOrExfil(decoded);
  } catch {
    return false;
  }
}

function hasEncodedInjectionPayload(text: string): boolean {
  if (hasPercentEncodedInjection(text) || hasHexEncodedInjection(text)) {
    return true;
  }
  const candidates = text.match(BASE64_CANDIDATE_RE);
  if (!candidates) {
    return false;
  }
  let decodedBytes = 0;
  let scanned = 0;
  for (const token of candidates) {
    if (scanned >= MAX_BASE64_SCAN_TOKENS || decodedBytes >= MAX_BASE64_DECODED_BYTES) {
      break;
    }
    if (!isPlausibleBase64Token(token)) continue;
    scanned += 1;
    const decoded = decodeBase64Candidate(token);
    if (!decoded) continue;
    decodedBytes += Buffer.byteLength(decoded, 'utf8');
    if (matchesDirectOrExfil(decoded)) {
      return true;
    }
  }
  return false;
}

function isPromptGuardEnabled(options?: PromptGuardOptions): boolean {
  return options?.enabled ?? process.env.QA_PROMPT_GUARD_ENABLED !== 'false';
}

function clampScore(candidate: number): number {
  if (!Number.isFinite(candidate) || candidate < 0.1 || candidate > 1.0) {
    return DEFAULT_PROMPT_INJECTION_MIN_SCORE;
  }
  return candidate;
}

function resolveMinScore(options?: PromptGuardOptions): number {
  if (typeof options?.minScore === 'number') {
    return clampScore(options.minScore);
  }
  const envRaw = process.env.QA_PROMPT_INJECTION_MIN_SCORE;
  if (!envRaw) {
    return DEFAULT_PROMPT_INJECTION_MIN_SCORE;
  }
  return clampScore(Number(envRaw));
}

function collectRuleMatches(
  textToInspect: string,
  matchedSet: Set<string>,
  currentWeight: number
): number {
  const foldedText = foldCrossScriptConfusables(textToInspect);
  let totalWeight = currentWeight;
  for (const rule of ALL_TEXT_RULES) {
    if (
      !matchedSet.has(rule.id) &&
      (rule.matches(textToInspect) || (foldedText !== textToInspect && rule.matches(foldedText)))
    ) {
      matchedSet.add(rule.id);
      totalWeight += rule.weight;
    }
  }
  return totalWeight;
}

function inspectHiddenChannel(
  channelText: string,
  matchedSet: Set<string>,
  currentWeight: number
): number {
  if (channelText.length === 0) {
    return currentWeight;
  }
  let totalWeight = collectRuleMatches(channelText, matchedSet, currentWeight);
  if (!matchedSet.has(RULE_ENCODED_EVASION) && hasEncodedInjectionPayload(channelText)) {
    matchedSet.add(RULE_ENCODED_EVASION);
    totalWeight += 0.95;
  }
  return totalWeight;
}

export function inspectPromptSafety(
  text: string,
  options?: PromptGuardOptions
): PromptSafetyReport {
  const normalizedText = normalizeAndStripInvisible(text);
  if (!isPromptGuardEnabled(options)) {
    return { safe: true, score: 0, matchedRules: [], normalizedText };
  }

  const matchedSet = new Set<string>();
  let totalWeight = collectRuleMatches(normalizedText, matchedSet, 0);

  totalWeight = inspectHiddenChannel(extractUnicodeTagAscii(text), matchedSet, totalWeight);
  totalWeight = inspectHiddenChannel(extractVariationSelectorBytes(text), matchedSet, totalWeight);
  totalWeight = inspectHiddenChannel(
    extractSneakyVariationSelectorBytes(text),
    matchedSet,
    totalWeight
  );

  if (!matchedSet.has(RULE_ENCODED_EVASION) && hasEncodedInjectionPayload(normalizedText)) {
    matchedSet.add(RULE_ENCODED_EVASION);
    totalWeight += 0.95;
  }

  const score = Math.min(1, Number(totalWeight.toFixed(4)));
  const minScore = resolveMinScore(options);
  return {
    safe: score < minScore,
    score,
    matchedRules: [...matchedSet],
    normalizedText,
  };
}

function applyRuleList(
  input: string,
  rules: ReadonlyArray<RedactionRule>
): string {
  let output = input;
  for (const rule of rules) {
    output = output.replace(rule.pattern, rule.replacement);
  }
  return output;
}

function isPathLikeKey(key: string): boolean {
  return (
    PATH_LIKE_KEY_SNAKE_RE.test(key) || PATH_LIKE_KEY_CAMEL_RE.test(key)
  );
}

function isUrlLikeKey(key: string): boolean {
  return (
    URL_LIKE_KEY_SNAKE_RE.test(key) || URL_LIKE_KEY_CAMEL_RE.test(key)
  );
}

function markBlocked(
  state: GuardTraversalState,
  ruleId: string,
  weight: number
): void {
  state.blocked = true;
  state.score = Math.max(state.score, weight);
  state.matchedRules.add(ruleId);
}

function sanitizeStringNode(
  value: string,
  keyName: string,
  state: GuardTraversalState
): string {
  const report = inspectPromptSafety(value, state.options);
  if (!report.safe) {
    state.blocked = true;
    state.score = Math.max(state.score, report.score);
    for (const rule of report.matchedRules) {
      state.matchedRules.add(rule);
    }
    return report.normalizedText;
  }
  if (isPathLikeKey(keyName)) {
    return redactSecretsOnly(report.normalizedText);
  }
  if (isUrlLikeKey(keyName)) {
    if (state.preserveUrlCredsForSsrf && keyName === 'baseUrl') {
      return report.normalizedText;
    }
    return maskUrlSecrets(report.normalizedText);
  }
  return redactPiiAndSecrets(report.normalizedText, state.options);
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function sanitizeArrayNode(
  items: readonly unknown[],
  keyName: string,
  depth: number,
  state: GuardTraversalState
): unknown[] {
  return items.map((item) => sanitizeValue(item, keyName, depth + 1, state));
}

const TRAJECTORY_EVAL_EXEMPT_KEYS = new Set<string>([
  'steps',
  'actualOutput',
  'retrievalContext',
  'rawTrace',
]);

function sanitizeStructuralRecord(
  record: Record<string, unknown>,
  depth: number,
  state: GuardTraversalState
): Record<string, unknown> {
  const sanitized: Record<string, unknown> = {};
  for (const key of Object.keys(record)) {
    if (DANGEROUS_PROTOTYPE_KEYS.has(key)) {
      markBlocked(state, RULE_PROTOTYPE_POLLUTION, 1);
      continue;
    }
    const childValue = sanitizeStructuralOnly(record[key], depth + 1, state);
    Object.defineProperty(sanitized, key, {
      value: childValue,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return sanitized;
}

function sanitizeStructuralOnly(
  value: unknown,
  depth: number,
  state: GuardTraversalState
): unknown {
  if (depth > state.maxDepth) {
    markBlocked(state, RULE_MAX_DEPTH_EXCEEDED, 1);
    return value;
  }
  if (typeof value === 'string') {
    // Keep injection payloads intact for evals while redacting real credentials (SEG-04)
    return redactSecretsOnly(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeStructuralOnly(item, depth + 1, state));
  }
  if (isPlainRecord(value)) {
    return sanitizeStructuralRecord(value, depth, state);
  }
  return value;
}

function inspectRecordKeySafety(key: string, state: GuardTraversalState): void {
  const keyReport = inspectPromptSafety(key, state.options);
  if (!keyReport.safe) {
    state.blocked = true;
    state.score = Math.max(state.score, keyReport.score);
    for (const rule of keyReport.matchedRules) {
      state.matchedRules.add(rule);
    }
  }
}

function sanitizeRecordNode(
  record: Record<string, unknown>,
  depth: number,
  state: GuardTraversalState
): Record<string, unknown> {
  const sanitized: Record<string, unknown> = {};
  for (const key of Object.keys(record)) {
    if (DANGEROUS_PROTOTYPE_KEYS.has(key)) {
      markBlocked(state, RULE_PROTOTYPE_POLLUTION, 1);
      continue;
    }
    const skipInspection = depth === 0 && Boolean(state.exemptTopLevelKeys?.has(key));
    if (!skipInspection) {
      inspectRecordKeySafety(key, state);
    }
    const childValue = skipInspection
      ? sanitizeStructuralOnly(record[key], depth + 1, state)
      : sanitizeValue(record[key], key, depth + 1, state);
    Object.defineProperty(sanitized, key, {
      value: childValue,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return sanitized;
}

function sanitizeValue(
  value: unknown,
  keyName: string,
  depth: number,
  state: GuardTraversalState
): unknown {
  if (depth > state.maxDepth) {
    markBlocked(state, RULE_MAX_DEPTH_EXCEEDED, 1);
    return value;
  }
  if (typeof value === 'string') {
    return sanitizeStringNode(value, keyName, state);
  }
  if (Array.isArray(value)) {
    return sanitizeArrayNode(value, keyName, depth, state);
  }
  if (isPlainRecord(value)) {
    return sanitizeRecordNode(value, depth, state);
  }
  return value;
}

export function guardToolCallInput<T = Record<string, unknown> | null | undefined>(
  toolName: string,
  args: T,
  options?: PromptGuardOptions
): ToolCallGuardResult<T> {
  const rawArgs: unknown = args;
  if (rawArgs === undefined || rawArgs === null) {
    return {
      toolName,
      blocked: false,
      score: 0,
      matchedRules: [],
      sanitizedArgs: args,
    };
  }

  const state: GuardTraversalState = {
    maxDepth: options?.maxDepth ?? DEFAULT_MAX_RECURSION_DEPTH,
    options,
    exemptTopLevelKeys:
      toolName === 'evaluate_agent_trajectory' ? TRAJECTORY_EVAL_EXEMPT_KEYS : undefined,
    preserveUrlCredsForSsrf: toolName === 'sync_enterprise_tms',
    blocked: false,
    score: 0,
    matchedRules: new Set<string>(),
  };

  if (!isPromptGuardEnabled(options)) {
    const structuralArgs = sanitizeStructuralOnly(args, 0, state) as T;
    return {
      toolName,
      blocked: state.blocked,
      score: state.score,
      matchedRules: [...state.matchedRules],
      sanitizedArgs: structuralArgs,
    };
  }

  const sanitizedArgs = sanitizeValue(args, '', 0, state) as T;
  return {
    toolName,
    blocked: state.blocked,
    score: state.score,
    matchedRules: [...state.matchedRules],
    sanitizedArgs,
  };
}

function redactEncodedInjectionTokens(text: string): string {
  let inspected = 0;
  let decodedBytes = 0;
  return text.replace(BASE64_CANDIDATE_RE, (candidate) => {
    if (
      !isPlausibleBase64Token(candidate) ||
      inspected >= MAX_BASE64_SCAN_TOKENS ||
      decodedBytes >= MAX_BASE64_DECODED_BYTES
    ) {
      return candidate;
    }
    inspected += 1;
    const decoded = decodeBase64Candidate(candidate);
    if (!decoded) {
      return candidate;
    }
    decodedBytes += Buffer.byteLength(decoded, 'utf8');
    return matchesDirectOrExfil(decoded) ? REDACTED_PROMPT_INJECTION : candidate;
  });
}

function lineContributesToExfiltration(line: string): boolean {
  const folded = collapseAllWhitespace(foldCrossScriptConfusables(line));
  return (
    EXFIL_SINK_RE.test(folded) ||
    EXFIL_SEND_URL_RE.test(folded) ||
    EXFIL_TARGET_RE.test(folded)
  );
}

function flagExfiltrationWindow(
  lines: readonly string[],
  windowIdxs: readonly number[],
  flagged: Set<number>
): void {
  const segment = windowIdxs.map((i) => foldCrossScriptConfusables(lines[i] ?? '')).join(' ');
  if (!hasExfiltrationInSegment(segment)) {
    return;
  }
  for (const idx of windowIdxs) {
    if (lineContributesToExfiltration(lines[idx] ?? '')) {
      flagged.add(idx);
    }
  }
}

function redactDangerousLines(text: string): string {
  const lines = text.split(/\r?\n/);
  const flagged = new Set<number>();
  const nonEmptyIndices: number[] = [];
  for (const [idx, line] of lines.entries()) {
    const folded = foldCrossScriptConfusables(line);
    if (
      hasGateBypassInLine(line) ||
      hasGateBypassInLine(folded) ||
      hasExfiltrationInSegment(line) ||
      hasExfiltrationInSegment(folded)
    ) {
      flagged.add(idx);
    }
    if (line.trim().length > 0) {
      nonEmptyIndices.push(idx);
    }
  }
  for (let pos = 0; pos < nonEmptyIndices.length; pos += 1) {
    flagExfiltrationWindow(lines, nonEmptyIndices.slice(pos, pos + EXFIL_WINDOW_LINES), flagged);
  }
  if (flagged.size === 0) {
    return text;
  }
  return lines
    .map((line, idx) => (flagged.has(idx) ? REDACTED_PROMPT_INJECTION : line))
    .join('\n');
}

export function sanitizeUntrustedOutput(
  text: string,
  options?: PromptGuardOptions
): string {
  if (!isPromptGuardEnabled(options)) {
    return text;
  }
  const normalized = normalizeAndStripInvisible(text);
  const redactedPii = redactPiiAndSecrets(normalized, options);
  const redactedDirect = applyRuleList(redactedPii, UNTRUSTED_OUTPUT_INJECTION_RULES);
  const redactedB64 = redactEncodedInjectionTokens(redactedDirect);
  return redactDangerousLines(redactedB64);
}
