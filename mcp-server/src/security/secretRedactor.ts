// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { stripVTControlCharacters } from 'node:util';

export const REDACTED_EMAIL = '[REDACTED_EMAIL]';
export const REDACTED_CARD = '[REDACTED_CARD]';
export const REDACTED_SSN = '[REDACTED_SSN]';
export const REDACTED_PHONE = '[REDACTED_PHONE]';
export const REDACTED_IBAN = '[REDACTED_IBAN]';
export const REDACTED_TAX_ID = '[REDACTED_TAX_ID]';
export const REDACTED_COOKIE = '[REDACTED_COOKIE]';
export const REDACTED_SECRET = '[REDACTED_SECRET]';
export const REDACTED_PROMPT_INJECTION = '[REDACTED_PROMPT_INJECTION]';
export const REDACT_MASK = '[REDACTED]';

export interface SecretRedactionRule {
  readonly pattern: RegExp;
  readonly replacement: string;
}

const PEM_PRIVATE_KEY_BLOCK_RE =
  /-----BEGIN[\x20A-Z0-9]{0,24}PRIVATE\x20KEY-----[\s\S]{0,8192}?-----END[\x20A-Z0-9]{0,24}PRIVATE\x20KEY-----/g;
const PEM_PRIVATE_KEY_HEADER_RE = /-----BEGIN[\x20A-Z0-9]{0,24}PRIVATE\x20KEY-----/g;
const BEARER_BASIC_SECRET_RE = /\b(Bearer|Basic)\s+[^\s"']+/gi;
const BEARER_TOKEN_RE = /\bBearer\s+[a-z0-9._~+/=-]{12,512}(?![a-z0-9._~+/=-])/gi;
const JWT_TOKEN_RE =
  /\beyJ[A-Za-z0-9_-]{8,512}\.eyJ[A-Za-z0-9_-]{8,1024}\.[A-Za-z0-9_-]{8,512}(?![A-Za-z0-9_-])/g;
const AWS_ACCESS_KEY_RE = /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g;
const PROVIDER_TOKEN_RE =
  /\b(?:(?:ghp|gho|ghu|ghs|ghr|npm)_[A-Za-z0-9]{20,255}|github_pat_\w{20,255}|glpat-[A-Za-z0-9_-]{20,255})\b/g;
const DIAGNOSTIC_PROVIDER_TOKEN_RE =
  /\b(?:ghp|gho|ghu|ghs|ghr|github_pat|npm)_[A-Za-z0-9_-]{12,}\b/g;
const DIAGNOSTIC_GITLAB_SLACK_RE = /\b(?:glpat|xox[baprs])-[A-Za-z0-9_-]{12,}\b/g;
const SLACK_TOKEN_RE = /\bxox[baprs]-[A-Za-z0-9_-]{12,255}\b/g;
const SK_API_KEY_RE = /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,255}\b/g;
const DIAGNOSTIC_SK_API_KEY_RE = /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}\b/g;
const GOOGLE_API_KEY_RE = /\bAIza[0-9A-Za-z_-]{20,}\b/g;
const GROQ_API_KEY_RE = /\bgsk_[A-Za-z0-9]{20,255}\b/g;
const HUGGINGFACE_TOKEN_RE = /\bhf_[A-Za-z0-9]{20,255}\b/g;
const URL_CRED_SECRET_RE = /(:\/\/[^/\s:@]+:)(?!\[REDACTED\])[^/\s@]+(@)/g;
const QUERY_SECRET_RE =
  /\b(token|access_token|api_key|apikey|secret|password|passwd)=[^\s"'&]+/gi;
const FLAG_SPACE_SECRET_RE = /(--(?:token|api-key|apikey|secret|password|passwd))\s+[^\s"']+/gi;
const FLAG_EQ_SECRET_RE = /(--(?:token|api-key|apikey|secret|password|passwd))=[^\s"'&]+/gi;
const ENV_SECRET_RE =
  /(^|[ \t;|&"'])([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|AUTH_KEY))=([^\s"']+)/gi;
const DIAGNOSTIC_JWT_RE = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b/g;
const DIAGNOSTIC_AWS_GOOGLE_RE = /\b(?:AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16})\b/g;
const EMAIL_RE =
  /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}(?![A-Za-z0-9_-])/g;
const SSN_RE =
  /(?<![A-Za-z0-9_/-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![A-Za-z0-9_/-])/g;
const CARD_CANDIDATE_RE = /(?<![A-Za-z0-9_/-])\d[\d -]{11,21}\d(?![A-Za-z0-9_/-])/g;
const E164_PHONE_RE = /(?<![A-Za-z0-9+/=_-])\+[1-9]\d{7,14}(?![A-Za-z0-9_-])/g;
const IBAN_COMPACT_RE = /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g;
const IBAN_PREFIX_RE = /\b[A-Z]{2}\d{2}\b/g;
const SPACE_ALNUM_WORD_RE = /^ ([A-Za-z0-9]+)/;
const IBAN_GROUP_RE = /^[A-Z0-9]{1,4}$/;
const SPANISH_TAX_ID_RE = /\b(?:\d{8}[A-HJ-NP-TV-Z]|[XYZ]\d{7}[A-HJ-NP-TV-Z])\b/g;
const SESSION_COOKIE_RE =
  /\b((?:sessionid|jsessionid|connect\.sid|phpsessid|__host-session|__secure-session)=)(?!\[REDACTED_COOKIE\])[^\s;"',]{8,256}/gi;
const SYNTHETIC_MARKER_RE = /\b(?:FAKE_TEST_ONLY_|SYNTHETIC_FIXTURE_|DUMMY_TOKEN_)/i;
const SPANISH_TAX_LETTERS = 'TRWAGMYFPDXBNJZSQVHLCKE';
const WHITESPACE_COLLAPSE_RE = /[\r\n\t]+/g;

export const SECRET_ONLY_RULES: readonly SecretRedactionRule[] = [
  { pattern: PEM_PRIVATE_KEY_BLOCK_RE, replacement: REDACTED_SECRET },
  { pattern: PEM_PRIVATE_KEY_HEADER_RE, replacement: REDACTED_SECRET },
  { pattern: BEARER_TOKEN_RE, replacement: `Bearer ${REDACTED_SECRET}` },
  { pattern: URL_CRED_SECRET_RE, replacement: `$1${REDACTED_SECRET}$2` },
  { pattern: JWT_TOKEN_RE, replacement: REDACTED_SECRET },
  { pattern: AWS_ACCESS_KEY_RE, replacement: REDACTED_SECRET },
  { pattern: GOOGLE_API_KEY_RE, replacement: REDACTED_SECRET },
  { pattern: GROQ_API_KEY_RE, replacement: REDACTED_SECRET },
  { pattern: HUGGINGFACE_TOKEN_RE, replacement: REDACTED_SECRET },
  { pattern: PROVIDER_TOKEN_RE, replacement: REDACTED_SECRET },
  { pattern: SLACK_TOKEN_RE, replacement: REDACTED_SECRET },
  { pattern: SK_API_KEY_RE, replacement: REDACTED_SECRET },
];

export const PII_RULES: readonly SecretRedactionRule[] = [
  { pattern: EMAIL_RE, replacement: REDACTED_EMAIL },
  { pattern: SSN_RE, replacement: REDACTED_SSN },
];

const DIAGNOSTIC_PREFIX_TOKEN_PATTERNS: readonly RegExp[] = [
  DIAGNOSTIC_PROVIDER_TOKEN_RE,
  DIAGNOSTIC_GITLAB_SLACK_RE,
  DIAGNOSTIC_AWS_GOOGLE_RE,
  GROQ_API_KEY_RE,
  HUGGINGFACE_TOKEN_RE,
  DIAGNOSTIC_SK_API_KEY_RE,
  DIAGNOSTIC_JWT_RE,
];

function applyRules(input: string, rules: readonly SecretRedactionRule[]): string {
  let output = input;
  for (const rule of rules) {
    output = output.replace(rule.pattern, rule.replacement);
  }
  return output;
}

function luhnStep(digit: number, doubleDigit: boolean): number {
  if (!doubleDigit) {
    return digit;
  }
  const doubled = digit * 2;
  return doubled > 9 ? doubled - 9 : doubled;
}

function isCandidateCardDigits(digits: string): boolean {
  return /^\d{13,19}$/.test(digits) && !/^(\d)\1+$/.test(digits);
}

export function isValidLuhn(digits: string): boolean {
  if (!isCandidateCardDigits(digits)) {
    return false;
  }
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    const digit = Number(digits[i]);
    sum += luhnStep(digit, shouldDouble);
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function replaceCardIfValidLuhn(candidate: string): string {
  if (
    /[\s-]{2}/.test(candidate) ||
    (candidate.includes(' ') && candidate.includes('-'))
  ) {
    return candidate;
  }
  const digits = candidate.replace(/\D/g, '');
  return isValidLuhn(digits) ? REDACTED_CARD : candidate;
}

/** Validates ISO 13616 IBAN check digits (mod 97 === 1) to prevent false positives. */
export function isValidIbanMod97(rawCandidate: string): boolean {
  const compact = rawCandidate.replace(/\s+/g, '').toUpperCase();
  if (compact.length < 15 || compact.length > 34 || !/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(compact)) {
    return false;
  }
  const rearranged = `${compact.slice(4)}${compact.slice(0, 4)}`;
  let remainder = 0;
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    const expanded = code >= 65 && code <= 90 ? String(code - 55) : ch;
    for (const digit of expanded) {
      remainder = (remainder * 10 + Number(digit)) % 97;
    }
  }
  return remainder === 1;
}

/** Validates Spanish NIF/NIE official mod-23 control letter. */
export function isValidSpanishTaxId(rawCandidate: string): boolean {
  const upper = rawCandidate.toUpperCase();
  const prefixMap: Record<string, string> = { X: '0', Y: '1', Z: '2' };
  const first = upper[0] ?? '';
  const digits = first in prefixMap ? `${prefixMap[first]}${upper.slice(1, 8)}` : upper.slice(0, 8);
  if (!/^\d{8}$/.test(digits)) {
    return false;
  }
  const expected = SPANISH_TAX_LETTERS[Number(digits) % 23];
  return upper[8] === expected;
}

function replaceIbanIfValid(candidate: string): string {
  return isValidIbanMod97(candidate) ? REDACTED_IBAN : candidate;
}

function readNextAlnumGroup(text: string, pos: number): { group: string; end: number } | null {
  const match = SPACE_ALNUM_WORD_RE.exec(text.slice(pos, pos + 16));
  const group = match?.[1];
  if (!group || !IBAN_GROUP_RE.test(group)) return null;
  return { group, end: pos + 1 + group.length };
}

function findSpacedIbanEnd(text: string, start: number): number {
  let cursor = start + 4;
  let candidate = text.slice(start, cursor);
  for (let groups = 0; groups < 8; groups += 1) {
    const next = readNextAlnumGroup(text, cursor);
    if (!next) return -1;
    candidate += next.group;
    cursor = next.end;
    if (isValidIbanMod97(candidate)) return cursor;
    if (next.group.length < 4) return -1;
  }
  return -1;
}

function replaceSpacedIbans(text: string): string {
  const ranges: Array<{ start: number; end: number }> = [];
  let minStart = 0;
  for (const m of text.matchAll(IBAN_PREFIX_RE)) {
    const start = m.index ?? -1;
    if (start < minStart) continue;
    const end = findSpacedIbanEnd(text, start);
    if (end > start) {
      ranges.push({ start, end });
      minStart = end;
    }
  }
  if (ranges.length === 0) return text;
  let out = '';
  let prev = 0;
  for (const r of ranges) {
    out += `${text.slice(prev, r.start)}${REDACTED_IBAN}`;
    prev = r.end;
  }
  return out + text.slice(prev);
}

function hasMatchingToken(
  text: string,
  pattern: RegExp,
  predicate: (token: string) => boolean
): boolean {
  for (const match of text.matchAll(pattern)) {
    if (predicate(match[0])) return true;
  }
  return false;
}

const REAL_PII_DETECTORS: ReadonlyArray<readonly [string, (text: string) => boolean]> = [
  [
    'CARD',
    (t) => hasMatchingToken(t, CARD_CANDIDATE_RE, (m) => replaceCardIfValidLuhn(m) === REDACTED_CARD),
  ],
  ['EMAIL', (t) => hasMatchingToken(t, EMAIL_RE, (m) => !isSyntheticAllowlistedPii(m))],
  [
    'IBAN',
    (t) => hasMatchingToken(t, IBAN_COMPACT_RE, isValidIbanMod97) || replaceSpacedIbans(t) !== t,
  ],
  ['SESSION_COOKIE', (t) => hasMatchingToken(t, SESSION_COOKIE_RE, () => true)],
  ['SSN', (t) => hasMatchingToken(t, SSN_RE, () => true)],
  ['TAX_ID', (t) => hasMatchingToken(t, SPANISH_TAX_ID_RE, isValidSpanishTaxId)],
];

function replaceTaxIdIfValid(candidate: string): string {
  return isValidSpanishTaxId(candidate) ? REDACTED_TAX_ID : candidate;
}

function isSyntheticEmailHost(value: string): boolean {
  const atIdx = value.lastIndexOf('@');
  if (atIdx < 0) return false;
  const host = value.slice(atIdx + 1).trim().toLowerCase();
  return (
    host === 'example.com' ||
    host === 'example.org' ||
    host === 'example.net' ||
    host === 'localhost' ||
    host === 'example' ||
    host === 'test' ||
    host === 'invalid' ||
    host.endsWith('.example') ||
    host.endsWith('.test') ||
    host.endsWith('.invalid') ||
    host.endsWith('.localhost')
  );
}

/** Returns true when a PII-like value matches RFC 2606/5737 synthetic fixture allowlists. */
export function isSyntheticAllowlistedPii(value: string): boolean {
  return isSyntheticEmailHost(value) || SYNTHETIC_MARKER_RE.test(value);
}

/** Detects non-synthetic real PII (IBAN, Spanish NIF/NIE, SSN, Luhn card, session cookie, non-example email). */
export function detectRealPiiKinds(text: string): string[] {
  return REAL_PII_DETECTORS.filter(([, check]) => check(text)).map(([kind]) => kind);
}

/**
 * Redacts credentials/tokens (PEM, Bearer, JWT, AWS, Google AIza, Groq gsk_, HuggingFace hf_,
 * GitHub/npm/GitLab/Slack/sk-*, and URI user:pass@) without altering emails/phones/local paths.
 */
export function redactSecretsOnly(text: string): string {
  return applyRules(text, SECRET_ONLY_RULES);
}

/**
 * Masks credential userinfo and secret query parameters inside URL strings while preserving host/path.
 */
export function maskUrlSecrets(urlText: string): string {
  return redactSecretsOnly(urlText).replace(QUERY_SECRET_RE, `$1=${REDACTED_SECRET}`);
}

/**
 * Redacts both secrets and PII (email, SSN, Luhn card, optional strict E.164 phone).
 */
export function redactPiiAndSecrets(
  text: string,
  options?: { readonly strictPii?: boolean }
): string {
  let output = applyRules(text, SECRET_ONLY_RULES);
  output = applyRules(output, PII_RULES);
  output = output.replace(CARD_CANDIDATE_RE, replaceCardIfValidLuhn);
  output = replaceSpacedIbans(output);
  output = output.replace(IBAN_COMPACT_RE, replaceIbanIfValid);
  output = output.replace(SPANISH_TAX_ID_RE, replaceTaxIdIfValid);
  output = output.replace(SESSION_COOKIE_RE, `$1${REDACTED_COOKIE}`);
  const strictPii = options?.strictPii ?? process.env.QA_PROMPT_GUARD_STRICT_PII === 'true';
  if (strictPii) {
    output = output.replace(E164_PHONE_RE, REDACTED_PHONE);
  }
  return output;
}

export function sanitizeSingleLineText(raw: string): string {
  return stripVTControlCharacters(raw).replace(WHITESPACE_COLLAPSE_RE, ' ').trim();
}

export function sanitizeDiagnosticText(rawText: string): string {
  let masked = stripVTControlCharacters(rawText)
    .replace(BEARER_BASIC_SECRET_RE, `$1 ${REDACT_MASK}`)
    .replace(URL_CRED_SECRET_RE, `$1${REDACT_MASK}$2`)
    .replace(QUERY_SECRET_RE, `$1=${REDACT_MASK}`)
    .replace(FLAG_SPACE_SECRET_RE, `$1 ${REDACT_MASK}`)
    .replace(FLAG_EQ_SECRET_RE, `$1=${REDACT_MASK}`)
    .replace(ENV_SECRET_RE, `$1$2=${REDACT_MASK}`);
  for (const tokenRe of DIAGNOSTIC_PREFIX_TOKEN_PATTERNS) {
    masked = masked.replace(tokenRe, REDACT_MASK);
  }
  return redactPiiAndSecrets(masked);
}

export function sanitizeCommandSecrets(rawCommand: string): string {
  return sanitizeSingleLineText(sanitizeDiagnosticText(rawCommand));
}

/**
 * Emits bounded redacted diagnostics to stderr only when QA11X_DEBUG=1.
 */
export function reportDebugCatchError(scope: string, err: unknown): void {
  if (process.env.QA11X_DEBUG !== '1') {
    return;
  }
  let raw = 'unexpected error';
  if (err instanceof Error) {
    raw = err.message;
  } else if (typeof err === 'string') {
    raw = err;
  }
  const safeDetail = sanitizeCommandSecrets(raw).slice(0, 180);
  process.stderr.write(`[QA11X_DEBUG] ${sanitizeSingleLineText(scope)}: ${safeDetail}\n`);
}
