// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { MAX_BASELINE_TTL_DAYS, MAX_BASELINE_TTL_MS } from '../../security/sarifBaseline.js';
import type { SecurityFinding, SuppressionTriggerStatus } from '../../types.js';

export const QA_IGNORE_EXPIRED_RULE = 'QA-IGNORE-EXPIRED';
export const QA_IGNORE_NO_TRIGGER_RULE = 'QA-IGNORE-NO-TRIGGER';
export const QA_IGNORE_FORBIDDEN_RULE = 'QA-IGNORE-FORBIDDEN';
export const SUPPRESSION_DEBT_REF = 'QA-11X Suppression Debt Governance';

const STRICT_ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const EXPIRY_DATE_RE = /\b(?:expires|until)[ \t]*=[ \t]*(\d{4}-\d{2}-\d{2})\b/i;
const EXPLICIT_TRIGGER_RE = /\btrigger[ \t]*=[ \t]*([^;,\r\n]{8,120})/i;
const EXPLICIT_TICKET_RE = /\b(?:ticket|ref)[ \t]*=[ \t]*([A-Z]{2,10}-\d{1,8}|#\d{1,8})\b/i;
const ADR_REF_RE = /\b(ADR-\d{1,8})\b/i;
const ISSUE_HASH_RE = /(?:^|[\s(])(#\d{1,8})\b/;
const GENERIC_TICKET_RE = /\b([A-Z]{2,10})-(\d{1,8})\b/g;

const IGNORED_TICKET_PREFIXES = new Set([
  'SEC',
  'QA',
  'UI',
  'VIBE',
  'CWE',
  'CVE',
  'UTF',
  'ISO',
  'SHA',
  'RFC',
  'HTTP',
  'APSC',
  'OWASP',
  'STIG',
  'TLS',
  'AES',
  'RSA',
  'SQL',
  'PG',
  'MCP',
  'API',
  'URL',
  'CLI',
  'E2E',
]);

export interface ParsedSuppressionMetadata {
  readonly triggerStatus: SuppressionTriggerStatus;
  readonly triggerRef?: string;
  readonly expiresAt?: string;
  readonly expiryInvalid?: boolean;
}

/** Validates a strict `YYYY-MM-DD` real calendar date (rejects e.g. `2026-02-31`). */
export function isValidIsoCalendarDate(raw: string): boolean {
  if (!STRICT_ISO_DATE_RE.test(raw)) {
    return false;
  }
  const [yStr, mStr, dStr] = raw.split('-');
  const year = Number(yStr);
  const month = Number(mStr);
  const day = Number(dStr);
  const utc = new Date(Date.UTC(year, month - 1, day));
  return (
    utc.getUTCFullYear() === year &&
    utc.getUTCMonth() === month - 1 &&
    utc.getUTCDate() === day
  );
}

interface ParsedExpiryCandidate {
  readonly raw: string;
  readonly valid: boolean;
}

function extractExpiryCandidate(reason: string): ParsedExpiryCandidate | undefined {
  const match = EXPIRY_DATE_RE.exec(reason);
  const candidate = match?.[1];
  if (!candidate) {
    return undefined;
  }
  return { raw: candidate, valid: isValidIsoCalendarDate(candidate) };
}

function extractGenericTicketRef(reason: string): string | undefined {
  for (const match of reason.matchAll(GENERIC_TICKET_RE)) {
    const prefix = match[1];
    const num = match[2];
    if (prefix && num && !IGNORED_TICKET_PREFIXES.has(prefix)) {
      return `${prefix}-${num}`;
    }
  }
  return undefined;
}

function extractTriggerRef(reason: string): string | undefined {
  const explicitTrigger = EXPLICIT_TRIGGER_RE.exec(reason)?.[1]?.trim();
  if (explicitTrigger && explicitTrigger.length >= 8) {
    return `trigger=${explicitTrigger}`;
  }
  const explicitTicket = EXPLICIT_TICKET_RE.exec(reason)?.[1];
  if (explicitTicket) {
    return explicitTicket.toUpperCase();
  }
  const adrRef = ADR_REF_RE.exec(reason)?.[1];
  if (adrRef) {
    return adrRef.toUpperCase();
  }
  const hashRef = ISSUE_HASH_RE.exec(reason)?.[1];
  if (hashRef) {
    return hashRef;
  }
  return extractGenericTicketRef(reason);
}

/** Parses ticket/ADR/trigger/expiry metadata from a `qa-11x-ignore` justification. */
export function parseSuppressionMetadata(
  reason: string,
  referenceDate: Date = new Date()
): ParsedSuppressionMetadata {
  const expiry = extractExpiryCandidate(reason);
  const triggerRef = extractTriggerRef(reason);
  const todayIsoUtc = referenceDate.toISOString().slice(0, 10);
  const maxAllowedIsoUtc = new Date(referenceDate.getTime() + MAX_BASELINE_TTL_MS)
    .toISOString()
    .slice(0, 10);

  if (expiry !== undefined) {
    if (!expiry.valid || expiry.raw < todayIsoUtc || expiry.raw > maxAllowedIsoUtc) {
      const isInvalid = !expiry.valid || expiry.raw > maxAllowedIsoUtc;
      return {
        triggerStatus: 'EXPIRED',
        ...(triggerRef ? { triggerRef } : {}),
        expiresAt: expiry.raw,
        ...(isInvalid ? { expiryInvalid: true } : {}),
      };
    }
    return {
      triggerStatus: 'VALID',
      ...(triggerRef ? { triggerRef } : {}),
      expiresAt: expiry.raw,
    };
  }
  if (triggerRef !== undefined) {
    return { triggerStatus: 'NO_TRIGGER', triggerRef };
  }
  return { triggerStatus: 'NO_TRIGGER' };
}

/** Builds a HIGH finding when an inline `qa-11x-ignore` targets a non-suppressible rule or severity. */
export function buildForbiddenSuppressionFinding(item: SecurityFinding): SecurityFinding {
  return {
    rule_id: QA_IGNORE_FORBIDDEN_RULE,
    severity: 'HIGH',
    confidence: 'HIGH',
    stig_owasp_ref: SUPPRESSION_DEBT_REF,
    file: item.file,
    line: item.line,
    message: `La regla ${item.rule_id} (${item.severity}) no admite supresión inline qa-11x-ignore y permanece activa.`,
    remediation:
      'Corregir la vulnerabilidad raíz (SEC-03/04/06/10, OPS-SEC-001 y CRITICAL están prohibidos en supresiones inline y baselines).',
  };
}

/** Builds a MEDIUM finding when an inline `qa-11x-ignore` suppression has expired or exceeded 90d TTL. */
export function buildExpiredSuppressionFinding(
  item: SecurityFinding,
  expiresAt: string,
  expiryInvalid = false
): SecurityFinding {
  const detail = expiryInvalid
    ? `tiene una fecha inválida o superior al TTL máximo de ${MAX_BASELINE_TTL_DAYS} días (${expiresAt})`
    : `expiró el ${expiresAt}`;
  return {
    rule_id: QA_IGNORE_EXPIRED_RULE,
    severity: 'MEDIUM',
    confidence: 'HIGH',
    stig_owasp_ref: SUPPRESSION_DEBT_REF,
    file: item.file,
    line: item.line,
    message: `La supresión qa-11x-ignore para ${item.rule_id} ${detail} y el hallazgo ha sido reactivado.`,
    remediation:
      `Corregir la vulnerabilidad/anti-patrón subyacente o renovar la excepción con fecha expires=YYYY-MM-DD válida (<= ${MAX_BASELINE_TTL_DAYS} días).`,
  };
}

/** Builds a LOW finding when strict mode flags an untriggered `qa-11x-ignore`. */
export function buildNoTriggerSuppressionFinding(item: SecurityFinding): SecurityFinding {
  return {
    rule_id: QA_IGNORE_NO_TRIGGER_RULE,
    severity: 'LOW',
    confidence: 'HIGH',
    stig_owasp_ref: SUPPRESSION_DEBT_REF,
    file: item.file,
    line: item.line,
    message: `Supresión qa-11x-ignore para ${item.rule_id} carece de ticket, ADR, trigger=... o fecha expires=YYYY-MM-DD.`,
    remediation:
      'Añadir referencia trazable (ej. JIRA-123, ADR-004, #42, trigger=<condición>, o expires=YYYY-MM-DD) al comentario qa-11x-ignore.',
  };
}
