// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import type { SecurityFinding, SuppressionTriggerStatus } from '../../types.js';

export const QA_IGNORE_EXPIRED_RULE = 'QA-IGNORE-EXPIRED';
export const QA_IGNORE_NO_TRIGGER_RULE = 'QA-IGNORE-NO-TRIGGER';
export const SUPPRESSION_DEBT_REF = 'QA-11X Suppression Debt Governance';

const EXPIRY_DATE_RE = /\b(?:expires|until)[ \t]*=[ \t]*(\d{4}-\d{2}-\d{2})\b/i;
const EXPLICIT_TRIGGER_RE = /\btrigger[ \t]*=[ \t]*([^;,\r\n]{5,120})/i;
const EXPLICIT_TICKET_RE = /\b(?:ticket|ref)[ \t]*=[ \t]*([a-z0-9#/_-]{2,32})/i;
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
}

/** Validates a strict `YYYY-MM-DD` real calendar date (rejects e.g. `2026-02-31`). */
export function isValidIsoCalendarDate(raw: string): boolean {
  const parts = raw.split('-');
  if (parts.length !== 3) {
    return false;
  }
  const year = Number(parts[0]);
  const month = Number(parts[1]);
  const day = Number(parts[2]);
  if (!Number.isInteger(year) || !Number.isInteger(month) || !Number.isInteger(day)) {
    return false;
  }
  if (month < 1 || month > 12 || day < 1 || day > 31) {
    return false;
  }
  const utc = new Date(Date.UTC(year, month - 1, day));
  return (
    utc.getUTCFullYear() === year &&
    utc.getUTCMonth() === month - 1 &&
    utc.getUTCDate() === day
  );
}

function extractValidExpiryDate(reason: string): string | undefined {
  const match = EXPIRY_DATE_RE.exec(reason);
  const candidate = match?.[1];
  if (!candidate || !isValidIsoCalendarDate(candidate)) {
    return undefined;
  }
  return candidate;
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
  if (explicitTrigger && explicitTrigger.length >= 5) {
    return `trigger=${explicitTrigger}`;
  }
  const explicitTicket = EXPLICIT_TICKET_RE.exec(reason)?.[1];
  if (explicitTicket) {
    return explicitTicket;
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
  const expiresAt = extractValidExpiryDate(reason);
  const triggerRef = extractTriggerRef(reason);
  const todayIsoUtc = referenceDate.toISOString().slice(0, 10);

  if (expiresAt !== undefined && expiresAt < todayIsoUtc) {
    return {
      triggerStatus: 'EXPIRED',
      ...(triggerRef ? { triggerRef } : {}),
      expiresAt,
    };
  }
  if (expiresAt !== undefined || triggerRef !== undefined) {
    return {
      triggerStatus: 'VALID',
      ...(triggerRef ? { triggerRef } : {}),
      ...(expiresAt ? { expiresAt } : {}),
    };
  }
  return { triggerStatus: 'NO_TRIGGER' };
}

/** Builds a MEDIUM finding when an inline `qa-11x-ignore` suppression has expired. */
export function buildExpiredSuppressionFinding(
  item: SecurityFinding,
  expiresAt: string
): SecurityFinding {
  return {
    rule_id: QA_IGNORE_EXPIRED_RULE,
    severity: 'MEDIUM',
    confidence: 'HIGH',
    stig_owasp_ref: SUPPRESSION_DEBT_REF,
    file: item.file,
    line: item.line,
    message: `La supresión qa-11x-ignore para ${item.rule_id} expiró el ${expiresAt} y el hallazgo ha sido reactivado.`,
    remediation:
      'Corregir la vulnerabilidad/anti-patrón subyacente o renovar la excepción con nuevo ticket/ADR y fecha expires=YYYY-MM-DD vigente.',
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
