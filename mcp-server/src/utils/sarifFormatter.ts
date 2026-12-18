// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { createHash } from 'node:crypto';
import { redactPiiAndSecrets } from '../security/promptGuard.js';
import { MCP_SERVER_VERSION } from '../services/github-fetcher.js';

export type SarifSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type SarifInputSeverity = SarifSeverity | 'INFO';
export type SarifLevel = 'error' | 'warning' | 'note';

export interface SarifFindingInput {
  readonly ruleId: string;
  readonly severity: SarifInputSeverity;
  readonly message: string;
  readonly file: string;
  readonly line?: number;
  readonly remediation?: string;
}

export interface BuildSarifOptions {
  readonly toolName?: string;
  readonly toolVersion?: string;
  readonly informationUri?: string;
}

const SARIF_SCHEMA_URI = 'https://json.schemastore.org/sarif-2.1.0.json';
const SARIF_VERSION = '2.1.0';
const DEFAULT_TOOL_NAME = '@sinfallas/mcp-qa-11x';
const DEFAULT_INFO_URI = 'https://github.com/tecno-consultores/qa-11x';

const FILE_URI_PREFIX = 'file://';

const SEVERITY_TO_LEVEL: Readonly<Record<SarifSeverity, SarifLevel>> = {
  CRITICAL: 'error',
  HIGH: 'error',
  MEDIUM: 'warning',
  LOW: 'note',
};

const SEVERITY_TO_SECURITY_SCORE: Readonly<Record<SarifSeverity, string>> = {
  CRITICAL: '9.8',
  HIGH: '7.5',
  MEDIUM: '5.0',
  LOW: '2.0',
};

const SEVERITY_RANK: Readonly<Record<SarifSeverity, number>> = {
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

export function normalizeSarifSeverity(severity: SarifInputSeverity): SarifSeverity {
  if (severity === 'CRITICAL' || severity === 'HIGH' || severity === 'MEDIUM') {
    return severity;
  }
  return 'LOW';
}

export function severityToSarifLevel(severity: SarifInputSeverity): SarifLevel {
  return SEVERITY_TO_LEVEL[normalizeSarifSeverity(severity)];
}

export function normalizeArtifactUri(rawFile: string): string {
  let cleaned = rawFile.replace(/\\/g, '/').trim();
  if (cleaned.startsWith(FILE_URI_PREFIX)) {
    cleaned = cleaned.slice(FILE_URI_PREFIX.length);
  }
  const segments: string[] = [];
  for (const segment of cleaned.split('/')) {
    if (segment === '' || segment === '.') {
      continue;
    }
    if (segment === '..') {
      segments.pop();
      continue;
    }
    segments.push(encodeURIComponent(segment));
  }
  return segments.length === 0 ? '.' : segments.join('/');
}

interface MutableSarifRule {
  readonly rule: Record<string, unknown>;
  hasExplicitRemediation: boolean;
  highestSeverity: SarifSeverity;
}

function buildSarifRules(
  findings: readonly SarifFindingInput[]
): Record<string, unknown>[] {
  const seen = new Map<string, MutableSarifRule>();
  for (const item of findings) {
    const severity = normalizeSarifSeverity(item.severity);
    const level = SEVERITY_TO_LEVEL[severity];
    const existing = seen.get(item.ruleId);
    if (existing) {
      if (!existing.hasExplicitRemediation && item.remediation) {
        existing.rule.help = { text: redactPiiAndSecrets(item.remediation) };
        existing.hasExplicitRemediation = true;
      }
      if (SEVERITY_RANK[severity] > SEVERITY_RANK[existing.highestSeverity]) {
        existing.rule.defaultConfiguration = { level };
        existing.rule.properties = {
          severity,
          'security-severity': SEVERITY_TO_SECURITY_SCORE[severity],
        };
        existing.highestSeverity = severity;
      }
      continue;
    }
    const helpText = item.remediation
      ? redactPiiAndSecrets(item.remediation)
      : redactPiiAndSecrets(item.message);
    seen.set(item.ruleId, {
      hasExplicitRemediation: Boolean(item.remediation),
      highestSeverity: severity,
      rule: {
        id: item.ruleId,
        shortDescription: { text: item.ruleId },
        help: { text: helpText },
        defaultConfiguration: { level },
        properties: {
          severity,
          'security-severity': SEVERITY_TO_SECURITY_SCORE[severity],
        },
      },
    });
  }
  return Array.from(seen.values(), (entry) => entry.rule);
}

export function computeSarifPrimaryLocationLineHash(
  ruleId: string,
  normalizedUri: string,
  startLine: number
): string {
  return createHash('sha256')
    .update(`${ruleId}|${normalizedUri}|${startLine}`, 'utf8')
    .digest('hex');
}

function buildSarifResultEntry(item: SarifFindingInput): Record<string, unknown> {
  const severity = normalizeSarifSeverity(item.severity);
  const safeLine =
    typeof item.line === 'number' && Number.isFinite(item.line) && item.line >= 1
      ? Math.trunc(item.line)
      : 1;
  const normalizedUri = normalizeArtifactUri(item.file);
  return {
    ruleId: item.ruleId,
    level: SEVERITY_TO_LEVEL[severity],
    message: { text: redactPiiAndSecrets(item.message) },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: normalizedUri },
          region: { startLine: safeLine },
        },
      },
    ],
    partialFingerprints: {
      primaryLocationLineHash: computeSarifPrimaryLocationLineHash(
        item.ruleId,
        normalizedUri,
        safeLine
      ),
    },
    properties: {
      severity,
      'security-severity': SEVERITY_TO_SECURITY_SCORE[severity],
      ...(item.remediation ? { remediation: redactPiiAndSecrets(item.remediation) } : {}),
    },
  };
}

export function buildSarifLog(
  findings: readonly SarifFindingInput[],
  options: BuildSarifOptions = {}
): Record<string, unknown> {
  const toolName = options.toolName ?? DEFAULT_TOOL_NAME;
  const toolVersion = options.toolVersion ?? MCP_SERVER_VERSION;
  const informationUri = options.informationUri ?? DEFAULT_INFO_URI;

  return {
    $schema: SARIF_SCHEMA_URI,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: toolName,
            version: toolVersion,
            informationUri,
            rules: buildSarifRules(findings),
          },
        },
        results: findings.map(buildSarifResultEntry),
      },
    ],
  };
}
