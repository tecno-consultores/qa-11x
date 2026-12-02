// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as path from 'node:path';
import type {
  AuditVibeCounts,
  VibeFinding,
  VibeRuleId,
  VibeVerdict,
} from './auditVibePrototype.js';

export const MINIMAL_FIX_BY_RULE: Readonly<Record<VibeRuleId, string>> = {
  'VIBE-SEC-001':
    'Mover secretos a variables de servidor/Vault AES-256-GCM, rotar claves expuestas y asegurar .env en .gitignore.',
  'VIBE-RLS-002':
    'Habilitar ENABLE + FORCE ROW LEVEL SECURITY con tenant_id y rol NOBYPASSRLS (sin USING (true)).',
  'VIBE-TYPE-003':
    'Activar strict: true, reemplazar any/@ts-ignore por esquemas Zod/Pydantic estrictos y exigir Idempotency-Key.',
  'VIBE-ARCH-004':
    'Dividir módulos monolíticos (>500L) en capas cohesivas con complejidad ciclomática CC <= 5.',
  'VIBE-QA-005':
    'Añadir pruebas en Docker no-root fijado (@sha256:) >=95% cobertura y reemplazar esperas fijas (sleep/waitForTimeout) por aserciones por condición.',
};

export const SKIP_IMPACT_BY_RULE: Readonly<Record<VibeRuleId, string>> = {
  'VIBE-SEC-001':
    'Exposición directa de credenciales privilegiadas en cliente/repositorio y compromiso de datos de producción.',
  'VIBE-RLS-002':
    'Fuga de datos entre tenants (cross-tenant IDOR) o escalada de privilegios en PostgreSQL.',
  'VIBE-TYPE-003':
    'Payloads sin validar, mass assignment y duplicación de mutaciones en reintentos de red.',
  'VIBE-ARCH-004':
    'Deuda estructural inmanejable y acoplamiento elevado que dispara regresiones al modificar el dominio.',
  'VIBE-QA-005':
    'Regresiones silenciosas, cobertura falsa, contenedores privilegiados como root o builds no reproducibles y E2E intermitentes (flaky).',
};

export interface ScanCoverageStats {
  ignoredDirCount: number;
  skippedNonScannableCount: number;
  symlinkSkippedCount: number;
  sqlFileCount: number;
}

/** Builds an auditable list of checks/files skipped during static prototype scanning. */
export function buildNotCheckedItems(stats: ScanCoverageStats, dryRun: boolean): string[] {
  const items: string[] = [];
  if (dryRun) {
    items.push(
      'Runtime DB/RLS policy execution and live test suite execution (dryRun=true static audit only)'
    );
  }
  if (stats.sqlFileCount === 0) {
    items.push('PostgreSQL RLS DDL verification (no .sql migration files found in targetDir)');
  }
  if (stats.skippedNonScannableCount > 0) {
    items.push(
      `${stats.skippedNonScannableCount} non-code/binary file(s) with unsupported extensions skipped`
    );
  }
  if (stats.ignoredDirCount > 0) {
    items.push(
      `${stats.ignoredDirCount} ignored directory subtree(s) (e.g. node_modules, dist, .git) excluded from scan`
    );
  }
  if (stats.symlinkSkippedCount > 0) {
    items.push(`${stats.symlinkSkippedCount} symbolic link(s) skipped by SEC-PATH-01 containment`);
  }
  return items;
}

export interface RescuePlanMarkdownInput {
  readonly targetReal: string;
  readonly score: number;
  readonly verdict: VibeVerdict;
  readonly rlsTemplateRelPath: string;
  readonly findings: readonly VibeFinding[];
  readonly notChecked: readonly string[];
}

/** Formats RESCUE_PLAN.md with 4-field evidence per finding and a `Not checked:` footer. */
export function buildRescuePlanMarkdown(input: RescuePlanMarkdownInput): string {
  const { targetReal, score, verdict, rlsTemplateRelPath, findings, notChecked } = input;
  const lines = [
    '# Plan de Rescate Vibe-to-Enterprise (QA-11X)',
    '',
    `- **Objetivo:** \`${path.basename(targetReal)}\``,
    `- **Puntaje:** \`${score}/100\` (\`${verdict}\`)`,
    `- **Plantilla RLS:** \`${rlsTemplateRelPath}\``,
    '',
    '## Hallazgos Priorizados',
  ];
  if (findings.length === 0) {
    lines.push('- Sin hallazgos críticos ni altos.');
  } else {
    for (const item of findings) {
      const minimalFix = item.minimalFix ?? MINIMAL_FIX_BY_RULE[item.ruleId];
      const skipImpact = item.skipImpact ?? SKIP_IMPACT_BY_RULE[item.ruleId];
      lines.push(
        `- [${item.severity}] \`${item.ruleId}\` (${item.stage}) \`${item.file}:${item.line}\` — ${item.message}`,
        `  - **Ubicación:** \`${item.file}:${item.line}\``,
        `  - **Problema concreto:** ${item.message}`,
        `  - **Fix mínimo:** ${minimalFix}`,
        `  - **Si se omite:** ${skipImpact}`
      );
    }
  }
  lines.push('', '## Not checked:');
  if (notChecked.length === 0) {
    lines.push('- Ninguna exclusión de alcance registrada.');
  } else {
    for (const entry of notChecked) {
      lines.push(`- ${entry}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

export interface FormatVibeSummaryInput {
  readonly verdict: VibeVerdict;
  readonly score: number;
  readonly dryRun: boolean;
  readonly rlsTemplateRelPath: string;
  readonly counts: AuditVibeCounts;
  readonly findings: readonly VibeFinding[];
  readonly writtenFiles: readonly string[];
  readonly skippedExistingFiles: readonly string[];
  readonly notChecked: readonly string[];
}

/** Formats concise Pass-Quiet (1 line) or Fail-Verbose summary for `audit_vibe_prototype`. */
export function formatVibeSummary(input: FormatVibeSummaryInput): string {
  const {
    verdict,
    score,
    dryRun,
    rlsTemplateRelPath,
    counts,
    findings,
    writtenFiles,
    skippedExistingFiles,
    notChecked,
  } = input;
  if (verdict === 'ENTERPRISE_READY') {
    return `✅ [VIBE-RESCUE] ENTERPRISE_READY (score=${score}/100, critical=0, high=0, dryRun=${dryRun})`;
  }
  const lines = [
    `❌ [VIBE-RESCUE] RESCUE_REQUIRED (score=${score}/100, critical=${counts.critical}, high=${counts.high}, medium=${counts.medium}, dryRun=${dryRun})`,
    `   Plantilla RLS: ${rlsTemplateRelPath}`,
  ];
  for (const item of findings) {
    lines.push(
      `   - [${item.severity}] ${item.ruleId} (${item.stage}) ${item.file}:${item.line} -> ${item.message}`
    );
  }
  if (writtenFiles.length > 0) {
    lines.push(`   Artefactos emitidos: ${writtenFiles.join(', ')}`);
  }
  if (skippedExistingFiles.length > 0) {
    lines.push(`   Preservados sin sobrescribir: ${skippedExistingFiles.join(', ')}`);
  }
  if (notChecked.length > 0) {
    lines.push(`   Not checked: ${notChecked.join(' | ')}`);
  }
  return lines.join('\n');
}
