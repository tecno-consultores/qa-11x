// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import type { SecurityFinding } from '../../types.js';
import { isAuditorSelfDefinition, isTestFilePath, readTextFileSafe } from './shared.js';

export const QA_UI_I18N_01_RULE = 'QA-UI-I18N-01';
export const QA_UI_I18N_01_REF =
  'ISO/IEC 25010:2023 Interaction Capability / W3C CSS Logical Properties (RTL-Safe i18n)';

const QA_UI_I18N_01_REMEDIATION =
  'Reemplazar propiedades CSS físicas (margin-left/right, padding-left/right, text-align: left/right) por propiedades lógicas (margin-inline-start/end, padding-inline-start/end, text-align: start/end) para soportar RTL.';

const I18N_DEP_RE =
  /["'](?:vue-i18n|i18next|react-i18next|react-intl|next-intl|@nuxtjs\/i18n|@angular\/localize|svelte-i18n)["']/i;
const STYLE_EXTS = new Set(['.css', '.scss', '.sass', '.less', '.vue', '.tsx', '.jsx', '.svelte', '.astro']);
const PHYSICAL_CSS_PROP_RE =
  /\b(?:margin-(?:left|right)|padding-(?:left|right)|border-(?:left|right)(?:-width|-color|-style)?)\s*:/i;
const PHYSICAL_TEXT_ALIGN_RE = /\btext-align\s*:\s*(?:left|right)\b/i;

const PACKAGE_JSON = 'package.json';

/** Returns true ONLY when the project explicitly declares i18n dependencies or i18n.rtl in .qa-11x.json. */
export function projectHasI18nOrRtlEnabled(projectPath: string): boolean {
  const qaCfg = readTextFileSafe(path.join(projectPath, '.qa-11x.json'));
  if (qaCfg && /"rtl"\s*:\s*true/i.test(qaCfg)) {
    return true;
  }
  const pkgCandidates = [
    path.join(projectPath, PACKAGE_JSON),
    path.join(projectPath, 'frontend', PACKAGE_JSON),
    path.join(projectPath, 'web', PACKAGE_JSON),
  ];
  for (const candidate of pkgCandidates) {
    if (!fs.existsSync(candidate)) continue;
    const raw = readTextFileSafe(candidate);
    if (raw && I18N_DEP_RE.test(raw)) {
      return true;
    }
  }
  return false;
}

/** Static rule #48: flags physical directional CSS in projects where i18n/RTL is enabled (0 FP elsewhere). */
export function checkFrontendI18nLogicalCss(
  relPath: string,
  lines: readonly string[],
  i18nEnabled: boolean
): SecurityFinding[] {
  if (!i18nEnabled) return [];
  const norm = relPath.replace(/\\/g, '/');
  const ext = path.extname(norm).toLowerCase();
  if (!STYLE_EXTS.has(ext) || isTestFilePath(norm) || isAuditorSelfDefinition(norm)) {
    return [];
  }
  const findings: SecurityFinding[] = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? '';
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')) {
      continue;
    }
    if (PHYSICAL_CSS_PROP_RE.test(line) || PHYSICAL_TEXT_ALIGN_RE.test(line)) {
      findings.push({
        rule_id: QA_UI_I18N_01_RULE,
        severity: 'MEDIUM',
        confidence: 'HIGH',
        stig_owasp_ref: QA_UI_I18N_01_REF,
        file: relPath,
        line: i + 1,
        message:
          'Propiedad CSS direccional física detectada en proyecto con i18n/RTL habilitado; rompe el espejado RTL.',
        remediation: QA_UI_I18N_01_REMEDIATION,
      });
    }
  }
  return findings;
}
