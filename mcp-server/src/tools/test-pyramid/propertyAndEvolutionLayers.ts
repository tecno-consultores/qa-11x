// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { TIER_ENTERPRISE } from '../../services/qa11xConfig.js';
import type { PyramidLayerAudit, StackName, StandardTier } from '../../types.js';
import {
  CODE_STACKS,
  MAKEFILE_NAME,
  MAKE_QA_UNIT,
  PACKAGE_JSON,
  PYPROJECT_TOML,
  STACK_IAC,
  STATUS_COVERED,
  STATUS_MISSING,
  STATUS_NOT_APPLICABLE,
  STATUS_PARTIAL,
  isDocLikeFile,
  isNestedExamplePath,
  readFileContentSafe,
  readMergedConfigFiles,
} from './shared.js';

export const LAYER_14_ID = 'L14_PROPERTY_STATEFUL_METAMORPHIC' as const;
export const LAYER_14_NAME =
  'Property-Based, Stateful MBT, Metamorphic & Bounded Fuzzing (L14)' as const;
const REF_20_PBT = '.agents/skills/qa-11x-architect/references/20-property-stateful-fuzz-determinism.md';

const PBT_CONFIG_MARKERS: readonly RegExp[] = [
  /\bhypothesis\b/i,
  /\bfast-check\b/i,
  /\bproptest\b/i,
  /\bquickcheck\b/i,
  /\bjqwik\b/i,
  /\bfscheck\b/i,
  /\brapid\b/i,
  /\bgo\s+test\b[^\n]*-fuzz\b/i,
];

const PBT_TEST_CODE_MARKERS: readonly RegExp[] = [
  /@given\s*\(/,
  /\bRuleBasedStateMachine\b/,
  /\bfc\.(?:assert|property|asyncProperty|modelRun)\s*\(/,
  /\bproptest!\s*\{/,
  /@Property\b/,
  /\bfunc\s+Fuzz[A-Z]\w*\s*\(/,
  /\bmetamorphic\b/i,
];

const STATEFUL_OR_SEED_MARKERS: readonly RegExp[] = [
  /\bRuleBasedStateMachine\b/,
  /\bfc\.modelRun\b/,
  /\bproptest-state-machine\b/,
  /@seed\s*\(/,
  /\bseed\s*:\s*\d+/,
  /-fuzztime=/i,
  /\bmetamorphic\b/i,
];

const TEST_DIR_RE = /(?:^|\/)(?:tests?|__tests__|spec)\//i;
const TEST_FILE_SUFFIX_RE = /\.(?:unit|spec|test|prop|pbt|fuzz)\.[a-z0-9]+$|_test\.(?:go|rs|dart)$/i;

function isTestCandidateFile(relPath: string): boolean {
  if (isDocLikeFile(relPath) || isNestedExamplePath(relPath)) return false;
  return TEST_DIR_RE.test(relPath) || TEST_FILE_SUFFIX_RE.test(relPath);
}

interface PbtSignalSummary {
  readonly hasConfigDep: boolean;
  readonly hasPropertyTests: boolean;
  readonly hasStatefulOrSeed: boolean;
}

function scanPbtTestSignals(projectPath: string, files: readonly string[]): PbtSignalSummary {
  const cfgText = readMergedConfigFiles(projectPath, files, [
    PYPROJECT_TOML,
    PACKAGE_JSON,
    MAKEFILE_NAME,
    'Cargo.toml',
    'go.mod',
    'pom.xml',
    'build.gradle',
    'build.gradle.kts',
  ]);
  const hasConfigDep = PBT_CONFIG_MARKERS.some((re) => re.test(cfgText));
  let hasPropertyTests = false;
  let hasStatefulOrSeed = false;

  const candidates = files.filter(isTestCandidateFile).slice(0, 80);
  for (const rel of candidates) {
    const content = readFileContentSafe(projectPath, rel);
    if (!content) continue;
    if (!hasPropertyTests && PBT_TEST_CODE_MARKERS.some((re) => re.test(content))) {
      hasPropertyTests = true;
    }
    if (!hasStatefulOrSeed && STATEFUL_OR_SEED_MARKERS.some((re) => re.test(content))) {
      hasStatefulOrSeed = true;
    }
    if (hasPropertyTests && hasStatefulOrSeed) break;
  }
  return { hasConfigDep, hasPropertyTests, hasStatefulOrSeed };
}

function collectPbtEvidence(signals: PbtSignalSummary): string[] {
  const evidence: string[] = [];
  if (signals.hasConfigDep) {
    evidence.push('Dependencia/target PBT o fuzzing acotado detectado (Hypothesis/fast-check/proptest/jqwik/go fuzz)');
  }
  if (signals.hasPropertyTests) {
    evidence.push('Pruebas Property-Based, Stateful MBT o Metamorphic detectadas en suite de tests');
  }
  if (signals.hasStatefulOrSeed) {
    evidence.push('Semilla determinista, máquina de estados o fuzztime acotado configurado');
  }
  return evidence;
}

function resolveLayer14Status(
  signals: PbtSignalSummary
): { readonly status: PyramidLayerAudit['status']; readonly missingReqs: string[] } {
  if (signals.hasPropertyTests && (signals.hasConfigDep || signals.hasStatefulOrSeed)) {
    return { status: STATUS_COVERED, missingReqs: [] };
  }
  if (signals.hasConfigDep || signals.hasPropertyTests || signals.hasStatefulOrSeed) {
    const missingReqs: string[] = [];
    if (!signals.hasPropertyTests) {
      missingReqs.push(
        'Faltan pruebas ejecutables Property-Based (@given / fc.property / proptest! / Fuzz*) o Stateful MBT.'
      );
    }
    if (!signals.hasStatefulOrSeed) {
      missingReqs.push(
        'Registrar semilla determinista (@seed / seed / -fuzztime=10s) o invariantes metamórficos.'
      );
    }
    return { status: STATUS_PARTIAL, missingReqs };
  }
  return {
    status: STATUS_MISSING,
    missingReqs: [
      'Sin pruebas Property-Based (Hypothesis/fast-check/proptest/jqwik/FsCheck), Stateful MBT ni fuzzing acotado (L14 enterprise).',
    ],
  };
}

/** Evaluates Layer 14: Property-Based, Stateful MBT, Metamorphic & Bounded Fuzzing (enterprise-only). */
export function evaluateLayer14PropertyStatefulFuzz(
  projectPath: string,
  files: string[],
  stacks: StackName[],
  effectiveTier: StandardTier = TIER_ENTERPRISE
): PyramidLayerAudit {
  const applicable =
    effectiveTier === TIER_ENTERPRISE
      ? CODE_STACKS.filter((s) => s !== STACK_IAC && stacks.includes(s))
      : [];
  if (applicable.length === 0) {
    return {
      layer_number: 14,
      layer_id: LAYER_14_ID,
      layer_name: LAYER_14_NAME,
      status: STATUS_NOT_APPLICABLE,
      applicable_stacks: [],
      detected_evidence: [],
      missing_requirements: [],
      recommended_blueprint_files: [],
      make_target: MAKE_QA_UNIT,
    };
  }
  const signals = scanPbtTestSignals(projectPath, files);
  const { status, missingReqs } = resolveLayer14Status(signals);
  return {
    layer_number: 14,
    layer_id: LAYER_14_ID,
    layer_name: LAYER_14_NAME,
    status,
    applicable_stacks: applicable,
    detected_evidence: collectPbtEvidence(signals),
    missing_requirements: missingReqs,
    recommended_blueprint_files: [REF_20_PBT],
    make_target: MAKE_QA_UNIT,
  };
}
