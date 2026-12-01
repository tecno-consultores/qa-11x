// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { certify11xGate } from '../tools/certify-gate.js';
import type { GitHubFetcher } from '../services/github-fetcher.js';
import {
  DECISION_NO_GO,
  evaluateReleaseReadiness,
  type ReleaseGateEvaluationResult,
} from '../tools/evaluateReleaseGate.js';
import type { CertifyGateResult } from '../types.js';
import { pickAt } from '../utils/diagnosticFormatter.js';
import {
  type CliCommandOutput,
  type FlagValueMatch,
  type ResolvedCliLang,
  createMissingFlagErrorFormatter,
  extractValidatedLangFlag,
  formatCliJson,
  formatUnknownOptionError,
  hasHelpFlag,
  matchFlagValue,
  resolveCliProjectPath,
} from './cliArgHelpers.js';
import { renderSubcommandHelpText, resolveCliHelpLang } from './commandCatalog.js';
import {
  computeCertifyHealthScore,
  formatScorecardOutput,
  readPrVerdictShortSha,
  shouldUseAnsiColor,
} from './scorecardFormatter.js';

const PREFIX_ERROR = '❌ [certify]';
const STRICT_SKIPPED_PREFIX = 'STRICT_SKIPPED_CHECK:';
const FLAG_PROJECT_PATH = '--project-path';
const FLAG_PROJECT_PATH_SHORT = '-p';
const FLAG_STRICT = '--strict';
const FLAG_REQUIRE_LINT = '--require-lint-evidence';
const FLAG_NO_REQUIRE_LINT = '--no-require-lint-evidence';
const FLAG_REQUIRE_UNIT = '--require-unit-evidence';
const FLAG_NO_REQUIRE_UNIT = '--no-require-unit-evidence';
const FLAG_REQUIRE_RED_GREEN = '--require-red-green-evidence';
const FLAG_NO_REQUIRE_RED_GREEN = '--no-require-red-green-evidence';
const FLAG_ALLOW_EXAMPLES = '--allow-unmerged-examples';
const FLAG_RELEASE_GATE = '--release-gate';
const FLAG_JUNIT_XML = '--junit-xml';
const FLAG_OFFLINE = '--offline';
const FLAG_JSON = '--json';
const FLAG_SHARE = '--share';
const FLAG_BADGE = '--badge';

export const CERTIFY_HELP_TEXT = renderSubcommandHelpText('certify', 'en');

export interface CertifyCliDeps {
  readonly cwd?: string;
  readonly homeDir?: string;
  readonly fetcher?: GitHubFetcher;
  readonly fetchFn?: typeof fetch;
  readonly isStdoutTty?: boolean;
  readonly noColor?: boolean;
}

interface ParsedCertifyArgs {
  rawDir: string | undefined;
  strict: boolean;
  requireLintEvidence: boolean;
  requireUnitEvidence: boolean;
  requireRedGreenEvidence: boolean | undefined;
  allowUnmergedExamples: boolean;
  releaseGate: boolean;
  junitXmlPath: string | undefined;
  offline: boolean;
  json: boolean;
  share: boolean;
  badge: boolean;
  lang: ResolvedCliLang;
}

const CERTIFY_KNOWN_FLAGS: readonly string[] = [
  FLAG_PROJECT_PATH,
  FLAG_PROJECT_PATH_SHORT,
  '--dir',
  FLAG_STRICT,
  FLAG_REQUIRE_LINT,
  FLAG_NO_REQUIRE_LINT,
  FLAG_REQUIRE_UNIT,
  FLAG_NO_REQUIRE_UNIT,
  FLAG_REQUIRE_RED_GREEN,
  FLAG_NO_REQUIRE_RED_GREEN,
  FLAG_ALLOW_EXAMPLES,
  FLAG_RELEASE_GATE,
  FLAG_JUNIT_XML,
  FLAG_OFFLINE,
  FLAG_JSON,
  FLAG_SHARE,
  FLAG_BADGE,
  '--lang',
  '-l',
  '--help',
  '-h',
];

const CERTIFY_BOOL_FLAGS: Readonly<Record<string, (state: ParsedCertifyArgs) => void>> = {
  [FLAG_STRICT]: (state) => {
    state.strict = true;
  },
  [FLAG_REQUIRE_LINT]: (state) => {
    state.requireLintEvidence = true;
  },
  [FLAG_NO_REQUIRE_LINT]: (state) => {
    state.requireLintEvidence = false;
  },
  [FLAG_REQUIRE_UNIT]: (state) => {
    state.requireUnitEvidence = true;
  },
  [FLAG_NO_REQUIRE_UNIT]: (state) => {
    state.requireUnitEvidence = false;
  },
  [FLAG_REQUIRE_RED_GREEN]: (state) => {
    state.requireRedGreenEvidence = true;
  },
  [FLAG_NO_REQUIRE_RED_GREEN]: (state) => {
    state.requireRedGreenEvidence = false;
  },
  [FLAG_ALLOW_EXAMPLES]: (state) => {
    state.allowUnmergedExamples = true;
  },
  [FLAG_RELEASE_GATE]: (state) => {
    state.releaseGate = true;
  },
  [FLAG_OFFLINE]: (state) => {
    state.offline = true;
  },
  [FLAG_JSON]: (state) => {
    state.json = true;
  },
  [FLAG_SHARE]: (state) => {
    state.share = true;
  },
  [FLAG_BADGE]: (state) => {
    state.badge = true;
  },
};

const CERTIFY_VALUE_FLAGS = new Set([
  FLAG_PROJECT_PATH,
  FLAG_PROJECT_PATH_SHORT,
  '--dir',
  FLAG_JUNIT_XML,
]);

function assignCertifyValue(valueMatch: FlagValueMatch, state: ParsedCertifyArgs): number {
  if (valueMatch.flag === FLAG_JUNIT_XML) {
    state.junitXmlPath = valueMatch.value;
  } else {
    state.rawDir = valueMatch.value;
  }
  return valueMatch.consumed;
}

function assignCertifyPositional(arg: string, state: ParsedCertifyArgs): number {
  if (arg.startsWith('-')) {
    throw new Error(formatUnknownOptionError('certify', arg, CERTIFY_KNOWN_FLAGS, state.lang));
  }
  if (state.rawDir !== undefined) {
    throw new Error(
      state.lang === 'en'
        ? `Unexpected positional argument: '${arg}'.`
        : `Argumento posicional inesperado: '${arg}'.`
    );
  }
  state.rawDir = arg;
  return 0;
}

function applyCertifyArg(
  args: readonly string[],
  index: number,
  state: ParsedCertifyArgs
): number {
  const arg = pickAt(args, index);
  const boolAction = Object.hasOwn(CERTIFY_BOOL_FLAGS, arg) ? CERTIFY_BOOL_FLAGS[arg] : undefined;
  if (boolAction) {
    boolAction(state);
    return 0;
  }
  const valueMatch = matchFlagValue(
    args,
    index,
    CERTIFY_VALUE_FLAGS,
    createMissingFlagErrorFormatter(state.lang)
  );
  if (valueMatch) {
    return assignCertifyValue(valueMatch, state);
  }
  return assignCertifyPositional(arg, state);
}

function parseCertifyArgs(args: readonly string[]): ParsedCertifyArgs {
  const { cleanArgs, resolvedLang } = extractValidatedLangFlag(args, { defaultLang: 'es' });
  const state: ParsedCertifyArgs = {
    rawDir: undefined,
    strict: false,
    requireLintEvidence: true,
    requireUnitEvidence: true,
    requireRedGreenEvidence: undefined,
    allowUnmergedExamples: false,
    releaseGate: false,
    junitXmlPath: undefined,
    offline: false,
    json: false,
    share: false,
    badge: false,
    lang: resolvedLang,
  };
  for (let i = 0; i < cleanArgs.length; i++) {
    i += applyCertifyArg(cleanArgs, i, state);
  }
  if ((state.share || state.badge) && state.json) {
    throw new Error(
      resolvedLang === 'en'
        ? 'Cannot combine --share or --badge with --json.'
        : 'No se puede combinar --share o --badge con --json.'
    );
  }
  return state;
}

function computeCertifyExitCode(
  certifyResult: CertifyGateResult,
  strict: boolean,
  releaseGateResult: ReleaseGateEvaluationResult | undefined
): number {
  const hardBlockers = certifyResult.blockers.filter((b) => !b.startsWith(STRICT_SKIPPED_PREFIX));
  if (hardBlockers.length > 0) {
    return 1;
  }
  const skippedOnlyBlockers = certifyResult.blockers.filter((b) =>
    b.startsWith(STRICT_SKIPPED_PREFIX)
  );
  if (strict && skippedOnlyBlockers.length > 0) {
    return 20;
  }
  if (releaseGateResult?.decision === DECISION_NO_GO) {
    return 30;
  }
  return 0;
}

function summarizeCheckCounts(
  checkStatuses: CertifyGateResult['check_statuses']
): string {
  let passed = 0;
  let failed = 0;
  let skipped = 0;
  for (const status of Object.values(checkStatuses ?? {})) {
    if (status === 'PASSED') passed += 1;
    else if (status === 'FAILED') failed += 1;
    else if (status === 'SKIPPED') skipped += 1;
  }
  return ` | passed=${passed} failed=${failed} skipped=${skipped}`;
}

function appendBlockerLinesWithRemediation(
  lines: string[],
  certifyResult: CertifyGateResult,
  lang: ResolvedCliLang
): void {
  const remediationLabel = lang === 'en' ? 'remediation' : 'remediación';
  for (const blocker of certifyResult.blockers) {
    lines.push(`  - blocker: ${blocker}`);
    if (!blocker.startsWith(STRICT_SKIPPED_PREFIX)) {
      continue;
    }
    const key = blocker.slice(STRICT_SKIPPED_PREFIX.length).trim();
    const remediation = certifyResult.skipped_remediations?.[key];
    if (remediation) {
      lines.push(`    ↳ ${remediationLabel}: ${remediation}`);
    }
  }
}

function appendCertifyUpdateLine(
  lines: string[],
  certifyResult: CertifyGateResult,
  lang: ResolvedCliLang
): void {
  const notice = certifyResult.update_available?.agent_notice;
  if (!notice) {
    return;
  }
  const label = lang === 'en' ? 'Update' : 'Actualización';
  lines.push(`  ${label}: ${notice}`);
}

function formatCertifyText(
  exitCode: number,
  certifyResult: CertifyGateResult,
  releaseGateResult: ReleaseGateEvaluationResult | undefined,
  lang: ResolvedCliLang
): string {
  const bannerLine = certifyResult.qa_11x_banner ? [certifyResult.qa_11x_banner] : [];
  const countsNote = summarizeCheckCounts(certifyResult.check_statuses);
  if (exitCode === 0) {
    const gateNote = releaseGateResult ? ` | release=${releaseGateResult.decision}` : '';
    const lines = [
      ...bannerLine,
      `✔ [Pass-Quiet] stage=certify_11x_gate | project=${certifyResult.project_path}${countsNote}${gateNote} | exitCode=0`,
    ];
    appendCertifyUpdateLine(lines, certifyResult, lang);
    return lines.join('\n');
  }

  const lines = [
    ...bannerLine,
    `❌ [Fail-Verbose] stage=certify_11x_gate | project=${certifyResult.project_path}${countsNote} | exitCode=${exitCode}`,
  ];
  appendBlockerLinesWithRemediation(lines, certifyResult, lang);
  if (releaseGateResult?.decision === DECISION_NO_GO) {
    lines.push(`  - release_gate: ${releaseGateResult.summary}`);
  }
  appendCertifyUpdateLine(lines, certifyResult, lang);
  return lines.join('\n');
}

function buildCertifyMetricLines(
  certifyResult: CertifyGateResult,
  releaseGateResult: ReleaseGateEvaluationResult | undefined
): string[] {
  const countsNote = summarizeCheckCounts(certifyResult.check_statuses).replace(/^\s*\|\s*/, '');
  const lines = [
    `Checks: ${countsNote} | blockers=${certifyResult.blockers.length}`,
  ];
  if (releaseGateResult) {
    lines.push(`Release Gate: ${releaseGateResult.decision}`);
  }
  return lines;
}

function renderCertifyCliOutput(input: {
  readonly parsed: ParsedCertifyArgs;
  readonly deps: CertifyCliDeps;
  readonly exitCode: number;
  readonly certifyResult: CertifyGateResult;
  readonly releaseGateResult: ReleaseGateEvaluationResult | undefined;
}): string {
  const { parsed, deps, exitCode, certifyResult, releaseGateResult } = input;
  if (parsed.json) {
    return formatCliJson({
      exit_code: exitCode,
      certify: certifyResult,
      ...(releaseGateResult ? { release_gate: releaseGateResult } : {}),
    });
  }
  if (parsed.share || parsed.badge) {
    return formatScorecardOutput({
      command: 'certify',
      tier: certifyResult.effective_tier ?? 'standard',
      score: computeCertifyHealthScore({
        checkStatuses: certifyResult.check_statuses,
        exitCode,
        strict: parsed.strict,
      }),
      passed: exitCode === 0,
      exitCode,
      metricsLines: buildCertifyMetricLines(certifyResult, releaseGateResult),
      verdictSha: readPrVerdictShortSha(certifyResult.project_path),
      lang: parsed.lang,
      useColor: shouldUseAnsiColor(deps),
      mode: parsed.share ? 'share' : 'badge',
    });
  }
  return formatCertifyText(exitCode, certifyResult, releaseGateResult, parsed.lang);
}

export async function runCertifyCli(
  args: readonly string[],
  deps: CertifyCliDeps = {}
): Promise<CliCommandOutput> {
  if (hasHelpFlag(args)) {
    return {
      exitCode: 0,
      output: renderSubcommandHelpText('certify', resolveCliHelpLang(args)),
    };
  }
  try {
    const parsed = parseCertifyArgs(args);
    const projectPath = resolveCliProjectPath(parsed.rawDir, deps.cwd ?? process.cwd());
    const certifyResult = await certify11xGate(projectPath, {
      strict: parsed.strict,
      requireLintEvidence: parsed.requireLintEvidence || parsed.strict,
      requireUnitEvidence: parsed.requireUnitEvidence || parsed.strict,
      ...(parsed.requireRedGreenEvidence !== undefined
        ? { requireRedGreenEvidence: parsed.requireRedGreenEvidence }
        : {}),
      allowUnmergedExamples: parsed.allowUnmergedExamples,
      updateOptions: {
        homeDir: deps.homeDir,
        fetcher: deps.fetcher,
        allowNetworkCheck: !parsed.offline,
        fetchFn: deps.fetchFn,
        lang: parsed.lang,
      },
    });

    const releaseGateResult = parsed.releaseGate
      ? evaluateReleaseReadiness({
          workspaceRoot: projectPath,
          scope: 'full',
          dryRun: false,
          ...(parsed.junitXmlPath !== undefined ? { junitXmlPath: parsed.junitXmlPath } : {}),
        })
      : undefined;

    const exitCode = computeCertifyExitCode(certifyResult, parsed.strict, releaseGateResult);
    return {
      exitCode,
      output: renderCertifyCliOutput({
        parsed,
        deps,
        exitCode,
        certifyResult,
        releaseGateResult,
      }),
    };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return { exitCode: 1, output: `${PREFIX_ERROR} ${message}`, isError: true };
  }
}
