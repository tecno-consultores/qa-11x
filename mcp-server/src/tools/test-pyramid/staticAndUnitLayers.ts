// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as path from 'node:path';
import type {
  OrphanSourceFile,
  PyramidLayerAudit,
  PyramidLayerStatus,
  StackName,
} from '../../types.js';
import { isPureThinRepoConsumer } from '../standardReadiness.js';
import {
  ALL_STACKS,
  AUDITAR_INFRA_SH,
  BP_FASTAPI_PYPROJECT,
  BP_REACT_VITEST,
  BP_VUE3_TSCONFIG,
  BP_VUE3_VITEST,
  CODE_STACKS,
  COMPOSER_JSON,
  DOCKER_COMPOSE_QA,
  MAKEFILE_NAME,
  MAKE_QA_CONTRACTS,
  MAKE_QA_LINT,
  MAKE_QA_PARITY,
  MAKE_QA_UNIT,
  PACKAGE_JSON,
  PHPSTAN_NEON,
  POLYGLOT_CS_JVM_TEST_RE,
  POLYGLOT_SNAKE_TEST_RE,
  PYPROJECT_TOML,
  STACK_DOTNET,
  STACK_FASTAPI,
  STACK_FLUTTER,
  STACK_GO,
  STACK_IAC,
  STACK_JAVA,
  STACK_MOBILE_APPIUM,
  STACK_AI_EVALS,
  STACK_NODE_BACKEND,
  STACK_PHP,
  isVendoredAgentsScript,
  readFileContentSafe,
  STACK_PYTHON,
  STACK_REACT_FRONTEND,
  STACK_RUST,
  STACK_VIBE_RESCUE,
  STACK_VUE3,
  STATUS_COVERED,
  STATUS_MISSING,
  STATUS_NOT_APPLICABLE,
  STATUS_PARTIAL,
  VERIFY_ALEMBIC_ORM_PARITY,
  VERIFY_NO_ORPHAN_API,
  VERIFICAR_SECRETOS_SH,
  readMergedConfigFiles,
} from './shared.js';

// ============================================================================
// 📐 Evaluadores de las 13 Capas de la Pirámide 11X (Complejidad Cognitiva <= 8)
// ============================================================================

interface BashPhpLinterInputs {
  readonly files: string[];
  readonly pyproject: string;
  readonly combinedPkg: string;
  readonly composer: string;
  readonly makefile: string;
}

function hasBashOrPhpLinterConfig(
  cfg: BashPhpLinterInputs
): { readonly hasBash: boolean; readonly hasPhp: boolean } {
  const hasBash =
    cfg.files.some((f) => f.endsWith('.sh')) &&
    (cfg.files.some((f) => f.includes('shellcheck')) ||
      cfg.pyproject.includes('shellcheck') ||
      cfg.combinedPkg.includes('shellcheck') ||
      cfg.makefile.includes('shellcheck'));
  const hasPhp =
    cfg.files.some((f) => f.includes('phpstan') || f.includes('psalm')) ||
    cfg.composer.includes('phpstan') ||
    cfg.composer.includes('psalm');
  return { hasBash, hasPhp };
}

const DIRECTORY_BUILD_PROPS = 'Directory.Build.props';

const POLYGLOT_LINTER_PROBES: ReadonlyArray<
  readonly [string, (files: readonly string[], makefile: string) => boolean]
> = [
  [
    'Roslyn analyzers (.NET Directory.Build.props / .editorconfig)',
    (files) => files.some((f) => f.endsWith(DIRECTORY_BUILD_PROPS) || f.endsWith('.editorconfig')),
  ],
  [
    'Checkstyle/PMD/SpotBugs configurado',
    (files) => files.some((f) => f.endsWith('checkstyle.xml') || f.endsWith('pmd-ruleset.xml')),
  ],
  [
    'Kotlin Detekt/ktlint configurado',
    (files, makefile) =>
      files.some((f) => f.endsWith('detekt.yml') || f.endsWith('detekt-config.yml')) ||
      makefile.includes('detekt') ||
      makefile.includes('ktlint'),
  ],
  [
    'golangci-lint configurado',
    (files) => files.some((f) => f.endsWith('.golangci.yml') || f.endsWith('.golangci.yaml')),
  ],
  [
    'Flutter/Dart analysis_options.yaml configurado',
    (files) => files.some((f) => f.endsWith('analysis_options.yaml')),
  ],
  [
    'Rust clippy/cargo-deny configurado',
    (files, makefile) => files.some((f) => f.endsWith('deny.toml')) || makefile.includes('clippy'),
  ],
  [
    'TFLint/OPA Conftest IaC configurado',
    (files, makefile) =>
      files.some((f) => f.endsWith('.tflint.hcl') || f.endsWith('.rego')) ||
      makefile.includes('tflint') ||
      makefile.includes('conftest'),
  ],
];

function detectPolyglotLinters(files: readonly string[], makefile: string): string[] {
  return POLYGLOT_LINTER_PROBES.filter(([, match]) => match(files, makefile)).map(
    ([label]) => label
  );
}

function detectLinterCapabilities(
  projectPath: string,
  files: string[]
): { hasLinter: boolean; detected: string[] } {
  const pyproject = readMergedConfigFiles(projectPath, files, [PYPROJECT_TOML]);
  const combinedPkg = readMergedConfigFiles(projectPath, files, [PACKAGE_JSON]);
  const composer = readMergedConfigFiles(projectPath, files, [COMPOSER_JSON]);
  const makefile = readMergedConfigFiles(projectPath, files, [MAKEFILE_NAME]);

  const hasPythonLinter = pyproject.includes('ruff') && pyproject.includes('bandit');
  const hasNodeLinter =
    (combinedPkg.includes('--max-warnings 0') &&
      (combinedPkg.includes('sonarjs') || combinedPkg.includes('security'))) ||
    (combinedPkg.includes('ng lint') && combinedPkg.includes('--max-warnings'));
  const { hasBash: hasBashLinter, hasPhp: hasPhpLinter } = hasBashOrPhpLinterConfig({
    files,
    pyproject,
    combinedPkg,
    composer,
    makefile,
  });

  const detected: string[] = [];
  if (hasPythonLinter) detected.push('ruff+bandit en pyproject.toml');
  if (hasNodeLinter) detected.push('eslint --max-warnings 0 en package.json');
  if (hasBashLinter) detected.push('shellcheck configurado');
  if (hasPhpLinter) detected.push('phpstan/psalm configurado');
  detected.push(...detectPolyglotLinters(files, makefile));

  return { hasLinter: detected.length > 0, detected };
}

function appendStackL01Evidence(
  stacks: StackName[],
  files: string[],
  detected: string[]
): void {
  if (stacks.includes(STACK_AI_EVALS) && files.some((f) => f.includes('promptfooconfig'))) {
    detected.push('Configuración Red-Team Promptfoo');
  }
  if (stacks.includes(STACK_MOBILE_APPIUM) && files.some((f) => f.includes('wdio.conf.'))) {
    detected.push('Configuración WebdriverIO/Appium');
  }
  if (
    stacks.includes(STACK_VIBE_RESCUE) &&
    files.some((f) => f.endsWith('audit_vibe_prototype.py'))
  ) {
    detected.push('Auditor estático audit_vibe_prototype.py');
  }
}

function detectScriptsCapabilities(files: string[]): {
  hasScripts: boolean;
  hasAuditar: boolean;
  hasSecretos: boolean;
  detected: string[];
} {
  const hasAuditar = files.some((f) => f.includes(AUDITAR_INFRA_SH));
  const hasSecretos = files.some((f) => f.includes(VERIFICAR_SECRETOS_SH));
  const detected: string[] = [];
  if (hasAuditar) detected.push(`scripts/${AUDITAR_INFRA_SH}`);
  if (hasSecretos) detected.push(`scripts/${VERIFICAR_SECRETOS_SH}`);
  return {
    hasScripts: hasAuditar && hasSecretos,
    hasAuditar,
    hasSecretos,
    detected,
  };
}

export function evaluateLayer01StaticSast(
  projectPath: string,
  files: string[],
  stacks: StackName[]
): PyramidLayerAudit {
  const applicable = ALL_STACKS.filter((s) => stacks.includes(s));
  if (applicable.length === 0) {
    return {
      layer_number: 1,
      layer_id: 'L01_STATIC_SAST_IAC',
      layer_name: 'Análisis Estático, Linters Inflexibles y SAST/IaC',
      status: STATUS_NOT_APPLICABLE,
      applicable_stacks: [],
      detected_evidence: [],
      missing_requirements: [],
      recommended_blueprint_files: [],
      make_target: MAKE_QA_LINT,
    };
  }

  const linter = detectLinterCapabilities(projectPath, files);
  const scripts = detectScriptsCapabilities(files);
  const detected = [...scripts.detected, ...linter.detected];
  appendStackL01Evidence(stacks, files, detected);

  let status: PyramidLayerStatus = STATUS_MISSING;
  const missingReqs: string[] = [];

  if (linter.hasLinter && scripts.hasScripts) {
    status = STATUS_COVERED;
  } else if (linter.hasLinter || scripts.hasAuditar || scripts.hasSecretos) {
    status = STATUS_PARTIAL;
    if (!scripts.hasScripts) missingReqs.push('Faltan scripts/auditar-infra.sh y scripts/verificar-secretos.sh.');
    if (!linter.hasLinter) missingReqs.push('Falta configuración de linter estricto (--max-warnings 0 / ruff+bandit).');
  } else {
    missingReqs.push('Sin configuración de linters estrictos ni scripts SAST/IaC.');
  }

  return {
    layer_number: 1,
    layer_id: 'L01_STATIC_SAST_IAC',
    layer_name: 'Análisis Estático, Linters Inflexibles y SAST/IaC',
    status,
    applicable_stacks: applicable,
    detected_evidence: detected,
    missing_requirements: missingReqs,
    recommended_blueprint_files: [
      'scripts/auditar-infra.sh',
      'scripts/verificar-secretos.sh',
    ],
    make_target: MAKE_QA_LINT,
  };
}

function checkPythonTyping(
  projectPath: string,
  files: string[]
): { passed: boolean; partial: boolean; evidence: string[] } {
  const pyproject = readMergedConfigFiles(projectPath, files, [PYPROJECT_TOML]);
  const makefile = readMergedConfigFiles(projectPath, files, [MAKEFILE_NAME]);
  const pyStrict = pyproject.includes('strict = true') || pyproject.includes('strict=true');
  const pyRadon =
    pyproject.includes('radon') ||
    pyproject.includes('C901') ||
    pyproject.includes('max-complexity') ||
    makefile.includes('radon') ||
    files.some((f) => f.includes('radon'));
  const evidence: string[] = [];
  if (pyStrict) evidence.push('mypy strict = true');
  if (pyRadon) evidence.push('radon complejidad');
  return { passed: pyStrict && pyRadon, partial: pyStrict || pyRadon, evidence };
}

function checkNodeTyping(
  projectPath: string,
  files: string[]
): { passed: boolean; partial: boolean; evidence: string[] } {
  const pkgJson = readMergedConfigFiles(projectPath, files, [PACKAGE_JSON]);
  const tsconfig = readMergedConfigFiles(projectPath, files, ['tsconfig.json']);
  const tsStrict =
    tsconfig.includes('"strict": true') ||
    tsconfig.includes('"strict":true') ||
    pkgJson.includes('tsc --strict');
  const tsTypecheck =
    pkgJson.includes('typecheck') ||
    pkgJson.includes('type-check') ||
    pkgJson.includes('tsc --noEmit') ||
    pkgJson.includes('tsc --strict') ||
    pkgJson.includes('svelte-check') ||
    pkgJson.includes('astro check') ||
    pkgJson.includes('nuxi typecheck') ||
    pkgJson.includes('ng build');
  const evidence: string[] = [];
  if (tsStrict) evidence.push('tsconfig.json "strict": true');
  if (tsTypecheck) evidence.push('script typecheck (tsc --noEmit)');
  return { passed: tsStrict && tsTypecheck, partial: tsStrict || tsTypecheck, evidence };
}

function checkPhpTyping(
  projectPath: string,
  files: string[]
): { passed: boolean; partial: boolean; evidence: string[] } {
  const composer = readMergedConfigFiles(projectPath, files, [COMPOSER_JSON]);
  const phpstanContent = readMergedConfigFiles(projectPath, files, [
    PHPSTAN_NEON,
    'phpstan.neon.dist',
  ]);
  const hasPhpstan =
    phpstanContent.length > 0 || files.some((f) => f.includes(PHPSTAN_NEON));
  const hasStrictOrMax =
    hasPhpstan &&
    (phpstanContent.includes('level: max') ||
      phpstanContent.includes('level: 9') ||
      phpstanContent.includes('level: 8'));
  const hasComplexity =
    composer.includes('cognitive-complexity') ||
    phpstanContent.includes('cognitive_complexity');
  const evidence: string[] = [];
  if (hasPhpstan) evidence.push(PHPSTAN_NEON);
  if (hasStrictOrMax) evidence.push('phpstan level max/strict');
  if (hasComplexity) evidence.push('cognitive-complexity <= 9');
  return { passed: hasStrictOrMax && hasComplexity, partial: hasPhpstan || hasStrictOrMax, evidence };
}

interface StrictTypingStacksInput {
  readonly py: { passed: boolean; partial: boolean };
  readonly node: { passed: boolean; partial: boolean };
  readonly php: { passed: boolean; partial: boolean };
  readonly polyglot: { passed: boolean; partial: boolean };
  readonly hasPython: boolean;
  readonly hasNode: boolean;
  readonly hasPhp: boolean;
  readonly hasPolyglot: boolean;
}

function checkPolyglotTyping(
  projectPath: string,
  files: string[]
): { passed: boolean; partial: boolean; evidence: string[] } {
  const buildProps = readMergedConfigFiles(projectPath, files, [DIRECTORY_BUILD_PROPS]);
  const golangci = readMergedConfigFiles(projectPath, files, ['.golangci.yml', '.golangci.yaml']);
  const analysisOpt = readMergedConfigFiles(projectPath, files, ['analysis_options.yaml']);
  const pmd = readMergedConfigFiles(projectPath, files, ['pmd-ruleset.xml', 'checkstyle.xml']);
  const detekt = readMergedConfigFiles(projectPath, files, ['detekt.yml', 'detekt-config.yml']);
  const kotlinBuild = readMergedConfigFiles(projectPath, files, ['build.gradle.kts', 'build.gradle', 'pom.xml']);
  const cargo = readMergedConfigFiles(projectPath, files, ['Cargo.toml', MAKEFILE_NAME]);
  const checks: ReadonlyArray<readonly [boolean, string]> = [
    [buildProps.includes('Nullable') && buildProps.includes('AnalysisLevel'), '.NET Nullable + AnalysisLevel'],
    [golangci.includes('gocyclo') || golangci.includes('gocognit'), 'Go gocyclo/gocognit configurado'],
    [analysisOpt.includes('strict-casts') || analysisOpt.includes('strict-raw-types'), 'Dart strict-casts/raw-types'],
    [pmd.includes('CyclomaticComplexity') || pmd.includes('CognitiveComplexity'), 'Java Checkstyle/PMD complejidad'],
    [
      detekt.includes('CyclomaticComplexMethod') ||
        detekt.includes('CognitiveComplexMethod') ||
        kotlinBuild.includes('allWarningsAsErrors') ||
        kotlinBuild.includes('-Werror'),
      'Kotlin Detekt/-Werror configurado',
    ],
    [cargo.includes('clippy') && (cargo.includes('-D warnings') || cargo.includes('deny')), 'Rust clippy -D warnings'],
  ];
  const evidence = checks.filter(([ok]) => ok).map(([, label]) => label);
  return { passed: evidence.length > 0, partial: evidence.length > 0, evidence };
}

function collectStrictTypingMissingReqs(input: StrictTypingStacksInput): string[] {
  const { py, node, php, polyglot, hasPython, hasNode, hasPhp, hasPolyglot } = input;
  const missingReqs: string[] = [];
  if (hasPython && !py.passed) missingReqs.push('Configurar mypy con strict = true y radon.');
  if (hasNode && !node.passed) missingReqs.push('Configurar tsconfig "strict": true y script typecheck.');
  if (hasPhp && !php.passed) missingReqs.push('Configurar phpstan.neon con level: max y tomasvotruba/cognitive-complexity.');
  if (hasPolyglot && !polyglot.passed) {
    missingReqs.push('Configurar tipado/complejidad estricta (.NET Directory.Build.props, Java PMD/Checkstyle, Go .golangci.yml, Dart analysis_options.yaml o Rust clippy).');
  }
  return missingReqs;
}

function determineStrictTypingStatus(
  input: StrictTypingStacksInput
): { status: PyramidLayerStatus; missingReqs: string[] } {
  const { py, node, php, polyglot, hasPython, hasNode, hasPhp, hasPolyglot } = input;
  const allPassed =
    (!hasPython || py.passed) &&
    (!hasNode || node.passed) &&
    (!hasPhp || php.passed) &&
    (!hasPolyglot || polyglot.passed);
  const anyPartial = py.partial || node.partial || php.partial || polyglot.partial;

  if (allPassed && anyPartial) {
    return { status: STATUS_COVERED, missingReqs: [] };
  }
  if (anyPartial) {
    return {
      status: STATUS_PARTIAL,
      missingReqs: collectStrictTypingMissingReqs(input),
    };
  }
  return {
    status: STATUS_MISSING,
    missingReqs: ['Sin tipado estricto ni control de complejidad configurado.'],
  };
}

function resolveStrictTypingLanguages(
  files: string[],
  stacks: StackName[]
): { hasPython: boolean; hasNode: boolean; hasPhp: boolean; hasPolyglot: boolean } {
  const hasPyFiles = files.some((f) => f.endsWith('.py') || f.endsWith(PYPROJECT_TOML));
  const hasNodeFiles = files.some(
    (f) => /\.(?:ts|tsx|js|jsx|vue|svelte)$/.test(f) || f.endsWith(PACKAGE_JSON)
  );
  const hasHybridStack =
    stacks.includes(STACK_AI_EVALS) || stacks.includes(STACK_VIBE_RESCUE);
  const hasPolyglot = [STACK_DOTNET, STACK_JAVA, STACK_GO, STACK_FLUTTER, STACK_RUST].some((s) =>
    stacks.includes(s)
  );
  return {
    hasPython:
      stacks.includes(STACK_PYTHON) ||
      stacks.includes(STACK_FASTAPI) ||
      (hasHybridStack && hasPyFiles),
    hasNode:
      stacks.includes(STACK_NODE_BACKEND) ||
      stacks.includes(STACK_VUE3) ||
      stacks.includes(STACK_REACT_FRONTEND) ||
      stacks.includes(STACK_MOBILE_APPIUM) ||
      (hasHybridStack && hasNodeFiles),
    hasPhp: stacks.includes(STACK_PHP),
    hasPolyglot,
  };
}

export function evaluateLayer02StrictTyping(
  projectPath: string,
  files: string[],
  stacks: StackName[]
): PyramidLayerAudit {
  const applicable = CODE_STACKS.filter((s) => stacks.includes(s));
  if (applicable.length === 0) {
    return {
      layer_number: 2,
      layer_id: 'L02_STRICT_TYPING_COMPLEXITY',
      layer_name: 'Tipado Estricto y Complejidad Ciclomática/Cognitiva',
      status: STATUS_NOT_APPLICABLE,
      applicable_stacks: [],
      detected_evidence: [],
      missing_requirements: [],
      recommended_blueprint_files: [],
      make_target: MAKE_QA_LINT,
    };
  }

  const { hasPython, hasNode, hasPhp, hasPolyglot } = resolveStrictTypingLanguages(files, stacks);

  const py = checkPythonTyping(projectPath, files);
  const node = checkNodeTyping(projectPath, files);
  const php = checkPhpTyping(projectPath, files);
  const polyglot = checkPolyglotTyping(projectPath, files);

  const { status, missingReqs } = determineStrictTypingStatus({
    py,
    node,
    php,
    polyglot,
    hasPython,
    hasNode,
    hasPhp,
    hasPolyglot,
  });

  return {
    layer_number: 2,
    layer_id: 'L02_STRICT_TYPING_COMPLEXITY',
    layer_name: 'Tipado Estricto y Complejidad Ciclomática/Cognitiva',
    status,
    applicable_stacks: applicable,
    detected_evidence: [...py.evidence, ...node.evidence, ...php.evidence, ...polyglot.evidence],
    missing_requirements: missingReqs,
    recommended_blueprint_files: [BP_FASTAPI_PYPROJECT, BP_VUE3_TSCONFIG],
    make_target: MAKE_QA_LINT,
  };
}

function determineUnitStatus(
  hasUnitFiles: boolean,
  threshold95: boolean,
  orphansCount: number
): { status: PyramidLayerStatus; missingReqs: string[] } {
  const missingReqs: string[] = [];
  if (hasUnitFiles && threshold95 && orphansCount === 0) {
    return { status: STATUS_COVERED, missingReqs };
  }
  if (hasUnitFiles || threshold95) {
    if (orphansCount > 0) {
      missingReqs.push(`${orphansCount} archivos de código fuente carecen de prueba unitaria (.unit.*).`);
    }
    if (!threshold95) {
      missingReqs.push('Falta configurar umbral estricto fail_under = 95 en la suite de cobertura.');
    }
    return { status: STATUS_PARTIAL, missingReqs };
  }
  missingReqs.push('0 archivos de pruebas unitarias detectados en el proyecto.');
  return { status: STATUS_MISSING, missingReqs };
}

const FRONTEND_UNIT_EXTS = [
  '.spec.ts',
  '.spec.tsx',
  '.test.ts',
  '.test.tsx',
  '.spec.svelte',
  '.test.svelte',
] as const;

function isFrontendStackUnitFile(file: string, stacks: readonly StackName[]): boolean {
  if (!stacks.includes(STACK_REACT_FRONTEND) && !stacks.includes(STACK_VUE3)) return false;
  if (file.includes('e2e/')) return false;
  return FRONTEND_UNIT_EXTS.some((ext) => file.endsWith(ext));
}

function isTestsDirUnitFile(file: string, stacks: readonly StackName[]): boolean {
  if (!file.includes('tests/')) return false;
  if (file.endsWith('.py') || file.endsWith('Test.php') || file.endsWith('.unit.php')) {
    return true;
  }
  return (
    stacks.includes(STACK_MOBILE_APPIUM) &&
    (file.endsWith('.spec.ts') || file.endsWith('.test.ts'))
  );
}

function isIacUnitTestFile(file: string): boolean {
  const lower = file.toLowerCase();
  return (
    lower.endsWith('.tftest.hcl') ||
    lower.endsWith('.tftest.json') ||
    lower.endsWith('_test.rego')
  );
}

function isUnitTestCandidateFile(file: string, stacks: StackName[]): boolean {
  if (
    file.includes('.unit.') ||
    file.endsWith('.bats') ||
    isIacUnitTestFile(file) ||
    POLYGLOT_CS_JVM_TEST_RE.test(file) ||
    POLYGLOT_SNAKE_TEST_RE.test(file)
  ) {
    return true;
  }
  if (isFrontendStackUnitFile(file, stacks) || isTestsDirUnitFile(file, stacks)) return true;
  return (
    (stacks.includes(STACK_AI_EVALS) || file.startsWith(`${STACK_AI_EVALS}/`)) &&
    path.basename(file).startsWith('test_') &&
    file.endsWith('.py')
  );
}

interface CoverageConfigBundle {
  readonly pyproject: string;
  readonly makefile: string;
  readonly vitestConfig: string;
  readonly pkgJson: string;
  readonly composer: string;
  readonly phpunitXml: string;
  readonly polyglotBuild: string;
}

const COV_FAIL_UNDER_RE = /--cov-fail-under[= ]+([0-9.]+)/gi;
const PY_FAIL_UNDER_RE = /\bfail[-_]under[ \t]*=[ \t]*([0-9.]+)/gi;
const MIN_COVERAGE_CLI_RE = /--min(?:-coverage)?[= ]+([0-9.]+)/gi;
const VITEST_THRESHOLD_RE = /\b(?:lines|branches|statements|functions|thresholds)[ \t]*:[ \t]*([0-9.]+)/gi;
const PKG_THRESHOLD_RE = /"(?:lines|branches|statements|functions)"[ \t]*:[ \t]*([0-9.]+)/gi;
const PHPUNIT_THRESHOLD_RE = /\b(?:minCoverage|highLowerBound)="([0-9.]+)"/gi;
const JACOCO_MINIMUM_RE = /<minimum>\s*([0-9.]+)\s*<\/minimum>/gi;
const POLYGLOT_THRESHOLD_RE = /(?:--fail-under-lines[= ]+|Threshold[= ]+)([0-9.]+)/gi;
const POLYGLOT_MIN_COV_RE = /\bmin_cov(?:[ \t]{0,4}[?:]?=[ \t]{0,4}|[ \t]+)([0-9.]+)/gi;

const NODE_TEST_COV_RE = /--test-coverage-(?:lines|branches|functions)[= ]+([0-9.]+)/gi;
const KCOV_THRESHOLD_RE = /(?:pct\s*>=\s*|kcov[^\n]*-l\s*\d+,)([0-9.]+)/gi;

const BRANCH_METRIC_RE = /\bbranches\b/i;
const VITEST_V4_PLUS_PKG_RE = /"vitest"\s*:\s*"(?:\^|~|>=)?(?:[4-9]|\d{2,})\./;
const VITEST_COVERAGE_BLOCK_RE = /\bcoverage\s*:\s*\{/g;
const COVERAGE_INCLUDE_KEY_RE = /\binclude\s*:/;
const COVERAGE_ALL_KEY_RE = /\ball\s*:\s*(?:true|false)\b/;

function extractBalancedBraceBlock(source: string, openBraceIdx: number): string {
  let depth = 0;
  for (let i = openBraceIdx; i < source.length; i += 1) {
    const ch = source[i];
    if (ch === '{') depth += 1;
    if (ch === '}') depth -= 1;
    if (depth === 0) return source.slice(openBraceIdx, i + 1);
  }
  return source.slice(openBraceIdx);
}

function collectVitest4CoverageAudit(
  pkgJson: string,
  vitestOnlyConfig: string
): { readonly evidence: string[]; readonly missingReqs: string[] } {
  if (!VITEST_V4_PLUS_PKG_RE.test(pkgJson) || vitestOnlyConfig.length === 0) {
    return { evidence: [], missingReqs: [] };
  }
  const blocks: string[] = [];
  for (const match of vitestOnlyConfig.matchAll(VITEST_COVERAGE_BLOCK_RE)) {
    blocks.push(extractBalancedBraceBlock(vitestOnlyConfig, match.index + match[0].length - 1));
  }
  if (blocks.length === 0) return { evidence: [], missingReqs: [] };
  const missingReqs: string[] = [];
  const hasInclude = blocks.some((b) => COVERAGE_INCLUDE_KEY_RE.test(b));
  const hasRemovedAll = blocks.some((b) => COVERAGE_ALL_KEY_RE.test(b));
  if (!hasInclude) {
    missingReqs.push(
      'Vitest 4+ eliminó coverage.all: declara coverage.include explícito (ej. include: ["src/**/*.{ts,tsx,vue}"]) en vitest.config para no omitir archivos sin tests.'
    );
  }
  if (hasRemovedAll) {
    missingReqs.push(
      'Vitest 4+ eliminó la opción coverage.all en vitest.config: reemplázala por coverage.include explícito.'
    );
  }
  return {
    evidence: missingReqs.length === 0 ? ['Vitest 4+ coverage.include explícito verificado'] : [],
    missingReqs,
  };
}

function normalizeParsedThreshold(match: RegExpMatchArray): number {
  const parsed = Number(match[1]);
  const rawMatch = match[0].toLowerCase();
  if (rawMatch.includes('<minimum>') && parsed <= 1) {
    return parsed * 100;
  }
  return parsed;
}

function collectNumericThresholds(
  content: string,
  patterns: readonly RegExp[],
  minVal: number
): Array<{ readonly val: number; readonly min: number }> {
  const entries: Array<{ readonly val: number; readonly min: number }> = [];
  for (const re of patterns) {
    for (const match of content.matchAll(re)) {
      const val = normalizeParsedThreshold(match);
      const requiredMin = BRANCH_METRIC_RE.test(match[0]) ? Math.min(minVal, 90) : minVal;
      entries.push({ val, min: requiredMin });
    }
  }
  return entries;
}

function hasCoverageThreshold95(cfg: CoverageConfigBundle): boolean {
  const checks: ReadonlyArray<readonly [string, readonly RegExp[]]> = [
    [cfg.pyproject, [COV_FAIL_UNDER_RE, PY_FAIL_UNDER_RE]],
    [
      cfg.makefile,
      [
        COV_FAIL_UNDER_RE,
        MIN_COVERAGE_CLI_RE,
        NODE_TEST_COV_RE,
        KCOV_THRESHOLD_RE,
        JACOCO_MINIMUM_RE,
        POLYGLOT_THRESHOLD_RE,
        POLYGLOT_MIN_COV_RE,
      ],
    ],
    [cfg.vitestConfig, [VITEST_THRESHOLD_RE]],
    [cfg.pkgJson, [PKG_THRESHOLD_RE, VITEST_THRESHOLD_RE, COV_FAIL_UNDER_RE, NODE_TEST_COV_RE]],
    [cfg.composer, [MIN_COVERAGE_CLI_RE]],
    [cfg.phpunitXml, [PHPUNIT_THRESHOLD_RE]],
    [cfg.polyglotBuild, [JACOCO_MINIMUM_RE, POLYGLOT_THRESHOLD_RE, POLYGLOT_MIN_COV_RE]],
  ];
  const activeConfigs = checks
    .filter(([text]) => text.length > 0)
    .map(([text, patterns]) => collectNumericThresholds(text, patterns, 95))
    .filter((entries) => entries.length > 0);
  if (activeConfigs.length === 0) {
    return false;
  }
  return activeConfigs.every(
    (entries) =>
      entries.every((entry) => entry.val >= entry.min) &&
      entries.some((entry) => entry.val >= 95)
  );
}

function hasPureIacTestGate(
  applicable: readonly StackName[],
  unitFiles: readonly string[],
  makefile: string
): boolean {
  if (applicable.length !== 1 || applicable[0] !== STACK_IAC || unitFiles.length === 0) {
    return false;
  }
  return (
    makefile.includes('tofu test') ||
    makefile.includes('terraform test') ||
    makefile.includes('conftest')
  );
}

export function evaluateLayer03UnitIsolated(
  projectPath: string,
  files: string[],
  stacks: StackName[],
  orphans: OrphanSourceFile[]
): PyramidLayerAudit {
  const applicable = ALL_STACKS.filter((s) => stacks.includes(s));
  if (applicable.length === 0) {
    return {
      layer_number: 3,
      layer_id: 'L03_UNIT_ISOLATED',
      layer_name: 'Pruebas Unitarias Aisladas (>= 95% Cobertura)',
      status: STATUS_NOT_APPLICABLE,
      applicable_stacks: [],
      detected_evidence: [],
      missing_requirements: [],
      recommended_blueprint_files: [],
      make_target: MAKE_QA_UNIT,
    };
  }

  const pyproject = readMergedConfigFiles(projectPath, files, [PYPROJECT_TOML]);
  const vitestOnlyConfig = readMergedConfigFiles(projectPath, files, [
    'vitest.config.ts',
    'vitest.config.mts',
    'vitest.config.js',
    'vitest.config.mjs',
  ]);
  const jestConfig = readMergedConfigFiles(projectPath, files, [
    'jest.config.ts',
    'jest.config.mts',
    'jest.config.js',
    'jest.config.mjs',
    'jest.config.cjs',
    'jest.config.json',
  ]);
  const vitestConfig = [vitestOnlyConfig, jestConfig].filter(Boolean).join('\n');
  const pkgJson = readMergedConfigFiles(projectPath, files, [PACKAGE_JSON]);
  const makefile = readMergedConfigFiles(projectPath, files, [MAKEFILE_NAME]);
  const composer = readMergedConfigFiles(projectPath, files, [COMPOSER_JSON]);
  const phpunitXml = readMergedConfigFiles(projectPath, files, [
    'phpunit.xml',
    'phpunit.xml.dist',
  ]);
  const polyglotBuild = readMergedConfigFiles(projectPath, files, [
    'pom.xml',
    'build.gradle',
    'build.gradle.kts',
    DIRECTORY_BUILD_PROPS,
  ]);

  const unitFiles = files.filter((f) => isUnitTestCandidateFile(f, stacks));

  const threshold95 =
    hasPureIacTestGate(applicable, unitFiles, makefile) ||
    hasCoverageThreshold95({
      pyproject,
      makefile,
      vitestConfig,
      pkgJson,
      composer,
      phpunitXml,
      polyglotBuild,
    });

  const hasOrderShuffle =
    /pytest-randomly|--randomly-seed|PYTEST_SHUFFLE_SEED|--sequence\.shuffle|-shuffle=on|nondex/i.test(
      `${pyproject}\n${vitestConfig}\n${pkgJson}\n${makefile}\n${polyglotBuild}`
    );
  const vitest4Audit = collectVitest4CoverageAudit(pkgJson, vitestOnlyConfig);
  const detected: string[] = [];
  if (unitFiles.length > 0) detected.push(`${unitFiles.length} archivos de pruebas unitarias`);
  if (threshold95) detected.push('Umbral de cobertura >= 95% configurado');
  if (hasOrderShuffle) detected.push('Aleatorización determinista de orden de tests configurada (L03 anti-flakiness)');
  detected.push(...vitest4Audit.evidence);

  const unitEval = determineUnitStatus(
    unitFiles.length > 0,
    threshold95,
    orphans.length
  );
  const missingReqs = [...unitEval.missingReqs, ...vitest4Audit.missingReqs];
  const status: PyramidLayerStatus =
    vitest4Audit.missingReqs.length > 0 && unitEval.status === STATUS_COVERED
      ? STATUS_PARTIAL
      : unitEval.status;

  const vitestBlueprint =
    stacks.includes(STACK_REACT_FRONTEND) && !stacks.includes(STACK_VUE3)
      ? BP_REACT_VITEST
      : BP_VUE3_VITEST;

  return {
    layer_number: 3,
    layer_id: 'L03_UNIT_ISOLATED',
    layer_name: 'Pruebas Unitarias Aisladas (>= 95% Cobertura)',
    status,
    applicable_stacks: ALL_STACKS.filter((s) => stacks.includes(s)),
    detected_evidence: detected,
    missing_requirements: missingReqs,
    recommended_blueprint_files: [BP_FASTAPI_PYPROJECT, vitestBlueprint],
    make_target: MAKE_QA_UNIT,
  };
}

function determineOrmParityStatus(
  hasMigrations: boolean,
  hasParityScript: boolean,
  hasPostgres: boolean
): { status: PyramidLayerStatus; missingReqs: string[] } {
  const missingReqs: string[] = [];
  if (hasMigrations && hasParityScript && hasPostgres) {
    return { status: STATUS_COVERED, missingReqs };
  }
  if (hasMigrations || hasParityScript || hasPostgres) {
    if (!hasMigrations) {
      missingReqs.push(
        'Faltan migraciones versionadas (alembic/versions, prisma/migrations, database/migrations, Migrations/ o db/migration).'
      );
    }
    if (!hasParityScript) missingReqs.push(`Falta script .agents/scripts/${VERIFY_ALEMBIC_ORM_PARITY}.`);
    if (!hasPostgres) missingReqs.push('Falta servicio PostgreSQL real en docker-compose.qa.yml.');
    return { status: STATUS_PARTIAL, missingReqs };
  }
  missingReqs.push(
    'Modelos ORM detectados pero no existen migraciones versionadas ni verificación de paridad contra BD real.'
  );
  return { status: STATUS_MISSING, missingReqs };
}

interface ParityScriptSpec {
  readonly scriptName: string;
  readonly localLabel: string;
  readonly thinRepoLabel: string;
}

function resolveParityScriptEvidence(
  projectPath: string,
  files: readonly string[],
  spec: ParityScriptSpec
): { readonly satisfied: boolean; readonly evidenceLabel: string | null } {
  if (files.some((f) => f.includes(spec.scriptName))) {
    return { satisfied: true, evidenceLabel: spec.localLabel };
  }
  if (isPureThinRepoConsumer(projectPath)) {
    return { satisfied: true, evidenceLabel: spec.thinRepoLabel };
  }
  return { satisfied: false, evidenceLabel: null };
}

const REAL_ORM_SIGNAL_KEYWORDS: readonly string[] = [
  'sqlalchemy',
  'sqlmodel',
  'django.db',
  'alembic',
  'declarative_base',
  'DeclarativeBase',
  '__tablename__',
  'Mapped[',
  'mapped_column',
  'Column(',
  'peewee',
  'tortoise',
  'prisma',
  'typeorm',
  'sequelize',
  'drizzle-orm',
  'pgTable(',
  'mysqlTable(',
  'sqliteTable(',
  'Entity(',
  'DbContext',
  'javax.persistence',
  'jakarta.persistence',
  'org.jetbrains.exposed',
  'IntIdTable(',
  'UUIDTable(',
  'gorm.io',
  'diesel::',
  'sea_orm',
  'Eloquent',
  'Illuminate\\Database',
  'Doctrine\\ORM',
  '#[ORM\\Entity]',
];

const PLAIN_DTO_SIGNAL_KEYWORDS: readonly string[] = [
  '@dataclass',
  'from dataclasses',
  'TypedDict',
  'NamedTuple',
  'from pydantic',
  'BaseModel',
];

function isPlainDtoOnlyModelFile(content: string): boolean {
  if (content.length === 0) {
    return false;
  }
  if (REAL_ORM_SIGNAL_KEYWORDS.some((kw) => content.includes(kw))) {
    return false;
  }
  return PLAIN_DTO_SIGNAL_KEYWORDS.some((kw) => content.includes(kw));
}

function hasRealOrmModelFiles(projectPath: string, files: readonly string[]): boolean {
  const candidates = files.filter(
    (f) =>
      !isVendoredAgentsScript(f) &&
      (f.includes('models/') ||
        f.endsWith('models.py') ||
        f.endsWith('schema.prisma') ||
        f.endsWith('schema.rs') ||
        /(?:^|\/)drizzle\.config\.[cm]?[jt]s$/i.test(f) ||
        /(?:^|\/)schema\.[cm]?[jt]s$/i.test(f) ||
        /(?:^|\/)schema\/[^/]+\.[cm]?[jt]s$/i.test(f) ||
        /\.entity\.[cm]?[jt]s$/i.test(f) ||
        /(?:^|\/)(?:Entities|Entity|Models|Domain)\/[^/]+\.(?:cs|java|kt|go|rs|php|ts|js)$/i.test(f))
  );
  if (candidates.length === 0) {
    return false;
  }
  if (
    candidates.some(
      (f) =>
        f.endsWith('schema.prisma') ||
        f.endsWith('schema.rs') ||
        /(?:^|\/)drizzle\.config\.[cm]?[jt]s$/i.test(f)
    )
  ) {
    return true;
  }
  return candidates.some((f) => !isPlainDtoOnlyModelFile(readFileContentSafe(projectPath, f)));
}

export function evaluateLayer04OrmParity(
  projectPath: string,
  files: string[],
  stacks: StackName[]
): PyramidLayerAudit {
  const hasModels = hasRealOrmModelFiles(projectPath, files);

  if (!hasModels) {
    return {
      layer_number: 4,
      layer_id: 'L04_ORM_MIGRATION_PARITY',
      layer_name: 'Paridad Real de Esquemas ORM y Migraciones (Anti-Mock Blindness)',
      status: STATUS_NOT_APPLICABLE,
      applicable_stacks: [],
      detected_evidence: [],
      missing_requirements: [],
      recommended_blueprint_files: [],
      make_target: MAKE_QA_PARITY,
    };
  }

  const hasMigrations = files.some(
    (f) =>
      !isVendoredAgentsScript(f) &&
      (f.includes('alembic/versions') ||
        f.includes('migrations/versions') ||
        /(?:^|\/)migrations\/\d{4}_[^/]+\.py$/.test(f) ||
        /(?:^|\/)prisma\/migrations\/[^/]+\/migration\.sql$/i.test(f) ||
        /(?:^|\/)(?:database\/)?migrations\/[^/]+\.php$/i.test(f) ||
        /(?:^|\/)(?:Migrations|migrations|db\/migration)\/[^/]+\.(?:cs|sql|xml|ya?ml)$/i.test(f))
  );
  const parityEvidence = resolveParityScriptEvidence(projectPath, files, {
    scriptName: VERIFY_ALEMBIC_ORM_PARITY,
    localLabel: `.agents/scripts/${VERIFY_ALEMBIC_ORM_PARITY}`,
    thinRepoLabel: 'Paridad ORM/Alembic vía MCP global (certify_11x_gate)',
  });
  const dockerCompose = readMergedConfigFiles(projectPath, files, [DOCKER_COMPOSE_QA]);
  const hasPostgres = dockerCompose.includes('postgres:') || dockerCompose.includes('postgres-17');

  const detected: string[] = ['Modelos ORM detectados'];
  if (hasMigrations) detected.push('Directorio de migraciones de esquema');
  if (parityEvidence.evidenceLabel) detected.push(parityEvidence.evidenceLabel);
  if (hasPostgres) detected.push('Servicio PostgreSQL en docker-compose.qa.yml');

  const { status, missingReqs } = determineOrmParityStatus(
    hasMigrations,
    parityEvidence.satisfied,
    hasPostgres
  );

  return {
    layer_number: 4,
    layer_id: 'L04_ORM_MIGRATION_PARITY',
    layer_name: 'Paridad Real de Esquemas ORM y Migraciones (Anti-Mock Blindness)',
    status,
    applicable_stacks: [
      STACK_FASTAPI,
      STACK_PYTHON,
      STACK_NODE_BACKEND,
      STACK_PHP,
      STACK_VIBE_RESCUE,
      STACK_DOTNET,
      STACK_JAVA,
      STACK_GO,
      STACK_RUST,
    ].filter((s) => stacks.includes(s)),
    detected_evidence: detected,
    missing_requirements: missingReqs,
    recommended_blueprint_files: [
      'fastapi/initdb/01-init-rls-role.sql.example',
      `.agents/scripts/${VERIFY_ALEMBIC_ORM_PARITY}`,
    ],
    make_target: MAKE_QA_PARITY,
  };
}

function resolveLayer05ApplicableStacks(
  files: readonly string[],
  stacks: readonly StackName[]
): StackName[] {
  const candidates: StackName[] = [
    STACK_FASTAPI,
    STACK_NODE_BACKEND,
    STACK_VUE3,
    STACK_REACT_FRONTEND,
    STACK_DOTNET,
    STACK_JAVA,
    STACK_GO,
    STACK_RUST,
  ];
  if (
    stacks.includes(STACK_PHP) &&
    files.some((f) => f.endsWith('routes/api.php') || /controller\.php$/i.test(f))
  ) {
    candidates.push(STACK_PHP);
  }
  if (stacks.includes(STACK_PYTHON) && files.some((f) => f.endsWith('urls.py'))) {
    candidates.push(STACK_PYTHON);
  }
  return candidates.filter((s) => stacks.includes(s));
}

function determineLayer05Status(
  hasContracts: boolean,
  hasParityScript: boolean
): { status: PyramidLayerStatus; missingReqs: string[] } {
  const missingReqs: string[] = [];
  if (hasContracts && hasParityScript) {
    return { status: STATUS_COVERED, missingReqs };
  }
  if (hasContracts || hasParityScript) {
    if (!hasParityScript) {
      missingReqs.push(`Falta validador de endpoints huérfanos ${VERIFY_NO_ORPHAN_API}.`);
    }
    if (!hasContracts) {
      missingReqs.push('Faltan contratos de integración o Schemathesis.');
    }
    return { status: STATUS_PARTIAL, missingReqs };
  }
  missingReqs.push('Sin pruebas de contrato OpenAPI ni validador de paridad de endpoints.');
  return { status: STATUS_MISSING, missingReqs };
}

export function evaluateLayer05ContractFuzzing(
  projectPath: string,
  files: string[],
  stacks: StackName[]
): PyramidLayerAudit {
  const applicable = resolveLayer05ApplicableStacks(files, stacks);
  if (applicable.length === 0) {
    return {
      layer_number: 5,
      layer_id: 'L05_CONTRACT_FUZZING_OPENAPI',
      layer_name: 'Contratos de Integración y Fuzzing OpenAPI (Schemathesis)',
      status: STATUS_NOT_APPLICABLE,
      applicable_stacks: [],
      detected_evidence: [],
      missing_requirements: [],
      recommended_blueprint_files: [],
      make_target: MAKE_QA_CONTRACTS,
    };
  }

  const hasContractFiles = files.some((f) => f.includes('.spec.') || f.includes('contracts/'));
  const pyproject = readMergedConfigFiles(projectPath, files, [PYPROJECT_TOML]);
  const dockerCompose = readMergedConfigFiles(projectPath, files, [DOCKER_COMPOSE_QA]);
  const makefile = readMergedConfigFiles(projectPath, files, [MAKEFILE_NAME]);
  const pkgJson = readMergedConfigFiles(projectPath, files, [PACKAGE_JSON]);
  const hasSchemathesis =
    pyproject.includes('schemathesis') ||
    pyproject.includes('drf-spectacular') ||
    dockerCompose.includes('schemathesis');
  const hasBreakingDiff =
    /\boasdiff\b|\bbuf\s+breaking\b|graphql-inspector|\basyncapi\b/i.test(
      `${pyproject}\n${makefile}\n${pkgJson}\n${dockerCompose}`
    ) || files.some((f) => /asyncapi\.(?:ya?ml|json)$/i.test(f));
  const parityEvidence = resolveParityScriptEvidence(projectPath, files, {
    scriptName: VERIFY_NO_ORPHAN_API,
    localLabel: VERIFY_NO_ORPHAN_API,
    thinRepoLabel: 'Paridad Zero-Orphan API vía MCP global (certify_11x_gate)',
  });

  const detected: string[] = [];
  if (hasContractFiles) detected.push('Archivos de contrato (*.spec.*)');
  if (hasSchemathesis) detected.push('Schemathesis OpenAPI fuzzing configurado');
  if (hasBreakingDiff) detected.push('Detección offline de breaking changes (oasdiff/buf/graphql-inspector/AsyncAPI)');
  if (parityEvidence.evidenceLabel) detected.push(parityEvidence.evidenceLabel);

  const { status, missingReqs } = determineLayer05Status(
    hasContractFiles || hasSchemathesis || hasBreakingDiff,
    parityEvidence.satisfied
  );

  return {
    layer_number: 5,
    layer_id: 'L05_CONTRACT_FUZZING_OPENAPI',
    layer_name: 'Contratos de Integración y Fuzzing OpenAPI (Schemathesis)',
    status,
    applicable_stacks: applicable,
    detected_evidence: detected,
    missing_requirements: missingReqs,
    recommended_blueprint_files: [`.agents/scripts/${VERIFY_NO_ORPHAN_API}`],
    make_target: MAKE_QA_CONTRACTS,
  };
}

