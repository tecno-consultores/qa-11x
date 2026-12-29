// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import type {
  PyramidLayerAudit,
  PyramidLayerStatus,
  StackName,
  UntestedApiEndpoint,
  UntestedUiView,
} from '../../types.js';
import {
  ACCESSIBILITY_E2E,
  ALL_STACKS,
  API_TEST_FEATURE,
  BACKEND_STACKS,
  BP_FASTAPI_DOCKER_COMPOSE,
  BP_FASTAPI_DOCKER_COMPOSE_CHAOS,
  BP_FASTAPI_PYPROJECT,
  BP_FASTAPI_TEST_PROD,
  BP_VUE3_STRYKER,
  CODE_STACKS,
  COMPOSER_JSON,
  DOCKER_COMPOSE_CHAOS,
  DOCKER_COMPOSE_CHAOS_EXAMPLE,
  DOCKER_COMPOSE_QA,
  FRONTEND_STACKS,
  LIGHTHOUSERC_JS,
  LIGHTHOUSERC_LEGACY_JS,
  LOCUSTFILE_PY,
  MAKEFILE_NAME,
  MAKE_QA_BDD,
  MAKE_QA_CHAOS,
  MAKE_QA_DAST,
  MAKE_QA_E2E,
  MAKE_QA_MUTATION,
  MAKE_QA_PERF,
  PACKAGE_JSON,
  PYPROJECT_TOML,
  STATUS_COVERED,
  STATUS_MISSING,
  STATUS_NOT_APPLICABLE,
  STATUS_PARTIAL,
  UI_BUSINESS_FLOW_FEATURE,
  hasStaticDocsSite,
  isDocLikeFile,
  isNestedExamplePath,
  isVendoredAgentsScript,
  readFileContentSafe,
  readMergedConfigFiles,
} from './shared.js';

function determineBddApiStatus(
  hasFeature: boolean,
  hasKarateService: boolean,
  untestedCount: number
): { status: PyramidLayerStatus; missingReqs: string[] } {
  const missingReqs: string[] = [];
  if (hasFeature && hasKarateService && untestedCount === 0) {
    return { status: STATUS_COVERED, missingReqs };
  }
  if (hasFeature || hasKarateService) {
    if (!hasFeature) missingReqs.push(`No existe ${API_TEST_FEATURE}.`);
    if (!hasKarateService) missingReqs.push('Falta servicio Karate Labs en docker-compose.qa.yml.');
    if (untestedCount > 0) {
      missingReqs.push(`${untestedCount} endpoints de API carecen de escenarios BDD en Karate Labs.`);
    }
    return { status: STATUS_PARTIAL, missingReqs };
  }
  missingReqs.push(`No existe ${API_TEST_FEATURE} ni configuración de Karate Labs API.`);
  return { status: STATUS_MISSING, missingReqs };
}

const NODE_HTTP_SERVER_DEPS: readonly string[] = [
  '"express"',
  '"fastify"',
  '"@nestjs/core"',
  '"koa"',
  '"hono"',
  '"@hapi/hapi"',
  '"polka"',
  '"restify"',
  '"next"',
  '"nuxt"',
  '"astro"',
  '"@remix-run/node"',
  '"@react-router/node"',
  '"@tanstack/react-start"',
  '"@tanstack/start"',
  '"@sveltejs/kit"',
];

const PYTHON_WEB_DEPS: readonly string[] = [
  'django',
  'flask',
  'starlette',
  'aiohttp',
  'tornado',
  'litestar',
  'sanic',
  'uvicorn',
  'gunicorn',
];

function hasHttpTestOrComposeEvidence(
  projectPath: string,
  files: readonly string[]
): boolean {
  const hasHttpTestFile = files.some(
    (f) =>
      f.endsWith('.feature') ||
      f.includes(LOCUSTFILE_PY) ||
      f.endsWith('.k6.js') ||
      f.endsWith('.k6.ts') ||
      f.includes('load-test.yml')
  );
  if (hasHttpTestFile) {
    return true;
  }
  const dockerCompose = readMergedConfigFiles(projectPath, files, [DOCKER_COMPOSE_QA]);
  return (
    dockerCompose.includes('karatelabs') ||
    dockerCompose.includes('karate:') ||
    dockerCompose.includes('locust') ||
    dockerCompose.includes('artillery') ||
    dockerCompose.includes('k6') ||
    dockerCompose.includes('zaproxy') ||
    dockerCompose.includes('zap:')
  );
}

function hasNodeHttpServerEvidence(
  projectPath: string,
  files: readonly string[]
): boolean {
  if (hasHttpTestOrComposeEvidence(projectPath, files)) {
    return true;
  }
  const hasRouteFile = files.some(
    (f) =>
      /(?:^|\/)(?:routers?|routes|controllers|server\/(?:api|routes))\//i.test(f) ||
      /\/route\.[cm]?[jt]sx?$/i.test(f)
  );
  if (hasRouteFile) {
    return true;
  }
  const pkgJson = readMergedConfigFiles(projectPath, files, [PACKAGE_JSON]).toLowerCase();
  return NODE_HTTP_SERVER_DEPS.some((dep) => pkgJson.includes(dep));
}

function hasPythonWebEvidence(
  projectPath: string,
  files: readonly string[]
): boolean {
  if (files.some((f) => /(?:^|\/)(?:urls|manage|wsgi|asgi)\.py$/i.test(f))) {
    return true;
  }
  const pyMeta = readMergedConfigFiles(projectPath, files, [
    PYPROJECT_TOML,
    'requirements.txt',
  ]).toLowerCase();
  return PYTHON_WEB_DEPS.some((dep) => pyMeta.includes(dep));
}

function resolveBackendApplicableStacks(
  projectPath: string,
  stacks: readonly StackName[],
  files: readonly string[],
  untestedApiCount = 0
): StackName[] {
  const applicable = BACKEND_STACKS.filter((s) => {
    if (!stacks.includes(s)) return false;
    if (s === 'node-backend') {
      return untestedApiCount > 0 || hasNodeHttpServerEvidence(projectPath, files);
    }
    return true;
  });
  if (stacks.includes('python') && hasPythonWebEvidence(projectPath, files)) {
    applicable.push('python');
  }
  return applicable;
}

const STACK_VIBE_RESCUE: StackName = 'vibe-rescue';

function resolveDastApplicableStacks(
  projectPath: string,
  stacks: readonly StackName[],
  files: readonly string[]
): StackName[] {
  const applicable = resolveBackendApplicableStacks(projectPath, stacks, files);
  for (const feStack of FRONTEND_STACKS) {
    if (stacks.includes(feStack) && !applicable.includes(feStack)) {
      applicable.push(feStack);
    }
  }
  if (stacks.includes(STACK_VIBE_RESCUE) && !applicable.includes(STACK_VIBE_RESCUE)) {
    applicable.push(STACK_VIBE_RESCUE);
  }
  return applicable;
}

export function evaluateLayer06BddApiKarate(
  projectPath: string,
  files: string[],
  stacks: StackName[],
  untestedApis: UntestedApiEndpoint[]
): PyramidLayerAudit {
  const applicable = resolveBackendApplicableStacks(projectPath, stacks, files, untestedApis.length);
  if (applicable.length === 0) {
    return {
      layer_number: 6,
      layer_id: 'L06_BDD_API_KARATE',
      layer_name: 'Pruebas BDD de Caja Negra de API (Karate Labs API)',
      status: STATUS_NOT_APPLICABLE,
      applicable_stacks: [],
      detected_evidence: [],
      missing_requirements: [],
      recommended_blueprint_files: [],
      make_target: MAKE_QA_BDD,
    };
  }

  const hasFeature = files.some(
    (f) => f.endsWith('.feature') && (f.includes(API_TEST_FEATURE) || f.includes('api.feature'))
  );
  const dockerCompose = readMergedConfigFiles(projectPath, files, [DOCKER_COMPOSE_QA]);
  const hasKarateService = dockerCompose.includes('karatelabs') || dockerCompose.includes('karate:');

  const detected: string[] = [];
  if (hasFeature) detected.push(`Escenarios BDD en ${API_TEST_FEATURE}`);
  if (hasKarateService) detected.push('Servicio Karate Labs en docker-compose.qa.yml');

  const { status, missingReqs } = determineBddApiStatus(
    hasFeature,
    hasKarateService,
    untestedApis.length
  );

  return {
    layer_number: 6,
    layer_id: 'L06_BDD_API_KARATE',
    layer_name: 'Pruebas BDD de Caja Negra de API (Karate Labs API)',
    status,
    applicable_stacks: applicable,
    detected_evidence: detected,
    missing_requirements: missingReqs,
    recommended_blueprint_files: [
      BP_FASTAPI_TEST_PROD,
      BP_FASTAPI_DOCKER_COMPOSE,
    ],
    make_target: MAKE_QA_BDD,
  };
}

function isOperationalMonitorView(file: string): boolean {
  const norm = file.replace(/\\/g, '/');
  const isMonitorFile =
    (/(?:views|pages)\//i.test(norm) && /\.(?:vue|tsx|jsx|svelte)$/i.test(norm)) ||
    /\.component\.ts$/i.test(norm) ||
    /(?:^|\/)app\/.*\/page\.[jt]sx?$/i.test(norm) ||
    /(?:^|\/)routes\/.*\/\+page\.svelte$/i.test(norm);
  if (!isMonitorFile) {
    return false;
  }
  return /(?:Dashboard|Noc|Wallboard|Monitor|Map|Console)/i.test(norm);
}

export function checkOperationalViewsDualRefresh(
  projectPath: string,
  files: string[]
): { applicable: boolean; passed: boolean } {
  const operationalViews = files.filter((f) => isOperationalMonitorView(f));
  if (operationalViews.length === 0) {
    return { applicable: false, passed: true };
  }

  for (const view of operationalViews) {
    const content = readFileContentSafe(projectPath, view);
    const hasAutoRefresh =
      content.includes('setInterval') ||
      content.includes('WebSocket');
    const hasManualRefresh =
      content.includes('Refrescar') ||
      content.includes('refresh=true') ||
      content.includes('handleRefresh') ||
      content.includes('onRefresh');
    if (!hasAutoRefresh || !hasManualRefresh) {
      return { applicable: true, passed: false };
    }
  }

  return { applicable: true, passed: true };
}

export interface LayerAugmentContext {
  readonly projectPath: string;
  readonly files: string[];
  readonly currentStatus: PyramidLayerStatus;
  readonly detected: string[];
  readonly missingReqs: string[];
}

function applyDualRefreshToLayer07(ctx: LayerAugmentContext): PyramidLayerStatus {
  const { projectPath, files, currentStatus, detected, missingReqs } = ctx;
  const dualRefresh = checkOperationalViewsDualRefresh(projectPath, files);
  if (!dualRefresh.applicable) {
    return currentStatus;
  }
  if (dualRefresh.passed) {
    detected.push(
      'Invariante de Refresco Dual (Auto + Manual [ 🔄 Refrescar ]) en vistas operativas'
    );
    return currentStatus;
  }
  missingReqs.push(
    'Vistas de monitoreo/dashboard detectadas sin Invariante de Refresco Dual (setInterval/WebSocket + botón manual [ 🔄 Refrescar ]).'
  );
  return currentStatus === STATUS_COVERED ? STATUS_PARTIAL : currentStatus;
}

function hasPlaywrightSpaL07Equivalence(projectPath: string, files: readonly string[]): boolean {
  const e2eSpecs = files.filter((f) => /e2e[\\/].*\.e2e\.(?:ts|mjs|js)$/.test(f));
  if (e2eSpecs.length === 0) {
    return false;
  }
  const pkgJson = readMergedConfigFiles(projectPath, files, [PACKAGE_JSON]);
  const hasAxeDep = pkgJson.includes('@axe-core/playwright');
  const combined = e2eSpecs.map((f) => readFileContentSafe(projectPath, f)).join('\n');
  const hasAxeUsage = hasAxeDep || /AxeBuilder|@axe-core\/playwright/.test(combined);
  const hasMultiViewport =
    /setViewportSize/.test(combined) ||
    (/375/.test(combined) && /768/.test(combined) && /1440|1280/.test(combined));
  return hasAxeUsage && hasMultiViewport;
}

export function evaluateLayer07BddUiKarate(
  projectPath: string,
  files: string[],
  stacks: StackName[],
  untestedViews: UntestedUiView[]
): PyramidLayerAudit {
  const applicable = FRONTEND_STACKS.filter((s) => stacks.includes(s));
  if (applicable.length === 0) {
    return {
      layer_number: 7,
      layer_id: 'L07_BDD_UI_KARATE',
      layer_name: 'Pruebas BDD de Flujos de Negocio en UI (Karate Labs UI)',
      status: STATUS_NOT_APPLICABLE,
      applicable_stacks: [],
      detected_evidence: [],
      missing_requirements: [],
      recommended_blueprint_files: [],
      make_target: MAKE_QA_BDD,
    };
  }

  const hasUiFeature = files.some(
    (f) => f.endsWith('.feature') && f.includes(UI_BUSINESS_FLOW_FEATURE)
  );
  const hasSpaPlaywrightEquiv = !hasUiFeature && hasPlaywrightSpaL07Equivalence(projectPath, files);
  const hasBddUiCoverage = hasUiFeature || hasSpaPlaywrightEquiv;

  const hasResilienceE2e = files.some((f) => /resilience\.(?:e2e|spec)\.[cm]?[jt]sx?$/i.test(f));
  const detected: string[] = [];
  if (hasUiFeature) detected.push(`Escenarios BDD UI en ${UI_BUSINESS_FLOW_FEATURE}`);
  if (hasSpaPlaywrightEquiv) {
    detected.push('Equivalencia SPA L07: Playwright Screenplay multi-viewport + @axe-core/playwright');
  }
  if (hasResilienceE2e) {
    detected.push('Resiliencia cliente/offline y red degradada 503 (resilience.e2e.ts)');
  }

  let status: PyramidLayerStatus = STATUS_MISSING;
  const missingReqs: string[] = [];

  if (hasBddUiCoverage && untestedViews.length === 0) {
    status = STATUS_COVERED;
  } else if (hasBddUiCoverage) {
    status = STATUS_PARTIAL;
    missingReqs.push(`${untestedViews.length} vistas UI carecen de cobertura de flujo BDD/E2E.`);
  } else {
    missingReqs.push(
      `No existe ${UI_BUSINESS_FLOW_FEATURE} ni suite Playwright Screenplay multi-viewport + Axe para validar flujos de usuario.`
    );
  }

  status = applyDualRefreshToLayer07({
    projectPath,
    files,
    currentStatus: status,
    detected,
    missingReqs,
  });

  return {
    layer_number: 7,
    layer_id: 'L07_BDD_UI_KARATE',
    layer_name: 'Pruebas BDD de Flujos de Negocio en UI (Karate Labs UI)',
    status,
    applicable_stacks: applicable,
    detected_evidence: detected,
    missing_requirements: missingReqs,
    recommended_blueprint_files: [`vue3/test/${UI_BUSINESS_FLOW_FEATURE}`],
    make_target: MAKE_QA_BDD,
  };
}

function detectPolyglotMutationTools(
  projectPath: string,
  files: readonly string[],
  makefile: string
): string[] {
  const javaBuild = readMergedConfigFiles(projectPath, files, ['pom.xml', 'build.gradle', 'build.gradle.kts']);
  const hits: ReadonlyArray<readonly [boolean, string]> = [
    [files.some((f) => f.endsWith('stryker-config.json')), 'Stryker.NET configurado (stryker-config.json)'],
    [javaBuild.includes('pitest') || makefile.includes('pitest'), 'PITest configurado (Java)'],
    [makefile.includes('gremlins') || files.some((f) => f.includes('gremlins')), 'gremlins configurado (Go)'],
    [files.some((f) => f.endsWith('mutation_test.xml')) || makefile.includes('mutation_test'), 'mutation_test configurado (Flutter)'],
    [makefile.includes('cargo mutants') || files.some((f) => f.endsWith('mutants.toml')), 'cargo-mutants configurado (Rust)'],
  ];
  return hits.filter(([ok]) => ok).map(([, label]) => label);
}

function detectMutationCapabilities(
  projectPath: string,
  files: string[]
): { hasTool: boolean; hasTarget: boolean; detected: string[] } {
  const pyproject = readMergedConfigFiles(projectPath, files, [PYPROJECT_TOML]);
  const pkgJson = readMergedConfigFiles(projectPath, files, [PACKAGE_JSON]);
  const makefile = readMergedConfigFiles(projectPath, files, [MAKEFILE_NAME]);
  const composer = readMergedConfigFiles(projectPath, files, [COMPOSER_JSON]);

  const hasMutmut = pyproject.includes('mutmut');
  const hasStryker = pkgJson.includes('stryker') || files.some((f) => f.includes('stryker.conf.json'));
  const hasInfection =
    composer.includes('infection') ||
    files.some((f) => f.includes('infection.json5') || f.includes('infection.json'));
  const polyglotTools = detectPolyglotMutationTools(projectPath, files, makefile);
  const hasTarget = makefile.includes('qa-mutation');
  const hasTool = hasMutmut || hasStryker || hasInfection || polyglotTools.length > 0;

  const detected: string[] = [];
  if (hasMutmut) detected.push('Mutmut configurado en pyproject.toml');
  if (hasStryker) detected.push('Stryker configurado en package.json');
  if (hasInfection) detected.push('Infection configurado en composer.json/infection.json5');
  detected.push(...polyglotTools);
  if (hasTarget) detected.push('Target qa-mutation en Makefile');

  return { hasTool, hasTarget, detected };
}

interface MutationScopeRatio {
  matched: number;
  total: number;
  ratio: number;
}

const MIN_SOURCES_FOR_MUTATION_SCOPE_CHECK = 4;
const MIN_MUTATION_SCOPE_RATIO = 0.3;

function isProductionSourceForMutation(file: string): boolean {
  const norm = file.replace(/\\/g, '/');
  if (!/(?:^|\/)src\//.test(norm)) {
    return false;
  }
  if (!/\.(?:py|ts|tsx|js|jsx|mjs|vue)$/i.test(norm)) {
    return false;
  }
  return !(
    /(?:^|\/)(?:tests?|__tests__|e2e|examples|scenarios)\//i.test(norm) ||
    /\.(?:test|spec|unit|int|e2e|d)\.[a-z0-9]+$/i.test(norm) ||
    norm.endsWith('/__init__.py')
  );
}

function prefixWithConfigDir(configFile: string, rawPattern: string): string {
  const cleaned = rawPattern.replace(/\\/g, '/').replace(/^\.\//, '');
  const dir = configFile.includes('/') ? configFile.slice(0, configFile.lastIndexOf('/')) : '';
  return dir ? `${dir}/${cleaned}` : cleaned;
}

function parseStrykerMutateEntries(content: string): string[] {
  try {
    const parsed = JSON.parse(content) as { mutate?: unknown };
    if (!Array.isArray(parsed.mutate)) {
      return [];
    }
    return parsed.mutate.filter(
      (item): item is string => typeof item === 'string' && !item.startsWith('!')
    );
  } catch {
    return [];
  }
}

function extractStrykerPositivePatterns(
  projectPath: string,
  files: readonly string[]
): string[] {
  const patterns: string[] = [];
  for (const rel of files) {
    if (isNestedExamplePath(rel) || !rel.endsWith('stryker.conf.json')) {
      continue;
    }
    const content = readFileContentSafe(projectPath, rel);
    for (const item of parseStrykerMutateEntries(content)) {
      patterns.push(prefixWithConfigDir(rel, item));
    }
  }
  return patterns;
}

function parseTomlStringList(block: string): string[] {
  const values: string[] = [];
  let idx = 0;
  while (idx < block.length) {
    const quote = block[idx];
    if (quote !== '"' && quote !== "'") {
      idx += 1;
      continue;
    }
    const end = block.indexOf(quote, idx + 1);
    if (end === -1) {
      break;
    }
    const val = block.slice(idx + 1, end).trim();
    if (val) {
      values.push(val);
    }
    idx = end + 1;
  }
  return values;
}

function extractTomlListForKey(content: string, key: string): string[] {
  const keyIdx = content.indexOf(key);
  if (keyIdx === -1) {
    return [];
  }
  const openBracket = content.indexOf('[', keyIdx);
  const closeBracket = openBracket === -1 ? -1 : content.indexOf(']', openBracket + 1);
  if (openBracket === -1 || closeBracket === -1) {
    return [];
  }
  return parseTomlStringList(content.slice(openBracket + 1, closeBracket));
}

function extractMutmutScopes(
  projectPath: string,
  files: readonly string[]
): { includes: string[]; excludes: string[] } {
  const includes: string[] = [];
  const excludes: string[] = [];
  for (const rel of files) {
    if (isNestedExamplePath(rel) || !rel.endsWith(PYPROJECT_TOML)) {
      continue;
    }
    const content = readFileContentSafe(projectPath, rel);
    const rawInc = [
      ...extractTomlListForKey(content, 'paths_to_mutate'),
      ...extractTomlListForKey(content, 'source_paths'),
    ];
    for (const item of rawInc) {
      includes.push(prefixWithConfigDir(rel, item));
    }
    for (const item of extractTomlListForKey(content, 'do_not_mutate')) {
      excludes.push(prefixWithConfigDir(rel, item));
    }
  }
  return { includes, excludes };
}

function matchesMutationPattern(file: string, pattern: string): boolean {
  const starIdx = pattern.indexOf('*');
  if (starIdx !== -1) {
    const prefix = pattern.slice(0, starIdx);
    if (!file.startsWith(prefix)) {
      return false;
    }
    const lastDot = pattern.lastIndexOf('.');
    const lastStar = pattern.lastIndexOf('*');
    if (lastDot > lastStar) {
      return file.endsWith(pattern.slice(lastDot));
    }
    return true;
  }
  const normalized = pattern.endsWith('/') ? pattern.slice(0, -1) : pattern;
  return file === normalized || file.startsWith(`${normalized}/`);
}

function evaluateMutationScopeRatio(
  projectPath: string,
  files: readonly string[]
): MutationScopeRatio | null {
  const mutmut = extractMutmutScopes(projectPath, files);
  const patterns = [...extractStrykerPositivePatterns(projectPath, files), ...mutmut.includes];
  if (patterns.length === 0) {
    return null;
  }
  const sources = files
    .filter((f) => !isNestedExamplePath(f) && isProductionSourceForMutation(f))
    .map((f) => f.replace(/\\/g, '/'));
  if (sources.length < MIN_SOURCES_FOR_MUTATION_SCOPE_CHECK) {
    return null;
  }
  const matched = sources.filter(
    (src) =>
      patterns.some((pat) => matchesMutationPattern(src, pat)) &&
      !mutmut.excludes.some((ex) => matchesMutationPattern(src, ex))
  ).length;
  return { matched, total: sources.length, ratio: matched / sources.length };
}

function determineMutationStatus(
  hasTool: boolean,
  hasTarget: boolean,
  scopeRatio: MutationScopeRatio | null
): { status: PyramidLayerStatus; missingReqs: string[] } {
  if (hasTool && hasTarget) {
    if (scopeRatio && scopeRatio.ratio < MIN_MUTATION_SCOPE_RATIO) {
      return {
        status: STATUS_PARTIAL,
        missingReqs: [
          `Cobertura de mutación L08 insuficiente (${scopeRatio.matched}/${scopeRatio.total} archivos fuente < 30%): amplía paths_to_mutate/mutate.`,
        ],
      };
    }
    return { status: STATUS_COVERED, missingReqs: [] };
  }
  if (hasTool || hasTarget) {
    const missingReqs: string[] = [];
    if (!hasTarget) missingReqs.push('Falta target qa-mutation en Makefile.');
    if (!hasTool) missingReqs.push('Falta configuración de mutmut o stryker.');
    return { status: STATUS_PARTIAL, missingReqs };
  }
  return {
    status: STATUS_MISSING,
    missingReqs: ['Sin configuración ni herramienta de pruebas de mutación.'],
  };
}

export function evaluateLayer08Mutation(
  projectPath: string,
  files: string[],
  stacks: StackName[]
): PyramidLayerAudit {
  const applicable = CODE_STACKS.filter((s) => stacks.includes(s));
  if (applicable.length === 0) {
    return {
      layer_number: 8,
      layer_id: 'L08_MUTATION_TESTING',
      layer_name: 'Pruebas de Mutación (Mutmut / Stryker)',
      status: STATUS_NOT_APPLICABLE,
      applicable_stacks: [],
      detected_evidence: [],
      missing_requirements: [],
      recommended_blueprint_files: [],
      make_target: MAKE_QA_MUTATION,
    };
  }

  const { hasTool, hasTarget, detected } = detectMutationCapabilities(projectPath, files);
  const scopeRatio = hasTool && hasTarget ? evaluateMutationScopeRatio(projectPath, files) : null;
  if (scopeRatio) {
    detected.push(
      `Alcance L08 medido: ${scopeRatio.matched}/${scopeRatio.total} archivos fuente (${Math.round(scopeRatio.ratio * 100)}%)`
    );
  }
  const { status, missingReqs } = determineMutationStatus(hasTool, hasTarget, scopeRatio);

  return {
    layer_number: 8,
    layer_id: 'L08_MUTATION_TESTING',
    layer_name: 'Pruebas de Mutación (Mutmut / Stryker)',
    status,
    applicable_stacks: applicable,
    detected_evidence: detected,
    missing_requirements: missingReqs,
    recommended_blueprint_files: [BP_FASTAPI_PYPROJECT, BP_VUE3_STRYKER],
    make_target: MAKE_QA_MUTATION,
  };
}

function collectLayer09Signals(
  projectPath: string,
  prodFiles: readonly string[]
): { hasA11yTest: boolean; hasLighthouserc: boolean; hasAxe: boolean; detected: string[] } {
  const a11yFilePaths = prodFiles.filter(
    (f) => f.includes(ACCESSIBILITY_E2E) || (f.includes('e2e/') && f.includes('accessibility'))
  );
  const hasA11yTest = a11yFilePaths.length > 0;
  const hasLighthouserc = prodFiles.some(
    (f) => f.includes(LIGHTHOUSERC_JS) || f.includes(LIGHTHOUSERC_LEGACY_JS) || f.includes('lighthouserc.json')
  );
  const pkgJson = readMergedConfigFiles(projectPath, [...prodFiles], [PACKAGE_JSON]);
  const hasAxe = pkgJson.includes('@axe-core/playwright');
  const a11yMerged = a11yFilePaths
    .slice(0, 6)
    .map((f) => readFileContentSafe(projectPath, f))
    .join('\n');
  const detected: string[] = [];
  if (hasA11yTest) detected.push(`Suite de accesibilidad ${ACCESSIBILITY_E2E}`);
  if (hasLighthouserc) detected.push(`Configuración ${LIGHTHOUSERC_JS}`);
  if (hasAxe) detected.push('Dependencia @axe-core/playwright instalada');
  if (/toHaveScreenshot\s*\(/.test(a11yMerged) && /animations\s*:\s*['"]disabled['"]/.test(a11yMerged)) {
    detected.push('VRT determinista offline ($0 toHaveScreenshot + animations:disabled)');
  }
  if (/wcag22aa|reducedMotion|forcedColors|320/.test(a11yMerged)) {
    detected.push('WCAG 2.2 AA / Reflow 200% / reducedMotion verificados');
  }
  if (
    /vue-i18n|i18next|react-intl|next-intl|@nuxtjs\/i18n|@angular\/localize/i.test(pkgJson) &&
    /qps-ploc|dir\s*=\s*['"]rtl['"]|ar-SA|he-IL/i.test(a11yMerged)
  ) {
    detected.push('Cobertura condicional i18n/pseudo-loc (qps-ploc)/RTL verificada');
  }
  return { hasA11yTest, hasLighthouserc, hasAxe, detected };
}

export function evaluateLayer09A11yLighthouse(
  projectPath: string,
  files: string[],
  stacks: StackName[]
): PyramidLayerAudit {
  const applicable = FRONTEND_STACKS.filter((s) => stacks.includes(s));
  const staticDocsSite = applicable.length === 0 && hasStaticDocsSite(files);
  if (applicable.length === 0 && !staticDocsSite) {
    return {
      layer_number: 9,
      layer_id: 'L09_A11Y_WCAG_LIGHTHOUSE_GEOMETRY',
      layer_name: 'Accesibilidad WCAG 2.1 AA, Geometría Anti-JSDOM y Lighthouse CI',
      status: STATUS_NOT_APPLICABLE,
      applicable_stacks: [],
      detected_evidence: [],
      missing_requirements: [],
      recommended_blueprint_files: [],
      make_target: MAKE_QA_E2E,
    };
  }

  const effectiveApplicable: StackName[] =
    applicable.length > 0 ? applicable : [...stacks];
  const prodFiles = files.filter((f) => !isNestedExamplePath(f));
  const { hasA11yTest, hasLighthouserc, hasAxe, detected } = collectLayer09Signals(
    projectPath,
    prodFiles
  );
  if (staticDocsSite) {
    detected.push('Sitio estático de documentación detectado (website/ + _headers o zensical.toml/mkdocs.yml)');
  }

  let status: PyramidLayerStatus = STATUS_MISSING;
  const missingReqs: string[] = [];

  if (hasA11yTest && hasLighthouserc && hasAxe) {
    status = STATUS_COVERED;
  } else if (hasA11yTest || hasLighthouserc || hasAxe) {
    status = STATUS_PARTIAL;
    if (!hasA11yTest) missingReqs.push(`Falta archivo e2e/${ACCESSIBILITY_E2E}.`);
    if (!hasLighthouserc) missingReqs.push(`Falta archivo de configuración ${LIGHTHOUSERC_JS}.`);
    if (!hasAxe) missingReqs.push('Falta instalar @axe-core/playwright.');
  } else {
    missingReqs.push('Sin pruebas de accesibilidad WCAG ni Lighthouse CI.');
  }

  return {
    layer_number: 9,
    layer_id: 'L09_A11Y_WCAG_LIGHTHOUSE_GEOMETRY',
    layer_name: 'Accesibilidad WCAG 2.1 AA, Geometría Anti-JSDOM y Lighthouse CI',
    status,
    applicable_stacks: effectiveApplicable,
    detected_evidence: detected,
    missing_requirements: missingReqs,
    recommended_blueprint_files: [
      `vue3/e2e/${ACCESSIBILITY_E2E}`,
      `vue3/${LIGHTHOUSERC_JS}.example`,
    ],
    make_target: MAKE_QA_E2E,
  };
}

function determinePerfLoadStatus(
  hasFile: boolean,
  hasDockerService: boolean,
  hasMakeTarget: boolean
): { status: PyramidLayerStatus; missingReqs: string[] } {
  const missingReqs: string[] = [];
  if (hasFile && hasDockerService && hasMakeTarget) {
    return { status: STATUS_COVERED, missingReqs };
  }
  if (hasFile || hasDockerService || hasMakeTarget) {
    if (!hasFile) missingReqs.push(`Falta ${LOCUSTFILE_PY} o escenario Artillery.`);
    if (!hasDockerService) missingReqs.push('Falta servicio de carga en docker-compose.qa.yml.');
    if (!hasMakeTarget) missingReqs.push('Falta target qa-perf en Makefile.');
    return { status: STATUS_PARTIAL, missingReqs };
  }
  missingReqs.push('Sin pruebas de carga ni concurrencia.');
  return { status: STATUS_MISSING, missingReqs };
}

export function evaluateLayer10PerfLoad(
  projectPath: string,
  files: string[],
  stacks: StackName[]
): PyramidLayerAudit {
  const applicable = resolveBackendApplicableStacks(projectPath, stacks, files);
  if (applicable.length === 0) {
    return {
      layer_number: 10,
      layer_id: 'L10_PERF_LOAD_STRESS',
      layer_name: 'Pruebas de Rendimiento, Concurrencia y Estrés (Locust / Artillery)',
      status: STATUS_NOT_APPLICABLE,
      applicable_stacks: [],
      detected_evidence: [],
      missing_requirements: [],
      recommended_blueprint_files: [],
      make_target: MAKE_QA_PERF,
    };
  }

  const hasLocust = files.some((f) => f.includes(LOCUSTFILE_PY));
  const hasArtillery = files.some((f) => f.includes('load-test.yml') || f.includes('artillery'));
  const hasK6 = files.some((f) => f.endsWith('.k6.js') || f.endsWith('.k6.ts'));
  const dockerCompose = readMergedConfigFiles(projectPath, files, [DOCKER_COMPOSE_QA]);
  const makefile = readMergedConfigFiles(projectPath, files, [MAKEFILE_NAME]);

  const hasDockerService =
    dockerCompose.includes('locust') ||
    dockerCompose.includes('artillery') ||
    dockerCompose.includes('k6');
  const hasMakeTarget =
    makefile.includes('qa-perf') ||
    makefile.includes('qa-load') ||
    makefile.includes('qa-stress');
  const hasFile = hasLocust || hasArtillery || hasK6;

  const detected: string[] = [];
  if (hasLocust) detected.push(`Archivo de carga ${LOCUSTFILE_PY}`);
  if (hasArtillery) detected.push('Escenario Artillery load-test.yml');
  if (hasK6) detected.push('Escenario de carga k6 (*.k6.js)');
  if (hasDockerService) detected.push('Servicio de carga en docker-compose.qa.yml');
  if (hasMakeTarget) detected.push('Target qa-perf/qa-load/qa-stress en Makefile');

  const { status, missingReqs } = determinePerfLoadStatus(
    hasFile,
    hasDockerService,
    hasMakeTarget
  );

  return {
    layer_number: 10,
    layer_id: 'L10_PERF_LOAD_STRESS',
    layer_name: 'Pruebas de Rendimiento, Concurrencia y Estrés (Locust / Artillery)',
    status,
    applicable_stacks: applicable,
    detected_evidence: detected,
    missing_requirements: missingReqs,
    recommended_blueprint_files: [`fastapi/${LOCUSTFILE_PY}.example`],
    make_target: MAKE_QA_PERF,
  };
}

function determineDastZapStatus(
  hasZap: boolean,
  hasMakeTarget: boolean,
  hasOshpEvidence: boolean
): { status: PyramidLayerStatus; missingReqs: string[] } {
  const missingReqs: string[] = [];
  if (hasZap && hasMakeTarget && hasOshpEvidence) {
    return { status: STATUS_COVERED, missingReqs };
  }
  if (hasZap || hasMakeTarget || hasOshpEvidence) {
    if (!hasZap) missingReqs.push('Falta servicio zap en docker-compose.qa.yml.');
    if (!hasMakeTarget) missingReqs.push('Falta target qa-dast en Makefile.');
    if (!hasOshpEvidence) missingReqs.push('Falta verificación de cabeceras de seguridad OWASP OSHP.');
    return { status: STATUS_PARTIAL, missingReqs };
  }
  missingReqs.push('Sin escaneo DAST OWASP ZAP ni pruebas de cabeceras OSHP.');
  return { status: STATUS_MISSING, missingReqs };
}

export function evaluateLayer11DastZap(
  projectPath: string,
  files: string[],
  stacks: StackName[]
): PyramidLayerAudit {
  const applicable = resolveDastApplicableStacks(projectPath, stacks, files);
  const staticDocsSite = applicable.length === 0 && hasStaticDocsSite(files);
  if (applicable.length === 0 && !staticDocsSite) {
    return {
      layer_number: 11,
      layer_id: 'L11_DAST_OWASP_ZAP_OSHP',
      layer_name: 'Seguridad Dinámica DAST (OWASP ZAP) y Cabeceras OSHP',
      status: STATUS_NOT_APPLICABLE,
      applicable_stacks: [],
      detected_evidence: [],
      missing_requirements: [],
      recommended_blueprint_files: [],
      make_target: MAKE_QA_DAST,
    };
  }

  const effectiveApplicable: StackName[] =
    applicable.length > 0 ? applicable : [...stacks];
  const dockerCompose = readMergedConfigFiles(projectPath, files, [DOCKER_COMPOSE_QA]);
  const makefile = readMergedConfigFiles(projectPath, files, [MAKEFILE_NAME]);

  const hasZap = dockerCompose.includes('zap') || dockerCompose.includes('zaproxy');
  const hasEdgeAudit =
    staticDocsSite &&
    (files.some((f) => /(?:^|\/)audit-edge\.sh$/.test(f)) || /qa-edge|audit-edge/.test(makefile));
  const hasMakeTarget = makefile.includes('qa-dast') || hasEdgeAudit;
  const oshpTokens = [
    'Content-Security-Policy',
    'Strict-Transport-Security',
    'X-Content-Type-Options',
    'helmet(',
    'SecurityMiddleware',
    'UseHsts(',
  ];
  const hasOshpEvidence = files.some((f) => {
    if (isDocLikeFile(f) || isVendoredAgentsScript(f)) return false;
    const content = readFileContentSafe(projectPath, f);
    return oshpTokens.some((tok) => content.includes(tok));
  });

  const detected: string[] = [];
  if (staticDocsSite) {
    detected.push('Sitio estático de documentación detectado (website/ + _headers o zensical.toml/mkdocs.yml)');
  }
  if (hasZap) detected.push('Contenedor OWASP ZAP en docker-compose.qa.yml');
  if (hasEdgeAudit) detected.push('Auditoría de cabeceras de borde (audit-edge.sh / qa-edge)');
  if (hasMakeTarget) detected.push('Target qa-dast/qa-edge en Makefile');
  if (hasOshpEvidence) detected.push('Cabeceras OSHP en código/configuración (_headers/middleware)');

  const { status, missingReqs } = determineDastZapStatus(
    hasZap || hasEdgeAudit,
    hasMakeTarget,
    hasOshpEvidence
  );

  return {
    layer_number: 11,
    layer_id: 'L11_DAST_OWASP_ZAP_OSHP',
    layer_name: 'Seguridad Dinámica DAST (OWASP ZAP) y Cabeceras OSHP',
    status,
    applicable_stacks: effectiveApplicable,
    detected_evidence: detected,
    missing_requirements: missingReqs,
    recommended_blueprint_files: [BP_FASTAPI_DOCKER_COMPOSE],
    make_target: MAKE_QA_DAST,
  };
}

function detectMetricsInstrumentation(projectPath: string, files: string[]): boolean {
  return files.some((f) => {
    if (isDocLikeFile(f) || isVendoredAgentsScript(f)) return false;
    const text = readFileContentSafe(projectPath, f);
    return text.includes('/metrics') || text.includes('Pushgateway') || text.includes('prometheus');
  });
}

function determineChaosStatus(
  hasMetrics: boolean,
  hasChaosProxy: boolean,
  hasMakeTarget: boolean
): { status: PyramidLayerStatus; missingReqs: string[] } {
  const missingReqs: string[] = [];
  if (hasMetrics && hasChaosProxy && hasMakeTarget) {
    return { status: STATUS_COVERED, missingReqs };
  }
  if (hasMetrics || hasChaosProxy || hasMakeTarget) {
    if (!hasMetrics) missingReqs.push('Falta instrumentación de telemetría RED (/metrics o Pushgateway).');
    if (!hasChaosProxy) {
      missingReqs.push(`Falta servicio chaos-proxy (socketless_chaos_proxy.py) en ${DOCKER_COMPOSE_CHAOS_EXAMPLE}.`);
    }
    if (!hasMakeTarget) missingReqs.push('Falta target qa-chaos en Makefile.');
    return { status: STATUS_PARTIAL, missingReqs };
  }
  missingReqs.push('Sin telemetría RED ni inyección de caos Socketless (chaos-proxy).');
  return { status: STATUS_MISSING, missingReqs };
}

export function evaluateLayer12ChaosRed(
  projectPath: string,
  files: string[],
  stacks: StackName[]
): PyramidLayerAudit {
  const applicable = ALL_STACKS.filter((s) => stacks.includes(s));
  if (applicable.length === 0) {
    return {
      layer_number: 12,
      layer_id: 'L12_CHAOS_RED_OBSERVABILITY',
      layer_name: 'Ingeniería del Caos Socketless, Telemetría RED y Trazas OTel (L12)',
      status: STATUS_NOT_APPLICABLE,
      applicable_stacks: [],
      detected_evidence: [],
      missing_requirements: [],
      recommended_blueprint_files: [],
      make_target: MAKE_QA_CHAOS,
    };
  }

  const dockerCompose = readMergedConfigFiles(projectPath, files, [DOCKER_COMPOSE_QA]);
  const chaosCompose = readMergedConfigFiles(projectPath, files, [
    DOCKER_COMPOSE_CHAOS,
    DOCKER_COMPOSE_CHAOS_EXAMPLE,
  ]);
  const makefile = readMergedConfigFiles(projectPath, files, [MAKEFILE_NAME]);

  const hasChaosProxy =
    /chaos-proxy|socketless_chaos_proxy|toxiproxy|pumba/i.test(
      `${dockerCompose}\n${chaosCompose}`
    );
  const hasMakeTarget = makefile.includes('qa-chaos');
  const hasMetrics = detectMetricsInstrumentation(projectPath, files);
  const hasOtelSpans = files
    .filter((f) => !isVendoredAgentsScript(f) && /(?:tests?|spec)\//i.test(f))
    .slice(0, 60)
    .some((f) =>
      /InMemorySpanExporter|traceparent|opentelemetry/i.test(readFileContentSafe(projectPath, f))
    );

  const detected: string[] = [];
  if (hasMetrics) detected.push('Instrumentación de métricas RED (Prometheus/Pushgateway)');
  if (hasChaosProxy) detected.push(`Inyección de caos Socketless/Proxy en ${DOCKER_COMPOSE_CHAOS_EXAMPLE}`);
  if (hasOtelSpans) detected.push('Aserciones OpenTelemetry Trace-Based (InMemorySpanExporter/traceparent)');
  if (hasMakeTarget) detected.push('Target qa-chaos en Makefile');

  const { status, missingReqs } = determineChaosStatus(hasMetrics, hasChaosProxy, hasMakeTarget);

  return {
    layer_number: 12,
    layer_id: 'L12_CHAOS_RED_OBSERVABILITY',
    layer_name: 'Ingeniería del Caos Socketless, Telemetría RED y Trazas OTel (L12)',
    status,
    applicable_stacks: ALL_STACKS.filter((s) => stacks.includes(s)),
    detected_evidence: detected,
    missing_requirements: missingReqs,
    recommended_blueprint_files: [BP_FASTAPI_DOCKER_COMPOSE_CHAOS],
    make_target: MAKE_QA_CHAOS,
  };
}

