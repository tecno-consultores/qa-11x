// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as path from 'node:path';
import type {
  OrphanSourceFile,
  StackName,
  UntestedApiEndpoint,
  UntestedUiView,
} from '../../types.js';
import { extractFastifyRoutesWithHandled } from '../certifyFastifyParity.js';
import { pickAt } from '../../utils/diagnosticFormatter.js';
import {
  POLYGLOT_CS_JVM_TEST_RE,
  STACK_BASH_SCRIPTS,
  STACK_DOTNET,
  STACK_FASTAPI,
  STACK_FLUTTER,
  STACK_GO,
  STACK_IAC,
  STACK_JAVA,
  STACK_NODE_BACKEND,
  STACK_AI_EVALS,
  STACK_MOBILE_APPIUM,
  STACK_PHP,
  STACK_PYTHON,
  STACK_REACT_FRONTEND,
  STACK_RUST,
  STACK_VIBE_RESCUE,
  STACK_VUE3,
  readFileContentSafe,
} from './shared.js';

// ============================================================================
// 🔍 Descubrimiento de Archivos Huérfanos sin Pruebas Unitarias
// ============================================================================

const NON_SOURCE_MARKERS = [
  '.unit.',
  '.spec.',
  '.test.',
  '.e2e.',
  '.config.',
  'wdio.conf.',
] as const;
const NON_SOURCE_SUFFIXES = [
  '.bats',
  '.d.ts',
  'vite-env.d.ts',
  '.tftest.hcl',
  '.tftest.json',
  '_test.rego',
] as const;
const IGNORED_ENTRYPOINTS = new Set([
  '__init__.py',
  'main.py',
  'main.ts',
  'index.ts',
  'index.js',
  'types.ts',
  'app.py',
  'app.ts',
  'setup.py',
  'manage.py',
  'wsgi.py',
  'asgi.py',
  'apps.py',
  'admin.py',
  'layout.tsx',
  'layout.jsx',
  'loading.tsx',
  'error.tsx',
  'not-found.tsx',
  '+layout.svelte',
  '+error.svelte',
  'app.vue',
  'error.vue',
  'limpieza.sh',
  'instalar-hooks.sh',
  'verify-v2.sh',
  'Program.cs',
  'main.go',
  'main.dart',
  'main.rs',
  'lib.rs',
  'mod.rs',
  'Application.java',
]);
const VENDORED_CONSUMER_QA11X_SCRIPTS = new Set([
  'scripts/actualizar-grafos-graphify.sh',
  'scripts/audit-edge.sh',
  'scripts/auditar-infra.sh',
  'scripts/auditar-pagespeed.sh',
  'scripts/generar-sbom-cyclonedx.sh',
  'scripts/install-skill.sh',
  'scripts/limpieza.sh',
  'scripts/verificar-secretos.sh',
]);
const SOURCE_DIR_PREFIXES = [
  'src/',
  'app/',
  'scripts/',
  'lib/',
  'pkg/',
  'internal/',
  'cmd/',
  'Services/',
  'Controllers/',
  'Domain/',
] as const;

const UNIT_OR_BATS_TEST_PATTERNS: readonly RegExp[] = [
  /\.(?:unit|spec|test)\.[a-z0-9]+$/i,
  /\.bats$/i,
  /(?:Test|(?:^|[/_-])test)\.php$/,
  /(?:^|\/)test_[^/]+\.php$/i,
  /_test\.(?:py|go|dart|rs|rego)$/i,
  /\.tftest\.(?:hcl|json)$/i,
  /(?:^|\/)test_[^/]+\.py$/i,
  POLYGLOT_CS_JVM_TEST_RE,
];

const NON_PROD_SUBDIR_PATTERNS: readonly RegExp[] = [
  /(?:^|\/)(?:tests?|__tests__|__mocks__|__fixtures__|e2e|fixtures|testdata|testfixtures|scenarios)\//i,
  /(?:^|\/)(?:androidtests?|(?:integration|functional)[-_]?tests?|src\/it)\//i,
  /(?:^|\/)[^/]+\.(?:unit|integration|functional)?tests?\//i,
];
const JAVA_IT_TEST_RE = /IT(?:Case)?\.(?:java|kt)$/;

function isUnitOrBatsTestFile(relPath: string): boolean {
  const norm = relPath.replace(/\\/g, '/');
  if (norm.toLowerCase().includes('.e2e.') || /(?:^|\/)e2e\//i.test(norm)) return false;
  return UNIT_OR_BATS_TEST_PATTERNS.some((re) => re.test(norm));
}

function isNonProductionCandidate(relPath: string): boolean {
  const norm = relPath.replace(/\\/g, '/');
  const lower = norm.toLowerCase();
  if (lower.endsWith('.example') || lower.startsWith('docs/') || lower.includes('/docs/')) {
    return true;
  }
  return (
    NON_PROD_SUBDIR_PATTERNS.some((re) => re.test(norm)) ||
    lower.includes('.e2e.') ||
    JAVA_IT_TEST_RE.test(norm) ||
    isUnitOrBatsTestFile(norm)
  );
}

function isSourceCandidate(file: string, isUpstreamRepo = false): boolean {
  const norm = file.replace(/\\/g, '/');
  if (
    norm.startsWith('.agents/') ||
    isNonProductionCandidate(norm) ||
    NON_SOURCE_MARKERS.some((m) => norm.includes(m)) ||
    NON_SOURCE_SUFFIXES.some((s) => norm.endsWith(s)) ||
    IGNORED_ENTRYPOINTS.has(path.basename(norm)) ||
    /(?:^|\/)layouts\/[^/]+\.(?:vue|astro)$/i.test(norm) ||
    (!isUpstreamRepo && VENDORED_CONSUMER_QA11X_SCRIPTS.has(norm))
  ) {
    return false;
  }
  return (
    SOURCE_DIR_PREFIXES.some((p) => norm.startsWith(p)) ||
    norm.includes('/src/') ||
    norm.includes('/app/') ||
    norm.endsWith('.sh')
  );
}

function hasPythonUnitTest(files: string[], baseName: string): boolean {
  const lower = baseName.toLowerCase();
  const snake = lower.replace(/-/g, '_');
  return files.some((f) => {
    const fl = f.toLowerCase();
    if (!fl.endsWith('.py')) return false;
    return (
      fl.includes(`test_${lower}`) ||
      fl.includes(`test_${snake}`) ||
      fl.includes(`${lower}.unit`) ||
      fl.includes(`${snake}.unit`) ||
      fl.includes(`${lower}_test`) ||
      fl.includes(`${snake}_test`)
    );
  });
}

function hasNodeUnitTest(files: string[], baseName: string): boolean {
  const lower = baseName.toLowerCase();
  return files.some((f) => {
    const fl = f.toLowerCase();
    return (
      (fl.includes('.unit.') || fl.includes('.spec.') || fl.includes('.test.')) &&
      (fl.includes(`/${lower}.`) ||
        fl.includes(`__tests__/${lower}.`) ||
        fl.includes(`tests/${lower}.`) ||
        fl.includes(`test_${lower}.`))
    );
  });
}

function hasBashUnitTest(files: string[], baseName: string): boolean {
  const cleanBase = baseName.replace(/\.sh$/, '').toLowerCase();
  const snakeBase = cleanBase.replace(/-/g, '_');
  return files.some((f) => {
    const fl = f.toLowerCase();
    return (
      fl.endsWith('.bats') &&
      (fl.includes(`test_${cleanBase}`) ||
        fl.includes(`test_${snakeBase}`) ||
        fl.includes(`/${cleanBase}.bats`) ||
        fl.includes(`/${snakeBase}.bats`))
    );
  });
}

const STACK_DIR_PREFIXES: ReadonlyArray<readonly [string, StackName]> = [
  [`${STACK_MOBILE_APPIUM}/`, STACK_MOBILE_APPIUM],
  [`${STACK_VIBE_RESCUE}/`, STACK_VIBE_RESCUE],
  [`${STACK_AI_EVALS}/`, STACK_AI_EVALS],
  ['fastapi/', STACK_FASTAPI],
  ['python/', STACK_PYTHON],
  [`${STACK_NODE_BACKEND}/`, STACK_NODE_BACKEND],
  ['vue3/', STACK_VUE3],
  [`${STACK_REACT_FRONTEND}/`, STACK_REACT_FRONTEND],
  ['php/', STACK_PHP],
  [`${STACK_BASH_SCRIPTS}/`, STACK_BASH_SCRIPTS],
  ['dotnet/', STACK_DOTNET],
  ['java/', STACK_JAVA],
  ['go/', STACK_GO],
  ['flutter/', STACK_FLUTTER],
  ['rust/', STACK_RUST],
  ['iac/', STACK_IAC],
];

const PYTHON_STACK_PRIORITY: readonly StackName[] = [
  STACK_FASTAPI,
  STACK_PYTHON,
  STACK_AI_EVALS,
  STACK_VIBE_RESCUE,
];

const NODE_STACK_PRIORITY: readonly StackName[] = [
  STACK_NODE_BACKEND,
  STACK_MOBILE_APPIUM,
  STACK_VIBE_RESCUE,
  STACK_AI_EVALS,
];

function resolvePrefixedStack(file: string): StackName | null {
  for (const [prefix, stackName] of STACK_DIR_PREFIXES) {
    if (file.startsWith(prefix)) return stackName;
  }
  return null;
}

function scopeFilesForCandidate(file: string, files: string[]): string[] {
  const prefixed = resolvePrefixedStack(file);
  if (!prefixed) return files;
  return files.filter((candidate) => {
    const candidateStack = resolvePrefixedStack(candidate);
    return candidateStack === null || candidateStack === prefixed;
  });
}

function checkPythonOrphan(
  file: string,
  baseName: string,
  files: string[],
  stacks: StackName[]
): OrphanSourceFile | null {
  if (hasPythonUnitTest(scopeFilesForCandidate(file, files), baseName)) return null;
  const prefixed = resolvePrefixedStack(file);
  const stackChoice =
    prefixed ?? PYTHON_STACK_PRIORITY.find((s) => stacks.includes(s)) ?? STACK_PYTHON;
  return {
    source_file: file,
    expected_unit_test:
      stackChoice === STACK_FASTAPI
        ? `fastapi/test/test_${baseName}.unit.py`
        : `tests/test_${baseName}.unit.py`,
    stack: stackChoice,
  };
}

function resolveUnprefixedNodeStack(file: string, stacks: StackName[]): StackName {
  if (file.endsWith('.vue')) {
    return STACK_VUE3;
  }
  if (file.endsWith('.tsx') || file.endsWith('.jsx') || file.endsWith('.svelte')) {
    return stacks.includes(STACK_REACT_FRONTEND) ? STACK_REACT_FRONTEND : STACK_VUE3;
  }
  const priorityHit = NODE_STACK_PRIORITY.find((s) => stacks.includes(s));
  if (priorityHit) return priorityHit;
  if (stacks.includes(STACK_VUE3)) return STACK_VUE3;
  if (stacks.includes(STACK_REACT_FRONTEND)) return STACK_REACT_FRONTEND;
  return STACK_NODE_BACKEND;
}

function checkNodeOrphan(
  file: string,
  baseName: string,
  files: string[],
  stacks: StackName[]
): OrphanSourceFile | null {
  if (hasNodeUnitTest(scopeFilesForCandidate(file, files), baseName)) return null;
  const stackChoice = resolvePrefixedStack(file) ?? resolveUnprefixedNodeStack(file, stacks);
  return {
    source_file: file,
    expected_unit_test: `${path.dirname(file)}/__tests__/${baseName}.unit.ts`,
    stack: stackChoice,
  };
}

function checkBashOrphan(
  file: string,
  baseName: string,
  files: string[]
): OrphanSourceFile | null {
  if (hasBashUnitTest(files, baseName)) return null;
  return {
    source_file: file,
    expected_unit_test: `test/test_${baseName}.bats`,
    stack: STACK_BASH_SCRIPTS,
  };
}

function hasPhpUnitTest(files: string[], baseName: string): boolean {
  const lower = baseName.toLowerCase();
  return files.some((f) => {
    const fl = f.toLowerCase();
    return (
      fl.endsWith('.php') &&
      (fl.includes(`${lower}test.php`) || fl.includes(`test_${lower}.php`) || fl.includes(`${lower}.unit.php`))
    );
  });
}

function checkPhpOrphan(
  file: string,
  baseName: string,
  files: string[]
): OrphanSourceFile | null {
  if (hasPhpUnitTest(files, baseName)) return null;
  return {
    source_file: file,
    expected_unit_test: `tests/${baseName}Test.php`,
    stack: STACK_PHP,
  };
}

function hasPolyglotUnitTest(files: string[], baseName: string, ext: string): boolean {
  const lower = baseName.toLowerCase();
  return files.some((f) => {
    const fl = f.toLowerCase();
    if (!fl.endsWith(ext)) return false;
    return (
      fl.includes(`${lower}_test${ext}`) ||
      fl.includes(`${lower}test${ext}`) ||
      fl.includes(`${lower}tests${ext}`) ||
      (ext === '.kt' && fl.includes(`${lower}spec${ext}`))
    );
  });
}

function checkPolyglotOrphan(
  file: string,
  baseName: string,
  files: string[]
): OrphanSourceFile | null {
  const extTable: ReadonlyArray<readonly [string, StackName, string]> = [
    ['.cs', STACK_DOTNET, `tests/${baseName}Tests.cs`],
    ['.java', STACK_JAVA, `src/test/java/${baseName}Test.java`],
    ['.kt', STACK_JAVA, `src/test/kotlin/${baseName}Test.kt`],
    ['.go', STACK_GO, `${path.dirname(file)}/${baseName}_test.go`],
    ['.dart', STACK_FLUTTER, `test/${baseName}_test.dart`],
    ['.rs', STACK_RUST, `tests/${baseName}_test.rs`],
  ];
  const matched = extTable.find(([ext]) => file.endsWith(ext));
  if (!matched) return null;
  const [ext, stack, expected] = matched;
  if (hasPolyglotUnitTest(scopeFilesForCandidate(file, files), baseName, ext)) return null;
  return { source_file: file, expected_unit_test: expected, stack };
}

function resolveCandidateOrphan(
  file: string,
  files: string[],
  stacks: StackName[]
): OrphanSourceFile | null {
  const baseName = path.basename(file).replace(/\.[^.]+$/, '');
  if (file.endsWith('.py')) {
    return checkPythonOrphan(file, baseName, files, stacks);
  }
  if (/\.(vue|svelte|astro|ts|tsx|js|jsx)$/.test(file)) {
    return checkNodeOrphan(file, baseName, files, stacks);
  }
  if (file.endsWith('.sh')) {
    return checkBashOrphan(file, baseName, files);
  }
  if (file.endsWith('.php')) {
    return checkPhpOrphan(file, baseName, files);
  }
  return checkPolyglotOrphan(file, baseName, files);
}

function resolveIsolationScope(file: string): string {
  if (file.startsWith('mcp-server/example/')) return 'mcp-server/example/';
  if (file.startsWith('mcp-server/')) return 'mcp-server/';
  const pref = resolvePrefixedStack(file);
  return pref ? `${pref}/` : '';
}

function appendScopeText(buckets: Map<string, string[]>, scope: string, text: string): void {
  const existing = buckets.get(scope);
  if (existing) {
    existing.push(text);
  } else {
    buckets.set(scope, [text]);
  }
}

function buildCorpusMap(
  projectPath: string,
  targetFiles: readonly string[]
): ReadonlyMap<string, string> {
  const buckets = new Map<string, string[]>();
  for (const f of targetFiles) {
    const text = readFileContentSafe(projectPath, f).toLowerCase();
    if (text) {
      appendScopeText(buckets, resolveIsolationScope(f), text);
    }
  }
  const out = new Map<string, string>();
  for (const [scope, chunks] of buckets.entries()) {
    out.set(scope, chunks.join('\n'));
  }
  return out;
}

function getCombinedScopeCorpus(file: string, corpusByScope: ReadonlyMap<string, string>): string {
  const scope = resolveIsolationScope(file);
  const scoped = corpusByScope.get(scope) ?? '';
  const rootCorpus = scope === '' ? '' : (corpusByScope.get('') ?? '');
  return rootCorpus ? `${scoped}\n${rootCorpus}` : scoped;
}

const BARREL_BASENAMES = new Set([
  'index.ts',
  'index.tsx',
  'index.mts',
  'index.js',
  'index.mjs',
  '__init__.py',
]);

function isSourceDirFile(file: string): boolean {
  return (
    SOURCE_DIR_PREFIXES.some((p) => file.startsWith(p)) ||
    file.includes('/src/') ||
    file.includes('/app/')
  );
}

function isPythonImportStatement(trimmed: string): boolean {
  return trimmed.startsWith('from ') || trimmed.startsWith('import ');
}

function lineImportsPythonSymbol(rawLine: string, mod: string): boolean {
  const norm = rawLine.trim().replace(/[,()]/g, ' ');
  if (!isPythonImportStatement(norm)) return false;
  const padded = `${norm} `;
  return padded.includes(`.${mod} `) || padded.includes(` ${mod} `);
}

function hasPythonCorpusImport(corpus: string, snakeBase: string): boolean {
  if (!corpus.includes(snakeBase)) return false;
  return corpus.split('\n').some((ln) => lineImportsPythonSymbol(ln, snakeBase));
}

function isReferencedInCorpus(
  file: string,
  baseName: string,
  corpusByScope: ReadonlyMap<string, string>
): boolean {
  const corpus = getCombinedScopeCorpus(file, corpusByScope);
  if (!corpus) return false;
  const lowerBase = baseName.toLowerCase();
  const snakeBase = lowerBase.replace(/-/g, '_');
  const tokens = [
    `/${lowerBase}.`,
    `/${lowerBase}'`,
    `/${lowerBase}"`,
    `/${lowerBase}\``,
    `/${snakeBase}.`,
    `/${snakeBase}'`,
    `/${snakeBase}"`,
    `${lowerBase}.sh`,
    file.toLowerCase(),
  ];
  if (tokens.some((tok) => corpus.includes(tok))) return true;
  return file.endsWith('.py') && hasPythonCorpusImport(corpus, snakeBase);
}

function hasBarrelImportToken(corpus: string, dirLower: string): boolean {
  const tokens = [
    `/${dirLower}/index.`,
    `/${dirLower}/index'`,
    `/${dirLower}/index"`,
    `/${dirLower}'`,
    `/${dirLower}"`,
  ];
  return tokens.some((tok) => corpus.includes(tok)) || hasPythonCorpusImport(corpus, dirLower);
}

function isCoveredBarrelFile(file: string, testCorpus: ReadonlyMap<string, string>): boolean {
  if (!BARREL_BASENAMES.has(path.basename(file)) || !isSourceDirFile(file)) return false;
  const corpus = getCombinedScopeCorpus(file, testCorpus);
  if (!corpus) return false;
  return hasBarrelImportToken(corpus, path.basename(path.dirname(file)).toLowerCase());
}

function evaluateCandidateCoverage(
  file: string,
  files: string[],
  stacks: StackName[],
  testCorpus: ReadonlyMap<string, string>
): OrphanSourceFile | null {
  const baseName = path.basename(file).replace(/\.[^.]+$/, '');
  const byName = resolveCandidateOrphan(file, files, stacks);
  if (!byName || isReferencedInCorpus(file, baseName, testCorpus)) {
    return null;
  }
  return byName;
}

function hasInlineRustTests(projectPath: string, file: string): boolean {
  return file.endsWith('.rs') && readFileContentSafe(projectPath, file).includes('#[cfg(test)]');
}

function filterTransitivelyCoveredOrphans(
  projectPath: string,
  pendingOrphans: OrphanSourceFile[],
  directlyCovered: string[]
): OrphanSourceFile[] {
  let remaining = pendingOrphans;
  let frontier = directlyCovered;
  for (let hop = 0; hop < 2 && remaining.length > 0 && frontier.length > 0; hop += 1) {
    const facadeCorpus = buildCorpusMap(projectPath, frontier);
    const nextFrontier: string[] = [];
    remaining = remaining.filter((item) => {
      const baseName = path.basename(item.source_file).replace(/\.[^.]+$/, '');
      if (isReferencedInCorpus(item.source_file, baseName, facadeCorpus)) {
        nextFrontier.push(item.source_file);
        return false;
      }
      return true;
    });
    frontier = nextFrontier;
  }
  return remaining;
}

export function findOrphanSourceFiles(
  projectPath: string,
  files: string[],
  stacks: StackName[]
): OrphanSourceFile[] {
  const isUpstreamRepo = files.includes('.agents/scripts/sync_governance.py');
  const testCorpus = buildCorpusMap(projectPath, files.filter(isUnitOrBatsTestFile));
  const pendingOrphans: OrphanSourceFile[] = [];
  const directlyCovered: string[] = [];

  for (const file of files) {
    if (isCoveredBarrelFile(file, testCorpus) || hasInlineRustTests(projectPath, file)) {
      directlyCovered.push(file);
    } else if (isSourceCandidate(file, isUpstreamRepo)) {
      const orphan = evaluateCandidateCoverage(file, files, stacks, testCorpus);
      if (orphan) pendingOrphans.push(orphan);
      else directlyCovered.push(file);
    }
  }

  if (pendingOrphans.length === 0 || directlyCovered.length === 0) {
    return pendingOrphans;
  }
  return filterTransitivelyCoveredOrphans(projectPath, pendingOrphans, directlyCovered);
}

// ============================================================================
// 🔌 Descubrimiento de Endpoints API sin Escenario BDD Karate Labs
// ============================================================================

function normalizeLeadingSlash(raw: string): string {
  return raw.startsWith('/') ? raw : `/${raw}`;
}

function extractNestControllerPrefix(content: string): string {
  const nestCtrlStr = /@Controller\(\s*["']([^"']+)["']\s*\)/.exec(content);
  if (nestCtrlStr?.[1]) return normalizeLeadingSlash(nestCtrlStr[1]);
  const nestCtrlObj = /@Controller\(\s*\{([^}]+)\}\s*\)/.exec(content);
  if (!nestCtrlObj?.[1]) return '';
  const pM = /\bpath\s*:\s*["']([^"']+)["']/.exec(nestCtrlObj[1]);
  const vM = /\bversion\s*:\s*["']([^"']+)["']/.exec(nestCtrlObj[1]);
  const verPref = vM?.[1] ? `/v${vM[1].replace(/^[vV]/, '')}` : '';
  const subP = pM?.[1] ? normalizeLeadingSlash(pM[1]) : '';
  return `${verPref}${subP}`;
}

function extractRouterPrefix(content: string): string {
  const routerCtor =
    /\b(?:APIRouter|Blueprint|Router|register_blueprint|include_router)\s*\([^)\n]*\b(?:url_)?prefix\s*[=:]\s*["']([^"']+)["']/i.exec(
      content
    );
  if (routerCtor?.[1]) return routerCtor[1];
  const koaCall = /\.prefix\(\s*["']([^"']+)["']\s*\)/.exec(content);
  if (koaCall?.[1]) return koaCall[1];
  const honoBp = /\.basePath\(\s*["']([^"']+)["']\s*\)/.exec(content);
  if (honoBp?.[1]) return honoBp[1];
  return extractNestControllerPrefix(content);
}

function resolveEndpointPath(rawPath: string, routerPrefix: string): string {
  if (!routerPrefix) return rawPath || '/';
  const cleanPrefix = routerPrefix.endsWith('/') ? routerPrefix.slice(0, -1) : routerPrefix;
  if (!rawPath || rawPath === '/') {
    return cleanPrefix;
  }
  if (rawPath.startsWith(routerPrefix)) return rawPath;
  const cleanSub = rawPath.startsWith('/') ? rawPath : `/${rawPath}`;
  return `${cleanPrefix}${cleanSub}`;
}

interface KarateScenarioBlock {
  readonly methods: ReadonlySet<string>;
  readonly pathCandidates: readonly string[];
}

function stripGherkinComments(rawFeature: string): string[] {
  return rawFeature
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((trimmed) => trimmed.length > 0 && !trimmed.startsWith('#'));
}

function extractUrlPathname(rawUrl: string): string {
  const stripped = pickAt(rawUrl.split('?'), 0).trim();
  const schemeIdx = stripped.indexOf('://');
  if (schemeIdx === -1) {
    return stripped;
  }
  const slashAfterHost = stripped.indexOf('/', schemeIdx + 3);
  return slashAfterHost === -1 ? '/' : stripped.slice(slashAfterHost);
}

function collectLineKarateTokens(
  line: string,
  methods: Set<string>,
  urlPaths: string[],
  pathLiterals: string[]
): void {
  for (const m of line.matchAll(/\bmethod\s+([a-z]+)/gi)) {
    methods.add(pickAt(m, 1).toUpperCase());
  }
  for (const m of line.matchAll(/\burl\s+['"]([^'"\n]+)['"]/gi)) {
    if (m[1] !== undefined) urlPaths.push(extractUrlPathname(m[1]));
  }
  for (const m of line.matchAll(/\bpath\s+['"]([^'"\n]+)['"]/gi)) {
    if (m[1] !== undefined) pathLiterals.push(m[1]);
  }
}

function combineUrlAndPathCandidates(
  urlPaths: readonly string[],
  pathLiterals: readonly string[]
): string[] {
  const combined: string[] = [...urlPaths, ...pathLiterals];
  for (const base of urlPaths) {
    const cleanBase = base === '/' ? '' : base;
    for (const sub of pathLiterals) {
      combined.push(resolveEndpointPath(sub, cleanBase));
    }
  }
  return combined;
}

function collectScenarioMethodsAndPaths(lines: readonly string[]): KarateScenarioBlock {
  const methods = new Set<string>();
  const urlPaths: string[] = [];
  const pathLiterals: string[] = [];
  for (const line of lines) {
    collectLineKarateTokens(line, methods, urlPaths, pathLiterals);
  }
  return { methods, pathCandidates: combineUrlAndPathCandidates(urlPaths, pathLiterals) };
}

function isGherkinScenarioHeader(line: string): boolean {
  const lower = line.toLowerCase();
  if (!lower.startsWith('scenario')) return false;
  const colonIdx = lower.indexOf(':');
  if (colonIdx === -1) return false;
  const head = lower.slice(0, colonIdx).trim();
  return head === 'scenario' || head === 'scenario outline' || head === 'scenario template';
}

function parseKarateFeatureBlocks(rawFeature: string): KarateScenarioBlock[] {
  const lines = stripGherkinComments(rawFeature);
  const bgLines: string[] = [];
  const scenarioBuckets: string[][] = [];
  let inBg = false;
  let currentScenario: string[] | null = null;
  for (const line of lines) {
    if (/^Background\s*:/i.test(line)) {
      inBg = true;
      currentScenario = null;
      continue;
    }
    if (isGherkinScenarioHeader(line)) {
      inBg = false;
      currentScenario = [];
      scenarioBuckets.push(currentScenario);
      continue;
    }
    if (inBg) {
      bgLines.push(line);
    } else if (currentScenario !== null) {
      currentScenario.push(line);
    }
  }
  if (scenarioBuckets.length === 0) {
    return lines.length > 0 ? [collectScenarioMethodsAndPaths(lines)] : [];
  }
  return scenarioBuckets.map((scLines) => collectScenarioMethodsAndPaths([...bgLines, ...scLines]));
}

function trimTrailingSlashes(raw: string): string {
  let end = raw.length;
  while (end > 0 && raw[end - 1] === '/') {
    end -= 1;
  }
  return raw.slice(0, end);
}

function matchesKaratePathCandidate(fullPath: string, candidateRaw: string): boolean {
  const cleanCandidate = trimTrailingSlashes(pickAt(candidateRaw.split('?'), 0));
  const cleanRoute = trimTrailingSlashes(fullPath);
  const routeSegs = cleanRoute.split('/').filter(Boolean);
  const candSegs = cleanCandidate.split('/').filter(Boolean);
  if (routeSegs.length === 0) {
    return candSegs.length === 0 || candidateRaw.trim() === '/';
  }
  if (candSegs.length < routeSegs.length) return false;
  const tailSegs = candSegs.slice(candSegs.length - routeSegs.length);
  return routeSegs.every((rSeg, idx) => {
    const isParam = (rSeg.startsWith('{') && rSeg.endsWith('}')) || rSeg.startsWith(':');
    return isParam || rSeg === pickAt(tailSegs, idx);
  });
}

function isEndpointCoveredInFeature(
  methodStr: string,
  fullPath: string,
  featureBlocks: readonly KarateScenarioBlock[]
): boolean {
  if (featureBlocks.length === 0) {
    return false;
  }
  const upperMethod = methodStr.toUpperCase();
  return featureBlocks.some(
    (block) =>
      block.methods.has(upperMethod) &&
      block.pathCandidates.some((cand) => matchesKaratePathCandidate(fullPath, cand))
  );
}

interface EndpointLineParseInput {
  readonly lineStr: string;
  readonly routerPrefix: string;
  readonly routeFile: string;
  readonly lineIndex: number;
  readonly featureBlocks: readonly KarateScenarioBlock[];
}

const ENDPOINT_DECLARATION_PATTERNS: readonly RegExp[] = [
  /@(?:\w+)\.(get|post|put|patch|delete)\(\s*["']([^"']*)["']/i,
  /(?:router|app|fastify|server)\.(get|post|put|patch|delete)\(\s*["']([^"']*)["']/i,
  /@(Get|Post|Put|Patch|Delete)\(\s*["']([^"']*)["']\s*\)/i,
  /@(Get|Post|Put|Patch|Delete)\(\s*([^"'()\s]+)\s*\)/i,
  /@(Get|Post|Put|Patch|Delete)\(\s*\)/i,
  /\bRoute::(get|post|put|patch|delete)\s*\(\s*["']([^"']*)["']/i,
];

function trimBracketSegment(raw: string): string {
  let start = 0;
  while (start < raw.length && (raw[start] === '[' || raw[start] === '.')) start += 1;
  let end = raw.length;
  while (end > start && raw[end - 1] === ']') end -= 1;
  return raw.slice(start, end);
}

function formatFsRouteSegment(seg: string): string {
  if (seg.startsWith('[') && seg.endsWith(']')) {
    return `{${pickAt(trimBracketSegment(seg).split('='), 0)}}`;
  }
  return seg;
}

function replaceAngleRouteParams(raw: string): string {
  let out = '';
  let cursor = 0;
  while (cursor < raw.length) {
    const open = raw.indexOf('<', cursor);
    const close = open >= 0 ? raw.indexOf('>', open + 1) : -1;
    if (open === -1 || close === -1) {
      out += raw.slice(cursor);
      break;
    }
    out += raw.slice(cursor, open);
    const parts = raw.slice(open + 1, close).trim().split(':');
    const name = parts[parts.length - 1] ?? '';
    out += /^[A-Za-z_]\w*$/.test(name) ? `{${name}}` : raw.slice(open, close + 1);
    cursor = close + 1;
  }
  return out;
}

function inferFsServerRoutePath(routeFile: string): string | null {
  const parts = routeFile.replace(/\\/g, '/').split('/');
  const last = parts[parts.length - 1] ?? '';
  let rootIdx = -1;
  if (/^route\.(ts|tsx|js|jsx)$/.test(last)) {
    rootIdx = parts.indexOf('app');
  } else if (last === '+server.ts' || last === '+server.js') {
    rootIdx = parts.indexOf('routes');
  }
  if (rootIdx < 0 || rootIdx >= parts.length - 1) return null;
  const segs = parts
    .slice(rootIdx + 1, -1)
    .filter((s) => !(s.startsWith('(') && s.endsWith(')')) && !s.startsWith('@'))
    .map(formatFsRouteSegment);
  return segs.length > 0 ? `/${segs.join('/')}` : '/';
}

function normalizeLaravelApiPath(rawP: string, routeFile: string): string {
  const isLaravelApi = routeFile.replace(/\\/g, '/').endsWith('routes/api.php');
  const leadPath = rawP.startsWith('/') ? rawP : `/${rawP}`;
  return isLaravelApi && rawP !== '/api' && !rawP.startsWith('/api/') ? `/api${leadPath}` : rawP;
}

function findBraceExportedVerbInLine(lineStr: string): string | null {
  if (!lineStr.includes('export') || /\bexport\s+type\b/.test(lineStr)) return null;
  const openIdx = lineStr.indexOf('{');
  const closeIdx = lineStr.indexOf('}', openIdx + 1);
  if (openIdx < 0 || closeIdx < 0) return null;
  return /\b(GET|POST|PUT|PATCH|DELETE)\b/.exec(lineStr.slice(openIdx + 1, closeIdx))?.[1] ?? null;
}

function matchLaravelChainedLine(
  lineStr: string,
  routeFile: string
): { methodStr: string; rawPath: string } | null {
  if (!lineStr.includes('Route::')) return null;
  const chainM = /->\s*(get|post|put|patch|delete)\s*\(\s*["']([^"']*)["']/i.exec(lineStr);
  if (!chainM) return null;
  return {
    methodStr: pickAt(chainM, 1).toUpperCase(),
    rawPath: normalizeLaravelApiPath(pickAt(chainM, 2, '/'), routeFile),
  };
}

function matchSymfonyRouteEndpoints(
  lineStr: string
): Array<{ methodStr: string; rawPath: string }> {
  const symM = /#\[Route\(\s*["']([^"']+)["']([^)]*)\)/.exec(lineStr);
  if (!symM) return [];
  const rawPath = pickAt(symM, 1);
  const methodsBlock = /\bmethods\s*:\s*\[([^\]]+)\]/.exec(pickAt(symM, 2));
  if (!methodsBlock?.[1]) return [{ methodStr: 'GET', rawPath }];
  const verbs = Array.from(methodsBlock[1].matchAll(/["'](GET|POST|PUT|PATCH|DELETE)["']/gi)).map(
    (m) => pickAt(m, 1).toUpperCase()
  );
  if (verbs.length === 0) return [{ methodStr: 'GET', rawPath }];
  return Array.from(new Set(verbs)).map((methodStr) => ({ methodStr, rawPath }));
}

function matchDjangoUrlEndpoints(
  lineStr: string,
  routeFile: string
): Array<{ methodStr: string; rawPath: string }> {
  if (!routeFile.endsWith('urls.py') || lineStr.includes('include(')) return [];
  const djM = /\b(?:re_)?path\(\s*r?["']([^"']+)["']/.exec(lineStr);
  if (!djM) return [];
  const rawSeg = pickAt(djM, 1);
  if (/^admin\/?$/i.test(rawSeg.replace(/^\/+/, ''))) return [];
  const cleanP = trimTrailingSlashes(replaceAngleRouteParams(rawSeg));
  const withLead = cleanP.startsWith('/') ? cleanP : `/${cleanP}`;
  return [{ methodStr: 'GET', rawPath: withLead || '/' }];
}

function resolveFlaskRouteStartIdx(lineStr: string): number {
  const routeIdx = lineStr.indexOf('.route(');
  if (routeIdx >= 0) return routeIdx + 7;
  const addRuleIdx = lineStr.indexOf('add_url_rule(');
  return addRuleIdx >= 0 ? addRuleIdx + 13 : -1;
}

function matchFlaskRouteEndpoints(
  lineStr: string,
  routeFile: string
): Array<{ methodStr: string; rawPath: string }> {
  if (!routeFile.endsWith('.py')) return [];
  const markerIdx = resolveFlaskRouteStartIdx(lineStr);
  if (markerIdx < 0) return [];
  const callTail = lineStr.slice(markerIdx);
  const pathM = /["']([^"']*)["']/.exec(callTail);
  if (!pathM) return [];
  const rawPath = replaceAngleRouteParams(pickAt(pathM, 1) || '/');
  const methodsBlock = /\bmethods\s*=\s*[[(]([^)\]]+)[)\]]/.exec(callTail);
  if (!methodsBlock?.[1]) return [{ methodStr: 'GET', rawPath }];
  const verbs = Array.from(methodsBlock[1].matchAll(/["'](GET|POST|PUT|PATCH|DELETE)["']/gi)).map(
    (m) => pickAt(m, 1).toUpperCase()
  );
  const unique = verbs.length > 0 ? Array.from(new Set(verbs)) : ['GET'];
  return unique.map((methodStr) => ({ methodStr, rawPath }));
}

function inferNuxtNitroRoute(routeFile: string): { methodStr: string; rawPath: string } | null {
  const norm = routeFile.replace(/\\/g, '/');
  const apiIdx = norm.indexOf('server/api/');
  const routesIdx = norm.indexOf('server/routes/');
  let startIdx = -1;
  let isApi = false;
  if (apiIdx >= 0) {
    startIdx = apiIdx + 'server/api/'.length;
    isApi = true;
  } else if (routesIdx >= 0) {
    startIdx = routesIdx + 'server/routes/'.length;
  }
  if (startIdx < 0) return null;
  const parts = norm.slice(startIdx).split('/').filter(Boolean);
  if (parts.length === 0) return null;
  const last = parts.pop() ?? '';
  const noExt = last.replace(/\.[cm]?[jt]sx?$/i, '');
  const verbM = /\.(get|post|put|patch|delete)$/i.exec(noExt);
  const methodStr = verbM?.[1] ? verbM[1].toUpperCase() : 'GET';
  const cleanStem = verbM ? noExt.slice(0, verbM.index) : noExt;
  if (cleanStem && cleanStem !== 'index') parts.push(cleanStem);
  const segs = parts.map(formatFsRouteSegment);
  const sub = segs.length > 0 ? `/${segs.join('/')}` : '/';
  const apiSub = sub === '/' ? '' : sub;
  return { methodStr, rawPath: isApi ? `/api${apiSub}` : sub };
}

function matchHonoCreateRouteEndpoint(lineStr: string): Array<{ methodStr: string; rawPath: string }> {
  if (!lineStr.includes('createRoute(')) return [];
  const mm = /\bmethod\s*:\s*['"`](get|post|put|patch|delete)['"`]/i.exec(lineStr);
  const pm = /\bpath\s*:\s*['"`]([^'"`]+)['"`]/.exec(lineStr);
  if (!mm?.[1] || !pm?.[1]) return [];
  return [{ methodStr: mm[1].toUpperCase(), rawPath: pm[1] }];
}

function matchFrameworkLineEndpoints(
  lineStr: string,
  routeFile: string
): Array<{ methodStr: string; rawPath: string }> {
  if (/\b(?:defineEventHandler|eventHandler)\(/.test(lineStr)) {
    const nitro = inferNuxtNitroRoute(routeFile);
    if (nitro) return [nitro];
  }
  const fsPath = inferFsServerRoutePath(routeFile);
  if (fsPath) {
    const expM = /\bexport\s+(?:async\s+function|function|const|let)\s+(GET|POST|PUT|PATCH|DELETE)\b/.exec(lineStr);
    if (expM) return [{ methodStr: pickAt(expM, 1).toUpperCase(), rawPath: fsPath }];
    const braceVerb = findBraceExportedVerbInLine(lineStr);
    if (braceVerb) return [{ methodStr: braceVerb, rawPath: fsPath }];
  }
  const honoOa = matchHonoCreateRouteEndpoint(lineStr);
  if (honoOa.length > 0) return honoOa;
  const lvChain = matchLaravelChainedLine(lineStr, routeFile);
  if (lvChain) return [lvChain];
  const symRoutes = matchSymfonyRouteEndpoints(lineStr);
  if (symRoutes.length > 0) return symRoutes;
  const flaskRoutes = matchFlaskRouteEndpoints(lineStr, routeFile);
  if (flaskRoutes.length > 0) return flaskRoutes;
  return matchDjangoUrlEndpoints(lineStr, routeFile);
}

function matchEndpointDeclarations(
  lineStr: string,
  routeFile: string
): Array<{ methodStr: string; rawPath: string }> {
  for (const pattern of ENDPOINT_DECLARATION_PATTERNS) {
    const match = pattern.exec(lineStr);
    if (match) {
      return [
        {
          methodStr: pickAt(match, 1).toUpperCase(),
          rawPath: replaceAngleRouteParams(normalizeLaravelApiPath(pickAt(match, 2, '/'), routeFile)),
        },
      ];
    }
  }
  return matchFrameworkLineEndpoints(lineStr, routeFile);
}

function isCommentedSourceLine(lineStr: string): boolean {
  const trimmed = lineStr.trimStart();
  return (
    trimmed.length === 0 ||
    (trimmed.startsWith('#') && !trimmed.startsWith('#[')) ||
    trimmed.startsWith('//') ||
    trimmed.startsWith('/*') ||
    trimmed.startsWith('*')
  );
}

function parseEndpointsFromLine(input: EndpointLineParseInput): UntestedApiEndpoint[] {
  const { lineStr, routerPrefix, routeFile, lineIndex, featureBlocks } = input;
  if (isCommentedSourceLine(lineStr)) return [];
  const matches = matchEndpointDeclarations(lineStr, routeFile);
  if (matches.length === 0) return [];

  const results: UntestedApiEndpoint[] = [];
  for (const matched of matches) {
    const fullPath = resolveEndpointPath(matched.rawPath, routerPrefix);
    if (isEndpointCoveredInFeature(matched.methodStr, fullPath, featureBlocks)) continue;
    results.push({
      method: matched.methodStr as 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
      path: fullPath,
      source_file: routeFile,
      line: lineIndex + 1,
    });
  }
  return results;
}

function parseFileEndpoints(
  content: string,
  routeFile: string,
  featureBlocks: readonly KarateScenarioBlock[]
): UntestedApiEndpoint[] {
  const untested: UntestedApiEndpoint[] = [];
  const routerPrefix = extractRouterPrefix(content);
  const lines = content.split(/\r?\n/);
  for (const [i, lineStr] of lines.entries()) {
    untested.push(
      ...parseEndpointsFromLine({
        lineStr,
        routerPrefix,
        routeFile,
        lineIndex: i,
        featureBlocks,
      })
    );
  }
  return untested;
}

const ENTRY_ROUTE_BASENAMES = ['main.py', 'app.py', 'app.ts', 'app.js', 'server.ts', 'server.js'] as const;

function isCandidateApiRouteFile(f: string): boolean {
  if (isNonProductionCandidate(f)) return false;
  if (/(?:routers?|api|routes|controllers?|blueprints?|views|plugins?)/i.test(f)) return true;
  if (/(?:^|\/)server\/(?:api|routes)\/.*\.[cm]?[jt]sx?$/i.test(f)) return true;
  if (/(?:^|\/)app\/.*\/route\.[cm]?[jt]sx?$/i.test(f)) return true;
  if (f.endsWith('urls.py')) return true;
  return ENTRY_ROUTE_BASENAMES.some((name) => f === name || f.endsWith(`/${name}`));
}

export function findUntestedApiEndpoints(
  projectPath: string,
  files: string[]
): UntestedApiEndpoint[] {
  const routeFiles = files.filter(isCandidateApiRouteFile);

  const bddFeatures = files.filter(
    (f) =>
      f.endsWith('.feature') &&
      (f.includes('api_test') || f.includes('test/') || f.includes('tests/') || f.includes('features/'))
  );
  const featureBlocks: KarateScenarioBlock[] = [];
  for (const bddFile of bddFeatures) {
    const rawFeature = readFileContentSafe(projectPath, bddFile);
    if (rawFeature) {
      featureBlocks.push(...parseKarateFeatureBlocks(rawFeature));
    }
  }

  const absRouteFiles = routeFiles.map((f) => path.join(projectPath, f));
  const fastifyParity = extractFastifyRoutesWithHandled(projectPath, absRouteFiles);
  const untested: UntestedApiEndpoint[] = [];
  for (const route of fastifyParity.routes) {
    if (route.ignoredInParity) continue;
    if (!isEndpointCoveredInFeature(route.verb, route.path, featureBlocks)) {
      untested.push({
        method: route.verb as 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
        path: route.path,
        source_file: route.relFile,
        line: 1,
      });
    }
  }
  for (const routeFile of routeFiles) {
    if (fastifyParity.handledRelFiles.has(routeFile)) continue;
    const content = readFileContentSafe(projectPath, routeFile);
    if (content) {
      untested.push(...parseFileEndpoints(content, routeFile, featureBlocks));
    }
  }

  return untested;
}

// ============================================================================
// 🖥️ Descubrimiento de Vistas UI sin Escenario BDD / E2E
// ============================================================================

function isFrontendUnitSuiteFile(relPath: string): boolean {
  return (
    isUnitOrBatsTestFile(relPath) &&
    (relPath.includes('.unit.') || relPath.includes('.spec.') || relPath.includes('.test.'))
  );
}

function isUpperAscii(ch: string): boolean {
  return ch >= 'A' && ch <= 'Z';
}

function isLowerOrDigitAscii(ch: string): boolean {
  return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9');
}

function shouldInsertKebabDash(prev: string, ch: string, next: string): boolean {
  if (!isUpperAscii(ch)) return false;
  return isLowerOrDigitAscii(prev) || (isUpperAscii(prev) && next >= 'a' && next <= 'z');
}

function toKebabCase(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw.charAt(i);
    if (shouldInsertKebabDash(raw.charAt(i - 1), ch, raw.charAt(i + 1))) {
      out += '-';
    }
    out += ch === '_' || ch === ' ' ? '-' : ch.toLowerCase();
  }
  return out.replace(/-{2,}/g, '-').replace(/^-/, '').replace(/-$/, '');
}

function deriveViewLookupTokens(baseName: string): string[] {
  const tokens = new Set<string>([baseName.toLowerCase()]);
  const kebabFull = toKebabCase(baseName);
  if (kebabFull.length >= 3) {
    tokens.add(kebabFull);
  }
  const stripped = baseName.replace(/(?:View|Page)$/i, '');
  if (stripped !== baseName && stripped.length >= 3) {
    tokens.add(stripped.toLowerCase());
    const kebabStem = toKebabCase(stripped);
    if (kebabStem.length >= 3) {
      tokens.add(kebabStem);
    }
  }
  return Array.from(tokens);
}

function hasDelimitedViewToken(corpusLower: string, lowerToken: string): boolean {
  if (corpusLower.length === 0 || lowerToken.length === 0) {
    return false;
  }
  let idx = corpusLower.indexOf(lowerToken);
  while (idx !== -1) {
    const before = idx > 0 ? (corpusLower[idx - 1] ?? '') : '';
    const after = corpusLower[idx + lowerToken.length] ?? '';
    const beforeBoundary = before === '' || !/[a-z0-9]/.test(before);
    const afterBoundary = after === '' || !/[a-z0-9]/.test(after);
    if (beforeBoundary && afterBoundary) {
      return true;
    }
    idx = corpusLower.indexOf(lowerToken, idx + 1);
  }
  return false;
}

function resolveRouteSearchNeedle(cleanRoute: string): string {
  const dynamicIdx = cleanRoute.search(/[:{]/);
  if (dynamicIdx > 0) {
    return cleanRoute.slice(0, dynamicIdx);
  }
  return cleanRoute.startsWith('/') ? cleanRoute : `/${cleanRoute}`;
}

function hasRoutePathToken(corpusLower: string, routePath: string): boolean {
  if (corpusLower.length === 0 || routePath.length === 0) {
    return false;
  }
  const clean = trimTrailingSlashes(routePath.trim().toLowerCase()) || '/';
  if (clean === '/') {
    return (
      corpusLower.includes("'/'") ||
      corpusLower.includes('"/"') ||
      corpusLower.includes('`/`') ||
      /goto\(\s*['"`]https?:\/\/[^'"`/\s]{1,120}\/['"`]\s*\)/.test(corpusLower)
    );
  }
  const needle = resolveRouteSearchNeedle(clean);
  if (needle.length <= 1) {
    return false;
  }
  let idx = corpusLower.indexOf(needle);
  while (idx !== -1) {
    const after = corpusLower[idx + needle.length] ?? '';
    if (needle.endsWith('/') || after === '' || !/[a-z0-9_-]/.test(after)) {
      return true;
    }
    idx = corpusLower.indexOf(needle, idx + 1);
  }
  return false;
}

function stripJsCommentsForViewScan(raw: string): string {
  return raw
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .split(/\r?\n/)
    .filter((line) => !line.trimStart().startsWith('//'))
    .join('\n');
}

function isRouterCandidateFile(relPath: string): boolean {
  if (isNonProductionCandidate(relPath)) return false;
  if (!/\.(?:[cm]?[jt]sx?|vue)$/i.test(relPath)) return false;
  return /(?:^|\/)(?:router|routes|navigation|app|main)[/.]/i.test(relPath);
}

function isViewBarrelImportSource(rawPath: string): boolean {
  const noExt = rawPath.replace(/\.[cm]?[jt]sx?$/i, '');
  const trimmed = noExt.endsWith('/index') ? noExt.slice(0, -6) : noExt;
  const tail = trimmed.split('/').pop()?.toLowerCase() ?? '';
  return tail === 'views' || tail === 'pages';
}

function addBarrelSpecifiers(rawList: string, importMap: Map<string, string>): void {
  for (const spec of rawList.split(',')) {
    const normalized = spec.trim().replace(/\s+/g, ' ');
    const asIdx = normalized.toLowerCase().indexOf(' as ');
    const orig = (asIdx === -1 ? normalized : normalized.slice(0, asIdx)).trim();
    const alias = (asIdx === -1 ? orig : normalized.slice(asIdx + 4)).trim();
    if (orig && alias) {
      importMap.set(alias.toLowerCase(), orig.toLowerCase());
    }
  }
}

function collectViewImportIdentifiers(content: string): Map<string, string> {
  const importMap = new Map<string, string>();
  const defaultImportRe =
    /import\s+([A-Za-z_$]\w{0,64})\s+from\s+['"`][^'"`\r\n]{0,200}\/([A-Za-z0-9_-]{1,80})\.(?:vue|tsx|jsx|svelte)['"`]/g;
  for (const m of content.matchAll(defaultImportRe)) {
    if (m[1] && m[2]) {
      importMap.set(m[1].toLowerCase(), m[2].toLowerCase());
    }
  }
  const barrelImportRe = /import\s*\{([^}\r\n]{1,300})\}\s*from\s+['"`]([^'"`\r\n]{1,200})['"`]/g;
  for (const m of content.matchAll(barrelImportRe)) {
    if (isViewBarrelImportSource(m[2] ?? '')) {
      addBarrelSpecifiers(m[1] ?? '', importMap);
    }
  }
  return importMap;
}

function resolveComponentNameFromLine(
  line: string,
  importMap: ReadonlyMap<string, string>
): string | null {
  const lazyMatch =
    /import\(\s*['"`][^'"`\r\n]{0,200}\/([A-Za-z0-9_-]{1,80})\.(?:vue|tsx|jsx|svelte)['"`]\s*\)/.exec(
      line
    );
  if (lazyMatch?.[1]) {
    return lazyMatch[1].toLowerCase();
  }
  const compMatch = /\bcomponent\s*:\s*([A-Za-z_$]\w{0,64})/.exec(line);
  if (compMatch?.[1]) {
    const ident = compMatch[1].toLowerCase();
    return importMap.get(ident) ?? ident;
  }
  return null;
}

function findRouteComponentNearLine(
  lines: readonly string[],
  pathLineIdx: number,
  importMap: ReadonlyMap<string, string>
): string | null {
  const maxForward = Math.min(lines.length - 1, pathLineIdx + 8);
  for (let idx = pathLineIdx; idx <= maxForward; idx += 1) {
    const line = lines[idx] ?? '';
    if (idx > pathLineIdx && /\bpath\s*:\s*['"`]/.test(line)) {
      break;
    }
    const found = resolveComponentNameFromLine(line, importMap);
    if (found) return found;
  }
  const minBack = Math.max(0, pathLineIdx - 3);
  for (let idx = pathLineIdx - 1; idx >= minBack; idx -= 1) {
    const line = lines[idx] ?? '';
    if (/\bpath\s*:\s*['"`]/.test(line)) {
      break;
    }
    const found = resolveComponentNameFromLine(line, importMap);
    if (found) return found;
  }
  return null;
}

function appendRouteMapping(routeMap: Map<string, Set<string>>, viewKey: string, routePath: string): void {
  const existing = routeMap.get(viewKey);
  if (existing) {
    existing.add(routePath);
  } else {
    routeMap.set(viewKey, new Set([routePath]));
  }
}

function collectRoutesFromRouterContent(
  stripped: string,
  routeSets: Map<string, Set<string>>
): void {
  if (!stripped.includes('path')) return;
  const importMap = collectViewImportIdentifiers(stripped);
  const lines = stripped.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const pathMatch = /\bpath\s*:\s*['"`]([^'"`\r\n]{1,200})['"`]/.exec(lines[i] ?? '');
    if (!pathMatch?.[1]) continue;
    const viewKey = findRouteComponentNearLine(lines, i, importMap);
    if (viewKey) {
      appendRouteMapping(routeSets, viewKey, pathMatch[1]);
    }
  }
}

function buildViewRouteMap(
  projectPath: string,
  files: readonly string[]
): ReadonlyMap<string, readonly string[]> {
  const routeSets = new Map<string, Set<string>>();
  for (const rel of files.filter(isRouterCandidateFile)) {
    const stripped = stripJsCommentsForViewScan(readFileContentSafe(projectPath, rel));
    collectRoutesFromRouterContent(stripped, routeSets);
  }
  const result = new Map<string, readonly string[]>();
  for (const [k, v] of routeSets.entries()) {
    result.set(k, Array.from(v));
  }
  return result;
}

function matchesViewTokensOrRoutes(
  corpusLower: string,
  viewTokens: readonly string[],
  viewRoutes: readonly string[]
): boolean {
  if (viewTokens.some((tok) => hasDelimitedViewToken(corpusLower, tok))) {
    return true;
  }
  return viewRoutes.some((routePath) => hasRoutePathToken(corpusLower, routePath));
}

function unitTextReferencesView(
  text: string,
  viewFile: string,
  lowerBase: string,
  viewRoutes: readonly string[]
): boolean {
  const tokens = [
    `/${lowerBase}.`,
    `/${lowerBase}'`,
    `/${lowerBase}"`,
    `/${lowerBase}\``,
    viewFile.toLowerCase(),
  ];
  if (tokens.some((tok) => text.includes(tok)) || hasDelimitedViewToken(text, lowerBase)) {
    return true;
  }
  const exercisesRouter =
    text.includes('router') || text.includes('routes') || text.includes('createrouter');
  return exercisesRouter && viewRoutes.some((routePath) => hasRoutePathToken(text, routePath));
}

const ROOT_UI_SCOPE_DIRS = new Set([
  'src',
  'app',
  'pages',
  'views',
  'routes',
  'components',
  'tests',
  'test',
  '__tests__',
  'e2e',
]);

function resolveUiPackageScope(file: string): string {
  const known = resolveIsolationScope(file);
  if (known) return known;
  const parts = file.replace(/\\/g, '/').split('/');
  const first = parts[0] ?? '';
  if (parts.length >= 2 && first && !ROOT_UI_SCOPE_DIRS.has(first.toLowerCase())) {
    return `${first}/`;
  }
  return '';
}

function findViewUnitTestFile(
  viewFile: string,
  viewTokens: readonly string[],
  viewRoutes: readonly string[],
  unitTexts: ReadonlyArray<readonly [string, string]>
): string | undefined {
  const lowerBase = viewTokens[0] ?? '';
  const viewScope = resolveUiPackageScope(viewFile);
  const scopedUnits = unitTexts.filter(([rel]) => {
    const unitScope = resolveUiPackageScope(rel);
    return unitScope === viewScope || unitScope === '';
  });
  const direct = scopedUnits.find(([rel]) =>
    viewTokens.some((tok) => hasDelimitedViewToken(rel.toLowerCase(), tok))
  );
  if (direct) return direct[0];
  const grouped = scopedUnits.find(([, text]) =>
    unitTextReferencesView(text, viewFile, lowerBase, viewRoutes)
  );
  return grouped?.[0];
}

function isAuditViewFile(relPath: string): boolean {
  if (isNonProductionCandidate(relPath)) return false;
  if (/(?:views|pages)\/.*?\.(?:vue|tsx|jsx|svelte)$/.test(relPath)) return true;
  if (/\.component\.ts$/i.test(relPath)) return true;
  const parts = relPath.replace(/\\/g, '/').split('/');
  const last = parts[parts.length - 1] ?? '';
  if ((last === 'page.tsx' || last === 'page.jsx') && parts.slice(0, -1).includes('app')) {
    return true;
  }
  return last === '+page.svelte' && parts.slice(0, -1).includes('routes');
}

function resolveViewLookupBaseName(viewFile: string): string {
  const baseName = path.basename(viewFile).replace(/\.[^.]+$/, '');
  if (baseName !== 'page' && baseName !== '+page') {
    return baseName;
  }
  const parts = path.dirname(viewFile).replace(/\\/g, '/').split('/');
  for (let i = parts.length - 1; i >= 0; i -= 1) {
    const seg = parts[i] ?? '';
    if (seg === 'app' || seg === 'routes' || seg === 'src') break;
    if (!(seg.startsWith('(') && seg.endsWith(')'))) {
      return trimBracketSegment(seg) || 'index';
    }
  }
  return 'index';
}

export function findUntestedUiViews(
  projectPath: string,
  files: string[]
): UntestedUiView[] {
  const viewFiles = files.filter(isAuditViewFile);
  if (viewFiles.length === 0) return [];

  const viewRouteMap = buildViewRouteMap(projectPath, files);
  const unitTexts: Array<readonly [string, string]> = files
    .filter(isFrontendUnitSuiteFile)
    .map(
      (f) => [f, stripJsCommentsForViewScan(readFileContentSafe(projectPath, f)).toLowerCase()] as const
    );

  const bddFeatures = files.filter(
    (f) => f.endsWith('.feature') && (f.includes('ui_business') || f.includes('ui'))
  );
  let uiFeatureText = '';
  for (const f of bddFeatures) {
    uiFeatureText += stripGherkinComments(readFileContentSafe(projectPath, f)).join('\n') + '\n';
  }
  const lowerFeature = uiFeatureText.toLowerCase();

  const e2eFiles = files.filter((f) => f.includes('e2e/') || f.includes('.e2e.'));
  let e2eText = '';
  for (const f of e2eFiles) {
    e2eText += stripJsCommentsForViewScan(readFileContentSafe(projectPath, f)) + '\n';
  }
  const lowerE2e = e2eText.toLowerCase();

  const untestedViews: UntestedUiView[] = [];
  for (const viewFile of viewFiles) {
    const baseName = resolveViewLookupBaseName(viewFile);
    const viewTokens = deriveViewLookupTokens(baseName);
    const viewRoutes = viewRouteMap.get(baseName.toLowerCase()) ?? [];
    const matchedUnit = findViewUnitTestFile(viewFile, viewTokens, viewRoutes, unitTexts);
    const hasUnit = matchedUnit !== undefined;
    const inBdd = matchesViewTokensOrRoutes(lowerFeature, viewTokens, viewRoutes);
    const inE2e = matchesViewTokensOrRoutes(lowerE2e, viewTokens, viewRoutes);

    if (!hasUnit || !inBdd || !inE2e) {
      untestedViews.push({
        view_file: viewFile,
        expected_unit_test: matchedUnit ?? `${path.dirname(viewFile)}/__tests__/${baseName}.unit.ts`,
        present_in_unit_test: hasUnit,
        present_in_bdd_feature: inBdd,
        present_in_e2e_spec: inE2e,
      });
    }
  }

  return untestedViews;
}

