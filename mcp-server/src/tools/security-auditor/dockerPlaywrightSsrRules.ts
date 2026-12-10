// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import type { SecurityFinding } from '../../types.js';
import { pickAt, reportDebugCatchError } from '../../utils/diagnosticFormatter.js';
import { inspectDockerfileLockFile } from './healthAndSdkRules.js';
import {
  E2E_TEST_FILE_RE,
  EXACT_SEMVER_RE,
  HYDRATION_LISTENER_RE,
  JSX_PREHYDRATE_STATE_MARKERS,
  PKG_DEP_SECTIONS,
  PLAYWRIGHT_CONFIG_RE,
  PLAYWRIGHT_IMAGE_TAG_RE,
  PLAYWRIGHT_PKGS,
  QA_PLAYWRIGHT_PIN_OK_PRAGMA,
  QA_PLAYWRIGHT_PIN_REF,
  QA_PLAYWRIGHT_PIN_RULE,
  QA_SSR_HYDRATION_OK_PRAGMA,
  QA_SSR_HYDRATION_REF,
  QA_SSR_HYDRATION_RULE,
  SSR_CONFIG_NAME_RE,
  SSR_NPM_DEPS,
  SSR_PREHYDRATE_V_IF_PATTERNS,
  SSR_THEME_MARKERS,
  collectMatchingFiles,
  isAuditorSelfDefinition,
  isDockerfileEntry,
  findLineNumberContaining,
  isDockerfileOrExampleEntry,
  isTestFilePath,
  normalizeExampleRelPath,
  parseJsonObjectTextSafe,
  readTextFileSafe,
  type AuditSecurityOptions,
} from './shared.js';

export function checkQaDockerLock01LockfileAndSmoke(
  projectPath: string,
  options?: AuditSecurityOptions
): SecurityFinding[] {
  const predicate = options?.includeExamples ? isDockerfileOrExampleEntry : isDockerfileEntry;
  const dockerfiles = collectMatchingFiles(projectPath, predicate)
    .map((abs) => path.relative(projectPath, abs))
    .filter((rel) => !isTestFilePath(rel));
  const findings: SecurityFinding[] = [];

  for (const rel of dockerfiles) {
    inspectDockerfileLockFile(projectPath, rel, findings);
  }

  return findings;
}

interface PlaywrightDockerTag {
  dir: string;
  version: string;
}

function collectPlaywrightDockerTags(
  projectPath: string,
  allRelFiles: string[],
  options?: AuditSecurityOptions
): PlaywrightDockerTag[] {
  const includeExamples = options?.includeExamples ?? false;
  const composeRels = allRelFiles.filter((rel) => {
    const effective = normalizeExampleRelPath(rel, options);
    return (
      (includeExamples || !rel.endsWith('.example')) &&
      !isTestFilePath(effective) &&
      !isAuditorSelfDefinition(effective) &&
      /(?:^|\/)(?:docker-compose|compose)[^/]*\.ya?ml$/i.test(effective)
    );
  });
  const dockerPredicate = includeExamples ? isDockerfileOrExampleEntry : isDockerfileEntry;
  const dockerRels = collectMatchingFiles(projectPath, dockerPredicate)
    .map((abs) => path.relative(projectPath, abs))
    .filter((rel) => (includeExamples || !rel.endsWith('.example')) && !isTestFilePath(rel));
  const tags: PlaywrightDockerTag[] = [];

  for (const rel of new Set([...composeRels, ...dockerRels])) {
    const content = readTextFileSafe(path.join(projectPath, rel));
    if (!content || content.includes(QA_PLAYWRIGHT_PIN_OK_PRAGMA)) continue;
    const normDir = path.posix.dirname(rel.replace(/\\/g, '/'));
    for (const match of content.matchAll(PLAYWRIGHT_IMAGE_TAG_RE)) {
      if (match[1]) {
        tags.push({ dir: normDir, version: match[1] });
      }
    }
  }

  return tags;
}

function resolveExpectedPlaywrightTag(
  pkgDir: string,
  dockerTags: PlaywrightDockerTag[]
): string | null {
  const sameDir = dockerTags.find((t) => t.dir === pkgDir);
  if (sameDir) return sameDir.version;

  const ancestorOrChild = dockerTags.find(
    (t) =>
      t.dir === '.' ||
      pkgDir === '.' ||
      pkgDir.startsWith(`${t.dir}/`) ||
      t.dir.startsWith(`${pkgDir}/`)
  );
  if (ancestorOrChild) return ancestorOrChild.version;

  const uniqueVersions = new Set(dockerTags.map((t) => t.version));
  return uniqueVersions.size === 1 ? pickAt(Array.from(uniqueVersions), 0) : null;
}

function collectDeclaredPlaywrightSpecs(
  doc: Record<string, unknown>
): Array<{ pkgName: string; spec: string }> {
  const specs: Array<{ pkgName: string; spec: string }> = [];
  for (const section of PKG_DEP_SECTIONS) {
    const rawBlock = doc[section];
    if (!rawBlock || typeof rawBlock !== 'object' || Array.isArray(rawBlock)) continue;
    const block = rawBlock as Record<string, unknown>;
    for (const pkgName of PLAYWRIGHT_PKGS) {
      const val = block[pkgName];
      if (typeof val === 'string') {
        specs.push({ pkgName, spec: val.trim() });
      }
    }
  }
  return specs;
}

function inspectPackageJsonPlaywrightPin(
  projectPath: string,
  relPath: string,
  dockerTags: PlaywrightDockerTag[]
): SecurityFinding[] {
  const content = readTextFileSafe(path.join(projectPath, relPath));
  if (!content || content.includes(QA_PLAYWRIGHT_PIN_OK_PRAGMA)) return [];

  const doc = parseJsonObjectTextSafe(content);
  if (!doc) return [];

  const specs = collectDeclaredPlaywrightSpecs(doc);
  if (specs.length === 0) return [];

  const pkgDir = path.posix.dirname(relPath.replace(/\\/g, '/'));
  const expectedVersion = resolveExpectedPlaywrightTag(pkgDir, dockerTags);

  const findings: SecurityFinding[] = [];
  for (const { pkgName, spec } of specs) {
    const isExact = EXACT_SEMVER_RE.test(spec);
    if (expectedVersion ? !isExact || spec !== expectedVersion : !isExact) {
      findings.push({
        rule_id: QA_PLAYWRIGHT_PIN_RULE,
        severity: 'HIGH',
        stig_owasp_ref: QA_PLAYWRIGHT_PIN_REF,
        file: relPath,
        line: findLineNumberContaining(content, `"${pkgName}"`),
        message: expectedVersion
          ? `La dependencia "${pkgName}": "${spec}" en ${relPath} no fija la versión exacta de mcr.microsoft.com/playwright:v${expectedVersion} (riesgo de desajuste en binarios Chromium).`
          : `La dependencia mutable "${pkgName}": "${spec}" en ${relPath} usa rango semver (^/~) sin fijación exacta de versión Playwright.`,
        remediation: expectedVersion
          ? `Fijar "${pkgName}": "${expectedVersion}" sin prefijos de rango (^, ~) alineado con mcr.microsoft.com/playwright:v${expectedVersion} (o eximir con "${QA_PLAYWRIGHT_PIN_OK_PRAGMA}").`
          : `Fijar "${pkgName}" a una versión semver exacta (X.Y.Z) sin prefijos de rango (^, ~) (o eximir con "${QA_PLAYWRIGHT_PIN_OK_PRAGMA}").`,
      });
    }
  }

  return findings;
}

export function checkQaPlaywrightPin01VersionParity(
  projectPath: string,
  allRelFiles: string[],
  options?: AuditSecurityOptions
): SecurityFinding[] {
  const dockerTags = collectPlaywrightDockerTags(projectPath, allRelFiles, options);
  if (dockerTags.length === 0) return [];

  const findings: SecurityFinding[] = [];
  for (const relPath of allRelFiles) {
    const norm = normalizeExampleRelPath(relPath, options).replace(/\\/g, '/');
    if (!/(?:^|\/)package\.json$/.test(norm) || isTestFilePath(norm) || isAuditorSelfDefinition(norm)) {
      continue;
    }
    findings.push(...inspectPackageJsonPlaywrightPin(projectPath, relPath, dockerTags));
  }

  return findings;
}

const VITEPRESS_CONFIG_FILES = ['config.ts', 'config.mts', 'config.js', 'config.mjs'] as const;

function isScopeProductionSource(relPath: string): boolean {
  const norm = relPath.replace(/\\/g, '/');
  return !norm.endsWith('.example') && !isTestFilePath(norm) && !isAuditorSelfDefinition(norm);
}

function isInScopeDir(normRel: string, scopeDir: string): boolean {
  return scopeDir === '.' || normRel.startsWith(`${scopeDir}/`);
}

function isSsrExtraEntry(entry: fs.Dirent): boolean {
  if (!entry.isFile() || entry.name.endsWith('.example')) return false;
  const lower = entry.name.toLowerCase();
  return (
    lower.endsWith('.css') ||
    lower.endsWith('.mjs') ||
    lower.endsWith('.mts') ||
    lower.endsWith('.cjs')
  );
}

function hasSsrNpmDependency(pkgContent: string): boolean {
  const doc = parseJsonObjectTextSafe(pkgContent);
  if (!doc) return false;
  for (const section of PKG_DEP_SECTIONS) {
    const block = doc[section];
    if (!block || typeof block !== 'object' || Array.isArray(block)) continue;
    if (Object.keys(block).some((dep) => SSR_NPM_DEPS.has(dep))) {
      return true;
    }
  }
  return false;
}

function hasSsrEngineInSources(projectPath: string, files: readonly string[]): boolean {
  for (const rel of files) {
    if (!isScopeProductionSource(rel) || !/\.(?:ts|tsx|js|jsx|vue|svelte)$/i.test(rel)) continue;
    const text = readTextFileSafe(path.join(projectPath, rel));
    if (
      text &&
      (text.includes('createSSRApp(') ||
        text.includes('hydrateRoot(') ||
        text.includes('provideClientHydration('))
    ) {
      return true;
    }
  }
  return false;
}

interface SsrEngineScopeInput {
  readonly projectPath: string;
  readonly scopeAbsDir: string;
  readonly pkgContent: string;
  readonly scopeFiles: readonly string[];
  readonly extraFiles: readonly string[];
}

function hasSsrEngineForScope(input: SsrEngineScopeInput): boolean {
  const { projectPath, scopeAbsDir, pkgContent, scopeFiles, extraFiles } = input;
  if (hasSsrNpmDependency(pkgContent)) return true;
  if (VITEPRESS_CONFIG_FILES.some((f) => fs.existsSync(path.join(scopeAbsDir, '.vitepress', f)))) {
    return true;
  }
  const allScopeCandidates = [...scopeFiles, ...extraFiles];
  if (
    allScopeCandidates.some(
      (rel) => isScopeProductionSource(rel) && SSR_CONFIG_NAME_RE.test(rel.replace(/\\/g, '/'))
    )
  ) {
    return true;
  }
  return hasSsrEngineInSources(projectPath, allScopeCandidates);
}

function hasDualThemeMarkerForScope(
  projectPath: string,
  scopeFiles: readonly string[],
  extraFiles: readonly string[]
): boolean {
  for (const rel of [...scopeFiles, ...extraFiles]) {
    if (!isScopeProductionSource(rel)) continue;
    if (!/\.(?:ts|tsx|js|jsx|vue|svelte|html|css|mjs|mts)$/i.test(rel)) continue;
    const text = readTextFileSafe(path.join(projectPath, rel));
    if (text && SSR_THEME_MARKERS.some((marker) => text.includes(marker))) {
      return true;
    }
  }
  return false;
}

function isInsideUseEffectBlock(lines: readonly string[], idx: number): boolean {
  const start = Math.max(0, idx - 8);
  for (let j = idx; j >= start; j -= 1) {
    const trimmed = pickAt(lines, j).trim();
    if (trimmed.includes('useEffect(')) {
      return true;
    }
    if (/^return {0,4}\(/.test(trimmed)) {
      return false;
    }
  }
  return false;
}

function hasJsxConditionalMarkup(line: string): boolean {
  if (line.includes('&& <') || line.includes('&&<')) {
    return true;
  }
  if (!line.includes('{') || !line.includes('?')) {
    return false;
  }
  return line.includes('<') || line.includes(':');
}

function hasJsxPrehydrateConditionalLine(
  relPath: string,
  lines: readonly string[],
  idx: number
): boolean {
  if (!/\.(?:tsx|jsx)$/i.test(relPath)) {
    return false;
  }
  const line = pickAt(lines, idx);
  if (!JSX_PREHYDRATE_STATE_MARKERS.some((m) => line.includes(m))) {
    return false;
  }
  if (!hasJsxConditionalMarkup(line)) {
    return false;
  }
  return !isInsideUseEffectBlock(lines, idx);
}

const STANDALONE_PRAGMA_COMMENT_RE = /^(?:\/\/|\/\*|\*|<!--|#)/;

function isStandalonePragmaComment(line: string): boolean {
  const trimmed = line.trim();
  return STANDALONE_PRAGMA_COMMENT_RE.test(trimmed) && trimmed.includes(QA_SSR_HYDRATION_OK_PRAGMA);
}

const ANGULAR_PREHYDRATE_IF_RE = /(?:@if\s*\(|\*ngIf\s*=)/;

function hasSveltePrehydrateIfLine(relPath: string, line: string): boolean {
  if (!relPath.toLowerCase().endsWith('.svelte') || !/\{#if\b/.test(line)) {
    return false;
  }
  return JSX_PREHYDRATE_STATE_MARKERS.some((m) => line.includes(m));
}

function hasAngularPrehydrateIfLine(relPath: string, line: string): boolean {
  const lower = relPath.toLowerCase();
  if (!lower.endsWith('.html') && !lower.endsWith('.component.ts')) {
    return false;
  }
  return (
    ANGULAR_PREHYDRATE_IF_RE.test(line) &&
    JSX_PREHYDRATE_STATE_MARKERS.some((m) => line.includes(m))
  );
}

function isPrehydrateBranchLine(
  relPath: string,
  lines: readonly string[],
  idx: number
): boolean {
  const line = pickAt(lines, idx);
  return (
    SSR_PREHYDRATE_V_IF_PATTERNS.some((re) => re.test(line)) ||
    hasJsxPrehydrateConditionalLine(relPath, lines, idx) ||
    hasSveltePrehydrateIfLine(relPath, line) ||
    hasAngularPrehydrateIfLine(relPath, line)
  );
}

function inspectPrehydrateLinesInFile(relPath: string, content: string): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const lines = content.split(/\r?\n/);
  for (const [i, line] of lines.entries()) {
    const prev = pickAt(lines, i - 1);
    if (line.includes(QA_SSR_HYDRATION_OK_PRAGMA) || isStandalonePragmaComment(prev)) {
      continue;
    }
    if (isPrehydrateBranchLine(relPath, lines, i)) {
      findings.push({
        rule_id: QA_SSR_HYDRATION_RULE,
        severity: 'MEDIUM',
        stig_owasp_ref: QA_SSR_HYDRATION_REF,
        file: relPath,
        line: i + 1,
        message:
          'Componente SSR/SSG ramifica el DOM inicial (v-if, {#if}, @if/*ngIf o JSX condicional) según estado de cliente pre-hidratación (localStorage/dataset.theme/matchMedia), arriesgando Hydration Mismatch.',
        remediation: `Renderizar ambas ramas con CSS (display: none / hidden dark:block) y sincronizar el estado reactivo en onMounted/useEffect/onMount/afterNextRender (o eximir con ${QA_SSR_HYDRATION_OK_PRAGMA}).`,
      });
    }
  }
  return findings;
}

function isPrehydrateTargetFile(relPath: string): boolean {
  return (
    /\.(?:vue|tsx|jsx|svelte|html)$/i.test(relPath) ||
    relPath.toLowerCase().endsWith('.component.ts')
  );
}

function inspectSsrPrehydrateBranching(
  projectPath: string,
  scopeFiles: readonly string[],
  seenFiles: Set<string>
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  for (const rel of scopeFiles) {
    if (seenFiles.has(rel) || !isScopeProductionSource(rel) || !isPrehydrateTargetFile(rel)) {
      continue;
    }
    seenFiles.add(rel);
    const content = readTextFileSafe(path.join(projectPath, rel));
    if (!content) continue;
    findings.push(...inspectPrehydrateLinesInFile(rel, content));
  }
  return findings;
}

function hasDualColorSchemeCoverage(texts: readonly string[]): boolean {
  const combined = texts.join('\n');
  return (
    combined.includes('colorScheme') &&
    /['"]light['"]/.test(combined) &&
    /['"]dark['"]/.test(combined)
  );
}

function hasHydrationConsoleGuard(e2eTexts: readonly string[]): boolean {
  const combined = e2eTexts.join('\n');
  return HYDRATION_LISTENER_RE.test(combined) && /hydration/i.test(combined);
}

function findPlaywrightScopeConfigs(
  scopeDir: string,
  candidates: readonly string[],
  rootCandidates: readonly string[]
): { configs: string[]; usedRootFallback: boolean } {
  const own = candidates.filter(
    (rel) => isScopeProductionSource(rel) && PLAYWRIGHT_CONFIG_RE.test(rel.replace(/\\/g, '/'))
  );
  if (own.length > 0 || scopeDir === '.') {
    return { configs: own, usedRootFallback: false };
  }
  const rootConfigs = rootCandidates.filter((rel) => {
    const norm = rel.replace(/\\/g, '/');
    return !norm.includes('/') && isScopeProductionSource(norm) && PLAYWRIGHT_CONFIG_RE.test(norm);
  });
  return { configs: rootConfigs, usedRootFallback: rootConfigs.length > 0 };
}

function readExistingTexts(projectPath: string, relFiles: readonly string[]): string[] {
  const texts: string[] = [];
  for (const rel of relFiles) {
    const txt = readTextFileSafe(path.join(projectPath, rel));
    if (txt) texts.push(txt);
  }
  return texts;
}

function buildMissingPlaywrightHydrationMessage(hasDual: boolean, hasGuard: boolean): string {
  const missing: string[] = [];
  if (!hasDual) missing.push("cobertura dual de colorScheme ('light' y 'dark')");
  if (!hasGuard) missing.push('listeners console/pageerror verificando errores /hydration/i');
  return `Proyecto SSR/SSG con tematización dinámica carece de ${missing.join(' y ')} en la suite Playwright E2E.`;
}

interface PlaywrightHydrationInput {
  readonly projectPath: string;
  readonly scopeDir: string;
  readonly scopeFiles: readonly string[];
  readonly extraFiles: readonly string[];
  readonly allRelFiles: readonly string[];
  readonly seenConfigs: Set<string>;
}

const EMULATE_MEDIA_RE = /\bemulateMedia\s*\(([^)]*)\)/g;
const LIGHT_ONLY_SCHEME_RE = /\bcolorScheme\s*:\s*['"]light['"]/;
const BEFORE_EACH_RE = /(?<!\.)\btest\.beforeEach\s*\(|(?<!\.)\bbeforeEach\s*\(/g;
const TEST_BLOCK_START_RE = /(?<!\.)\btest\.(?:only|skip|fixme|fail|slow)\s*\(|(?<!\.)\btest\s*\(/g;
const TEST_USE_DARK_RE = /(?<!\.)\btest\.use\s*\([^)]*colorScheme\s*:\s*['"]dark['"]/s;

function hasNonLightEmulateMedia(slice: string): boolean {
  for (const match of slice.matchAll(EMULATE_MEDIA_RE)) {
    const args = match[1] ?? '';
    if (args.includes('colorScheme') && !LIGHT_ONLY_SCHEME_RE.test(args)) {
      return true;
    }
  }
  return false;
}

function hasBeforeEachEmulateMedia(txt: string): boolean {
  for (const hookMatch of txt.matchAll(BEFORE_EACH_RE)) {
    const afterHook = txt.slice(hookMatch.index);
    const nextTestIdx = afterHook.search(TEST_BLOCK_START_RE);
    const hookSlice = nextTestIdx === -1 ? afterHook : afterHook.slice(0, nextTestIdx);
    if (hasNonLightEmulateMedia(hookSlice)) {
      return true;
    }
  }
  return false;
}

function hasEmulateBeforeGotoInSameBlock(txt: string): boolean {
  if (/\bnewContext\s*\([^)]*colorScheme\s*:\s*['"]dark['"]/s.test(txt)) return true;
  if (TEST_USE_DARK_RE.test(txt)) return true;
  if (hasBeforeEachEmulateMedia(txt)) return true;
  const gotoRe = /\bpage\.goto\s*\(/g;
  let match: RegExpExecArray | null;
  while ((match = gotoRe.exec(txt)) !== null) {
    const prefix = txt.slice(0, match.index);
    const testStarts = Array.from(prefix.matchAll(TEST_BLOCK_START_RE));
    const lastStart = testStarts[testStarts.length - 1];
    const blockStart = lastStart ? lastStart.index : 0;
    const blockBeforeGoto = prefix.slice(blockStart);
    if (hasNonLightEmulateMedia(blockBeforeGoto)) {
      return true;
    }
  }
  return false;
}

function hasDarkSchemeBeforeGoto(pwTexts: readonly string[], e2eTexts: readonly string[]): boolean {
  const pwCombined = pwTexts.join('\n');
  if (/\bcolorScheme\s*:\s*['"]dark['"]/.test(pwCombined)) return true;
  return e2eTexts.some((txt) => hasEmulateBeforeGotoInSameBlock(txt));
}

function inspectPlaywrightHydrationContract(input: PlaywrightHydrationInput): SecurityFinding[] {
  const { projectPath, scopeDir, scopeFiles, extraFiles, allRelFiles, seenConfigs } = input;
  const scoped = [...scopeFiles, ...extraFiles];
  const { configs, usedRootFallback } = findPlaywrightScopeConfigs(scopeDir, scoped, allRelFiles);
  const primaryConfig = configs[0];
  if (!primaryConfig || seenConfigs.has(primaryConfig)) return [];
  seenConfigs.add(primaryConfig);

  const pwTexts = readExistingTexts(projectPath, configs);
  if (pwTexts.some((txt) => txt.includes(QA_SSR_HYDRATION_OK_PRAGMA))) return [];

  const e2ePool = usedRootFallback ? [...scoped, ...allRelFiles] : scoped;
  const e2eFiles = Array.from(
    new Set(
      e2ePool.filter((rel) => {
        const norm = rel.replace(/\\/g, '/');
        return !norm.endsWith('.example') && !isAuditorSelfDefinition(norm) && E2E_TEST_FILE_RE.test(norm);
      })
    )
  );
  const e2eTexts = readExistingTexts(projectPath, e2eFiles);
  if (e2eTexts.some((txt) => txt.includes(QA_SSR_HYDRATION_OK_PRAGMA))) return [];

  const hasDual =
    hasDualColorSchemeCoverage([...pwTexts, ...e2eTexts]) &&
    hasDarkSchemeBeforeGoto(pwTexts, e2eTexts);
  const hasGuard = hasHydrationConsoleGuard(e2eTexts);
  if (hasDual && hasGuard) return [];

  return [
    {
      rule_id: QA_SSR_HYDRATION_RULE,
      severity: 'MEDIUM',
      stig_owasp_ref: QA_SSR_HYDRATION_REF,
      file: primaryConfig,
      line: 1,
      message: buildMissingPlaywrightHydrationMessage(hasDual, hasGuard),
      remediation: `Añadir prueba Playwright con browser.newContext({ colorScheme: 'light' }) / emulateMedia cubriendo ambos esquemas y aserción sobre eventos console/pageerror para /hydration/i (o eximir con ${QA_SSR_HYDRATION_OK_PRAGMA}).`,
    },
  ];
}

const BROWSER_GLOBAL_ACCESS_RE = /\b(?:window|document|localStorage|sessionStorage)\.[A-Za-z_$]/;
const SVELTEKIT_ROUTE_FILE_RE = /(?:^|\/)\+(?:page|layout)\.svelte$/i;
const SVELTE_SCRIPT_GUARD_RE = /\b(?:onMount|\$effect)\s*\(|\bif\s*\([^)]*\bbrowser\b|\bbrowser\s*(?:&&|\?)/;
const NEXT_NON_RSC_BASENAMES = new Set([
  'error.tsx',
  'error.jsx',
  'global-error.tsx',
  'global-error.jsx',
  'route.tsx',
  'route.jsx',
]);

function isNextAppRscFile(relPath: string): boolean {
  const parts = relPath.replace(/\\/g, '/').split('/');
  const last = (parts[parts.length - 1] ?? '').toLowerCase();
  if (!last.endsWith('.tsx') && !last.endsWith('.jsx')) return false;
  if (NEXT_NON_RSC_BASENAMES.has(last)) return false;
  return parts.slice(0, -1).includes('app');
}

function hasUseClientDirective(lines: readonly string[]): boolean {
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')) {
      continue;
    }
    return trimmed.startsWith("'use client'") || trimmed.startsWith('"use client"');
  }
  return false;
}

function isGuardedBrowserGlobalLine(line: string, prevLine: string): boolean {
  const trimmed = line.trim();
  if (trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('/*')) {
    return true;
  }
  if (line.includes(QA_SSR_HYDRATION_OK_PRAGMA) || isStandalonePragmaComment(prevLine)) {
    return true;
  }
  return /\btypeof\s+(?:window|document|localStorage|sessionStorage)\b/.test(line);
}

function findNextRscGlobalViolations(relPath: string, content: string): SecurityFinding[] {
  if (!isNextAppRscFile(relPath)) return [];
  const lines = content.split(/\r?\n/);
  if (hasUseClientDirective(lines)) return [];
  const findings: SecurityFinding[] = [];
  for (const [idx, line] of lines.entries()) {
    if (!BROWSER_GLOBAL_ACCESS_RE.test(line) || isGuardedBrowserGlobalLine(line, pickAt(lines, idx - 1))) {
      continue;
    }
    findings.push({
      rule_id: QA_SSR_HYDRATION_RULE,
      severity: 'HIGH',
      stig_owasp_ref: QA_SSR_HYDRATION_REF,
      file: relPath,
      line: idx + 1,
      message:
        'React Server Component de Next.js App Router (sin directiva "use client") accede a globales del navegador (window/document/localStorage/sessionStorage) durante SSR.',
      remediation: `Añadir 'use client' con sincronización en useEffect, proteger con typeof window !== 'undefined', o eximir con ${QA_SSR_HYDRATION_OK_PRAGMA}.`,
    });
  }
  return findings;
}

function countLineBraceDelta(line: string): number {
  let delta = 0;
  for (const ch of line) {
    if (ch === '{') delta += 1;
    else if (ch === '}') delta -= 1;
  }
  return delta;
}

const EARLY_CLIENT_RETURN_GUARD_RE =
  /\bif\s*\([^)]*(?:!(?:import\.meta\.client|process\.client|browser)\b|typeof\s+window\s*===?\s*['"]undefined['"])[^)]*\)\s*return\b/;
const SCRIPT_OPEN_TAG_RE = /<script\b[^>]*>/i;
const SCRIPT_CLOSE_TAG_RE = /<\/script>/i;

function buildSvelteKitGlobalFinding(relPath: string, lineNum: number): SecurityFinding {
  return {
    rule_id: QA_SSR_HYDRATION_RULE,
    severity: 'HIGH',
    stig_owasp_ref: QA_SSR_HYDRATION_REF,
    file: relPath,
    line: lineNum,
    message:
      'Ruta SvelteKit (+page/+layout.svelte) accede en nivel raíz SSR a globales del navegador (window/document/localStorage/sessionStorage) sin guardia onMount/$effect/browser.',
    remediation: `Diferir el acceso dentro de onMount/$effect o proteger con browser ($app/environment) / typeof window !== 'undefined' (o eximir con ${QA_SSR_HYDRATION_OK_PRAGMA}).`,
  };
}

interface ScriptSsrScanOptions {
  readonly guardRe: RegExp;
  readonly buildFinding: (relPath: string, lineNum: number) => SecurityFinding;
}

interface ScriptBlockScanState {
  inScript: boolean;
  braceDepth: number;
  earlyReturnGuarded: boolean;
  prevWasBracelessGuard: boolean;
}

interface ScriptScanContext {
  readonly relPath: string;
  readonly options: ScriptSsrScanOptions;
  readonly state: ScriptBlockScanState;
  readonly findings: SecurityFinding[];
}

function scanScriptBodyFragment(
  ctx: ScriptScanContext,
  lineNum: number,
  fragment: string,
  prevLine: string
): void {
  const trimmed = fragment.trim();
  if (!trimmed || /^\s*import\b/.test(trimmed)) return;
  const { state, options } = ctx;
  if (state.braceDepth === 0 && EARLY_CLIENT_RETURN_GUARD_RE.test(trimmed)) {
    state.earlyReturnGuarded = true;
    return;
  }
  const hasLineGuard =
    state.earlyReturnGuarded ||
    state.prevWasBracelessGuard ||
    options.guardRe.test(trimmed) ||
    isGuardedBrowserGlobalLine(trimmed, prevLine);
  if (state.braceDepth === 0 && !hasLineGuard && BROWSER_GLOBAL_ACCESS_RE.test(trimmed)) {
    ctx.findings.push(options.buildFinding(ctx.relPath, lineNum));
  }
  state.prevWasBracelessGuard =
    state.braceDepth === 0 &&
    options.guardRe.test(trimmed) &&
    !trimmed.includes('{') &&
    !trimmed.includes(';');
  state.braceDepth = Math.max(0, state.braceDepth + countLineBraceDelta(trimmed));
}

function resetScriptState(state: ScriptBlockScanState, inScript: boolean): void {
  state.inScript = inScript;
  state.braceDepth = 0;
  state.earlyReturnGuarded = false;
  state.prevWasBracelessGuard = false;
}

function processScriptOpenLine(
  ctx: ScriptScanContext,
  line: string,
  lineNum: number,
  prevLine: string
): void {
  const openMatch = SCRIPT_OPEN_TAG_RE.exec(line);
  if (!openMatch) return;
  const afterOpen = line.slice(openMatch.index + openMatch[0].length);
  const closeMatch = SCRIPT_CLOSE_TAG_RE.exec(afterOpen);
  resetScriptState(ctx.state, closeMatch === null);
  const fragment = closeMatch ? afterOpen.slice(0, closeMatch.index) : afterOpen;
  if (fragment.trim().length > 0) {
    scanScriptBodyFragment(ctx, lineNum, fragment, prevLine);
  }
}

function findScriptBlockSsrGlobalViolations(
  relPath: string,
  content: string,
  options: ScriptSsrScanOptions
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const lines = content.split(/\r?\n/);
  const ctx: ScriptScanContext = {
    relPath,
    options,
    findings,
    state: {
      inScript: false,
      braceDepth: 0,
      earlyReturnGuarded: false,
      prevWasBracelessGuard: false,
    },
  };
  for (const [idx, line] of lines.entries()) {
    const prevLine = pickAt(lines, idx - 1);
    if (!ctx.state.inScript) {
      processScriptOpenLine(ctx, line, idx + 1, prevLine);
      continue;
    }
    const closeMatch = SCRIPT_CLOSE_TAG_RE.exec(line);
    if (closeMatch) {
      const beforeClose = line.slice(0, closeMatch.index);
      if (beforeClose.trim().length > 0) {
        scanScriptBodyFragment(ctx, idx + 1, beforeClose, prevLine);
      }
      resetScriptState(ctx.state, false);
      continue;
    }
    scanScriptBodyFragment(ctx, idx + 1, line, prevLine);
  }
  return findings;
}

function findSvelteKitSsrGlobalViolations(relPath: string, content: string): SecurityFinding[] {
  if (!SVELTEKIT_ROUTE_FILE_RE.test(relPath)) return [];
  return findScriptBlockSsrGlobalViolations(relPath, content, {
    guardRe: SVELTE_SCRIPT_GUARD_RE,
    buildFinding: buildSvelteKitGlobalFinding,
  });
}

const NUXT_PAGE_VUE_RE = /(?:^|\/)pages\/.+\.vue$/i;
const NUXT_SCRIPT_GUARD_RE =
  /\b(?:onMounted|onBeforeMount)\s*\(|\b(?:import\.meta\.client|process\.client)\b/;

function buildNuxtSsrGlobalFinding(relPath: string, lineNum: number): SecurityFinding {
  return {
    rule_id: QA_SSR_HYDRATION_RULE,
    severity: 'HIGH',
    stig_owasp_ref: QA_SSR_HYDRATION_REF,
    file: relPath,
    line: lineNum,
    message:
      'Página Nuxt (pages/**/*.vue) accede en nivel raíz SSR a globales del navegador (window/document/localStorage/sessionStorage) sin guardia onMounted/import.meta.client/process.client.',
    remediation: `Diferir el acceso dentro de onMounted() o proteger con import.meta.client / process.client / typeof window !== 'undefined' (o eximir con ${QA_SSR_HYDRATION_OK_PRAGMA}).`,
  };
}

function findNuxtSsrGlobalViolations(relPath: string, content: string): SecurityFinding[] {
  if (!NUXT_PAGE_VUE_RE.test(relPath)) return [];
  return findScriptBlockSsrGlobalViolations(relPath, content, {
    guardRe: NUXT_SCRIPT_GUARD_RE,
    buildFinding: buildNuxtSsrGlobalFinding,
  });
}

function isExportedModuleReactiveLine(line: string): boolean {
  const trimmed = line.trimStart();
  if (!trimmed.startsWith('export const ') && !trimmed.startsWith('export let ')) {
    return false;
  }
  const eqIdx = trimmed.indexOf('=');
  if (eqIdx === -1) return false;
  const rhs = trimmed.slice(eqIdx + 1).trimStart();
  return (
    rhs.startsWith('ref(') ||
    rhs.startsWith('ref<') ||
    rhs.startsWith('reactive(') ||
    rhs.startsWith('reactive<')
  );
}

function findModuleLevelSsrReactiveViolations(relPath: string, content: string): SecurityFinding[] {
  if (!/\.(?:ts|js|mts|mjs)$/i.test(relPath) || content.includes('defineStore(')) {
    return [];
  }
  const lines = content.split(/\r?\n/);
  const findings: SecurityFinding[] = [];
  for (const [idx, line] of lines.entries()) {
    if (!isExportedModuleReactiveLine(line)) continue;
    const prevLine = pickAt(lines, idx - 1);
    if (line.includes(QA_SSR_HYDRATION_OK_PRAGMA) || isStandalonePragmaComment(prevLine)) {
      continue;
    }
    findings.push({
      rule_id: QA_SSR_HYDRATION_RULE,
      severity: 'HIGH',
      stig_owasp_ref: QA_SSR_HYDRATION_REF,
      file: relPath,
      line: idx + 1,
      message:
        'Estado reactivo mutable exportado a nivel de módulo (ref/reactive) en proyecto SSR fuera de defineStore (riesgo de contaminación cross-request de estado).',
      remediation: `Encapsular estado SSR por petición dentro de useState() (Nuxt) o defineStore() (Pinia), nunca como singleton global exportado (o eximir con ${QA_SSR_HYDRATION_OK_PRAGMA}).`,
    });
  }
  return findings;
}

function inspectUnguardedSsrGlobals(
  projectPath: string,
  scopeFiles: readonly string[],
  seenGlobalFiles: Set<string>
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  for (const rel of scopeFiles) {
    const norm = rel.replace(/\\/g, '/');
    if (seenGlobalFiles.has(norm) || !isScopeProductionSource(norm)) {
      continue;
    }
    const isRouteSsr =
      isNextAppRscFile(norm) || SVELTEKIT_ROUTE_FILE_RE.test(norm) || NUXT_PAGE_VUE_RE.test(norm);
    const isJsModule = /\.(?:ts|js|mts|mjs)$/i.test(norm);
    if (!isRouteSsr && !isJsModule) {
      continue;
    }
    seenGlobalFiles.add(norm);
    const content = readTextFileSafe(path.join(projectPath, rel));
    if (!content) continue;
    if (isRouteSsr) {
      findings.push(...findNextRscGlobalViolations(norm, content));
      findings.push(...findSvelteKitSsrGlobalViolations(norm, content));
      findings.push(...findNuxtSsrGlobalViolations(norm, content));
    }
    if (isJsModule) {
      findings.push(...findModuleLevelSsrReactiveViolations(norm, content));
    }
  }
  return findings;
}

interface ScopeSsrHydrationInput {
  readonly projectPath: string;
  readonly pkgRel: string;
  readonly allRelFiles: readonly string[];
  readonly seenBranchFiles: Set<string>;
  readonly seenGlobalFiles: Set<string>;
  readonly seenPwConfigs: Set<string>;
}

function inspectScopeSsrHydration(input: ScopeSsrHydrationInput): SecurityFinding[] {
  const { projectPath, pkgRel, allRelFiles, seenBranchFiles, seenGlobalFiles, seenPwConfigs } =
    input;
  const pkgContent = readTextFileSafe(path.join(projectPath, pkgRel));
  if (!pkgContent || pkgContent.includes(QA_SSR_HYDRATION_OK_PRAGMA)) return [];

  const scopeDir = path.posix.dirname(pkgRel.replace(/\\/g, '/'));
  const scopeAbsDir = scopeDir === '.' ? projectPath : path.join(projectPath, scopeDir);
  const scopeFiles = allRelFiles.filter((r) => isInScopeDir(r.replace(/\\/g, '/'), scopeDir));
  const extraFiles = collectMatchingFiles(scopeAbsDir, isSsrExtraEntry).map((abs) =>
    path.relative(projectPath, abs)
  );

  if (!hasSsrEngineForScope({ projectPath, scopeAbsDir, pkgContent, scopeFiles, extraFiles })) {
    return [];
  }
  const globalFindings = inspectUnguardedSsrGlobals(projectPath, scopeFiles, seenGlobalFiles);
  if (!hasDualThemeMarkerForScope(projectPath, scopeFiles, extraFiles)) {
    return globalFindings;
  }

  return [
    ...globalFindings,
    ...inspectSsrPrehydrateBranching(projectPath, scopeFiles, seenBranchFiles),
    ...inspectPlaywrightHydrationContract({
      projectPath,
      scopeDir,
      scopeFiles,
      extraFiles,
      allRelFiles,
      seenConfigs: seenPwConfigs,
    }),
  ];
}

export function checkQaSsrHydration01DualScheme(
  projectPath: string,
  allRelFiles: string[]
): SecurityFinding[] {
  const packageRels = allRelFiles.filter((rel) => {
    const norm = rel.replace(/\\/g, '/');
    return /(?:^|\/)package\.json$/.test(norm) && isScopeProductionSource(norm);
  });
  const seenBranchFiles = new Set<string>();
  const seenGlobalFiles = new Set<string>();
  const seenPwConfigs = new Set<string>();
  const findings: SecurityFinding[] = [];

  for (const pkgRel of packageRels) {
    findings.push(
      ...inspectScopeSsrHydration({
        projectPath,
        pkgRel,
        allRelFiles,
        seenBranchFiles,
        seenGlobalFiles,
        seenPwConfigs,
      })
    );
  }

  return findings;
}

function appendPythonContainerSubdirs(projectPath: string, container: string, subDirs: Set<string>): void {
  const containerPath = path.join(projectPath, container);
  if (!fs.existsSync(containerPath)) return;
  try {
    for (const entry of fs.readdirSync(containerPath, { withFileTypes: true })) {
      if (entry.isDirectory() && !entry.name.startsWith('.')) {
        subDirs.add(path.join(container, entry.name));
      }
    }
  } catch {
    // ignore unreadable subdir container
  }
}

function collectPythonMypySubdirs(projectPath: string): string[] {
  const subDirs = new Set(['', 'fastapi', 'python', 'backend', 'django']);
  for (const container of ['apps', 'services']) {
    appendPythonContainerSubdirs(projectPath, container, subDirs);
  }
  return Array.from(subDirs);
}

function extractQaLintRecipeText(makeContent: string): string {
  const lines = makeContent.split(/\r?\n/);
  const recipe: string[] = [];
  let inQaLint = false;
  for (const line of lines) {
    if (/^qa-lint\s*:/.test(line)) {
      inQaLint = true;
      continue;
    }
    if (!inQaLint) continue;
    if (line.startsWith('\t')) {
      const trimmed = line.trim();
      if (!trimmed.startsWith('#')) recipe.push(trimmed);
      continue;
    }
    if (line.trim().length > 0 && !line.trim().startsWith('#')) break;
  }
  return recipe.join('\n');
}

export function checkQaMypy01StrictChain(projectPath: string): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const subDirs = collectPythonMypySubdirs(projectPath);

  for (const sub of subDirs) {
    const dirPath = sub ? path.join(projectPath, sub) : projectPath;
    const pyprojectPath = path.join(dirPath, 'pyproject.toml');
    const makefilePath = path.join(dirPath, 'Makefile');
    if (!fs.existsSync(pyprojectPath) || !fs.existsSync(makefilePath)) continue;

    try {
      const pyContent = fs.readFileSync(pyprojectPath, 'utf8');
      if (!pyContent.includes('[tool.mypy]')) continue;

      const makeContent = fs.readFileSync(makefilePath, 'utf8');
      const qaLintRecipe = extractQaLintRecipeText(makeContent);
      const hasQaLintWithRuff = /\bruff\b/.test(qaLintRecipe);
      const hasMypy = /\bmypy\b/.test(qaLintRecipe);
      if (hasQaLintWithRuff && !hasMypy) {
        const relMake = path.relative(projectPath, makefilePath);
        findings.push({
          rule_id: 'QA-MYPY-01',
          severity: 'HIGH',
          stig_owasp_ref: 'Standard 11X Law 2 / Pre-Push Strict Type Parity',
          file: relMake,
          line: 1,
          message:
            'pyproject.toml define [tool.mypy], pero el Makefile ejecuta ruff en qa-lint sin encadenar mypy.',
          remediation:
            'Encadenar obligatoriamente mypy --strict --cache-dir=/tmp/mypy src/ junto a ruff check y ruff format --check antes de pytest.',
        });
      }
    } catch (err: unknown) {
      // Tolerar errores puntuales de lectura de pyproject/Makefile durante escaneo de proyecto
      reportDebugCatchError('security-auditor.checkQaMypy01StrictChain', err);
    }
  }

  return findings;
}

