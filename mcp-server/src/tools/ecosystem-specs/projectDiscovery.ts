// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  WorkspacePathValidationError,
  normalizeForMatch,
  resolveRealTarget,
} from '../../security/workspacePathValidator.js';
import { AI_PYTHON_TOKENS } from '../../utils/aiFrameworkTokens.js';
import {
  CANONICAL_FRONTEND_NODE_DEPS,
  CANONICAL_MOBILE_PACKAGE_DEPS,
  CANONICAL_NODE_BACKEND_DEPS,
  hasFullstackJsApiDir,
} from '../../utils/stackDetectionMarkers.js';
import { reportDebugCatchError } from '../../utils/diagnosticFormatter.js';
import { CANONICAL_IGNORED_DIRS } from '../../utils/ignoredDirs.js';
import { STATIC_OPENAPI_FILENAMES, detectProjectApiDocs } from './apiDocsDetector.js';
import {
  UTF8_ENCODING,
  type DiscoveredProject,
  type EcosystemStack,
  type ProjectRole,
} from './types.js';

const SEC_PATH_TAG = '[SEC-PATH-01]';
const TRAVERSAL_SEG_RE = /(?:^|[\\/])\.\.(?:[\\/]|$)/;
const NON_SLUG_CHARS_RE = /[^a-z0-9._-]+/g;
const TEST_FILE_SUFFIX_PATTERNS: readonly RegExp[] = [
  /\.(?:unit|spec|test|e2e)\.[cm]?[jt]sx?$/i,
  /(?:^|\/)test_[^/]+\.py$/i,
  /_test\.(?:py|go|dart|rs)$/i,
  /Test\.php$/i,
  /Tests?\.(?:cs|java|kt)$/i,
];

function isProjectTestSuffix(rel: string): boolean {
  return TEST_FILE_SUFFIX_PATTERNS.some((re) => re.test(rel));
}

const PACKAGE_JSON = 'package.json';
const PYPROJECT_TOML = 'pyproject.toml';
const COMPOSER_JSON = 'composer.json';
const REQUIREMENTS_TXT = 'requirements.txt';
const WDIO_CONF_TS = 'wdio.conf.ts';
const WDIO_CONF_JS = 'wdio.conf.js';

const PROJECT_MANIFEST_FILES: readonly string[] = [
  PACKAGE_JSON,
  PYPROJECT_TOML,
  REQUIREMENTS_TXT,
  COMPOSER_JSON,
  WDIO_CONF_TS,
  WDIO_CONF_JS,
  'capacitor.config.ts',
  'capacitor.config.json',
  'ionic.config.json',
  'angular.json',
  'svelte.config.js',
  'svelte.config.ts',
  'svelte.config.mjs',
  'next.config.js',
  'next.config.ts',
  'next.config.mjs',
  'astro.config.mjs',
  'astro.config.ts',
  'astro.config.js',
  'astro.config.cjs',
  'react-router.config.ts',
  'react-router.config.js',
  'react-router.config.mjs',
  'manage.py',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'go.mod',
  'pubspec.yaml',
  'Cargo.toml',
  '.terraform.lock.hcl',
  '.tflint.hcl',
  ...STATIC_OPENAPI_FILENAMES,
];

const MOBILE_PACKAGE_DEPS: readonly string[] = CANONICAL_MOBILE_PACKAGE_DEPS;

const NODE_BACKEND_DEPS: readonly string[] = CANONICAL_NODE_BACKEND_DEPS;

const TEST_DIR_NAMES: ReadonlySet<string> = new Set([
  'tests',
  'test',
  '__tests__',
  'e2e',
  'spec',
  'specs',
]);

const CODE_MARKER_EXTS: ReadonlySet<string> = new Set([
  '.py',
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.vue',
  '.svelte',
  '.astro',
  '.php',
  '.sh',
  '.cs',
  '.razor',
  '.cshtml',
  '.xaml',
  '.java',
  '.kt',
  '.go',
  '.dart',
  '.rs',
  '.tf',
  '.tofu',
]);

export function toPosixRel(baseDir: string, targetPath: string): string {
  return path.relative(baseDir, targetPath).replace(/\\/g, '/');
}

export function isStrictlyInsidePath(target: string, root: string): boolean {
  const normTarget = normalizeForMatch(target);
  const normRoot = normalizeForMatch(root);
  const prefix = normRoot.endsWith('/') ? normRoot : `${normRoot}/`;
  return normTarget.startsWith(prefix);
}

export function isEqualOrInsidePath(target: string, root: string): boolean {
  const normTarget = normalizeForMatch(target);
  const normRoot = normalizeForMatch(root);
  return normTarget === normRoot || isStrictlyInsidePath(normTarget, normRoot);
}

function isSymlinkEntry(targetPath: string): boolean {
  try {
    return fs.lstatSync(targetPath, { throwIfNoEntry: false })?.isSymbolicLink() ?? false;
  } catch {
    return true;
  }
}

export function assertNoSymlinkBetween(rootReal: string, candidateAbs: string): void {
  const rel = path.relative(rootReal, candidateAbs);
  if (!rel) {
    return;
  }
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new WorkspacePathValidationError(
      `${SEC_PATH_TAG} Ruta fuera de los límites del workspace '${rootReal}': '${candidateAbs}'`
    );
  }
  let cursor = rootReal;
  for (const segment of rel.split(path.sep)) {
    if (!segment || segment === '.') continue;
    cursor = path.join(cursor, segment);
    if (isSymlinkEntry(cursor)) {
      throw new WorkspacePathValidationError(
        `${SEC_PATH_TAG} Enlace simbólico rechazado por seguridad: ${cursor}`
      );
    }
  }
}

function assertCleanRelativeSegment(rawPath: string, fieldLabel: string): string {
  const normalized = rawPath.normalize('NFKC').trim();
  if (!normalized || normalized.includes('\0')) {
    throw new WorkspacePathValidationError(
      `${SEC_PATH_TAG} '${fieldLabel}' no puede estar vacío ni contener bytes NUL.`
    );
  }
  if (path.isAbsolute(normalized) || TRAVERSAL_SEG_RE.test(normalized)) {
    throw new WorkspacePathValidationError(
      `${SEC_PATH_TAG} '${fieldLabel}' debe ser una ruta relativa contenida en workspaceRoot: '${rawPath}'.`
    );
  }
  return normalized;
}

export function resolveSafeOutputDir(workspaceReal: string, rawOutputDir: string): string {
  const cleanRel = assertCleanRelativeSegment(rawOutputDir, 'outputDir');
  const candidate = path.resolve(workspaceReal, cleanRel);
  assertNoSymlinkBetween(workspaceReal, candidate);
  const resolved = resolveRealTarget(candidate);
  if (!isStrictlyInsidePath(resolved, workspaceReal)) {
    throw new WorkspacePathValidationError(
      `${SEC_PATH_TAG} outputDir debe estar estrictamente dentro de workspaceRoot: '${rawOutputDir}'.`
    );
  }
  return resolved;
}

function trimOuterDashes(input: string): string {
  let start = 0;
  let end = input.length;
  while (start < end && input[start] === '-') start += 1;
  while (end > start && input[end - 1] === '-') end -= 1;
  return input.slice(start, end);
}

export function slugifyProjectPath(relPath: string, usedSlugs: Set<string>): string {
  const base = trimOuterDashes(
    relPath.toLowerCase().replace(/\\/g, '/').replace(NON_SLUG_CHARS_RE, '-')
  );
  const rootSlug = base || 'project';
  if (!usedSlugs.has(rootSlug)) {
    usedSlugs.add(rootSlug);
    return rootSlug;
  }
  let suffix = 2;
  while (usedSlugs.has(`${rootSlug}-${suffix}`)) {
    suffix += 1;
  }
  const uniqueSlug = `${rootSlug}-${suffix}`;
  usedSlugs.add(uniqueSlug);
  return uniqueSlug;
}

export function isSafeRegularFile(filePath: string): boolean {
  try {
    const stat = fs.lstatSync(filePath, { throwIfNoEntry: false });
    return Boolean(stat && !stat.isSymbolicLink() && stat.isFile());
  } catch {
    return false;
  }
}

function safeReadUtf8(filePath: string): string {
  try {
    return isSafeRegularFile(filePath) ? fs.readFileSync(filePath, UTF8_ENCODING) : '';
  } catch (err: unknown) {
    reportDebugCatchError(`projectDiscovery.safeReadUtf8(${filePath})`, err);
    return '';
  }
}

function addObjectKeys(section: unknown, names: Set<string>): void {
  if (typeof section !== 'object' || section === null) return;
  for (const key of Object.keys(section)) {
    names.add(key);
  }
}

function parsePackageDeps(pkgPath: string): Set<string> {
  const raw = safeReadUtf8(pkgPath);
  if (!raw) return new Set<string>();
  const names = new Set<string>();
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    addObjectKeys(parsed.dependencies, names);
    addObjectKeys(parsed.devDependencies, names);
    addObjectKeys(parsed.peerDependencies, names);
  } catch (err: unknown) {
    reportDebugCatchError(`projectDiscovery.parsePackageDeps(${pkgPath})`, err);
  }
  return names;
}

function addStack(stacks: EcosystemStack[], stack: EcosystemStack): void {
  if (!stacks.includes(stack)) {
    stacks.push(stack);
  }
}

function detectPythonStacks(projectAbs: string, stacks: EcosystemStack[]): boolean {
  const pyText = `${safeReadUtf8(path.join(projectAbs, PYPROJECT_TOML))}\n${safeReadUtf8(path.join(projectAbs, REQUIREMENTS_TXT))}`;
  const hasManagePy = fs.existsSync(path.join(projectAbs, 'manage.py'));
  if (!pyText.trim() && !hasManagePy) return false;
  const lower = pyText.toLowerCase();
  addStack(stacks, lower.includes('fastapi') || lower.includes('litestar') ? 'fastapi' : 'python');
  if (AI_PYTHON_TOKENS.some((tok) => lower.includes(tok))) {
    addStack(stacks, 'ai-evals');
  }
  return (
    hasManagePy ||
    lower.includes('django') ||
    lower.includes('djangorestframework') ||
    lower.includes('flask') ||
    lower.includes('litestar')
  );
}

const MOBILE_CONFIG_FILES: readonly string[] = [
  WDIO_CONF_TS,
  WDIO_CONF_JS,
  'capacitor.config.ts',
  'capacitor.config.json',
  'ionic.config.json',
];

function hasMobileConfigOrDep(projectAbs: string, deps: ReadonlySet<string>): boolean {
  return (
    MOBILE_PACKAGE_DEPS.some((d) => deps.has(d)) ||
    MOBILE_CONFIG_FILES.some((f) => fs.existsSync(path.join(projectAbs, f)))
  );
}

function detectAuxiliaryNodeStacks(deps: ReadonlySet<string>, stacks: EcosystemStack[]): void {
  if (deps.has('promptfoo')) addStack(stacks, 'ai-evals');
  if (deps.has('lovable-tagger')) addStack(stacks, 'vibe-rescue');
}

const EXTRA_FRONTEND_DEPS: readonly string[] = CANONICAL_FRONTEND_NODE_DEPS;

function hasModernWebFramework(projectAbs: string, deps: ReadonlySet<string>): boolean {
  if (EXTRA_FRONTEND_DEPS.some((d) => deps.has(d))) return true;
  return [
    path.join(projectAbs, 'angular.json'),
    path.join(projectAbs, 'svelte.config.js'),
    path.join(projectAbs, 'svelte.config.ts'),
    path.join(projectAbs, 'svelte.config.mjs'),
    path.join(projectAbs, 'next.config.js'),
    path.join(projectAbs, 'next.config.ts'),
    path.join(projectAbs, 'next.config.mjs'),
    path.join(projectAbs, 'astro.config.mjs'),
    path.join(projectAbs, 'astro.config.ts'),
    path.join(projectAbs, 'astro.config.js'),
    path.join(projectAbs, 'astro.config.cjs'),
    path.join(projectAbs, 'react-router.config.ts'),
    path.join(projectAbs, 'react-router.config.js'),
    path.join(projectAbs, 'react-router.config.mjs'),
  ].some((cfg) => fs.existsSync(cfg));
}

function detectNodeAndMobileStacks(
  projectAbs: string,
  stacks: EcosystemStack[]
): { readonly hasMobile: boolean; readonly hasWeb: boolean; readonly hasApi: boolean } {
  const deps = parsePackageDeps(path.join(projectAbs, PACKAGE_JSON));
  const hasMobile = hasMobileConfigOrDep(projectAbs, deps);
  const hasVue = deps.has('vue') || deps.has('nuxt');
  const hasReactOrModernUi = hasModernWebFramework(projectAbs, deps);
  const hasApi = NODE_BACKEND_DEPS.some((d) => deps.has(d)) || hasFullstackJsApiDir(projectAbs);
  const hasFrontendOrMobile = hasVue || hasReactOrModernUi || hasMobile;

  if (hasVue) addStack(stacks, 'vue3');
  if (hasReactOrModernUi) addStack(stacks, 'react-frontend');
  if (hasMobile) addStack(stacks, 'mobile-appium');
  if (hasApi || (deps.size > 0 && !hasFrontendOrMobile)) {
    addStack(stacks, 'node-backend');
  }
  detectAuxiliaryNodeStacks(deps, stacks);
  return { hasMobile, hasWeb: (hasVue || hasReactOrModernUi) && !hasMobile, hasApi };
}

function detectSecondaryStacks(projectAbs: string, stacks: EcosystemStack[]): void {
  const hasComposer = fs.existsSync(path.join(projectAbs, COMPOSER_JSON));
  if (hasComposer || hasDirectExtension(projectAbs, '.php')) {
    addStack(stacks, 'php');
  }
  if (hasDirectExtension(projectAbs, '.sh')) {
    addStack(stacks, 'bash-scripts');
  }
  if (stacks.length === 0 && hasDirectExtension(projectAbs, '.py')) {
    addStack(stacks, 'python');
  }
}

function hasDirectExtension(dirPath: string, ext: string): boolean {
  try {
    return fs.readdirSync(dirPath, { withFileTypes: true }).some(
      (e) => e.isFile() && e.name.endsWith(ext)
    );
  } catch {
    return false;
  }
}

const DOTNET_MAUI_RE = /<UseMaui>\s*true\s*<\/UseMaui>|Microsoft\.Maui/i;
const DOTNET_ASPNET_RE = /Microsoft\.NET\.Sdk\.Web|Microsoft\.AspNetCore/i;
const DOTNET_BLAZOR_RE = /Microsoft\.NET\.Sdk\.BlazorWebAssembly|Microsoft\.NET\.Sdk\.Razor|Microsoft\.AspNetCore\.Components/i;
const CSPROJ_EXT = '.csproj';
const SLN_EXT = '.sln';

function listDirectMatchingFiles(dirPath: string, suffix: string): string[] {
  try {
    return fs
      .readdirSync(dirPath, { withFileTypes: true })
      .filter((e) => e.isFile() && e.name.toLowerCase().endsWith(suffix))
      .map((e) => e.name)
      .sort((a, b) => a.localeCompare(b));
  } catch {
    return [];
  }
}

function collectDirectCsprojPaths(dirPath: string, out: string[]): void {
  for (const csproj of listDirectMatchingFiles(dirPath, CSPROJ_EXT)) {
    out.push(path.join(dirPath, csproj));
  }
}

function findDotnetCsprojPaths(projectAbs: string): string[] {
  const out: string[] = [];
  collectDirectCsprojPaths(projectAbs, out);
  for (const childDir of listEligibleChildDirs(projectAbs)) {
    collectDirectCsprojPaths(childDir, out);
    for (const grandChild of listEligibleChildDirs(childDir)) {
      collectDirectCsprojPaths(grandChild, out);
    }
  }
  return out;
}

function detectDotnetStack(
  projectAbs: string,
  stacks: EcosystemStack[]
): { readonly hasMobile: boolean; readonly hasWeb: boolean; readonly hasApi: boolean } {
  const csprojs = findDotnetCsprojPaths(projectAbs);
  const hasSln = listDirectMatchingFiles(projectAbs, SLN_EXT).length > 0;
  const hasDirectCs = hasDirectExtension(projectAbs, '.cs');
  const hasDirectXaml = hasDirectExtension(projectAbs, '.xaml');
  const hasDirectRazor =
    hasDirectExtension(projectAbs, '.razor') || hasDirectExtension(projectAbs, '.cshtml');
  if (csprojs.length === 0 && !hasSln && !hasDirectCs && !hasDirectXaml && !hasDirectRazor) {
    return { hasMobile: false, hasWeb: false, hasApi: false };
  }
  addStack(stacks, 'dotnet');
  let hasMobile = hasDirectXaml;
  let hasWeb = hasDirectRazor;
  let hasApi = false;
  for (const csproj of csprojs) {
    const raw = safeReadUtf8(csproj);
    if (DOTNET_MAUI_RE.test(raw)) hasMobile = true;
    if (DOTNET_BLAZOR_RE.test(raw)) hasWeb = true;
    if (DOTNET_ASPNET_RE.test(raw)) hasApi = true;
  }
  if (!hasWeb && collectProjectSourceFiles(projectAbs, new Set(['.razor', '.cshtml']), false).length > 0) {
    hasWeb = true;
  }
  return { hasMobile, hasWeb, hasApi };
}

const GO_STDLIB_HTTP_RE = /\bhttp\.(?:HandleFunc|Handle|ListenAndServe|NewServeMux)\b/;
const IAC_MANIFEST_FILES = ['.terraform.lock.hcl', '.tflint.hcl'] as const;
const IAC_SOURCE_EXTS = ['.tf', '.tofu'] as const;

function hasGoStdlibHttpApi(projectAbs: string): boolean {
  const goFiles = collectProjectSourceFiles(projectAbs, new Set(['.go']), false).slice(0, 40);
  return goFiles.some((rel) => GO_STDLIB_HTTP_RE.test(safeReadUtf8(path.join(projectAbs, rel))));
}

function hasFlutterPubspec(projectAbs: string): boolean {
  const pubspec = safeReadUtf8(path.join(projectAbs, 'pubspec.yaml'));
  return pubspec
    .split(/\r?\n/)
    .some((ln) => /^\s*flutter\s*:/.test(ln) || /sdk\s*:\s*flutter/i.test(ln));
}

function hasIacIndicators(projectAbs: string): boolean {
  return (
    IAC_MANIFEST_FILES.some((f) => fs.existsSync(path.join(projectAbs, f))) ||
    IAC_SOURCE_EXTS.some((ext) => hasDirectExtension(projectAbs, ext))
  );
}

function detectPolyglotNativeStacks(
  projectAbs: string,
  stacks: EcosystemStack[]
): { readonly hasMobile: boolean; readonly hasApi: boolean } {
  let hasMobile = false;
  let hasApi = false;
  const javaRaw = `${safeReadUtf8(path.join(projectAbs, 'pom.xml'))}\n${safeReadUtf8(path.join(projectAbs, 'build.gradle'))}\n${safeReadUtf8(path.join(projectAbs, 'build.gradle.kts'))}`;
  if (javaRaw.trim() || hasDirectExtension(projectAbs, '.java') || hasDirectExtension(projectAbs, '.kt')) {
    addStack(stacks, 'java');
    if (/spring-boot-starter-web|webflux|quarkus|micronaut|jax-rs|ktor-server|io\.ktor/i.test(javaRaw)) hasApi = true;
  }
  const goMod = safeReadUtf8(path.join(projectAbs, 'go.mod'));
  if (goMod || hasDirectExtension(projectAbs, '.go')) {
    addStack(stacks, 'go');
    if (
      /gin-gonic|labstack\/echo|go-chi\/chi|gofiber\/fiber|gorilla\/mux/i.test(goMod) ||
      hasGoStdlibHttpApi(projectAbs)
    ) {
      hasApi = true;
    }
  }
  if (hasFlutterPubspec(projectAbs)) {
    addStack(stacks, 'flutter');
    hasMobile = true;
  }
  const cargoToml = safeReadUtf8(path.join(projectAbs, 'Cargo.toml'));
  if (cargoToml || hasDirectExtension(projectAbs, '.rs')) {
    addStack(stacks, 'rust');
    if (/\b(?:axum|actix-web|rocket|warp|tonic)\b/i.test(cargoToml)) hasApi = true;
  }
  if (hasIacIndicators(projectAbs)) {
    addStack(stacks, 'iac');
  }
  return { hasMobile, hasApi };
}

function resolveProjectRole(
  stacks: readonly EcosystemStack[],
  flags: { readonly hasMobile: boolean; readonly hasWeb: boolean; readonly hasApi: boolean },
  openApi: boolean
): ProjectRole {
  const isApi =
    flags.hasApi || stacks.includes('fastapi') || stacks.includes('php') || openApi;
  const isConsumer = flags.hasMobile || flags.hasWeb;
  if (isApi && isConsumer) return 'mixed';
  if (flags.hasMobile) return 'mobile';
  if (flags.hasWeb) return 'web';
  if (isApi) return 'api';
  return 'library';
}

function listProjectManifests(projectAbs: string): string[] {
  const found: string[] = [];
  for (const name of PROJECT_MANIFEST_FILES) {
    if (fs.existsSync(path.join(projectAbs, name))) {
      found.push(name);
    }
  }
  found.push(...listDirectMatchingFiles(projectAbs, CSPROJ_EXT));
  found.push(...listDirectMatchingFiles(projectAbs, SLN_EXT));
  return found;
}

function hasRecognizedCodeEntry(dirPath: string): boolean {
  try {
    const entries = fs.readdirSync(dirPath, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isFile() && CODE_MARKER_EXTS.has(path.extname(entry.name))) {
        return true;
      }
      if (entry.isDirectory() && (entry.name === 'src' || entry.name === 'app')) {
        return true;
      }
    }
  } catch {
    return false;
  }
  return false;
}

function isProjectCandidateDir(dirPath: string): boolean {
  if (listProjectManifests(dirPath).length > 0) {
    return true;
  }
  return fs.existsSync(path.join(dirPath, '.git')) && hasRecognizedCodeEntry(dirPath);
}

function buildDiscoveredProject(
  workspaceReal: string,
  projectAbs: string,
  usedSlugs: Set<string>
): DiscoveredProject {
  const relPath = toPosixRel(workspaceReal, projectAbs);
  const stacks: EcosystemStack[] = [];
  const pyHasApi = detectPythonStacks(projectAbs, stacks);
  const nodeFlags = detectNodeAndMobileStacks(projectAbs, stacks);
  const dotnetFlags = detectDotnetStack(projectAbs, stacks);
  const polyglotFlags = detectPolyglotNativeStacks(projectAbs, stacks);
  detectSecondaryStacks(projectAbs, stacks);
  const apiDocs = detectProjectApiDocs(projectAbs);
  const openApi = apiDocs.status === 'static_spec';
  const role = resolveProjectRole(
    stacks,
    {
      hasMobile: nodeFlags.hasMobile || dotnetFlags.hasMobile || polyglotFlags.hasMobile,
      hasWeb: nodeFlags.hasWeb || dotnetFlags.hasWeb,
      hasApi: nodeFlags.hasApi || dotnetFlags.hasApi || polyglotFlags.hasApi || pyHasApi,
    },
    openApi
  );
  return {
    slug: slugifyProjectPath(relPath, usedSlugs),
    name: path.basename(projectAbs),
    relativePath: relPath,
    absPath: projectAbs,
    role,
    stacks,
    hasOpenApi: openApi,
    apiDocs,
    manifestFiles: listProjectManifests(projectAbs),
  };
}

function listEligibleChildDirs(parentDir: string): string[] {
  const out: string[] = [];
  try {
    const entries = fs.readdirSync(parentDir, { withFileTypes: true });
    for (const entry of entries) {
      if (!entry.isDirectory() || entry.isSymbolicLink()) continue;
      if (entry.name.startsWith('.') || CANONICAL_IGNORED_DIRS.has(entry.name)) continue;
      out.push(path.join(parentDir, entry.name));
    }
  } catch (err: unknown) {
    reportDebugCatchError(`projectDiscovery.listEligibleChildDirs(${parentDir})`, err);
  }
  return out.sort((a, b) => a.localeCompare(b));
}

function resolveSingleRequestedProject(
  workspaceReal: string,
  outputRealDir: string,
  rawEntry: string
): string {
  const cleanRel = assertCleanRelativeSegment(rawEntry, 'projects');
  const candidate = path.resolve(workspaceReal, cleanRel);
  assertNoSymlinkBetween(workspaceReal, candidate);
  const realDir = resolveRealTarget(candidate);
  if (!isStrictlyInsidePath(realDir, workspaceReal)) {
    throw new WorkspacePathValidationError(
      `${SEC_PATH_TAG} Proyecto fuera de workspaceRoot: '${rawEntry}'.`
    );
  }
  if (!fs.existsSync(realDir) || !fs.statSync(realDir).isDirectory()) {
    throw new WorkspacePathValidationError(
      `${SEC_PATH_TAG} Directorio de proyecto inexistente o inválido: '${rawEntry}'.`
    );
  }
  if (isEqualOrInsidePath(outputRealDir, realDir) || isEqualOrInsidePath(realDir, outputRealDir)) {
    throw new WorkspacePathValidationError(
      `${SEC_PATH_TAG} outputDir no puede solaparse con el proyecto fuente '${rawEntry}' (huella cero).`
    );
  }
  return realDir;
}

function resolveRequestedProjectDirs(
  workspaceReal: string,
  outputRealDir: string,
  requestedProjects: readonly string[]
): string[] {
  const resolvedDirs: string[] = [];
  const seen = new Set<string>();
  for (const rawEntry of requestedProjects) {
    const realDir = resolveSingleRequestedProject(workspaceReal, outputRealDir, rawEntry);
    if (!seen.has(realDir)) {
      seen.add(realDir);
      resolvedDirs.push(realDir);
    }
  }
  return resolvedDirs;
}

function autoDiscoverProjectDirs(workspaceReal: string): string[] {
  const discovered: string[] = [];
  const topDirs = listEligibleChildDirs(workspaceReal);
  for (const dir of topDirs) {
    if (isProjectCandidateDir(dir)) {
      discovered.push(dir);
      continue;
    }
    for (const nested of listEligibleChildDirs(dir)) {
      if (isProjectCandidateDir(nested)) {
        discovered.push(nested);
      }
    }
  }
  return discovered;
}

function assertOutputDirIsolatedFromProjects(
  workspaceReal: string,
  outputRealDir: string,
  protectedProjectDirs: ReadonlySet<string>
): void {
  for (const projDir of protectedProjectDirs) {
    if (isEqualOrInsidePath(outputRealDir, projDir) || isEqualOrInsidePath(projDir, outputRealDir)) {
      throw new WorkspacePathValidationError(
        `${SEC_PATH_TAG} outputDir no puede ubicarse dentro ni contener el proyecto fuente '${toPosixRel(workspaceReal, projDir)}' (huella cero).`
      );
    }
  }
  if (fs.existsSync(outputRealDir) && isProjectCandidateDir(outputRealDir)) {
    throw new WorkspacePathValidationError(
      `${SEC_PATH_TAG} outputDir apunta a un repositorio o proyecto fuente existente '${toPosixRel(workspaceReal, outputRealDir)}' (huella cero).`
    );
  }
}

export function discoverEcosystemProjects(
  workspaceReal: string,
  outputRealDir: string,
  requestedProjects?: readonly string[]
): DiscoveredProject[] {
  const hasExplicit = Array.isArray(requestedProjects) && requestedProjects.length > 0;
  const allDiscovered = autoDiscoverProjectDirs(workspaceReal);
  const projectDirs = hasExplicit
    ? resolveRequestedProjectDirs(workspaceReal, outputRealDir, requestedProjects)
    : allDiscovered;

  assertOutputDirIsolatedFromProjects(
    workspaceReal,
    outputRealDir,
    new Set<string>([...projectDirs, ...allDiscovered])
  );

  const usedSlugs = new Set<string>();
  return projectDirs.map((dir) => buildDiscoveredProject(workspaceReal, dir, usedSlugs));
}

interface SourceWalkState {
  readonly projectAbs: string;
  readonly extensions: ReadonlySet<string>;
  readonly includeTests: boolean;
  readonly maxDepth: number;
  readonly out: string[];
}

function shouldSkipDir(dirName: string, includeTests: boolean): boolean {
  if (dirName.startsWith('.') || CANONICAL_IGNORED_DIRS.has(dirName) || dirName === 'obj') {
    return true;
  }
  return !includeTests && TEST_DIR_NAMES.has(dirName.toLowerCase());
}

function recordCandidateSourceEntry(
  entry: fs.Dirent,
  fullPath: string,
  depth: number,
  state: SourceWalkState
): void {
  if (entry.isSymbolicLink()) return;
  if (entry.isDirectory()) {
    if (!shouldSkipDir(entry.name, state.includeTests)) {
      walkSourceTree(fullPath, depth + 1, state);
    }
    return;
  }
  if (!entry.isFile() || !state.extensions.has(path.extname(entry.name).toLowerCase())) {
    return;
  }
  const rel = toPosixRel(state.projectAbs, fullPath);
  if (!state.includeTests && isProjectTestSuffix(rel)) return;
  state.out.push(rel);
}

function walkSourceTree(currentDir: string, depth: number, state: SourceWalkState): void {
  if (depth > state.maxDepth) return;
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(currentDir, { withFileTypes: true });
  } catch (err: unknown) {
    reportDebugCatchError(`projectDiscovery.walkSourceTree(${currentDir})`, err);
    return;
  }
  for (const entry of entries) {
    recordCandidateSourceEntry(entry, path.join(currentDir, entry.name), depth, state);
  }
}

export function collectProjectSourceFiles(
  projectAbs: string,
  extensions: ReadonlySet<string>,
  includeTests = false
): string[] {
  const out: string[] = [];
  walkSourceTree(projectAbs, 0, {
    projectAbs,
    extensions,
    includeTests,
    maxDepth: 8,
    out,
  });
  return out.sort((a, b) => a.localeCompare(b));
}
