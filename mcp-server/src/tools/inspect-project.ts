// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { ProjectAuditResult, BrowserTestingReadiness } from '../types.js';
import { resolveSafeProjectPath } from '../security/workspacePathValidator.js';
import { resolveSafeHomeDir } from '../services/github-fetcher.js';
import {
  evaluateUpdateStatus,
  type EvaluateUpdateOptions,
} from '../services/version-manager.js';
import { AI_PYTHON_TOKENS } from '../utils/aiFrameworkTokens.js';
import {
  CANONICAL_FRONTEND_NODE_DEPS,
  CANONICAL_MOBILE_PACKAGE_DEPS,
  CANONICAL_NODE_BACKEND_DEPS,
  hasFullstackJsApiDir,
} from '../utils/stackDetectionMarkers.js';
import { detectCompanionMcps } from '../utils/companionMcpDetector.js';
import { reportDebugCatchError } from '../utils/diagnosticFormatter.js';
import { getBrowserMcpCandidatePaths } from '../utils/ideConfigPaths.js';
import { CANONICAL_IGNORED_DIRS } from '../utils/ignoredDirs.js';
import { readQa11xConfig, type LoadedQa11xConfig } from '../services/qa11xConfig.js';
import { isRegisteredStack } from '../utils/stackRegistry.js';
import { evaluateStandard11xReadiness, isPureThinRepoConsumer } from './standardReadiness.js';

const BASH_STACK_NAME = 'bash-scripts';
const PHP_STACK_NAME = 'php';
const COMPOSER_JSON_FILE = 'composer.json';
const PHPSTAN_NEON_FILE = 'phpstan.neon';
const UTF8_ENCODING = 'utf-8';
const PACKAGE_JSON = 'package.json';
const PYPROJECT_TOML = 'pyproject.toml';
const REACT_FRONTEND_STACK = 'react-frontend';
const NODE_BACKEND_STACK = 'node-backend';
const MOBILE_APPIUM_STACK = 'mobile-appium';
const AI_EVALS_STACK = 'ai-evals';
const VIBE_RESCUE_STACK = 'vibe-rescue';
const DOTNET_STACK = 'dotnet';
const JAVA_STACK = 'java';
const GO_STACK = 'go';
const FLUTTER_STACK = 'flutter';
const RUST_STACK = 'rust';
const IAC_STACK = 'iac';
const IAC_MANIFEST_NAMES = new Set(['.terraform.lock.hcl', '.tflint.hcl', '.tofurc']);
const JAVA_MANIFEST_NAMES = new Set(['pom.xml', 'build.gradle', 'build.gradle.kts']);
const WDIO_CONF_TS = 'wdio.conf.ts';
const WDIO_CONF_JS = 'wdio.conf.js';
const PROMPTFOO_YAML = 'promptfooconfig.yaml';
const PROMPTFOO_YML = 'promptfooconfig.yml';
const AUDIT_VIBE_PY = 'audit_vibe_prototype.py';
const MOBILE_DEPS = [...CANONICAL_MOBILE_PACKAGE_DEPS];

const INSTRUCTION_BOOTSTRAP =
  "Ejecute la tool MCP 'bootstrap_or_merge_11x' para inyectar automáticamente @playwright/test, @axe-core/playwright, @lhci/cli y e2e/accessibility.e2e.ts en el proyecto.";
const INSTRUCTION_BROWSER_MCP =
  "Para inspección visual Anti-JSDOM en navegador real desde su agente IA, agregue el servidor MCP de Playwright en su configuración MCP: npx -y @playwright/mcp@latest";

const EXCLUDED_DIRS = CANONICAL_IGNORED_DIRS;

export function collectProjectFiles(projectPath: string): string[] {
  const result: string[] = [];
  function scan(currentDir: string): void {
    try {
      const entries = fs.readdirSync(currentDir, { withFileTypes: true });
      for (const entry of entries) {
        if (entry.isDirectory() && !EXCLUDED_DIRS.has(entry.name)) {
          scan(path.join(currentDir, entry.name));
        } else if (entry.isFile()) {
          const rel = path
            .relative(projectPath, path.join(currentDir, entry.name))
            .replace(/\\/g, '/');
          result.push(rel);
        }
      }
    } catch (err: unknown) {
      // Unreadable subdirectory is skipped without halting project stack inspection
      reportDebugCatchError(`inspectProject.collectProjectFiles(${currentDir})`, err);
    }
  }
  scan(projectPath);
  return result;
}

function addDetectedStack(detectedStacks: string[], stack: string): void {
  if (!detectedStacks.includes(stack)) {
    detectedStacks.push(stack);
  }
}

function collectSectionKeys(block: unknown, names: Set<string>): void {
  if (typeof block !== 'object' || block === null) {
    return;
  }
  for (const key of Object.keys(block)) {
    names.add(key);
  }
}

function extractPackageDepNames(content: string): Set<string> | null {
  try {
    const pkg = JSON.parse(content) as Record<string, unknown>;
    const names = new Set<string>();
    collectSectionKeys(pkg.dependencies, names);
    collectSectionKeys(pkg.devDependencies, names);
    collectSectionKeys(pkg.peerDependencies, names);
    return names;
  } catch (err: unknown) {
    // Malformed package.json returns null so string fallback handles partial detection
    reportDebugCatchError('inspectProject.extractPackageDepNames', err);
    return null;
  }
}

function hasAnyPackageDep(
  content: string,
  depNames: Set<string> | null,
  targets: string[]
): boolean {
  if (depNames !== null) {
    return targets.some((t) => depNames.has(t));
  }
  return targets.some((t) => content.includes(`"${t}"`) || content.includes(`'${t}'`));
}

const REQUIREMENTS_TXT = 'requirements.txt';
const MANAGE_PY = 'manage.py';
const ANGULAR_JSON = 'angular.json';
const NUXT_CONFIG_FILES = ['nuxt.config.ts', 'nuxt.config.js', 'nuxt.config.mjs'] as const;
const SVELTE_OR_NEXT_CONFIG_FILES = [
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
] as const;
const FRONTEND_NODE_DEPS = [...CANONICAL_FRONTEND_NODE_DEPS];

function isAsyncPythonApiManifest(lowerContent: string): boolean {
  return lowerContent.includes('fastapi') || lowerContent.includes('litestar');
}

function scanPythonRequirementsFiles(reqCandidates: readonly string[], detectedStacks: string[]): void {
  for (const reqPath of reqCandidates) {
    if (!fs.existsSync(reqPath)) continue;
    const content = fs.readFileSync(reqPath, UTF8_ENCODING).toLowerCase();
    addDetectedStack(detectedStacks, isAsyncPythonApiManifest(content) ? 'fastapi' : 'python');
    if (AI_PYTHON_TOKENS.some((tok) => content.includes(tok))) {
      addDetectedStack(detectedStacks, AI_EVALS_STACK);
    }
  }
}

function collectRelativeFilesByName(
  resolvedPath: string,
  files: readonly string[],
  targetNames: ReadonlySet<string>
): string[] {
  const found = new Set<string>();
  for (const rel of files) {
    const norm = rel.replace(/\\/g, '/');
    const base = path.posix.basename(norm);
    if (targetNames.has(base)) {
      found.add(path.join(resolvedPath, norm));
    }
  }
  return Array.from(found).sort((a, b) => a.localeCompare(b));
}

function inspectPythonStack(
  resolvedPath: string,
  files: readonly string[],
  detectedStacks: string[]
): boolean {
  const fixedPyproject = [
    path.join(resolvedPath, PYPROJECT_TOML),
    path.join(resolvedPath, 'fastapi', PYPROJECT_TOML),
    path.join(resolvedPath, 'backend', PYPROJECT_TOML),
    path.join(resolvedPath, 'python', PYPROJECT_TOML),
    path.join(resolvedPath, 'django', PYPROJECT_TOML),
  ];
  const discoveredPyproject = collectRelativeFilesByName(
    resolvedPath,
    files,
    new Set([PYPROJECT_TOML])
  );
  const candidates = Array.from(new Set([...fixedPyproject, ...discoveredPyproject]));
  const fixedReqs = [
    path.join(resolvedPath, REQUIREMENTS_TXT),
    path.join(resolvedPath, 'fastapi', REQUIREMENTS_TXT),
    path.join(resolvedPath, 'backend', REQUIREMENTS_TXT),
    path.join(resolvedPath, 'python', REQUIREMENTS_TXT),
    path.join(resolvedPath, 'django', REQUIREMENTS_TXT),
  ];
  const reqCandidates = Array.from(
    new Set([...fixedReqs, ...collectRelativeFilesByName(resolvedPath, files, new Set([REQUIREMENTS_TXT]))])
  );
  let checkedPyproject = 0;
  let allMypyStrict = true;

  for (const pyprojectPath of candidates) {
    if (!fs.existsSync(pyprojectPath)) continue;
    checkedPyproject += 1;
    const content = fs.readFileSync(pyprojectPath, UTF8_ENCODING);
    const lower = content.toLowerCase();
    addDetectedStack(detectedStacks, isAsyncPythonApiManifest(lower) ? 'fastapi' : 'python');
    if (AI_PYTHON_TOKENS.some((tok) => lower.includes(tok))) {
      addDetectedStack(detectedStacks, AI_EVALS_STACK);
    }
    const isStrict = content.includes('strict = true') || content.includes('strict=true');
    if (!isStrict) {
      allMypyStrict = false;
    }
  }

  scanPythonRequirementsFiles(reqCandidates, detectedStacks);

  const manageCandidates = Array.from(
    new Set([
      path.join(resolvedPath, MANAGE_PY),
      path.join(resolvedPath, 'backend', MANAGE_PY),
      path.join(resolvedPath, 'python', MANAGE_PY),
      path.join(resolvedPath, 'django', MANAGE_PY),
      ...collectRelativeFilesByName(resolvedPath, files, new Set([MANAGE_PY])),
    ])
  );
  if (manageCandidates.some((m) => fs.existsSync(m))) {
    addDetectedStack(detectedStacks, 'python');
  }

  return checkedPyproject > 0 && allMypyStrict;
}

function detectAuxiliaryNodeDeps(
  content: string,
  depNames: Set<string> | null,
  detectedStacks: string[]
): void {
  if (hasAnyPackageDep(content, depNames, ['promptfoo'])) {
    addDetectedStack(detectedStacks, AI_EVALS_STACK);
  }
  if (hasAnyPackageDep(content, depNames, ['lovable-tagger'])) {
    addDetectedStack(detectedStacks, VIBE_RESCUE_STACK);
  }
}

function hasNuxtConfig(baseDir: string): boolean {
  return NUXT_CONFIG_FILES.some((cfg) => fs.existsSync(path.join(baseDir, cfg)));
}

function hasAngularOrSvelteConfig(baseDir: string): boolean {
  if (fs.existsSync(path.join(baseDir, ANGULAR_JSON))) return true;
  return SVELTE_OR_NEXT_CONFIG_FILES.some((cfg) => fs.existsSync(path.join(baseDir, cfg)));
}

function detectNodeFrameworks(
  packageJsonPath: string,
  detectedStacks: string[],
  isMobileDir = false
): void {
  if (!fs.existsSync(packageJsonPath)) return;
  const baseDir = path.dirname(packageJsonPath);
  const content = fs.readFileSync(packageJsonPath, UTF8_ENCODING);
  const depNames = extractPackageDepNames(content);
  let matchedUiOrMobile = isMobileDir;
  if (hasAnyPackageDep(content, depNames, ['vue', 'nuxt']) || hasNuxtConfig(baseDir)) {
    addDetectedStack(detectedStacks, 'vue3');
    matchedUiOrMobile = true;
  }
  if (hasAnyPackageDep(content, depNames, FRONTEND_NODE_DEPS) || hasAngularOrSvelteConfig(baseDir)) {
    addDetectedStack(detectedStacks, REACT_FRONTEND_STACK);
    matchedUiOrMobile = true;
  }
  if (isMobileDir || hasAnyPackageDep(content, depNames, MOBILE_DEPS)) {
    addDetectedStack(detectedStacks, MOBILE_APPIUM_STACK);
    matchedUiOrMobile = true;
  }
  detectAuxiliaryNodeDeps(content, depNames, detectedStacks);
  const isBackendOrCli =
    hasAnyPackageDep(content, depNames, [...CANONICAL_NODE_BACKEND_DEPS]) ||
    hasFullstackJsApiDir(baseDir) ||
    (!matchedUiOrMobile && hasAnyPackageDep(content, depNames, ['typescript', 'vitest']));
  if (isBackendOrCli) {
    addDetectedStack(detectedStacks, NODE_BACKEND_STACK);
  }
}

function checkTsconfigStrict(tsconfigPath: string): boolean {
  if (!fs.existsSync(tsconfigPath)) return false;
  const content = fs.readFileSync(tsconfigPath, UTF8_ENCODING);
  return content.includes('"strict": true') || content.includes('"strict":true');
}

function checkNpmrcIgnoreScripts(npmrcPath: string): boolean {
  if (!fs.existsSync(npmrcPath)) return false;
  const activeLines = fs
    .readFileSync(npmrcPath, UTF8_ENCODING)
    .split(/\r?\n/)
    .filter((ln) => {
      const t = ln.trim();
      return t.length > 0 && !t.startsWith('#') && !t.startsWith(';');
    });
  return activeLines.some((ln) => /^\s*ignore-scripts\s*=\s*true(?:\s|$)/i.test(ln));
}

function inspectNodeStack(
  resolvedPath: string,
  files: readonly string[],
  detectedStacks: string[]
): { tsconfigStrict: boolean; npmrcIgnoreScripts: boolean } {
  const mobileBase = path.join(resolvedPath, MOBILE_APPIUM_STACK);
  const discoveredPkgBases = collectRelativeFilesByName(
    resolvedPath,
    files,
    new Set([PACKAGE_JSON])
  ).map((pkg) => path.dirname(pkg));
  const nodeBases = Array.from(
    new Set([
      resolvedPath,
      path.join(resolvedPath, 'vue3'),
      path.join(resolvedPath, REACT_FRONTEND_STACK),
      path.join(resolvedPath, 'frontend'),
      path.join(resolvedPath, 'web'),
      path.join(resolvedPath, 'client'),
      path.join(resolvedPath, 'angular'),
      path.join(resolvedPath, 'next'),
      path.join(resolvedPath, 'svelte'),
      path.join(resolvedPath, NODE_BACKEND_STACK),
      path.join(resolvedPath, 'mcp-server'),
      mobileBase,
      ...discoveredPkgBases,
    ])
  );

  let checkedTsconfigs = 0;
  let allTsconfigStrict = true;
  let checkedNodePkgs = 0;
  let allNpmrcIgnoreScripts = true;

  for (const base of nodeBases) {
    const pkgPath = path.join(base, PACKAGE_JSON);
    if (!fs.existsSync(pkgPath)) continue;
    checkedNodePkgs += 1;
    detectNodeFrameworks(pkgPath, detectedStacks, base === mobileBase);
    const tsPath = path.join(base, 'tsconfig.json');
    if (fs.existsSync(tsPath)) {
      checkedTsconfigs += 1;
      if (!checkTsconfigStrict(tsPath)) allTsconfigStrict = false;
    }
    if (!checkNpmrcIgnoreScripts(path.join(base, '.npmrc'))) {
      allNpmrcIgnoreScripts = false;
    }
  }

  return {
    tsconfigStrict: checkedTsconfigs > 0 && allTsconfigStrict,
    npmrcIgnoreScripts: checkedNodePkgs > 0 && allNpmrcIgnoreScripts,
  };
}

function inspectMobileAppiumStack(
  resolvedPath: string,
  files: string[],
  detectedStacks: string[]
): void {
  const hasWdio =
    fs.existsSync(path.join(resolvedPath, WDIO_CONF_TS)) ||
    fs.existsSync(path.join(resolvedPath, WDIO_CONF_JS)) ||
    fs.existsSync(path.join(resolvedPath, MOBILE_APPIUM_STACK, WDIO_CONF_TS)) ||
    fs.existsSync(path.join(resolvedPath, MOBILE_APPIUM_STACK, WDIO_CONF_JS)) ||
    files.some((f) => f.endsWith(`/${WDIO_CONF_TS}`) || f.endsWith(`/${WDIO_CONF_JS}`));
  if (hasWdio) {
    addDetectedStack(detectedStacks, MOBILE_APPIUM_STACK);
  }
}

function isAiEvalsArtifact(file: string): boolean {
  return (
    file === PROMPTFOO_YAML ||
    file === PROMPTFOO_YML ||
    (file.startsWith(`${AI_EVALS_STACK}/`) &&
      (file.endsWith('.py') ||
        file.endsWith('.ts') ||
        file.endsWith('.yaml') ||
        file.endsWith('.yml')))
  );
}

function hasAiTokenInFile(filePath: string): boolean {
  if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) return false;
  const content = fs.readFileSync(filePath, UTF8_ENCODING).toLowerCase();
  return AI_PYTHON_TOKENS.some((tok) => content.includes(tok));
}

function inspectAiEvalsStack(
  resolvedPath: string,
  files: string[],
  detectedStacks: string[]
): void {
  const aiManifestPaths = [
    path.join(resolvedPath, AI_EVALS_STACK, PYPROJECT_TOML),
    path.join(resolvedPath, REQUIREMENTS_TXT),
    path.join(resolvedPath, 'python', REQUIREMENTS_TXT),
  ];
  if (files.some(isAiEvalsArtifact) || aiManifestPaths.some(hasAiTokenInFile)) {
    addDetectedStack(detectedStacks, AI_EVALS_STACK);
  }
}

function hasNonConnectorVibeDir(resolvedPath: string, dirName: string, connectorFile: string): boolean {
  const targetPath = path.join(resolvedPath, dirName);
  if (!fs.existsSync(targetPath)) return false;
  if (!fs.statSync(targetPath).isDirectory()) return true;
  const entries = fs.readdirSync(targetPath);
  return entries.length === 0 || entries.some((entry) => entry !== connectorFile);
}

function inspectVibeRescueStack(resolvedPath: string, detectedStacks: string[]): void {
  const markers = [
    path.join(resolvedPath, AUDIT_VIBE_PY),
    path.join(resolvedPath, VIBE_RESCUE_STACK, AUDIT_VIBE_PY),
    path.join(resolvedPath, VIBE_RESCUE_STACK, 'templates', 'rls_hardening.sql'),
    path.join(resolvedPath, '.replit'),
    path.join(resolvedPath, 'replit.nix'),
  ];
  if (
    hasNonConnectorVibeDir(resolvedPath, '.lovable', 'rules.md') ||
    hasNonConnectorVibeDir(resolvedPath, '.bolt', 'prompt') ||
    hasNonConnectorVibeDir(resolvedPath, '.v0', 'rules.md') ||
    markers.some((m) => fs.existsSync(m))
  ) {
    addDetectedStack(detectedStacks, VIBE_RESCUE_STACK);
  }
}

const QA_GOVERNANCE_SHELL_BASENAMES = new Set([
  'limpieza.sh',
  'verificar-secretos.sh',
  'auditar-infra.sh',
  'auditar-pagespeed.sh',
  'generar-sbom-cyclonedx.sh',
  'actualizar-grafos-graphify.sh',
  'install-skill.sh',
  'publicar-mcp.sh',
  'probar-mcp-example.sh',
  'audit-edge.sh',
  'certify_task_completion.sh',
  'validate_calm_architecture.sh',
  'instalar-hooks.sh',
]);

function isUserBashScriptFile(rel: string): boolean {
  const norm = rel.replace(/\\/g, '/');
  if (norm.startsWith('.agents/')) return false;
  if (norm.endsWith('.bats')) return true;
  if (!norm.endsWith('.sh') && !norm.endsWith('.bash')) return false;
  const base = path.posix.basename(norm);
  if (QA_GOVERNANCE_SHELL_BASENAMES.has(base)) return false;
  return !norm.includes('/') || norm.startsWith('scripts/') || norm.startsWith('bin/') || norm.startsWith(`${BASH_STACK_NAME}/`);
}

function inspectBashStack(
  resolvedPath: string,
  files: readonly string[],
  detectedStacks: string[]
): void {
  try {
    const entries = fs.readdirSync(resolvedPath);
    const hasRootBash = entries.some(
      (e) =>
        (e.endsWith('.sh') && !QA_GOVERNANCE_SHELL_BASENAMES.has(e)) ||
        e.endsWith('.bats') ||
        e === BASH_STACK_NAME
    );
    const hasNestedBash = files.some((f) => isUserBashScriptFile(f));
    if ((hasRootBash || hasNestedBash) && !detectedStacks.includes(BASH_STACK_NAME)) {
      detectedStacks.push(BASH_STACK_NAME);
    }
  } catch (err: unknown) {
    // Unreadable project root omits optional bash stack auto-detection
    reportDebugCatchError('inspectProject.inspectBashStack', err);
  }
}

interface PhpStackContext {
  readonly projectPath: string;
  readonly files: string[];
  readonly detectedStacks: string[];
  readonly strictFlags: ProjectAuditResult['strict_flags'];
  readonly missing11xFiles: string[];
}

function inspectPhpStack(ctx: PhpStackContext): void {
  const { projectPath, files, detectedStacks, strictFlags, missing11xFiles } = ctx;
  const phpBases = [projectPath, path.join(projectPath, PHP_STACK_NAME)];
  const hasComposer = phpBases.some((base) => fs.existsSync(path.join(base, COMPOSER_JSON_FILE)));
  const hasPhpFiles = files.some((f) => f.endsWith('.php'));
  if (!hasComposer && !hasPhpFiles) {
    return;
  }
  detectedStacks.push(PHP_STACK_NAME);
  const hasPhpstan = phpBases.some(
    (base) =>
      fs.existsSync(path.join(base, PHPSTAN_NEON_FILE)) ||
      fs.existsSync(path.join(base, 'phpstan.neon.dist'))
  );
  const hasInfection = phpBases.some(
    (base) =>
      fs.existsSync(path.join(base, 'infection.json5')) ||
      fs.existsSync(path.join(base, 'infection.json.dist'))
  );
  strictFlags.phpstan_strict = hasPhpstan;
  strictFlags.infection_mutation = hasInfection;
  if (!hasPhpstan) {
    missing11xFiles.push(PHPSTAN_NEON_FILE);
  }
}

function isDotnetArtifact(relPath: string): boolean {
  const lower = relPath.toLowerCase();
  return lower.endsWith('.csproj') || lower.endsWith('.sln') || lower.endsWith('.cs');
}

function isJavaArtifact(relPath: string): boolean {
  const base = path.posix.basename(relPath);
  const lower = relPath.toLowerCase();
  return JAVA_MANIFEST_NAMES.has(base) || lower.endsWith('.java') || lower.endsWith('.kt');
}

function isGoArtifact(relPath: string): boolean {
  return path.posix.basename(relPath) === 'go.mod' || relPath.toLowerCase().endsWith('.go');
}

function isRustArtifact(relPath: string): boolean {
  return path.posix.basename(relPath) === 'Cargo.toml' || relPath.toLowerCase().endsWith('.rs');
}

function isIacArtifact(relPath: string): boolean {
  const base = path.posix.basename(relPath);
  const lower = relPath.toLowerCase();
  return (
    IAC_MANIFEST_NAMES.has(base) ||
    lower.endsWith('.tf') ||
    lower.endsWith('.tofu') ||
    lower.endsWith('.tftest.hcl') ||
    lower.endsWith('.tftest.json')
  );
}

function isFlutterPubspec(projectPath: string, relPath: string): boolean {
  if (path.posix.basename(relPath) !== 'pubspec.yaml') {
    return false;
  }
  try {
    const raw = fs.readFileSync(path.join(projectPath, relPath), UTF8_ENCODING);
    return raw.split(/\r?\n/).some((ln) => /^\s*flutter\s*:/.test(ln) || /sdk\s*:\s*flutter/i.test(ln));
  } catch (err: unknown) {
    reportDebugCatchError(`inspectProject.isFlutterPubspec(${relPath})`, err);
    return false;
  }
}

function inspectPolyglotEcosystemStacks(
  resolvedPath: string,
  files: string[],
  detectedStacks: string[]
): void {
  const detectors: ReadonlyArray<readonly [string, (relPath: string) => boolean]> = [
    [DOTNET_STACK, isDotnetArtifact],
    [JAVA_STACK, isJavaArtifact],
    [GO_STACK, isGoArtifact],
    [FLUTTER_STACK, (f) => isFlutterPubspec(resolvedPath, f)],
    [RUST_STACK, isRustArtifact],
    [IAC_STACK, isIacArtifact],
  ];
  for (const [stack, matcher] of detectors) {
    if (files.some(matcher)) {
      addDetectedStack(detectedStacks, stack);
    }
  }
}

function collectMissing11xFiles(resolvedPath: string, isPureThinRepo = false): string[] {
  const checkList: string[] = [
    'docker-compose.qa.yml',
    'Makefile',
    'lefthook.yml',
    ...(isPureThinRepo ? [] : [path.join('.agents', 'scripts', 'certify_task_completion.sh')]),
    'TESTING.md',
    'CHANGELOG.md',
  ];

  const missing: string[] = [];
  for (const item of checkList) {
    if (!fs.existsSync(path.join(resolvedPath, item))) {
      missing.push(item);
    }
  }
  return missing;
}

function hasDependencyInPackageFile(packagePath: string, packageName: string): boolean {
  const raw = fs.readFileSync(packagePath, UTF8_ENCODING);
  try {
    const pkg = JSON.parse(raw) as {
      dependencies?: Record<string, unknown>;
      devDependencies?: Record<string, unknown>;
    };
    const deps = { ...pkg.dependencies, ...pkg.devDependencies };
    return Object.prototype.hasOwnProperty.call(deps, packageName);
  } catch (err: unknown) {
    // Malformed package.json JSON falls back safely to literal token match
    reportDebugCatchError(`inspectProject.hasDependencyInPackageFile(${packagePath})`, err);
    return raw.includes(`"${packageName}"`);
  }
}

function checkPackageInstalled(projectPath: string, packageName: string): boolean {
  const candidatePaths = [
    path.join(projectPath, PACKAGE_JSON),
    path.join(projectPath, 'vue3', PACKAGE_JSON),
    path.join(projectPath, REACT_FRONTEND_STACK, PACKAGE_JSON),
    path.join(projectPath, 'frontend', PACKAGE_JSON),
  ];
  for (const p of candidatePaths) {
    if (fs.existsSync(p) && hasDependencyInPackageFile(p, packageName)) {
      return true;
    }
  }
  return false;
}

function configMentionsBrowserMcp(configFile: string): boolean {
  try {
    const content = fs.readFileSync(configFile, UTF8_ENCODING);
    return content.includes('playwright') || content.includes('chrome-devtools');
  } catch (err: unknown) {
    // Optional IDE MCP config probe: unreadable config safely reports false
    reportDebugCatchError(`inspectProject.configMentionsBrowserMcp(${configFile})`, err);
    return false;
  }
}

function checkBrowserMcpInIde(homeDir?: string): boolean {
  const baseHome = resolveSafeHomeDir(homeDir);
  const configFiles = getBrowserMcpCandidatePaths(baseHome);
  return configFiles.some(
    (configFile) => fs.existsSync(configFile) && configMentionsBrowserMcp(configFile)
  );
}

export function evaluateBrowserTestingReadiness(
  projectPath: string,
  files: string[],
  stacks: string[],
  homeDir?: string
): BrowserTestingReadiness {
  const isApplicable = stacks.includes('vue3') || stacks.includes('react-frontend');
  if (!isApplicable) {
    return {
      applicable: false,
      playwright_test_installed: false,
      axe_core_playwright_installed: false,
      lhci_cli_installed: false,
      e2e_spec_present: false,
      browser_mcp_configured_in_ide: false,
      install_instructions: [],
    };
  }

  const playwrightInstalled = checkPackageInstalled(projectPath, '@playwright/test');
  const axeInstalled = checkPackageInstalled(projectPath, '@axe-core/playwright');
  const lhciInstalled = checkPackageInstalled(projectPath, '@lhci/cli');
  const e2eSpecPresent = files.some(
    (f) => /e2e\/.*\.e2e\.(?:ts|mjs|js)$/.test(f) || /e2e[\\/].*\.e2e\.(?:ts|mjs|js)$/.test(f)
  );
  const browserMcpConfigured = checkBrowserMcpInIde(homeDir);

  const instructions: string[] = [];
  if (!playwrightInstalled || !axeInstalled || !lhciInstalled || !e2eSpecPresent) {
    instructions.push(INSTRUCTION_BOOTSTRAP);
  }
  if (!browserMcpConfigured) {
    instructions.push(INSTRUCTION_BROWSER_MCP);
  }

  return {
    applicable: true,
    playwright_test_installed: playwrightInstalled,
    axe_core_playwright_installed: axeInstalled,
    lhci_cli_installed: lhciInstalled,
    e2e_spec_present: e2eSpecPresent,
    browser_mcp_configured_in_ide: browserMcpConfigured,
    install_instructions: instructions,
  };
}

function isExcludedFromStackAutodetection(relPath: string): boolean {
  const norm = relPath.replace(/\\/g, '/');
  return (
    norm.startsWith('.agents/') ||
    norm.includes('/.agents/') ||
    norm.startsWith('scenarios/') ||
    norm.includes('/scenarios/')
  );
}

function resolveExplicitDeclaredStacks(qaConfig: LoadedQa11xConfig): string[] | null {
  if (!qaConfig.exists || !qaConfig.raw || !Array.isArray(qaConfig.raw.stacks)) {
    return null;
  }
  const declared = qaConfig.stacks.filter((stack) => isRegisteredStack(stack));
  if (declared.length > 0) {
    return declared;
  }
  if (qaConfig.raw.stacks.length === 0 && qaConfig.tierConfirmedByUser) {
    return [];
  }
  return null;
}

function appendStandalonePythonStack(
  stackFiles: readonly string[],
  detectedStacks: string[]
): void {
  const hasStandalonePython = stackFiles.some((f) => {
    const norm = f.replace(/\\/g, '/');
    return norm.endsWith('.py') && !norm.startsWith('ai-evals/') && !norm.startsWith('vibe-rescue/');
  });
  if (hasStandalonePython && !detectedStacks.includes('python') && !detectedStacks.includes('fastapi')) {
    detectedStacks.push('python');
  }
}

export type InspectProjectUpdateOptions = Partial<
  Omit<EvaluateUpdateOptions, 'projectPath' | 'homeDir'>
>;

export async function inspectProjectConfig(
  projectPathInput: string,
  homeDir?: string,
  updateOptions?: InspectProjectUpdateOptions
): Promise<ProjectAuditResult> {
  const resolvedPath = resolveSafeProjectPath(projectPathInput);

  if (!fs.existsSync(resolvedPath)) {
    throw new Error(`El directorio especificado no existe: ${resolvedPath}`);
  }

  const stat = fs.statSync(resolvedPath);
  if (!stat.isDirectory()) {
    throw new Error(`La ruta especificada no es un directorio: ${resolvedPath}`);
  }

  const detectedStacks: string[] = [];
  const files = collectProjectFiles(resolvedPath);
  const stackFiles = files.filter((f) => !isExcludedFromStackAutodetection(f));
  const qaConfig = readQa11xConfig(resolvedPath);
  const declaredStacks = resolveExplicitDeclaredStacks(qaConfig);

  const mypyStrict = inspectPythonStack(resolvedPath, stackFiles, detectedStacks);
  const { tsconfigStrict, npmrcIgnoreScripts } = inspectNodeStack(
    resolvedPath,
    stackFiles,
    detectedStacks
  );
  inspectBashStack(resolvedPath, stackFiles, detectedStacks);

  const missing11xFiles = collectMissing11xFiles(
    resolvedPath,
    isPureThinRepoConsumer(resolvedPath)
  );
  const phpMissing: string[] = [];

  const strictFlags: ProjectAuditResult['strict_flags'] = {
    mypy_strict: mypyStrict,
    tsconfig_strict: tsconfigStrict,
    npmrc_ignore_scripts: npmrcIgnoreScripts,
  };
  inspectPhpStack({
    projectPath: resolvedPath,
    files: stackFiles,
    detectedStacks,
    strictFlags,
    missing11xFiles: phpMissing,
  });
  inspectMobileAppiumStack(resolvedPath, stackFiles, detectedStacks);
  inspectAiEvalsStack(resolvedPath, stackFiles, detectedStacks);
  inspectVibeRescueStack(resolvedPath, detectedStacks);
  inspectPolyglotEcosystemStacks(resolvedPath, stackFiles, detectedStacks);
  appendStandalonePythonStack(stackFiles, detectedStacks);

  const finalStacks = declaredStacks ?? detectedStacks;
  if (finalStacks.includes(PHP_STACK_NAME)) {
    missing11xFiles.push(...phpMissing);
  }

  const companionMcps = detectCompanionMcps(homeDir);
  const browserReadiness = evaluateBrowserTestingReadiness(
    resolvedPath,
    files,
    finalStacks,
    homeDir
  );
  const updateAvailable = await evaluateUpdateStatus({
    projectPath: resolvedPath,
    homeDir,
    ...updateOptions,
  });

  const standardReadiness = evaluateStandard11xReadiness(resolvedPath, finalStacks, files);
  return {
    project_path: resolvedPath,
    detected_stacks: finalStacks,
    docker_daemon_required: true,
    has_docker_compose_qa: fs.existsSync(path.join(resolvedPath, 'docker-compose.qa.yml')),
    has_makefile: fs.existsSync(path.join(resolvedPath, 'Makefile')),
    has_lefthook: fs.existsSync(path.join(resolvedPath, 'lefthook.yml')),
    has_agents_dir: fs.existsSync(path.join(resolvedPath, '.agents')),
    has_testing_md: fs.existsSync(path.join(resolvedPath, 'TESTING.md')),
    has_changelog_md: fs.existsSync(path.join(resolvedPath, 'CHANGELOG.md')),
    strict_flags: strictFlags,
    missing_11x_files: missing11xFiles,
    recommended_next_tool: 'fetch_blueprint_bundle',
    browser_testing_readiness: browserReadiness,
    companion_mcps: companionMcps,
    standard_11x_readiness: standardReadiness,
    update_available: updateAvailable,
  };
}
