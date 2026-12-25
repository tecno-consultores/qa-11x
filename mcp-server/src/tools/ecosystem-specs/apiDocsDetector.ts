// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { reportDebugCatchError } from '../../utils/diagnosticFormatter.js';
import { CANONICAL_IGNORED_DIRS } from '../../utils/ignoredDirs.js';
import {
  UTF8_ENCODING,
  type ApiDocsDetectionStatus,
  type ProjectApiDocsInfo,
} from './types.js';

export const STATIC_OPENAPI_FILENAMES: readonly string[] = [
  'openapi.json',
  'openapi.yaml',
  'openapi.yml',
  'swagger.json',
  'swagger.yaml',
  'swagger.yml',
  'api-spec.json',
  'api-spec.yaml',
  'api-spec.yml',
];

export const STATIC_OPENAPI_SUBDIRS: readonly string[] = [
  '',
  'docs',
  'spec',
  'api',
  'public',
  'static',
];

const NODE_RUNTIME_SWAGGER_DEPS: readonly string[] = [
  'swagger-ui-express',
  'swagger-ui-dist',
  'swagger-jsdoc',
  '@nestjs/swagger',
  '@fastify/swagger',
  '@fastify/swagger-ui',
  'swagger-autogen',
  'tsoa',
  '@hono/zod-openapi',
  'koa2-swagger-ui',
  'redoc-express',
];

const PYTHON_RUNTIME_SWAGGER_PKGS: readonly string[] = [
  'flasgger',
  'flask-restx',
  'flask-smorest',
  'drf-spectacular',
  'drf-yasg',
  'apispec',
  'connexion',
  'litestar',
];

const PHP_RUNTIME_SWAGGER_PKGS: readonly string[] = [
  'darkaonline/l5-swagger',
  'zircote/swagger-php',
  'nelmio/api-doc-bundle',
  'api-platform/core',
  'dedoc/scramble',
  'knuckleswtf/scribe',
];

const DOTNET_RUNTIME_SWAGGER_PKGS: readonly string[] = [
  'Swashbuckle.AspNetCore',
  'NSwag.AspNetCore',
  'Microsoft.AspNetCore.OpenApi',
  'Scalar.AspNetCore',
];

const JVM_RUNTIME_SWAGGER_PKGS: readonly string[] = [
  'springdoc-openapi',
  'quarkus-smallrye-openapi',
  'micronaut-openapi',
  'ktor-server-openapi',
  'ktor-server-swagger',
];

const CODE_SCAN_EXTS: ReadonlySet<string> = new Set([
  '.ts',
  '.js',
  '.mjs',
  '.cjs',
  '.py',
  '.php',
  '.cs',
]);

const CODE_FALLBACK_PATTERNS: ReadonlyArray<readonly [RegExp, string]> = [
  [/\bSwaggerModule\.createDocument\b/, '@nestjs/swagger'],
  [/\bswaggerUi\.setup\b/, 'swagger-ui-express'],
  [/\bregister\(\s*fastifySwagger\b|['"]@fastify\/swagger(?:-ui)?['"]/, '@fastify/swagger'],
  [/\bkoaSwagger\s*\(/, 'koa2-swagger-ui'],
  [/@OA\\Info\b|#\[OA\\Info\b/, 'zircote/swagger-php'],
  [/\bAddSwaggerGen\b|\bUseSwagger\b/, 'Swashbuckle.AspNetCore'],
  [/\bMapOpenApi\b/, 'Microsoft.AspNetCore.OpenApi'],
];

const SCALAR_DEP_RE = /^@scalar\/[a-z0-9-]+-api-reference$/i;
const OPENAPI_URL_NONE_RE = /\bopenapi_url\s*=\s*None\b/;
const FASTAPI_CTOR_RE = /\bFastAPI\s*\(/g;
const DOTNET_SKIP_DIRS: ReadonlySet<string> = new Set(['obj', 'bin', 'tests', 'test', '__tests__']);
const MAX_CODE_FILES_TO_SCAN = 120;

interface ApiDocsCollector {
  readonly frameworks: Set<string>;
  readonly evidence: Set<string>;
}

function isRegularFileNoSymlink(filePath: string): boolean {
  const stat = fs.lstatSync(filePath, { throwIfNoEntry: false });
  return Boolean(stat && !stat.isSymbolicLink() && stat.isFile());
}

function safeReadUtf8(filePath: string): string {
  try {
    return isRegularFileNoSymlink(filePath) ? fs.readFileSync(filePath, UTF8_ENCODING) : '';
  } catch (err: unknown) {
    reportDebugCatchError(`apiDocsDetector.safeReadUtf8(${filePath})`, err);
    return '';
  }
}

function toPosixRel(baseDir: string, fullPath: string): string {
  return path.relative(baseDir, fullPath).replace(/\\/g, '/');
}

function collectFilesByPredicate(
  rootDir: string,
  maxDepth: number,
  maxFiles: number,
  matcher: (fileName: string) => boolean
): string[] {
  const found: string[] = [];
  const walk = (dir: string, depth: number): void => {
    if (depth > maxDepth || found.length >= maxFiles) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (found.length >= maxFiles || entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!entry.name.startsWith('.') && !CANONICAL_IGNORED_DIRS.has(entry.name) && !DOTNET_SKIP_DIRS.has(entry.name.toLowerCase())) {
          walk(full, depth + 1);
        }
      } else if (entry.isFile() && matcher(entry.name)) {
        found.push(full);
      }
    }
  };
  walk(rootDir, 0);
  return found.sort((a, b) => a.localeCompare(b));
}

function findStaticSpecFiles(projectAbs: string): string[] {
  const specs: string[] = [];
  for (const sub of STATIC_OPENAPI_SUBDIRS) {
    for (const name of STATIC_OPENAPI_FILENAMES) {
      const rel = sub ? `${sub}/${name}` : name;
      if (isRegularFileNoSymlink(path.join(projectAbs, rel))) {
        specs.push(rel);
      }
    }
  }
  return specs;
}

function collectJsonDepNames(parsed: Record<string, unknown>, keys: readonly string[]): string[] {
  const names: string[] = [];
  for (const sectionKey of keys) {
    const section = parsed[sectionKey];
    if (typeof section === 'object' && section !== null) {
      names.push(...Object.keys(section));
    }
  }
  return names;
}

function detectNodeManifestSwagger(projectAbs: string, col: ApiDocsCollector): void {
  const raw = safeReadUtf8(path.join(projectAbs, 'package.json'));
  if (!raw) return;
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(raw) as Record<string, unknown>;
  } catch {
    return;
  }
  const deps = new Set(collectJsonDepNames(parsed, ['dependencies', 'devDependencies', 'peerDependencies']));
  for (const pkg of NODE_RUNTIME_SWAGGER_DEPS) {
    if (deps.has(pkg)) {
      col.frameworks.add(pkg);
      col.evidence.add(`package.json:${pkg}`);
    }
  }
  for (const dep of deps) {
    if (SCALAR_DEP_RE.test(dep)) {
      col.frameworks.add(dep);
      col.evidence.add(`package.json:${dep}`);
    }
  }
}

function sliceBalancedParenCall(content: string, openIdx: number, maxLen: number): string {
  const limit = Math.min(content.length, openIdx + maxLen);
  let depth = 0;
  for (let i = openIdx; i < limit; i += 1) {
    if (content[i] === '(') depth += 1;
    else if (content[i] === ')') {
      depth -= 1;
      if (depth === 0) return content.slice(openIdx + 1, i);
    }
  }
  return content.slice(openIdx + 1, limit);
}

function isFastApiOpenApiDisabledInCode(pyFiles: readonly string[]): boolean {
  let sawDisabled = false;
  let sawEnabled = false;
  for (const full of pyFiles) {
    const content = safeReadUtf8(full);
    FASTAPI_CTOR_RE.lastIndex = 0;
    let m = FASTAPI_CTOR_RE.exec(content);
    while (m !== null) {
      const openIdx = content.indexOf('(', m.index);
      const args = sliceBalancedParenCall(content, openIdx, 600);
      if (OPENAPI_URL_NONE_RE.test(args)) sawDisabled = true;
      else sawEnabled = true;
      m = FASTAPI_CTOR_RE.exec(content);
    }
  }
  return sawDisabled && !sawEnabled;
}

function stripHashComments(raw: string): string {
  return raw
    .split(/\r?\n/)
    .map((line) => {
      const hashIdx = line.indexOf('#');
      return hashIdx >= 0 ? line.slice(0, hashIdx) : line;
    })
    .join('\n');
}

function hasPythonPkgToken(lowerText: string, pkg: string): boolean {
  let idx = lowerText.indexOf(pkg);
  while (idx >= 0) {
    const before = idx > 0 ? lowerText.charAt(idx - 1) : '';
    const after = lowerText.charAt(idx + pkg.length);
    if (!/[a-z0-9_-]/.test(before) && !/[a-z0-9_-]/.test(after)) return true;
    idx = lowerText.indexOf(pkg, idx + pkg.length);
  }
  return false;
}

function scanSinglePythonManifest(
  sourceLabel: string,
  raw: string,
  col: ApiDocsCollector
): boolean {
  if (!raw.trim()) return false;
  const cleaned = stripHashComments(raw).toLowerCase();
  for (const pkg of PYTHON_RUNTIME_SWAGGER_PKGS) {
    if (hasPythonPkgToken(cleaned, pkg)) {
      col.frameworks.add(pkg);
      col.evidence.add(`${sourceLabel}:${pkg}`);
    }
  }
  return hasPythonPkgToken(cleaned, 'fastapi');
}

function detectPythonManifestSwagger(
  projectAbs: string,
  pyFiles: readonly string[],
  col: ApiDocsCollector
): void {
  const manifests: ReadonlyArray<readonly [string, string]> = [
    ['pyproject.toml', safeReadUtf8(path.join(projectAbs, 'pyproject.toml'))],
    ['requirements.txt', safeReadUtf8(path.join(projectAbs, 'requirements.txt'))],
  ];
  let fastApiSource: string | null = null;
  for (const [label, raw] of manifests) {
    if (scanSinglePythonManifest(label, raw, col) && !fastApiSource) {
      fastApiSource = label;
    }
  }
  if (fastApiSource && !isFastApiOpenApiDisabledInCode(pyFiles)) {
    col.frameworks.add('fastapi');
    col.evidence.add(`${fastApiSource}:fastapi`);
  }
}

function detectPhpManifestSwagger(projectAbs: string, col: ApiDocsCollector): void {
  const raw = safeReadUtf8(path.join(projectAbs, 'composer.json'));
  if (!raw) return;
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(raw) as Record<string, unknown>;
  } catch {
    return;
  }
  const deps = new Set(
    collectJsonDepNames(parsed, ['require', 'require-dev']).map((k) => k.toLowerCase())
  );
  for (const pkg of PHP_RUNTIME_SWAGGER_PKGS) {
    if (deps.has(pkg)) {
      col.frameworks.add(pkg);
      col.evidence.add(`composer.json:${pkg}`);
    }
  }
}

function detectDotnetCsprojSwagger(projectAbs: string, col: ApiDocsCollector): void {
  const csprojs = collectFilesByPredicate(projectAbs, 4, 20, (n) => n.toLowerCase().endsWith('.csproj'));
  for (const full of csprojs) {
    const raw = safeReadUtf8(full);
    const lower = raw.toLowerCase();
    const rel = toPosixRel(projectAbs, full);
    for (const pkg of DOTNET_RUNTIME_SWAGGER_PKGS) {
      if (lower.includes(pkg.toLowerCase())) {
        col.frameworks.add(pkg);
        col.evidence.add(`${rel}:${pkg}`);
      }
    }
  }
}

function detectJvmBuildSwagger(projectAbs: string, col: ApiDocsCollector): void {
  const buildFiles = collectFilesByPredicate(
    projectAbs,
    4,
    20,
    (n) => n === 'pom.xml' || n === 'build.gradle' || n === 'build.gradle.kts'
  );
  for (const full of buildFiles) {
    const lower = safeReadUtf8(full).toLowerCase();
    const rel = toPosixRel(projectAbs, full);
    for (const pkg of JVM_RUNTIME_SWAGGER_PKGS) {
      if (lower.includes(pkg)) {
        col.frameworks.add(pkg);
        col.evidence.add(`${rel}:${pkg}`);
      }
    }
  }
}

function detectCodeFallbackSwagger(
  projectAbs: string,
  codeFiles: readonly string[],
  col: ApiDocsCollector
): void {
  for (const full of codeFiles) {
    const content = safeReadUtf8(full);
    if (!content) continue;
    const rel = toPosixRel(projectAbs, full);
    for (const [re, fw] of CODE_FALLBACK_PATTERNS) {
      if (re.test(content)) {
        col.frameworks.add(fw);
        col.evidence.add(`${rel}:${fw}`);
      }
    }
  }
}

export function detectProjectApiDocs(projectAbs: string): ProjectApiDocsInfo {
  const staticSpecFiles = findStaticSpecFiles(projectAbs);
  const col: ApiDocsCollector = {
    frameworks: new Set<string>(),
    evidence: new Set<string>(staticSpecFiles),
  };
  const codeFiles = collectFilesByPredicate(
    projectAbs,
    6,
    MAX_CODE_FILES_TO_SCAN,
    (name) => CODE_SCAN_EXTS.has(path.extname(name).toLowerCase())
  );
  const pyFiles = codeFiles.filter((f) => f.endsWith('.py'));

  detectNodeManifestSwagger(projectAbs, col);
  detectPythonManifestSwagger(projectAbs, pyFiles, col);
  detectPhpManifestSwagger(projectAbs, col);
  detectDotnetCsprojSwagger(projectAbs, col);
  detectJvmBuildSwagger(projectAbs, col);
  detectCodeFallbackSwagger(projectAbs, codeFiles, col);

  const runtimeFrameworks = Array.from(col.frameworks).sort((a, b) => a.localeCompare(b));
  let status: ApiDocsDetectionStatus = 'none';
  if (staticSpecFiles.length > 0) {
    status = 'static_spec';
  } else if (runtimeFrameworks.length > 0) {
    status = 'runtime_swagger';
  }

  return {
    status,
    static_spec_files: staticSpecFiles,
    runtime_frameworks: runtimeFrameworks,
    evidence: Array.from(col.evidence).sort((a, b) => a.localeCompare(b)),
  };
}
