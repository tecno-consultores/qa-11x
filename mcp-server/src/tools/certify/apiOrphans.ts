// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { pickAt } from '../../utils/diagnosticFormatter.js';
import { extractFastifyRoutesWithHandled } from '../certifyFastifyParity.js';
import {
  type CertifyBackendRoute,
  extractDjangoRoutesFromProject,
  extractDotnetRoutes,
  extractFullstackJsFileRoutes,
  extractGoRoutes,
  extractJavaSpringRoutes,
  extractPhpRoutesEnhanced,
  extractRustRoutes,
  extractSymfonyYamlRoutes,
  isFullstackServerRouteFile,
  isTanStackApiRouteCode,
} from '../certifyFrameworkParity.js';
import {
  extractFlaskRoutesFromFiles,
  extractKoaHonoRoutesFromFiles,
  extractNestJsRoutesFromFiles,
  extractNuxtNitroRoutesFromFiles,
  isFlaskPythonCode,
  isKoaOrHonoPrefixedCode,
  isNuxtNitroRouteFile,
} from '../certifyWebFrameworksParity.js';
import {
  extractLitestarRoutesFromFiles,
  isLitestarPythonCode,
} from '../certifyLitestarParity.js';
import {
  collectApiParityFrontendDirs,
  extractFrontendCallsFromFile,
  type FrontendApiCall,
  matchesAnyRoute,
  matchesRouteWithOptionalTail,
  replaceFrontendInterpolations,
  routeVerbAllowsCall,
  trimTrailingSlashes,
} from './apiFrontendCalls.js';
import {
  buildCheckOutcome,
  collectFilesWithExtensions,
  FRONTEND_DIR,
  GATE_STATUS_FAILED,
  GATE_STATUS_PASSED,
  GATE_STATUS_SKIPPED,
  type GateCheckOutcome,
  PACKAGE_JSON_FILE,
  REACT_FRONTEND_DIR,
} from './shared.js';

export const ARCHITECTURAL_API_WHITELIST: Array<{ verb: string; path: string }> = [
  { verb: 'GET', path: '/health' },
  { verb: 'GET', path: '/api/v1/health' },
  { verb: 'GET', path: '/metrics' },
  { verb: 'POST', path: '/api/v1/mcp' },
  { verb: 'GET', path: '/users/me' },
  { verb: 'GET', path: '/api/v1/auth/me' },
  { verb: 'POST', path: '/api/v1/auth/login' },
  { verb: 'POST', path: '/api/v1/auth/refresh' },
  { verb: 'POST', path: '/api/v1/auth/logout' },
  { verb: 'GET', path: '/api/v1/auth/bootstrap-status' },
  { verb: 'POST', path: '/api/v1/auth/bootstrap' },
  { verb: 'POST', path: '/api/v1/auth/2fa/confirm-enrollment' },
  { verb: 'POST', path: '/api/v1/auth/2fa/verify' },
];

function normalizeSubRoute(sub: string): string {
  if (!sub) return '';
  return sub.startsWith('/') ? sub : `/${sub}`;
}

function hasRouteParityIgnore(code: string, matchIndex: number): boolean {
  const prefix = code.slice(0, matchIndex);
  const lineEndIdx = code.indexOf('\n', matchIndex);
  const currentLineEnd = lineEndIdx === -1 ? code.length : lineEndIdx;
  const lineStartIdx = prefix.lastIndexOf('\n') + 1;
  const currentLine = code.slice(lineStartIdx, currentLineEnd);
  if (currentLine.includes('api-parity-ignore')) {
    return true;
  }
  const prevLines = prefix.slice(0, Math.max(0, lineStartIdx - 1)).split('\n').slice(-2);
  return prevLines.some((line) => line.includes('api-parity-ignore'));
}

function extractPolyglotBackendRoutes(
  filePath: string,
  code: string,
  relFile: string
): CertifyBackendRoute[] | null {
  if (filePath.endsWith('.cs')) return extractDotnetRoutes(code, relFile);
  if (filePath.endsWith('.java') || filePath.endsWith('.kt')) {
    return extractJavaSpringRoutes(code, relFile);
  }
  if (filePath.endsWith('.go')) return extractGoRoutes(code, relFile);
  if (filePath.endsWith('.rs')) return extractRustRoutes(code, relFile);
  return null;
}

function extractSpecializedBackendRoutes(
  filePath: string,
  code: string,
  relFile: string
): CertifyBackendRoute[] | null {
  const polyglot = extractPolyglotBackendRoutes(filePath, code, relFile);
  if (polyglot !== null) return polyglot;
  if (filePath.endsWith('.php')) return extractPhpRoutesEnhanced(code, relFile);
  if (filePath.endsWith('.yaml') || filePath.endsWith('.yml')) {
    return path.basename(filePath).includes('routes') ? extractSymfonyYamlRoutes(code, relFile) : [];
  }
  if (isFullstackServerRouteFile(filePath) || isTanStackApiRouteCode(filePath, code)) {
    return extractFullstackJsFileRoutes(code, relFile);
  }
  if (isNuxtNitroRouteFile(filePath)) return [];
  if (filePath.endsWith('.py') && (isFlaskPythonCode(code) || isLitestarPythonCode(code))) return [];
  if (!filePath.endsWith('.py') && isKoaOrHonoPrefixedCode(code)) return [];
  return null;
}

export function extractBackendRoutesFromFile(
  projectPath: string,
  filePath: string
): CertifyBackendRoute[] {
  const code = fs.readFileSync(filePath, 'utf8');
  const relFile = path.relative(projectPath, filePath);
  const specialized = extractSpecializedBackendRoutes(filePath, code, relFile);
  if (specialized !== null) {
    return specialized;
  }
  const routes: CertifyBackendRoute[] = [];
  const prefixMatch = /APIRouter\([^)]*prefix\s*=\s*['"]([^'"]+)['"]/.exec(code);
  const routerPrefix = prefixMatch?.[1] ? trimTrailingSlashes(prefixMatch[1]) : '';
  const hasV1Dir = filePath.split(path.sep).includes('v1');
  const basePrefix = hasV1Dir && !routerPrefix.startsWith('/api/v1') ? '/api/v1' : '';

  const decoRegex = /@(?:\w+)\.(get|post|put|patch|delete)\(\s*['"]([^'"]*)['"]/gi;
  let m: RegExpExecArray | null;
  while ((m = decoRegex.exec(code)) !== null) {
    const verb = pickAt(m, 1).toUpperCase();
    const subNorm = normalizeSubRoute(pickAt(m, 2));
    routes.push({
      verb,
      path: `${basePrefix}${routerPrefix}${subNorm}` || '/',
      relFile,
      ignoredInParity: hasRouteParityIgnore(code, m.index),
    });
  }

  if (!filePath.endsWith('.py')) {
    const expressRegex = /\b(?:router|app|fastify|server)\.(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]/gi;
    while ((m = expressRegex.exec(code)) !== null) {
      routes.push({
        verb: pickAt(m, 1).toUpperCase(),
        path: pickAt(m, 2),
        relFile,
        ignoredInParity: hasRouteParityIgnore(code, m.index),
      });
    }
  }
  return routes;
}

function isBackendRouteReferenced(
  route: { verb: string; path: string; ignoredInParity: boolean },
  frontendCalls: Array<{ verb: string; url: string }>,
  whitelist: Array<{ verb: string; path: string }>
): boolean {
  if (route.ignoredInParity) return true;
  const concreteSample = route.path
    .replace(/\{[^{}]+\}/g, 'test_param')
    .replace(/:\w+/g, 'test_param');
  const routeVerbs = route.verb === '*' ? ['GET'] : route.verb.split('|');
  if (routeVerbs.some((v) => matchesAnyRoute(v, concreteSample, whitelist))) return true;

  for (const call of frontendCalls) {
    if (!routeVerbAllowsCall(route.verb, call.verb)) continue;
    const testCallUrl = replaceFrontendInterpolations(call.url);
    if (matchesRouteWithOptionalTail(route.path, testCallUrl)) return true;
  }
  return false;
}

function collectFrontendCallBlockers(
  frontendCalls: FrontendApiCall[],
  allAllowedRoutes: Array<{ verb: string; path: string }>
): string[] {
  const blockers: string[] = [];
  for (const call of frontendCalls) {
    if (!matchesAnyRoute(call.verb, call.url, allAllowedRoutes)) {
      blockers.push(
        `Llamada HTTP huérfana en frontend hacia endpoint inexistente (404/405): [${call.verb}] ${call.url} en ${call.relFile}`
      );
    }
  }
  return blockers;
}

function collectBackendRouteBlockers(
  backendRoutes: Array<{ verb: string; path: string; relFile: string; ignoredInParity: boolean }>,
  frontendCalls: Array<{ verb: string; url: string }>
): string[] {
  const blockers: string[] = [];
  for (const route of backendRoutes) {
    if (!isBackendRouteReferenced(route, frontendCalls, ARCHITECTURAL_API_WHITELIST)) {
      blockers.push(
        `Endpoint backend huérfano sin consumidor en frontend: [${route.verb}] ${route.path} en ${route.relFile}`
      );
    }
  }
  return blockers;
}

function collectExtraBackendScanDirs(projectPath: string): string[] {
  const dirs = [
    path.join(projectPath, 'php', 'routes'),
    path.join(projectPath, 'php', 'app'),
    path.join(projectPath, 'php', 'config'),
    path.join(projectPath, 'backend', 'routes'),
    path.join(projectPath, 'backend', 'app'),
    path.join(projectPath, 'backend', 'config'),
  ];
  if (
    fs.existsSync(path.join(projectPath, 'composer.json')) ||
    fs.existsSync(path.join(projectPath, 'routes', 'api.php'))
  ) {
    dirs.push(
      path.join(projectPath, 'routes'),
      path.join(projectPath, 'src'),
      path.join(projectPath, 'app'),
      path.join(projectPath, 'config')
    );
  }
  if (fs.existsSync(path.join(projectPath, PACKAGE_JSON_FILE))) {
    dirs.push(
      path.join(projectPath, 'src'),
      path.join(projectPath, 'app'),
      path.join(projectPath, 'app', 'routes'),
      path.join(projectPath, 'src', 'app'),
      path.join(projectPath, 'src', 'routes'),
      path.join(projectPath, 'src', 'pages', 'api'),
      path.join(projectPath, 'server', 'api'),
      path.join(projectPath, 'server', 'routes')
    );
  }
  dirs.push(
    path.join(projectPath, FRONTEND_DIR, 'app'),
    path.join(projectPath, FRONTEND_DIR, 'app', 'routes'),
    path.join(projectPath, FRONTEND_DIR, 'src', 'app'),
    path.join(projectPath, FRONTEND_DIR, 'src', 'routes'),
    path.join(projectPath, FRONTEND_DIR, 'src', 'pages', 'api'),
    path.join(projectPath, FRONTEND_DIR, 'server', 'api'),
    path.join(projectPath, FRONTEND_DIR, 'server', 'routes'),
    path.join(projectPath, 'vue3', 'server', 'api'),
    path.join(projectPath, 'vue3', 'server', 'routes'),
    path.join(projectPath, REACT_FRONTEND_DIR, 'app'),
    path.join(projectPath, REACT_FRONTEND_DIR, 'app', 'routes'),
    path.join(projectPath, REACT_FRONTEND_DIR, 'src', 'app'),
    path.join(projectPath, REACT_FRONTEND_DIR, 'src', 'routes'),
    path.join(projectPath, REACT_FRONTEND_DIR, 'src', 'pages', 'api'),
    path.join(projectPath, 'Controllers'),
    path.join(projectPath, 'src', 'main', 'java'),
    path.join(projectPath, 'src', 'main', 'kotlin'),
    path.join(projectPath, 'cmd'),
    path.join(projectPath, 'internal'),
    path.join(projectPath, 'pkg'),
    path.join(projectPath, 'dotnet', 'src'),
    path.join(projectPath, 'java', 'src'),
    path.join(projectPath, 'go'),
    path.join(projectPath, 'rust', 'src')
  );
  if (
    fs.existsSync(path.join(projectPath, 'Cargo.toml')) ||
    fs.existsSync(path.join(projectPath, 'pyproject.toml')) ||
    fs.existsSync(path.join(projectPath, 'requirements.txt'))
  ) {
    dirs.push(path.join(projectPath, 'src'));
  }
  return Array.from(new Set(dirs));
}

function dedupeCertifyRoutes(routes: readonly CertifyBackendRoute[]): CertifyBackendRoute[] {
  const seen = new Set<string>();
  const out: CertifyBackendRoute[] = [];
  for (const r of routes) {
    const key = `${r.verb}:${r.path}:${r.relFile}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(r);
    }
  }
  return out;
}

function hasExtraBackendProjectMarker(projectPath: string): boolean {
  const markers = [
    path.join(projectPath, 'routes', 'api.php'),
    path.join(projectPath, 'php', 'routes', 'api.php'),
    path.join(projectPath, 'manage.py'),
    path.join(projectPath, 'python', 'manage.py'),
    path.join(projectPath, 'backend', 'manage.py'),
    path.join(projectPath, 'pyproject.toml'),
    path.join(projectPath, 'server', 'api'),
    path.join(projectPath, 'server', 'routes'),
  ];
  return markers.some((marker) => fs.existsSync(marker));
}

function shouldSkipOrphanApiCheck(params: {
  onlyPhpWithoutRoutes: boolean;
  backendCount: number;
  frontendCount: number;
  hasFrontendDir: boolean;
  hasBackendMarker: boolean;
}): boolean {
  if (params.onlyPhpWithoutRoutes || (params.backendCount === 0 && params.frontendCount === 0)) {
    return true;
  }
  if (params.backendCount > 0 && params.frontendCount === 0 && !params.hasFrontendDir) {
    return true;
  }
  return params.frontendCount > 0 && params.backendCount === 0 && !params.hasBackendMarker;
}

export function checkZeroOrphanApiEndpoints(projectPath: string): GateCheckOutcome {
  const phpSrcDir = path.join(projectPath, 'php', 'src');
  const substackBackendDirs = [
    path.join(projectPath, 'fastapi', 'src'),
    path.join(projectPath, 'python', 'src'),
    path.join(projectPath, 'node-backend', 'src'),
    phpSrcDir,
  ];
  const coreBackendDirs = [
    ...substackBackendDirs,
    path.join(projectPath, 'backend', 'src'),
    path.join(projectPath, 'src', 'api'),
  ];
  const allBackendDirs = Array.from(
    new Set([...coreBackendDirs, ...collectExtraBackendScanDirs(projectPath)])
  );
  const frontendDirs = collectApiParityFrontendDirs(
    projectPath,
    substackBackendDirs.some((d) => fs.existsSync(d))
  );

  const existingCoreDirs = coreBackendDirs.filter((d) => fs.existsSync(d));
  const hasBackendMarker =
    existingCoreDirs.length > 0 || hasExtraBackendProjectMarker(projectPath);
  const hasFrontendDir = frontendDirs.some((d) => fs.existsSync(d));
  const backendFiles = Array.from(
    new Set(
      allBackendDirs.flatMap((d) =>
        collectFilesWithExtensions(d, [
          '.py',
          '.ts',
          '.tsx',
          '.js',
          '.jsx',
          '.php',
          '.yaml',
          '.yml',
          '.cs',
          '.java',
          '.kt',
          '.go',
          '.rs',
        ])
      )
    )
  );
  const frontendFiles = Array.from(
    new Set(
      frontendDirs.flatMap((d) =>
        collectFilesWithExtensions(d, ['.ts', '.tsx', '.vue', '.svelte', '.astro', '.js', '.jsx', '.dart', '.razor', '.cshtml'])
      )
    )
  );

  const fastifyParity = extractFastifyRoutesWithHandled(projectPath, backendFiles);
  const backendRoutes = dedupeCertifyRoutes([
    ...backendFiles
      .filter((f) => !fastifyParity.handledRelFiles.has(path.relative(projectPath, f)))
      .flatMap((f) => extractBackendRoutesFromFile(projectPath, f)),
    ...extractFlaskRoutesFromFiles(projectPath, backendFiles),
    ...extractLitestarRoutesFromFiles(projectPath, backendFiles),
    ...extractNestJsRoutesFromFiles(projectPath, backendFiles),
    ...extractKoaHonoRoutesFromFiles(projectPath, backendFiles),
    ...fastifyParity.routes,
    ...extractNuxtNitroRoutesFromFiles(projectPath, backendFiles),
    ...extractDjangoRoutesFromProject(projectPath),
  ]);
  const frontendCalls = frontendFiles.flatMap((f) => extractFrontendCallsFromFile(projectPath, f));
  const onlyPhpWithoutRoutes =
    existingCoreDirs.length === 1 &&
    existingCoreDirs[0] === phpSrcDir &&
    backendRoutes.length === 0;

  if (
    shouldSkipOrphanApiCheck({
      onlyPhpWithoutRoutes,
      backendCount: backendRoutes.length,
      frontendCount: frontendCalls.length,
      hasFrontendDir,
      hasBackendMarker,
    })
  ) {
    return buildCheckOutcome(GATE_STATUS_SKIPPED);
  }

  const allAllowedRoutes = [...backendRoutes, ...ARCHITECTURAL_API_WHITELIST];
  const blockers = [
    ...collectFrontendCallBlockers(frontendCalls, allAllowedRoutes),
    ...collectBackendRouteBlockers(backendRoutes, frontendCalls),
  ];

  return buildCheckOutcome(blockers.length === 0 ? GATE_STATUS_PASSED : GATE_STATUS_FAILED, blockers);
}
