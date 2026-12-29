// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'fs';
import * as path from 'path';
import type { execFile, execFileSync } from 'child_process';
import { reportDebugCatchError } from '../../utils/diagnosticFormatter.js';
import {
  COMPOSE_QA_FILE,
  COMPOSER_STAGE_SET,
  DOCKER_BINARY,
  MAX_EXEC_BUFFER_BYTES,
  PREFERRED_QA_SERVICES,
  resolveHostUidGid,
  resolveSafeCacheTarget,
  type ExecCommandOutcome,
  type FallbackCommandStep,
} from './coverageHarvest.js';

function measureLeadingSpaces(line: string): number {
  let count = 0;
  while (count < line.length && line.charAt(count) === ' ') {
    count += 1;
  }
  return count;
}

function parseIndentedServiceName(line: string, expectedIndent: number): string | null {
  const indent = measureLeadingSpaces(line);
  if (indent === 0 || (expectedIndent > 0 && indent !== expectedIndent)) {
    return null;
  }
  const colonIdx = line.indexOf(':', indent);
  if (colonIdx <= indent) {
    return null;
  }
  const candidate = line.slice(indent, colonIdx);
  const rest = line.slice(colonIdx + 1).trim();
  if (/^[A-Za-z0-9_-]+$/.test(candidate) && (!rest || rest.startsWith('#'))) {
    return candidate;
  }
  return null;
}

function extractComposeServices(composeContent: string): string[] {
  const services: string[] = [];
  let inServices = false;
  let serviceIndent = 0;
  for (const line of composeContent.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }
    if (trimmed === 'services:') {
      inServices = true;
      continue;
    }
    if (!inServices) {
      continue;
    }
    if (!line.startsWith(' ') && !line.startsWith('\t')) {
      break;
    }
    const svc = parseIndentedServiceName(line, serviceIndent);
    if (svc) {
      if (serviceIndent === 0) {
        serviceIndent = measureLeadingSpaces(line);
      }
      services.push(svc);
    }
  }
  return services;
}

function buildComposeRunPrefix(
  service: string,
  uidGid: string,
  extraEnv: readonly string[] = []
): string[] {
  const args = [
    'compose',
    '-f',
    COMPOSE_QA_FILE,
    'run',
    '--rm',
    '-T',
    '-u',
    uidGid,
    '-e',
    'HOME=/tmp',
  ];
  for (const envPair of extraEnv) {
    args.push('-e', envPair);
  }
  args.push(service);
  return args;
}

const PACKAGE_JSON_NAME = 'package.json';

function readPackageScripts(resolvedPath: string): Record<string, string> {
  try {
    const raw = fs.readFileSync(path.join(resolvedPath, PACKAGE_JSON_NAME), 'utf8');
    const parsed = JSON.parse(raw) as { scripts?: unknown };
    if (!parsed.scripts || typeof parsed.scripts !== 'object' || Array.isArray(parsed.scripts)) {
      return {};
    }
    return parsed.scripts as Record<string, string>;
  } catch (err: unknown) {
    // Optional package.json scripts probe: non-Node or malformed package.json falls back to empty scripts
    reportDebugCatchError('ephemeralRunner.readPackageScripts', err);
    return {};
  }
}

function resolveUiE2eDirectCommands(
  stage: string,
  services: readonly string[],
  hasPkgJson: boolean,
  uidGid: string
): string[][] | null {
  if (!hasPkgJson || !services.includes('ui-e2e')) {
    return null;
  }
  if (stage === 'e2e') {
    const cmd =
      'if [ -x ./node_modules/.bin/playwright ]; then ./node_modules/.bin/playwright test; ' +
      'elif command -v pnpm >/dev/null 2>&1; then pnpm exec playwright test; ' +
      'else corepack pnpm exec playwright test; fi';
    return [[...buildComposeRunPrefix('ui-e2e', uidGid), 'bash', '-c', cmd]];
  }
  if (stage === 'perf') {
    const cmd =
      'export CHROME_PATH=$(ls -d /ms-playwright/chromium-*/chrome-linux*/chrome 2>/dev/null | head -n 1) && ' +
      'if [ -x ./node_modules/.bin/lhci ]; then ./node_modules/.bin/lhci autorun --config=lighthouserc.cjs; ' +
      'elif command -v pnpm >/dev/null 2>&1; then pnpm run test:perf; ' +
      'else corepack pnpm run test:perf; fi';
    return [[...buildComposeRunPrefix('ui-e2e', uidGid), 'bash', '-c', cmd]];
  }
  return null;
}

function isBareInteractiveNgTest(scriptBody: string | undefined): boolean {
  if (!scriptBody || !/\bng\s+test\b/.test(scriptBody)) {
    return false;
  }
  return !/--(?:no-watch|watch\s*=\s*false)\b/.test(scriptBody);
}

function resolveNodeDirectCommands(
  resolvedPath: string,
  primaryService: string,
  stage: string,
  uidGid: string
): string[][] | null {
  const scripts = readPackageScripts(resolvedPath);
  const hasAngularJson = fs.existsSync(path.join(resolvedPath, 'angular.json'));
  if (stage === 'lint') {
    const lintArgs =
      hasAngularJson && !scripts.lint ? ['pnpm', 'exec', 'ng', 'lint'] : ['pnpm', 'run', 'lint'];
    return [[...buildComposeRunPrefix(primaryService, uidGid), ...lintArgs]];
  }
  if (stage === 'unit') {
    const dedicatedScript = ['test:coverage', 'test:unit'].find((name) => Boolean(scripts[name]));
    if (
      !dedicatedScript &&
      hasAngularJson &&
      (!scripts.test || isBareInteractiveNgTest(scripts.test))
    ) {
      return [
        [
          ...buildComposeRunPrefix(primaryService, uidGid),
          'pnpm',
          'exec',
          'ng',
          'test',
          '--watch=false',
          '--code-coverage',
        ],
      ];
    }
    const unitScript = dedicatedScript ?? (scripts.test ? 'test' : 'test:unit');
    return [[...buildComposeRunPrefix(primaryService, uidGid), 'pnpm', 'run', unitScript]];
  }
  if (stage === 'mutation' && scripts.mutate) {
    return [[...buildComposeRunPrefix(primaryService, uidGid), 'pnpm', 'run', 'mutate']];
  }
  return null;
}

function resolvePythonCodeTargets(resolvedPath: string): {
  readonly lintCmd: string;
  readonly covTarget: string;
} {
  const isDjangoRootLayout =
    fs.existsSync(path.join(resolvedPath, 'manage.py')) &&
    !fs.existsSync(path.join(resolvedPath, 'src'));
  if (isDjangoRootLayout) {
    return {
      lintCmd: 'ruff check . && mypy --strict --cache-dir=/tmp/mypy .',
      covTarget: '--cov=.',
    };
  }
  return {
    lintCmd: 'ruff check src tests && mypy --strict --cache-dir=/tmp/mypy src',
    covTarget: '--cov=src',
  };
}

function resolvePythonDirectCommands(
  resolvedPath: string,
  primaryService: string,
  stage: string,
  uidGid: string
): string[][] | null {
  const { lintCmd, covTarget } = resolvePythonCodeTargets(resolvedPath);
  if (stage === 'lint') {
    return [
      [
        ...buildComposeRunPrefix(primaryService, uidGid, ['RUFF_CACHE_DIR=/tmp/ruff-cache']),
        'sh',
        '-c',
        lintCmd,
      ],
    ];
  }
  if (stage === 'unit') {
    return [
      [
        ...buildComposeRunPrefix(primaryService, uidGid, ['COVERAGE_FILE=/tmp/.coverage']),
        'pytest',
        '-o',
        'cache_dir=/tmp/pytest-cache',
        '--import-mode=importlib',
        covTarget,
        '--cov-branch',
        '--cov-fail-under=95',
        '--cov-report=xml:.agents/.cache/coverage/python.xml',
      ],
    ];
  }
  if (stage === 'migration') {
    if (fs.existsSync(path.join(resolvedPath, 'alembic.ini'))) {
      return [[...buildComposeRunPrefix(primaryService, uidGid), 'alembic', 'upgrade', 'head']];
    }
    if (fs.existsSync(path.join(resolvedPath, 'manage.py'))) {
      return [
        [
          ...buildComposeRunPrefix(primaryService, uidGid),
          'sh',
          '-c',
          'python manage.py makemigrations --check --dry-run && python manage.py migrate --noinput',
        ],
      ];
    }
  }
  return null;
}

function hasDotnetRootManifest(resolvedPath: string): boolean {
  try {
    return fs.readdirSync(resolvedPath).some((entry) => {
      const lower = entry.toLowerCase();
      return lower.endsWith('.csproj') || lower.endsWith('.sln');
    });
  } catch (err: unknown) {
    reportDebugCatchError('ephemeralRunner.hasDotnetRootManifest', err);
    return false;
  }
}

function buildShellStageCommand(
  primaryService: string,
  uidGid: string,
  stageCommands: Readonly<Record<string, string>>,
  stage: string
): string[][] | null {
  const script = stageCommands[stage];
  if (!script) {
    return null;
  }
  return [[...buildComposeRunPrefix(primaryService, uidGid), 'sh', '-c', script]];
}

function isOfflineEnvActive(): boolean {
  const raw = (process.env.QA_OFFLINE ?? '').trim().toLowerCase();
  return raw === '1' || raw === 'true';
}

function buildDotnetStageCommands(offline: boolean): Readonly<Record<string, string>> {
  const restore = offline
    ? 'dotnet restore --locked-mode --source /nuget/packages -p:NuGetAudit=false'
    : 'dotnet restore --locked-mode';
  return {
    lint: `${restore} && dotnet format --verify-no-changes --no-restore && dotnet build --no-restore -warnaserror`,
    unit: `${restore} && dotnet test --no-restore --collect:"XPlat Code Coverage" --results-directory TestResults`,
    mutation: `${restore} && dotnet stryker`,
  };
}

function buildMavenStageCommands(offline: boolean): Readonly<Record<string, string>> {
  const flags = offline ? '-B -ntp -o' : '-B -ntp';
  return {
    lint: `mvn ${flags} test-compile checkstyle:check pmd:check spotbugs:check`,
    unit: `mvn ${flags} test jacoco:report`,
    mutation: `mvn ${flags} org.pitest:pitest-maven:mutationCoverage`,
  };
}

function buildGradleStageCommands(offline: boolean): Readonly<Record<string, string>> {
  const flags = offline ? '--no-daemon --offline' : '--no-daemon';
  return {
    lint: `gradle ${flags} compileJava compileTestJava check -x test`,
    unit: `gradle ${flags} test jacocoTestReport`,
    mutation: `gradle ${flags} pitest`,
  };
}

function buildGoStageCommands(offline: boolean): Readonly<Record<string, string>> {
  const dlPrefix = offline ? '' : 'go mod download && ';
  return {
    lint: `${dlPrefix}golangci-lint run --modules-download-mode=readonly ./...`,
    unit: `mkdir -p coverage && ${dlPrefix}go test -mod=readonly -race -coverprofile=coverage/coverage.out -covermode=atomic ./... && go tool cover -func=coverage/coverage.out | tail -n 1`,
    mutation: `${dlPrefix}gremlins unleash --threshold-efficacy 80 --workers 1 ./...`,
  };
}

function buildFlutterStageCommands(offline: boolean): Readonly<Record<string, string>> {
  const pubGet = offline
    ? 'flutter pub get --offline --enforce-lockfile'
    : 'flutter pub get --enforce-lockfile';
  return {
    lint: `${pubGet} && dart format --output=none --set-exit-if-changed . && dart analyze --fatal-infos --fatal-warnings`,
    unit: `${pubGet} && flutter test --no-pub --coverage && lcov --summary coverage/lcov.info`,
    mutation: `${pubGet} && mutation_test -o mutation-report mutation_test.xml`,
  };
}

function buildRustStageCommands(offline: boolean): Readonly<Record<string, string>> {
  const lockFlags = offline ? '--locked --offline' : '--locked';
  return {
    lint: `cargo fmt --all -- --check && cargo clippy ${lockFlags} --all-targets -- -D warnings`,
    unit: `mkdir -p coverage && RUSTC_WRAPPER='' cargo llvm-cov ${lockFlags} --cobertura --output-path coverage.xml --fail-under-lines 95 && RUSTC_WRAPPER='' cargo llvm-cov report --summary-only`,
    mutation: `cargo mutants --jobs 1 --output mutants.out -- ${lockFlags}`,
  };
}

function hasIacRootManifest(resolvedPath: string): boolean {
  try {
    return fs.readdirSync(resolvedPath).some((entry) => {
      const lower = entry.toLowerCase();
      return (
        lower.endsWith('.tf') ||
        lower.endsWith('.tofu') ||
        lower === '.tflint.hcl' ||
        lower === '.terraform.lock.hcl'
      );
    });
  } catch (err: unknown) {
    reportDebugCatchError('ephemeralRunner.hasIacRootManifest', err);
    return false;
  }
}

function buildIacStageCommands(primaryService: string): Readonly<Record<string, string>> {
  const engine = primaryService === 'qa-terraform' ? 'terraform' : 'tofu';
  return {
    lint: `${engine} fmt -check -recursive && tflint --recursive && ([ ! -d policy ] || conftest test --policy policy .)`,
    unit: `${engine} init -backend=false && ${engine} validate && ${engine} test`,
  };
}

function resolvePolyglotDirectCommands(
  resolvedPath: string,
  primaryService: string,
  stage: string,
  uidGid: string
): string[][] | null {
  const offline = isOfflineEnvActive();
  const hasGradle =
    fs.existsSync(path.join(resolvedPath, 'build.gradle')) ||
    fs.existsSync(path.join(resolvedPath, 'build.gradle.kts'));
  const stackTable: ReadonlyArray<readonly [() => boolean, () => Readonly<Record<string, string>>]> = [
    [() => hasDotnetRootManifest(resolvedPath), () => buildDotnetStageCommands(offline)],
    [() => fs.existsSync(path.join(resolvedPath, 'pom.xml')), () => buildMavenStageCommands(offline)],
    [() => hasGradle, () => buildGradleStageCommands(offline)],
    [() => fs.existsSync(path.join(resolvedPath, 'go.mod')), () => buildGoStageCommands(offline)],
    [() => fs.existsSync(path.join(resolvedPath, 'pubspec.yaml')), () => buildFlutterStageCommands(offline)],
    [() => fs.existsSync(path.join(resolvedPath, 'Cargo.toml')), () => buildRustStageCommands(offline)],
    [() => hasIacRootManifest(resolvedPath), () => buildIacStageCommands(primaryService)],
  ];
  const matched = stackTable.find(([check]) => check());
  return matched ? buildShellStageCommand(primaryService, uidGid, matched[1](), stage) : null;
}

function stripYamlComment(line: string): string {
  const hashIdx = line.indexOf('#');
  return (hashIdx === -1 ? line : line.slice(0, hashIdx)).trimEnd();
}

function matchTwoSpaceServiceKey(line: string): string | null {
  if (!line.startsWith('  ') || line.startsWith('   ')) return null;
  const body = stripYamlComment(line.slice(2));
  if (!body.endsWith(':')) return null;
  const key = body.slice(0, -1);
  return /^[A-Za-z0-9_.-]+$/.test(key) ? key : null;
}

function parseServiceProfileFromBlock(blockLines: readonly string[]): string | null {
  let inProfiles = false;
  for (const line of blockLines) {
    const inlineProf = /^ {4}profiles:\s*\[([^\]]+)\]/.exec(line);
    if (inlineProf?.[1]) {
      const first = inlineProf[1].split(',')[0]?.trim().replace(/^['"]|['"]$/g, '');
      return first || null;
    }
    if (stripYamlComment(line) === '    profiles:') {
      inProfiles = true;
      continue;
    }
    if (inProfiles) {
      const itemM = /^ {6}-\s*['"]?([A-Za-z0-9_.-]+)['"]?/.exec(line);
      if (itemM?.[1]) return itemM[1];
      if (/^ {4}[A-Za-z0-9_.-]+:/.test(line)) return null;
    }
  }
  return null;
}

function extractComposeServiceBlockLines(composeContent: string, serviceName: string): string[] {
  const lines = composeContent.split(/\r?\n/);
  const block: string[] = [];
  let inServices = false;
  let inTarget = false;
  for (const line of lines) {
    const clean = stripYamlComment(line);
    if (clean === 'services:') {
      inServices = true;
      continue;
    }
    if (!inServices) continue;
    if (clean.length > 0 && !line.startsWith(' ')) break;
    const svcKey = matchTwoSpaceServiceKey(line);
    if (svcKey !== null) {
      if (inTarget) break;
      inTarget = svcKey === serviceName;
      continue;
    }
    if (inTarget) block.push(line);
  }
  return block;
}

function extractComposeServiceProfile(composeContent: string, serviceName: string): string | null {
  return parseServiceProfileFromBlock(extractComposeServiceBlockLines(composeContent, serviceName));
}

function resolveProfileDirectCommands(
  stage: string,
  services: readonly string[],
  uidGid: string
): string[][] | null {
  if (stage !== 'profile' || !services.includes('profiler')) {
    return null;
  }
  const [qaUid = '1000', qaGid = '1000'] = uidGid.split(':');
  const cmds: string[][] = [];
  const targetApp = ['api', 'python-api'].find((svc) => services.includes(svc));
  if (targetApp) {
    cmds.push([
      'compose',
      '-f',
      COMPOSE_QA_FILE,
      '--profile',
      'profile',
      'up',
      '-d',
      '--wait',
      '--wait-timeout',
      '60',
      targetApp,
    ]);
  }
  cmds.push([
    'compose',
    '-f',
    COMPOSE_QA_FILE,
    '--profile',
    'profile',
    'run',
    '--rm',
    '-T',
    '-e',
    'HOME=/tmp',
    '-e',
    `QA_UID=${qaUid}`,
    '-e',
    `QA_GID=${qaGid}`,
    'profiler',
  ]);
  return cmds;
}

function resolveKarateBddDirectCommands(
  composeText: string,
  uidGid: string
): string[][] {
  const offline = isOfflineEnvActive();
  const profile = extractComposeServiceProfile(composeText, 'karatelabs');
  const mvnCmd = offline ? 'exec mvn -B -o test' : 'exec mvn -B test';
  return [
    [
      'compose',
      '-f',
      COMPOSE_QA_FILE,
      ...(profile ? ['--profile', profile] : []),
      'run',
      '--rm',
      '-T',
      '-u',
      uidGid,
      '-e',
      'HOME=/tmp',
      '-e',
      `QA_OFFLINE=${offline ? '1' : '0'}`,
      'karatelabs',
      'sh',
      '-c',
      `rm -rf /app/target/karate-reports/* 2>/dev/null || true; ${mvnCmd}`,
    ],
  ];
}

function resolvePhpDirectCommands(
  primaryService: string,
  stage: string,
  uidGid: string
): string[][] | null {
  if (stage === 'parity') {
    const parityScript =
      'if [ -f bin/console ]; then php bin/console doctrine:migrations:migrate --no-interaction --allow-no-migration && php bin/console doctrine:schema:validate; ' +
      'elif [ -f artisan ]; then DB_CONNECTION=pgsql php artisan migrate --force --no-interaction && DB_CONNECTION=pgsql php artisan migrate:status; ' +
      'else echo "[SKIPPED] Sin consola ORM (Doctrine/Laravel); migración omitida."; fi';
    return [[...buildComposeRunPrefix(primaryService, uidGid), 'sh', '-c', parityScript]];
  }
  if (!COMPOSER_STAGE_SET.has(stage)) {
    return null;
  }
  return [
    [
      ...buildComposeRunPrefix(primaryService, uidGid),
      'sh',
      '-c',
      `php -d allow_url_fopen=1 "$(command -v composer)" run-script qa:${stage}`,
    ],
  ];
}

function resolvePrimaryServiceDirectCommands(
  resolvedPath: string,
  primaryService: string,
  stage: string,
  uidGid: string
): string[][] | null {
  const hasComposer = fs.existsSync(path.join(resolvedPath, 'composer.json'));
  const hasPkgJson = fs.existsSync(path.join(resolvedPath, PACKAGE_JSON_NAME));
  const hasPyManifest =
    fs.existsSync(path.join(resolvedPath, 'pyproject.toml')) ||
    fs.existsSync(path.join(resolvedPath, 'requirements.txt'));

  if (hasComposer) {
    const phpCmds = resolvePhpDirectCommands(primaryService, stage, uidGid);
    if (phpCmds) return phpCmds;
  }
  if (hasPkgJson && !hasComposer) {
    const nodeCmds = resolveNodeDirectCommands(resolvedPath, primaryService, stage, uidGid);
    if (nodeCmds) return nodeCmds;
  }
  if (hasPyManifest) {
    const pyCmds = resolvePythonDirectCommands(resolvedPath, primaryService, stage, uidGid);
    if (pyCmds) return pyCmds;
  }
  return resolvePolyglotDirectCommands(resolvedPath, primaryService, stage, uidGid);
}

/**
 * Fallback directo sobre docker-compose.qa.yml para proyectos sin Makefile o sin el target buscado.
 */
export function resolveComposeDirectFallback(
  resolvedPath: string,
  stage: string
): string[][] | null {
  const composePath = path.join(resolvedPath, COMPOSE_QA_FILE);
  if (!fs.existsSync(composePath)) {
    return null;
  }
  const composeText = fs.readFileSync(composePath, 'utf8');
  const services = extractComposeServices(composeText);
  const uidGid = resolveHostUidGid();
  const profileCmds = resolveProfileDirectCommands(stage, services, uidGid);
  if (profileCmds) {
    return profileCmds;
  }
  if (stage === 'bdd' && services.includes('karatelabs')) {
    return resolveKarateBddDirectCommands(composeText, uidGid);
  }
  const hasPkgJson = fs.existsSync(path.join(resolvedPath, PACKAGE_JSON_NAME));
  const e2eCmds = resolveUiE2eDirectCommands(stage, services, hasPkgJson, uidGid);
  if (e2eCmds) {
    return e2eCmds;
  }

  const primaryService =
    PREFERRED_QA_SERVICES.find((svc) => services.includes(svc)) ??
    services.find((svc) => svc.startsWith('qa-'));
  if (!primaryService) {
    return null;
  }
  return resolvePrimaryServiceDirectCommands(resolvedPath, primaryService, stage, uidGid);
}

export interface ExecCommandInput {
  readonly executor: typeof execFile;
  readonly binary: string;
  readonly args: string[];
  readonly cwd: string;
  readonly timeoutMs: number;
  readonly signal?: AbortSignal;
  readonly env?: NodeJS.ProcessEnv;
}

function resolveExecErrorExitCode(errWithCode: NodeJS.ErrnoException & {
  code?: number | string;
  killed?: boolean;
  signal?: string;
}): number {
  if (typeof errWithCode.code === 'number') {
    return errWithCode.code;
  }
  if (
    errWithCode.killed ||
    errWithCode.signal === 'SIGTERM' ||
    errWithCode.code === 'ABORT_ERR' ||
    errWithCode.name === 'AbortError'
  ) {
    return 124;
  }
  return 1;
}

export function execCommand(input: ExecCommandInput): Promise<ExecCommandOutcome> {
  const { executor, binary, args, cwd, timeoutMs, signal, env } = input;
  if (signal?.aborted) {
    return Promise.resolve({
      exitCode: 124,
      errorCode: 'ABORT_ERR',
      stdout: '',
      stderr: '',
      errorMessage: 'Execution aborted before spawn',
    });
  }
  return new Promise((resolve) => {
    executor(
      binary,
      args,
      {
        cwd,
        timeout: timeoutMs,
        shell: false,
        maxBuffer: MAX_EXEC_BUFFER_BYTES,
        ...(env ? { env } : {}),
        ...(signal ? { signal } : {}),
      },
      (error, stdout, stderr) => {
        const stdoutStr = stdout ? stdout.toString() : '';
        const stderrStr = stderr ? stderr.toString() : '';
        if (!error) {
          resolve({ exitCode: 0, stdout: stdoutStr, stderr: stderrStr, errorMessage: '' });
          return;
        }
        const errWithCode = error as NodeJS.ErrnoException & {
          code?: number | string;
          killed?: boolean;
          signal?: string;
        };
        const exitCode = resolveExecErrorExitCode(errWithCode);
        resolve({
          exitCode,
          errorCode: typeof errWithCode.code === 'string' ? errWithCode.code : undefined,
          stdout: stdoutStr,
          stderr: stderrStr,
          errorMessage: error.message,
        });
      }
    );
  });
}

function extractComposeDownArgs(args: readonly string[]): string[] | null {
  if (args[0] !== 'compose') return null;
  const upIdx = args.indexOf('up');
  if (upIdx <= 0) return null;
  const tail = args.slice(upIdx + 1);
  const needsTeardown =
    tail.includes('-d') ||
    tail.includes('--detach') ||
    tail.includes('--abort-on-container-exit') ||
    args.includes('--profile');
  if (!needsTeardown) {
    return null;
  }
  return [...args.slice(0, upIdx), 'down', '-v', '--remove-orphans'];
}

export function registerComposeDownTarget(
  args: readonly string[],
  seenKeys: Set<string>,
  targets: string[][]
): void {
  const downArgs = extractComposeDownArgs(args);
  if (!downArgs) return;
  const key = downArgs.join('\0');
  if (!seenKeys.has(key)) {
    seenKeys.add(key);
    targets.push(downArgs);
  }
}

export async function teardownComposeServices(
  executor: typeof execFile,
  composeDownTargets: readonly string[][],
  resolvedPath: string
): Promise<void> {
  for (const downArgs of composeDownTargets) {
    await execCommand({ executor, binary: DOCKER_BINARY, args: downArgs, cwd: resolvedPath, timeoutMs: 30000 });
  }
}

export interface DockerFallbackContext {
  readonly executor: typeof execFile;
  readonly commands: string[][];
  readonly steps?: readonly FallbackCommandStep[];
  readonly resolvedPath: string;
  readonly stage: string;
  readonly timeoutSeconds: number;
  readonly startTime: number;
  readonly execFileSyncFn?: typeof execFileSync;
  readonly expectRed?: boolean;
  readonly autoCleanCaches?: boolean;
  readonly autoCleanFn?: (resolvedPath: string) => string[];
  readonly signal?: AbortSignal;
  readonly prepDirs?: readonly string[];
}

export function ensureSafePrepDirs(resolvedPath: string, prepDirs?: readonly string[]): void {
  if (!prepDirs || prepDirs.length === 0) return;
  for (const rel of prepDirs) {
    if (!rel) continue;
    const targetDir = resolveSafeCacheTarget(resolvedPath, rel);
    fs.mkdirSync(targetDir, { recursive: true });
  }
}
