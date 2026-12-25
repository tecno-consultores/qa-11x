// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { CANONICAL_GITIGNORE_ENTRIES } from '../src/services/qa11xConfig.js';
import {
  ALL_STACK_NAMES,
  PINNED_BASE_IMAGES,
  STACK_REGISTRY,
  getAllPrimaryQaServices,
  getStackRegistryEntry,
  isRegisteredStack,
} from '../src/utils/stackRegistry.js';
import {
  HARDENED_DOCKER_RUN_FLAGS,
  acquireDockerSlotSync,
  buildHardenedDockerRunArgs,
  readLinuxSysfsFileSafe,
  resolveCurrentUidGid,
  resolveOfflineMode,
} from '../src/utils/dockerExec.js';
import { cleanWorkspace11x } from '../src/tools/clean-workspace.js';
import { inspectProjectConfig } from '../src/tools/inspect-project.js';
import { detectProjectStackProfile } from '../src/cli/quickstart.js';
import { evaluateStandard11xReadiness } from '../src/tools/standardReadiness.js';
import { resolveAllowedToolNames } from '../src/services/toolsetFilter.js';
import { resolveComposeDirectFallback } from '../src/tools/ephemeral-runner/composeFallback.js';
import { harvestCoverageReports } from '../src/tools/ephemeral-runner/coverageHarvest.js';
import { parseQaOutput } from '../src/parsers/output-parsers.js';
import { auditTestPyramidGaps } from '../src/tools/test-pyramid-auditor.js';
import {
  evaluatePolyglotOrmParity,
  extractDotnetRoutes,
  extractFlutterHttpCalls,
  extractGoRoutes,
  extractJavaSpringRoutes,
  extractRustRoutes,
} from '../src/tools/certifyFrameworkParity.js';
import { certify11xGate } from '../src/tools/certify-gate.js';
import { auditSecurityStigOwasp } from '../src/tools/security-auditor.js';
import { collectRustCfgTestLineIndices } from '../src/tools/security-auditor/coreSecRules.js';
import { isTestFilePath } from '../src/tools/security-auditor/shared.js';
import { CANONICAL_IGNORED_DIRS } from '../src/utils/ignoredDirs.js';
import { runAnalyzeEcosystemSpecs } from '../src/tools/analyzeEcosystemSpecs.js';
import { extractFlutterConsumerArtifacts } from '../src/tools/ecosystem-specs/polyglotExtractors.js';

function writeFile(root: string, rel: string, content: string): void {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf8');
}

describe('Wave 3 Polyglot Ecosystems (dotnet, java, go, flutter, rust)', () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa11x-polyglot-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  describe('stackRegistry & dockerExec primitives', () => {
    it('exposes all 16 digest-pinned stacks and primary QA services', () => {
      expect(ALL_STACK_NAMES).toHaveLength(16);
      for (const stack of ALL_STACK_NAMES) {
        expect(isRegisteredStack(stack)).toBe(true);
        const entry = getStackRegistryEntry(stack);
        expect(entry.id).toBe(stack);
        expect(entry.pinnedImage).toMatch(/@sha256:[0-9a-f]{64}$/);
        expect(entry.primaryQaService.length).toBeGreaterThan(2);
      }
      expect(isRegisteredStack('cobol')).toBe(false);
      expect(isRegisteredStack('__proto__')).toBe(false);
      expect(Object.keys(STACK_REGISTRY)).toHaveLength(16);
      for (const img of Object.values(PINNED_BASE_IMAGES)) {
        expect(img).toMatch(/@sha256:[0-9a-f]{64}$/);
      }
      const services = getAllPrimaryQaServices();
      expect(services).toEqual(
        expect.arrayContaining(['qa-dotnet', 'qa-java', 'qa-go', 'qa-flutter', 'qa-rust', 'qa-opentofu'])
      );
    });

    it('builds hardened docker run args with offline, read-only tmpfs, env, mounts, and extraFlags', () => {
      expect(resolveCurrentUidGid()).toMatch(/^\d+:\d+$/);
      expect(resolveOfflineMode(true)).toBe(true);
      expect(resolveOfflineMode(false)).toBe(false);
      const prevOffline = process.env.QA_OFFLINE;
      try {
        process.env.QA_OFFLINE = '1';
        expect(resolveOfflineMode()).toBe(true);
        delete process.env.QA_OFFLINE;
        expect(resolveOfflineMode()).toBe(false);
      } finally {
        if (prevOffline === undefined) delete process.env.QA_OFFLINE;
        else process.env.QA_OFFLINE = prevOffline;
      }

      const args = buildHardenedDockerRunArgs({
        image: PINNED_BASE_IMAGES.rust,
        command: ['cargo', 'test', '--locked'],
        mounts: ['/src:/app:ro'],
        env: { RUST_BACKTRACE: '1' },
        workdir: '/app',
        offline: true,
        readOnly: true,
        tmpfsExec: true,
        uidGid: '1000:1000',
        extraFlags: ['--cpus=2'],
      });
      for (const flag of HARDENED_DOCKER_RUN_FLAGS) {
        expect(args).toContain(flag);
      }
      expect(args).toContain('--network');
      expect(args).toContain('none');
      expect(args).toContain('--read-only');
      expect(args).toContain('/tmp:rw,exec,nosuid,nodev');
      expect(args).toContain('QA_OFFLINE=1');
      expect(args).toContain('RUST_BACKTRACE=1');
      expect(args).toContain('/src:/app:ro');
      expect(args).toContain('--cpus=2');
      expect(args.slice(-3)).toEqual(['cargo', 'test', '--locked']);

      const noExecArgs = buildHardenedDockerRunArgs({
        image: PINNED_BASE_IMAGES.go,
        command: ['go', 'test', './...'],
        offline: false,
        readOnly: true,
        tmpfsExec: false,
      });
      expect(noExecArgs).not.toContain('--network');
      expect(noExecArgs).toContain('/tmp:rw,noexec,nosuid,nodev');
    });

    it('reads sysfs safely and enforces atomic docker slot locks with stale/corrupt recovery', () => {
      const missingPath = path.join(tmpDir, 'nonexistent-sysfs');
      expect(readLinuxSysfsFileSafe(missingPath)).toBeNull();
      const validFile = path.join(tmpDir, 'temp');
      fs.writeFileSync(validFile, '45000\n', 'utf8');
      expect(readLinuxSysfsFileSafe(validFile)).toBe('45000\n');
      expect(readLinuxSysfsFileSafe(tmpDir)).toBeNull();

      const lockDir = path.join(tmpDir, 'locks');
      const lease1 = acquireDockerSlotSync({ stage: 'unit', lockDir, maxSlots: 1 });
      expect(lease1).not.toBeNull();
      expect(lease1?.slot).toBe(1);
      const blocked = acquireDockerSlotSync({ stage: 'lint', lockDir, maxSlots: 1 });
      expect(blocked).toBeNull();
      lease1?.release();
      lease1?.release();

      const staleLock = path.join(lockDir, 'qa-11x-docker-slot-1.lock');
      fs.writeFileSync(staleLock, JSON.stringify({ pid: 9999999, stage: 'old' }), 'utf8');
      const recovered = acquireDockerSlotSync({ stage: 'unit', lockDir, maxSlots: 1 });
      expect(recovered).not.toBeNull();
      recovered?.release();

      fs.writeFileSync(staleLock, '{invalid-json', 'utf8');
      const recoveredCorrupt = acquireDockerSlotSync({ stage: 'unit', lockDir, maxSlots: 1 });
      expect(recoveredCorrupt).not.toBeNull();
      if (recoveredCorrupt) {
        fs.unlinkSync(recoveredCorrupt.lockPath);
        recoveredCorrupt.release();
      }

      const prevSlots = process.env.QA_MAX_CONCURRENT_CONTAINERS;
      try {
        process.env.QA_MAX_CONCURRENT_CONTAINERS = 'invalid';
        const envLease1 = acquireDockerSlotSync({ stage: 'env-default', lockDir });
        expect(envLease1?.slot).toBe(1);
        envLease1?.release();

        process.env.QA_MAX_CONCURRENT_CONTAINERS = '2';
        const s1 = acquireDockerSlotSync({ stage: 'env-1', lockDir });
        const s2 = acquireDockerSlotSync({ stage: 'env-2', lockDir });
        expect(s1?.slot).toBe(1);
        expect(s2?.slot).toBe(2);
        s1?.release();
        s2?.release();
      } finally {
        if (prevSlots === undefined) delete process.env.QA_MAX_CONCURRENT_CONTAINERS;
        else process.env.QA_MAX_CONCURRENT_CONTAINERS = prevSlots;
      }

      const roDir = path.join(tmpDir, 'ro-locks');
      fs.mkdirSync(roDir, { recursive: true });
      fs.chmodSync(roDir, 0o500);
      try {
        expect(() => acquireDockerSlotSync({ stage: 'ro', lockDir: roDir, maxSlots: 1 })).toThrow();
      } finally {
        fs.chmodSync(roDir, 0o700);
      }
    });
  });

  describe('cleanWorkspace11x Java/Rust target/ L1 vs L2 preservation', () => {
    it('purges target/ build caches while preserving target/site/jacoco, pit-reports, and karate-reports', async () => {
      writeFile(tmpDir, 'target/classes/App.class', 'bytecode');
      writeFile(tmpDir, 'target/debug/app', 'bin');
      writeFile(tmpDir, 'target/site/jacoco/jacoco.xml', '<report/>');
      writeFile(tmpDir, 'target/pit-reports/mutations.xml', '<mutations/>');
      writeFile(tmpDir, 'target/karate-reports/karate-summary.html', '<html/>');
      writeFile(tmpDir, 'bin/Debug/App.dll', 'dll');
      writeFile(tmpDir, 'obj/Debug/App.cache', 'obj');
      writeFile(tmpDir, '.dart_tool/package_config.json', '{}');

      const noDockerClean = { dockerContainerCleaner: () => ({ found: [], removed: [] }) };
      const dry = await cleanWorkspace11x(tmpDir, true, false, noDockerClean);
      expect(dry.preserved_reports).toEqual(
        expect.arrayContaining(['target/site/jacoco', 'target/pit-reports', 'target/karate-reports'])
      );

      const applied = await cleanWorkspace11x(tmpDir, false, false, noDockerClean);
      expect(fs.existsSync(path.join(tmpDir, 'target/classes'))).toBe(false);
      expect(fs.existsSync(path.join(tmpDir, 'target/debug'))).toBe(false);
      expect(fs.existsSync(path.join(tmpDir, 'target/site/jacoco/jacoco.xml'))).toBe(true);
      expect(fs.existsSync(path.join(tmpDir, 'target/pit-reports/mutations.xml'))).toBe(true);
      expect(fs.existsSync(path.join(tmpDir, 'target/karate-reports/karate-summary.html'))).toBe(true);
      expect(fs.existsSync(path.join(tmpDir, 'bin'))).toBe(false);
      expect(fs.existsSync(path.join(tmpDir, 'obj'))).toBe(false);
      expect(fs.existsSync(path.join(tmpDir, '.dart_tool'))).toBe(false);
      expect(applied.preserved_reports).toEqual(
        expect.arrayContaining(['target/site/jacoco', 'target/pit-reports', 'target/karate-reports'])
      );

      await cleanWorkspace11x(tmpDir, false, false, { ...noDockerClean, includeReports: true });
      expect(fs.existsSync(path.join(tmpDir, 'target/site/jacoco'))).toBe(false);

      const csprojOnlyDir = path.join(tmpDir, 'dotnet-csproj-only');
      writeFile(csprojOnlyDir, 'App.csproj', '<Project />\n');
      writeFile(csprojOnlyDir, 'bin/Release/App.dll', 'dll');
      await cleanWorkspace11x(csprojOnlyDir, false, false, noDockerClean);
      expect(fs.existsSync(path.join(csprojOnlyDir, 'bin'))).toBe(false);

      const nonDotnetBinDir = path.join(tmpDir, 'plain-bin');
      writeFile(nonDotnetBinDir, 'bin/helper.sh', '#!/bin/sh\n');
      await cleanWorkspace11x(nonDotnetBinDir, false, false, noDockerClean);
      expect(fs.existsSync(path.join(nonDotnetBinDir, 'bin/helper.sh'))).toBe(true);
    });
  });

  describe('inspectProjectConfig, quickstart, standardReadiness, toolsetFilter', () => {
    it('detects dotnet, java (Maven + Gradle), go, flutter, and rust individually', async () => {
      const cases: ReadonlyArray<readonly [string, string, string, string]> = [
        ['dotnet-svc', 'App.csproj', '<Project Sdk="Microsoft.NET.Sdk.Web" />', 'dotnet'],
        ['java-mvn', 'pom.xml', '<project><artifactId>demo</artifactId></project>', 'java'],
        ['java-gradle', 'build.gradle.kts', 'plugins { java }', 'java'],
        ['go-svc', 'go.mod', 'module example.com/demo\ngo 1.27\n', 'go'],
        ['flutter-app', 'pubspec.yaml', 'name: demo\ndependencies:\n  flutter:\n    sdk: flutter\n', 'flutter'],
        ['rust-svc', 'Cargo.toml', '[package]\nname = "demo"\nversion = "0.1.0"\n', 'rust'],
      ];

      for (const [dirName, manifestFile, content, expectedStack] of cases) {
        const proj = path.join(tmpDir, dirName);
        writeFile(proj, manifestFile, content);
        const inspected = await inspectProjectConfig(proj);
        expect(inspected.detected_stacks).toContain(expectedStack);
        const profile = detectProjectStackProfile(proj);
        expect(profile.stacks).toContain(expectedStack);
        const readiness = evaluateStandard11xReadiness(proj, inspected.detected_stacks, [manifestFile]);
        expect(readiness.effective_tier).toBeDefined();
        const allowedAuto = resolveAllowedToolNames('auto', proj);
        expect(allowedAuto?.has('inspect_project_config')).toBe(true);
      }

      const unreadableProj = path.join(tmpDir, 'unreadable-edge');
      const lockedSub = path.join(unreadableProj, 'backend');
      fs.mkdirSync(lockedSub, { recursive: true });
      writeFile(unreadableProj, 'pubspec.yaml', 'name: blocked\n');
      const lockedPubspec = path.join(unreadableProj, 'pubspec.yaml');
      fs.chmodSync(lockedSub, 0o000);
      fs.chmodSync(lockedPubspec, 0o000);
      try {
        const edgeInspected = await inspectProjectConfig(unreadableProj);
        expect(edgeInspected.detected_stacks).not.toContain('flutter');
        const edgeProfile = detectProjectStackProfile(unreadableProj);
        expect(edgeProfile.stacks).not.toContain('dotnet');
      } finally {
        fs.chmodSync(lockedSub, 0o700);
        fs.chmodSync(lockedPubspec, 0o600);
      }
    });
  });

  describe('composeFallback & coverageHarvest for all 5 polyglot stacks', () => {
    beforeEach(() => {
      vi.stubEnv('QA_OFFLINE', '0');
    });
    afterEach(() => {
      vi.unstubAllEnvs();
    });

    it('resolves direct compose commands for dotnet, java (Maven & Gradle), go, flutter, and rust', () => {
      const stages = ['lint', 'unit', 'mutation'] as const;

      const dn = path.join(tmpDir, 'dn');
      writeFile(dn, 'docker-compose.qa.yml', 'services:\n  qa-dotnet:\n    image: x\n');
      writeFile(dn, 'App.csproj', '<Project />\n');
      for (const st of stages) {
        const cmds = resolveComposeDirectFallback(dn, st);
        expect(cmds?.length).toBeGreaterThan(0);
      }

      const jm = path.join(tmpDir, 'jm');
      writeFile(jm, 'docker-compose.qa.yml', 'services:\n  qa-java:\n    image: x\n');
      writeFile(jm, 'pom.xml', '<project/>\n');
      expect(resolveComposeDirectFallback(jm, 'lint')?.[0]?.join(' ')).toContain('test-compile');
      const jmUnit = resolveComposeDirectFallback(jm, 'unit')?.[0]?.join(' ') ?? '';
      expect(jmUnit).toContain('mvn -B -ntp test jacoco:report');
      expect(jmUnit).not.toContain('jacoco:check');
      expect(resolveComposeDirectFallback(jm, 'mutation')?.[0]?.join(' ')).toContain(
        'org.pitest:pitest-maven:mutationCoverage'
      );

      const jg = path.join(tmpDir, 'jg');
      writeFile(jg, 'docker-compose.qa.yml', 'services:\n  qa-java:\n    image: x\n');
      writeFile(jg, 'build.gradle', 'plugins {}\n');
      expect(resolveComposeDirectFallback(jg, 'lint')?.[0]?.join(' ')).toContain(
        'compileJava compileTestJava check -x test'
      );
      const jgUnit = resolveComposeDirectFallback(jg, 'unit')?.[0]?.join(' ') ?? '';
      expect(jgUnit).toContain('test jacocoTestReport');
      expect(jgUnit).not.toContain('jacocoTestCoverageVerification');
      expect(resolveComposeDirectFallback(jg, 'mutation')?.[0]?.join(' ')).toContain('pitest');

      const goDir = path.join(tmpDir, 'go');
      writeFile(goDir, 'docker-compose.qa.yml', 'services:\n  qa-go:\n    image: x\n');
      writeFile(goDir, 'go.mod', 'module ex\n');
      for (const st of stages) {
        const cmds = resolveComposeDirectFallback(goDir, st);
        expect(cmds?.length).toBeGreaterThan(0);
      }

      const flDir = path.join(tmpDir, 'fl');
      writeFile(flDir, 'docker-compose.qa.yml', 'services:\n  qa-flutter:\n    image: x\n');
      writeFile(flDir, 'pubspec.yaml', 'name: app\n');
      expect(resolveComposeDirectFallback(flDir, 'lint')?.[0]?.join(' ')).toContain('dart analyze');
      expect(resolveComposeDirectFallback(flDir, 'unit')?.[0]?.join(' ')).toContain('flutter test');
      const flMut = resolveComposeDirectFallback(flDir, 'mutation')?.[0]?.join(' ') ?? '';
      expect(flMut).toContain('mutation_test -o mutation-report mutation_test.xml');
      expect(flMut).not.toContain('dart run mutation_test');

      const rsDir = path.join(tmpDir, 'rs');
      writeFile(rsDir, 'docker-compose.qa.yml', 'services:\n  qa-rust:\n    image: x\n');
      writeFile(rsDir, 'Cargo.toml', '[package]\nname="app"\n');
      expect(resolveComposeDirectFallback(rsDir, 'lint')?.[0]?.join(' ')).toContain('cargo clippy');
      expect(resolveComposeDirectFallback(rsDir, 'unit')?.[0]?.join(' ')).toContain(
        "RUSTC_WRAPPER='' cargo llvm-cov"
      );
      const rsMut = resolveComposeDirectFallback(rsDir, 'mutation')?.[0]?.join(' ') ?? '';
      expect(rsMut).toContain('cargo mutants --jobs 1 --output mutants.out -- --locked');
      expect(rsMut).not.toContain('cargo mutants --locked');
      expect(resolveComposeDirectFallback(dn, 'e2e')).toBeNull();

      const execOnlyDir = path.join(tmpDir, 'exec-only-compose');
      writeFile(execOnlyDir, 'docker-compose.qa.yml', 'services:\n  qa-dotnet:\n    image: x\n');
      fs.chmodSync(execOnlyDir, 0o100);
      try {
        expect(resolveComposeDirectFallback(execOnlyDir, 'unit')).toBeNull();
      } finally {
        fs.chmodSync(execOnlyDir, 0o700);
      }
    });

    it('harvests JaCoCo XML (stripping DOCTYPE report), Go coverprofile, Rust cobertura, and .NET TestResults', () => {
      writeFile(
        tmpDir,
        'target/site/jacoco/jacoco.xml',
        '<?xml version="1.0"?>\n<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd">\n<report name="demo"/>\n'
      );
      writeFile(tmpDir, 'coverage.out', 'mode: set\nexample.com/app/main.go:10.1,12.2 1 1\n');
      writeFile(tmpDir, 'coverage/cobertura.xml', '<coverage line-rate="0.98"/>\n');
      writeFile(tmpDir, 'TestResults/run.trx', '<TestRun/>\n');
      writeFile(
        tmpDir,
        'TestResults/a1b2c3/coverage.cobertura.xml',
        '<coverage line-rate="0.97"/>\n'
      );

      const harvested = harvestCoverageReports(tmpDir);
      expect(harvested.length).toBeGreaterThanOrEqual(4);

      const cacheDir = path.join(tmpDir, '.agents', '.cache', 'coverage');
      const jacocoCached = fs.readFileSync(path.join(cacheDir, 'java-jacoco.xml'), 'utf8');
      expect(jacocoCached).not.toContain('<!DOCTYPE');
      expect(jacocoCached).toContain('<report name="demo"/>');
      expect(fs.existsSync(path.join(cacheDir, 'go-coverage.out'))).toBe(true);
      expect(fs.existsSync(path.join(cacheDir, 'dotnet-cobertura.xml'))).toBe(true);
    });
  });

  describe('output-parsers polyglot coverage, test counts, errors, and mutation scores', () => {
    it('parses Go, Rust, .NET, Java, and Flutter QA outputs accurately', () => {
      const goOut = [
        'ok  \texample.com/app/pkg\t0.042s\tcoverage: 96.4% of statements',
        '--- PASS: TestHealth (0.00s)',
        '--- FAIL: TestBroken (0.01s)',
        'pkg/handler.go:42:12: ineffectual assignment to err (ineffassign)',
        'Mutation Score: 88.50%',
      ].join('\n');
      const goParsed = parseQaOutput(goOut, '', 'unit', { exitCode: 1 });
      expect(goParsed.coverage.percent).toBeCloseTo(96.4, 2);
      expect(goParsed.failed_tests.some((t) => t.test_name.includes('TestBroken'))).toBe(true);
      expect(goParsed.mutation_summary?.mutation_score).toBe(88.5);
      expect(goParsed.linter_and_complexity_issues.length).toBeGreaterThan(0);

      const rustOut = [
        'test result: FAILED. 14 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out',
        'TOTAL 120 4 96.67%',
        'error[E0308]: mismatched types',
        ' --> src/main.rs:15:10',
        'warning: unused variable `x`',
        ' --> src/lib.rs:4:9',
        '18 caught, 2 missed, 0 unviable',
      ].join('\n');
      const rustParsed = parseQaOutput(rustOut, '', 'unit', { exitCode: 1 });
      expect(rustParsed.tests_detected).toBe(16);
      expect(rustParsed.coverage.percent).toBeCloseTo(96.67, 2);
      expect(
        rustParsed.linter_and_complexity_issues.some((e) => (e.file ?? '').includes('src/main.rs'))
      ).toBe(true);
      expect(
        rustParsed.linter_and_complexity_issues.some((e) => (e.file ?? '').includes('src/lib.rs'))
      ).toBe(true);
      expect(rustParsed.mutation_summary?.mutation_score).toBe(90);

      const dotnetOut = [
        'Passed!  - Failed:     0, Passed:    25, Skipped:     0, Total:    25',
        '| Total | 97.2% | 95.1% | 100% |',
        'Program.cs(12,5): error CA2100: Review SQL queries for security vulnerabilities',
        'The final mutation score is 91.25 %',
      ].join('\n');
      const dotnetParsed = parseQaOutput(dotnetOut, '', 'unit', { exitCode: 0 });
      expect(dotnetParsed.tests_detected).toBe(25);
      expect(dotnetParsed.coverage.percent).toBeCloseTo(97.2, 2);
      expect(dotnetParsed.mutation_summary?.mutation_score).toBe(91.25);

      const javaOut = [
        '[INFO] Tests run: 18, Failures: 1, Errors: 0, Skipped: 0',
        'Total 95.8% instruction coverage',
        '>> Generated 20 mutations Killed 17 (85%)',
        '[ERROR] src/main/java/App.java:[10,5] (design) Class should be final. [FinalClass]',
        '[WARN] src/main/java/Bad.kt:[22] Missing newline [NewlineAtEndOfFile]',
        '[WARN] short [x]',
        '[ERROR] src/main/java/App.java:[10,5] bad rule [bad!rule]',
        '[ERROR] notjava.txt:[10,5] wrong ext [SomeRule]',
        '[ERROR] src/main/java/App.java:[10 unclosed [SomeRule]',
        '[ERROR] src/main/java/App.java:[10,5] [EmptyMsgRule]',
      ].join('\n');
      const javaParsed = parseQaOutput(javaOut, '', 'unit', { exitCode: 1 });
      expect(javaParsed.tests_detected).toBe(18);
      expect(javaParsed.mutation_summary?.mutation_score).toBe(85);
      expect(
        javaParsed.linter_and_complexity_issues.some((e) => e.rule === 'java-FinalClass')
      ).toBe(true);

      const flutterOut = [
        '00:03 +12 -1: Some tests failed.',
        '  error • Undefined name • lib/main.dart:14:7 • undefined_identifier',
      ].join('\n');
      const flutterParsed = parseQaOutput(flutterOut, '', 'unit', { exitCode: 1 });
      expect(flutterParsed.tests_detected).toBe(13);
      expect(flutterParsed.linter_and_complexity_issues.length).toBeGreaterThan(0);
    });
  });

  describe('auditTestPyramidGaps across all 5 polyglot stacks', () => {
    it('audits layers and detects orphan source files for dotnet, java, go, flutter, and rust', async () => {
      const rustProj = path.join(tmpDir, 'rust-pyr');
      writeFile(rustProj, 'Cargo.toml', '[package]\nname = "demo"\nversion = "0.1.0"\n');
      writeFile(rustProj, 'deny.toml', '[advisories]\n');
      writeFile(rustProj, 'src/billing.rs', 'pub fn total() -> i32 { 42 }\n');
      writeFile(rustProj, 'src/auth.rs', 'pub fn ok() -> bool { true }\n#[cfg(test)]\nmod tests {}\n');
      const rustAudit = await auditTestPyramidGaps(rustProj, 'rust');
      const rustOrphans = rustAudit.missing_test_inventory.orphan_source_files.map((o) => o.source_file);
      expect(rustAudit.detected_stacks).toContain('rust');
      expect(rustOrphans).toContain('src/billing.rs');
      expect(rustOrphans).not.toContain('src/auth.rs');

      const goProj = path.join(tmpDir, 'go-pyr');
      writeFile(goProj, 'go.mod', 'module example.com/demo\ngo 1.27\n');
      writeFile(goProj, '.golangci.yml', 'version: "2"\n');
      writeFile(goProj, 'pkg/calc.go', 'package pkg\nfunc Add(a, b int) int { return a + b }\n');
      writeFile(goProj, 'pkg/calc_test.go', 'package pkg\nfunc TestAdd() {}\n');
      writeFile(goProj, 'pkg/orphan.go', 'package pkg\nfunc Sub(a, b int) int { return a - b }\n');
      const goAudit = await auditTestPyramidGaps(goProj, 'go');
      const goOrphans = goAudit.missing_test_inventory.orphan_source_files.map((o) => o.source_file);
      expect(goAudit.detected_stacks).toContain('go');
      expect(goOrphans).toContain('pkg/orphan.go');
      expect(goOrphans).not.toContain('pkg/calc.go');
      expect(goOrphans).not.toContain('pkg/calc_test.go');

      const flProj = path.join(tmpDir, 'fl-pyr');
      writeFile(flProj, 'pubspec.yaml', 'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n');
      writeFile(flProj, 'analysis_options.yaml', 'include: package:flutter_lints/flutter.yaml\n');
      writeFile(flProj, 'lib/widgets/card.dart', 'class CardWidget {}\n');
      const flAudit = await auditTestPyramidGaps(flProj, 'flutter');
      const flOrphans = flAudit.missing_test_inventory.orphan_source_files.map((o) => o.source_file);
      expect(flAudit.detected_stacks).toContain('flutter');
      expect(flOrphans).toContain('lib/widgets/card.dart');

      const dnProj = path.join(tmpDir, 'dn-pyr');
      writeFile(dnProj, 'App.csproj', '<Project Sdk="Microsoft.NET.Sdk" />\n');
      writeFile(
        dnProj,
        'Directory.Build.props',
        '<Project><PropertyGroup><AnalysisLevel>latest-all</AnalysisLevel></PropertyGroup></Project>\n'
      );
      writeFile(dnProj, 'stryker-config.json', '{"stryker-config":{"thresholds":{"break":80}}}\n');
      writeFile(dnProj, 'Services/OrderService.cs', 'public class OrderService {}\n');
      const dnAudit = await auditTestPyramidGaps(dnProj, 'dotnet');
      const dnOrphans = dnAudit.missing_test_inventory.orphan_source_files.map((o) => o.source_file);
      expect(dnAudit.detected_stacks).toContain('dotnet');
      expect(dnOrphans).toContain('Services/OrderService.cs');

      const jvProj = path.join(tmpDir, 'jv-pyr');
      writeFile(jvProj, 'pom.xml', '<project><plugins><plugin>pitest</plugin></plugins></project>\n');
      writeFile(jvProj, 'checkstyle.xml', '<module name="Checker"/>\n');
      writeFile(jvProj, 'src/main/java/com/acme/OrderService.java', 'class OrderService {}\n');
      const jvAudit = await auditTestPyramidGaps(jvProj, 'java');
      const jvOrphans = jvAudit.missing_test_inventory.orphan_source_files.map((o) => o.source_file);
      expect(jvAudit.detected_stacks).toContain('java');
      expect(jvOrphans).toContain('src/main/java/com/acme/OrderService.java');

      const bareRust = path.join(tmpDir, 'bare-rust-pyr');
      writeFile(bareRust, 'pyproject.toml', '[tool.mypy]\nstrict = true\n');
      writeFile(bareRust, 'Cargo.toml', '[package]\nname = "bare"\nversion = "0.1.0"\n');
      writeFile(bareRust, 'src/lib.rs', 'pub fn bare() -> i32 { 1 }\n');
      const bareAudit = await auditTestPyramidGaps(bareRust);
      const strictTypingLayer = bareAudit.layers_audit.find(
        (l) => l.layer_id === 'L02_STRICT_TYPING_COMPLEXITY'
      );
      expect(strictTypingLayer?.status).toBe('PARTIAL');
    });

    it('excludes polyglot/test-subdir/IT test files from orphan_source_files and marks L03 COVERED when 95% threshold is configured', async () => {
      const javaCompliant = path.join(tmpDir, 'java-compliant-l03');
      writeFile(
        javaCompliant,
        'pom.xml',
        '<project><plugins><plugin>jacoco<minimum>0.95</minimum></plugin></plugins></project>\n'
      );
      writeFile(
        javaCompliant,
        'src/main/java/com/acme/OrderService.java',
        'package com.acme;\npublic class OrderService { public int total() { return 1; } }\n'
      );
      writeFile(
        javaCompliant,
        'src/test/java/com/acme/OrderServiceTest.java',
        'package com.acme;\nclass OrderServiceTest {}\n'
      );
      writeFile(
        javaCompliant,
        'src/test/java/com/acme/TestFixtureHelper.java',
        'package com.acme;\nclass TestFixtureHelper {}\n'
      );
      writeFile(
        javaCompliant,
        'src/integrationTest/java/com/acme/OrderServiceIT.java',
        'package com.acme;\nclass OrderServiceIT {}\n'
      );
      writeFile(
        javaCompliant,
        'src/integrationTest/java/com/acme/IntegrationSupport.java',
        'package com.acme;\nclass IntegrationSupport {}\n'
      );
      writeFile(
        javaCompliant,
        'src/testFixtures/java/com/acme/OrderMother.java',
        'package com.acme;\nclass OrderMother {}\n'
      );
      writeFile(
        javaCompliant,
        'src/it/java/com/acme/DbContainerHelper.java',
        'package com.acme;\nclass DbContainerHelper {}\n'
      );
      writeFile(
        javaCompliant,
        'src/main/java/com/acme/OrderServiceITCase.java',
        'package com.acme;\nclass OrderServiceITCase {}\n'
      );
      const javaAudit = await auditTestPyramidGaps(javaCompliant, 'java');
      const javaOrphans = javaAudit.missing_test_inventory.orphan_source_files.map(
        (o) => o.source_file
      );
      const javaL03 = javaAudit.layers_audit.find((l) => l.layer_id === 'L03_UNIT_ISOLATED');
      expect(javaOrphans).toEqual([]);
      expect(javaL03?.status).toBe('COVERED');

      const javaCaseCheck = path.join(tmpDir, 'java-case-check');
      writeFile(javaCaseCheck, 'pom.xml', '<project/>\n');
      writeFile(
        javaCaseCheck,
        'src/main/java/com/acme/Audit.java',
        'package com.acme;\npublic class Audit {}\n'
      );
      writeFile(
        javaCaseCheck,
        'src/main/java/com/acme/Contest.java',
        'package com.acme;\npublic class Contest {}\n'
      );
      writeFile(
        javaCaseCheck,
        'src/main/java/it/acme/Invoice.java',
        'package it.acme;\npublic class Invoice {}\n'
      );
      const javaCaseAudit = await auditTestPyramidGaps(javaCaseCheck, 'java');
      const javaCaseOrphans = javaCaseAudit.missing_test_inventory.orphan_source_files.map(
        (o) => o.source_file
      );
      const javaCaseL03 = javaCaseAudit.layers_audit.find((l) => l.layer_id === 'L03_UNIT_ISOLATED');
      expect(javaCaseOrphans).toContain('src/main/java/com/acme/Audit.java');
      expect(javaCaseOrphans).toContain('src/main/java/com/acme/Contest.java');
      expect(javaCaseOrphans).toContain('src/main/java/it/acme/Invoice.java');
      expect(javaCaseL03?.status).toBe('MISSING');

      const goCompliant = path.join(tmpDir, 'go-compliant-l03');
      writeFile(goCompliant, 'go.mod', 'module example.com/calc\ngo 1.27\n');
      writeFile(goCompliant, 'Makefile', 'qa-unit:\n\t@echo min_cov=95\n');
      writeFile(
        goCompliant,
        'internal/calc/calc.go',
        'package calc\nfunc Sum(a, b int) int { return a + b }\n'
      );
      writeFile(
        goCompliant,
        'internal/calc/calc_test.go',
        'package calc\nfunc TestSum() {}\n'
      );
      writeFile(
        goCompliant,
        'internal/calc/testdata/fixture.go',
        'package testdata\nvar Sample = 1\n'
      );
      const goCompAudit = await auditTestPyramidGaps(goCompliant, 'go');
      const goCompOrphans = goCompAudit.missing_test_inventory.orphan_source_files.map(
        (o) => o.source_file
      );
      const goCompL03 = goCompAudit.layers_audit.find((l) => l.layer_id === 'L03_UNIT_ISOLATED');
      expect(goCompOrphans).toEqual([]);
      expect(goCompL03?.status).toBe('COVERED');

      const polyColocated = path.join(tmpDir, 'poly-colocated-tests');
      writeFile(polyColocated, 'App.csproj', '<Project Sdk="Microsoft.NET.Sdk" />\n');
      writeFile(polyColocated, 'Services/OrderService.cs', 'public class OrderService {}\n');
      writeFile(polyColocated, 'Services/OrderServiceTests.cs', 'public class OrderServiceTests {}\n');
      writeFile(polyColocated, 'src/OrderApi.Tests/TestHelper.cs', 'public class TestHelper {}\n');
      writeFile(polyColocated, 'src/OrderApi.UnitTests/OrderFixture.cs', 'public class OrderFixture {}\n');
      writeFile(polyColocated, 'src/OrderApi.IntegrationTests/WebAppFactory.cs', 'public class WebAppFactory {}\n');
      writeFile(polyColocated, 'pubspec.yaml', 'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n');
      writeFile(polyColocated, 'lib/widgets/card.dart', 'class CardWidget {}\n');
      writeFile(polyColocated, 'lib/widgets/card_test.dart', 'void main() {}\n');
      writeFile(polyColocated, 'Cargo.toml', '[package]\nname = "demo"\nversion = "0.1.0"\n');
      writeFile(polyColocated, 'src/billing.rs', 'pub fn total() -> i32 { 1 }\n');
      writeFile(polyColocated, 'src/billing_test.rs', '#[test]\nfn t() {}\n');
      writeFile(polyColocated, 'composer.json', '{"require":{"php":"^8.5"}}\n');
      writeFile(polyColocated, 'src/Services/BillingService.php', '<?php class BillingService {}\n');
      writeFile(
        polyColocated,
        'src/Services/BillingServiceTest.php',
        '<?php class BillingServiceTest {}\n'
      );
      writeFile(polyColocated, 'src/order.php', '<?php class Order {}\n');
      writeFile(polyColocated, 'src/test_order.php', '<?php class TestOrder {}\n');
      writeFile(polyColocated, 'src/__mocks__/axios.ts', 'export const get = () => null;\n');
      writeFile(polyColocated, 'src/__fixtures__/users.ts', 'export const users = [];\n');
      writeFile(polyColocated, 'pom.xml', '<project/>\n');
      writeFile(polyColocated, 'src/main/kotlin/com/acme/Pay.kt', 'class Pay\n');
      writeFile(polyColocated, 'src/test/kotlin/com/acme/PayTest.kt', 'class PayTest\n');
      writeFile(polyColocated, 'src/it/kotlin/com/acme/PayIT.kt', 'class PayIT\n');
      writeFile(polyColocated, 'src/androidTest/kotlin/com/acme/UiHelper.kt', 'class UiHelper\n');
      const polyAudit = await auditTestPyramidGaps(polyColocated);
      expect(polyAudit.missing_test_inventory.orphan_source_files).toEqual([]);
    });
  });

  describe('certifyFrameworkParity & certify11xGate polyglot routes, Flutter widgets & ORM parity', () => {
    it('extracts .NET, Java Spring, Go, Rust routes, Flutter Dio calls, and audits EF Core / JPA / Diesel ORM parity', async () => {
      const dnRoutes = extractDotnetRoutes(
        `[Route("api/[controller]/[action]")]\npublic class OrdersController : ControllerBase {\n  [HttpGet("{id}")]\n  public IActionResult GetById(int id) => Ok();\n}\napp.MapPost("/api/v1/checkout", () => Results.Ok());\n`,
        'Controllers/OrdersController.cs'
      );
      expect(dnRoutes.map((r) => `${r.verb} ${r.path}`)).toEqual(
        expect.arrayContaining(['GET /api/orders/getbyid/{id}', 'POST /api/v1/checkout'])
      );

      const jvRoutes = extractJavaSpringRoutes(
        `@RestController\n@RequestMapping("/api/v1/users")\nclass UserController {\n  @GetMapping("/{id}") public void get() {}\n  @PostMapping public void create() {}\n}\n`,
        'UserController.java'
      );
      expect(jvRoutes.map((r) => `${r.verb} ${r.path}`)).toEqual(
        expect.arrayContaining(['GET /api/v1/users/{id}', 'POST /api/v1/users'])
      );

      const goRoutes = extractGoRoutes(
        `mux.HandleFunc("GET /api/v1/items", list)\nr.POST("/api/v1/items", create)\n`,
        'routes.go'
      );
      expect(goRoutes.map((r) => `${r.verb} ${r.path}`)).toEqual(
        expect.arrayContaining(['GET /api/v1/items', 'POST /api/v1/items'])
      );

      const rsRoutes = extractRustRoutes(
        `#[get("/api/v1/nodes")] async fn list() {}\nRouter::new().route("/api/v1/nodes", post(create).delete(remove));\n`,
        'src/routes.rs'
      );
      expect(rsRoutes.map((r) => `${r.verb} ${r.path}`)).toEqual(
        expect.arrayContaining(['GET /api/v1/nodes', 'POST /api/v1/nodes', 'DELETE /api/v1/nodes'])
      );

      const flCalls = extractFlutterHttpCalls(
        `await dio.get('/api/v1/nodes');\nawait client.post('api/v1/items');\n`,
        'lib/api.dart'
      );
      expect(flCalls).toHaveLength(2);
      expect(flCalls[1]?.url).toBe('/api/v1/items');

      const ormBroken = path.join(tmpDir, 'orm-broken');
      writeFile(
        ormBroken,
        'Data/AppDbContext.cs',
        'public class AppDbContext { public DbSet<Order> Orders { get; set; } }\n'
      );
      writeFile(ormBroken, 'src/main/java/Order.java', '@Entity public class Order {}\n');
      writeFile(ormBroken, 'src/schema.rs', 'diesel::table! { orders (id) { id -> Int4, } }\n');
      const brokenOrmRes = evaluatePolyglotOrmParity(ormBroken);
      expect(brokenOrmRes.detected).toBe(true);
      expect(brokenOrmRes.blockers).toHaveLength(3);

      writeFile(
        ormBroken,
        'Migrations/20260101_Init.cs',
        'public partial class Init { void Up() { migrationBuilder.CreateTable(name: "Orders", columns: t => new {}); } }\n'
      );
      writeFile(
        ormBroken,
        'src/main/resources/db/migration/V1__init.sql',
        'CREATE TABLE "order" (id INT);\nCREATE TABLE orders(id INT);\n'
      );
      writeFile(
        ormBroken,
        'migrations/20260101_init/up.sql',
        'CREATE TABLE orders(id INT);\n'
      );
      const okOrmRes = evaluatePolyglotOrmParity(ormBroken);
      expect(okOrmRes.detected).toBe(true);
      expect(okOrmRes.blockers).toHaveLength(0);

      const polyGate = path.join(tmpDir, 'poly-gate');
      writeFile(polyGate, 'pubspec.yaml', 'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n');
      writeFile(polyGate, 'lib/widgets/orphan_screen.dart', 'class OrphanScreen extends StatelessWidget {}\n');
      writeFile(polyGate, 'go.mod', 'module ex\ngo 1.27\n');
      writeFile(polyGate, 'internal/routes.go', 'package main\nfunc reg(r Router) { r.GET("/api/v1/orphan-go", h) }\n');
      writeFile(
        polyGate,
        'src/main/java/UserController.java',
        '@RestController\n@RequestMapping("/api/v1/java")\nclass UserController {\n  @GetMapping("/list") void list() {}\n}\n'
      );
      writeFile(
        polyGate,
        'Controllers/OrdersController.cs',
        '[Route("api/[controller]")]\nclass OrdersController { [HttpGet] public void List() {} }\n'
      );
      writeFile(polyGate, 'Cargo.toml', '[package]\nname = "ex"\nversion = "0.1.0"\n');
      writeFile(
        polyGate,
        'src/routes.rs',
        '#[get("/api/v1/orphan-rust")] async fn list() {}\n'
      );
      const cert = await certify11xGate(polyGate, { strict: false });
      expect(cert.checks.zero_orphan_ui_components).toBe(false);
      expect(cert.checks.zero_orphan_api_endpoints).toBe(false);
    });
  });

  describe('auditSecurityStigOwasp polyglot rules (SEC-03, SEC-04, SEC-10, QA-DOCKER-LOCK-01)', () => {
    it('detects polyglot RCE, weak crypto/TLS bypass, Flutter SharedPreferences secrets, Rust unsafe, and missing lock flags', async () => {
      writeFile(
        tmpDir,
        'Bad.java',
        [
          'class Bad {',
          '  void f(String q) throws Exception {',
          '    new ObjectInputStream(in).readObject();',
          '    Runtime.getRuntime().exec(cmd);',
          '    MessageDigest.getInstance("MD5");',
          '    DocumentBuilderFactory.newInstance();',
          '  }',
          '}',
        ].join('\n')
      );
      writeFile(
        tmpDir,
        'bad.go',
        [
          'package main',
          'import "crypto/md5"',
          'func run() {',
          '  _ = exec.Command("sh", "-c", userInput)',
          '  _ = &tls.Config{InsecureSkipVerify: true}',
          '  _ = md5.New()',
          '}',
        ].join('\n')
      );
      writeFile(
        tmpDir,
        'bad.rs',
        [
          'fn bad() {',
          '  let _ = Command::new("sh").arg("-c").arg(cmd);',
          '  unsafe { std::ptr::null::<u8>().read(); }',
          '  // SAFETY: verified non-null invariant',
          '  unsafe { safe_ffi(); }',
          '}',
        ].join('\n')
      );
      writeFile(
        tmpDir,
        'Bad.cs',
        [
          'class Bad {',
          '  void Run() {',
          '    var bf = new BinaryFormatter();',
          '    ctx.Orders.FromSqlRaw($"SELECT * FROM Orders WHERE Id = {id}");',
          '  }',
          '}',
        ].join('\n')
      );
      writeFile(
        tmpDir,
        'lib/bad.dart',
        [
          'void bad(SharedPreferences prefs, HttpClient client) {',
          '  Process.run("sh", ["-c", input], runInShell: true);',
          '  client.badCertificateCallback = (cert, host, port) => true;',
          '  prefs.setString("auth_token", jwt);',
          '}',
        ].join('\n')
      );
      writeFile(tmpDir, 'Cargo.lock', 'version = 3\n');
      writeFile(tmpDir, 'packages.lock.json', '{"version":1}\n');
      writeFile(tmpDir, 'go.mod', 'module example.com/app\ngo 1.27\n');
      writeFile(tmpDir, 'pubspec.lock', 'packages: {}\n');
      writeFile(
        tmpDir,
        'Dockerfile',
        [
          'FROM sinfallas/base-rust:stable@sha256:fae4cb147fb81f50b771a59489153ca40ed5fd9c389ab44a51c70e100a1389a9',
          'RUN cargo build --release',
          'RUN dotnet restore',
          'RUN go build ./...',
          'RUN flutter pub get',
        ].join('\n')
      );

      const report = await auditSecurityStigOwasp(tmpDir);
      const ids = new Set(report.findings.map((f) => f.rule_id));
      expect(ids.has('SEC-03')).toBe(true);
      expect(ids.has('SEC-04')).toBe(true);
      expect(ids.has('SEC-MOB-01')).toBe(true);
      expect(ids.has('QA-DOCKER-LOCK-01')).toBe(true);
      const rustUnsafeFindings = report.findings.filter(
        (f) => f.rule_id === 'SEC-03' && f.file === 'bad.rs' && f.message.toLowerCase().includes('unsafe')
      );
      expect(rustUnsafeFindings).toHaveLength(1);
    });

    it('excludes inline Rust #[cfg(test)] blocks in SEC-03 and SEC-10 while enforcing production code and edge cases', async () => {
      const rustProj = path.join(tmpDir, 'rust-inline-cfg-test');
      const fakeTok = ['ghp', '_', 'B'.repeat(24)].join('');
      const prodLines = [
        'pub fn prod_before() {',
        '  let r = r#"',
        '#[cfg(test)]',
        'mod fake_inside_raw_string {',
        '"#;',
        '  let _ = r;',
        '  unsafe { prod_raw_ptr(); }',
        '}',
        '',
        '#[cfg(not(test))]',
        'pub fn prod_not_test() {',
        '  let _ = Command::new("sh").arg("-c").arg("id");',
        '}',
        '',
        '#[cfg(any(test, feature = "dev"))]',
        'pub fn prod_any_cfg() {',
        '  unsafe { any_ptr(); }',
        '}',
        '',
        '#[cfg(test)]',
        'mod external_tests;',
        '',
        '#[cfg(test)]',
        'const TEST_ARR: [u8; 4] = [0; 4];',
        '',
        'pub fn prod_after_semi() {',
        `  let tok = "${fakeTok}";`,
        '  let _ = tok;',
        '}',
        '',
        '#[cfg(test)]',
        '#[allow(clippy::unwrap_used)]',
        'mod tests {',
        '  fn helper<\'a>(x: &\'a str) -> &\'a str {',
        '    let q = "escaped \\" } brace";',
        '    let raw = r##"raw } "##;',
        "    let c1 = '}';",
        "    let c2 = '\\'';",
        '    /* outer /* nested } comment */ still comment } */',
        '    // line comment with }',
        '    let _ = (q, raw, c1, c2);',
        '    let _ = Command::new("sh").arg("-c").arg("echo test");',
        '    unsafe { std::ptr::null::<u8>().read(); }',
        `    let test_tok = "${fakeTok}";`,
        '    let _ = test_tok;',
        '    x',
        '  }',
        '}',
        '',
        '#[cfg(all(unix, not(windows), test))]',
        'fn inline_test_fn() {',
        '  unsafe { all_test_only(); }',
        '}',
        '',
        'pub fn prod_after_block() {',
        '  let _foo_r = 1;',
        '  unsafe { after_block_ptr(); }',
        '}',
      ];
      writeFile(rustProj, 'src/lib.rs', prodLines.join('\n'));
      writeFile(
        rustProj,
        'src/file_level_tests.rs',
        [
          '#![cfg(test)]',
          'fn test_only_file() {',
          '  unsafe { file_wide_test(); }',
          `  let tok = "${fakeTok}";`,
          '  let _ = tok;',
          '}',
        ].join('\n')
      );

      const fileWideIndices = collectRustCfgTestLineIndices([
        '#![cfg(test)]',
        'fn f() {}',
      ]);
      expect(Array.from(fileWideIndices)).toEqual([0, 1]);

      const sec = await auditSecurityStigOwasp(rustProj, { maxFindings: 100 });
      const libFindings = sec.findings.filter((f) => f.file === 'src/lib.rs');
      const sec03Lines = libFindings
        .filter((f) => f.rule_id === 'SEC-03')
        .map((f) => f.line)
        .sort((a, b) => a - b);
      const sec10Lines = libFindings.filter((f) => f.rule_id === 'SEC-10').map((f) => f.line);

      // Production findings MUST still trigger (lines 7, 12, 17, 57 for SEC-03 and line 27 for SEC-10)
      expect(sec03Lines).toEqual([7, 12, 17, 57]);
      expect(sec10Lines).toEqual([27]);

      // Entire #![cfg(test)] file produces 0 SEC-03 / SEC-10 findings
      expect(sec.findings.filter((f) => f.file === 'src/file_level_tests.rs')).toHaveLength(0);
    });

    const filterFindingsByFile = (
      findings: ReadonlyArray<{ readonly file: string; readonly rule_id: string; readonly line: number }>,
      file: string,
      ruleId = 'SEC-03'
    ): number[] =>
      findings
        .filter((f) => f.file === file && f.rule_id === ruleId)
        .map((f) => f.line)
        .sort((a, b) => a - b);

    it('fails closed on unclosed #[cfg(test)], scopes nested #![cfg(test)], and handles stacked/same-line edge cases', async () => {
      const rustProj = path.join(tmpDir, 'rust-hardened-cfg-test');
      const fakeTok = ['ghp', '_', 'C'.repeat(24)].join('');

      // 1. Unclosed #[cfg(test)] fails closed so production code below is still flagged
      writeFile(
        rustProj,
        'src/unclosed.rs',
        [
          '#[cfg(test)]',
          'mod broken {',
          '  fn t() {}',
          'pub fn prod_hidden() { unsafe { danger(); } }',
        ].join('\n')
      );

      // 2. Nested #![cfg(test)] scopes ONLY to enclosing module, never outer production code
      writeFile(
        rustProj,
        'src/nested_inner.rs',
        [
          'pub fn prod_before() { unsafe { before_ptr(); } }',
          'mod inner {',
          '  #![cfg(test)]',
          '  fn ok_in_test() { unsafe { test_ptr(); } }',
          '}',
          'pub fn prod_after() { let _ = Command::new("sh"); }',
        ].join('\n')
      );

      // 3. Late top-level #![cfg(test)] appended after production code fails closed
      writeFile(
        rustProj,
        'src/late_inner.rs',
        [
          'pub fn prod_first() { let r#type = 1; let _ = r#type; unsafe { late_ptr(); } }',
          '#[allow(',
          '  dead_code',
          ')]',
          '#[doc = "unclosed',
          '#![cfg(test)]',
        ].join('\n')
      );

      // 4. Stacked attributes, inline comments, nested brackets in attr strings, attributed secret, and same-line prod bypass checks
      writeFile(
        rustProj,
        'src/stacked_and_sameline.rs',
        [
          '// SPDX',
          '#[allow(dead_code)] #[my_attr([1, 2])] #[doc = "[x] \\"y\\""] #[cfg(test)] mod stacked_tests {',
          '  fn t() { unsafe { ok_stacked(); } }',
          '} // end stacked',
          '/* comment */ #[cfg(all ( test , unix ))] #[my_attr({a})] mod spaced_tests {',
          '  fn t() { let _ = Command::new("sh"); }',
          '}',
          '#[cfg(test)] fn one_line_test() {} pub fn prod_same_line() { unsafe { same_line_ptr(); } }',
          '#[cfg(test)]',
          'mod closed_then_prod {',
          '  fn t() { unsafe { ok_inside(); } }',
          '} pub fn prod_after_close() { let _ = Command::new("sh"); }',
          '#[cfg_attr(test, allow(dead_code))]',
          'pub fn prod_cfg_attr() { unsafe { cfg_attr_ptr(); } }',
          `#[allow(dead_code)] const LEAKED: &str = "${fakeTok}";`,
          'mod outer {',
          '  #[cfg(test)]',
          '  mod inner_cfg {',
          '    fn t() { unsafe { ok_nested_mod(); } }',
          '  }',
          '  #[cfg(test)]',
          '}',
        ].join('\n')
      );

      // Top-level #![cfg(test)] after comments + inner attributes excludes full file
      expect(
        Array.from(
          collectRustCfgTestLineIndices([
            '// SPDX',
            '#![allow(unused)]',
            '#![cfg(test)]',
            'fn only_test() {}',
          ])
        )
      ).toEqual([0, 1, 2, 3]);
      // Standalone single-line #[cfg(test)] item after string literal line
      expect(
        Array.from(
          collectRustCfgTestLineIndices([
            'const S: &str = "hi";',
            '#[cfg(test)] fn helper() {}',
          ])
        )
      ).toEqual([1]);

      const sec = await auditSecurityStigOwasp(rustProj, { maxFindings: 100 });
      expect(filterFindingsByFile(sec.findings, 'src/unclosed.rs')).toEqual([4]);
      expect(filterFindingsByFile(sec.findings, 'src/nested_inner.rs')).toEqual([1, 6]);
      expect(filterFindingsByFile(sec.findings, 'src/late_inner.rs')).toEqual([1]);
      expect(filterFindingsByFile(sec.findings, 'src/stacked_and_sameline.rs')).toEqual([8, 12, 14]);
      expect(filterFindingsByFile(sec.findings, 'src/stacked_and_sameline.rs', 'SEC-10')).toEqual([15]);
    });

    it('handles multi-line #[cfg(all(...))], nested all(), const blocks, and blocks mid-block/quoted-string evasions', async () => {
      const rustProj = path.join(tmpDir, 'rust-multiline-evasion-guards');
      const fakeTok = ['ghp', '_', 'D'.repeat(24)].join('');

      writeFile(
        rustProj,
        'src/multiline_ok.rs',
        [
          '#[cfg(all(',
          '  // unit test only',
          '  test,',
          '  feature = "a[0]"',
          '))]',
          'mod ml_tests {',
          '  fn t() { let _ = Command::new("sh"); }',
          '}',
          '#[cfg(all(unix, all(test, feature = "x")))]',
          'mod nested_all { fn t() { unsafe { ok(); } } }',
          '#[cfg(/* unit */ test)]',
          'mod commented { fn t() { unsafe { ok2(); } } }',
          '#[cfg(test)]',
          `const SECRET: &str = { let tok = "${fakeTok}"; tok };`,
          'mod inner_ml {',
          '  #![cfg(',
          '    test',
          '  )]',
          '  fn t() { let _ = Command::new("sh"); }',
          '}',
        ].join('\n')
      );

      writeFile(
        rustProj,
        'src/multiline_allow_inner.rs',
        [
          '#![allow(',
          '  dead_code,',
          ')]',
          '#![cfg(test)]',
          'fn only_test() { let _ = Command::new("sh"); }',
        ].join('\n')
      );

      writeFile(
        rustProj,
        'src/evasion_guards.rs',
        [
          'pub fn mid_block_evasion() {',
          '  let x = 1;',
          '  #![cfg(test)]',
          '  let _ = Command::new("sh");',
          '}',
          '#[cfg(all(unix, feature = "foo, test, bar"))]',
          'pub fn fake_feature() { let _ = Command::new("sh"); }',
          '#[cfg(all(a), test, all(b))]',
          'pub fn malformed_all() { unsafe { bad1(); } }',
          '#[cfg(all((test))]',
          'pub fn unbalanced_all() { unsafe { bad2(); } }',
          '#[cfg(te/*x*/st)]',
          'pub fn split_ident() { unsafe { bad3(); } }',
          'pub fn prod_before_ml() { unsafe { bad4(); } } #[cfg(all(',
          '  test',
          '))]',
          'mod after_prod { fn t() { unsafe { ok3(); } } }',
        ].join('\n')
      );

      expect(Array.from(collectRustCfgTestLineIndices(['}', '#[cfg(test)] fn t() {}']))).toEqual([1]);

      const sec = await auditSecurityStigOwasp(rustProj, { maxFindings: 100 });
      expect(filterFindingsByFile(sec.findings, 'src/multiline_ok.rs', 'SEC-03')).toEqual([]);
      expect(filterFindingsByFile(sec.findings, 'src/multiline_ok.rs', 'SEC-10')).toEqual([]);
      expect(filterFindingsByFile(sec.findings, 'src/multiline_allow_inner.rs', 'SEC-03')).toEqual([]);
      expect(filterFindingsByFile(sec.findings, 'src/evasion_guards.rs', 'SEC-03')).toEqual([4, 7, 9, 11, 13, 14]);
    });
  });

  describe('analyze_ecosystem_specs polyglot extractors (Java, Go, Rust, Flutter, .NET)', () => {
    it('extracts endpoints, models, enums, views, and cross-repo links across all 5 new ecosystems', async () => {
      const ws = path.join(tmpDir, 'workspace');
      const outDir = 'analysis-out';

      writeFile(ws, 'java-orders/pom.xml', '<project><artifactId>java-orders</artifactId></project>\n');
      writeFile(
        ws,
        'java-orders/src/main/java/com/acme/OrderController.java',
        [
          'package com.acme;',
          '// Java Spring controller fixture',
          '@RestController',
          '@RequestMapping("/api/v1/orders")',
          'public class OrderController {',
          '  @GetMapping("/{id}")',
          '  public OrderDto getOrder(@PathVariable String id) { return null; }',
          '  @GetMapping("/{id}")',
          '  public OrderDto dupOrder(@PathVariable String id) { return null; }',
          '  @PostMapping',
          '  public OrderDto createOrder() { return null; }',
          '}',
          '@Entity',
          '@Table(name = "orders")',
          'public class OrderEntity {',
          '  private final Long id;',
          '  private String status;',
          '}',
          'public class EmptyDto {',
          '}',
          'public class EmptyDto {',
          '}',
          'public enum OrderStatus { PENDING, PAID, CANCELLED }',
          'public enum OrderStatus {',
          '  PENDING,',
          '  CLOSED;',
          '}',
        ].join('\n')
      );

      writeFile(ws, 'go-inventory/go.mod', 'module example.com/inventory\ngo 1.27\n');
      writeFile(
        ws,
        'go-inventory/main.go',
        [
          'package main',
          '// Go inventory handlers',
          'type StockItem struct {',
          '  ID string `json:"id"`',
          '  Qty int `json:"qty"`',
          '  Note *string',
          '}',
          'type EmptyStock struct {',
          '}',
          'func setup(r *gin.Engine) {',
          '  mux.HandleFunc("GET /api/v1/health", healthCheck)',
          '  r.GET("/api/v1/stock/:sku", getStock)',
          '  r.POST("/api/v1/stock", reserveStock)',
          '}',
        ].join('\n')
      );

      writeFile(ws, 'rust-ledger/Cargo.toml', '[package]\nname = "rust-ledger"\nversion = "0.1.0"\n');
      writeFile(
        ws,
        'rust-ledger/src/main.rs',
        [
          '// Rust ledger service',
          '#[derive(Serialize)]',
          'pub struct LedgerEntry {',
          '  // field comment',
          '  pub id: i64,',
          '  pub(crate) notes: Option<String>,',
          '  amount: i64,',
          '}',
          'struct EmptyLedger {',
          '}',
          'pub enum EntryKind { Debit, Credit }',
          '#[get("/api/v1/ledger")]',
          'async fn list_entries() {}',
          'fn router() { Router::new().route("/api/v1/ledger/{id}", post(add_entry).delete(del_entry)); }',
        ].join('\n')
      );

      writeFile(ws, 'web-vue/package.json', '{"name":"web-vue","dependencies":{"vue":"^3.5.0"}}\n');
      writeFile(ws, 'web-vue/src/App.vue', '<template><div/></template>\n');
      const lockedJava = path.join(ws, 'java-orders/src/main/java/com/acme/Locked.java');
      writeFile(ws, 'java-orders/src/main/java/com/acme/Locked.java', 'class Locked {}\n');
      fs.chmodSync(lockedJava, 0o000);

      writeFile(ws, 'dotnet-billing/Billing.csproj', '<Project Sdk="Microsoft.NET.Sdk.Web" />\n');
      writeFile(
        ws,
        'dotnet-billing/Controllers/InvoicesController.cs',
        [
          '[ApiController]',
          '[Route("api/[controller]/[action]")]',
          'public class InvoicesController : ControllerBase {',
          '  [HttpGet("{id}")]',
          '  public IActionResult Fetch(int id) => Ok();',
          '}',
        ].join('\n')
      );

      writeFile(
        ws,
        'flutter-mobile/pubspec.yaml',
        'name: mobile_client\ndependencies:\n  flutter:\n    sdk: flutter\n  dio: ^5.0.0\n'
      );
      writeFile(
        ws,
        'flutter-mobile/lib/orders_screen.dart',
        [
          '// Flutter screen fixture',
          'class OrdersScreen extends StatelessWidget {',
          '  Future<void> load(Dio dio) async {',
          '    final ref = dio.get;',
          '    await dio.post(dynamicVar);',
          "    await dio.get('/api/v1/orders/42');",
          "    await dio.post('/api/v1/stock');",
          "    await dio.get('/api/v1/ledger');",
          '  }',
          '}',
          "final route = GoRoute(path: '/orders', builder: (_, __) => OrdersScreen());",
        ].join('\n')
      );

      const nonFlutter = extractFlutterConsumerArtifacts(
        {
          slug: 'rust-only',
          name: 'rust-only',
          relativePath: 'rust-ledger',
          absPath: path.join(ws, 'rust-ledger'),
          stacks: ['rust'],
          role: 'api',
          hasOpenApi: false,
          manifestFiles: ['Cargo.toml'],
        },
        {
          channel: 'mobile',
          defaultPrefix: '',
          envPrefixByKey: new Map(),
          parseConsumerCallUrl: () => null,
        }
      );
      expect(nonFlutter.calls).toHaveLength(0);
      expect(nonFlutter.views).toHaveLength(0);

      let result;
      try {
        result = await runAnalyzeEcosystemSpecs({
          workspaceRoot: ws,
          outputDir: outDir,
          buildGraphs: false,
          detailLevel: 'deep',
          generateSkeletons: false,
          generateOpenApi: 'never',
          generateImpactExplorer: false,
        });
      } finally {
        fs.chmodSync(lockedJava, 0o600);
      }

      const invAbs = path.isAbsolute(result.inventory_path)
        ? result.inventory_path
        : path.join(ws, result.inventory_path);
      const inv = JSON.parse(fs.readFileSync(invAbs, 'utf8')) as {
        projects: Array<{
          slug: string;
          stacks: string[];
          endpoints: Array<{ project_slug: string; method: string; normalized_path: string }>;
          consumer_calls: Array<{ project_slug: string; method: string; normalized_path: string }>;
          models: Array<{ name: string }>;
          enums: Array<{ name: string }>;
          ui_views: Array<{ name: string }>;
        }>;
      };

      const bySlug = new Map(inv.projects.map((p) => [p.slug, p]));
      expect(inv.projects.map((p) => p.slug).sort((a, b) => a.localeCompare(b))).toEqual([
        'dotnet-billing',
        'flutter-mobile',
        'go-inventory',
        'java-orders',
        'rust-ledger',
        'web-vue',
      ]);
      expect(
        bySlug
          .get('java-orders')
          ?.endpoints.some((e) => e.method === 'GET' && e.normalized_path === '/api/v1/orders/{param}')
      ).toBe(true);
      expect(
        bySlug
          .get('go-inventory')
          ?.endpoints.some((e) => e.method === 'POST' && e.normalized_path === '/api/v1/stock')
      ).toBe(true);
      expect(
        bySlug
          .get('rust-ledger')
          ?.endpoints.some((e) => e.method === 'GET' && e.normalized_path === '/api/v1/ledger')
      ).toBe(true);
      expect(
        bySlug
          .get('dotnet-billing')
          ?.endpoints.some((e) => e.normalized_path === '/api/invoices/fetch/{param}')
      ).toBe(true);
      expect(bySlug.get('flutter-mobile')?.consumer_calls.length ?? 0).toBeGreaterThanOrEqual(3);
      expect(bySlug.get('java-orders')?.models.some((m) => m.name === 'OrderEntity')).toBe(true);
      expect(bySlug.get('go-inventory')?.models.some((m) => m.name === 'StockItem')).toBe(true);
      expect(bySlug.get('rust-ledger')?.models.some((m) => m.name === 'LedgerEntry')).toBe(true);
      expect(bySlug.get('java-orders')?.enums.some((e) => e.name === 'OrderStatus')).toBe(true);
      expect(bySlug.get('rust-ledger')?.enums.some((e) => e.name === 'EntryKind')).toBe(true);
      expect(bySlug.get('flutter-mobile')?.ui_views.some((v) => v.name === 'OrdersScreen')).toBe(true);
    });
  });

  describe('Polyglot test path & ignored build directory hygiene', () => {
    it('recognizes test files and skips generated build/tool dirs across all 5 new ecosystems', async () => {
      for (const testRel of [
        'pkg/auth_test.go',
        'Services/AuthTests.cs',
        'Services/AuthTest.cs',
        'Auth.Tests/Helper.cs',
        'src/AuthTest.java',
        'src/AuthTests.java',
        'src/AuthIT.java',
        'lib/widget_test.dart',
        'src/auth_test.rs',
      ]) {
        expect(isTestFilePath(testRel)).toBe(true);
      }
      expect(isTestFilePath('pkg/auth.go')).toBe(false);
      expect(isTestFilePath('Services/AuthService.cs')).toBe(false);

      for (const dir of ['.dart_tool', '.pub-cache', '.gradle', 'obj', 'TestResults', 'StrykerOutput', 'mutants.out']) {
        expect(CANONICAL_IGNORED_DIRS.has(dir)).toBe(true);
      }

      const proj = path.join(tmpDir, 'poly-test-ignore');
      writeFile(proj, 'pkg/auth_test.go', 'package auth\nimport "os/exec"\nfunc TestX() { _ = exec.Command("sh", "-c", "ls") }\n');
      writeFile(proj, 'obj/Debug/net11.0/Generated.cs', 'using System.Runtime.Serialization.Formatters.Binary; var x = new BinaryFormatter();\n');
      writeFile(proj, 'mutants.out/lib.rs', 'fn bad() { unsafe { let _ = 1; } }\n');
      const sec = await auditSecurityStigOwasp(proj);
      expect(sec.findings.filter((f) => f.rule_id === 'SEC-03')).toHaveLength(0);
    });

    it('verifica contrato cruzado 15/15 STACK_REGISTRY vs Compose, MIN_COV ?= 95, L03/L04, composeFallback QA_OFFLINE y gitignore Wave 3 (B-002/B-006/B-011/LAB2-P02)', async () => {
      const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
      for (const stack of ALL_STACK_NAMES) {
        const entry = getStackRegistryEntry(stack);
        const composePath = path.join(repoRoot, stack, 'docker-compose.qa.yml');
        expect(fs.existsSync(composePath), `Falta ${composePath}`).toBe(true);
        const composeLines = fs.readFileSync(composePath, 'utf8').split(/\r?\n/);
        expect(
          composeLines.some((line) => line.trimEnd() === `  ${entry.primaryQaService}:`),
          `${stack}: primaryQaService '${entry.primaryQaService}' no existe en ${stack}/docker-compose.qa.yml`
        ).toBe(true);
        const hasKarateService = composeLines.some((line) => line.trimEnd() === '  karatelabs:');
        expect(entry.supportsKarateBdd, `${stack}: supportsKarateBdd desalineado con Compose`).toBe(hasKarateService);
      }

      for (const vitestStack of ['node-backend', 'vue3', 'react-frontend'] as const) {
        expect(STACK_REGISTRY[vitestStack].coverageFormat).toBe('lcov');
      }

      // B-002: L03_UNIT_ISOLATED debe aceptar MIN_COV ?= 95 en Makefiles Wave 3
      const goProj = path.join(tmpDir, 'go-mincov-proj');
      writeFile(goProj, 'go.mod', 'module example.com/demo\ngo 1.26\n');
      writeFile(goProj, 'pkg/calc.go', 'package pkg\nfunc Add(a, b int) int { return a + b }\n');
      writeFile(goProj, 'pkg/calc_test.go', 'package pkg\nimport "testing"\nfunc TestAdd(t *testing.T) {}\n');
      writeFile(goProj, 'Makefile', 'MIN_COV ?= 95\nqa-unit:\n\t@echo ok\n');
      const goAudit = await auditTestPyramidGaps(goProj);
      const goL03 = goAudit.layers_audit.find((l) => l.layer_id === 'L03_UNIT_ISOLATED');
      expect(goL03?.status).toBe('COVERED');

      // B-006: React debe recibir recomendación react-frontend/vitest.config.ts.example y PHP debe aparecer en L04
      const reactProj = path.join(tmpDir, 'react-l03-proj');
      writeFile(reactProj, 'package.json', JSON.stringify({ dependencies: { react: '^19.0.0' } }));
      writeFile(reactProj, 'src/App.tsx', 'export function App() { return null; }\n');
      const reactAudit = await auditTestPyramidGaps(reactProj);
      const reactL03 = reactAudit.layers_audit.find((l) => l.layer_id === 'L03_UNIT_ISOLATED');
      expect(reactL03?.recommended_blueprint_files).toContain('react-frontend/vitest.config.ts.example');
      expect(reactL03?.recommended_blueprint_files).not.toContain('vue3/vitest.config.ts.example');

      const phpProj = path.join(tmpDir, 'php-l04-proj');
      writeFile(phpProj, 'composer.json', JSON.stringify({ require: { php: '^8.5' } }));
      writeFile(phpProj, 'src/Models/Order.php', '<?php class Order {}\n');
      const phpAudit = await auditTestPyramidGaps(phpProj);
      const phpL04 = phpAudit.layers_audit.find((l) => l.layer_id === 'L04_ORM_MIGRATION_PARITY');
      expect(phpL04?.applicable_stacks).toContain('php');

      // B-006: composeFallback debe respetar QA_OFFLINE=0 vs QA_OFFLINE=1|true
      const javaProj = path.join(tmpDir, 'java-fallback-offline');
      writeFile(javaProj, 'pom.xml', '<project/>');
      writeFile(javaProj, 'docker-compose.qa.yml', 'services:\n  qa-java:\n    image: x\n');
      const prevOff = process.env.QA_OFFLINE;
      try {
        process.env.QA_OFFLINE = '0';
        const onlineCmds = resolveComposeDirectFallback(javaProj, 'unit');
        expect(onlineCmds?.length).toBeGreaterThan(0);
        expect(onlineCmds?.[0]?.join(' ') ?? '').not.toContain(' -o ');
        process.env.QA_OFFLINE = 'true';
        const offlineCmds = resolveComposeDirectFallback(javaProj, 'unit');
        expect(offlineCmds?.length).toBeGreaterThan(0);
        expect(offlineCmds?.[0]?.join(' ') ?? '').toContain(' -o ');
      } finally {
        if (prevOff === undefined) delete process.env.QA_OFFLINE;
        else process.env.QA_OFFLINE = prevOff;
      }

      // B-011: los 6 gitignore.example Wave 3 + IaC deben incluir las 13 entradas CANONICAL_GITIGNORE_ENTRIES
      for (const w3Stack of ['dotnet', 'flutter', 'go', 'java', 'rust', 'iac'] as const) {
        const giPath = path.join(repoRoot, w3Stack, 'gitignore.example');
        const giLines = fs.readFileSync(giPath, 'utf8').split(/\r?\n/).map((l) => l.trim());
        for (const entry of CANONICAL_GITIGNORE_ENTRIES) {
          expect(giLines, `${w3Stack}/gitignore.example omite ${entry}`).toContain(entry);
        }
      }
    });
  });

  describe('IaC Stack (OpenTofu 1.13 & HashiCorp Terraform 1.17)', () => {
    it('detects iac via .tf/.tofu/.tflint.hcl without false positives on docker-bake.hcl', async () => {
      const dockerOnly = path.join(tmpDir, 'docker-bake-only');
      writeFile(dockerOnly, 'docker-bake.hcl', 'target "default" { dockerfile = "Dockerfile" }\n');
      const dockerInspect = await inspectProjectConfig(dockerOnly);
      expect(dockerInspect.detected_stacks).not.toContain('iac');
      expect(detectProjectStackProfile(dockerOnly).stacks).not.toContain('iac');

      const tfProj = path.join(tmpDir, 'tf-module');
      writeFile(tfProj, 'main.tf', 'terraform {\n  required_version = ">= 1.13"\n}\n');
      writeFile(tfProj, '.tflint.hcl', 'config { format = "compact" }\n');
      const tfInspect = await inspectProjectConfig(tfProj);
      expect(tfInspect.detected_stacks).toContain('iac');
      expect(detectProjectStackProfile(tfProj).stacks).toContain('iac');

      const tofuSub = path.join(tmpDir, 'mono-iac');
      writeFile(tofuSub, 'iac/network.tofu', 'variable "vpc_cidr" { type = string }\n');
      const tofuInspect = await inspectProjectConfig(tofuSub);
      expect(tofuInspect.detected_stacks).toContain('iac');
      expect(detectProjectStackProfile(tofuSub).stacks).toContain('iac');
    });

    it('resolves composeFallback commands for both qa-opentofu and qa-terraform', () => {
      const tofuDir = path.join(tmpDir, 'iac-tofu-fb');
      writeFile(tofuDir, 'main.tf', 'locals { env = "prod" }\n');
      writeFile(tofuDir, 'docker-compose.qa.yml', 'services:\n  qa-opentofu:\n    image: x\n');
      const tofuLint = resolveComposeDirectFallback(tofuDir, 'lint');
      const tofuUnit = resolveComposeDirectFallback(tofuDir, 'unit');
      expect(tofuLint?.[0]?.join(' ') ?? '').toContain('tofu fmt -check -recursive');
      expect(tofuUnit?.[0]?.join(' ') ?? '').toContain('tofu test');

      const tfDir = path.join(tmpDir, 'iac-tf-fb');
      writeFile(tfDir, 'main.tf', 'locals { env = "prod" }\n');
      writeFile(tfDir, 'docker-compose.qa.yml', 'services:\n  qa-terraform:\n    image: x\n');
      const tfLint = resolveComposeDirectFallback(tfDir, 'lint');
      const tfUnit = resolveComposeDirectFallback(tfDir, 'unit');
      expect(tfLint?.[0]?.join(' ') ?? '').toContain('terraform fmt -check -recursive');
      expect(tfUnit?.[0]?.join(' ') ?? '').toContain('terraform test');
    });

    it('audits L01/L03 pyramid, HCL SEC-03 security rules, .terraform cleanup, and ecosystem specs for iac', async () => {
      const iacProj = path.join(tmpDir, 'iac-audit');
      writeFile(
        iacProj,
        'main.tf',
        'resource "aws_security_group" "web" {\n  ingress { cidr_blocks = ["10.0.0.0/8"] }\n}\n'
      );
      writeFile(iacProj, '.tflint.hcl', 'config { format = "compact" }\n');
      writeFile(iacProj, 'policy/iac.rego', 'package main\nimport rego.v1\n');
      writeFile(iacProj, 'tests/main.tftest.hcl', 'run "ok" { command = plan }\n');
      writeFile(iacProj, 'Makefile', 'qa-lint:\n\t@tflint\nqa-unit:\n\t@tofu test\n');
      writeFile(iacProj, 'docker-compose.qa.yml', 'services:\n  qa-opentofu:\n    image: x\n');
      writeFile(iacProj, 'scripts/verificar-secretos.sh', '#!/usr/bin/env bash\nexit 0\n');
      writeFile(iacProj, 'scripts/auditar-infra.sh', '#!/usr/bin/env bash\nexit 0\n');
      writeFile(iacProj, '.terraform/providers/registry.txt', 'cached\n');

      const pyramid = await auditTestPyramidGaps(iacProj);
      const l01 = pyramid.layers_audit.find((l) => l.layer_id === 'L01_STATIC_SAST_IAC');
      const l03 = pyramid.layers_audit.find((l) => l.layer_id === 'L03_UNIT_ISOLATED');
      expect(l01?.status).toBe('COVERED');
      expect(l01?.detected_evidence).toContain('TFLint/OPA Conftest IaC configurado');
      expect(l03?.status).toBe('COVERED');

      const cleanSec = await auditSecurityStigOwasp(iacProj);
      expect(cleanSec.findings.filter((f) => f.rule_id === 'SEC-03')).toHaveLength(0);

      writeFile(
        iacProj,
        'insecure.tf',
        'resource "aws_security_group" "bad" {\n  cidr_blocks = ["0.0.0.0/0"]\n}\nresource "aws_ebs_volume" "vol" {\n  encrypted = false\n}\n'
      );
      const badSec = await auditSecurityStigOwasp(iacProj);
      const sec03 = badSec.findings.filter((f) => f.rule_id === 'SEC-03');
      expect(sec03.length).toBeGreaterThanOrEqual(2);

      expect(CANONICAL_IGNORED_DIRS).toContain('.terraform');
      const cleaned = await cleanWorkspace11x(iacProj, true, false, {
        dockerContainerCleaner: () => ({ found: [], removed: [] }),
      });
      expect(cleaned.found_targets.some((p) => p.includes('.terraform'))).toBe(true);

      const wsRoot = path.join(tmpDir, 'eco-ws');
      writeFile(wsRoot, 'infra-core/.git/HEAD', 'ref: refs/heads/main\n');
      writeFile(wsRoot, 'infra-core/main.tofu', 'locals { region = "us-east-1" }\n');
      writeFile(wsRoot, 'infra-lint/.tflint.hcl', 'config { format = "compact" }\n');
      const eco = await runAnalyzeEcosystemSpecs({
        workspaceRoot: wsRoot,
        outputDir: 'analisis',
        buildGraphs: false,
        generateSkeletons: false,
        generateOpenApi: 'never',
        generateImpactExplorer: false,
      });
      expect(
        eco.projects_summary.some((p) => p.slug === 'infra-core' && p.stacks.includes('iac'))
      ).toBe(true);
      expect(
        eco.projects_summary.some((p) => p.slug === 'infra-lint' && p.stacks.includes('iac'))
      ).toBe(true);
    });
  });
});
