// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

/**
 * Single Source of Truth for all 15 QA-11X supported technology stacks,
 * digest-pinned base Docker images (Wave 2 multi-arch OCI digests),
 * source/test extensions, coverage formats, and workspace hygiene profiles.
 */

export const ALL_STACK_NAMES = [
  'python',
  'fastapi',
  'node-backend',
  'vue3',
  'react-frontend',
  'bash-scripts',
  'php',
  'mobile-appium',
  'ai-evals',
  'vibe-rescue',
  'dotnet',
  'java',
  'go',
  'flutter',
  'rust',
] as const;

export type RegisteredStackName = (typeof ALL_STACK_NAMES)[number];

export type CoverageReportFormat = 'cobertura' | 'lcov' | 'jacoco' | 'go-coverprofile';

export const PINNED_BASE_IMAGES = {
  pythonUv:
    'sinfallas/base-python-uv:3.15@sha256:74c174a5e7f7eaa76a37f76e299ef0262e072e2c892b15fd4b4273c6f7a6175d',
  pythonPoetry:
    'sinfallas/base-python-poetry:3.15@sha256:322b2cfad64ac8ce3f71cd8287f83f8fdc5f531b9bc7d2593e7e7a62181dd504',
  nodeIonic:
    'sinfallas/base-node-ionic:26@sha256:4d5e0875682fc64f5063940093a24c422968662fe79a4555fb42fd4ecf1686a4',
  phpComposer:
    'sinfallas/basephpcomposer:8.5@sha256:bda4ae43b0cf51369a0cb580e37f588eb24a4946bc1a629b3a3b2484809329ec',
  bashQa:
    'sinfallas/base-bash-qa@sha256:a8f15e0f0dd31ed0184f6ba9e7d7a096c27b6e1c5a19cac35c277a50145dab8e',
  karateLabs:
    'sinfallas/karatelabs:2.1.4@sha256:f6e88a5936594eb2f64528b177f25a34f55ca21e8b3dac1a7c1d015d7c620465',
  remoteGraphify:
    'sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c',
  mobileAppium:
    'sinfallas/base-mobile-appium:26@sha256:0b2e17d0cd62ffcbc778172562469ef033726c2706ac43d27a8bf461f061b444',
  dotnet:
    'sinfallas/base-dotnet:11@sha256:d0dfabee0436166f59b17a5027135cc5be388ca75e925c9e7c0d80a16a9a5043',
  dotnetLts:
    'sinfallas/base-dotnet:10@sha256:eeff2e67547e1788d406dcbf0d71014f487a37e3c2485ae0d664567ef4c91901',
  java:
    'sinfallas/base-java:25@sha256:f142ea1f89f41b8d2cdae9d1d42bea4b57234a6929d8d8a6d86b47ea3de10edd',
  javaLts:
    'sinfallas/base-java:21@sha256:0c7d648dab97c5fc9feaf53a472dca33e5f626dc6e53fd05d55d0422b525d1ed',
  go:
    'sinfallas/base-go:1.27@sha256:73927141b6bcf25b6cc6c40de9c91e036a9870dd578af42951f229446664b84b',
  goPrev:
    'sinfallas/base-go:1.26@sha256:69ce8c8ef11deaf60c7690171920781fe24cb2527d286d8574e75415eb966fbd',
  flutter:
    'sinfallas/base-flutter:3.50@sha256:5372025650d3328ecc34e8fe6390244411fe30c63e5db8a681513ebff90e7785',
  rust:
    'sinfallas/base-rust:stable@sha256:f7ff83096f4243743a3844ec387122d73e5a1e60e155d0aa36df0780c2e3d68b',
} as const;

export interface StackRegistryEntry {
  readonly id: RegisteredStackName;
  readonly label: string;
  readonly pinnedImage: string;
  readonly primaryQaService: string;
  readonly sourceExtensions: readonly string[];
  readonly testFileIndicators: readonly string[];
  readonly coverageFormat: CoverageReportFormat;
  readonly level1CacheDirs: readonly string[];
  readonly level2ReportDirs: readonly string[];
  readonly supportsKarateBdd: boolean;
  readonly stackReferenceFile: string;
}

const CACHE_PYTEST = '.pytest_cache';
const CACHE_MYPY = '.mypy_cache';
const CACHE_RUFF = '.ruff_cache';
const CACHE_STRYKER = '.stryker-tmp';
const CACHE_ESLINT = '.eslintcache';
const REPORT_KARATE = 'target/karate-reports';
const REF_NODE_VUE_REACT = '.agents/skills/qa-11x-architect/references/04-stack-node-vue-react.md';

export const STACK_REGISTRY: Readonly<Record<RegisteredStackName, StackRegistryEntry>> = {
  python: {
    id: 'python',
    label: 'Python (CLI / Services / Django)',
    pinnedImage: PINNED_BASE_IMAGES.pythonUv,
    primaryQaService: 'qa-backend',
    sourceExtensions: ['.py'],
    testFileIndicators: ['test_*.py', '*_test.py', '*.unit.py'],
    coverageFormat: 'cobertura',
    level1CacheDirs: [CACHE_PYTEST, CACHE_MYPY, CACHE_RUFF, '.mutmut-cache', '.coverage'],
    level2ReportDirs: ['htmlcov', 'reports'],
    supportsKarateBdd: false,
    stackReferenceFile: '.agents/skills/qa-11x-architect/references/03-stack-python-fastapi.md',
  },
  fastapi: {
    id: 'fastapi',
    label: 'Python FastAPI + PostgreSQL 17 RLS + KeyDB',
    pinnedImage: PINNED_BASE_IMAGES.pythonUv,
    primaryQaService: 'qa-backend',
    sourceExtensions: ['.py'],
    testFileIndicators: ['test_*.py', '*_test.py', '*.unit.py', '*.integration.py'],
    coverageFormat: 'cobertura',
    level1CacheDirs: [CACHE_PYTEST, CACHE_MYPY, CACHE_RUFF, '.mutmut-cache', '.coverage'],
    level2ReportDirs: ['htmlcov', 'reports', REPORT_KARATE],
    supportsKarateBdd: true,
    stackReferenceFile: '.agents/skills/qa-11x-architect/references/03-stack-python-fastapi.md',
  },
  'node-backend': {
    id: 'node-backend',
    label: 'Node.js / TypeScript Backend (Express / Fastify / NestJS)',
    pinnedImage: PINNED_BASE_IMAGES.nodeIonic,
    primaryQaService: 'qa-node-backend',
    sourceExtensions: ['.ts', '.js', '.mts', '.cts', '.mjs', '.cjs'],
    testFileIndicators: ['*.test.ts', '*.spec.ts', '*.unit.ts'],
    coverageFormat: 'lcov',
    level1CacheDirs: [CACHE_STRYKER, CACHE_ESLINT, '.nyc_output'],
    level2ReportDirs: ['coverage', 'reports', REPORT_KARATE],
    supportsKarateBdd: true,
    stackReferenceFile: REF_NODE_VUE_REACT,
  },
  vue3: {
    id: 'vue3',
    label: 'Vue 3 / Nuxt / VitePress Frontend',
    pinnedImage: PINNED_BASE_IMAGES.nodeIonic,
    primaryQaService: 'qa-frontend',
    sourceExtensions: ['.vue', '.ts', '.tsx', '.js'],
    testFileIndicators: ['*.test.ts', '*.spec.ts', '*.unit.ts'],
    coverageFormat: 'lcov',
    level1CacheDirs: ['.vite', '.nuxt', '.output', CACHE_STRYKER, CACHE_ESLINT],
    level2ReportDirs: ['coverage', 'playwright-report', 'reports'],
    supportsKarateBdd: true,
    stackReferenceFile: REF_NODE_VUE_REACT,
  },
  'react-frontend': {
    id: 'react-frontend',
    label: 'React / Next.js / Angular / Svelte Frontend',
    pinnedImage: PINNED_BASE_IMAGES.nodeIonic,
    primaryQaService: 'qa-frontend',
    sourceExtensions: ['.tsx', '.jsx', '.ts', '.js', '.svelte'],
    testFileIndicators: ['*.test.tsx', '*.test.ts', '*.spec.tsx', '*.spec.ts', '*.unit.tsx', '*.unit.ts'],
    coverageFormat: 'lcov',
    level1CacheDirs: ['.next', '.vite', '.svelte-kit', '.angular', CACHE_STRYKER, CACHE_ESLINT],
    level2ReportDirs: ['coverage', 'playwright-report', 'reports'],
    supportsKarateBdd: true,
    stackReferenceFile: REF_NODE_VUE_REACT,
  },
  'bash-scripts': {
    id: 'bash-scripts',
    label: 'Bash / DevOps Scripts (BATS + ShellCheck + kcov)',
    pinnedImage: PINNED_BASE_IMAGES.bashQa,
    primaryQaService: 'qa-bash',
    sourceExtensions: ['.sh', '.bash'],
    testFileIndicators: ['*.bats'],
    coverageFormat: 'cobertura',
    level1CacheDirs: ['.bats-battery'],
    level2ReportDirs: ['coverage', 'reports'],
    supportsKarateBdd: false,
    stackReferenceFile: '.agents/skills/qa-11x-architect/references/05-stack-bash-devops.md',
  },
  php: {
    id: 'php',
    label: 'PHP 8.5 / Laravel / Symfony (Pest + PHPStan + Infection)',
    pinnedImage: PINNED_BASE_IMAGES.phpComposer,
    primaryQaService: 'qa-php',
    sourceExtensions: ['.php'],
    testFileIndicators: ['*Test.php'],
    coverageFormat: 'cobertura',
    level1CacheDirs: ['.phpunit.cache', '.psalm'],
    level2ReportDirs: ['coverage', 'reports', REPORT_KARATE],
    supportsKarateBdd: true,
    stackReferenceFile: '.agents/skills/qa-11x-architect/references/06-stack-php.md',
  },
  'mobile-appium': {
    id: 'mobile-appium',
    label: 'Mobile W3C E2E (Appium 3 + WebdriverIO v9 + Android SDK)',
    pinnedImage: PINNED_BASE_IMAGES.mobileAppium,
    primaryQaService: 'qa-mobile',
    sourceExtensions: ['.ts', '.js'],
    testFileIndicators: ['*.spec.ts', '*.e2e.ts'],
    coverageFormat: 'lcov',
    level1CacheDirs: [CACHE_ESLINT],
    level2ReportDirs: ['allure-results', 'allure-report', 'wdio-logs', 'errorShots'],
    supportsKarateBdd: false,
    stackReferenceFile: REF_NODE_VUE_REACT,
  },
  'ai-evals': {
    id: 'ai-evals',
    label: 'AI / LLM / RAG & MCP Agent Evaluations (DeepEval + Promptfoo)',
    pinnedImage: PINNED_BASE_IMAGES.pythonUv,
    primaryQaService: 'qa-evals',
    sourceExtensions: ['.py', '.ts', '.yaml', '.yml'],
    testFileIndicators: ['test_*.py', '*_eval.py', 'promptfooconfig.yaml'],
    coverageFormat: 'cobertura',
    level1CacheDirs: [CACHE_PYTEST, '.deepeval', '.promptfoo', '.coverage'],
    level2ReportDirs: ['reports', 'htmlcov'],
    supportsKarateBdd: false,
    stackReferenceFile: '.agents/skills/qa-11x-architect/references/07-mcp-agentic-security-governance.md',
  },
  'vibe-rescue': {
    id: 'vibe-rescue',
    label: 'Vibe-to-Enterprise Prototype Rescue Pipeline',
    pinnedImage: PINNED_BASE_IMAGES.pythonUv,
    primaryQaService: 'qa-vibe-rescue',
    sourceExtensions: ['.py', '.ts', '.tsx', '.js', '.jsx', '.vue', '.svelte', '.php'],
    testFileIndicators: ['test_*.py', '*.test.ts', '*.spec.ts'],
    coverageFormat: 'cobertura',
    level1CacheDirs: [CACHE_PYTEST, CACHE_RUFF, CACHE_MYPY, '.coverage'],
    level2ReportDirs: ['reports', 'coverage', 'htmlcov'],
    supportsKarateBdd: false,
    stackReferenceFile: '.agents/skills/qa-11x-architect/references/01-core-13-layers.md',
  },
  dotnet: {
    id: 'dotnet',
    label: 'C# / .NET 10-11 (ASP.NET Core, EF Core, Roslyn, xUnit, Stryker.NET)',
    pinnedImage: PINNED_BASE_IMAGES.dotnet,
    primaryQaService: 'qa-dotnet',
    sourceExtensions: ['.cs'],
    testFileIndicators: ['*Tests.cs', '*Test.cs'],
    coverageFormat: 'cobertura',
    level1CacheDirs: ['bin', 'obj', 'StrykerOutput'],
    level2ReportDirs: ['TestResults', 'reports', REPORT_KARATE],
    supportsKarateBdd: true,
    stackReferenceFile: '.agents/skills/qa-11x-architect/references/11-stack-dotnet.md',
  },
  java: {
    id: 'java',
    label: 'Java 21/25 Spring Boot (Maven & Gradle, SpotBugs/FindSecBugs, JaCoCo, PITest)',
    pinnedImage: PINNED_BASE_IMAGES.java,
    primaryQaService: 'qa-java',
    sourceExtensions: ['.java', '.kt'],
    testFileIndicators: ['*Test.java', '*Tests.java', '*IT.java'],
    coverageFormat: 'jacoco',
    level1CacheDirs: ['target', 'build', '.gradle'],
    level2ReportDirs: [
      'target/site/jacoco',
      'target/pit-reports',
      REPORT_KARATE,
      'build/reports',
      'reports',
    ],
    supportsKarateBdd: true,
    stackReferenceFile: '.agents/skills/qa-11x-architect/references/12-stack-java.md',
  },
  go: {
    id: 'go',
    label: 'Go 1.26/1.27 Cloud-Native (net/http, Gin, Echo, Chi, Fiber, golangci-lint, gremlins)',
    pinnedImage: PINNED_BASE_IMAGES.go,
    primaryQaService: 'qa-go',
    sourceExtensions: ['.go'],
    testFileIndicators: ['*_test.go'],
    coverageFormat: 'go-coverprofile',
    level1CacheDirs: ['.gocache', '.golangci-cache'],
    level2ReportDirs: ['coverage', 'reports', REPORT_KARATE],
    supportsKarateBdd: true,
    stackReferenceFile: '.agents/skills/qa-11x-architect/references/13-stack-go.md',
  },
  flutter: {
    id: 'flutter',
    label: 'Flutter 3.50 / Dart (Dio, GoRouter, flutter test lcov, mutation_test, Appium bridge)',
    pinnedImage: PINNED_BASE_IMAGES.flutter,
    primaryQaService: 'qa-flutter',
    sourceExtensions: ['.dart'],
    testFileIndicators: ['*_test.dart'],
    coverageFormat: 'lcov',
    level1CacheDirs: ['.dart_tool', 'build'],
    level2ReportDirs: ['coverage', 'reports', 'mutation-report'],
    supportsKarateBdd: false,
    stackReferenceFile: '.agents/skills/qa-11x-architect/references/14-stack-flutter.md',
  },
  rust: {
    id: 'rust',
    label: 'Rust Stable (Axum, Actix-web, SQLx, Diesel, clippy, llvm-cov, cargo-mutants, cargo-deny)',
    pinnedImage: PINNED_BASE_IMAGES.rust,
    primaryQaService: 'qa-rust',
    sourceExtensions: ['.rs'],
    testFileIndicators: ['*_test.rs', 'tests/*.rs'],
    coverageFormat: 'cobertura',
    level1CacheDirs: ['target', 'mutants.out'],
    level2ReportDirs: ['coverage', 'reports', REPORT_KARATE],
    supportsKarateBdd: true,
    stackReferenceFile: '.agents/skills/qa-11x-architect/references/15-stack-rust.md',
  },
};

export function isRegisteredStack(value: string): value is RegisteredStackName {
  return Object.prototype.hasOwnProperty.call(STACK_REGISTRY, value);
}

export function getStackRegistryEntry(stack: RegisteredStackName): StackRegistryEntry {
  return STACK_REGISTRY[stack];
}

export function getAllPrimaryQaServices(): string[] {
  return Array.from(new Set(ALL_STACK_NAMES.map((name) => STACK_REGISTRY[name].primaryQaService)));
}
