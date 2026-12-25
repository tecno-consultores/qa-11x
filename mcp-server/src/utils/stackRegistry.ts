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
  'iac',
] as const;

export type RegisteredStackName = (typeof ALL_STACK_NAMES)[number];

export type CoverageReportFormat = 'cobertura' | 'lcov' | 'jacoco' | 'go-coverprofile';

export const PINNED_BASE_IMAGES = {
  pythonUv:
    'sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7',
  pythonPoetry:
    'sinfallas/base-python-poetry:3.15@sha256:b09bbe82b62367d7ac29f74ba99ec1d70e922698040c444121ccacb6613c3215',
  nodeIonic:
    'sinfallas/base-node-ionic:26@sha256:3349056a95914ff0d8ea2373ef21f9519d2350c5fbf14cbc99b5b87b1904ccf9',
  phpComposer:
    'sinfallas/basephpcomposer:8.5@sha256:c883571ab1ce22a28a63af9f024a39c7d20939df7eb2db8bdb8b71d2965fbe57',
  bashQa:
    'sinfallas/base-bash-qa@sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d',
  karateLabs:
    'sinfallas/karatelabs:2.1.4@sha256:8b224c40e73342ace55800c91f50a5d325342911997ea99dbf8587bbc2d4bf9a',
  remoteGraphify:
    'sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c',
  mobileAppium:
    'sinfallas/base-mobile-appium:26@sha256:f1ec0210c73ce52feac9c9f86efdcf24f1ff148ebdd5e0dd9e7867ad87469adc',
  dotnet:
    'sinfallas/base-dotnet:11@sha256:bd71d80f1e62c81a0044a17d8749a69438b06341fd63ed8c6cea5f2e5f18f26a',
  dotnetLts:
    'sinfallas/base-dotnet:10@sha256:8710b22e66e5e903ae16c02edcd143fa9c530fe4b3af2b31fb69fd4f7ee50a22',
  java:
    'sinfallas/base-java:25@sha256:c61892c772a97cfd2bcb9e3ff4ab627167ae870f76bf1d0db0122fa21a16b25a',
  javaLts:
    'sinfallas/base-java:21@sha256:c706b94e2ea4737aa6b355c223dcfc92b49209ca18b851f18058402645d7a033',
  go:
    'sinfallas/base-go:1.27@sha256:4cbfd914470942150c9d56413f95aab474273f674e97421da8be39f97e21ca94',
  goPrev:
    'sinfallas/base-go:1.26@sha256:5ab38763ff17a7b2377f67b081c05d89d0eee8372146d2de62bf0c2d77d805c8',
  flutter:
    'sinfallas/base-flutter:3.50@sha256:5372025650d3328ecc34e8fe6390244411fe30c63e5db8a681513ebff90e7785',
  rust:
    'sinfallas/base-rust:stable@sha256:fae4cb147fb81f50b771a59489153ca40ed5fd9c389ab44a51c70e100a1389a9',
  opentofu:
    'sinfallas/base-opentofu:1.13@sha256:83c907560c762851105633bcf94ebb28cea4a70a3523c3f6c8372b7ba2c90845',
  terraform:
    'sinfallas/base-terraform:1.17@sha256:7fb28d03cf8bb93284398d5c160871993fddc46cf506896f8e9a300c7616a2bf',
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
    label: 'React / Next.js / Astro / Remix / React Router v7 / TanStack Start / Angular / SvelteKit',
    pinnedImage: PINNED_BASE_IMAGES.nodeIonic,
    primaryQaService: 'qa-frontend',
    sourceExtensions: ['.tsx', '.jsx', '.ts', '.js', '.svelte', '.astro'],
    testFileIndicators: ['*.test.tsx', '*.test.ts', '*.spec.tsx', '*.spec.ts', '*.unit.tsx', '*.unit.ts'],
    coverageFormat: 'lcov',
    level1CacheDirs: ['.next', '.astro', '.react-router', '.tanstack', '.vite', '.svelte-kit', '.angular', CACHE_STRYKER, CACHE_ESLINT],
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
    label: 'C# / .NET 10-11 (ASP.NET Core, Blazor/Razor, EF Core, Roslyn, xUnit, Stryker.NET)',
    pinnedImage: PINNED_BASE_IMAGES.dotnet,
    primaryQaService: 'qa-dotnet',
    sourceExtensions: ['.cs', '.razor', '.cshtml'],
    testFileIndicators: ['*Tests.cs', '*Test.cs'],
    coverageFormat: 'cobertura',
    level1CacheDirs: ['bin', 'obj', 'StrykerOutput'],
    level2ReportDirs: ['TestResults', 'reports', REPORT_KARATE],
    supportsKarateBdd: true,
    stackReferenceFile: '.agents/skills/qa-11x-architect/references/11-stack-dotnet.md',
  },
  java: {
    id: 'java',
    label: 'Java 21/25 & Kotlin JVM (Spring Boot / Quarkus / Micronaut / Ktor — Maven & Gradle, Checkstyle/PMD/Detekt, JaCoCo, PITest)',
    pinnedImage: PINNED_BASE_IMAGES.java,
    primaryQaService: 'qa-java',
    sourceExtensions: ['.java', '.kt'],
    testFileIndicators: ['*Test.java', '*Tests.java', '*IT.java', '*Test.kt', '*Tests.kt', '*Spec.kt', '*IT.kt'],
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
  iac: {
    id: 'iac',
    label: 'IaC (OpenTofu 1.13 & Terraform 1.17, TFLint, OPA Conftest, Trivy config)',
    pinnedImage: PINNED_BASE_IMAGES.opentofu,
    primaryQaService: 'qa-opentofu',
    sourceExtensions: ['.tf', '.tofu'],
    testFileIndicators: ['*.tftest.hcl', '*.tftest.json', '*_test.rego'],
    coverageFormat: 'cobertura',
    level1CacheDirs: ['.terraform'],
    level2ReportDirs: ['reports'],
    supportsKarateBdd: false,
    stackReferenceFile: '.agents/skills/qa-11x-architect/references/19-stack-iac.md',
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
