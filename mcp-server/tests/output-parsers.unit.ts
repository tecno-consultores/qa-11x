// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { describe, it, expect } from 'vitest';
import {
  stripAnsi,
  parseTailLog,
  parseCoverage,
  parseFailedTests,
  parseLinterAndComplexity,
  parseSecurityAlerts,
  parseMutation,
  parseTestsDetected,
  parseQaOutput,
} from '../src/parsers/output-parsers.js';

describe('output-parsers', () => {
  describe('stripAnsi', () => {
    it('elimina códigos de color ANSI correctamente', () => {
      const colored = '\x1B[31mError:\x1B[0m Fallo en \x1B[32mtest_auth\x1B[0m';
      expect(stripAnsi(colored)).toBe('Error: Fallo en test_auth');
    });

    it('devuelve la misma cadena si no contiene secuencias ANSI', () => {
      const plain = 'Cadena limpia sin colores';
      expect(stripAnsi(plain)).toBe(plain);
    });

    it('elimina secuencias OSC (BEL y ST) además de CSI', () => {
      const osc = '\x1B]8;;https://example.com\x07BuildKit Link\x1B]8;;\x07 \x1B]0;title\x1B\\\x1B[31mFAIL\x1B[0m';
      expect(stripAnsi(osc)).toBe('BuildKit Link FAIL');
    });
  });

  describe('parseTailLog', () => {
    it('extrae las últimas N líneas limpias y omite líneas vacías', () => {
      const raw = 'linea 1\nlinea 2\n\nlinea 3\nlinea 4\nlinea 5';
      const tail = parseTailLog(raw, 3);
      expect(tail).toBe('linea 3\nlinea 4\nlinea 5');
    });

    it('maneja logs con menos líneas que el máximo solicitado', () => {
      const raw = 'primera\nsegunda';
      expect(parseTailLog(raw, 5)).toBe('primera\nsegunda');
    });
  });

  describe('parseCoverage', () => {
    it('parsea la tabla de cobertura v8 de Vitest con éxito (>= 95%)', () => {
      const vitestTable = `
-------------------|---------|----------|---------|---------|-------------------
File               | % Stmts | % Branch | % Funcs | % Lines | Uncovered Line #s 
-------------------|---------|----------|---------|---------|-------------------
All files          |   97.76 |    93.08 |   98.38 |   97.76 |                   
 src/server.ts     |     100 |    94.73 |     100 |     100 |                   
 src/tools/bar.ts  |   92.50 |    85.00 |   90.00 |   92.50 | 45-52             
-------------------|---------|----------|---------|---------|-------------------
      `;
      const result = parseCoverage(vitestTable);
      expect(result.detected).toBe(true);
      expect(result.percent).toBeCloseTo(97.76, 2);
      expect(result.threshold).toBe(95.0);
      expect(result.passed).toBe(true);
      expect(result.uncovered_files).toHaveLength(1);
      expect(result.uncovered_files[0]?.file).toBe('src/tools/bar.ts');
      expect(result.uncovered_files[0]?.missing_lines).toBe('45-52');
    });

    it('marca passed=false si la cobertura de Vitest está por debajo del umbral (< 95%)', () => {
      const lowCover = `
All files          |   89.50 |    80.00 |   85.00 |   89.50 |
      `;
      const result = parseCoverage(lowCover);
      expect(result.detected).toBe(true);
      expect(result.percent).toBe(89.5);
      expect(result.passed).toBe(false);
    });

    it('parsea tabla de resumen de pytest-cov', () => {
      const pytestOutput = `
---------- coverage: platform linux, python 3.12 -----------
Name                      Stmts   Miss  Cover   Missing
-------------------------------------------------------
src/api/auth.py              50      3    94.0%   45-48
src/core/config.py           20      0   100.0%
-------------------------------------------------------
TOTAL                        70      3    95.7%
      `;
      const result = parseCoverage(pytestOutput);
      expect(result.detected).toBe(true);
      expect(result.percent).toBeCloseTo(95.7, 2);
      expect(result.passed).toBe(true);
      expect(result.uncovered_files).toHaveLength(1);
      expect(result.uncovered_files[0]?.file).toBe('src/api/auth.py');
    });

    it('parsea formato genérico de kcov', () => {
      const kcovOutput = 'Resumen final: Total coverage: 96.4%';
      const result = parseCoverage(kcovOutput);
      expect(result.detected).toBe(true);
      expect(result.percent).toBeCloseTo(96.4, 2);
      expect(result.passed).toBe(true);
    });

    it('parsea Cobertura kcov emitida por bash-scripts qa-unit (100.00% y variaciones decimales)', () => {
      const bashKcovFull = parseCoverage('Cobertura kcov: 100.00% (umbral >= 95.0%)');
      expect(bashKcovFull.detected).toBe(true);
      expect(bashKcovFull.percent).toBe(100);
      expect(bashKcovFull.passed).toBe(true);

      const bashKcovPassing = parseCoverage('Cobertura kcov: 96.75% (umbral >= 95.0%)');
      expect(bashKcovPassing.detected).toBe(true);
      expect(bashKcovPassing.percent).toBe(96.75);
      expect(bashKcovPassing.passed).toBe(true);

      const bashKcovLow = parseCoverage('Cobertura kcov: 92.35% (umbral >= 95.0%)');
      expect(bashKcovLow.detected).toBe(true);
      expect(bashKcovLow.percent).toBeCloseTo(92.35, 2);
      expect(bashKcovLow.passed).toBe(false);
    });

    it('parsea cobertura de Pest / PHPUnit con PCOV (Lines: X%)', () => {
      const phpOutput = 'Code Coverage Report:\n  Lines: 97.20% (140/144)\n  Classes: 100.00%';
      const result = parseCoverage(phpOutput);
      expect(result.detected).toBe(true);
      expect(result.percent).toBeCloseTo(97.2, 2);
      expect(result.passed).toBe(true);

      const phpLow = 'Lines: 91.50%';
      const resultLow = parseCoverage(phpLow);
      expect(resultLow.detected).toBe(true);
      expect(resultLow.percent).toBe(91.5);
      expect(resultLow.passed).toBe(false);
    });

    it('retorna detected=false y passed=false si no hay datos de cobertura (Zero Hardcoded Pass)', () => {
      const result = parseCoverage('Salida cualquiera sin tablas');
      expect(result.detected).toBe(false);
      expect(result.percent).toBe(0);
      expect(result.passed).toBe(false);
    });
  });

  describe('parseFailedTests', () => {
    it('parsea fallos en formato Pytest', () => {
      const log = `
FAILED tests/test_auth.py::test_login_invalid - AssertionError: 401 != 200
FAILED tests/test_token.py::test_expired
  Token has expired unexpectedly
      `;
      const failures = parseFailedTests(log);
      expect(failures).toHaveLength(2);
      expect(failures[0]?.test_name).toBe('tests/test_auth.py::test_login_invalid');
      expect(failures[0]?.error_summary).toContain('AssertionError: 401 != 200');
      expect(failures[1]?.test_name).toBe('tests/test_token.py::test_expired');
      expect(failures[1]?.error_summary).toContain('Token has expired unexpectedly');
    });

    it('parsea fallos en formato Vitest', () => {
      const log = `
FAIL tests/user.unit.ts > UserService > should create user
  AssertionError: expected false to be true
      `;
      const failures = parseFailedTests(log);
      expect(failures).toHaveLength(1);
      expect(failures[0]?.test_name).toContain('tests/user.unit.ts');
      expect(failures[0]?.error_summary).toContain('AssertionError');
    });

    it('parsea fallos en formato BATS-core', () => {
      const log = `
not ok 2 - docker daemon is running
# (in test file test.bats, line 24)
#   \`docker info' failed with exit code 1
      `;
      const failures = parseFailedTests(log);
      expect(failures).toHaveLength(1);
      expect(failures[0]?.test_name).toBe('docker daemon is running');
      expect(failures[0]?.error_summary).toContain('in test file test.bats');
    });

    it('retorna array vacío cuando todas las pruebas pasan', () => {
      expect(parseFailedTests('All 45 tests passed successfully')).toEqual([]);
    });
  });

  describe('parseLinterAndComplexity', () => {
    it('parsea violaciones de Radon, Mypy, Ruff, ESLint y ShellCheck', () => {
      const log = `
src/services/heavy.py:42: C 12 Function process_data - too complex
src/api/users.py:15: error: Argument 1 has incompatible type "int"; expected "str"  [arg-type]
src/core/utils.py:10:1: F401 'sys' imported but unused
/app/src/index.ts:5:10: error: 'unusedVar' is defined but never used [no-unused-vars]
In scripts/deploy.sh line 14:
  tar -czf $ARCHIVE $DIR
           ^------^ SC2086 (info): Double quote to prevent globbing.
      `;
      const issues = parseLinterAndComplexity(log);
      expect(issues).toHaveLength(5);

      expect(issues[0]?.rule).toBe('radon-C');
      expect(issues[0]?.file).toBe('src/services/heavy.py');
      expect(issues[0]?.line).toBe(42);

      expect(issues[1]?.rule).toBe('mypy-arg-type');
      expect(issues[1]?.file).toBe('src/api/users.py');

      expect(issues[2]?.rule).toBe('ruff-F401');
      expect(issues[2]?.file).toBe('src/core/utils.py');

      expect(issues[3]?.rule).toBe('eslint-no-unused-vars');
      expect(issues[3]?.file).toBe('/app/src/index.ts');

      expect(issues[4]?.rule).toBe('shellcheck-SC2086');
      expect(issues[4]?.file).toBe('scripts/deploy.sh');
    });

    it('parsea violaciones de Psalm y PHPStan para proyectos PHP', () => {
      const log = `
ERROR: MissingReturnType - src/Models/User.php:28:12 - Method User::getName does not have a return type
src/Services/PaymentService.php:54:Call to an undefined method PaymentService::process()
      `;
      const issues = parseLinterAndComplexity(log);
      expect(issues).toHaveLength(2);

      expect(issues[0]?.rule).toBe('psalm-MissingReturnType');
      expect(issues[0]?.file).toBe('src/Models/User.php');
      expect(issues[0]?.line).toBe(28);

      expect(issues[1]?.rule).toBe('phpstan-error');
      expect(issues[1]?.file).toBe('src/Services/PaymentService.php');
      expect(issues[1]?.line).toBe(54);
    });
  });

  describe('parseSecurityAlerts', () => {
    it.each([
      {
        label: 'parsea resumen consolidado de Trivy',
        log: 'Target: pnpm-lock.yaml Total: 2 (CRITICAL: 1, HIGH: 1, MEDIUM: 0, LOW: 0)',
        critical: 1,
        high: 1,
      },
      {
        label: 'parsea formato tabla con CRITICAL | N y HIGH | M',
        log: 'Vulnerabilities: | CRITICAL | 2 | HIGH | 5 |',
        critical: 2,
        high: 5,
      },
      {
        label: 'parsea menciones textuales de severidad en hallazgos',
        log: 'Found item with CRITICAL severity in component and another with HIGH risk',
        critical: 1,
        high: 1,
      },
      {
        label: 'detecta reporte limpio sin vulnerabilidades',
        log: 'Report Summary: no security findings detected',
        critical: 0,
        high: 0,
      },
    ])('$label', ({ log, critical, high }) => {
      const alerts = parseSecurityAlerts(log);
      expect(alerts.critical).toBe(critical);
      expect(alerts.high).toBe(high);
    });
  });

  describe('parseMutation', () => {
    it('parsea resumen de Stryker o Mutmut con score y sobrevivientes', () => {
      const log = 'Mutation score: 88.50%\nMutants survived: 3';
      const mutation = parseMutation(log);
      expect(mutation).not.toBeNull();
      expect(mutation?.mutation_score).toBe(88.5);
      expect(mutation?.mutants_survived).toBe(3);
    });

    it('parsea cuando solo se reporta el score o solo sobrevivientes', () => {
      const logScore = 'Mutation score: 92.0%';
      const mut1 = parseMutation(logScore);
      expect(mut1?.mutation_score).toBe(92.0);
      expect(mut1?.mutants_survived).toBe(0);

      const logSurv = 'Survived: 4';
      const mut2 = parseMutation(logSurv);
      expect(mut2?.mutation_score).toBe(0);
      expect(mut2?.mutants_survived).toBe(4);
    });

    it('parsea reporte de mutación de Infection para PHP', () => {
      const logInfection = 'Mutation Score Indicator (MSI): 86.4%\n5 escaped\n2 mutants were not covered';
      const mut = parseMutation(logInfection);
      expect(mut).not.toBeNull();
      expect(mut?.mutation_score).toBeCloseTo(86.4, 2);
      expect(mut?.mutants_survived).toBe(5);
    });

    it('devuelve null si no hay datos de mutación', () => {
      expect(parseMutation('Log ordinario de tests')).toBeNull();
    });
  });

  describe('parseQaOutput', () => {
    it('genera resultado PASSED para ejecución nominal', () => {
      const stdout = 'All files | 96.50 | 92.00 | 95.00 | 96.50 |\nTests: 20 passed';
      const result = parseQaOutput(stdout, '', 'unit', { durationMs: 1200, exitCode: 0 });

      expect(result.status).toBe('PASSED');
      expect(result.stage).toBe('unit');
      expect(result.exit_code).toBe(0);
      expect(result.duration_ms).toBe(1200);
      expect(result.coverage.passed).toBe(true);
      expect(result.failed_tests).toHaveLength(0);
    });

    it('falla en stage lint si hay issues de linter aunque el exitCode sea 0', () => {
      const stdout = 'src/foo.py:10:1: F401 unused import';
      const result = parseQaOutput(stdout, '', 'lint', { durationMs: 500, exitCode: 0 });
      expect(result.status).toBe('FAILED');
    });

    it('falla en stage all si la cobertura no supera el umbral', () => {
      const stdout = 'All files | 90.00 | 80.00 | 85.00 | 90.00 |';
      const result = parseQaOutput(stdout, '', 'all', { durationMs: 1500, exitCode: 0 });
      expect(result.status).toBe('FAILED');
    });

    it('genera resultado FAILED si la cobertura está por debajo del 95% en stage unit', () => {
      const stdout = 'All files | 91.00 | 85.00 | 90.00 | 91.00 |\nTests: 20 passed';
      const result = parseQaOutput(stdout, '', 'unit', { durationMs: 1500, exitCode: 0 });

      expect(result.status).toBe('FAILED');
      expect(result.coverage.passed).toBe(false);
    });

    it('genera resultado FAILED si el código de salida es distinto de 0 o hay tests fallidos', () => {
      const stdout = 'FAILED tests/test_calc.py::test_sum - AssertionError';
      const result = parseQaOutput(stdout, 'Error ejecutando pytest', 'unit', { durationMs: 800, exitCode: 1 });

      expect(result.status).toBe('FAILED');
      expect(result.exit_code).toBe(1);
      expect(result.failed_tests).toHaveLength(1);
    });

    it('F1.8: devuelve SKIPPED cuando se detectan 0 pruebas en unit, integration, bdd, e2e, contracts, ci, mutation, migration y all', () => {
      const unitZero = parseQaOutput('collected 0 items\n=== no tests ran in 0.01s ===', '', 'unit', { exitCode: 0 });
      expect(unitZero.status).toBe('SKIPPED');
      expect(unitZero.tests_detected).toBe(0);

      const unitCovOnly = parseQaOutput('All files | 98.00 | 95.00 | 100.0 | 98.00 |', '', 'unit', { exitCode: 0 });
      expect(unitCovOnly.status).toBe('SKIPPED');
      expect(unitCovOnly.tests_detected).toBe(0);

      const unitNoCov = parseQaOutput('Tests passed with no coverage table', '', 'unit', { exitCode: 0 });
      expect(unitNoCov.status).toBe('FAILED');

      for (const stage of ['integration', 'bdd', 'e2e', 'contracts', 'ci', 'mutation', 'migration', 'all']) {
        const res = parseQaOutput('No test files found', '', stage, { exitCode: 0 });
        expect(res.status).toBe('SKIPPED');
        expect(res.tests_detected).toBe(0);
      }

      const emptyStageRes = parseQaOutput('echo ok', '', 'integration', { exitCode: 0 });
      expect(emptyStageRes.status).toBe('SKIPPED');

      const passedIntegration = parseQaOutput('12 passed in 1.2s', '', 'integration', { exitCode: 0 });
      expect(passedIntegration.status).toBe('PASSED');
      expect(passedIntegration.tests_detected).toBe(12);

      const passedAll = parseQaOutput('All files | 97.00 | 94.00 | 96.00 | 97.00 |\nTests  15 passed (15)', '', 'all', { exitCode: 0 });
      expect(passedAll.status).toBe('PASSED');
      expect(passedAll.tests_detected).toBe(15);

      const lintAll = parseQaOutput('src/foo.py:1:1: F401 unused import', '', 'all', { exitCode: 0 });
      expect(lintAll.status).toBe('FAILED');

      const lintPass = parseQaOutput('eslint clean', '', 'lint', { exitCode: 0 });
      expect(lintPass.status).toBe('PASSED');

      const securityPass = parseQaOutput('no security findings', '', 'security', { exitCode: 0 });
      expect(securityPass.status).toBe('PASSED');
    });
  });

  describe('parseTestsDetected', () => {
    it('soporta pytest, vitest, node --test, BATS, Pest/PHPUnit y Karate', () => {
      expect(parseTestsDetected('collected 14 items\n14 passed in 0.4s')).toEqual({ detected: true, count: 14 });
      expect(parseTestsDetected('collected 0 items')).toEqual({ detected: true, count: 0 });
      expect(parseTestsDetected('collected 5 items\n5 deselected\nno tests ran')).toEqual({ detected: true, count: 0 });
      expect(parseTestsDetected('collected 3 items')).toEqual({ detected: true, count: 3 });

      expect(parseTestsDetected('Test Files  3 passed (3)\nTests  25 passed (25)')).toEqual({ detected: true, count: 25 });
      expect(parseTestsDetected('Tests  2 failed | 18 passed (20)')).toEqual({ detected: true, count: 20 });
      expect(parseTestsDetected('Tests  3 failed (3)')).toEqual({ detected: true, count: 3 });
      expect(parseTestsDetected('3 failed in 0.4s')).toEqual({ detected: true, count: 3 });
      expect(parseTestsDetected('Tests  0 passed (0)')).toEqual({ detected: true, count: 0 });
      expect(parseTestsDetected('No test files found')).toEqual({ detected: true, count: 0 });

      expect(parseTestsDetected('ℹ tests 12\nℹ pass 12')).toEqual({ detected: true, count: 12 });
      expect(parseTestsDetected('# tests 9\n# pass 9')).toEqual({ detected: true, count: 9 });
      expect(parseTestsDetected('ℹ tests 0')).toEqual({ detected: true, count: 0 });

      expect(parseTestsDetected('1..8\nok 1 - test a')).toEqual({ detected: true, count: 8 });
      expect(parseTestsDetected('1..0')).toEqual({ detected: true, count: 0 });
      expect(parseTestsDetected('ok 1 - check\nok 2 - check')).toEqual({ detected: true, count: 2 });

      expect(parseTestsDetected('Tests: 14, Assertions: 30')).toEqual({ detected: true, count: 14 });
      expect(parseTestsDetected('OK (11 tests, 22 assertions)')).toEqual({ detected: true, count: 11 });
      expect(parseTestsDetected('Tests:  0 passed')).toEqual({ detected: true, count: 0 });
      expect(parseTestsDetected('No tests executed!')).toEqual({ detected: true, count: 0 });

      expect(parseTestsDetected('scenarios: 39 | passed: 39 | failed: 0')).toEqual({ detected: true, count: 39 });
      expect(parseTestsDetected('scenarios:  0 | passed:  0 | failed:  0')).toEqual({ detected: true, count: 0 });

      expect(parseTestsDetected('Ran 2 tests in 0.000s\nOK')).toEqual({ detected: true, count: 2 });
      expect(parseTestsDetected('Ran 0 tests in 0.000s\nOK')).toEqual({ detected: true, count: 0 });

      expect(parseTestsDetected('salida generica sin resumen')).toEqual({ detected: false, count: 0 });
    });
  });

  describe('diff-cov edge branches', () => {
    it('cubre fallbacks NaN en parseCoverage, límite 20 en parseFailedTests, CVE en seguridad y casos borde de linters', () => {
      const vitestFallback = [
        'All files | 88.50 | 80.00 | 80.00 | . |',
        'src/a.ts | 10.00 | 10.00 | 10.00 | . | 1-2',
      ].join('\n');
      const covFallback = parseCoverage(vitestFallback);
      expect(covFallback.detected).toBe(true);
      expect(covFallback.percent).toBe(88.5);
      expect(covFallback.uncovered_files[0]?.coverage_percent).toBe(0);

      const vitestDoubleNan = parseCoverage('All files | . | 80.00 | 80.00 | . |');
      expect(vitestDoubleNan.detected).toBe(true);
      expect(vitestDoubleNan.percent).toBe(0);

      const manyFails = Array.from({ length: 22 }, (_, idx) => `FAILED tests/t_${idx}.py::test_fail`).join('\n');
      expect(parseFailedTests(manyFails)).toHaveLength(20);

      const linterLog = [
        '10:5  error  Unexpected console statement  no-console',
        '12:3  warning  Single spaced message without double space separator',
        '14:1  error  Message with invalid rule  not a valid rule!',
        'ERROR: IncompletePsalmLine - onlytwo',
        'ERROR: Bad Rule! - src/A.php:10:2 - message',
      ].join('\n');
      const linterIssues = parseLinterAndComplexity(linterLog);
      expect(linterIssues).toHaveLength(1);
      expect(linterIssues[0]).toMatchObject({
        file: 'eslint',
        line: 10,
        rule: 'eslint-no-console',
      });

      const secAlerts = parseSecurityAlerts(
        'CVE-2024-1234 found CRITICAL in openssl\nCVE-2025-5678 found HIGH in zlib'
      );
      expect(secAlerts).toEqual({ critical: 1, high: 1 });

      // Multi-target Trivy total deduplication, --cov-branch pytest int+float+invalid, hyphenated FAILED path, Ruff PLR0913/full block, ShellCheck multi-finding/GCC, non-ESLint timestamp
      const multiTargetTrivy = [
        'Total: 2 (HIGH: 1, CRITICAL: 1)',
        'Total: 3 (HIGH: 2, CRITICAL: 1)',
      ].join('\n');
      expect(parseSecurityAlerts(multiTargetTrivy)).toEqual({ critical: 2, high: 3 });

      const branchCov = parseCoverage(
        [
          'Name              Stmts   Miss Branch BrPart  Cover   Missing',
          'src/a.py             20      0      6      1  92.5%   12->14',
          'src/bad.py           10    bad     2      0    80%',
          'src/ok.py            10      0      2      0   100%',
          'TOTAL   bad   10   99%',
          'TOTAL               100     10      8      1    90%',
        ].join('\n')
      );
      expect(branchCov.detected).toBe(true);
      expect(branchCov.percent).toBe(90);
      expect(branchCov.uncovered_files).toHaveLength(1);
      expect(branchCov.uncovered_files[0]?.coverage_percent).toBe(92.5);

      expect(parseFailedTests('FAILED tests/my-dir/test_one.py::test_a - AssertionError')).toEqual([
        {
          test_name: 'tests/my-dir/test_one.py::test_a',
          error_summary: 'AssertionError',
        },
      ]);

      const multiLinterIssues = parseLinterAndComplexity(
        [
          'src/mod.py:12:5: PLR0913 Too many arguments',
          'RUF001 String contains ambiguous unicode',
          '--> src/u.py:8:4',
          'RUF002 Bad location missing colon',
          '--> invalidloc',
          'RUF003 Non-numeric line',
          '--> src/u.py:bad:4',
          'RUF004 Non-numeric column',
          '--> src/u.py:8:bad',
          'In script.sh line bad:',
          'In script.sh line 10:',
          '^-- SC2086: Double quote to prevent globbing',
          '^-- SC2006: Use $(...) instead of legacy backticks',
          '',
          'deploy.sh:20:3: warning: Use quotes [SC2086]',
          '12:30:45  warning  Server warmup completed  boot',
        ].join('\n')
      );
      expect(multiLinterIssues.some((i) => i.rule === 'ruff-PLR0913')).toBe(true);
      expect(multiLinterIssues.some((i) => i.rule === 'ruff-RUF001' && i.file === 'src/u.py')).toBe(true);
      expect(multiLinterIssues.filter((i) => i.rule === 'shellcheck-SC2086')).toHaveLength(2);
      expect(multiLinterIssues.some((i) => i.rule === 'shellcheck-SC2006')).toBe(true);
      expect(multiLinterIssues.some((i) => Boolean(i.rule?.includes('boot')))).toBe(false);
    });

    it('soporta stdout reales de stage=unit en 6 stacks (B-002) y evidencia de migración Wave 3 (B-006)', () => {
      // .NET xUnit + Coverage: %.2f%% y resumen .NET 10
      const dotnetRes = parseQaOutput(
        'Passed!  - Failed:     0, Passed:    12, Skipped:     0, Total:    12\n✔ Coverage: 96.50% (>= 95%)',
        '',
        'unit',
        { exitCode: 0 }
      );
      expect(dotnetRes.status).toBe('PASSED');
      expect(dotnetRes.tests_detected).toBe(12);
      expect(dotnetRes.coverage.percent).toBe(96.5);

      const dotnet10Res = parseQaOutput(
        'Test summary: total: 9, failed: 0, succeeded: 9, skipped: 0\n✔ Coverage: 97.00% (>= 95%)',
        '',
        'unit',
        { exitCode: 0 }
      );
      expect(dotnet10Res.status).toBe('PASSED');
      expect(dotnet10Res.tests_detected).toBe(9);

      // Java Maven y Gradle sin --info (y Gradle NO-SOURCE -> SKIPPED)
      const mavenRes = parseQaOutput(
        '[INFO] Tests run: 14, Failures: 0, Errors: 0, Skipped: 0\n✔ Coverage: 97.10% (>= 95%)',
        '',
        'unit',
        { exitCode: 0 }
      );
      expect(mavenRes.status).toBe('PASSED');
      expect(mavenRes.tests_detected).toBe(14);

      const gradleQuietRes = parseQaOutput(
        '> Task :compileJava\n> Task :test\n> Task :jacocoTestReport\nBUILD SUCCESSFUL in 3s\n✔ Coverage: 96.20% (>= 95%)',
        '',
        'unit',
        { exitCode: 0 }
      );
      expect(gradleQuietRes.status).toBe('PASSED');
      expect(gradleQuietRes.tests_detected).toBeGreaterThan(0);

      const gradleNoSourceRes = parseQaOutput(
        '> Task :test NO-SOURCE\nBUILD SUCCESSFUL in 1s\n✔ Coverage: 96.20% (>= 95%)',
        '',
        'unit',
        { exitCode: 0 }
      );
      expect(gradleNoSourceRes.status).toBe('SKIPPED');
      expect(gradleNoSourceRes.tests_detected).toBe(0);

      // Go multipaquete: debe tomar total: (statements) y no el primer paquete parcial
      const goMultiRes = parseQaOutput(
        [
          'ok\texample.com/pkgA\t0.011s\tcoverage: 72.0% of statements',
          'ok\texample.com/pkgB\t0.019s\tcoverage: 99.0% of statements',
          'total:\t(statements)\t96.4%',
        ].join('\n'),
        '',
        'unit',
        { exitCode: 0 }
      );
      expect(goMultiRes.status).toBe('PASSED');
      expect(goMultiRes.coverage.percent).toBeCloseTo(96.4, 2);

      // Rust llvm-cov + Coverage: %.2f%%
      const rustRes = parseQaOutput(
        'test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured\n✔ Coverage: 97.50% (>= 95%)',
        '',
        'unit',
        { exitCode: 0 }
      );
      expect(rustRes.status).toBe('PASSED');
      expect(rustRes.tests_detected).toBe(15);

      // Flutter lcov --summary
      const flutterRes = parseQaOutput(
        '00:02 +10: All tests passed!\n  lines......: 97.4% (38 of 39 lines)',
        '',
        'unit',
        { exitCode: 0 }
      );
      expect(flutterRes.status).toBe('PASSED');
      expect(flutterRes.coverage.percent).toBeCloseTo(97.4, 2);

      // mobile-appium: node --test --experimental-test-coverage (3 columnas en minúsculas)
      const nodeTestRes = parseQaOutput(
        [
          'ℹ tests 8',
          'ℹ suites 2',
          'ℹ pass 8',
          'ℹ fail 0',
          'ℹ all files                      |   96.88 |    95.45 |  100.00 |',
        ].join('\n'),
        '',
        'unit',
        { exitCode: 0 }
      );
      expect(nodeTestRes.status).toBe('PASSED');
      expect(nodeTestRes.tests_detected).toBe(8);
      expect(nodeTestRes.coverage.percent).toBeCloseTo(96.88, 2);

      // B-006: MIGRATION_EVIDENCE_RE Wave 3
      for (const migrationLog of [
        'dotnet ef database update --no-build',
        'Successfully applied 2 migrations via Flyway',
        'Liquibase: Update has been successful.',
        'goose: successfully migrated database to version 20260101',
        'sqlx migrate run completed',
        'Running diesel migration run',
        'sqlc compile ok',
      ]) {
        const migRes = parseQaOutput(migrationLog, '', 'migration', { exitCode: 0 });
        expect(migRes.status, `Evidencia migración falló para: ${migrationLog}`).toBe('PASSED');
      }

      // Edge cases: cargo-mutants 0/0, clippy/rustc headers con código y líneas vacías
      const zeroMut = parseMutation('0 caught, 0 missed');
      expect(zeroMut?.mutation_score).toBe(0);
      const clippyRes = parseLinterAndComplexity(
        'warning:   \nwarning[E0425]: cannot find value `x`\n --> src/lib.rs:12:5\n\nerror[E0001]: bad\n --> src/main.rs:3:1\n'
      );
      expect(clippyRes.length).toBeGreaterThanOrEqual(2);
    });
  });
});
