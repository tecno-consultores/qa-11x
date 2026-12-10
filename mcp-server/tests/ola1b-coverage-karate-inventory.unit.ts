// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { harvestCoverageReports } from '../src/tools/ephemeral-runner/coverageHarvest.js';
import {
  findUntestedApiEndpoints,
  findUntestedUiViews,
} from '../src/tools/test-pyramid/inventory.js';
import {
  evaluateLayer03UnitIsolated,
  evaluateLayer04OrmParity,
} from '../src/tools/test-pyramid/staticAndUnitLayers.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeFiles(root: string, entries: Record<string, string>): void {
  for (const [rel, content] of Object.entries(entries)) {
    const full = path.join(root, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('Ola 1B.3b — Polyglot Coverage (R-016), L04 Prisma/PHP (BX-02), Karate/UI Inventory (R-017)', () => {
  it('R-016: JaCoCo decimal ratios reject 0.095/0.100, accept 0.95/1.0, and multi-stack rejects mixed <95% threshold', () => {
    const lowJacoco = makeTempDir('qa11x-r016-low-');
    writeFiles(lowJacoco, {
      'pom.xml': '<limit><minimum>0.095</minimum></limit>',
      'src/test/java/AppTest.java': 'class AppTest {}',
    });
    const resLow = evaluateLayer03UnitIsolated(
      lowJacoco,
      ['pom.xml', 'src/test/java/AppTest.java'],
      ['java'],
      []
    );
    expect(resLow.status).not.toBe('COVERED');

    const tenPctJacoco = makeTempDir('qa11x-r016-ten-');
    writeFiles(tenPctJacoco, {
      'pom.xml': '<limit><minimum>0.100</minimum></limit>',
      'src/test/java/AppTest.java': 'class AppTest {}',
    });
    const resTen = evaluateLayer03UnitIsolated(
      tenPctJacoco,
      ['pom.xml', 'src/test/java/AppTest.java'],
      ['java'],
      []
    );
    expect(resTen.status).not.toBe('COVERED');

    const fullJacoco = makeTempDir('qa11x-r016-full-');
    writeFiles(fullJacoco, {
      'pom.xml': '<limit><minimum>1.0</minimum></limit>',
      'src/test/java/AppTest.java': 'class AppTest {}',
    });
    const resFull = evaluateLayer03UnitIsolated(
      fullJacoco,
      ['pom.xml', 'src/test/java/AppTest.java'],
      ['java'],
      []
    );
    expect(resFull.status).toBe('COVERED');

    const mixedStacks = makeTempDir('qa11x-r016-mixed-');
    writeFiles(mixedStacks, {
      'pyproject.toml': '[tool.coverage.report]\nfail_under = 95\n',
      'vitest.config.ts': 'export default { test: { coverage: { thresholds: { lines: 40 } } } };',
      'tests/app.unit.py': 'def test_ok(): assert True\n',
      'tests/ui.unit.ts': 'it("ok", () => {});\n',
    });
    const resMixed = evaluateLayer03UnitIsolated(
      mixedStacks,
      ['pyproject.toml', 'vitest.config.ts', 'tests/app.unit.py', 'tests/ui.unit.ts'],
      ['fastapi', 'react-frontend'],
      []
    );
    expect(resMixed.status).not.toBe('COVERED');
  });

  it('BX-02: L04 detects 2-level Prisma migrations and PHP Laravel/Doctrine migrations with polyglot messaging', () => {
    const prismaDir = makeTempDir('qa11x-bx02-prisma-');
    writeFiles(prismaDir, {
      'prisma/schema.prisma': 'model User { id Int @id }',
      'prisma/migrations/20260101_init/migration.sql': 'CREATE TABLE users (id INT);',
      '.agents/scripts/verify_alembic_orm_parity.py': '# ok',
      'docker-compose.qa.yml': 'services:\n  postgres:\n    image: postgres:17\n',
    });
    const prismaLayer = evaluateLayer04OrmParity(
      prismaDir,
      [
        'prisma/schema.prisma',
        'prisma/migrations/20260101_init/migration.sql',
        '.agents/scripts/verify_alembic_orm_parity.py',
        'docker-compose.qa.yml',
      ],
      ['node-backend']
    );
    expect(prismaLayer.status).toBe('COVERED');

    const phpDir = makeTempDir('qa11x-bx02-php-');
    writeFiles(phpDir, {
      'app/Models/Order.php': '<?php class Order {}',
      'database/migrations/2026_01_01_create_orders.php': '<?php return new class {};',
      '.agents/scripts/verify_alembic_orm_parity.py': '# ok',
      'docker-compose.qa.yml': 'services:\n  postgres-17:\n    image: postgres:17\n',
    });
    const phpLayer = evaluateLayer04OrmParity(
      phpDir,
      [
        'app/Models/Order.php',
        'database/migrations/2026_01_01_create_orders.php',
        '.agents/scripts/verify_alembic_orm_parity.py',
        'docker-compose.qa.yml',
      ],
      ['php']
    );
    expect(phpLayer.status).toBe('COVERED');
  });

  it('R-016: coverageHarvest sorts GUID TestResults deterministically by mtimeMs and harvests monorepo cobertura-coverage.xml & go coverage.out', () => {
    const ws = makeTempDir('qa11x-r016-harvest-');
    const oldGuid = path.join(ws, 'TestResults', '1111-old', 'coverage.cobertura.xml');
    const newGuid = path.join(ws, 'TestResults', 'aaaa-new', 'coverage.cobertura.xml');
    writeFiles(ws, {
      'TestResults/1111-old/coverage.cobertura.xml': '<coverage version="old"/>',
      'TestResults/aaaa-new/coverage.cobertura.xml': '<coverage version="new"/>',
      'node-backend/coverage/cobertura-coverage.xml': '<coverage version="node"/>',
      'go/coverage.out': 'mode: set\napp/main.go:1.1,2.2 1 1\n',
    });
    const past = new Date('2025-01-01T00:00:00Z');
    const recent = new Date('2026-06-01T00:00:00Z');
    fs.utimesSync(oldGuid, past, past);
    fs.utimesSync(newGuid, recent, recent);

    const harvested = harvestCoverageReports(ws);
    const primaryDotnet = path.join(ws, '.agents', '.cache', 'coverage', 'dotnet-cobertura.xml');
    expect(fs.readFileSync(primaryDotnet, 'utf8')).toContain('version="new"');
    expect(harvested.some((p) => p.endsWith('node-backend.xml'))).toBe(true);
    expect(harvested.some((p) => p.endsWith('go-coverage.out'))).toBe(true);
  });

  it('R-017: Karate inventory enforces per-Scenario verb+path inheriting Background, ignores comments, and tightens UI view matching', () => {
    const ws = makeTempDir('qa11x-r017-inv-');
    writeFiles(ws, {
      'src/routers/orders.py': [
        'from fastapi import APIRouter',
        'log_prefix = "/wrong-prefix"',
        'router = APIRouter(prefix="/api/v1")',
        '# @router.delete("/commented-out")',
        '@router.get("/orders")',
        'def list_orders(): return []',
        '@router.post("/orders")',
        'def create_order(): return {}',
        '@router.delete("/orders/{order_id}")',
        'def delete_order(order_id: int): return {}',
      ].join('\n'),
      'test/api_test.feature': [
        'Feature: Orders API',
        '  Background:',
        '    * url "http://localhost:8000/api/v1"',
        '',
        '  Scenario: List orders',
        '    Given path "/orders"',
        '    When method GET',
        '    Then status 200',
        '',
        '  Scenario: Unrelated POST to health',
        '    Given path "/health"',
        '    When method POST',
        '    # Given path "/orders"',
        '    # When method DELETE',
        '    Then status 200',
      ].join('\n'),
      'frontend/src/views/Home.vue': '<template>Home</template>',
      'admin/src/views/Users.vue': '<template>Users</template>',
      'billing/tests/Users.unit.ts': 'it("billing users", () => {});',
      'frontend/test/ui_business.feature': 'Feature: UI\n  # Home\n  Scenario: Webhook page\n    Given url "/webhook"\n',
      'frontend/e2e/app.e2e.ts': '// Home\ntest("superuser", () => {});\n',
    });

    const files = [
      'src/routers/orders.py',
      'test/api_test.feature',
      'frontend/src/views/Home.vue',
      'admin/src/views/Users.vue',
      'billing/tests/Users.unit.ts',
      'frontend/test/ui_business.feature',
      'frontend/e2e/app.e2e.ts',
    ];

    const untestedApi = findUntestedApiEndpoints(ws, files);
    const sigs = untestedApi.map((e) => `${e.method} ${e.path}`);
    // GET /api/v1/orders IS covered via Background + Scenario 1
    expect(sigs).not.toContain('GET /api/v1/orders');
    // Commented-out route must NOT appear
    expect(sigs).not.toContain('DELETE /api/v1/commented-out');
    // POST /api/v1/orders must NOT be covered by Scenario 1 (/orders GET) + Scenario 2 (/health POST)
    expect(sigs).toContain('POST /api/v1/orders');
    // DELETE /api/v1/orders/{order_id} must NOT be covered by # comments
    expect(sigs).toContain('DELETE /api/v1/orders/{order_id}');

    const untestedViews = findUntestedUiViews(ws, files);
    const homeView = untestedViews.find((v) => v.view_file.endsWith('Home.vue'));
    expect(homeView?.present_in_bdd_feature).toBe(false);
    expect(homeView?.present_in_e2e_spec).toBe(false);
    const adminUsers = untestedViews.find((v) => v.view_file.endsWith('admin/src/views/Users.vue'));
    expect(adminUsers?.present_in_unit_test).toBe(false);
  });
});
