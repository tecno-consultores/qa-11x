// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { evaluatePolyglotOrmParity } from '../src/tools/certifyFrameworkParity.js';
import {
  checkActiveSpecConformance,
  validateSingleFeatureSpec,
} from '../src/tools/certifySpecConformance.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeTree(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(root, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
}

function gitRun(cwd: string, args: string[]): void {
  const gitBin = ['/usr/bin/git', '/usr/local/bin/git', '/bin/git'].find((p) => fs.existsSync(p)) ?? '/usr/bin/git';
  execFileSync(gitBin, args, {
    cwd,
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 'QA',
      GIT_AUTHOR_EMAIL: 'qa@test.local',
      GIT_COMMITTER_NAME: 'QA',
      GIT_COMMITTER_EMAIL: 'qa@test.local',
    },
    stdio: 'ignore',
  });
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('Ola 1B R-019 + BX-02: Real Polyglot ORM Table Parity (TS)', () => {
  it('rejects empty EF Core migrations, honors chronological DropTable/RenameTable, unions DbSet+[Table], and covers Go/Prisma/PHP', () => {
    const emptyMigDir = makeTempDir('qa11x-r019-ef-empty-');
    writeTree(emptyMigDir, {
      'Data/AppDbContext.cs': [
        '[Table("custom_users")] public class User {}',
        'public class AppDbContext {',
        '  public DbSet<User> Users { get; set; }',
        '  public DbSet<Order> Orders { get; set; }',
        '}',
      ].join('\n'),
      'Migrations/001_Init.cs': 'public partial class Init {}\n',
    });
    const emptyRes = evaluatePolyglotOrmParity(emptyMigDir);
    expect(emptyRes.detected).toBe(true);
    expect(emptyRes.blockers.some((b) => b.toLowerCase().includes('orders'))).toBe(true);
    expect(emptyRes.blockers.some((b) => b.toLowerCase().includes('custom_users'))).toBe(true);

    // Chronological DropTable across files must mark table as missing again
    const dropDir = makeTempDir('qa11x-r019-ef-drop-');
    writeTree(dropDir, {
      'Data/AppDbContext.cs': 'public class AppDbContext { public DbSet<Order> Orders { get; set; } }\n',
      'Migrations/001_Init.cs': 'migrationBuilder.CreateTable(name: "Orders", columns: t => new {});\n',
      'Migrations/002_Drop.cs': 'migrationBuilder.DropTable(name: "Orders");\n',
    });
    const dropRes = evaluatePolyglotOrmParity(dropDir);
    expect(dropRes.detected).toBe(true);
    expect(dropRes.blockers.some((b) => b.toLowerCase().includes('orders'))).toBe(true);

    // Multi-stack: Go subdir + Prisma 2-level + PHP Laravel all accumulated without short-circuit
    const multiDir = makeTempDir('qa11x-r019-multi-');
    writeTree(multiDir, {
      'api-go/go.mod': 'module demo\n\ngo 1.24\n',
      'api-go/queries/orders.sql': 'SELECT * FROM go_orders;\n',
      'api-go/migrations/001_init.up.sql': 'CREATE TABLE go_other (id INT);\n',
      'web-node/prisma/schema.prisma': 'model Invoice {\n  id Int @id\n  @@map("prisma_invoices")\n}\n',
      'web-node/prisma/migrations/20260101_init/migration.sql': 'CREATE TABLE prisma_invoices (id INT);\n',
      'php-svc/app/Models/Ticket.php': "<?php\nclass Ticket extends Model { protected $table = 'php_tickets'; }\n",
      'php-svc/database/migrations/2026_01_01_init.php': "<?php\nSchema::create('php_other', function ($t) {});\n",
    });
    const multiRes = evaluatePolyglotOrmParity(multiDir);
    expect(multiRes.detected).toBe(true);
    expect(multiRes.blockers.some((b) => b.toLowerCase().includes('go_orders'))).toBe(true);
    expect(multiRes.blockers.some((b) => b.toLowerCase().includes('php_tickets'))).toBe(true);
    expect(multiRes.blockers.some((b) => b.toLowerCase().includes('prisma_invoices'))).toBe(false);
  });

  it('covers EF Core Fluent ToTable/RenameTable, JPA snake_case + Liquibase XML/YAML + SQL ALTER/DROP, Rust Diesel, PHP Doctrine/rename, and missing dirs', () => {
    const dir = makeTempDir('qa11x-r019-poly-all-');
    writeTree(dir, {
      // EF Core: Entity<Account>().ToTable + RenameTable + skipped bin/ and non-entity .cs
      'dotnet-svc/bin/Ignored.cs': 'public DbSet<Ghost> Ghosts { get; set; }\n',
      'dotnet-svc/Models/Plain.cs': 'public class Helper {}\n',
      'dotnet-svc/Data/Ctx.cs': [
        'public class Ctx {',
        '  public DbSet<Account> Accounts { get; set; }',
        '  protected void OnModelCreating(ModelBuilder b) {',
        '    b.Entity<Account>().ToTable("ef_accounts");',
        '  }',
        '}',
      ].join('\n'),
      'dotnet-svc/Migrations/001_Init.cs': 'migrationBuilder.CreateTable(name: "legacy_accounts", columns: t => new {});\n',
      'dotnet-svc/Migrations/002_Ren.cs': 'migrationBuilder.RenameTable(name: "legacy_accounts", newName: "ef_accounts");\n',
      // JPA: @Entity without @Table (toSnakeLower) + @Entity with @Table + Liquibase XML/YAML + Flyway SQL DDL
      'java-svc/src/OrderItem.java': '@Entity\npublic class OrderItem {}\n',
      'java-svc/src/LedgerEntry.java': '@Entity\n@Table(name = "ledger_entries")\npublic class LedgerEntry {}\n',
      'java-svc/src/AuditEvent.kt': '@Entity\n@Table(name = "audit_events")\nclass AuditEvent\n',
      'java-svc/src/Plain.java': 'public class Plain {}\n',
      'java-svc/resources/db/changelog/01-changelog.xml': '<createTable tableName="order_item"/>\n',
      'java-svc/resources/db/changelog/02-changelog.yaml': 'tableName: audit_events\n',
      'java-svc/resources/db/migration/V1__init.sql': [
        'CREATE TABLE IF NOT EXISTS public.temp_ledger (id INT);',
        'ALTER TABLE temp_ledger RENAME TO ledger_entries;',
        'ALTER TABLE ledger_entries ADD COLUMN note TEXT;',
        'CREATE TABLE IF NOT EXISTS stale_tbl (id INT);',
        'DROP TABLE IF EXISTS stale_tbl;',
      ].join('\n'),
      // Rust Diesel: diesel::table! + migrations up.sql / down.sql (down ignored)
      'rust-svc/src/schema.rs': 'diesel::table! { rust_ledgers (id) { id -> Int4 } }\n',
      'rust-svc/migrations/001/up.sql': 'CREATE TABLE rust_ledgers (id INT);\n',
      'rust-svc/migrations/001/down.sql': 'DROP TABLE rust_ledgers;\n',
      // PHP Doctrine + Schema::dropIfExists + Schema::rename
      'php-svc/src/Item.php': "<?php\n#[ORM\\Table(name: 'doc_items')]\nclass Item {}\n",
      'php-svc/database/migrations/001_init.php': "<?php\nSchema::create('old_items', fn() => null);\nSchema::create('tmp_drop', fn() => null);\n",
      'php-svc/database/migrations/002_ren.php': "<?php\nSchema::rename('old_items', 'doc_items');\nSchema::dropIfExists('tmp_drop');\n",
    });

    const okRes = evaluatePolyglotOrmParity(dir);
    expect(okRes.detected).toBe(true);
    expect(okRes.blockers).toEqual([]);

    // Non-existent path and empty dir with only non-ORM files -> detected=false, blockers=[]
    expect(evaluatePolyglotOrmParity(path.join(dir, 'does-not-exist'))).toEqual({
      detected: false,
      blockers: [],
    });
    const emptyProj = makeTempDir('qa11x-r019-empty-');
    writeTree(emptyProj, {
      'tests/ignored.cs': 'public DbSet<Ignored> Ignored { get; set; }\n',
      'go-sub/go.mod': 'module empty\n',
      'prisma/schema.prisma': 'datasource db { provider = "postgresql" }\n',
      'src/App.cs': 'public class App {}\n',
      'src/App.php': '<?php echo "ok";\n',
      'src/Marker.java': '@Entity\npublic interface Marker {}\n',
      'db/changelog-v1.sql': '',
      'db/changelog-v2.yml': 'tableName: yaml_tbl\n',
      'db/migration-bad.sql': 'CREATE TABLE ; DROP TABLE ; ALTER TABLE x RENAME TO ;\n',
    });
    const unreadableCs = path.join(emptyProj, 'src', 'Locked.cs');
    fs.writeFileSync(unreadableCs, 'public DbSet<X> Xs { get; set; }\n', 'utf8');
    const isNonRoot = typeof process.getuid === 'function' && process.getuid() !== 0;
    if (isNonRoot) fs.chmodSync(unreadableCs, 0o000);
    try {
      const edgeRes = evaluatePolyglotOrmParity(emptyProj);
      expect(edgeRes.detected).toBe(false);
      expect(edgeRes.blockers).toEqual([]);
    } finally {
      if (isNonRoot) fs.chmodSync(unreadableCs, 0o600);
    }

    const prismaSimple = makeTempDir('qa11x-r019-prisma-simple-');
    writeTree(prismaSimple, {
      'prisma/schema.prisma': 'model SimpleUser {\n  id Int @id\n}\n',
      'prisma/migrations/01/migration.sql': [
        '/* comment DROP TABLE simpleuser; */',
        'DROP TABLE IF EXISTS simpleuser;',
        'CREATE TABLE simpleuser (id INT);',
        '-- +goose Down',
        'DROP TABLE simpleuser;',
      ].join('\n'),
      'Data/Ctx.cs': 'b.Entity<Acct>().ToTable("ef_accts");\npublic DbSet<Acct> Accts { get; set; }\n',
      'Migrations/01.cs': [
        'public class M1 {',
        '  public override void Up(MigrationBuilder mb) {',
        '    var note = "escaped \\" { brace }";',
        '    mb.CreateTable(name: "old_accts", columns: t => new {});',
        '  }',
        '  public override void Down(MigrationBuilder mb) {',
        '    mb.DropTable(name: "old_accts");',
        '    mb.DropTable(name: "ef_accts");',
        '  }',
        '}',
      ].join('\n'),
      'Migrations/02.cs': [
        'public class M2 {',
        '  public void Up(MigrationBuilder mb) {',
        '    mb.RenameTable(name: "old_accts", newName: "ef_accts");',
        '  }',
        '  public void Down(MigrationBuilder mb) {',
        '    mb.DropTable(name: "ef_accts");',
        '  }',
        '}',
      ].join('\n'),
      'Migrations/03_unclosed.cs': 'public void Up(MigrationBuilder mb) { var s = "unclosed',
      'Migrations/04_abstract.cs': 'public abstract void Up(MigrationBuilder mb);',
      'app/Models/Widget.php': "<?php\nclass Widget extends Model { protected $table = 'widgets'; }\n",
      'database/migrations/001_widgets.php': [
        '<?php',
        'class CreateWidgets {',
        '  public function up(): void {',
        "    Schema::create('widgets', function ($t) {});",
        '  }',
        '  public function down(): void {',
        "    Schema::dropIfExists('widgets');",
        '  }',
        '}',
      ].join('\n'),
    });
    expect(evaluatePolyglotOrmParity(prismaSimple)).toEqual({ detected: true, blockers: [] });

    // SDD diff edges: explicit baseRef + GITHUB_BASE_REF + subdir with no parent checkpoint + file outside subdir
    const sddRepo = makeTempDir('qa11x-r020-edges-');
    gitRun(sddRepo, ['init', '-b', 'main']);
    writeTree(sddRepo, {
      'README.md': '# Base\n',
      'frontend/src/ok.ts': 'export const ok = 1;\n',
    });
    gitRun(sddRepo, ['add', '.']);
    gitRun(sddRepo, ['commit', '--no-verify', '-m', 'init']);
    writeTree(sddRepo, {
      '.qa-11x.json': JSON.stringify({ schemaVersion: 3, tier: 'standard', requireFeatureSpecs: true }),
      'backend/src/orders.ts': 'export const o = 1;\n',
    });
    gitRun(sddRepo, ['add', '.']);
    gitRun(sddRepo, ['commit', '--no-verify', '-m', 'backend change']);

    const prevGhBase = process.env.GITHUB_BASE_REF;
    process.env.GITHUB_BASE_REF = 'nonexistent-branch';
    try {
      const subClean = checkActiveSpecConformance(
        path.join(sddRepo, 'frontend'),
        undefined,
        { baseRef: 'nonexistent-ref' }
      );
      expect(['PASSED', 'FAILED', 'SKIPPED']).toContain(subClean.status);
    } finally {
      if (prevGhBase === undefined) delete process.env.GITHUB_BASE_REF;
      else process.env.GITHUB_BASE_REF = prevGhBase;
    }
  });
});

describe('Ola 1B R-020: SDD Conformance Clean CI Diff, Monorepo, Duplicates, SUPERSEDED & Bounded Vagueness (TS)', () => {
  it('audits clean CI commits via git diff fallback, works inside monorepo subdirs with parent checkpoint, and blocks duplicate REQ-NNN & SUPERSEDED checkpoint', () => {
    const repo = makeTempDir('qa11x-r020-ci-');
    gitRun(repo, ['init', '-b', 'main']);
    writeTree(repo, { 'README.md': '# Base\n' });
    gitRun(repo, ['add', '.']);
    gitRun(repo, ['commit', '--no-verify', '-m', 'init']);

    // Commit 2: FULL_11X productive route change without spec, clean working tree
    writeTree(repo, {
      '.qa-11x.json': JSON.stringify({ schemaVersion: 3, tier: 'standard', requireFeatureSpecs: true }),
      'backend/src/routes/orders.ts': 'export const orders = () => [];\n',
    });
    gitRun(repo, ['add', '.']);
    gitRun(repo, ['commit', '--no-verify', '-m', 'add orders route']);

    // Clean working tree MUST NOT degrade to SKIPPED
    const cleanCiRes = checkActiveSpecConformance(repo);
    expect(cleanCiRes.status).toBe('FAILED');
    expect(cleanCiRes.blockers.some((b) => b.includes('SPEC-MISSING-01'))).toBe(true);

    // Monorepo subdirectory with parent checkpoint pointing to SUPERSEDED spec MUST fail
    writeTree(repo, {
      'docs/specs/features/old.spec.md': [
        '- **Status:** SUPERSEDED',
        '- **Origin:** FORWARD',
        '- **REQ-001** `[MUST]`: THE SYSTEM SHALL retire v1 endpoint.',
      ].join('\n'),
      '.agents/.cache/session_checkpoint.json': JSON.stringify({
        status: 'IN_PROGRESS',
        spec_path: 'docs/specs/features/old.spec.md',
      }),
    });
    const subRes = checkActiveSpecConformance(path.join(repo, 'backend'));
    expect(subRes.status).toBe('FAILED');
    expect(subRes.blockers.some((b) => b.includes('SUPERSEDED'))).toBe(true);
  });

  it('rejects duplicate matrix REQ-NNN rows and flags vague "be secure"/"ser seguro" without false-positiving valid security specs', () => {
    const dir = makeTempDir('qa11x-r020-matrix-');
    writeTree(dir, {
      'src/auth.ts': 'export const verify = () => true;\n',
      'tests/auth.unit.ts': '// REQ-001 REQ-002 REQ-003\nexport const ok = true;\n',
      'docs/specs/features/dup.spec.md': [
        '- **Status:** APPROVED',
        '- **Origin:** FORWARD',
        '- **REQ-001** `[MUST]`: THE SYSTEM SHALL enforce secure HTTP-only cookies on login.',
        '- **REQ-002** `[MUST]` (`Unwanted`): IF token is invalid THEN THE SYSTEM SHALL reject with unauthorized error.',
        '- **REQ-003** `[SHOULD]`: THE SYSTEM SHALL be secure.',
        '| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |',
        '| :--- | :---: | :---: | :--- | :--- | :--- |',
        '| REQ-001 | MUST | PASS | `src/auth.ts:L1` | `tests/auth.unit.ts:L1` | ok |',
        '| REQ-001 | MUST | PASS | `src/auth.ts:L1` | `tests/auth.unit.ts:L1` | dup row |',
        '| REQ-002 | MUST | PASS | `src/auth.ts:L1` | `tests/auth.unit.ts:L1` | ok |',
        '| REQ-003 | SHOULD | PASS | `src/auth.ts:L1` | `tests/auth.unit.ts:L1` | ok |',
      ].join('\n'),
    });
    const res = validateSingleFeatureSpec(dir, 'docs/specs/features/dup.spec.md', {
      hasProdChanges: true,
      fromCheckpoint: false,
    });
    // REQ-001 has bare "secure" (valid security requirement!) -> MUST NOT be flagged as vague
    expect(res.blockers.some((b) => b.includes("'REQ-001'") && b.includes('adverbio'))).toBe(false);
    // REQ-003 has vague predicate "be secure" with no metric -> MUST be flagged
    expect(res.blockers.some((b) => b.includes("'REQ-003'") && b.includes('adverbio'))).toBe(true);
    // Duplicate matrix row for REQ-001 -> MUST be flagged
    expect(res.blockers.some((b) => b.includes('REQ-001') && b.toLowerCase().includes('duplicad'))).toBe(true);
  });
});
