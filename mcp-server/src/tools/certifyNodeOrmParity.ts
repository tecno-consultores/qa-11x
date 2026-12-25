// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

/**
 * Node.js / TypeScript ORM parity collectors for Drizzle ORM and TypeORM,
 * plus Kotlin JetBrains Exposed parity helper.
 * Shared with certifyPolyglotOrmParity.ts (CC <= 5 per function).
 */

import * as path from 'node:path';
import { pickAt } from '../utils/diagnosticFormatter.js';

export interface NodeOrmParityOutcome {
  readonly label: string;
  readonly ormTables: ReadonlySet<string>;
  readonly migTables: ReadonlySet<string>;
}

export interface NodeOrmSharedHelpers {
  readonly readTextSafe: (filePath: string) => string;
  readonly toSnakeLower: (name: string) => string;
  readonly applySqlDdlToSet: (sqlText: string, tables: Set<string>) => void;
  readonly collectSqlMigratedTables: (sqlFiles: readonly string[]) => Set<string>;
  readonly scopeMigrationToUpMethod: (content: string, methodRe: RegExp) => string;
}

const NODE_CODE_EXTS = ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs'] as const;
const NODE_TEST_FILE_RE = /\.(?:unit|spec|test|e2e)\.[cm]?[jt]sx?$/i;

const DRIZZLE_TABLE_RE =
  /\b(?:pgTable|mysqlTable|sqliteTable)\s*\(\s*['"`]([A-Za-z_][\w$]*)['"`]/g;
const DRIZZLE_SCHEMA_TABLE_RE =
  /\b(?:pgSchema|mysqlSchema)\s*\([^)]*\)\s*\.table\s*\(\s*['"`]([A-Za-z_][\w$]*)['"`]/g;
const DRIZZLE_CONFIG_OUT_RE = /\bout\s*:\s*['"`]([^'"`\r\n]+)['"`]/;

const TYPEORM_IMPORT_RE = /\bfrom\s+['"]typeorm['"]|require\(\s*['"]typeorm['"]\s*\)/;
const TYPEORM_ENTITY_RE = /@Entity\s*\(([^)]*)\)/g;
const TYPEORM_ENTITY_OBJ_NAME_RE = /\bname\s*:\s*['"`]([A-Za-z_][\w$]*)['"`]/;
const TYPEORM_ENTITY_STR_NAME_RE = /^\s*['"`]([A-Za-z_][\w$]*)['"`]/;
const TYPEORM_CLASS_RE = /\bclass\s+([A-Za-z_]\w*)/;
const TYPEORM_UP_METHOD_RE = /\bup\s*\([^)]{0,200}\)/;
const TYPEORM_NEW_TABLE_RE =
  /new\s+Table\s*\(\s*\{[^}]{0,400}?\bname\s*:\s*['"`]([A-Za-z_][\w$.]*)['"`]/gs;
const TYPEORM_DROP_TABLE_RE =
  /\.dropTable\s*\(\s*['"`]([A-Za-z_][\w$.]*)['"`]/g;
const TYPEORM_RENAME_TABLE_RE =
  /\.renameTable\s*\(\s*['"`]([A-Za-z_][\w$.]*)['"`]\s*,\s*['"`]([A-Za-z_][\w$.]*)['"`]/g;

const EXPOSED_IMPORT_RE = /\borg\.jetbrains\.exposed\b/;
const EXPOSED_TABLE_HEAD_RE =
  /\b(?:object|class)\s+([A-Za-z_]\w*)\s*:\s*(?:IntIdTable|LongIdTable|UUIDTable|CompositeIdTable|IdTable|Table)\b/g;
const EXPOSED_QUOTED_NAME_RE = /"([^"]+)"/;

function isNodeProdFile(filePath: string): boolean {
  const norm = filePath.replace(/\\/g, '/');
  return (
    NODE_CODE_EXTS.some((ext) => norm.endsWith(ext)) &&
    !norm.endsWith('.d.ts') &&
    !NODE_TEST_FILE_RE.test(norm)
  );
}

function normalizeTableLeaf(rawName: string): string {
  const parts = rawName.split('.');
  return (parts[parts.length - 1] ?? rawName).replace(/["'`]/g, '').toLowerCase();
}

function resolveDrizzleConfigOutDirs(
  projectPath: string,
  allFiles: readonly string[],
  readTextSafe: (f: string) => string
): string[] {
  const outDirs: string[] = [];
  for (const f of allFiles) {
    const base = path.basename(f);
    if (!/^drizzle\.config\.[cm]?[jt]s$/i.test(base)) continue;
    const m = DRIZZLE_CONFIG_OUT_RE.exec(readTextSafe(f));
    if (!m?.[1]) continue;
    const resolved = path.resolve(path.dirname(f), m[1]);
    if (resolved.startsWith(path.resolve(projectPath))) {
      outDirs.push(resolved.replace(/\\/g, '/').toLowerCase());
    }
  }
  return outDirs;
}

function isDrizzleSqlMigration(
  filePath: string,
  configuredOutDirs: readonly string[]
): boolean {
  const norm = filePath.replace(/\\/g, '/').toLowerCase();
  if (!norm.endsWith('.sql') || norm.endsWith('.down.sql')) return false;
  if (configuredOutDirs.some((dir) => norm.startsWith(`${dir}/`))) return true;
  return norm.includes('/drizzle/') || norm.includes('/migrations/');
}

function extractDrizzleTablesFromCode(raw: string, out: Set<string>): void {
  DRIZZLE_TABLE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = DRIZZLE_TABLE_RE.exec(raw)) !== null) {
    out.add(normalizeTableLeaf(pickAt(m, 1)));
  }
  DRIZZLE_SCHEMA_TABLE_RE.lastIndex = 0;
  while ((m = DRIZZLE_SCHEMA_TABLE_RE.exec(raw)) !== null) {
    out.add(normalizeTableLeaf(pickAt(m, 1)));
  }
}

export function collectDrizzleOrmParity(
  projectPath: string,
  allFiles: readonly string[],
  helpers: NodeOrmSharedHelpers
): NodeOrmParityOutcome | null {
  const ormTables = new Set<string>();
  for (const f of allFiles) {
    if (!isNodeProdFile(f)) continue;
    const raw = helpers.readTextSafe(f);
    if (!raw || !/(?:pgTable|mysqlTable|sqliteTable|pgSchema|mysqlSchema)\s*\(/.test(raw)) {
      continue;
    }
    extractDrizzleTablesFromCode(raw, ormTables);
  }
  if (ormTables.size === 0) return null;
  const outDirs = resolveDrizzleConfigOutDirs(projectPath, allFiles, helpers.readTextSafe);
  const migFiles = allFiles.filter((f) => isDrizzleSqlMigration(f, outDirs));
  return {
    label: 'Drizzle ORM (Node/TS)',
    ormTables,
    migTables: helpers.collectSqlMigratedTables(migFiles),
  };
}

function resolveTypeOrmEntityTableName(
  argInner: string,
  tailAfterDecorator: string,
  toSnakeLower: (s: string) => string
): string | null {
  const objM = TYPEORM_ENTITY_OBJ_NAME_RE.exec(argInner);
  if (objM?.[1]) return normalizeTableLeaf(objM[1]);
  const strM = TYPEORM_ENTITY_STR_NAME_RE.exec(argInner);
  if (strM?.[1]) return normalizeTableLeaf(strM[1]);
  const clsM = TYPEORM_CLASS_RE.exec(tailAfterDecorator.slice(0, 300));
  return clsM?.[1] ? toSnakeLower(clsM[1]) : null;
}

function extractTypeOrmEntitiesFromCode(
  raw: string,
  out: Set<string>,
  toSnakeLower: (s: string) => string
): void {
  if (!TYPEORM_IMPORT_RE.test(raw)) return;
  TYPEORM_ENTITY_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = TYPEORM_ENTITY_RE.exec(raw)) !== null) {
    const argInner = m[1] ?? '';
    const tail = raw.slice(m.index + m[0].length);
    const tbl = resolveTypeOrmEntityTableName(argInner, tail, toSnakeLower);
    if (tbl) out.add(tbl);
  }
}

function applyTypeOrmMigrationCode(
  raw: string,
  migTables: Set<string>,
  helpers: NodeOrmSharedHelpers
): void {
  const scoped = helpers.scopeMigrationToUpMethod(raw, TYPEORM_UP_METHOD_RE);
  helpers.applySqlDdlToSet(scoped, migTables);

  const ops: Array<{ index: number; kind: 'create' | 'drop' | 'rename'; table: string; next?: string }> = [];
  TYPEORM_NEW_TABLE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = TYPEORM_NEW_TABLE_RE.exec(scoped)) !== null) {
    ops.push({ index: m.index, kind: 'create', table: normalizeTableLeaf(pickAt(m, 1)) });
  }
  TYPEORM_DROP_TABLE_RE.lastIndex = 0;
  while ((m = TYPEORM_DROP_TABLE_RE.exec(scoped)) !== null) {
    ops.push({ index: m.index, kind: 'drop', table: normalizeTableLeaf(pickAt(m, 1)) });
  }
  TYPEORM_RENAME_TABLE_RE.lastIndex = 0;
  while ((m = TYPEORM_RENAME_TABLE_RE.exec(scoped)) !== null) {
    ops.push({
      index: m.index,
      kind: 'rename',
      table: normalizeTableLeaf(pickAt(m, 1)),
      next: normalizeTableLeaf(pickAt(m, 2)),
    });
  }
  ops.sort((a, b) => a.index - b.index);
  for (const op of ops) {
    if (op.kind === 'create') migTables.add(op.table);
    else if (op.kind === 'drop') migTables.delete(op.table);
    else if (op.next) {
      migTables.delete(op.table);
      migTables.add(op.next);
    }
  }
}

function isTypeOrmMigrationFile(filePath: string, raw: string): boolean {
  const norm = filePath.replace(/\\/g, '/').toLowerCase();
  if (raw.includes('MigrationInterface')) return true;
  return norm.includes('/migrations/') && /\bqueryRunner\b/.test(raw);
}

export function collectTypeOrmParity(
  allFiles: readonly string[],
  helpers: NodeOrmSharedHelpers
): NodeOrmParityOutcome | null {
  const ormTables = new Set<string>();
  const migFiles: Array<{ readonly file: string; readonly raw: string }> = [];
  for (const f of allFiles) {
    if (!isNodeProdFile(f)) continue;
    const raw = helpers.readTextSafe(f);
    if (!raw) continue;
    if (isTypeOrmMigrationFile(f, raw)) {
      migFiles.push({ file: f, raw });
    } else if (raw.includes('@Entity')) {
      extractTypeOrmEntitiesFromCode(raw, ormTables, helpers.toSnakeLower);
    }
  }
  if (ormTables.size === 0) return null;
  const migTables = new Set<string>();
  const ordered = [...migFiles].sort((a, b) =>
    path.basename(a.file).localeCompare(path.basename(b.file))
  );
  for (const mf of ordered) {
    applyTypeOrmMigrationCode(mf.raw, migTables, helpers);
  }
  return { label: 'TypeORM (Node/TS)', ormTables, migTables };
}

function extractExposedTablesFromCode(
  raw: string,
  out: Set<string>,
  toSnakeLower: (name: string) => string
): void {
  if (!EXPOSED_IMPORT_RE.test(raw)) return;
  EXPOSED_TABLE_HEAD_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = EXPOSED_TABLE_HEAD_RE.exec(raw)) !== null) {
    const symbolName = pickAt(m, 1);
    const after = raw.slice(m.index + m[0].length, m.index + m[0].length + 120);
    const openP = after.indexOf('(');
    const closeP = openP >= 0 ? after.indexOf(')', openP + 1) : -1;
    const parenInner = openP >= 0 && closeP > openP ? after.slice(openP + 1, closeP) : '';
    const explicitName = EXPOSED_QUOTED_NAME_RE.exec(parenInner)?.[1];
    out.add(explicitName ? normalizeTableLeaf(explicitName) : toSnakeLower(symbolName));
  }
}

export function collectKotlinExposedParity(
  allFiles: readonly string[],
  helpers: NodeOrmSharedHelpers
): NodeOrmParityOutcome | null {
  const ormTables = new Set<string>();
  for (const f of allFiles) {
    if (!f.endsWith('.kt')) continue;
    extractExposedTablesFromCode(helpers.readTextSafe(f), ormTables, helpers.toSnakeLower);
  }
  if (ormTables.size === 0) return null;
  const sqlMigs = allFiles.filter((f) => {
    const low = f.replace(/\\/g, '/').toLowerCase();
    return low.endsWith('.sql') && (low.includes('migration') || low.includes('changelog'));
  });
  return {
    label: 'Kotlin Exposed/Flyway-Liquibase',
    ormTables,
    migTables: helpers.collectSqlMigratedTables(sqlMigs),
  };
}
