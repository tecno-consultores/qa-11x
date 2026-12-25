// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { pickAt, reportDebugCatchError } from '../utils/diagnosticFormatter.js';
import { CANONICAL_IGNORED_DIRS } from '../utils/ignoredDirs.js';
import {
  collectDrizzleOrmParity,
  collectKotlinExposedParity,
  collectTypeOrmParity,
  type NodeOrmSharedHelpers,
} from './certifyNodeOrmParity.js';

const UTF8 = 'utf8' as const;

const EF_DBSET_RE = /\bDbSet<\s*([A-Za-z_]\w*)\s*>\s+([A-Za-z_]\w*)/g;
const EF_TABLE_ATTR_RE = /\[\s*Table\s*\(\s*"([^"]+)"/g;
const EF_TABLE_WITH_CLASS_RE = /\[\s*Table\s*\(\s*"([^"]+)"[^]*?class\s+([A-Za-z_]\w*)/g;
const EF_ENTITY_TO_TABLE_RE = /\.Entity<\s*([A-Za-z_]\w*)\s*>[^;]{0,200}?\.ToTable\s*\(\s*"([^"]+)"/g;
const EF_TO_TABLE_RE = /\.ToTable\s*\(\s*"([^"]+)"/g;
const EF_MIG_CREATE_RE = /\.CreateTable\s*\([^)]{0,300}?name\s*:\s*"([^"]+)"/gs;
const EF_MIG_DROP_RE = /\.DropTable\s*\([^)]{0,300}?name\s*:\s*"([^"]+)"/gs;
const EF_MIG_RENAME_RE =
  /\.RenameTable\s*\([^)]{0,300}?name\s*:\s*"([^"]+)"[^)]{0,300}?newName\s*:\s*"([^"]+)"/gs;

const JPA_ENTITY_RE = /@Entity\b/;
const JPA_TABLE_RE = /@Table\s*\([^)]{0,200}?name\s*=\s*"([^"]+)"/;
const JPA_CLASS_RE = /\bclass\s+([A-Za-z_]\w*)/;
const LIQUIBASE_XML_CREATE_RE = /createTable\s+tableName\s*=\s*"([^"]+)"/g;
const LIQUIBASE_YAML_CREATE_RE = /tableName:\s*['"]?(\w+)['"]?/g;
const DIESEL_TABLE_RE = /\bdiesel::table!\s*\{\s*([A-Za-z_]\w*)\s*\(/g;
const SQLC_QUERY_TABLE_RE = /\b(?:FROM|INTO|UPDATE|JOIN)\s+([a-z_]\w*)\b/gi;

const PRISMA_MODEL_RE = /(?:^|\n)[ \t]*model\s+([A-Za-z_]\w*)\s*\{/g;
const PRISMA_MAP_RE = /@@map\(\s*"([^"]+)"\s*\)/;

const PHP_ELOQUENT_TABLE_RE = /\$table\s*=\s*['"](\w+)['"]/g;
const PHP_DOCTRINE_ATTR_RE = /ORM\\Table\s*\([^)]{0,160}?name\s*[:=]\s*['"](\w+)['"]/g;
const PHP_SCHEMA_CREATE_RE = /Schema::create\(\s*['"](\w+)['"]/g;
const PHP_SCHEMA_DROP_RE = /Schema::drop(?:IfExists)?\(\s*['"](\w+)['"]/g;
const PHP_SCHEMA_RENAME_RE = /Schema::rename\(\s*['"](\w+)['"]\s*,\s*['"](\w+)['"]/g;

const SQL_CREATE_HEAD_RE = /\bCREATE\s+TABLE\s+/gi;
const SQL_DROP_HEAD_RE = /\bDROP\s+TABLE\s+/gi;
const SQL_ALTER_HEAD_RE = /\bALTER\s+TABLE\s+/gi;
const SQL_IF_NOT_EXISTS_RE = /^IF\s+NOT\s+EXISTS\s+/i;
const SQL_IF_EXISTS_RE = /^IF\s+EXISTS\s+/i;
const SQL_RENAME_TO_RE = /^\s*RENAME\s+TO\s+/i;
const SQL_TABLE_IDENT_RE = /^["'`]?([\w.]+)["'`]?/;
const SQL_GOOSE_DOWN_RE = /^[ \t]*--[ \t]*\+goose[ \t]+down\b/im;
const EF_UP_METHOD_RE = /\b(?:public|protected)[ \t]+(?:override[ \t]+void|void)[ \t]+Up[ \t]*\([^)]{0,200}\)/;
const PHP_UP_METHOD_RE = /\bfunction\s+up\s*\([^)]{0,200}\)/i;

interface PositionedTableOp {
  readonly index: number;
  readonly kind: 'create' | 'drop' | 'rename';
  readonly table: string;
  readonly newTable?: string;
}

const SKIP_DIRS: ReadonlySet<string> = new Set([
  ...CANONICAL_IGNORED_DIRS,
  'bin',
  'obj',
  'target',
  'build',
  '.agents',
  'tests',
  'test',
  '__tests__',
]);

interface OrmParityOutcome {
  readonly label: string;
  readonly ormTables: ReadonlySet<string>;
  readonly migTables: ReadonlySet<string>;
}

function readTextSafe(filePath: string): string {
  try {
    return fs.readFileSync(filePath, UTF8);
  } catch (err: unknown) {
    reportDebugCatchError(`certifyPolyglotOrmParity.readTextSafe(${filePath})`, err);
    return '';
  }
}

function listDirSafe(dirPath: string): fs.Dirent[] {
  try {
    return fs.existsSync(dirPath) ? fs.readdirSync(dirPath, { withFileTypes: true }) : [];
  } catch (err: unknown) {
    reportDebugCatchError(`certifyPolyglotOrmParity.listDirSafe(${dirPath})`, err);
    return [];
  }
}

function collectFilesByExts(rootDir: string, exts: readonly string[]): string[] {
  const out: string[] = [];
  const walk = (dir: string): void => {
    const entries = listDirSafe(dir).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile() && exts.some((e) => entry.name.endsWith(e))) out.push(full);
    }
  };
  walk(rootDir);
  return out;
}

function toSnakeLower(name: string): string {
  let out = '';
  for (let i = 0; i < name.length; i += 1) {
    const ch = name[i] ?? '';
    if (i > 0 && ch >= 'A' && ch <= 'Z') out += '_';
    out += ch.toLowerCase();
  }
  return out;
}

function extractLeadingSqlTable(rawTail: string): { readonly table: string; readonly rest: string } | null {
  const m = SQL_TABLE_IDENT_RE.exec(rawTail.trimStart());
  if (!m?.[1]) return null;
  const parts = m[1].split('.');
  const leaf = (parts[parts.length - 1] ?? '').replace(/["'`]/g, '').toLowerCase();
  if (!leaf) return null;
  const trimmed = rawTail.trimStart();
  return { table: leaf, rest: trimmed.slice(m[0].length) };
}

function skipQuotedText(text: string, quoteIdx: number): number {
  const quote = text.charAt(quoteIdx);
  let idx = quoteIdx + 1;
  while (idx < text.length) {
    const ch = text.charAt(idx);
    if (ch === '\\') {
      idx += 2;
      continue;
    }
    if (ch === quote) return idx + 1;
    idx += 1;
  }
  return text.length;
}

function extractBalancedBraceBlock(text: string, openBraceIdx: number): string {
  let depth = 0;
  let idx = openBraceIdx;
  while (idx < text.length) {
    const ch = text.charAt(idx);
    if (ch === '"' || ch === "'") {
      idx = skipQuotedText(text, idx);
      continue;
    }
    if (ch === '{') depth += 1;
    else if (ch === '}') {
      depth -= 1;
      if (depth === 0) return text.slice(openBraceIdx, idx + 1);
    }
    idx += 1;
  }
  return text.slice(openBraceIdx);
}

function scopeMigrationToUpMethod(content: string, methodRe: RegExp): string {
  const m = methodRe.exec(content);
  if (!m) return content;
  const openBrace = content.indexOf('{', m.index + m[0].length);
  return openBrace === -1 ? content : extractBalancedBraceBlock(content, openBrace);
}

function applyOrderedTableOps(ops: readonly PositionedTableOp[], tables: Set<string>): void {
  const ordered = [...ops].sort((a, b) => a.index - b.index);
  for (const op of ordered) {
    if (op.kind === 'create') tables.add(op.table);
    else if (op.kind === 'drop') tables.delete(op.table);
    else if (op.newTable) {
      tables.delete(op.table);
      tables.add(op.newTable);
    }
  }
}

function stripSqlDownAndComments(sqlText: string): string {
  const downIdx = sqlText.search(SQL_GOOSE_DOWN_RE);
  const upOnly = downIdx >= 0 ? sqlText.slice(0, downIdx) : sqlText;
  return upOnly.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/--[^\r\n]*/g, '');
}

function applySqlDdlToSet(sqlText: string, tables: Set<string>): void {
  const cleaned = stripSqlDownAndComments(sqlText);
  const ops: PositionedTableOp[] = [];
  SQL_CREATE_HEAD_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = SQL_CREATE_HEAD_RE.exec(cleaned)) !== null) {
    const tail = cleaned.slice(m.index + m[0].length, m.index + m[0].length + 120).replace(SQL_IF_NOT_EXISTS_RE, '');
    const parsed = extractLeadingSqlTable(tail);
    if (parsed) ops.push({ index: m.index, kind: 'create', table: parsed.table });
  }
  SQL_DROP_HEAD_RE.lastIndex = 0;
  while ((m = SQL_DROP_HEAD_RE.exec(cleaned)) !== null) {
    const tail = cleaned.slice(m.index + m[0].length, m.index + m[0].length + 120).replace(SQL_IF_EXISTS_RE, '');
    const parsed = extractLeadingSqlTable(tail);
    if (parsed) ops.push({ index: m.index, kind: 'drop', table: parsed.table });
  }
  SQL_ALTER_HEAD_RE.lastIndex = 0;
  while ((m = SQL_ALTER_HEAD_RE.exec(cleaned)) !== null) {
    const tail = cleaned.slice(m.index + m[0].length, m.index + m[0].length + 180).replace(SQL_IF_EXISTS_RE, '');
    const oldTbl = extractLeadingSqlTable(tail);
    if (!oldTbl || !SQL_RENAME_TO_RE.test(oldTbl.rest)) continue;
    const newTbl = extractLeadingSqlTable(oldTbl.rest.replace(SQL_RENAME_TO_RE, ''));
    if (newTbl) ops.push({ index: m.index, kind: 'rename', table: oldTbl.table, newTable: newTbl.table });
  }
  applyOrderedTableOps(ops, tables);
}

function collectSqlMigratedTables(sqlFiles: readonly string[]): Set<string> {
  const tables = new Set<string>();
  const sorted = [...sqlFiles].sort((a, b) => a.localeCompare(b));
  for (const sfile of sorted) {
    const raw = readTextSafe(sfile);
    if (raw) applySqlDdlToSet(raw, tables);
  }
  return tables;
}

function applyEfMigrationFile(content: string, migTables: Set<string>): void {
  const scoped = scopeMigrationToUpMethod(content, EF_UP_METHOD_RE);
  const ops: PositionedTableOp[] = [];
  EF_MIG_CREATE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = EF_MIG_CREATE_RE.exec(scoped)) !== null) {
    ops.push({ index: m.index, kind: 'create', table: pickAt(m, 1).toLowerCase() });
  }
  EF_MIG_DROP_RE.lastIndex = 0;
  while ((m = EF_MIG_DROP_RE.exec(scoped)) !== null) {
    ops.push({ index: m.index, kind: 'drop', table: pickAt(m, 1).toLowerCase() });
  }
  EF_MIG_RENAME_RE.lastIndex = 0;
  while ((m = EF_MIG_RENAME_RE.exec(scoped)) !== null) {
    ops.push({
      index: m.index,
      kind: 'rename',
      table: pickAt(m, 1).toLowerCase(),
      newTable: pickAt(m, 2).toLowerCase(),
    });
  }
  applyOrderedTableOps(ops, migTables);
}

function collectEfEntityMappings(
  nonMigContents: readonly string[]
): { readonly entityMap: Map<string, string>; readonly explicitTables: Set<string> } {
  const entityMap = new Map<string, string>();
  const explicitTables = new Set<string>();
  for (const content of nonMigContents) {
    EF_TABLE_WITH_CLASS_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = EF_TABLE_WITH_CLASS_RE.exec(content)) !== null) {
      const tbl = pickAt(m, 1).toLowerCase();
      entityMap.set(pickAt(m, 2), tbl);
      explicitTables.add(tbl);
    }
    EF_ENTITY_TO_TABLE_RE.lastIndex = 0;
    while ((m = EF_ENTITY_TO_TABLE_RE.exec(content)) !== null) {
      const tbl = pickAt(m, 2).toLowerCase();
      entityMap.set(pickAt(m, 1), tbl);
      explicitTables.add(tbl);
    }
    EF_TABLE_ATTR_RE.lastIndex = 0;
    while ((m = EF_TABLE_ATTR_RE.exec(content)) !== null) explicitTables.add(pickAt(m, 1).toLowerCase());
    EF_TO_TABLE_RE.lastIndex = 0;
    while ((m = EF_TO_TABLE_RE.exec(content)) !== null) explicitTables.add(pickAt(m, 1).toLowerCase());
  }
  return { entityMap, explicitTables };
}

function collectEfCoreParity(allFiles: readonly string[]): OrmParityOutcome | null {
  const csFiles = allFiles.filter((f) => f.endsWith('.cs'));
  if (csFiles.length === 0) return null;
  const migFiles: string[] = [];
  const nonMigContents: string[] = [];
  for (const f of csFiles) {
    const isMig = f.split(path.sep).some((seg) => seg.toLowerCase() === 'migrations');
    if (isMig) migFiles.push(f);
    else nonMigContents.push(readTextSafe(f));
  }
  const { entityMap, explicitTables } = collectEfEntityMappings(nonMigContents);
  const ormTables = new Set<string>(explicitTables);
  for (const content of nonMigContents) {
    EF_DBSET_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = EF_DBSET_RE.exec(content)) !== null) {
      const entityName = pickAt(m, 1);
      const propName = pickAt(m, 2).toLowerCase();
      ormTables.add(entityMap.get(entityName) ?? propName);
    }
  }
  if (ormTables.size === 0) return null;
  const migTables = new Set<string>();
  for (const mf of migFiles.sort((a, b) => path.basename(a).localeCompare(path.basename(b)))) {
    applyEfMigrationFile(readTextSafe(mf), migTables);
  }
  return { label: 'EF Core (.NET)', ormTables, migTables };
}

function collectLiquibaseTables(allFiles: readonly string[]): Set<string> {
  const tables = new Set<string>();
  for (const f of allFiles) {
    const low = f.replace(/\\/g, '/').toLowerCase();
    if (!low.includes('changelog')) continue;
    if (!low.endsWith('.xml') && !low.endsWith('.yaml') && !low.endsWith('.yml')) continue;
    const raw = readTextSafe(f);
    LIQUIBASE_XML_CREATE_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = LIQUIBASE_XML_CREATE_RE.exec(raw)) !== null) tables.add(pickAt(m, 1).toLowerCase());
    LIQUIBASE_YAML_CREATE_RE.lastIndex = 0;
    while ((m = LIQUIBASE_YAML_CREATE_RE.exec(raw)) !== null) tables.add(pickAt(m, 1).toLowerCase());
  }
  return tables;
}

function collectJpaParity(allFiles: readonly string[]): OrmParityOutcome | null {
  const ormTables = new Set<string>();
  for (const f of allFiles) {
    if (!f.endsWith('.java') && !f.endsWith('.kt')) continue;
    const raw = readTextSafe(f);
    if (!JPA_ENTITY_RE.test(raw)) continue;
    const tblM = JPA_TABLE_RE.exec(raw);
    if (tblM?.[1]) {
      ormTables.add(tblM[1].toLowerCase());
      continue;
    }
    const clsM = JPA_CLASS_RE.exec(raw);
    if (clsM?.[1]) ormTables.add(toSnakeLower(clsM[1]));
  }
  if (ormTables.size === 0) return null;
  const sqlMigs = allFiles.filter((f) => {
    const low = f.replace(/\\/g, '/').toLowerCase();
    return low.endsWith('.sql') && (low.includes('migration') || low.includes('changelog'));
  });
  const migTables = collectSqlMigratedTables(sqlMigs);
  for (const t of collectLiquibaseTables(allFiles)) migTables.add(t);
  return { label: 'JPA/Flyway-Liquibase (Java)', ormTables, migTables };
}

function hasGoProjectMarker(projectPath: string): boolean {
  const checkDir = (dir: string): boolean =>
    fs.existsSync(path.join(dir, 'go.mod')) || fs.existsSync(path.join(dir, 'sqlc.yaml'));
  if (checkDir(projectPath)) return true;
  for (const entry of listDirSafe(projectPath)) {
    if (entry.isDirectory() && !SKIP_DIRS.has(entry.name) && checkDir(path.join(projectPath, entry.name))) {
      return true;
    }
  }
  return false;
}

function collectGoSqlParity(projectPath: string, allFiles: readonly string[]): OrmParityOutcome | null {
  if (!hasGoProjectMarker(projectPath)) return null;
  const queryFiles = allFiles.filter((f) => {
    const low = f.replace(/\\/g, '/').toLowerCase();
    return low.endsWith('.sql') && (low.includes('queries') || path.basename(low).includes('query'));
  });
  const ormTables = new Set<string>();
  for (const qf of queryFiles) {
    const raw = readTextSafe(qf);
    SQLC_QUERY_TABLE_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = SQLC_QUERY_TABLE_RE.exec(raw)) !== null) {
      ormTables.add(pickAt(m, 1).toLowerCase());
    }
  }
  if (ormTables.size === 0) return null;
  const migFiles = allFiles.filter((f) => {
    const low = f.replace(/\\/g, '/').toLowerCase();
    return low.endsWith('.sql') && low.includes('migration') && !low.endsWith('.down.sql');
  });
  return { label: 'Go sqlc/goose/migrate', ormTables, migTables: collectSqlMigratedTables(migFiles) };
}

function collectRustDieselParity(allFiles: readonly string[]): OrmParityOutcome | null {
  const ormTables = new Set<string>();
  for (const f of allFiles) {
    if (!f.endsWith('.rs')) continue;
    const raw = readTextSafe(f);
    DIESEL_TABLE_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = DIESEL_TABLE_RE.exec(raw)) !== null) {
      ormTables.add(pickAt(m, 1).toLowerCase());
    }
  }
  if (ormTables.size === 0) return null;
  const sqlMigs = allFiles.filter((f) => {
    const low = f.replace(/\\/g, '/').toLowerCase();
    return low.endsWith('.sql') && low.includes('migrations') && !low.endsWith('down.sql');
  });
  return { label: 'Rust Diesel/SQLx', ormTables, migTables: collectSqlMigratedTables(sqlMigs) };
}

function extractPrismaModelTables(raw: string, out: Set<string>): void {
  const matches = Array.from(raw.matchAll(PRISMA_MODEL_RE));
  for (let i = 0; i < matches.length; i += 1) {
    const cur = matches[i];
    if (!cur?.[1]) continue;
    const bodyStart = cur.index ?? 0;
    const bodyEnd = matches[i + 1]?.index ?? raw.length;
    const body = raw.slice(bodyStart, bodyEnd);
    const mapM = PRISMA_MAP_RE.exec(body);
    out.add((mapM?.[1] ?? cur[1]).toLowerCase());
  }
}

function collectPrismaParity(allFiles: readonly string[]): OrmParityOutcome | null {
  const schemaFiles = allFiles.filter((f) => path.basename(f) === 'schema.prisma');
  if (schemaFiles.length === 0) return null;
  const ormTables = new Set<string>();
  for (const sf of schemaFiles) {
    extractPrismaModelTables(readTextSafe(sf), ormTables);
  }
  if (ormTables.size === 0) return null;
  const migFiles = allFiles.filter((f) => {
    const norm = f.replace(/\\/g, '/').toLowerCase();
    return norm.includes('/prisma/migrations/') && norm.endsWith('/migration.sql');
  });
  return { label: 'Prisma', ormTables, migTables: collectSqlMigratedTables(migFiles) };
}

function applyPhpMigrationFile(raw: string, migTables: Set<string>): void {
  const scoped = scopeMigrationToUpMethod(raw, PHP_UP_METHOD_RE);
  const ops: PositionedTableOp[] = [];
  PHP_SCHEMA_CREATE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = PHP_SCHEMA_CREATE_RE.exec(scoped)) !== null) {
    ops.push({ index: m.index, kind: 'create', table: pickAt(m, 1).toLowerCase() });
  }
  PHP_SCHEMA_DROP_RE.lastIndex = 0;
  while ((m = PHP_SCHEMA_DROP_RE.exec(scoped)) !== null) {
    ops.push({ index: m.index, kind: 'drop', table: pickAt(m, 1).toLowerCase() });
  }
  PHP_SCHEMA_RENAME_RE.lastIndex = 0;
  while ((m = PHP_SCHEMA_RENAME_RE.exec(scoped)) !== null) {
    ops.push({
      index: m.index,
      kind: 'rename',
      table: pickAt(m, 1).toLowerCase(),
      newTable: pickAt(m, 2).toLowerCase(),
    });
  }
  applyOrderedTableOps(ops, migTables);
  applySqlDdlToSet(scoped, migTables);
}

function collectPhpOrmParity(allFiles: readonly string[]): OrmParityOutcome | null {
  const phpFiles = allFiles.filter((f) => f.endsWith('.php'));
  if (phpFiles.length === 0) return null;
  const ormTables = new Set<string>();
  const migFiles: string[] = [];
  for (const f of phpFiles) {
    const norm = f.replace(/\\/g, '/').toLowerCase();
    if (norm.includes('/migrations/')) {
      migFiles.push(f);
      continue;
    }
    const raw = readTextSafe(f);
    PHP_ELOQUENT_TABLE_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = PHP_ELOQUENT_TABLE_RE.exec(raw)) !== null) ormTables.add(pickAt(m, 1).toLowerCase());
    PHP_DOCTRINE_ATTR_RE.lastIndex = 0;
    while ((m = PHP_DOCTRINE_ATTR_RE.exec(raw)) !== null) ormTables.add(pickAt(m, 1).toLowerCase());
  }
  if (ormTables.size === 0) return null;
  const migTables = new Set<string>();
  for (const mf of migFiles.sort((a, b) => path.basename(a).localeCompare(path.basename(b)))) {
    applyPhpMigrationFile(readTextSafe(mf), migTables);
  }
  return { label: 'PHP Laravel/Doctrine', ormTables, migTables };
}

export function evaluatePolyglotOrmParity(projectPath: string): {
  readonly detected: boolean;
  readonly blockers: string[];
} {
  const allFiles = collectFilesByExts(projectPath, [
    '.cs',
    '.java',
    '.kt',
    '.go',
    '.rs',
    '.sql',
    '.xml',
    '.yaml',
    '.yml',
    '.prisma',
    '.php',
    '.ts',
    '.tsx',
    '.mts',
    '.cts',
    '.js',
    '.jsx',
    '.mjs',
    '.cjs',
  ]);
  const sharedHelpers: NodeOrmSharedHelpers = {
    readTextSafe,
    toSnakeLower,
    applySqlDdlToSet,
    collectSqlMigratedTables,
    scopeMigrationToUpMethod,
  };
  const outcomes = [
    collectEfCoreParity(allFiles),
    collectJpaParity(allFiles),
    collectKotlinExposedParity(allFiles, sharedHelpers),
    collectGoSqlParity(projectPath, allFiles),
    collectRustDieselParity(allFiles),
    collectPrismaParity(allFiles),
    collectDrizzleOrmParity(projectPath, allFiles, sharedHelpers),
    collectTypeOrmParity(allFiles, sharedHelpers),
    collectPhpOrmParity(allFiles),
  ].filter((item): item is OrmParityOutcome => item !== null);

  const blockers: string[] = [];
  for (const outcome of outcomes) {
    const missing = Array.from(outcome.ormTables)
      .filter((tbl) => !outcome.migTables.has(tbl))
      .sort((a, b) => a.localeCompare(b));
    if (missing.length > 0) {
      blockers.push(
        `Modelos ORM ${outcome.label} sin migración detectada para tabla(s): ${missing.join(', ')}.`
      );
    }
  }
  return { detected: outcomes.length > 0, blockers };
}
