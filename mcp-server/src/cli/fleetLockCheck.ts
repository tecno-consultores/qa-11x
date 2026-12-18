// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import { redactPiiAndSecrets } from '../security/promptGuard.js';
import { CANONICAL_IGNORED_DIRS } from '../utils/ignoredDirs.js';
import type { ResolvedCliLang } from './cliArgHelpers.js';

export const FLAG_FLEET_LOCK = '--fleet-lock';
const EXPECTED_LOCK_SCHEMA_VERSION = '1.0';
const MAX_LOCKFILE_BYTES = 5 * 1024 * 1024;
const MAX_INFRA_FILE_BYTES = 1024 * 1024;
const MAX_SCAN_DEPTH = 10;
const SHA256_PREFIXED_RE = /^sha256:[0-9a-f]{64}$/;
const VALID_TAG_RE = /^\w[\w.-]{0,127}$/;
const VALID_REPO_SEGMENT_RE = /^[a-z0-9._-]+$/;
const VALID_PORT_RE = /^\d{2,5}$/;
const TOKEN_SPLIT_RE = /[\s"'=;,()[\]{}]+/;
const FLEET_SCAN_IGNORED_DIRS: ReadonlySet<string> = new Set([
  ...CANONICAL_IGNORED_DIRS,
  'scenarios',
  '.agents',
]);

export interface FleetLockImageEntry {
  readonly id: string;
  readonly repo: string;
  readonly tag: string;
  readonly digest: string;
  readonly certified: boolean;
}

export interface FleetLockDriftFinding {
  readonly file: string;
  readonly line: number;
  readonly image_ref: string;
  readonly found_digest: string;
  readonly expected_digest: string;
}

export interface FleetLockUnpinnedFinding {
  readonly file: string;
  readonly line: number;
  readonly image_ref: string;
  readonly expected_digest: string;
}

export interface FleetLockUncertifiedFinding {
  readonly file: string;
  readonly line: number;
  readonly image_ref: string;
  readonly repo: string;
  readonly tag: string;
}

export interface FleetLockVerificationResult {
  readonly status: 'PASSED' | 'FAILED' | 'INVALID';
  readonly lockfile_path: string;
  readonly lockfile_schema_version: string | null;
  readonly scanned_files: number;
  readonly matched_count: number;
  readonly drifted: readonly FleetLockDriftFinding[];
  readonly unpinned: readonly FleetLockUnpinnedFinding[];
  readonly uncertified: readonly FleetLockUncertifiedFinding[];
  readonly error?: string;
}

interface JsonScanCursor {
  readonly text: string;
  index: number;
}

function skipJsonWhitespace(cursor: JsonScanCursor): void {
  while (cursor.index < cursor.text.length) {
    const ch = cursor.text.charCodeAt(cursor.index);
    if (ch === 32 || ch === 9 || ch === 10 || ch === 13) {
      cursor.index += 1;
    } else {
      break;
    }
  }
}

function readJsonStringToken(cursor: JsonScanCursor): string {
  const start = cursor.index;
  cursor.index += 1;
  while (cursor.index < cursor.text.length) {
    const ch = cursor.text[cursor.index];
    if (ch === '\\') {
      cursor.index += 2;
      continue;
    }
    if (ch === '"') {
      cursor.index += 1;
      return JSON.parse(cursor.text.slice(start, cursor.index)) as string;
    }
    cursor.index += 1;
  }
  throw new Error('Unterminated JSON string');
}

function scanJsonObjectForDuplicates(cursor: JsonScanCursor): string | null {
  cursor.index += 1;
  skipJsonWhitespace(cursor);
  if (cursor.text[cursor.index] === '}') {
    cursor.index += 1;
    return null;
  }
  const seen = new Set<string>();
  while (cursor.index < cursor.text.length) {
    skipJsonWhitespace(cursor);
    if (cursor.text[cursor.index] !== '"') {
      throw new Error('Expected JSON object key');
    }
    const key = readJsonStringToken(cursor);
    if (seen.has(key)) {
      return key;
    }
    seen.add(key);
    skipJsonWhitespace(cursor);
    if (cursor.text[cursor.index] !== ':') {
      throw new Error('Expected colon after JSON key');
    }
    cursor.index += 1;
    const nestedDup = scanJsonValueForDuplicates(cursor);
    if (nestedDup !== null) {
      return nestedDup;
    }
    skipJsonWhitespace(cursor);
    const delim = cursor.text[cursor.index];
    if (delim === ',') {
      cursor.index += 1;
      continue;
    }
    if (delim === '}') {
      cursor.index += 1;
      return null;
    }
    throw new Error('Expected comma or closing brace in JSON object');
  }
  throw new Error('Unterminated JSON object');
}

function scanJsonArrayForDuplicates(cursor: JsonScanCursor): string | null {
  cursor.index += 1;
  skipJsonWhitespace(cursor);
  if (cursor.text[cursor.index] === ']') {
    cursor.index += 1;
    return null;
  }
  while (cursor.index < cursor.text.length) {
    const nestedDup = scanJsonValueForDuplicates(cursor);
    if (nestedDup !== null) {
      return nestedDup;
    }
    skipJsonWhitespace(cursor);
    const delim = cursor.text[cursor.index];
    if (delim === ',') {
      cursor.index += 1;
      continue;
    }
    if (delim === ']') {
      cursor.index += 1;
      return null;
    }
    throw new Error('Expected comma or closing bracket in JSON array');
  }
  throw new Error('Unterminated JSON array');
}

function skipJsonPrimitive(cursor: JsonScanCursor): void {
  while (cursor.index < cursor.text.length) {
    const ch = cursor.text[cursor.index];
    if (ch === ',' || ch === '}' || ch === ']' || ch === ' ' || ch === '\n' || ch === '\r' || ch === '\t') {
      break;
    }
    cursor.index += 1;
  }
}

function scanJsonValueForDuplicates(cursor: JsonScanCursor): string | null {
  skipJsonWhitespace(cursor);
  const ch = cursor.text[cursor.index];
  if (ch === '{') {
    return scanJsonObjectForDuplicates(cursor);
  }
  if (ch === '[') {
    return scanJsonArrayForDuplicates(cursor);
  }
  if (ch === '"') {
    readJsonStringToken(cursor);
    return null;
  }
  skipJsonPrimitive(cursor);
  return null;
}

export function findDuplicateJsonKey(rawJson: string): string | null {
  const cursor: JsonScanCursor = { text: rawJson, index: 0 };
  return scanJsonValueForDuplicates(cursor);
}

function hasRelativeTraversalSegment(rawPath: string): boolean {
  if (path.isAbsolute(rawPath)) {
    return false;
  }
  return rawPath.split(/[/\\]/).includes('..');
}

function readRegularFileNoFollow(filePath: string, maxBytes: number): string {
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  const fd = fs.openSync(filePath, openFlags);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) {
      throw new Error('Target path is not a regular file');
    }
    if (stat.size > maxBytes) {
      throw new Error(`File exceeds maximum size budget (${maxBytes} bytes)`);
    }
    return fs.readFileSync(fd, 'utf-8');
  } finally {
    fs.closeSync(fd);
  }
}

function resolveValidatedLockfilePath(rawLockPath: string, cwd: string): string {
  const trimmed = rawLockPath.trim();
  if (trimmed.length === 0 || trimmed.includes('\0')) {
    throw new Error('[SEC-PATH-01] Empty or NUL-byte fleet lockfile path rejected.');
  }
  if (hasRelativeTraversalSegment(trimmed)) {
    throw new Error(
      `[SEC-PATH-01] Relative parent traversal ('..') rejected in --fleet-lock path: '${redactPiiAndSecrets(trimmed)}'.`
    );
  }
  const resolved = path.resolve(cwd, trimmed);
  const lstat = fs.lstatSync(resolved);
  if (lstat.isSymbolicLink()) {
    throw new Error(
      `[SEC-PATH-01] Symlink rejected for --fleet-lock path: '${redactPiiAndSecrets(resolved)}'.`
    );
  }
  return resolved;
}

function parseFleetLockImage(raw: unknown, idx: number): FleetLockImageEntry {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`Invalid images[${idx}] entry in fleet.lock.json`);
  }
  const rec = raw as Record<string, unknown>;
  const repo = typeof rec.repo === 'string' ? rec.repo.trim() : '';
  const tag = typeof rec.tag === 'string' ? rec.tag.trim() : '';
  const digest = typeof rec.digest === 'string' ? rec.digest.trim().toLowerCase() : '';
  const id = typeof rec.id === 'string' && rec.id.trim() ? rec.id.trim() : `${repo}:${tag}`;
  if (!repo || !tag) {
    throw new Error(`images[${idx}] missing non-empty repo/tag`);
  }
  if (!SHA256_PREFIXED_RE.test(digest)) {
    throw new Error(`images[${idx}] invalid digest format (expected sha256:<64-hex>)`);
  }
  if (typeof rec.certified !== 'boolean') {
    throw new Error(`images[${idx}] missing boolean certified flag`);
  }
  return { id, repo, tag, digest, certified: rec.certified };
}

interface FleetLockLookup {
  readonly imagesByRef: ReadonlyMap<string, FleetLockImageEntry>;
  readonly imagesByRepo: ReadonlyMap<string, readonly FleetLockImageEntry[]>;
}

function normalizeRepoName(rawRepo: string): string {
  let cleaned = rawRepo.toLowerCase();
  if (cleaned.startsWith('docker.io/')) {
    cleaned = cleaned.slice('docker.io/'.length);
  }
  if (cleaned.startsWith('library/')) {
    cleaned = cleaned.slice('library/'.length);
  }
  return cleaned;
}

function parseFleetLockDocument(rawJson: string): {
  readonly schemaVersion: string;
  readonly lookup: FleetLockLookup;
} {
  const dupKey = findDuplicateJsonKey(rawJson);
  if (dupKey !== null) {
    throw new Error(`Duplicate JSON key '${dupKey}' rejected in fleet.lock.json`);
  }
  const parsed: unknown = JSON.parse(rawJson);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('fleet.lock.json root must be a JSON object');
  }
  const doc = parsed as Record<string, unknown>;
  if (doc.schema_version !== EXPECTED_LOCK_SCHEMA_VERSION) {
    throw new Error(
      `Unsupported fleet.lock.json schema_version '${String(doc.schema_version)}' (expected '${EXPECTED_LOCK_SCHEMA_VERSION}')`
    );
  }
  if (typeof doc.manifest_sha256 !== 'string' || !SHA256_PREFIXED_RE.test(doc.manifest_sha256)) {
    throw new Error('Invalid or missing manifest_sha256 in fleet.lock.json');
  }
  if (!Array.isArray(doc.images) || doc.images.length === 0) {
    throw new Error('fleet.lock.json must contain a non-empty images[] array');
  }
  const imagesByRef = new Map<string, FleetLockImageEntry>();
  const imagesByRepo = new Map<string, FleetLockImageEntry[]>();
  for (let i = 0; i < doc.images.length; i++) {
    const entry = parseFleetLockImage(doc.images[i], i);
    const normRepo = normalizeRepoName(entry.repo);
    imagesByRef.set(`${normRepo}:${entry.tag}`, entry);
    const bucket = imagesByRepo.get(normRepo);
    if (bucket) {
      bucket.push(entry);
    } else {
      imagesByRepo.set(normRepo, [entry]);
    }
  }
  return {
    schemaVersion: EXPECTED_LOCK_SCHEMA_VERSION,
    lookup: { imagesByRef, imagesByRepo },
  };
}

const EXACT_INFRA_FILENAMES = new Set([
  'Makefile',
  'Dockerfile',
  'lefthook.yml',
  'lefthook.yaml',
  'docker-compose.yml',
  'docker-compose.yaml',
]);

function isTargetInfraFilename(name: string): boolean {
  if (EXACT_INFRA_FILENAMES.has(name)) {
    return true;
  }
  if (
    name.startsWith('Dockerfile.') ||
    name.startsWith('Dockerfile-') ||
    name.endsWith('.Dockerfile')
  ) {
    return true;
  }
  const isYaml = name.endsWith('.yml') || name.endsWith('.yaml');
  return isYaml && (name.startsWith('docker-compose.') || name.startsWith('docker-compose-'));
}

const SCRIPT_INFRA_EXTS = new Set(['.sh', '.bash', '.py', '.yml', '.yaml']);
const BLUEPRINT_INFRA_EXTS = new Set(['.yml', '.yaml', '.sh', '.example']);
const WORKFLOW_INFRA_EXTS = new Set(['.yml', '.yaml']);

function isTargetInfraRelPath(relPosix: string, baseName: string): boolean {
  if (isTargetInfraFilename(baseName)) {
    return true;
  }
  const ext = path.posix.extname(baseName).toLowerCase();
  if (relPosix.startsWith('.github/workflows/')) {
    return WORKFLOW_INFRA_EXTS.has(ext);
  }
  if (relPosix.startsWith('scripts/')) {
    return SCRIPT_INFRA_EXTS.has(ext);
  }
  if (relPosix.startsWith('blueprints/')) {
    return BLUEPRINT_INFRA_EXTS.has(ext);
  }
  return false;
}

function walkProjectInfraFiles(
  projectPath: string,
  currentDir: string,
  depth: number,
  files: string[]
): void {
  if (depth > MAX_SCAN_DEPTH) {
    return;
  }
  for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) {
      continue;
    }
    const fullPath = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      if (!FLEET_SCAN_IGNORED_DIRS.has(entry.name)) {
        walkProjectInfraFiles(projectPath, fullPath, depth + 1, files);
      }
      continue;
    }
    const relPosix = path.relative(projectPath, fullPath).replaceAll('\\', '/');
    if (entry.isFile() && isTargetInfraRelPath(relPosix, entry.name)) {
      files.push(fullPath);
    }
  }
}

function collectProjectInfraFiles(projectPath: string): string[] {
  const files: string[] = [];
  if (!fs.existsSync(projectPath)) {
    return files;
  }
  walkProjectInfraFiles(projectPath, projectPath, 0, files);
  const agentsCompose = path.join(projectPath, '.agents', 'docker-compose.qa.yml');
  if (fs.existsSync(agentsCompose) && !fs.lstatSync(agentsCompose).isSymbolicLink()) {
    files.push(agentsCompose);
  }
  files.sort((a, b) => a.localeCompare(b));
  return files;
}

interface ScanAccumulator {
  matchedCount: number;
  readonly drifted: FleetLockDriftFinding[];
  readonly unpinned: FleetLockUnpinnedFinding[];
  readonly uncertified: FleetLockUncertifiedFinding[];
}

interface LineLocation {
  readonly file: string;
  readonly line: number;
}

interface ParsedImageToken {
  readonly repo: string;
  readonly tag: string | null;
  readonly foundDigest: string | null;
}

function isValidRepoName(rawRepo: string): boolean {
  if (!rawRepo || rawRepo.length > 255 || rawRepo.includes('://')) {
    return false;
  }
  return rawRepo
    .split('/')
    .every(
      (seg) =>
        seg.length > 0 &&
        !seg.startsWith('.') &&
        !seg.endsWith('.') &&
        isValidRepoSegment(seg)
    );
}

function isValidRepoSegment(seg: string): boolean {
  const colonIdx = seg.indexOf(':');
  if (colonIdx === -1) {
    return VALID_REPO_SEGMENT_RE.test(seg);
  }
  return (
    VALID_REPO_SEGMENT_RE.test(seg.slice(0, colonIdx)) &&
    VALID_PORT_RE.test(seg.slice(colonIdx + 1))
  );
}

function stripShellDefaultPrefix(rawToken: string): string {
  const trimmed = rawToken.trim();
  const defaultIdx = trimmed.indexOf(':-');
  return defaultIdx > 0 ? trimmed.slice(defaultIdx + 2) : trimmed;
}

function splitRepoAndTag(
  nameAndTag: string,
  hasDigest: boolean
): { readonly rawRepo: string; readonly tag: string | null } | null {
  const lastSlash = nameAndTag.lastIndexOf('/');
  const lastColon = nameAndTag.lastIndexOf(':');
  if (lastColon > lastSlash) {
    if (lastColon <= 0 || lastColon >= nameAndTag.length - 1) {
      return null;
    }
    const tag = nameAndTag.slice(lastColon + 1);
    if (!VALID_TAG_RE.test(tag)) {
      return null;
    }
    return { rawRepo: nameAndTag.slice(0, lastColon), tag };
  }
  if (!hasDigest) {
    return null;
  }
  return { rawRepo: nameAndTag, tag: null };
}

function parseImageToken(rawToken: string): ParsedImageToken | null {
  const token = stripShellDefaultPrefix(rawToken);
  if (token.length === 0 || token.includes('://')) {
    return null;
  }
  const atIdx = token.indexOf('@');
  const nameAndTag = atIdx >= 0 ? token.slice(0, atIdx) : token;
  const rawDigest = atIdx >= 0 ? token.slice(atIdx + 1).toLowerCase() : null;
  if (rawDigest !== null && !SHA256_PREFIXED_RE.test(rawDigest)) {
    return null;
  }
  const parts = splitRepoAndTag(nameAndTag, rawDigest !== null);
  if (!parts) {
    return null;
  }
  const repo = normalizeRepoName(parts.rawRepo);
  if (!isValidRepoName(repo)) {
    return null;
  }
  return { repo, tag: parts.tag, foundDigest: rawDigest };
}

function resolveLockEntry(
  parsed: ParsedImageToken,
  lookup: FleetLockLookup
): FleetLockImageEntry | undefined {
  if (parsed.tag !== null) {
    return lookup.imagesByRef.get(`${parsed.repo}:${parsed.tag}`);
  }
  const candidates = lookup.imagesByRepo.get(parsed.repo);
  if (!candidates || candidates.length === 0) {
    return undefined;
  }
  if (parsed.foundDigest !== null) {
    const exactMatch = candidates.find((entry) => entry.digest === parsed.foundDigest);
    if (exactMatch) {
      return exactMatch;
    }
  }
  return candidates[0];
}

function recordImageMatch(
  loc: LineLocation,
  lockEntry: FleetLockImageEntry,
  foundDigest: string | null,
  acc: ScanAccumulator
): void {
  const imageRef = `${lockEntry.repo}:${lockEntry.tag}`;
  if (!lockEntry.certified) {
    acc.uncertified.push({
      file: loc.file,
      line: loc.line,
      image_ref: imageRef,
      repo: lockEntry.repo,
      tag: lockEntry.tag,
    });
    return;
  }
  if (foundDigest === null) {
    acc.unpinned.push({
      file: loc.file,
      line: loc.line,
      image_ref: imageRef,
      expected_digest: lockEntry.digest,
    });
    return;
  }
  if (foundDigest !== lockEntry.digest) {
    acc.drifted.push({
      file: loc.file,
      line: loc.line,
      image_ref: imageRef,
      found_digest: foundDigest,
      expected_digest: lockEntry.digest,
    });
    return;
  }
  acc.matchedCount += 1;
}

function inspectInfraLine(
  loc: LineLocation,
  lineText: string,
  lookup: FleetLockLookup,
  acc: ScanAccumulator
): void {
  const trimmed = lineText.trim();
  if (trimmed.length === 0 || trimmed.startsWith('#')) {
    return;
  }
  for (const rawToken of trimmed.split(TOKEN_SPLIT_RE)) {
    const parsed = parseImageToken(rawToken);
    if (!parsed) {
      continue;
    }
    const lockEntry = resolveLockEntry(parsed, lookup);
    if (lockEntry) {
      recordImageMatch(loc, lockEntry, parsed.foundDigest, acc);
    }
  }
}

export function verifyProjectAgainstFleetLock(
  projectPath: string,
  rawLockPath: string,
  cwd: string
): FleetLockVerificationResult {
  let resolvedLock = redactPiiAndSecrets(rawLockPath.trim());
  try {
    resolvedLock = resolveValidatedLockfilePath(rawLockPath, cwd);
    const rawJson = readRegularFileNoFollow(resolvedLock, MAX_LOCKFILE_BYTES);
    const { schemaVersion, lookup } = parseFleetLockDocument(rawJson);
    const infraFiles = collectProjectInfraFiles(projectPath);
    const acc: ScanAccumulator = {
      matchedCount: 0,
      drifted: [],
      unpinned: [],
      uncertified: [],
    };
    for (const absFile of infraFiles) {
      const relFile = path.relative(projectPath, absFile).replaceAll('\\', '/');
      const lines = readRegularFileNoFollow(absFile, MAX_INFRA_FILE_BYTES).split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        inspectInfraLine({ file: relFile, line: i + 1 }, lines[i] ?? '', lookup, acc);
      }
    }
    const hasIssues =
      acc.drifted.length > 0 || acc.unpinned.length > 0 || acc.uncertified.length > 0;
    return {
      status: hasIssues ? 'FAILED' : 'PASSED',
      lockfile_path: resolvedLock,
      lockfile_schema_version: schemaVersion,
      scanned_files: infraFiles.length,
      matched_count: acc.matchedCount,
      drifted: acc.drifted,
      unpinned: acc.unpinned,
      uncertified: acc.uncertified,
    };
  } catch (err: unknown) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    return {
      status: 'INVALID',
      lockfile_path: resolvedLock,
      lockfile_schema_version: null,
      scanned_files: 0,
      matched_count: 0,
      drifted: [],
      unpinned: [],
      uncertified: [],
      error: redactPiiAndSecrets(rawMsg),
    };
  }
}

export function formatFleetLockBlocker(
  result: FleetLockVerificationResult,
  lang: ResolvedCliLang
): string | null {
  if (result.status === 'PASSED') {
    return null;
  }
  if (result.status === 'INVALID') {
    const detail = result.error ?? 'invalid fleet.lock.json';
    return lang === 'en'
      ? `[FLEET-LOCK] Invalid fleet lockfile (${result.lockfile_path}): ${detail}`
      : `[FLEET-LOCK] Archivo fleet.lock.json inválido (${result.lockfile_path}): ${detail}`;
  }
  const counts = `drifted=${result.drifted.length}, unpinned=${result.unpinned.length}, uncertified=${result.uncertified.length}`;
  return lang === 'en'
    ? `[FLEET-LOCK] Image digest parity failed against ${result.lockfile_path} (${counts}).`
    : `[FLEET-LOCK] Fallo de paridad de digests contra ${result.lockfile_path} (${counts}).`;
}

export function appendFleetLockTextLines(
  lines: string[],
  result: FleetLockVerificationResult,
  lang: ResolvedCliLang
): void {
  const label = lang === 'en' ? '  Fleet lock parity:' : '  Paridad fleet.lock:';
  lines.push(
    `${label} ${result.status} (matched=${result.matched_count}, drifted=${result.drifted.length}, unpinned=${result.unpinned.length}, uncertified=${result.uncertified.length}, files=${result.scanned_files})`
  );
  for (const d of result.drifted) {
    lines.push(
      `    - DRIFT ${d.file}:${d.line} ${d.image_ref} (found=${d.found_digest.slice(0, 19)}…, expected=${d.expected_digest.slice(0, 19)}…)`
    );
  }
  for (const u of result.unpinned) {
    lines.push(
      `    - UNPINNED ${u.file}:${u.line} ${u.image_ref} (expected=${u.expected_digest.slice(0, 19)}…)`
    );
  }
  for (const c of result.uncertified) {
    lines.push(`    - UNCERTIFIED ${c.file}:${c.line} ${c.image_ref}`);
  }
}
