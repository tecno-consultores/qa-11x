// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

/**
 * JVM multi-framework route extractors for Java & Kotlin:
 * - Quarkus / Jakarta JAX-RS (`@Path` + `@GET`/`@POST`/`@PUT`/`@PATCH`/`@DELETE`)
 * - Micronaut (`@Controller` + `@Get`/`@Post`/`@Put`/`@Patch`/`@Delete`)
 * - Ktor Kotlin DSL (`routing { route("/api") { get("/items") { ... } } }`)
 */

import { pickAt } from '../utils/diagnosticFormatter.js';
import type { CertifyBackendRoute } from './certifyFrameworkParity.js';

export interface JvmRouteHelpers {
  readonly joinUrlPaths: (prefix: string, subPath: string) => string;
  readonly hasIgnoreNear: (raw: string, idx: number) => boolean;
}

const JAXRS_PATH_CALL_RE = /@Path\s*\(([^)]*)\)/;
const JAXRS_PATH_CALL_GLOBAL_RE = /@Path\s*\(([^)]*)\)/g;
const JAXRS_VERB_RE = /@(GET|POST|PUT|PATCH|DELETE)\b/g;
const MICRONAUT_CTRL_CALL_RE = /@Controller\s*\(([^)]*)\)/;
const MICRONAUT_VERB_RE = /@(Get|Post|Put|Patch|Delete)\b(?!Mapping)/g;
const CLASS_DECL_RE = /\bclass\s+[A-Z]\w*/;

function extractQuotedAnnotationArg(inner: string): string {
  const named = /\b(?:value|uri)\s*=\s*"([^"]*)"/.exec(inner);
  if (named?.[1] !== undefined) return named[1];
  const pos = /^\s*"([^"]*)"/.exec(inner);
  return pos?.[1] ?? '';
}

const KTOR_ROUTE_BLOCK_RE = /\broute\s*\(\s*"([^"]+)"\s*\)\s*\{/g;
const KTOR_VERB_WITH_PATH_RE = /\b(get|post|put|patch|delete)\s*\(\s*"([^"]*)"\s*\)\s*\{/g;
const KTOR_BARE_VERB_RE = /\b(get|post|put|patch|delete)\s*\{/g;

function findBraceClose(text: string, openIdx: number): number {
  let depth = 0;
  let quote: string | null = null;
  for (let i = openIdx; i < text.length; i += 1) {
    const ch = text.charAt(i);
    if (quote !== null) {
      if (ch === '\\') i += 1;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === '{') depth += 1;
    else if (ch === '}') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return text.length;
}

function readOptionalQuotedParen(text: string, fromIdx: number): string {
  let idx = fromIdx;
  while (idx < text.length && /\s/.test(text.charAt(idx))) idx += 1;
  if (text.charAt(idx) !== '(') return '';
  const close = text.indexOf(')', idx + 1);
  if (close < 0) return '';
  return extractQuotedAnnotationArg(text.slice(idx + 1, close));
}

function findNearbyJaxRsMethodPath(body: string, verbStart: number): string {
  const before = body.slice(Math.max(0, verbStart - 160), verbStart);
  const lastBefore = Array.from(before.matchAll(JAXRS_PATH_CALL_GLOBAL_RE)).pop();
  if (lastBefore?.[1] !== undefined && !before.slice((lastBefore.index ?? 0) + lastBefore[0].length).includes('{')) {
    return extractQuotedAnnotationArg(lastBefore[1]);
  }
  const after = body.slice(verbStart, Math.min(body.length, verbStart + 160));
  const nextLineEnd = after.indexOf('{');
  const windowAfter = nextLineEnd > 0 ? after.slice(0, nextLineEnd) : after;
  const afterM = JAXRS_PATH_CALL_RE.exec(windowAfter);
  return afterM?.[1] !== undefined ? extractQuotedAnnotationArg(afterM[1]) : '';
}

export function extractJaxRsRoutes(
  rawCode: string,
  cleaned: string,
  relFile: string,
  helpers: JvmRouteHelpers
): CertifyBackendRoute[] {
  const clsM = CLASS_DECL_RE.exec(cleaned);
  const header = clsM ? cleaned.slice(0, clsM.index) : cleaned;
  const bodyStart = clsM ? clsM.index : 0;
  const body = cleaned.slice(bodyStart);
  const hdrM = JAXRS_PATH_CALL_RE.exec(header);
  const classPref = hdrM?.[1] !== undefined ? extractQuotedAnnotationArg(hdrM[1]) : '';
  if (!classPref && !/@Path\b/.test(body)) return [];

  const routes: CertifyBackendRoute[] = [];
  JAXRS_VERB_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = JAXRS_VERB_RE.exec(body)) !== null) {
    const subPath = findNearbyJaxRsMethodPath(body, m.index);
    routes.push({
      verb: pickAt(m, 1).toUpperCase(),
      path: helpers.joinUrlPaths(classPref, subPath),
      relFile,
      ignoredInParity: helpers.hasIgnoreNear(rawCode, bodyStart + m.index),
    });
  }
  return routes;
}

export function extractMicronautRoutes(
  rawCode: string,
  cleaned: string,
  relFile: string,
  helpers: JvmRouteHelpers
): CertifyBackendRoute[] {
  const clsM = CLASS_DECL_RE.exec(cleaned);
  const header = clsM ? cleaned.slice(0, clsM.index) : cleaned;
  const bodyStart = clsM ? clsM.index : 0;
  const body = cleaned.slice(bodyStart);
  const ctrlM = MICRONAUT_CTRL_CALL_RE.exec(header);
  const ctrlPref = ctrlM?.[1] !== undefined ? extractQuotedAnnotationArg(ctrlM[1]) : '';
  const hasMicronautImport = cleaned.includes('io.micronaut.http.annotation');
  if (!ctrlPref && !hasMicronautImport) return [];

  const routes: CertifyBackendRoute[] = [];
  MICRONAUT_VERB_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = MICRONAUT_VERB_RE.exec(body)) !== null) {
    const subPath = readOptionalQuotedParen(body, m.index + m[0].length);
    routes.push({
      verb: pickAt(m, 1).toUpperCase(),
      path: helpers.joinUrlPaths(ctrlPref, subPath),
      relFile,
      ignoredInParity: helpers.hasIgnoreNear(rawCode, bodyStart + m.index),
    });
  }
  return routes;
}

interface KtorSpan {
  readonly start: number;
  readonly end: number;
  readonly prefix: string;
}

function collectKtorRouteSpans(cleaned: string): KtorSpan[] {
  const spans: KtorSpan[] = [];
  KTOR_ROUTE_BLOCK_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = KTOR_ROUTE_BLOCK_RE.exec(cleaned)) !== null) {
    const openBrace = m.index + m[0].length - 1;
    const closeBrace = findBraceClose(cleaned, openBrace);
    spans.push({ start: openBrace, end: closeBrace, prefix: pickAt(m, 1) });
  }
  spans.sort((a, b) => a.start - b.start || b.end - a.end);
  return spans;
}

function resolveKtorPrefixAt(
  pos: number,
  spans: readonly KtorSpan[],
  joinUrlPaths: (p: string, s: string) => string
): string {
  let acc = '';
  for (const span of spans) {
    if (pos > span.start && pos < span.end) {
      acc = joinUrlPaths(acc, span.prefix);
    }
  }
  return acc;
}

export function extractKtorRoutes(
  rawCode: string,
  cleaned: string,
  relFile: string,
  helpers: JvmRouteHelpers
): CertifyBackendRoute[] {
  if (!/\brouting\s*\{|\bio\.ktor\.server\b|\bRoute\.\w+\s*\(/.test(cleaned)) {
    return [];
  }
  const spans = collectKtorRouteSpans(cleaned);
  const routes: CertifyBackendRoute[] = [];

  KTOR_VERB_WITH_PATH_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = KTOR_VERB_WITH_PATH_RE.exec(cleaned)) !== null) {
    const pref = resolveKtorPrefixAt(m.index, spans, helpers.joinUrlPaths);
    routes.push({
      verb: pickAt(m, 1).toUpperCase(),
      path: helpers.joinUrlPaths(pref, pickAt(m, 2)),
      relFile,
      ignoredInParity: helpers.hasIgnoreNear(rawCode, m.index),
    });
  }

  KTOR_BARE_VERB_RE.lastIndex = 0;
  while ((m = KTOR_BARE_VERB_RE.exec(cleaned)) !== null) {
    const pref = resolveKtorPrefixAt(m.index, spans, helpers.joinUrlPaths);
    if (!pref) continue;
    routes.push({
      verb: pickAt(m, 1).toUpperCase(),
      path: pref,
      relFile,
      ignoredInParity: helpers.hasIgnoreNear(rawCode, m.index),
    });
  }
  return routes;
}

export function extractAdditionalJvmRoutes(
  rawCode: string,
  cleaned: string,
  relFile: string,
  helpers: JvmRouteHelpers
): CertifyBackendRoute[] {
  return [
    ...extractJaxRsRoutes(rawCode, cleaned, relFile, helpers),
    ...extractMicronautRoutes(rawCode, cleaned, relFile, helpers),
    ...extractKtorRoutes(rawCode, cleaned, relFile, helpers),
  ];
}
