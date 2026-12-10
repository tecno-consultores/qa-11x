// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { AsyncLocalStorage } from 'node:async_hooks';
import * as path from 'node:path';
import type { ResourceLanguage } from '../types.js';

export interface BlueprintResourcePathHints {
  readonly localOverridePath?: string | null;
  readonly cacheDir?: string;
}

export function resolveBlueprintResourceCandidateRoots(
  fetcherHints?: BlueprintResourcePathHints,
  includePackageRoot = true
): string[] {
  const envRoot = process.env.QA_BLUEPRINTS_LOCAL_PATH?.trim();
  const cacheDir = fetcherHints?.cacheDir?.trim() || process.env.QA_BLUEPRINTS_CACHE_DIR?.trim();
  const cwd = path.resolve(process.cwd());
  const raw = [
    ...(fetcherHints?.localOverridePath?.trim() ? [path.resolve(fetcherHints.localOverridePath.trim())] : []),
    ...(envRoot ? [path.resolve(envRoot)] : []),
    cwd,
    path.dirname(cwd),
    ...(cacheDir ? [path.resolve(cacheDir, 'files')] : []),
    ...(includePackageRoot ? [path.resolve(import.meta.dirname, '..', '..', '..')] : []),
  ];
  return Array.from(new Set(raw));
}

const resourceLangStorage = new AsyncLocalStorage<ResourceLanguage>();

export function parseResourceUriAndLang(rawUri: string): {
  baseUri: string;
  lang: ResourceLanguage;
} {
  const qIndex = rawUri.indexOf('?');
  if (qIndex === -1) {
    return { baseUri: rawUri, lang: 'en' };
  }
  const baseUri = rawUri.slice(0, qIndex);
  const query = rawUri.slice(qIndex + 1);
  const params = new URLSearchParams(query);
  const rawLang = params.get('lang')?.trim().toLowerCase();
  const lang: ResourceLanguage = rawLang === 'es' ? 'es' : 'en';
  return { baseUri, lang };
}

export function runWithResourceLang<T>(lang: ResourceLanguage, fn: () => T): T {
  return resourceLangStorage.run(lang, fn);
}

export function getActiveResourceLang(
  url?: URL,
  explicitLang?: ResourceLanguage
): ResourceLanguage {
  if (explicitLang) {
    return explicitLang;
  }
  const paramLang = url?.searchParams.get('lang')?.trim().toLowerCase();
  if (paramLang === 'es' || paramLang === 'en') {
    return paramLang;
  }
  return resourceLangStorage.getStore() ?? 'en';
}
