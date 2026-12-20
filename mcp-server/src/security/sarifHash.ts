// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { createHash } from 'node:crypto';

const FILE_URI_PREFIX = 'file://';

export function normalizeArtifactUri(rawFile: string): string {
  let cleaned = rawFile.replace(/\\/g, '/').trim();
  if (cleaned.startsWith(FILE_URI_PREFIX)) {
    cleaned = cleaned.slice(FILE_URI_PREFIX.length);
  }
  const segments: string[] = [];
  for (const segment of cleaned.split('/')) {
    if (segment === '' || segment === '.') {
      continue;
    }
    if (segment === '..') {
      segments.pop();
      continue;
    }
    segments.push(encodeURIComponent(segment));
  }
  return segments.length === 0 ? '.' : segments.join('/');
}

export function computeSarifPrimaryLocationLineHash(
  ruleId: string,
  normalizedUri: string,
  startLine: number
): string {
  return createHash('sha256')
    .update(`${ruleId}|${normalizedUri}|${startLine}`, 'utf8')
    .digest('hex');
}
