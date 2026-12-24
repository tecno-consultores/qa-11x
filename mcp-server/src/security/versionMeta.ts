// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';

const PACKAGE_JSON_URL = new URL('../../package.json', import.meta.url);
const PACKAGE_META = JSON.parse(fs.readFileSync(PACKAGE_JSON_URL, 'utf-8')) as {
  version: string;
  description?: string;
};

export function extractStandardEdition(description?: string): string {
  const match = /\(QA-11X v\d+\.\d+(?=:)/.exec(description ?? '');
  return match ? match[0].slice(1) : 'QA-11X v3.25';
}

export const MCP_SERVER_VERSION: string = PACKAGE_META.version;
export const MCP_STANDARD_EDITION: string = extractStandardEdition(PACKAGE_META.description);
