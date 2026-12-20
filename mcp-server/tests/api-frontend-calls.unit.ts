// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  SUBPATH_INTERPOLATION_TOKEN,
  collectApiParityFrontendDirs,
  collectTypedClientCalls,
  extractFetchCallsFromCode,
  extractFrontendCallsFromFile,
  matchesAnyRoute,
  matchesRouteSegments,
  matchesRouteWithOptionalTail,
  normalizeFrontendApiUrl,
  replaceFrontendInterpolations,
  routeVerbAllowsCall,
  stripDynamicQuerySuffix,
  trimTrailingSlashes,
} from '../src/tools/certify/apiFrontendCalls.js';

describe('certify/apiFrontendCalls direct unit coverage (QA-03)', () => {
  const tmpDirs: string[] = [];

  afterEach(() => {
    while (tmpDirs.length > 0) {
      const dir = tmpDirs.pop();
      if (dir) fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  function makeTmpDir(prefix: string): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tmpDirs.push(dir);
    return dir;
  }

  it('normalizes URLs, strips dynamic queries, and matches route segments/optional tails', () => {
    expect(trimTrailingSlashes('/api/v1/orders///')).toBe('/api/v1/orders');
    expect(stripDynamicQuerySuffix('/api/v1/routers${hasFilter ? "?a=1" : ""}')).toBe('/api/v1/routers');
    expect(stripDynamicQuerySuffix('/api/v1/items?page=2')).toBe('/api/v1/items');
    expect(stripDynamicQuerySuffix('/api/v1/routers${query}')).toBe('/api/v1/routers');

    expect(replaceFrontendInterpolations('/api/bridge/${subPath}')).toBe(
      `/api/bridge/${SUBPATH_INTERPOLATION_TOKEN}`
    );
    expect(replaceFrontendInterpolations('/api/orders/${orderId}/items')).toBe(
      '/api/orders/test_param/items'
    );

    expect(normalizeFrontendApiUrl('api/v1/users?limit=10')).toBe('/api/v1/users');
    expect(normalizeFrontendApiUrl('/health')).toBe('/health');
    expect(normalizeFrontendApiUrl('https://external.example/data')).toBeNull();

    expect(matchesRouteSegments('/api/bridge/{path:path}', '/api/bridge/a/b/c')).toBe(true);
    expect(matchesRouteSegments('/api/orders/{id}/items', `/api/orders/${SUBPATH_INTERPOLATION_TOKEN}`)).toBe(true);
    expect(matchesRouteSegments('/api/orders/{id}', '/api/orders/42')).toBe(true);
    expect(matchesRouteSegments('/api/orders/{id}', '/api/orders/42/extra')).toBe(false);

    expect(routeVerbAllowsCall('GET|POST', 'POST')).toBe(true);
    expect(routeVerbAllowsCall('*', 'DELETE')).toBe(true);
    expect(routeVerbAllowsCall('GET', 'POST')).toBe(false);

    expect(matchesRouteWithOptionalTail('/api/reports/{format?}', '/api/reports')).toBe(true);
    expect(matchesRouteWithOptionalTail('/api/reports/{format?}', '/api/reports/pdf')).toBe(true);
    expect(
      matchesAnyRoute('POST', '/api/orders/${id}', [
        { verb: 'GET', path: '/api/orders/{id}' },
        { verb: 'POST', path: '/api/orders/{id}' },
      ])
    ).toBe(true);
    expect(matchesAnyRoute('DELETE', '/api/orders/1', [{ verb: 'GET', path: '/api/orders/{id}' }])).toBe(false);
  });

  it('extracts fetch and typed client calls (including balanced generics and request(verb, url))', () => {
    const code = `
      const a = fetch<Response>('/api/v1/items', { method: 'POST' });
      const b = $fetch('/api/v1/health');
      const c = apiClient.put<Order>('/api/v1/orders/\${id}');
      const d = axios.request<Map<string, number>>('DELETE', '/api/v1/orders/9');
      const ignored = fetch('/other/non-api');
    `;
    const fetchCalls = extractFetchCallsFromCode(code, 'src/api.ts');
    expect(fetchCalls).toEqual([
      { verb: 'POST', url: '/api/v1/items', relFile: 'src/api.ts' },
      { verb: 'GET', url: '/api/v1/health', relFile: 'src/api.ts' },
    ]);
    const typedCalls = collectTypedClientCalls(code, 'src/api.ts');
    expect(typedCalls).toEqual([
      { verb: 'PUT', url: '/api/v1/orders/${id}', relFile: 'src/api.ts' },
      { verb: 'DELETE', url: '/api/v1/orders/9', relFile: 'src/api.ts' },
    ]);
  });

  it('skips test/server files and discovers frontend roots across substack/Nuxt/Flutter layouts', () => {
    const tmp = makeTmpDir('qa-api-fe-');
    const unitFile = path.join(tmp, 'widget.unit.ts');
    fs.writeFileSync(unitFile, "fetch('/api/should-ignore')", 'utf8');
    expect(extractFrontendCallsFromFile(tmp, unitFile)).toEqual([]);

    const appFile = path.join(tmp, 'app.ts');
    fs.writeFileSync(appFile, "// comment\napi.get('/api/v1/ping');", 'utf8');
    expect(extractFrontendCallsFromFile(tmp, appFile)).toEqual([
      { verb: 'GET', url: '/api/v1/ping', relFile: 'app.ts' },
    ]);

    fs.mkdirSync(path.join(tmp, 'src', 'components'), { recursive: true });
    fs.mkdirSync(path.join(tmp, 'app'), { recursive: true });
    fs.writeFileSync(path.join(tmp, 'package.json'), '{}', 'utf8');
    const rootDirs = collectApiParityFrontendDirs(tmp, false);
    expect(rootDirs).toContain(path.join(tmp, 'src'));
    expect(rootDirs).toContain(path.join(tmp, 'app'));
  });
});
