// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';

export const CANONICAL_MOBILE_PACKAGE_DEPS: readonly string[] = [
  'appium',
  'webdriverio',
  '@wdio/cli',
  'react-native',
  'expo',
  '@capacitor/core',
  '@ionic/vue',
  '@ionic/react',
  '@ionic/angular',
];

export const CANONICAL_NODE_BACKEND_DEPS: readonly string[] = [
  'express',
  'fastify',
  '@nestjs/core',
  'koa',
  'hono',
  '@modelcontextprotocol/sdk',
];

export const CANONICAL_FRONTEND_NODE_DEPS: readonly string[] = [
  'react',
  'react-dom',
  'next',
  'astro',
  '@remix-run/node',
  '@remix-run/react',
  '@react-router/node',
  '@react-router/dev',
  '@tanstack/react-start',
  '@tanstack/start',
  '@angular/core',
  '@angular/cli',
  '@analogjs/platform',
  'svelte',
  '@sveltejs/kit',
];

export const CANONICAL_FULLSTACK_API_REL_DIRS: ReadonlyArray<readonly [string, ...string[]]> = [
  ['app', 'api'],
  ['src', 'app', 'api'],
  ['src', 'routes', 'api'],
  ['src', 'pages', 'api'],
  ['server', 'api'],
  ['server', 'routes'],
];

export function hasFullstackJsApiDir(baseDir: string): boolean {
  return CANONICAL_FULLSTACK_API_REL_DIRS.some((parts) =>
    fs.existsSync(path.join(baseDir, ...parts))
  );
}
