// SPDX-License-Identifier: MIT
import { defineConfig } from '@playwright/test';

const externalBaseUrl = process.env.BASE_URL;

export default defineConfig({
  testDir: './e2e',
  testMatch: '**/*.e2e.ts',
  use: {
    baseURL: externalBaseUrl ?? 'http://127.0.0.1:4173',
  },
  ...(externalBaseUrl
    ? {}
    : {
        webServer: {
          command: 'npx vite preview --host 127.0.0.1 --port 4173',
          url: 'http://127.0.0.1:4173',
          reuseExistingServer: !process.env.CI,
          timeout: 60_000,
        },
      }),
});
