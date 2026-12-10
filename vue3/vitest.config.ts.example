// SPDX-License-Identifier: MIT
import { fileURLToPath, URL } from 'node:url';
import { defineConfig } from 'vitest/config';
import vue from '@vitejs/plugin-vue';

export default defineConfig({
  plugins: [vue()],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  test: {
    globals: true,
    environment: 'jsdom',
    setupFiles: ['./vitest.setup.ts'],

    // TOOL BOUNDARY ESTRICTO: Vitest solo ejecuta archivos unitarios rápidos.
    include: [
      'src/**/*.unit.{ts,tsx}',
      'src/**/*.spec.{ts,tsx}',
      'src/**/*.test.{ts,tsx}',
      'tests/**/*.unit.{ts,tsx}',
      'tests/**/*.spec.{ts,tsx}',
      'tests/**/*.test.{ts,tsx}',
    ],

    coverage: {
      provider: 'v8',
      reporter: ['text', 'lcov', 'cobertura', 'html'],
      // Vitest 4 eliminó `coverage.all`; declarar `include` garantiza auditar archivos no importados (Vue 3 / Nuxt 3-4)
      include: [
        'src/**/*.{ts,tsx,js,jsx,vue}',
        'pages/**/*.{ts,tsx,js,jsx,vue}',
        'components/**/*.{ts,tsx,js,jsx,vue}',
        'composables/**/*.{ts,tsx,js,jsx}',
        'server/**/*.{ts,js}',
      ],
      // Exigencia corporativa: Falla el pipeline si no se cumple el 95%
      thresholds: {
        lines: 95,
        functions: 95,
        branches: 95,
        statements: 95,
      },
      exclude: [
        'coverage/**',
        'dist/**',
        'playwright-report/**',
        'lhci-reports/**',
        'reports/**',
        'test-results/**',
        'blob-report/**',
        'psi-reports/**',
        '.stryker-tmp/**',
        'e2e/**',
        'test/**',
        'tests/**',
        '**/*.unit.*',
        '**/*.spec.*',
        '**/*.test.*',
        '**/*.e2e.*',
        'vitest.setup.ts',
        '**/*.d.ts',
        '*.config.ts',
        '*.config.js',
        '*.config.cjs',
        '*.config.mjs',
        'lighthouserc.cjs',
        'lighthouserc.js',
        'src/main.ts',
      ],
    },
  },
});
