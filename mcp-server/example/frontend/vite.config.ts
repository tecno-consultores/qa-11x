// SPDX-License-Identifier: MIT
import { defineConfig } from 'vite';
import vue from '@vitejs/plugin-vue';

const BASE_OSHP_HEADERS: Record<string, string> = {
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'geolocation=(), microphone=(), camera=()',
  'Cross-Origin-Resource-Policy': 'same-origin',
};

const DEV_OSHP_HEADERS: Record<string, string> = {
  ...BASE_OSHP_HEADERS,
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
};

const PROD_OSHP_HEADERS: Record<string, string> = {
  ...BASE_OSHP_HEADERS,
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
};

const apiProxyTarget = process.env.API_PROXY_TARGET ?? 'http://qa-backend:8000';

export default defineConfig({
  plugins: [vue()],
  server: {
    host: '0.0.0.0',
    port: 5173,
    allowedHosts: ['qa-frontend', 'localhost', '127.0.0.1'],
    headers: DEV_OSHP_HEADERS,
    proxy: {
      '/api': {
        target: apiProxyTarget,
        changeOrigin: true,
      },
    },
  },
  preview: {
    host: '0.0.0.0',
    port: 4173,
    allowedHosts: ['qa-frontend', 'localhost', '127.0.0.1'],
    headers: PROD_OSHP_HEADERS,
    proxy: {
      '/api': {
        target: apiProxyTarget,
        changeOrigin: true,
      },
    },
  },
});
