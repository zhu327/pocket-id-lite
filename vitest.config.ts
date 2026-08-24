import { cloudflareTest } from '@cloudflare/vitest-plugin';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: './wrangler.jsonc' },
      miniflare: {
        bindings: {
          BOOTSTRAP_SECRET: 'test-bootstrap-secret',
          ISSUER: 'https://auth.example.com',
          APP_NAME: 'Pocket ID Lite (test)',
        },
      },
    }),
  ],
  test: {
    onUnhandledError(err) {
      // @cloudflare/vitest-plugin reports Durable Object RPC rejections as
      // unhandled errors even when the test awaits and asserts them. The
      // lockout-protection tests intentionally trigger these specific,
      // expected DO-level errors, so filter exactly those out.
      const message = err instanceof Error ? err.message : String(err);
      if (/enabled administrator must remain|last passkey/.test(message)) return false;
    },
  },
});
