import { defineConfig } from '@playwright/test';
import { resolve } from 'node:path';

const site = resolve(process.env.LASA_DOCS_TEST_SITE ?? '../.build/docs-test-site');
const baseURL = 'http://127.0.0.1:4500';

export default defineConfig({
  testDir: './e2e',
  fullyParallel: true,
  workers: 4,
  reporter: 'list',
  use: {
    baseURL,
    browserName: 'chromium',
    launchOptions: { executablePath: process.env.PLAYWRIGHT_CHROMIUM_PATH },
    reducedMotion: 'reduce',
    trace: 'retain-on-failure',
  },
  projects: [320, 375, 390, 430, 768, 1024, 1280, 1440, 1920, 2560].flatMap(width =>
    (['light', 'dark'] as const).map(colorScheme => ({
      name: `${width}-${colorScheme}`,
      use: { colorScheme, viewport: { width, height: 900 } },
    })),
  ),
  webServer: {
    command: 'python3 scripts/serve-test-site.py',
    env: { LASA_DOCS_TEST_SITE: site },
    url: `${baseURL}/versions.json`,
  },
});
