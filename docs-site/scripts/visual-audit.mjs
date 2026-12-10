import { chromium } from '@playwright/test';
import { mkdir, writeFile } from 'node:fs/promises';
import { resolve, join } from 'node:path';

const origin = 'https://lasa.secureobs.com';
const output = resolve(process.env.LASA_DOCS_SCREENSHOTS || 'test-results/live');
const widths = [320, 390, 768, 1024, 1440, 1920];
const results = [];
await mkdir(output, { recursive: true });
let browser;
let failure;
try {
  const response = await fetch(origin + '/versions.json', { signal: AbortSignal.timeout(20000), redirect: 'error' });
  if (!response.ok) throw new Error('Version manifest HTTP ' + response.status);
  const manifest = await response.json();
  const version = manifest.find(entry => entry.aliases?.includes('latest'));
  if (!version || !/^\d+\.\d+\.\d+$/.test(version.version) || !Array.isArray(version.routes) ||
      !version.routes.length || version.routes.length > 100 ||
      version.routes.some(route => typeof route !== 'string' || !/^\/(?:[a-z0-9-]+\/)*$|^\/404\.html$/.test(route))) {
    throw new Error('Unexpected public documentation version manifest');
  }
  browser = await chromium.launch();
  for (const width of widths) {
    for (const colorScheme of ['light', 'dark']) {
      const context = await browser.newContext({ viewport: { width, height: 900 }, colorScheme, reducedMotion: 'reduce' });
      try {
        for (const route of new Set(version.routes)) {
          const page = await context.newPage();
          const errors = [];
          const name = width + '-' + colorScheme + '-' + (route.replace(/^\/|\/$/g, '').replaceAll('/', '_') || 'home');
          const file = name + '.png';
          const url = origin + '/' + version.version + route;
          page.on('pageerror', error => errors.push(error.message));
          page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
          try {
            const navigation = await page.goto(url, { waitUntil: 'load', timeout: 20000 });
            if (!navigation?.ok() && !(route === '/404.html' && navigation?.status() === 404)) errors.push('HTTP ' + navigation?.status());
            if (new URL(page.url()).origin !== origin) throw new Error('Unexpected external redirect');
            await page.evaluate(() => document.fonts.ready);
            const layout = await page.evaluate(() => ({
              overflow: document.documentElement.scrollWidth - innerWidth,
              theme: document.documentElement.dataset.theme,
              missingImages: Array.from(document.images).filter(image => !image.complete || !image.naturalWidth).map(image => image.src),
            }));
            if (layout.overflow > 0) errors.push('Page overflow: ' + layout.overflow);
            if (layout.theme !== colorScheme) errors.push('Unexpected theme: ' + layout.theme);
            if (layout.missingImages.length) errors.push('Missing images: ' + layout.missingImages.join(', '));
            await page.screenshot({ path: join(output, file), fullPage: true, animations: 'disabled', timeout: 20000 });
            results.push({ url, width, colorScheme, screenshot: file, errors });
          } catch (error) {
            results.push({ url, width, colorScheme, errors: [...errors, String(error)] });
          } finally {
            await page.close();
          }
        }
      } finally {
        await context.close();
      }
    }
  }
} catch (error) {
  failure = String(error);
} finally {
  await browser?.close();
  await writeFile(join(output, 'audit.json'), JSON.stringify({ origin, failure, results }, null, 2) + '\n');
}
const failed = results.filter(result => result.errors.length);
console.log('Live documentation audit: ' + results.length + ' cases, ' + failed.length + ' failed.');
if (failure) console.error(failure);
if (failure || failed.length || !results.length) process.exitCode = 1;
