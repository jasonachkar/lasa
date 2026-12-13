import { chromium, firefox, webkit } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { join } from 'node:path';
import { inspectLayout } from './inspect-layout.mjs';
import { resolveSafePath, safeMkdir, safeWriteFile } from './safe-fs.mjs';

const [target = 'https://lasa.secureobs.com', destination] = process.argv.slice(2);
if (!destination) throw Error('Usage: visual-audit.mjs ORIGIN OUTPUT_DIRECTORY');
const origin = new URL(target).origin;
const output = resolveSafePath(destination);
const widths = (process.env.LASA_QA_WIDTHS || '320,375,390,430,768,1024,1280,1440,1920,2560').split(',').map(Number);
const motions = (process.env.LASA_QA_MOTION || 'reduce,no-preference').split(',');
const engines = new Map([['chromium', chromium], ['firefox', firefox], ['webkit', webkit]]);
const browserNames = (process.env.LASA_QA_BROWSERS || 'chromium,firefox,webkit').split(',');
const tags = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
await safeMkdir(output);

async function fetchSite(path) {
  const response = await fetch(origin + path, { signal: AbortSignal.timeout(15000) });
  if (!response.ok || new URL(response.url).origin !== origin) throw Error(`${path} HTTP ${response.status}`);
  return response.text();
}

const manifest = JSON.parse(await fetchSite('/versions.json'));
const version = manifest.find(entry => entry.aliases?.includes('latest'));
if (!version || !/^\d+\.\d+\.\d+$/.test(version.version)) throw Error('Missing current release in versions.json');
const prefix = '/' + version.version;
const routes = new Set(['/', '/404.html']);
const isSafeDocRoute = route => {
  if (route === '/' || route === '/404.html') return true;
  if (!route.startsWith('/') || !route.endsWith('/')) return false;
  return route.slice(1, -1).split('/').every(seg => /^[a-z0-9-]+$/.test(seg));
};
const discover = value => {
  const path = new URL(value, origin);
  if (path.origin !== origin || !path.pathname.startsWith(prefix + '/')) return;
  const route = path.pathname.slice(prefix.length);
  if (isSafeDocRoute(route)) routes.add(route);
};
for (const route of version.routes ?? []) discover(prefix + route);
const sitemap = await fetchSite(prefix + '/sitemap-index.xml');
for (const [, url] of sitemap.matchAll(/<loc>([^<]+)<\/loc>/g)) {
  const child = new URL(url);
  const xml = await fetchSite(child.pathname);
  for (const [, page] of xml.matchAll(/<loc>([^<]+)<\/loc>/g)) {
    discover(new URL(page).pathname);
  }
}
for (const route of routes) {
  if (routes.size > 100) throw Error('Too many documentation routes');
  const html = await fetchSite(prefix + route);
  for (const [, link] of html.matchAll(/\bhref="([^"]+)"/g)) {
    discover(new URL(link, origin + prefix + route).href);
  }
}

async function settle(page) {
  await page.evaluate(async () => {
    await document.fonts.ready;
    const finite = document.getAnimations().filter(animation =>
      animation.timeline === document.timeline && animation.effect?.getTiming().iterations !== Infinity
    );
    await Promise.race([
      Promise.allSettled(finite.map(animation => animation.finished)),
      new Promise(resolve => setTimeout(resolve, 1250)),
    ]);
  });
}

const results = [];
const errors = [];
const combinations = widths.flatMap(width => ['light', 'dark'].flatMap(colorScheme =>
  motions.map(reducedMotion => ({ width, colorScheme, reducedMotion }))
));
console.log(`Discovered ${routes.size} documentation pages from the release manifest, sitemap and page links.`);

await Promise.all(browserNames.map(async name => {
  const browserType = engines.get(name);
  if (!browserType) throw Error(`Unknown browser: ${name}`);
  let browser;
  try {
    browser = await browserType.launch({ executablePath: name === 'chromium' ? process.env.PLAYWRIGHT_CHROMIUM_PATH : undefined });
    const todo = [...combinations];
    const run = async () => {
      for (let combo; (combo = todo.shift());) {
        const { width, colorScheme, reducedMotion } = combo;
        const group = `${name}/${width}-${colorScheme}-${reducedMotion}`;
        const directory = join(output, group);
        await safeMkdir(directory, output);
        const context = await browser.newContext({ viewport: { width, height: 920 }, colorScheme, reducedMotion });
        const page = await context.newPage();
        const faults = [];
        page.on('pageerror', error => faults.push(error.message));
        page.on('console', message => { if (message.type() === 'error') faults.push(message.text()); });
        page.on('response', response => {
          if (response.status() >= 400) faults.push(`${response.status()} ${response.url()}`);
        });
        page.on('requestfailed', request => faults.push(`${request.failure()?.errorText} ${request.url()}`));
        try {
          for (const route of routes) {
            faults.length = 0;
            const file = route.replace(/^\/|\/$/g, '').replaceAll('/', '_') || 'home';
            const result = { name, ...combo, route, group, file, failures: [] };
            try {
              const response = await page.goto(origin + prefix + route, { waitUntil: 'load', timeout: 45000 });
              if (!response?.ok()) result.failures.push(`HTTP ${response?.status() ?? 'unavailable'}`);
              await settle(page);
              const metrics = await page.evaluate(inspectLayout);
              const theme = await page.locator('html').getAttribute('data-theme');
              if (theme !== colorScheme) result.failures.push(`Theme: ${theme}`);
              if (metrics.overflow > 0) result.failures.push(`Page overflow: ${metrics.overflow}px`);
              if (metrics.overlappingControls) result.failures.push('Overlapping header controls');
              if (metrics.missingImages.length) result.failures.push(`Missing images: ${metrics.missingImages.join(', ')}`);
              if (metrics.clipped.length) result.failures.push(`Clipped: ${metrics.clipped.join(' | ')}`);
              await page.screenshot({ path: join(directory, file + '-fold.png'), animations: 'disabled', timeout: 45000 });
              await page.screenshot({ path: join(directory, file + '.png'), fullPage: true, animations: 'disabled', timeout: 45000 });
              const violations = (await new AxeBuilder({ page }).withTags(tags).analyze()).violations;
              result.violations = violations.map(v => ({ id: v.id, targets: v.nodes.map(n => n.target) }));
            } catch (error) {
              result.failures.push(String(error).split('\n')[0]);
            }
            result.failures.push(...faults);
            results.push(result);
          }
          console.log(group + ' · ' + routes.size + ' pages');
        } finally {
          await context.close();
        }
      }
    };
    await Promise.all(Array.from({ length: Number(process.env.LASA_QA_WORKERS || 3) }, run));
  } catch (error) {
    errors.push({ browser: name, error: String(error) });
    console.error(name, error.message.split('\n')[0]);
  } finally {
    await browser?.close();
  }
}));
const failed = results.filter(row => row.failures.length || row.violations?.length);
await safeWriteFile(join(output, 'audit.json'), JSON.stringify({ origin, version: version.version, routes: [...routes], errors, results }, null, 2) + '\n', output);
console.log(`Documentation audit: ${results.length} cases, ${failed.length} issues, ${errors.length} browser errors.`);
if (errors.length || failed.length || results.length !== browserNames.length * combinations.length * routes.size) process.exitCode = 1;
