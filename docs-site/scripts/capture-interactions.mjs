import { chromium } from '@playwright/test';
import { join } from 'node:path';
import { resolveSafePath, safeMkdir, safeWriteFile } from './safe-fs.mjs';

const [origin, outputArg] = process.argv.slice(2);
if (!origin || !outputArg) throw Error('Usage: capture-interactions.mjs ORIGIN OUTPUT_DIRECTORY');
const output = resolveSafePath(outputArg);
const response = await fetch(new URL('/versions.json', origin));
if (!response.ok) throw Error(`Version manifest returned HTTP ${response.status}`);
const version = (await response.json()).find(entry => entry.aliases.includes('latest')).version;
const root = new URL(`/${version}/`, origin).href;
await safeMkdir(output);

const browser = await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROMIUM_PATH });
const timings = [];
try {
  for (const colorScheme of ['light', 'dark']) {
    for (const width of [390, 1440]) {
      const label = `${width}-${colorScheme}`;
      const context = await browser.newContext({
        viewport: { width, height: 920 }, colorScheme, reducedMotion: 'no-preference',
      });
      await context.addInitScript(() => {
        if (!PerformanceObserver.supportedEntryTypes.includes('event')) return;
        const durations = [];
        new PerformanceObserver(list => {
          for (const entry of list.getEntries()) {
            if (entry.interactionId) durations.push({ name: entry.name, duration: entry.duration });
          }
        }).observe({ type: 'event', buffered: true, durationThreshold: 16 });
        window.lasaInteractionDurations = durations;
      });
      await context.tracing.start({ screenshots: true, snapshots: true });
      const page = await context.newPage();
      const shot = async (name, locator = page) => {
        await page.evaluate(() => document.fonts.ready);
        await locator.screenshot({ path: join(output, `${label}-${name}.png`), animations: 'disabled' });
      };
      try {
        await page.goto(root);
        await page.keyboard.press('Tab');
        await shot('focus');
        if (width === 1440) {
          const linkCard = page.locator('.sl-link-card').first();
          await linkCard.hover();
          await shot('card-hover', linkCard);
        } else {
          const settings = page.getByRole('button', { name: 'Display settings' });
          if (await settings.count()) {
            await settings.click();
            await shot('display-settings');
            await page.keyboard.press('Escape');
          }
        }

        await page.goto(root + 'installation/');
        if (width === 390) {
          await page.getByRole('button', { name: 'Menu', exact: true }).click();
          await shot('mobile-menu');
          await shot('version', page.getByRole('combobox', { name: 'Documentation version' }).filter({ visible: true }));
          await page.getByRole('button', { name: 'Menu', exact: true }).click();
        } else {
          await shot('version', page.getByRole('combobox', { name: 'Documentation version' }).filter({ visible: true }));
        }
        await page.getByRole('button', { name: /^Search\b/ }).click();
        const dialog = page.getByRole('dialog');
        await dialog.getByPlaceholder('Search', { exact: true }).fill('permission diagnosis');
        await dialog.getByRole('link', { name: /Troubleshooting and diagnostic reference/ }).first().waitFor();
        await shot('search');
        await page.keyboard.press('Escape');
        timings.push({ label, searchAndNavigation: await page.evaluate(() => window.lasaInteractionDurations ?? []) });
        await shot('code', page.locator('.expressive-code').first());
        await page.goto(root + 'troubleshooting/');
        await shot('table', page.locator('.sl-markdown-content table').first());

        if (width === 1440 && colorScheme === 'dark') {
          await page.addInitScript(() => {
            const stop = () => {
              for (const animation of document.getAnimations()) {
                if (animation.animationName !== 'lasa-enter') continue;
                animation.pause();
                animation.currentTime = 0;
              }
            };
            document.addEventListener('DOMContentLoaded', stop, { once: true });
          });
          await page.goto(root);
          const animations = await page.evaluate(() => document.getAnimations().filter(animation =>
            animation.animationName === 'lasa-enter').length);
          if (animations) {
            for (const time of [0, 150, 300, 600]) {
              await page.evaluate(time => {
                for (const animation of document.getAnimations()) {
                  if (animation.animationName === 'lasa-enter') animation.currentTime = time;
                }
              }, time);
              await page.screenshot({ path: join(output, `${label}-motion-${time}.png`) });
            }
          }
        }
      } finally {
        await context.tracing.stop({ path: join(output, `${label}-trace.zip`) });
        await context.close();
      }
    }
  }
  await safeWriteFile(join(output, 'interactive-timings.json'), JSON.stringify(timings, null, 2) + '\n', output);
} finally {
  await browser.close();
}
