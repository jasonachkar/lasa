import { chromium } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { resolveSafePath, safeMkdir, safeReaddir, safeWriteFile } from './safe-fs.mjs';

const [folder] = process.argv.slice(2);
if (!folder) throw Error('Usage: report-audit.mjs DIRECTORY_CONTAINING_REPORTS');
const root = resolveSafePath(folder);
const output = join(root, 'report-screenshots');
await safeMkdir(output, root);
const browser = await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROMIUM_PATH });
const results = [];
const tags = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
try {
  const fixtures = (await safeReaddir(join(root, 'reports'), root)).filter(name => name.endsWith('.html'));
  assert(fixtures.length, 'Render HTML reports before running this audit');
  await Promise.all([320, 390, 768, 1440].flatMap(width => ['light', 'dark'].map(async colorScheme => {
    const ctx = await browser.newContext({ colorScheme, reducedMotion: 'reduce', viewport: { width, height: 940 } });
    const page = await ctx.newPage();
    const network = [];
    page.on('request', request => { if (/^https?:/.test(request.url())) network.push(request.url()); });
    for (const file of fixtures) {
      await page.goto(pathToFileURL(join(root, 'reports', file)).href);
      await page.evaluate(() => document.fonts.ready);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
      const violations = (await new AxeBuilder({ page }).withTags(tags).analyze()).violations.map(v => ({
        id: v.id, targets: v.nodes.slice(0, 8).map(n => n.target),
      }));
      const summary = file.slice(0, -5);
      const pref = join(output, `${width}-${colorScheme}-${summary}`);
      const csp = page.locator('meta[http-equiv="Content-Security-Policy"]');
      assert.equal(await csp.getAttribute('content'), "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'");
      if (/^\d+$/.test(summary)) assert.equal(await page.locator('article').count(), Number(summary));
      await page.screenshot({ path: pref + '.png', fullPage: !['50', '100', '1000'].includes(summary), animations: 'disabled' });
      if (summary === '3' && (width === 390 || width === 1440)) {
        const details = page.locator('article details').first();
        if (await details.count()) {
          await details.locator('summary').click();
          await details.scrollIntoViewIfNeeded();
          await page.screenshot({ path: pref + '-evidence.png', animations: 'disabled' });
        }
      }
      if (summary === 'unsafe') {
        assert.equal(await page.locator('script, iframe, [onload], [onerror], a[href^="javascript:"]').count(), 0);
        assert.match(await page.locator('body').innerText(), /<script>alert/);
      }
      if (summary === '3' && width === 1440 && colorScheme === 'light') {
        await page.emulateMedia({ media: 'print' });
        await page.screenshot({ path: pref + '-print.png', animations: 'disabled' });
        await page.pdf({ path: pref + '-print.pdf', format: 'A4', printBackground: true });
        await page.emulateMedia({ media: 'screen' });
      }
      results.push({ file, width, colorScheme, overflow, violations });
    }
    assert.deepEqual(network, []);
    await ctx.close();
  })));
  await safeWriteFile(join(output, 'audit.json'), JSON.stringify(results, null, 2), root);
  const failures = results.filter(row => row.overflow > 0 || row.violations.length);
  console.log(`HTML report audit: ${results.length} rendered, ${failures.length} need attention, no external requests.`);
  if (failures.length) process.exitCode = 1;
} finally {
  await browser.close();
}
