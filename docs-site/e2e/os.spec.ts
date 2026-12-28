import { expect, test, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const site = resolve(process.env.LASA_DOCS_TEST_SITE ?? '../.build/docs-test-site');
const versions = JSON.parse(readFileSync(join(site, 'versions.json'), 'utf8')) as { version: string; aliases: string[] }[];
const page_ = `/${versions.find(entry => entry.aliases.includes('latest'))!.version}/installation/`;

// Selector behavior does not depend on viewport width or theme.
test.beforeEach(({}, info) => { test.skip(!['390-light', '1280-dark'].includes(info.project.name)); });

const agents = {
  windows: ['Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'Win32', 0],
  macos: ['Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)', 'MacIntel', 0],
  linux: ['Mozilla/5.0 (X11; Linux x86_64)', 'Linux x86_64', 0],
  iphone: ['Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Mobile', 'iPhone', 5],
  ipad: ['Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)', 'MacIntel', 5],
  android: ['Mozilla/5.0 (Linux; Android 15) Mobile', 'Linux armv8l', 5],
  chromeos: ['Mozilla/5.0 (X11; CrOS x86_64 14541.0.0)', 'Linux x86_64', 0],
  unknown: ['SomethingElse/1.0', 'Plan9', 0],
} as const;

async function pretend(page: Page, name: keyof typeof agents) {
  await page.addInitScript(([agent, platform, touches]) => {
    Object.defineProperty(navigator, 'userAgentData', { value: undefined, configurable: true });
    Object.defineProperty(navigator, 'userAgent', { get: () => agent });
    Object.defineProperty(navigator, 'platform', { get: () => platform });
    Object.defineProperty(navigator, 'maxTouchPoints', { get: () => touches });
  }, agents[name]);
}

const variant = (page: Page, os: string) => page.locator(`.os-block[data-os="${os}"]`).first();

async function expectOnly(page: Page, os: string) {
  for (const other of ['windows', 'macos', 'linux']) {
    await (other === os ? expect(variant(page, other)).toBeVisible() : expect(variant(page, other)).toBeHidden());
  }
}

async function expectEvery(page: Page) {
  for (const os of ['windows', 'macos', 'linux']) await expect(variant(page, os)).toBeVisible();
}

for (const name of ['windows', 'macos', 'linux'] as const) {
  test(`shows ${name} commands on ${name} without saving a guess`, async ({ page }) => {
    await pretend(page, name);
    await page.goto(page_);
    await expectOnly(page, name);
    expect(await page.evaluate(() => localStorage.getItem('lasa-docs-os'))).toBeNull();
  });
}

for (const name of ['iphone', 'ipad', 'android', 'chromeos', 'unknown'] as const) {
  test(`shows every platform on ${name}`, async ({ page }) => {
    await pretend(page, name);
    await page.goto(page_);
    await expectEvery(page);
  });
}

test('a manual choice persists, survives navigation and resets to automatic', async ({ page }) => {
  await pretend(page, 'linux');
  await page.goto(page_ + '?source=bookmark#requirements');
  const control = page.locator('.os-switch').first().getByRole('button', { name: 'Windows' });
  await control.focus();
  await page.keyboard.press('Enter');
  await expectOnly(page, 'windows');
  await expect(control).toHaveAttribute('aria-pressed', 'true');
  await expect(control).toBeFocused();
  await expect(page).toHaveURL(/\?source=bookmark#requirements$/);
  for (const button of await page.getByRole('button', { name: 'Windows' }).all()) {
    await expect(button).toHaveAttribute('aria-pressed', 'true');
  }
  await page.reload();
  await expectOnly(page, 'windows');
  await page.locator('.os-switch').first().getByRole('button', { name: 'macOS' }).click();
  await expectOnly(page, 'macos');
  await page.locator('.os-switch').first().getByRole('button', { name: 'Windows' }).click();
  await expectOnly(page, 'windows');
  // Copy buttons of hidden platforms cannot be reached.
  await expect(variant(page, 'linux').getByRole('button', { name: 'Copy to clipboard' })).toHaveCount(0);
  await page.evaluate(() => localStorage.removeItem('lasa-docs-os'));
  await page.reload();
  await expectOnly(page, 'linux');
});

test('a page override wins without replacing the saved choice', async ({ page }) => {
  await pretend(page, 'linux');
  await page.goto(page_);
  await page.evaluate(() => localStorage.setItem('lasa-docs-os', 'macos'));
  await page.goto(page_ + '?os=windows');
  await expectOnly(page, 'windows');
  expect(await page.evaluate(() => localStorage.getItem('lasa-docs-os'))).toBe('macos');
  await page.goto(page_ + '?os=beos');
  await expectOnly(page, 'macos');
});

test('copying after switching twice copies the visible platform', async ({ page, context, browserName }) => {
  test.skip(browserName !== 'chromium');
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await pretend(page, 'linux');
  await page.goto(page_);
  const switcher = page.locator('.os-switch').first();
  await switcher.getByRole('button', { name: 'macOS' }).click();
  await switcher.getByRole('button', { name: 'Windows' }).click();
  await variant(page, 'windows').getByRole('button', { name: 'Copy to clipboard' }).first().click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toContain('install.ps1');
});

test('blocked storage still allows a choice for the page', async ({ page }) => {
  await pretend(page, 'linux');
  await page.addInitScript(() => {
    Object.defineProperty(window, 'localStorage', { get: () => { throw new DOMException('blocked', 'SecurityError'); } });
  });
  await page.goto(page_);
  await page.locator('.os-switch').first().getByRole('button', { name: 'Windows' }).click();
  await expectOnly(page, 'windows');
});

test.describe('without JavaScript', () => {
  test.use({ javaScriptEnabled: false });
  test('shows every platform, labelled, with no dead controls', async ({ page }) => {
    await page.goto(page_);
    await expectEvery(page);
    await expect(page.locator('.os-label').first()).toBeVisible();
    await expect(page.locator('.os-switch').first()).toBeHidden();
  });
});

test('every platform view is accessible', async ({ page }) => {
  await pretend(page, 'unknown');
  await page.goto(page_);
  const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
  expect(results.violations).toEqual([]);
});
