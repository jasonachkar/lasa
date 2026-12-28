import { expect, test, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { inspectLayout } from '../scripts/inspect-layout.mjs';

const site = resolve(process.env.LASA_DOCS_TEST_SITE ?? '../.build/docs-test-site');
const versions = JSON.parse(readFileSync(join(site, 'versions.json'), 'utf8')) as {
  version: string;
  aliases: string[];
  routes: string[];
}[];
const current = versions.find(entry => entry.aliases.includes('latest'))!.version;
const root = `/${current}/`;
const versionDir = join(site, current);
const pages = ['', '404.html', ...readdirSync(versionDir, { withFileTypes: true })
  .filter(entry => entry.isDirectory() && existsSync(join(versionDir, entry.name, 'index.html')))
  .map(entry => `${entry.name}/`)];

const wcag = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
const audit = (page: Page) => new AxeBuilder({ page }).withTags(wcag).analyze();
const browserErrors = new WeakMap<Page, string[]>();

test.beforeEach(async ({ page }) => {
  const errors: string[] = [];
  browserErrors.set(page, errors);
  page.on('pageerror', error => errors.push(error.message));
  page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
  page.on('response', response => {
    if (response.status() >= 400) errors.push(`${response.status()} ${response.url()}`);
  });
});
test.afterEach(({ page }) => expect(browserErrors.get(page)).toEqual([]));

for (const path of pages) {
  test(`renders ${path || 'home'} with accessible, responsive content`, async ({ page, colorScheme }, info) => {
    const response = await page.goto(root + path);
    expect(response?.ok()).toBe(true);
    await expect(page.locator('html')).toHaveAttribute('data-theme', colorScheme!);
    await expect(page.getByRole('main').getByRole('heading', { level: 1 })).toBeVisible();
    const layout = await page.evaluate(inspectLayout);
    expect(layout).toEqual({ overflow: 0, overlappingControls: false, clipped: [], missingImages: [] });

    if (process.env.LASA_DOCS_SCREENSHOTS) {
      await page.screenshot({
        path: join(process.env.LASA_DOCS_SCREENSHOTS, `${info.project.name}-${path.replace(/\/$/, '') || 'home'}.png`),
        fullPage: true,
        animations: 'disabled',
      });
    }
    expect((await audit(page)).violations).toEqual([]);
  });
}

test('the homepage action, local search and keyboard shortcut work', async ({ page }) => {
  await page.goto('/');
  await expect(page).toHaveURL(new RegExp(`${root}$`));
  await page.getByRole('link', { name: 'Run your first scan', exact: true }).click();
  await expect(page).toHaveURL(root + 'installation/');

  const search = page.getByRole('button', { name: /^Search\b/ });
  await page.keyboard.press('Control+k');
  const dialog = page.getByRole('dialog');
  await expect(dialog).toBeVisible();
  const input = dialog.getByPlaceholder('Search', { exact: true });
  await expect(input).toBeFocused();
  await input.fill('zzznomatchingresultzzz');
  await expect(dialog.getByText(/no results/i)).toBeVisible();
  await input.fill('permission diagnosis');
  const result = dialog.getByRole('link', { name: /Troubleshooting and diagnostic reference/ }).first();
  await expect(result).toBeVisible();
  expect((await audit(page)).violations).toEqual([]);
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await expect(search).toBeFocused();
  await search.click();
  await input.fill('permission diagnosis');
  await result.click();
  await expect(page).toHaveURL(new RegExp(`${root}troubleshooting/`));
  await expect(page.getByRole('main')).toContainText('Permission diagnosis');
});

test('sidebar, theme changes and deep alias links preserve navigation', async ({ page, viewport, colorScheme }) => {
  await page.goto('/current/installation/?source=bookmark#requirements');
  await expect(page).toHaveURL(root + 'installation/?source=bookmark#requirements');
  const sidebar = page.locator('#starlight__sidebar');
  const menu = page.getByRole('button', { name: 'Menu', exact: true });
  const isMobile = viewport!.width < 800;
  if (isMobile) {
    await expect(sidebar).toBeHidden();
    await menu.click();
    await expect(page.locator('#starlight__sidebar:popover-open')).toBeVisible();
  }
  await expect(sidebar).toBeVisible();
  await expect(sidebar.locator('[aria-current="page"]')).toHaveText('Install LASA');
  const theme = colorScheme === 'light' ? 'dark' : 'light';
  await page.getByRole('combobox', { name: 'Select theme' }).filter({ visible: true }).selectOption(theme);
  await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
  await sidebar.getByRole('link', { name: 'Write custom rules', exact: true }).click();
  await expect(page).toHaveURL(root + 'custom-rules/');
  await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
  if (isMobile) await expect(sidebar).toBeHidden();
});

test('homepage display settings leave focus at the opener', async ({ page, viewport, colorScheme }) => {
  test.skip(viewport!.width >= 800);
  await page.goto(root);
  await expect(page.getByRole('link', { name: 'LASA', exact: true })).toBeVisible();
  const settings = page.getByRole('button', { name: 'Display settings' });
  const preferences = page.locator('#lasa-display-settings');
  await settings.focus();
  await page.keyboard.press('Enter');
  await expect(preferences).toBeVisible();
  const version = preferences.getByRole('combobox', { name: 'Documentation version' });
  await expect(version).toHaveValue(current);
  await page.keyboard.press('Tab');
  await expect(version).toBeFocused();
  const other = colorScheme === 'light' ? 'dark' : 'light';
  await preferences.getByRole('combobox', { name: 'Select theme' }).selectOption(other);
  await expect(page.locator('html')).toHaveAttribute('data-theme', other);
  expect((await audit(page)).violations).toEqual([]);
  await page.keyboard.press('Escape');
  await expect(preferences).toBeHidden();
  await expect(settings).toBeFocused();
});

test('heading links, browser history and downloads remain usable', async ({ page, viewport }) => {
  await page.goto(root + 'installation/');
  await expect(page.getByRole('heading', { name: 'Requirements', level: 2 })).toBeVisible();
  if (viewport!.width < 1152) {
    await page.locator('#starlight__mobile-toc summary').click();
  }
  const requirements = page.locator('nav:visible').getByRole('link', { name: 'Requirements', exact: true }).first();
  await requirements.click();
  await expect(page).toHaveURL(root + 'installation/#requirements');
  await page.goBack();
  await expect(page).toHaveURL(root + 'installation/');
  await page.goForward();
  await expect(page).toHaveURL(root + 'installation/#requirements');
  const schema = await page.request.get(root + 'assets/schemas/report-v1.schema.json');
  expect(schema.ok()).toBe(true);
  expect(await schema.json()).toHaveProperty('$schema');
  const service = await page.request.get(root + 'assets/systemd/lasa.service');
  expect(service.ok()).toBe(true);
  expect(await service.text()).toContain('[Service]');
  expect((await page.request.get(root + 'missing-docs-test-path/')).status()).toBe(404);
});

test('the version picker opens the same page in a previous release', async ({ page }) => {
  const older = versions.find(entry => entry.version !== current && existsSync(join(site, entry.version, 'installation/index.html')));
  test.skip(!older, 'The published snapshot contains one release.');
  await page.goto('/latest/installation/?source=bookmark#requirements');
  const menu = page.getByRole('button', { name: 'Menu', exact: true });
  if (await menu.isVisible()) await menu.click();
  const version = page.getByRole('combobox', { name: 'Documentation version' }).filter({ visible: true });
  await expect(version).toHaveValue(current);
  await version.selectOption(older!.version);
  await expect(page).toHaveURL(`/${older!.version}/installation/?source=bookmark#requirements`);
  const homeOnly = versions.find(entry => entry.routes.length === 1 && entry.routes[0] === '/');
  if (homeOnly) {
    if (await menu.isVisible()) await menu.click();
    await version.selectOption(homeOnly.version);
    await expect(page).toHaveURL(`/${homeOnly.version}/?source=bookmark`);
  }
});

test('wide examples scroll locally and the code copy control works', async ({ page, context, viewport }) => {
  test.skip(viewport!.width !== 390);
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  // Pin the platform so the example does not depend on the machine running the test.
  await page.goto(root + 'installation/?os=linux');
  const example = page.locator('.expressive-code pre:visible').first();
  await expect(example).toHaveAttribute('tabindex', '0');
  expect(await example.evaluate(pre => pre.scrollWidth > pre.clientWidth)).toBe(true);
  await page.getByRole('button', { name: 'Copy to clipboard' }).first().click();
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toContain('install.sh');
  const fedoraTab = page.getByRole('tab', { name: 'Fedora / RHEL' });
  await expect(fedoraTab).toBeVisible();
  await fedoraTab.click();
  await expect(fedoraTab).toHaveAttribute('aria-selected', 'true');
  await expect(page.getByRole('tabpanel').filter({ visible: true })).toContainText('sudo dnf install lasa');
  await page.goto(root + 'troubleshooting/');
  const table = page.locator('.sl-markdown-content table').first();
  await expect(table).toBeVisible();
  expect(await table.evaluate(element => element.scrollWidth > element.clientWidth)).toBe(true);
  await expect(table).toHaveAttribute('tabindex', '0');
  await table.focus();
  await page.keyboard.press('ArrowRight');
  await expect.poll(() => table.evaluate(element => element.scrollLeft)).toBeGreaterThan(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
});


test('motion improves feedback without preventing reduced-motion use', async ({ page, viewport }) => {
  test.skip(![390, 1440].includes(viewport!.width));
  await page.emulateMedia({ reducedMotion: 'no-preference' });
  await page.goto(root);
  const hero = page.locator('.lasa-hero-copy h1');
  await expect(hero).toBeVisible();
  expect(await hero.evaluate(el => getComputedStyle(el).animationName)).toContain('lasa-enter');
  await expect.poll(() => hero.evaluate(el => getComputedStyle(el).opacity)).toBe('1');
  await page.emulateMedia({ reducedMotion: 'reduce' });
  expect(await hero.evaluate(el => getComputedStyle(el).animationName)).not.toContain('lasa-enter');
  expect(await page.locator('html').evaluate(el => getComputedStyle(el).scrollBehavior)).toBe('auto');
  await page.getByRole('link', { name: 'Run your first scan', exact: true }).click();
  await expect(page).toHaveURL(root + 'installation/');
});
