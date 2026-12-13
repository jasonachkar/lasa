import { chromium } from '@playwright/test';
import { dirname, basename } from 'node:path';
import { resolveSafePath, safeMkdir, safeReadFile } from './safe-fs.mjs';

const [output, ...paths] = process.argv.slice(2);
if (!output || !paths.length) throw Error('Usage: contact-sheet.mjs OUTPUT.png SCREENSHOT.png ...');
const safeOutput = resolveSafePath(output);
await safeMkdir(dirname(safeOutput));
const sources = await Promise.all(paths.map(async path => ({
  label: basename(path),
  url: 'data:image/png;base64,' + (await safeReadFile(path)).toString('base64'),
})));
const browser = await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROMIUM_PATH });
try {
  const page = await browser.newPage({ viewport: { width: 1300, height: 820 } });
  await page.setContent(`<!doctype html><meta charset="utf-8"><style>
    body{margin:12px;display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;background:#e7eaf0;color:#192336;font:13px system-ui}
    figure{margin:0;background:#fff;border-radius:6px;overflow:hidden;display:flex;flex-direction:column}
    img{width:100%;height:500px;object-fit:contain;object-position:top;background:#c1c8d5}
    figcaption{padding:8px;overflow-wrap:anywhere}
  </style>`);
  await page.evaluate(sources => {
    for (const source of sources) {
      const figure = document.createElement('figure');
      const img = document.createElement('img');
      const caption = document.createElement('figcaption');
      img.src = source.url;
      caption.textContent = source.label;
      figure.append(img, caption);
      document.body.append(figure);
    }
    return Promise.all([...document.images].map(image => image.decode()));
  }, sources);
  await page.screenshot({ path: output, fullPage: true });
} finally {
  await browser.close();
}
