import { chromium } from '@playwright/test';
import { dirname, resolve } from 'node:path';
import { resolveSafePath, safeMkdir, safeReadFile } from './safe-fs.mjs';

const [record, width, output, theme = 'dark', offset = '0'] = process.argv.slice(2);
if (!record || !output) throw Error('Usage: terminal-screenshot.mjs RECORDING COLUMNS OUTPUT.png [light|dark] [SCROLL_OFFSET]');
const cols = Number(width);
if (!Number.isInteger(cols) || cols < 1) throw Error('Provide a positive terminal width');
const light = theme === 'light';
const background = light ? '#f7f8fc' : '#11151d';
const text = light ? '#202836' : '#dfe7f2';
const palette = {
  background, foreground: text, cursor: background,
  black: '#11151d', white: '#e8eff8', brightWhite: '#f9fbff',
  red: light ? '#a11a3b' : '#ff8299',
  green: light ? '#176144' : '#69d7ae',
  yellow: light ? '#745400' : '#f1c975',
  blue: light ? '#2855a2' : '#85aeff',
  magenta: light ? '#603db5' : '#bda5ff',
  cyan: light ? '#126574' : '#72d9df',
  brightRed: light ? '#a11a3b' : '#ff8299',
  brightGreen: light ? '#176144' : '#69d7ae',
  brightYellow: light ? '#745400' : '#f1c975',
  brightBlue: light ? '#2855a2' : '#85aeff',
  brightMagenta: light ? '#603db5' : '#bda5ff',
  brightCyan: light ? '#126574' : '#72d9df',
};
const xterm = process.env.LASA_XTERM_DIR || resolve('.build/ui-tools/node_modules/@xterm/xterm');
const safeOutput = resolveSafePath(output);
await safeMkdir(dirname(safeOutput));
const browser = await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROMIUM_PATH });
try {
  const page = await browser.newPage({ viewport: { width: Math.ceil(cols * 9.1 + 56), height: 780 } });
  await page.setContent(`<!doctype html><meta charset=utf-8><title>LASA terminal capture</title><style>
    html,body{margin:0;background:${background};color:${text}}
    header{border-bottom:1px solid ${light ? '#d7dce5' : '#303849'};font:600 13px system-ui;padding:12px 18px}
    #term{padding:12px 17px}
    </style><header>LASA · ${cols} columns</header><div id="term"></div>`);
  await page.addStyleTag({ path: xterm + '/css/xterm.css' });
  await page.addScriptTag({ path: xterm + '/lib/xterm.js' });
  await page.evaluate(async ({ capture, cols, palette, offset }) => {
    const Terminal = Reflect.get(window, 'Terminal');
    const terminal = new Terminal({ cols, rows: 37, theme: palette, fontSize: 14, lineHeight: 1.28,
      fontFamily: 'Menlo, monospace', scrollback: 100000, disableStdin: true, cursorInactiveStyle: 'none' });
    terminal.open(document.querySelector('#term'));
    await new Promise(resolve => terminal.write(capture, resolve));
    terminal.scrollToLine(offset);
  }, { capture: await safeReadFile(record, 'utf8'), cols, palette, offset: Number(offset) });
  await page.screenshot({ path: output, animations: 'disabled' });
} finally {
  await browser.close();
}
