#!/usr/bin/env node
// Opens the laboratory in a real browser: BROWSER=chromium|firefox|webkit node run.mjs
// Fails if a message does not arrive, if the files can be read, or if the engine is heavier than it may be.
import http from 'node:http';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { brotliCompressSync, constants } from 'node:zlib';
import { extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('.', import.meta.url));
const playwright = await import(process.env.PLAYWRIGHT_CORE ?? 'playwright');
const browserName = process.env.BROWSER ?? 'chromium';
const MAX_BROTLI = 2.5e6;
const types = { '.html': 'text/html', '.js': 'text/javascript', '.wasm': 'application/wasm' };

const server = http.createServer(async (req, res) => {
  const path = new URL(req.url, 'http://x').pathname;
  try {
    const body = await readFile(join(here, path === '/' ? 'index.html' : path.replaceAll('..', '')));
    res.writeHead(200, {
      'content-type': types[extname(path)] ?? 'text/html',
      // What the app sends: WebAssembly may run, and nothing else that is made from text.
      'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; worker-src 'self'",
    }).end(body);
  } catch { res.writeHead(404).end(); }
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));

const wasm = await readFile(join(here, 'pkg/wire_wasm_bg.wasm'));
const brotli = brotliCompressSync(wasm, { params: { [constants.BROTLI_PARAM_QUALITY]: 9 } }).length;
// With a profile on the disk. Without one it is a private window, and there WebKit gives a page no private files.
const profile = await mkdtemp(join(tmpdir(), 'wire-lab-'));
const browser = await playwright[browserName].launchPersistentContext(profile, process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {});
const page = await browser.newPage();
page.on('console', (m) => console.error(`[page] ${m.text()}`));
await page.goto(`http://127.0.0.1:${server.address().port}/`);
const out = await Promise.race([
  page.evaluate(() => window.result),
  new Promise((r) => setTimeout(() => r({ error: 'nothing after three minutes' }), 180_000).unref()),
]);
const version = browser.browser()?.version() ?? '';
await browser.close();
await rm(profile, { recursive: true, force: true });
server.close();

console.log(`### ${browserName} ${version}\n\n| | |\n|---|---:|`);
for (const [k, v] of Object.entries({ wasmBytes: wasm.length, brotliBytes: brotli, ...out })) console.log(`| ${k} | ${v} |`);
const wrong = [
  out.error && `it failed: ${out.error}`,
  !out.error && out.received !== 100 && 'messages are missing',
  !out.error && out.kept !== 100 && 'messages are missing after opening again',
  !out.error && out.members !== 25 && 'somebody did not come into the group',
  !out.error && out.filesWithThePhrase !== 0 && 'what was written can be read in the files',
  !out.error && out.filesThatLookLikeSqlite !== 0 && 'the files look like an open database',
  !out.error && !(out.bytesOnDisk > 100_000) && 'there is nothing in the files: the search looked at nothing',
  !out.error && !out.wrongKeyRefused && 'it opens with another key',
  brotli > MAX_BROTLI && `the engine weighs ${brotli} bytes, and may weigh ${MAX_BROTLI}`,
].filter(Boolean);
if (wrong.length) { console.log(`\n**Failed:** ${wrong.join('; ')}`); process.exit(1); }
