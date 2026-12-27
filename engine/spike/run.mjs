// engine/spike/run.mjs: phase F0 of docs/plan/PROMPT_MOTOR_PROPIO_2026-12-27.md. Does the engine run in this browser, and at what cost?
//   node engine/spike/run.mjs build                        both providers for the browser (wasm32 target and wasm-bindgen 0.2.131)
//   BROWSER=webkit node engine/spike/run.mjs               runs them; it fails if a check fails or a limit of F0 is passed
//   SLOW=6 node engine/spike/run.mjs                       Chrome only: a processor six times slower, like a modest phone
// Needs playwright (npm install --no-save playwright). It serves the page with the script policy the app has in /chat.
// Not covered: a phone, storage, a network.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { brotliCompressSync, constants } from 'node:zlib';

const here = import.meta.dirname, engine = path.resolve(here, '..');
const PROVIDERS = ['rustcrypto', 'libcrux'];
/** F0 stops above these (part 8 of the plan). */
const LIMIT = { brotliMB: 4, startMs: 3000 };

if (process.argv[2] === 'build') {
  for (const p of PROVIDERS) {
    execFileSync('cargo', ['build', '--profile', 'spike', '--locked', '--target', 'wasm32-unknown-unknown', '-p', 'wire-spike-wasm', '--no-default-features', '--features', p], { cwd: engine, stdio: 'inherit' });
    execFileSync('wasm-bindgen', ['--target', 'web', '--no-typescript', '--out-dir', path.join(here, `pkg-${p}`), path.join(engine, 'target/wasm32-unknown-unknown/spike/wire_spike_wasm.wasm')], { stdio: 'inherit' });
  }
  process.exit(0);
}

const wasm = (p) => path.join(here, `pkg-${p}`, 'wire_spike_wasm_bg.wasm');
for (const p of PROVIDERS) if (!existsSync(wasm(p))) { console.error('Build it first: node engine/spike/run.mjs build'); process.exit(2); }
const weight = Object.fromEntries(PROVIDERS.map((p) => {
  const raw = readFileSync(wasm(p));
  return [p, { bytes: raw.length, brotli: brotliCompressSync(raw, { params: { [constants.BROTLI_PARAM_QUALITY]: 11, [constants.BROTLI_PARAM_SIZE_HINT]: raw.length } }).length, sha256: createHash('sha256').update(raw).digest('hex') }];
}));

const TYPES = { '.mjs': 'text/javascript', '.js': 'text/javascript', '.wasm': 'application/wasm' };
const POLICY = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'self' blob:; img-src data:; object-src 'none'; base-uri 'self'";
const server = http.createServer((q, r) => {
  const name = path.normalize(decodeURIComponent(new URL(q.url, 'http://x').pathname)), file = path.join(here, name);
  r.setHeader('content-security-policy', POLICY);
  if (name === '/') { r.setHeader('content-type', 'text/html'); return void r.end('<!doctype html><meta charset="utf-8"><title>F0</title><link rel="icon" href="data:,"><script type="module" src="./page.mjs"></script>'); }
  if (!file.startsWith(here + path.sep) || !TYPES[path.extname(file)] || !existsSync(file) || !statSync(file).isFile()) { r.statusCode = 404; return void r.end(); }
  r.setHeader('content-type', TYPES[path.extname(file)]); r.end(readFileSync(file));
});
await new Promise((ok) => server.listen(0, '127.0.0.1', ok));

const name = process.env.BROWSER || 'chromium', slow = Number(process.env.SLOW || 1);
const pw = await import('playwright');
const browser = await pw[name].launch({ executablePath: process.env.BROWSER_PATH || undefined });
const report = { browser: `${name} ${browser.version()}`, slow, policy: POLICY, weight, runs: [] };
let bad = 0;
const say = (ok, words) => { if (!ok) bad += 1; console.log(`${ok ? 'ok  ' : 'FAIL'} ${report.browser}${slow > 1 ? ` ×${slow}` : ''}: ${words}`); };
for (const p of PROVIDERS) {
  const page = await browser.newPage(); // A new page each time: nothing is warm.
  page.on('pageerror', (e) => console.log('     page error:', String(e).slice(0, 200)));
  page.on('console', (m) => { if (m.type() === 'error') console.log('     console:', m.text().slice(0, 200)); });
  await page.goto(`http://127.0.0.1:${server.address().port}/`);
  await page.waitForFunction('window.ready');
  // Slowing a page does not slow its workers, so that measure is taken in the page.
  if (slow > 1) await (await page.context().newCDPSession(page)).send('Emulation.setCPUThrottlingRate', { rate: slow });
  const run = await page.evaluate(([where, which]) => window[where](which).catch((e) => ({ error: String(e?.message ?? e) })), [slow > 1 ? 'inPage' : 'inWorker', p]);
  report.runs.push(run);
  if (run.error) { say(false, `${p}: ${run.error}`); await page.close(); continue; }
  const w = weight[p], start = run.ms.load + run.ms.firstChat;
  say(run.suite === 0x11 && run.provider === p, `${p}: two people write to each other with suite 0x${run.suite.toString(16).padStart(4, '0')}; a changed envelope is refused`);
  say(w.brotli <= LIMIT.brotliMB * 1024 * 1024 && start <= LIMIT.startMs, `${p}: ${(w.bytes / 1024).toFixed(0)} KB, ${(w.brotli / 1024).toFixed(0)} KB in brotli; ready in ${run.ms.load.toFixed(0)} ms and the first chat ${run.ms.firstChat.toFixed(0)} ms more`);
  console.log(`     ${p}: a message ${run.ms.write.toFixed(2)} ms to write, ${run.ms.read.toFixed(2)} to read; a group of 50 made in ${run.ms.group50.toFixed(0)} ms; ${run.memoryMB} MB; one text ${run.bytes.text} B, key package ${run.bytes.keyPackage} B`);
  await page.close();
}
await browser.close(); server.close();
writeFileSync(path.join(here, `report-${name}${slow > 1 ? `-x${slow}` : ''}.json`), JSON.stringify(report, null, 2) + '\n');
process.exit(bad ? 1 : 0);
