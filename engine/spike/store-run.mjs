// engine/spike/store-run.mjs: F0, task 3. An encrypted SQLite in the private files of the browser: what it costs and whether it can be trusted.
//   node engine/spike/store-run.mjs build
//   BROWSER=webkit node engine/spike/store-run.mjs     (WebKit on Linux has no private files for a page: use a Mac)
// Not covered: a phone, the power going (what was handed to the system and not yet to the disk) and a disk that is full.
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { brotliCompressSync, constants } from 'node:zlib';
import { serve } from './serve.mjs';

const here = import.meta.dirname, engine = path.resolve(here, '..');
if (process.argv[2] === 'build') {
  execFileSync('cargo', ['build', '--profile', 'spike', '--locked', '--target', 'wasm32-unknown-unknown', '-p', 'wire-store-spike-wasm'], { cwd: engine, stdio: 'inherit' });
  execFileSync('wasm-bindgen', ['--target', 'web', '--no-typescript', '--out-dir', path.join(here, 'pkg-store'), path.join(engine, 'target/wasm32-unknown-unknown/spike/wire_store_spike_wasm.wasm')], { stdio: 'inherit' });
  process.exit(0);
}
const raw = readFileSync(path.join(here, 'pkg-store/wire_store_spike_wasm_bg.wasm'));
const brotli = brotliCompressSync(raw, { params: { [constants.BROTLI_PARAM_QUALITY]: 11, [constants.BROTLI_PARAM_SIZE_HINT]: raw.length } }).length;

const site = await serve('store-page.mjs'), name = process.env.BROWSER || 'chromium', pw = await import('playwright');
const executablePath = process.env.BROWSER_PATH || undefined;
// Always with a profile on the disk: in a private window WebKit has no private files for a page, and says it "failed for an unknown reason".
const profiles = [], profile = () => { const dir = mkdtempSync(path.join(os.tmpdir(), 'wire-f0-')); profiles.push(dir); return dir; };
const start = (dir) => pw[name].launchPersistentContext(dir, { executablePath });
const ready = async (page) => {
  page.on('pageerror', (e) => console.log('     page error:', String(e).slice(0, 200)));
  await page.goto(site.url); await page.waitForFunction('window.ready');
  return page;
};
const MANY = Number(process.env.MANY || 20_000), CUTS = Number(process.env.CUTS || 20);
const first = await start(profile()), who = `${name} ${first.browser()?.version() ?? ''}`.trim();
let page = await ready(await first.newPage());
const r = await page.evaluate((w) => window.store(w).catch((e) => ({ error: `${e?.message ?? e}` })), { many: MANY });
await first.close();

// The whole browser is killed, and not only the worker: Chrome lets a worker that was ended go on for a while, and then nothing is
// lost whatever the code does. The same profile is opened again afterwards.
const key = [...randomBytes(32)], dir = profile(), cuts = [];
const processes = () => execFileSync('ps', ['-axww', '-o', 'pid=,args='], { encoding: 'utf8', maxBuffer: 1e8 }).split('\n').filter((l) => l.includes(dir)).map((l) => Number(l.trim().split(' ')[0]));
for (let i = 0, next = 0; i < CUTS && !r.error; i += 1) {
  let c = await start(dir), heard = next - 1, wrong = '';
  await c.exposeFunction('kept', (n) => { if (typeof n === 'number') heard = n; else wrong = n; });
  page = await ready(await c.newPage());
  const mine = processes(); // Looked up before: it takes longer than writing a message.
  await page.evaluate((w) => window.writing(w), { key, from: next });
  await new Promise((ok) => setTimeout(ok, 60 + Math.random() * 250));
  let killed = 0;
  for (const pid of mine) try { process.kill(pid, 'SIGKILL'); killed += 1; } catch { /* it went with another */ }
  await c.close().catch(() => {});
  await new Promise((ok) => setTimeout(ok, 100)); // What it had already said is still on its way.
  const said = heard + 1;
  c = await start(dir); page = await ready(await c.newPage());
  const s = await page.evaluate((w) => window.afterDeath(w).catch((e) => ({ found: [], count: 0, whole: `${e?.message ?? e}` })), { key });
  cuts.push({ killed, wrote: said - next, lost: Math.max(0, said - s.count), whole: wrong || s.whole, found: s.found });
  next = s.count; await c.close();
}
for (const d of profiles) rmSync(d, { recursive: true, force: true });
site.close();
writeFileSync(path.join(here, `report-store-${name}.json`), JSON.stringify({ browser: who, bytes: raw.length, brotli, many: MANY, ...r, cuts }, null, 2) + '\n');
let bad = 0;
const say = (ok, words) => { if (!ok) bad += 1; console.log(`${ok ? 'ok  ' : 'FAIL'} ${who}: ${words}`); };
if (r.error) { say(false, r.error); process.exit(1); }
const wrote = cuts.reduce((n, c) => n + c.wrote, 0), lost = cuts.reduce((n, c) => n + c.lost, 0), readable = [...r.disk.found, ...cuts.flatMap((c) => c.found)];
say(r.disk.bytes > 0 && !readable.length, `nothing readable in ${(r.disk.bytes / 1e6).toFixed(1)} MB of files, nor in what a write cut half way leaves (${readable.join(', ') || r.cipher})`);
say(r.diskWithoutKey.found.length === 3, 'the same search finds the text, the table and the header when there is no key');
say(!!(r.otherKey && r.noKey && r.shortKey) && r.afterKeys.count === MANY + 100 && r.afterKeys.whole === 'ok', `another key, no key and a short key are refused, and do no harm (${r.otherKey})`);
say(!!r.secondTab && r.afterSecondTab.whole === 'ok', `a second tab is refused, and the first goes on (${r.secondTab})`);
say(wrote > 0 && lost === 0 && cuts.every((c) => c.killed && c.whole === 'ok'), `the browser killed ${cuts.length} times while it wrote: ${wrote} messages answered as kept, ${lost} lost${cuts.map((c) => c.whole).filter((w) => w !== 'ok').slice(0, 2).map((w) => `; ${w}`).join('')}`);
say(r.changed === 'done' && !!r.changedByte, `one byte changed on the disk is noticed (${r.changedByte})`);
say(r.readRight && r.kept, `${MANY} messages: ${r.bulkMs.toFixed(3)} ms each in groups of 500, ${r.oneMs.toFixed(1)} ms one by one; the last 50 of a chat in ${r.readMs.toFixed(1)} ms; opening, ${r.openMs.toFixed(0)} ms`);
console.log(`     ${(raw.length / 1024).toFixed(0)} KB, ${(brotli / 1024).toFixed(0)} KB in brotli`);
process.exit(bad ? 1 : 0);
