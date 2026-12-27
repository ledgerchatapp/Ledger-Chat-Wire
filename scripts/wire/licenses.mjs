#!/usr/bin/env node
/**
 * What our message engine is made of (engine/licenses.json): every crate that ends up in the program that a browser or an
 * agent receives, with its version and its licence. Settings › About shows them when the build uses the engine
 * (scripts/oss-licenses.mjs), and the package of the agent carries the list with the engine.
 *
 *   node scripts/wire/licenses.mjs           writes engine/licenses.json from engine/Cargo.lock (it needs cargo)
 *   node scripts/wire/licenses.mjs --check   only says if it is up to date
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '../..'), file = path.join(root, 'engine/licenses.json');
const args = ['metadata', '--format-version', '1', '--locked', '--filter-platform', 'wasm32-unknown-unknown'];
const d = JSON.parse(execFileSync('cargo', args, { cwd: path.join(root, 'engine'), encoding: 'utf8', maxBuffer: 1 << 28, stdio: ['ignore', 'pipe', 'inherit'] }));
const of = new Map(d.packages.map((p) => [p.id, p])), deps = new Map(d.resolve.nodes.map((n) => [n.id, n.deps]));
const seen = new Set(), next = d.packages.filter((p) => p.name === 'wire-wasm').map((p) => p.id);
while (next.length) {
  const id = next.pop();
  if (seen.has(id)) continue;
  seen.add(id);
  // Not what only its tests or its build need.
  for (const x of deps.get(id)) if (x.dep_kinds.some((k) => k.kind === null)) next.push(x.pkg);
}
const ours = new Set(d.workspace_members);
const all = [...seen].filter((id) => !ours.has(id)).map((id) => of.get(id)).map((p) => [p.name, p.version, p.license ?? null]);
// In C, inside the crate sqlite-wasm-rs.
all.push(['SQLite', 'in sqlite-wasm-rs', 'Public domain'], ['SQLite3 Multiple Ciphers', 'in sqlite-wasm-rs', 'MIT']);
all.sort((a, b) => a[0].toLowerCase().localeCompare(b[0].toLowerCase(), 'en') || a[1].localeCompare(b[1], 'en', { numeric: true }));
const unknown = all.filter((x) => !x[2]);
if (unknown.length) { console.error(`without a licence: ${unknown.join(' ')}`); process.exit(1); }
const text = `[\n${all.map((x) => `  ${JSON.stringify(x)}`).join(',\n')}\n]\n`;
if (process.argv.includes('--check')) {
  if (!fs.existsSync(file) || fs.readFileSync(file, 'utf8').replace(/\r\n/g, '\n') !== text) { console.error('node scripts/wire/licenses.mjs has to be run again'); process.exit(1); }
} else fs.writeFileSync(file, text);
console.log(`${all.length} in the engine`);
