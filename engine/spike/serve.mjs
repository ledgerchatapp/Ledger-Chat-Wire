// engine/spike/serve.mjs: the pages of F0, with the script policy the app has in /chat.
import { existsSync, readFileSync, statSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';

const here = import.meta.dirname;
const TYPES = { '.mjs': 'text/javascript', '.js': 'text/javascript', '.wasm': 'application/wasm' };
export const POLICY = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'self' blob:; img-src data:; object-src 'none'; base-uri 'self'";

/** `script`: what the page loads. Answers its address and how to close it. */
export async function serve(script) {
  const server = http.createServer((q, r) => {
    const name = path.normalize(decodeURIComponent(new URL(q.url, 'http://x').pathname)), file = path.join(here, name);
    r.setHeader('content-security-policy', POLICY);
    if (name === '/') { r.setHeader('content-type', 'text/html'); return void r.end(`<!doctype html><meta charset="utf-8"><title>F0</title><link rel="icon" href="data:,"><script type="module" src="./${script}"></script>`); }
    if (!file.startsWith(here + path.sep) || !TYPES[path.extname(file)] || !existsSync(file) || !statSync(file).isFile()) { r.statusCode = 404; return void r.end(); }
    r.setHeader('content-type', TYPES[path.extname(file)]); r.end(readFileSync(file));
  });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  return { url: `http://127.0.0.1:${server.address().port}/`, close: () => server.close() };
}
