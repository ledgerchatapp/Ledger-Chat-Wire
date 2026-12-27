// What F0 asks of the storage (task 3). It runs in the page; store-run.mjs says whether it is enough.
const worker = () => {
  const w = new Worker('./store-worker.mjs', { type: 'module' });
  const ask = (order, rest = {}) => new Promise((ok, no) => {
    w.onmessage = ({ data }) => ('error' in data ? no(new Error(data.error)) : ok(data.ok));
    w.onerror = (e) => no(new Error(e.message || 'the worker did not start'));
    w.postMessage({ order, ...rest });
  });
  return { ask, w, end: () => w.terminate() };
};
const refused = (p) => p.then(() => false, (e) => String(e.message).slice(0, 120));
const wait = (ms) => new Promise((ok) => setTimeout(ok, ms));
/** The files have an owner until the browser lets go of them, which after ending a worker is not at once. */
const open = async (what) => {
  for (let i = 0; ; i += 1) { const a = worker(); try { return { ...a, opened: await a.ask('open', what) }; } catch (e) { a.end(); if (i === 40 || !/access handle|NoModification|InvalidState|createSync/i.test(e.message)) throw e; await wait(50); } }
};

const files = async (folder) => {
  const out = [], walk = async (dir) => { for await (const h of dir.values()) h.kind === 'directory' ? await walk(h) : out.push(h); };
  await walk(await (await navigator.storage.getDirectory()).getDirectoryHandle(folder));
  return out;
};
const bytesOf = async (h) => new Uint8Array(await (await h.getFile()).arrayBuffer());
const has = (bytes, words) => {
  const w = new TextEncoder().encode(words);
  for (let i = bytes.indexOf(w[0]); i !== -1; i = bytes.indexOf(w[0], i + 1)) if (w.every((b, j) => bytes[i + j] === b)) return true;
  return false;
};
/** What someone with the disk would find. */
const search = async (folder, words) => {
  let bytes = 0; const found = [];
  for (const h of await files(folder)) { const b = await bytesOf(h); bytes += b.length; for (const w of words) if (has(b, w)) found.push(w); }
  return { bytes, found: [...new Set(found)] };
};

const PHRASE = 'nos vemos a las nueve en la plaza', HEADER = 'SQLite format 3', TABLE = 'CREATE TABLE messages';
const BODY = `${PHRASE}, y trae el cuaderno azul que te dejé ayer`;

window.store = async ({ many }) => {
  const root = await navigator.storage.getDirectory();
  for await (const name of root.keys()) await root.removeEntry(name, { recursive: true });
  const key = crypto.getRandomValues(new Uint8Array(32)), other = crypto.getRandomValues(new Uint8Array(32));
  const out = {}, main = { folder: 'f0-sealed', name: 'history.db', key };

  // 1. Many messages, then one by one, then what opening a chat reads.
  let a = await open(main);
  out.cipher = a.opened.cipher; out.firstOpenMs = a.opened.ms;
  out.bulkMs = await a.ask('add', { from: 0, count: many, body: BODY, each: 500 });
  out.oneMs = await a.ask('add', { from: many, count: 100, body: BODY, each: 1 });
  const total = many + 100;
  const read = await a.ask('last', { chat: 7, count: 50 });
  out.readMs = read.ms; out.readRight = read.found.length === Math.min(50, total / 50) && read.found.every((t) => t.endsWith(BODY));

  // 2. Another tab at the same time.
  const b = worker(); out.secondTab = await refused(b.ask('open', main)); b.end();
  out.afterSecondTab = await a.ask('state');

  // 3. Other keys. None may open it, and none may harm it.
  out.otherKey = await refused(a.ask('reopen', { name: 'history.db', key: other }));
  out.noKey = await refused(a.ask('reopen', { name: 'history.db' }));
  out.shortKey = await refused(a.ask('reopen', { name: 'history.db', key: key.slice(0, 31) }));
  await a.ask('reopen', { name: 'history.db', key });
  out.afterKeys = await a.ask('state');
  await a.ask('close'); a.end();

  // 4. A new start, as when the app is opened.
  a = await open(main); out.openMs = a.opened.ms; out.kept = (await a.ask('state')).count === total; await a.ask('close'); a.end();

  // 5. The disk. The same without a key has to be found, or the search is worth nothing.
  out.disk = await search(main.folder, [PHRASE, HEADER, TABLE]);
  const plain = { folder: 'f0-open', name: 'history.db' };
  a = await open(plain); await a.ask('add', { from: 0, count: 500, body: BODY, each: 500 }); await a.ask('close'); a.end();
  out.diskWithoutKey = await search(plain.folder, [PHRASE, HEADER, TABLE]);

  // 6. Somebody changes one byte on the disk. The place: the middle of the largest file.
  const sizes = await Promise.all((await files(main.folder)).map(async (h) => ({ h, size: (await h.getFile()).size })));
  const { h, size } = sizes.sort((x, y) => y.size - x.size)[0], at = Math.floor(size / 2);
  const old = (await bytesOf(h))[at];
  const blob = new Blob([`onmessage = async ({ data: { folder, name, at, byte } }) => { const find = async (d) => { for await (const h of d.values()) { if (h.kind === 'directory') { const f = await find(h); if (f) return f; } else if (h.name === name) return h; } }; try { const h = await find(await (await navigator.storage.getDirectory()).getDirectoryHandle(folder)); const f = await h.createSyncAccessHandle(); f.write(new Uint8Array([byte]), { at }); f.flush(); f.close(); postMessage('done'); } catch (e) { postMessage(String(e)); } };`], { type: 'text/javascript' });
  const w = new Worker(URL.createObjectURL(blob));
  out.changed = await new Promise((ok, no) => { w.onmessage = (e) => ok(e.data); w.onerror = (e) => no(new Error(e.message)); w.postMessage({ folder: main.folder, name: h.name, at, byte: old ^ 1 }); }); w.terminate();
  out.changedByte = await refused((async () => { const c = await open(main); try { const s = await c.ask('state'); if (s.whole !== 'ok' || s.count !== total) throw new Error(`integrity_check: ${s.whole}`); } finally { c.end(); } })());
  return out;
};
/** 7. The browser dies while it writes (store-run.mjs kills it). `window.kept` hears each message that was answered as kept. */
const cut = (key) => ({ folder: 'f0-cut', name: 'history.db', key: new Uint8Array(key) });
window.writing = async ({ key, from }) => {
  const a = await open(cut(key));
  a.w.onmessage = ({ data }) => { if ('kept' in data) window.kept(data.kept); else if (data.error) window.kept(data.error); };
  a.w.postMessage({ order: 'write', from, body: BODY });
};
window.afterDeath = async ({ key }) => {
  const disk = await search('f0-cut', [PHRASE, HEADER, TABLE]), a = await open(cut(key)), s = await a.ask('state');
  await a.ask('close'); a.end();
  return { found: disk.found, ...s };
};
window.ready = true;
