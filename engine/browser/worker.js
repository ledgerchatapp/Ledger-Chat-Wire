// Runs the laboratory and then reads every private file of the page, byte by byte, looking for what was written.
import init, { lab } from './pkg/wire_wasm.js';

async function* files(dir) {
  for await (const [name, h] of dir.entries()) {
    if (h.kind === 'directory') yield* files(h);
    else yield [name, h];
  }
}

try {
  const t = performance.now();
  await init();
  const loadMs = performance.now() - t;
  const out = JSON.parse(await lab('.wire-lab'));
  const wanted = new TextEncoder().encode(out.phrase);
  let bytes = 0;
  let readable = 0;
  let sqliteHeaders = 0;
  for await (const [, h] of files(await navigator.storage.getDirectory())) {
    let data;
    try { data = new Uint8Array(await (await h.getFile()).arrayBuffer()); } catch (e) { postMessage({ error: `a file could not be read: ${e}` }); throw e; }
    bytes += data.length;
    const text = new TextDecoder('latin1').decode(data);
    if (text.includes(out.phrase)) readable += 1;
    if (text.includes('SQLite format 3')) sqliteHeaders += 1;
  }
  postMessage({ ...out, loadMs: Math.round(loadMs), bytesOnDisk: bytes, filesWithThePhrase: readable, filesThatLookLikeSqlite: sqliteHeaders, wanted: wanted.length });
} catch (e) {
  // The stack of WebKit and Firefox does not say what happened: the message goes first.
  const said = String(e), where = e?.stack ?? '';
  postMessage({ error: where.startsWith(said) ? where : `${said}\n${where}` });
}
