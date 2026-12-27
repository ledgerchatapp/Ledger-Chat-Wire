// One order at a time, as the storage worker of the app would. `write` answers after each message is kept.
import init, { Store, prepare } from './pkg-store/wire_store_spike_wasm.js';
let store = null;
const orders = {
  async open({ folder, name, key }) { const t = performance.now(); await init(); await prepare(folder); store = new Store(name, key ?? undefined); return { ms: performance.now() - t, cipher: store.cipher(), memoryMB: null }; },
  // On a store already prepared: another key, or the same.
  reopen({ name, key }) { store?.free(); store = null; store = new Store(name, key ?? undefined); return true; },
  add({ from, count, body, each }) { const t = performance.now(); for (let i = from; i < from + count; i += each) store.add(i, Math.min(each, from + count - i), body); return (performance.now() - t) / count; },
  last({ chat, count }) { const t = performance.now(); const found = store.last(chat, count); return { ms: performance.now() - t, found }; },
  state() { return { count: store.count(), whole: store.whole() }; },
  close() { store?.free(); store = null; return true; },
  write({ from, body }) { for (let i = from; ; i += 1) { store.add(i, 1, body); self.postMessage({ kept: i }); } },
};
self.onmessage = async ({ data: { order, ...rest } }) => {
  try { self.postMessage({ ok: await orders[order](rest) }); } catch (e) { self.postMessage({ error: String(e?.message ?? e) }); }
};
