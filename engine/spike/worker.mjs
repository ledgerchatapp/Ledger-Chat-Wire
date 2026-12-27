import { bench } from './bench.mjs';
self.onmessage = ({ data }) => bench(data).then((ok) => self.postMessage({ ok }), (e) => self.postMessage({ error: String(e?.message ?? e) }));
