import { bench } from './bench.mjs';
window.inPage = bench;
window.inWorker = (provider) => new Promise((ok, no) => {
  const worker = new Worker('./worker.mjs', { type: 'module' });
  worker.onmessage = ({ data }) => { worker.terminate(); if (data.error) no(new Error(data.error)); else ok(data.ok); };
  worker.onerror = (e) => no(new Error(e.message || 'the worker did not start'));
  worker.postMessage(provider);
});
window.ready = true;
