// What F0 measures, in a worker (where the engine will live) or in the page. The clock is the browser's.
const ms = (since) => Math.round((performance.now() - since) * 100) / 100;

export async function bench(provider) {
  const start = performance.now();
  const engine = await import(`./pkg-${provider}/wire_spike_wasm.js`);
  await engine.default();
  const loaded = ms(start);
  let at = performance.now();
  const chat = new engine.Chat(); // Two people, texts both ways, and what has to be refused. It throws if anything is not as it should.
  const first = ms(at);
  const [suite, keyPackage, creation, text] = chat.sizes();
  const many = 1000;
  chat.write(50); chat.read(); // The first ones pay for the compiler.
  at = performance.now(); chat.write(many); const write = ms(at) / many;
  at = performance.now(); const read = chat.read(); const each = ms(at) / many;
  if (read !== many) throw new Error(`Bruno read ${read} of ${many}`);
  at = performance.now(); const group = engine.make_group(50); const group50 = ms(at);
  const memory = Math.round((await engine.default()).memory.buffer.byteLength / 1024 / 1024);
  return { provider: engine.provider_name(), suite, bytes: { keyPackage, creation, text, group50: [...group] }, ms: { load: loaded, firstChat: first, write, read: each, group50 }, memoryMB: memory };
}
