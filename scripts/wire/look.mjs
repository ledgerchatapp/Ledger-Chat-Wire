/**
 * node scripts/wire/look.mjs wss://wire.ledgerchat.org
 *
 * Looks at a message server from outside, as a phone would, and changes nothing: whether it greets with its name and with the right
 * hour, whether a page of somebody else stays out, whether its counters are out of reach, and whether the connection is closed against
 * whoever records it today to open it one day with a quantum computer (X25519MLKEM768).
 */
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';

const HYBRID = 'X25519MLKEM768';
const WAIT = 15_000;

/** Opens the connection as a page of `origin`. What the server says first, or the number that it refuses with. */
export function knock(url, origin, ms = WAIT) {
  const u = new URL(url), web = u.protocol === 'wss:' ? https : http;
  return new Promise((done) => {
    const r = web.request({
      host: u.hostname, port: u.port || (web === https ? 443 : 80), path: u.pathname,
      headers: { connection: 'Upgrade', upgrade: 'websocket', 'sec-websocket-version': '13', 'sec-websocket-key': 'bGVkZ2VyIGNoYXQgd2lyZQ==', ...(origin && { origin }) },
    });
    const end = (v) => { clearTimeout(late); r.destroy(); done(v); };
    const late = setTimeout(() => end({ error: 'nothing in fifteen seconds' }), ms);
    r.on('error', (e) => end({ error: e.code ?? e.message }));
    r.on('response', (a) => end({ status: a.statusCode }));
    r.on('upgrade', (_, socket, head) => {
      let all = head;
      const look = () => {
        // One whole message in one frame, which the server does not mask: a byte of kind, its size, and what it says.
        if (all.length < 2) return;
        const long = all[1] === 126, size = long ? (all.length < 4 ? Infinity : all.readUInt16BE(2)) : all[1], from = long ? 4 : 2;
        if (all.length >= from + size) { socket.destroy(); end({ said: all.subarray(from, from + size) }); }
      };
      socket.on('error', () => {});
      socket.on('data', (d) => { all = Buffer.concat([all, d]); look(); });
      look();
    });
    r.end();
  });
}

/** What both sides agree to close the connection with, offering only the hybrid one. */
export function hybrid(host, port = 443, ms = WAIT, more = {}) {
  return new Promise((done) => {
    const end = (v) => { s?.destroy(); done(v); };
    let s;
    try { s = tls.connect({ host, port, servername: host, ecdhCurve: HYBRID, minVersion: 'TLSv1.3', timeout: ms, ...more }); } catch { return end('unknown'); }
    s.on('secureConnect', () => end('yes'));
    s.on('timeout', () => end('no'));
    s.on('error', () => end('no'));
  });
}

/** Each line: what was looked at, and whether it is as it should be. `null`, if this computer cannot tell. */
export async function look(url, { name = 'org.ledgerchat.wire', now = Date.now } = {}) {
  const u = new URL(url), out = [];
  const say = (ok, what) => out.push([ok, what]);
  const hi = await knock(url, 'https://ledgerchat.org');
  const said = hi.said;
  say(Boolean(said?.includes(name)), said ? `it greets as ${name}` : `it does not greet: ${hi.error ?? hi.status}`);
  if (said && said.length >= 8) {
    // The hour is the last thing in the greeting (WIRE_SPEC.md, section 7), in milliseconds.
    const away = Math.abs(Number(said.readBigUInt64BE(said.length - 8)) - now());
    say(away < 60_000, `its clock is ${Math.round(away / 1000)} s away from the one here`);
  }
  const page = await knock(url, 'https://example.com');
  say(page.status === 403, `a page of somebody else ${page.status === 403 ? 'stays out' : 'is not refused'}`);
  if (u.protocol === 'wss:') {
    const inside = await knock(`ws://${u.hostname}:9464/`, undefined, 4_000);
    say(Boolean(inside.error), `its counters are ${inside.error ? 'out of reach' : 'IN SIGHT'}`);
    const h = await hybrid(u.hostname, Number(u.port || 443));
    say(h === 'unknown' ? null : h === 'yes', h === 'unknown' ? `this Node.js does not know ${HYBRID}: try with a newer one` : `the connection ${h === 'yes' ? 'closes' : 'DOES NOT close'} with ${HYBRID}`);
  }
  return out;
}

if (process.argv[1]?.endsWith('look.mjs')) {
  const url = process.argv[2];
  if (!/^wss?:\/\//.test(url ?? '')) { console.error('Say which: node scripts/wire/look.mjs wss://wire.ledgerchat.org'); process.exit(1); }
  const all = await look(url);
  for (const [ok, what] of all) console.log(`${ok === null ? '  ?   ' : ok ? '  good' : '  BAD '}  ${what}`);
  process.exitCode = all.some(([ok]) => ok === false) ? 1 : 0;
}
