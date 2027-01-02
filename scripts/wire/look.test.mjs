/** node --test scripts/wire/look.test.mjs: that look.mjs sees what is wrong, and not only what is right. It needs openssl. */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import tls from 'node:tls';
import { hybrid, knock, look } from './look.mjs';

const open = [];
after(() => { for (const s of open) { s.closeAllConnections?.(); s.close(); } });
const on = (s) => new Promise((ok) => { open.push(s); s.listen(0, '127.0.0.1', () => ok(s.address().port)); });
/** What a server says first: its name with its size in front, thirty-two bytes and the hour. In two pieces, as the network may bring it. */
function server({ name = 'org.ledgerchat.wire', now = () => Date.now(), lets = (o) => !o || o === 'https://ledgerchat.org' } = {}) {
  const s = http.createServer((_, a) => a.end('hello'));
  s.on('upgrade', (q, socket) => {
    socket.on('error', () => {});
    if (!lets(q.headers.origin)) return socket.end('HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n');
    const hour = Buffer.alloc(8); hour.writeBigUInt64BE(BigInt(now()));
    const all = Buffer.concat([Buffer.from([1, name.length]), Buffer.from(name), Buffer.alloc(32, 7), hour]);
    const accept = createHash('sha1').update(`${q.headers['sec-websocket-key']}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: ${accept}\r\n\r\n`);
    socket.write(Buffer.concat([Buffer.from([0x82, all.length]), all.subarray(0, 20)]));
    setTimeout(() => socket.write(all.subarray(20)), 20);
  });
  return on(s);
}
const good = async (port) => (await look(`ws://127.0.0.1:${port}/`)).map(([ok]) => ok);

test('a server that is as it should be', async () => assert.deepEqual(await good(await server()), [true, true, true]));
test('another name', async () => assert.deepEqual(await good(await server({ name: 'org.somebody.else' })), [false, true, true]));
test('a clock that is an hour late', async () => assert.deepEqual(await good(await server({ now: () => Date.now() - 3_600_000 })), [true, false, true]));
test('any page comes in', async () => assert.deepEqual(await good(await server({ lets: () => true })), [true, true, false]));
test('something that is not a message server', async () => assert.deepEqual(await good(await on(http.createServer((_, a) => a.end('hello')))), [false, false]));
test('nobody there', async () => assert.ok((await knock('ws://127.0.0.1:1/', undefined, 2_000)).error));

test('how the connection is closed', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'look-'));
  const [key, cert] = ['k.pem', 'c.pem'].map((f) => path.join(dir, f));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', key, '-out', cert], { stdio: 'ignore' });
  const pem = { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
  const ca = { ca: pem.cert };
  for (const [ecdhCurve, want] of [['X25519MLKEM768:X25519', 'yes'], ['X25519', 'no']]) {
    const port = await on(tls.createServer({ ...pem, ecdhCurve }));
    assert.equal(await hybrid('localhost', port, 5_000, ca), want, ecdhCurve);
  }
  fs.rmSync(dir, { recursive: true });
});
