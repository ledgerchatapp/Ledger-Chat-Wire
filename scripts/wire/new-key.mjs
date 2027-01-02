/**
 * node scripts/wire/new-key.mjs <folder outside the repository>
 *
 * Makes the key that signs the tokens of our message server, in two files that only you can read:
 *   private.jwk.json  the value of WIRE_JWT_PRIVATE_JWK, in the web app
 *   public.jwks.json  the value of WIRE_TOKEN_KEYS, in the message server. With a second argument, the public.jwks.json
 *                     that is in use, it carries both keys: that is how one is changed for another without a cut.
 * It prints neither of them. It needs nothing but Node.js: scripts/wire/deploy.mjs, in Ledger-Chat, runs it before anything is installed.
 */
import { generateKeyPairSync } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export async function newKey(inUse, now = Date.now()) {
  const { kty, crv, x, y, d } = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ format: 'jwk' });
  const kid = `wire-${now}`;
  const old = inUse?.keys ?? [];
  if (old.some((k) => 'd' in k)) throw new Error('that file has a private key');
  return { secret: { kty, crv, x, y, d, kid }, open: { keys: [{ kty, crv, x, y, kid }, ...old] } };
}

/** Never over one that is there. */
export function keepKey(folder, { secret, open }) {
  fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
  for (const [name, value] of [['private.jwk.json', secret], ['public.jwks.json', open]]) {
    fs.writeFileSync(path.join(folder, name), JSON.stringify(value), { mode: 0o600, flag: 'wx' });
  }
}

if (process.argv[1]?.endsWith('new-key.mjs')) {
  const folder = process.argv[2] && path.resolve(process.argv[2]);
  const root = path.resolve(import.meta.dirname, '../..');
  if (!folder || folder === root || folder.startsWith(root + path.sep)) {
    console.error('Say a folder outside the repository: node scripts/wire/new-key.mjs ../wire-keys');
    process.exit(1);
  }
  const key = await newKey(process.argv[3] && JSON.parse(fs.readFileSync(process.argv[3], 'utf8')));
  keepKey(folder, key);
  console.log(`Made ${key.secret.kid} in ${folder}. Delete private.jwk.json once it is in its place.`);
}
