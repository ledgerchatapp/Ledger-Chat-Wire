/**
 * node scripts/wire/new-log-key.mjs <folder outside the repository>
 *
 * Makes the key that signs the log of accounts (docs/protocol/WIRE_SPEC.md, section 12), in two files that only you can read:
 *   log.private.hex  the value of WIRE_LOG_KEY, in the message server. Secret
 *   log.public.hex   what the app carries, to check what the server says. It has to come with the app: if the server gave it, it
 *                    would prove nothing
 * It prints neither of them. It needs nothing but Node.js.
 *
 * It is not changed like a password. A device that is given another key forgets all that it had seen of the log.
 */
import { generateKeyPairSync } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const hex = (b64) => Buffer.from(b64, 'base64url').toString('hex');
export function newLogKey() {
  const { d, x } = generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' });
  return { secret: hex(d), open: hex(x) };
}

if (process.argv[1]?.endsWith('new-log-key.mjs')) {
  const folder = process.argv[2] && path.resolve(process.argv[2]);
  const root = path.resolve(import.meta.dirname, '../..');
  if (!folder || folder === root || folder.startsWith(root + path.sep)) {
    console.error('Say a folder outside the repository: node scripts/wire/new-log-key.mjs ../wire-keys');
    process.exit(1);
  }
  const { secret, open } = newLogKey();
  fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
  // Never over one that is there.
  for (const [name, value] of [['log.private.hex', secret], ['log.public.hex', open]]) {
    fs.writeFileSync(path.join(folder, name), value, { mode: 0o600, flag: 'wx' });
  }
  console.log(`Made in ${folder}. Delete log.private.hex once it is in its place.`);
}
