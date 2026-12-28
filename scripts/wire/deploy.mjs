#!/usr/bin/env node
/**
 * Our own message server on fly.io, whole, with one order and from the operator's computer:
 *
 *   node scripts/wire/deploy.mjs           the first time it makes everything; after that it puts the new version
 *   node scripts/wire/deploy.mjs --check   changes nothing: says what is there and whether the server answers
 *   node scripts/wire/deploy.mjs --test-copy https://…   the same, and also the pages of a test copy of the app can connect
 *                                          (docs/wire/COPIA_DE_PRUEBA.md). Without it, the next time they no longer can
 *
 * It needs Node.js 22 and `fly` with the session open, and nothing installed in the repository. It says what it is going to make
 * and what it costs, and does nothing until the operator writes SI. It can be cut and run again: it goes on from where it was.
 * It prints no key, password or address of the database. It speaks Spanish, as the guides for the operator (docs/wire).
 */
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline/promises';
import { keepKey, newKey } from './new-key.mjs';

const root = path.resolve(import.meta.dirname, '../..');
export const APP = 'ledgerchat-wire', DB = `${APP}-db`, OLD = 'ledgerchat-xmtp', REGION = 'fra', PLAN = 'dev-256';
const HOST = process.env.WIRE_HOST ?? `wss://${APP}.fly.dev/`;
const KEYS = process.env.WIRE_KEYS_FOLDER ?? path.join(os.homedir(), 'ledgerchat-wire-keys');
const looking = process.argv.includes('--check');
const CONFIG = path.join(root, 'infra/wire/fly.toml');
/** What --name says, or nothing. */
const option = (name) => { const i = process.argv.indexOf(name); return i < 0 ? undefined : process.argv[i + 1] ?? ''; };

class Stop extends Error {}
const stop = (text) => { throw new Stop(text); };
/** Which pages may connect, for this deployment alone. The ones of ledgerchat.org always; those of a test copy, if it is said. */
function pagesOf(copy) {
  if (copy === undefined) return [];
  let u;
  try { u = new URL(copy); } catch { u = null; }
  if (!u || u.protocol !== 'https:' || u.origin !== copy.replace(/\/$/, '')) {
    stop('Detrás de --test-copy va la dirección de la copia de prueba, y nada más: https://…');
  }
  const ours = /WIRE_ORIGINS = "([^"]+)"/.exec(fs.readFileSync(CONFIG, 'utf8'))[1];
  return ['--env', `WIRE_ORIGINS=${ours},${u.origin}`];
}
const say = (text = '') => console.log(text);

/** `fly`, wherever its installer left it. A test puts its own with FLY, as a program of Node.js. */
function findFly() {
  if (process.env.FLY) return [process.execPath, process.env.FLY];
  const own = path.join(os.homedir(), '.fly', 'bin');
  for (const name of ['fly', 'flyctl', path.join(own, 'fly'), path.join(own, 'flyctl')]) {
    if (spawnSync(name, ['version'], { stdio: 'ignore' }).status === 0) return [name];
  }
  return stop('No encuentro «fly» en este ordenador. Instálalo desde https://fly.io/docs/flyctl/install/ y abre otra ventana.');
}
let command;
/** What it answers. Its complaints go to the screen, and what it prints does not: it can carry a password. */
function ask(args, { input, quiet = false } = {}) {
  const r = spawnSync(command[0], [...command.slice(1), ...args], { encoding: 'utf8', input: input ?? '', stdio: ['pipe', 'pipe', quiet ? 'pipe' : 'inherit'], maxBuffer: 1 << 26 });
  return { ok: r.status === 0, out: r.stdout ?? '' };
}
function must(args, what, o) {
  const r = ask(args, o);
  if (!r.ok) stop(`No se ha podido ${what}. Arriba está lo que dice fly.io. Al arreglarlo, repite la misma orden: sigue donde estaba.`);
  return r.out;
}
const show = (args) => spawnSync(command[0], [...command.slice(1), ...args], { stdio: 'inherit' }).status === 0;
function json(args, what) {
  try { return JSON.parse(must([...args, '--json'], what)) ?? []; } catch (e) { if (e instanceof Stop) throw e; return stop(`fly.io ha contestado algo que no entiendo al ${what}. Actualízalo con «fly version upgrade».`); }
}
/** Its answers write the same names with capitals in some places and without them in others. */
const get = (o, ...names) => names.reduce((v, n) => v?.[Object.keys(v).find((k) => k.toLowerCase() === n) ?? n], o);

/** Whether the server greets with its own name, through the public door. Nothing is sent to it. */
async function greets(ms = 15_000) {
  if (typeof WebSocket === 'undefined') return stop('Hace falta Node.js 22 o posterior.');
  const name = /WIRE_NAME = "([^"]+)"/.exec(fs.readFileSync(CONFIG, 'utf8'))[1];
  return new Promise((ok) => {
    const ws = new WebSocket(HOST);
    const end = (v) => { clearTimeout(late); ws.close(); ok(v); };
    const late = setTimeout(() => end(false), ms);
    ws.binaryType = 'arraybuffer';
    ws.onmessage = ({ data }) => end(Buffer.from(data).includes(name));
    ws.onerror = () => end(false);
  });
}

async function main() {
  const copy = option('--test-copy'), pages = pagesOf(copy);
  command = findFly();
  if (!ask(['auth', 'whoami'], { quiet: true }).ok) stop('Abre la sesión con «fly auth login» y repite.');
  // The options that keep the password of the database off the screen are recent.
  if (!ask(['mpg', 'attach', '--help'], { quiet: true }).out.includes('--hide-connection-string') || !ask(['mpg', 'create', '--help'], { quiet: true }).out.includes('--json')) {
    stop('Tu versión de «fly» es antigua. Actualízala con «fly version upgrade» y repite.');
  }

  const apps = json(['apps', 'list'], 'leer tus aplicaciones');
  const named = (n) => apps.find((a) => get(a, 'name') === n);
  const org = option('--org') ?? get(named(APP) ?? named(OLD), 'organization', 'slug');
  if (!org) stop('No sé en qué organización de fly.io hacerlo. Repite con «--org nombre» («fly orgs list» las enseña).');
  const app = Boolean(named(APP));
  const db = () => json(['mpg', 'list', '--org', org], 'leer tus bases de datos').find((d) => get(d, 'name') === DB);
  const secrets = () => new Set(json(['secrets', 'list', '-a', APP], 'leer los nombres de los secretos').map((s) => get(s, 'name')));
  let base = db();

  say(`fly.io, organización «${org}», Fráncfort`);
  say(`  Aplicación ${APP}: ${app ? 'está' : 'no está'}`);
  say(`  Base de datos ${DB}: ${base ? 'está' : 'no está'}`);
  if (looking) {
    say(`  Servidor ${HOST}: ${await greets() ? 'contesta, y es el nuestro' : 'no contesta'}`);
    return;
  }

  say();
  if (!app || !base) {
    say('Voy a crear lo que falta:');
    say('  · La base de datos, plan Developer: 4 $ al mes. Copia diaria que se guarda un día. Sirve para probar.');
    say('    Antes de que entre la gente hay que pasarla a Basic: 38 $ al mes, copias de diez días.');
    say('  · Dos máquinas pequeñas de 512 MB: unos 9 $ al mes entre las dos.');
    say('  Total ahora: unos 13 $ al mes, más IVA y tráfico. Los precios son de diciembre de 2026.');
  } else {
    say('Todo está creado. Voy a poner la versión de este repositorio, máquina a máquina. No añade coste.');
  }
  if (copy !== undefined) say(`También podrá conectarse la copia de prueba: ${copy}`);
  say('La app no cambia: la gente sigue en XMTP hasta que se encienda el interruptor.');
  const line = readline.createInterface({ input: process.stdin, output: process.stdout });
  const answer = await line.question('\nEscribe SI para seguir: ');
  line.close();
  if (!/^s[ií]$/i.test(answer.trim())) { say('No he hecho nada.'); return; }

  if (!app) { say('\n1. La aplicación'); must(['apps', 'create', APP, '--org', org], 'crear la aplicación'); }
  if (!base) {
    say('\n2. La base de datos (tarda unos minutos)');
    must(['mpg', 'create', '--name', DB, '--org', org, '--region', REGION, '--plan', PLAN, '--json'], 'crear la base de datos');
    base = db() ?? stop('La base de datos aún no aparece. Espera un minuto y repite la misma orden.');
  }

  say('\n3. Los secretos');
  const have = secrets();
  if (!have.has('WIRE_DATABASE_URL')) {
    must(['mpg', 'attach', get(base, 'id'), '-a', APP, '--variable-name', 'WIRE_DATABASE_URL', '--username', 'fly-user', '--database', 'fly-db', '--hide-connection-string'], 'dar la dirección de la base de datos al servidor');
  }
  const open = path.join(KEYS, 'public.jwks.json'), secret = path.join(KEYS, 'private.jwk.json');
  if (!have.has('WIRE_TOKEN_KEYS')) {
    if (!fs.existsSync(open)) keepKey(KEYS, await newKey(undefined));
    must(['secrets', 'import', '-a', APP, '--stage'], 'dar la llave pública al servidor', { input: `WIRE_TOKEN_KEYS='${fs.readFileSync(open, 'utf8')}'\n` });
  }

  say('\n4. El servidor. Se compila en fly.io: la primera vez, unos diez minutos.');
  say('   La base recién creada puede tardar un cuarto de hora en dar su certificado. El servidor la espera solo.');
  // Whole paths: fly goes into the folder of the program before it looks for the other two.
  const deployed = show(['deploy', path.join(root, 'engine'), '--config', CONFIG, '--dockerfile', path.join(root, 'infra/wire/Dockerfile'), '--remote-only', '--wait-timeout', '20m', ...pages]);
  if (!deployed) stop(`El servidor no ha arrancado. Mira por qué con «fly logs -a ${APP} --no-tail» y pásame lo que diga: no lleva contraseñas.`);
  must(['scale', 'count', '2', '-a', APP, '--yes'], 'dejar dos máquinas');

  say('\n5. ¿Contesta?');
  let up = false;
  for (let i = 0; i < 8 && !(up = await greets()); i++) await new Promise((r) => { setTimeout(r, 5_000); });
  if (!up) stop(`Está puesto, pero ${HOST} no contesta. Repite con --check en un par de minutos.`);
  say(`Sí: ${HOST}`);
  if (fs.existsSync(secret)) {
    say('\nFalta un paso, y es tuyo. En Railway, en las variables de la app:');
    say('  Nombre: WIRE_JWT_PRIVATE_JWK');
    say(`  Valor:  lo que hay dentro de ${secret}`);
    say('Después borra ese fichero. No me lo mandes ni lo pegues en ningún chat: con él se entra en el servidor.');
  }
}

try {
  await main();
} catch (e) {
  if (!(e instanceof Stop)) throw e;
  console.error(`\n${e.message}`);
  process.exitCode = 1;
}
