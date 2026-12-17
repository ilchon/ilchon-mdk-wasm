// Node 24, MDK_FACADE_DIST and MDK_TEST_SIGNER. Run without a browser or relay.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';
import { gzipSync } from 'node:zlib';

const dist = resolve(process.env.MDK_FACADE_DIST);
const { initSync, BrowserSession } = await import(pathToFileURL(join(dist, 'ilchon_mdk_wasm.js')));
initSync({ module: readFileSync(join(dist, 'ilchon_mdk_wasm_bg.wasm')) });
globalThis.self = globalThis;
const sign = (operation, args = {}) => JSON.parse(execFileSync(process.env.MDK_TEST_SIGNER, {
  input: JSON.stringify({ actor: 'A', operation, ...args }),
}));
let saved;
const oversizedAttempts = [];
const limit = 8 * 1024 * 1024;
// The paired Dart VM test can provide the actual host over stdio. Keep the
// standalone gate independent of Flutter.
const host = process.argv.includes('--dart-host') ? createInterface({ input: process.stdin }) : null;
const replies = host?.[Symbol.asyncIterator]();
async function persist(op, input) {
  const raw = Buffer.from(JSON.parse(input), 'base64');
  const oversize = gzipSync(raw).length > limit;
  if (oversize) oversizedAttempts.push(op);
  let reply;
  if (replies) {
    process.stdout.write(JSON.stringify({ op, input }) + '\n');
    const line = await replies.next();
    if (line.done) throw Error('Dart host closed');
    reply = JSON.parse(line.value);
    if (reply === 'quota') throw Error('quota');
  } else {
    if (oversize && op === 'persist') throw Error('quota');
    reply = oversize ? '"reclaim"' : 'null';
  }
  if (reply === 'null') saved = raw;
  return reply;
}
async function start(image) {
  const session = await BrowserSession.open(JSON.stringify({
    account: sign('public'), slot: 'ab'.repeat(32), origin_relays: ['wss://relay.example'],
    ...(image ? { image: image.toString('base64'), reclaim_on_image_limit: true } : {}),
  }), (op, input) => {
    if (op === 'persist_or_reclaim' || op === 'persist') return persist(op, input);
    if (op === 'subscriptions') return 'null';
    if (op === 'sign') return JSON.stringify(sign('sign', { unsigned: JSON.parse(input) }));
    if (op === 'publish') return '"accepted"';
    throw Error(op);
  });
  try {
    const result = JSON.parse(await session.call('start', '{}'));
    if (!result.error && image) {
      const digest = JSON.parse(await session.call('conformance_keys_digest', '{}'));
      assert.equal(digest.saved_image, createHash('sha256').update(saved).digest('hex'),
        'digest must identify the committed bytes after reclaim');
    }
    return result;
  } finally { session.free(); }
}
const dir = mkdtempSync(join(tmpdir(), 'mdk-reclaim-'));
try {
  assert.equal((await start()).error, undefined);
  const file = join(dir, 'fixture.sqlite');
  writeFileSync(file, saved);
  const db = new DatabaseSync(file);
  db.exec(`PRAGMA secure_delete=OFF;
    CREATE TABLE records(value);
    INSERT INTO records(rowid,value) VALUES (13,randomblob(9437184)), (19,'keep');
    DELETE FROM records WHERE rowid=13;`);
  db.close();
  const image = readFileSync(file);
  assert.equal((await start(image)).error, undefined);
  assert.deepEqual(oversizedAttempts, ['persist_or_reclaim']);
  assert.ok(gzipSync(saved).length < gzipSync(image).length);
  writeFileSync(file, saved);
  const check = new DatabaseSync(file, { readOnly: true });
  try {
    assert.equal(check.prepare('PRAGMA freelist_count').get().freelist_count, 0);
    assert.equal(check.prepare('PRAGMA integrity_check').get().integrity_check, 'ok');
    assert.deepEqual({ ...check.prepare('SELECT rowid,value FROM records').get() }, { rowid: 19, value: 'keep' });
  } finally {
    check.close();
  }
  const previous = saved;
  const filled = new DatabaseSync(file);
  try {
    filled.exec("INSERT INTO records(rowid,value) VALUES (21,randomblob(9437184));");
  } finally {
    filled.close();
  }
  oversizedAttempts.length = 0;
  assert.equal((await start(readFileSync(file))).error, 'storage_unavailable');
  assert.deepEqual(oversizedAttempts, ['persist_or_reclaim', 'persist']);
  assert.equal(saved, previous);
  if (!host) console.log('PASS reclaim_image');
} finally {
  host?.close();
  rmSync(dir, { recursive: true, force: true });
}
