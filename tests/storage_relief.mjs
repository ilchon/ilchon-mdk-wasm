// Node 24. Run with MDK_FACADE_DIST and MDK_TEST_SIGNER. The optional fixture
// test uses MC21_OLD_B (gzip) and its matching MC21_OLD_A (raw SQLite).
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';
import { gunzipSync, gzipSync } from 'node:zlib';

const dist = resolve(process.env.MDK_FACADE_DIST);
const { initSync, BrowserSession } = await import(pathToFileURL(join(dist, 'ilchon_mdk_wasm.js')));
initSync({ module: readFileSync(join(dist, 'ilchon_mdk_wasm_bg.wasm')) });
globalThis.self = globalThis;

const base = Date.now();
let clock = 0;
Date.now = () => base + clock;
Object.defineProperty(performance, 'now', { value: () => clock });
const relays = ['wss://relay.example', 'wss://secondary.example'];
const limit = 8 * 1024 * 1024;
const work = mkdtempSync(join(tmpdir(), 'mdk-storage-relief-'));
const sign = (actor, operation, args = {}) => JSON.parse(execFileSync(process.env.MDK_TEST_SIGNER, {
  input: JSON.stringify({ actor, operation, ...args }),
}));

function peer(actor) {
  return { actor, account: sign(actor, 'public'), frames: [] };
}

async function wire(p, operation, data = {}) {
  return JSON.parse(await p.session.call(operation, JSON.stringify(data)));
}

async function call(p, operation, data) {
  const result = await wire(p, operation, data);
  assert.ok(!result?.error, `${p.actor} ${operation}: ${result?.error}`);
  return result;
}

async function open(p) {
  p.session = await BrowserSession.open(JSON.stringify({
    account: p.account, slot: 'ab'.repeat(32), origin_relays: relays,
    image: p.image, reclaim_on_image_limit: true,
  }), (operation, data) => {
    const input = JSON.parse(data);
    switch (operation) {
      case 'persist_or_reclaim':
      case 'persist': {
        if (p.onSave) return p.onSave(operation, input);
        const raw = Buffer.from(input, 'base64');
        if (gzipSync(raw).length > limit) {
          assert.equal(operation, 'persist_or_reclaim');
          return '"reclaim"';
        }
        if (p.cut) {
          p.candidate = input;
          if (p.cut === 'after') p.image = input;
          throw Error('injected save interruption');
        }
        p.image = input;
        return 'null';
      }
      case 'subscriptions': return 'null';
      case 'sign': return JSON.stringify(sign(p.actor, operation, { unsigned: input }));
      case 'wrap': return JSON.stringify(sign(p.actor, operation, {
        unsigned: input.rumor, recipient: input.recipient,
      }));
      case 'unwrap': return JSON.stringify({ ...sign(p.actor, operation, { event: input }), wrap_id: input.id });
      case 'publish':
        p.frames.push(input);
        if (p.blockCommitRelay === input.relay) return '"blocked"';
        return JSON.stringify(input.type === 'chat' && p.blockedChatRelays?.includes(input.relay)
          ? 'unreachable' : 'accepted');
      default: throw Error(operation);
    }
  });
  return call(p, 'start');
}

async function restart(p) {
  p.session.free();
  p.session = undefined;
  return open(p);
}

function readImage(image, inspect) {
  const path = join(work, 'readback.sqlite');
  writeFileSync(path, Buffer.from(image, 'base64'), { mode: 0o600 });
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    return inspect(db);
  } finally {
    db.close();
  }
}

function tally(image) {
  return readImage(image, db => {
    const count = table => db.prepare(`SELECT count(*) AS n FROM ${table}`).get().n;
    return {
      pending: db.prepare(`SELECT count(*) AS n FROM pending_application_events
        WHERE json_type(CAST(record AS TEXT), '$.MessageReceived') = 'object'`).get().n,
      totalPending: count('pending_application_events'),
      fanout: count('cgka_outbound_fanout'),
      messages: count('cgka_messages'),
      wrappers: count('cgka_processed_transport_ids'),
    };
  });
}

function protocolRows(image) {
  return readImage(image, db => ({
    schema: db.prepare('SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY name').all(),
    messages: db.prepare('SELECT id, payload FROM cgka_messages ORDER BY id').all(),
    wrappers: db.prepare('SELECT id, group_id FROM cgka_processed_transport_ids ORDER BY id').all(),
  }));
}

const inbox = result => (result.events ?? []).filter(event => event.type === 'inbox');
const chats = p => p.frames.filter(frame => frame.type === 'chat');
const ingest = (p, event, relay = relays[0]) => call(p, 'ingest', { event, relay, live_drained: true });
const send = (p, group, key, kind = 4242) => call(p, 'send', {
  group, key, kind, text: JSON.stringify({ t: 'chat', text: key }), tags: [],
  created_at: Math.floor(Date.now() / 1000),
});

async function settle(p, group) {
  await call(p, 'eose', { group });
  clock += 5500;
  await call(p, 'resume', { wake: true });
}

function rewrap(sender, event) {
  const { sig, ...unsigned } = event;
  unsigned.pubkey = sender.account;
  unsigned.id = createHash('sha256').update(JSON.stringify([
    0, unsigned.pubkey, unsigned.created_at, unsigned.kind, unsigned.tags, unsigned.content,
  ])).digest('hex');
  return { ...unsigned, sig: sign(sender.actor, 'sign', { unsigned }) };
}

async function joinPeers(a, b) {
  await open(a);
  await open(b);
  await call(b, 'key_package');
  const tag = '01'.repeat(32);
  const { group } = await call(a, 'create', {
    group: tag, tag, package: b.frames.find(frame => frame.event.kind === 30443).event,
    peer: b.account, peer_relays: [relays[0]],
  });
  const invite = await ingest(b, a.frames.find(frame => frame.event.kind === 1059).event);
  await call(b, 'accept', { id: invite.events.find(event => event.type === 'invite').id });
  await settle(a, group);
  await settle(b, group);

  return group;
}

async function fresh(a, b) {
  const group = await joinPeers(a, b);
  // A queued intent survives restart. The exact same key still resolves to
  // one receipt and stages only one wrapper for the relay fanout.
  const key = 'storage relief';
  a.frames.length = 0;
  assert.equal((await send(a, group, key)).receipt, key);
  assert.equal(chats(a).length, 0);
  a.blockedChatRelays = [relays[1]];
  await restart(a);
  assert.equal(await call(a, 'lookup', { key }), key);
  assert.equal((await send(a, group, key)).receipt, key);
  await settle(a, group);
  assert.deepEqual(chats(a).map(frame => frame.relay).sort(), [...relays].sort());
  const event = chats(a)[0].event;
  assert.ok(chats(a).every(frame => frame.event.id === event.id));
  assert.equal(tally(a.image).fanout, 1);

  a.frames.length = 0;
  a.blockedChatRelays = [];
  await restart(a);
  await settle(a, group);
  assert.deepEqual(chats(a).map(frame => [frame.relay, frame.event.id]), [[relays[1], event.id]]);
  assert.equal(tally(a.image).fanout, 0);
  assert.equal(await call(a, 'lookup', { key }), key);

  const [row] = inbox(await ingest(b, event));
  assert.ok(row);
  assert.equal(tally(b.image).pending, 1);
  assert.deepEqual(inbox(await restart(b)).map(e => e.id), [row.id]);
  const prior = b.image;

  // Interrupt after SQLite cleanup and before the KV write. The previous
  // image still has its pending output. Compare the actual replayed event.
  for (const cut of ['before', 'after']) {
    b.cut = cut;
    assert.equal((await wire(b, 'ack', { id: row.id })).error, 'storage_unavailable');
    assert.equal(tally(b.candidate).pending, 0);
    assert.equal(b.image, cut === 'before' ? prior : b.candidate);
    b.cut = undefined;
    const replay = inbox(await restart(b));
    assert.deepEqual(replay, cut === 'before' ? [row] : []);
  }
  assert.equal(tally(b.image).pending, 0);

  const accepted = tally(b.image);
  const wrapped = rewrap(a, event);
  assert.notEqual(wrapped.id, event.id);
  for (const wrapper of [event, wrapped]) {
    const repeated = await ingest(b, wrapper);
    assert.equal(repeated.outcome, 'duplicate');
    assert.deepEqual(inbox(repeated), []);
  }
  assert.deepEqual(tally(b.image), { ...accepted, wrappers: accepted.wrappers + 1 });
  console.log('PASS queued receipt, per-target resume and retirement, ACK crash cuts, same/new wrapper');
}

async function old(a, b) {
  a.image = readFileSync(process.env.MC21_OLD_A).toString('base64');
  const original = gunzipSync(readFileSync(process.env.MC21_OLD_B));
  b.image = original.toString('base64');
  const before = tally(b.image);
  const protocolBefore = protocolRows(b.image);
  assert.equal(before.pending, 1000);
  assert.equal(before.fanout, 0);
  assert.deepEqual(inbox(await open(a)), []);
  assert.deepEqual(inbox(await open(b)), []);
  assert.deepEqual(tally(b.image), { ...before, pending: 0, totalPending: before.totalPending - 1000 });
  assert.deepEqual(protocolRows(b.image), protocolBefore);
  const cleaned = Buffer.from(b.image, 'base64');
  assert.ok(cleaned.length < original.length);
  assert.ok(gzipSync(cleaned).length < limit);
  const [{ id: group }] = await call(b, 'groups');
  for (const [sender, receiver] of [[b, a], [a, b]]) {
    sender.frames.length = 0;
    const key = `after legacy reopen ${sender.actor}`;
    assert.equal((await send(sender, group, key)).receipt, key);
    await settle(sender, group);
    assert.equal(chats(sender).length, 1);
    const [row] = inbox(await ingest(receiver, chats(sender)[0].event));
    assert.equal(JSON.parse(row.content).text, key);
    await call(receiver, 'ack', { id: row.id });
    assert.equal(tally(receiver.image).pending, 0);
  }
  console.log(JSON.stringify({ legacy: 'PASS', original: original.length, cleaned: cleaned.length,
    originalGzip: gzipSync(original).length, cleanedGzip: gzipSync(cleaned).length }));
}

function editImage(image, edit) {
  const path = join(work, 'edit.sqlite');
  writeFileSync(path, Buffer.from(image, 'base64'));
  const db = new DatabaseSync(path);
  try { edit(db); } finally { db.close(); }
  return readFileSync(path).toString('base64');
}

const projection = db => JSON.parse(db.prepare('SELECT value FROM facade_state').get().value);
const saveState = (db, state) => db.prepare('UPDATE facade_state SET value=?').run(JSON.stringify(state));

async function receive(a, b, group, key, kind) {
  a.frames.length = 0;
  await send(a, group, key, kind);
  await settle(a, group);
  const event = chats(a)[0].event;
  const rows = inbox(await ingest(b, event));
  return rows.find(row => JSON.parse(row.content).text === key);
}

async function expired(a, b) {
  const group = await joinPeers(a, b);
  const first = await receive(a, b, group, 'expired');
  const waiting = await receive(a, b, group, 'still pending');
  // Shape saved by the old writer after ACK retention elapsed. One output
  // still has a positive inbox receipt and must remain deliverable.
  b.image = editImage(b.image, db => {
    const state = projection(db);
    state.inbox = state.inbox.filter(row => row.id !== first.id);
    delete state.acked_inbox;
    delete state.conformance_delivered;
    saveState(db, state);
  });
  for (let pass = 0; pass < 2; pass++) {
    assert.deepEqual(inbox(await restart(b)).map(r => r.id), [waiting.id]);
    const rows = inbox(await call(b, 'resume', { wake: true }));
    assert.deepEqual(rows.map(r => r.id), [waiting.id], 'expired ACK resurrected a chat');
    assert.equal(tally(b.image).pending, 2, 'ambiguous source must survive');
  }
  await call(b, 'ack', { id: waiting.id });
  assert.equal(tally(b.image).pending, 1);
  const next = await receive(a, b, group, 'new arrival');
  assert.ok(next);
  await call(b, 'ack', { id: next.id });
  assert.equal(tally(b.image).pending, 1);
}

async function agedFixture(_a, b) {
  b.image = readFileSync(process.env.MC21_AGED_B).toString('base64');
  assert.equal(tally(b.image).pending, 900);
  assert.equal(readImage(b.image, db => Object.keys(projection(db).acked_inbox ?? {}).length), 0);
  assert.deepEqual(inbox(await open(b)), []);
  const [{ id: group }] = await call(b, 'groups');
  await call(b, 'eose', { group });
  clock += 5500;
  const rows = inbox(await call(b, 'resume', { wake: true }));
  assert.equal(rows.length, 0, 'old fixture replay count');
  assert.equal(tally(b.image).pending, 900);
}

async function authority(a, b) {
  const group = await joinPeers(a, b);
  for (const kind of [1985, 4891, 4242]) await receive(a, b, group, String(kind), kind);
  const beforeAck = b.image;
  for (const alreadyAcked of [true, false]) {
    b.image = editImage(beforeAck, db => {
      const state = projection(db);
      if (alreadyAcked) {
        state.acked_inbox = Object.fromEntries(state.inbox.map(row => [row.id, Math.floor(Date.now() / 1000)]));
        state.inbox = [];
      }
      // Keep the recovery pending throughout this assertion; maintenance can
      // legitimately replace the source with an authority-bearing output.
      state.key_package_enabled = false;
      saveState(db, state);
      for (const { message_id, record } of db.prepare('SELECT message_id,record FROM pending_application_events').all()) {
        const event = JSON.parse(Buffer.from(record));
        if (!event.MessageReceived) continue;
        delete event.MessageReceived.authority;
        db.prepare('UPDATE pending_application_events SET record=? WHERE message_id=?')
          .run(Buffer.from(JSON.stringify(event)), message_id);
      }
      db.exec('DELETE FROM pending_application_authority');
    });
    const waiting = inbox(await restart(b));
    assert.equal(waiting.length, alreadyAcked ? 0 : 3);
    for (const row of waiting) await call(b, 'ack', { id: row.id });
    assert.deepEqual(inbox(await call(b, 'resume', { wake: true })), []);
    assert.deepEqual(inbox(await restart(b)), []);
    const sources = readImage(b.image, db => db.prepare(`
      SELECT e.record FROM pending_application_events e JOIN pending_application_authority a
      ON a.message_id=e.message_id`).all().map(({ record }) =>
      JSON.parse(Buffer.from(JSON.parse(Buffer.from(record)).MessageReceived.payload)).kind).sort());
    assert.deepEqual(sources, [1985, 4891], 'recovery requests and their sources');
    assert.equal(tally(b.image).pending, 2, 'acknowledged ordinary chat was retired');
  }
}

async function overlap(a, b) {
  const group = await joinPeers(a, b);
  a.blockCommitRelay = relays[1];
  await call(a, 'diff_update', { group });
  await settle(a, group);
  const retained = db => Object.values(projection(db).retained_commits?.rows ?? {});
  const [commit] = readImage(a.image, retained);
  assert.ok(commit, 'expected a retained commit');
  const expiry = commit.confirmed_ms + 7 * 86400000;
  a.image = editImage(a.image, db => db.exec(`PRAGMA secure_delete=OFF;
    CREATE TABLE spare(value); INSERT INTO spare VALUES(randomblob(524288)); DELETE FROM spare;`));
  await restart(a);
  a.blockCommitRelay = undefined;
  clock = expiry - base - 20000;
  await send(a, group, 'overlap');
  await call(a, 'eose', { group });
  clock = expiry - base - 1;

  let queue = Promise.resolve();
  let cap = Infinity;
  const writes = [];
  let retries = 0;
  a.onSave = (op, input) => {
    const { count, attempting } = readImage(input, db => ({
      count: retained(db).length,
      attempting: db.prepare('SELECT record FROM cgka_outbound_fanout').all().some(({ record }) => {
        const fanout = JSON.parse(Buffer.from(record));
        return fanout.application_message && fanout.target_statuses.length === 2 &&
          fanout.target_statuses.every(status => status === 'attempting');
      }),
    }));
    const bytes = gzipSync(Buffer.from(input, 'base64')).length;
    if (attempting && !Number.isFinite(cap)) {
      // Size the quota to this randomized fixture. The first snapshot is over
      // by one byte. Expiring the retained row makes the next snapshot fit.
      cap = bytes - 1;
      clock = expiry - base;
    }
    const save = queue.then(() => {
      if (bytes > cap && op === 'persist_or_reclaim') return '"reclaim"';
      assert.ok(bytes <= cap);
      if (op === 'persist') retries++;
      if (Number.isFinite(cap)) writes.push(count);
      a.image = input;
      return 'null';
    });
    queue = save;
    return save;
  };
  a.frames.length = 0;
  await call(a, 'resume', { wake: true });
  assert.deepEqual(chats(a).map(f => f.relay).sort(), [...relays].sort());
  assert.ok(retries > 0 && writes.includes(1) && writes.includes(0), JSON.stringify({ retries, writes }));
  assert.deepEqual(writes, [...writes].sort((a, b) => b - a), 'an older snapshot replaced an expired commit');
}

async function fanout(a, b) {
  const group = await joinPeers(a, b);
  let terminal;
  a.onSave = (_op, input) => {
    const complete = readImage(input, db => db.prepare('SELECT record FROM cgka_outbound_fanout').all()
      .map(({ record }) => JSON.parse(Buffer.from(record))).some(f => f.application_message &&
        f.target_statuses.every(status => status === 'accepted')));
    if (complete) terminal = input;
    a.image = input;
    return 'null';
  };
  await send(a, group, 'two ids');
  await settle(a, group);
  assert.ok(terminal, 'expected the image between publication and retirement');
  a.onSave = undefined;
  a.image = editImage(terminal, db => {
    const { record } = db.prepare('SELECT record FROM cgka_outbound_fanout').get();
    const frozen = JSON.parse(Buffer.from(record));
    frozen.published_message_id = frozen.published_message_id ?? frozen.request.message.id;
    const different = Buffer.from(frozen.published_message_id);
    different[0] ^= 1;
    frozen.request.message.id = [...different];
    db.prepare('UPDATE cgka_outbound_fanout SET message_id=?,record=?')
      .run(different, Buffer.from(JSON.stringify(frozen)));
  });
  await restart(a);
  a.frames.length = 0;
  // Stop at commit_effects' return, before any unrelated maintenance write.
  await call(a, 'diff_resume', { group });
  assert.equal(tally(a.image).fanout, 0, 'completed frozen row still present in last save');
  assert.equal(chats(a).length, 0);
  assert.equal(await call(a, 'lookup', { key: 'two ids' }), 'two ids');
}

async function publicationStall(a, b) {
  const group = await joinPeers(a, b);
  const incoming = await receive(b, a, group, 'incoming');
  a.blockedChatRelays = relays;
  await send(a, group, 'outgoing');
  await settle(a, group);

  const observe = () => call(a, 'conformance_observe', { group });
  const [pending] = (await observe()).obligations.filter(row => row.is_app);
  assert.equal(pending.accepted_count, 0);
  const threshold = pending.created_at_ms + 600_000;
  clock = threshold - base;
  async function assertStall(expected) {
    const room = (await call(a, 'groups')).find(room => room.id === group);
    assert.equal(room.publication_stuck, expected);
    assert.equal(room.publication_stuck_at_ms, expected ? threshold : null);
  }
  await assertStall(true);
  await call(a, 'ack', { id: incoming.id });
  assert.equal(tally(a.image).pending, 0);
  await restart(a);
  await assertStall(true);

  a.blockedChatRelays = [relays[1]];
  await call(a, 'resume', { wake: true });
  const partial = (await observe()).obligations.find(row => row.id === pending.id);
  assert.equal(partial.accepted_count, 1);
  assert.deepEqual(partial.pending_targets, [relays[1]]);
  await assertStall(false);

  a.blockedChatRelays = [];
  await call(a, 'resume', { wake: true });
  assert.equal(tally(a.image).fanout, 0);
  await restart(a);
  await assertStall(false);
}

async function retryCutoff(a, b) {
  const group = await joinPeers(a, b);
  a.frames.length = 0;
  a.blockedChatRelays = [relays[1]];
  await send(a, group, 'retry cutoff');
  const result = await call(a, 'resume', { wake: true });
  const delay = await call(a, 'conformance_retry_delay', { group });
  assert.ok(delay > 0);
  assert.equal(result.queued_send_wake_ms, delay);
  const id = chats(a)[0].event.id;
  assert.equal(chats(a).length, 2);
  a.frames.length = 0;
  a.blockedChatRelays = [];
  clock += delay - 1;
  assert.equal((await call(a, 'resume')).queued_send_wake_ms, 1);
  assert.equal(chats(a).length, 0);
  clock += 1;
  assert.equal((await call(a, 'resume')).queued_send_wake_ms, undefined);
  assert.deepEqual(chats(a).map(frame => [frame.relay, frame.event.id]), [[relays[1], id]]);
}

function joinFetch(p) {
  return readImage(p.image, db => {
    const { record } = db.prepare('SELECT record FROM cgka_group_maintenance').get();
    return JSON.parse(Buffer.from(record)).post_join_history;
  });
}

async function joinHistory(a, b) {
  const group = await joinPeers(a, b);
  const begin = async relay => ({ group, relay, generation: (await call(b, 'history_begin', { group, relay })).generation });
  const first = await begin(relays[0]);
  const deadline = joinFetch(b).deadline_at;
  assert.ok(deadline > 0);
  clock += 1000;
  const replacement = await begin(relays[0]);
  assert.equal(joinFetch(b).deadline_at, deadline);
  assert.equal((await call(b, 'history_finish', first)).applied, false);
  assert.equal((await call(b, 'history_finish', replacement)).applied, true);
  await call(b, 'eose', { group });
  assert.equal(joinFetch(b).completion, null);
  const second = await begin(relays[1]);
  await call(b, 'history_stuck', second);
  assert.equal(joinFetch(b).completion, null);
  await restart(b);
  assert.equal(joinFetch(b).deadline_at, deadline);
  const recovered = await begin(relays[1]);
  assert.equal((await call(b, 'history_finish', recovered)).applied, true);
  const done = joinFetch(b).completion;
  assert.equal(done.outcome, 'fetched');
  await restart(b);
  assert.deepEqual(joinFetch(b).completion, done);
}

async function joinTimeout(a, b) {
  const group = await joinPeers(a, b);
  const relay = relays[0];
  const { generation } = await call(b, 'history_begin', { group, relay });
  const deadline = joinFetch(b).deadline_at;
  assert.ok(deadline > 0);
  clock = deadline * 1000 - base;
  await call(b, 'resume');
  assert.equal(joinFetch(b).completion.outcome, 'deadline_expired');
  // An expired initial fetch does not discard the per-relay recovery cursor.
  assert.equal((await call(b, 'history_finish', { group, relay, generation })).applied, true);
  assert.equal(joinFetch(b).completion.outcome, 'deadline_expired');
}

const cases = { fresh, expired, authority, overlap, fanout, publicationStall, retryCutoff, joinHistory, joinTimeout, old, agedFixture };
const selected = process.argv.slice(2);
if (!selected.length) {
  selected.push('fresh', 'expired', 'authority', 'overlap', 'fanout', 'publicationStall', 'retryCutoff', 'joinHistory', 'joinTimeout');
  if (process.env.MC21_OLD_B) selected.push('old');
  if (process.env.MC21_AGED_B) selected.push('agedFixture');
}
try {
  for (const name of selected) {
    const a = peer('A'), b = peer('B');
    try { await cases[name](a, b); }
    finally { a.session?.free(); b.session?.free(); }
    console.log('PASS', name);
  }
  console.log('PASS storage_relief');
} finally { rmSync(work, { recursive: true, force: true }); }
