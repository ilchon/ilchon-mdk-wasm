// Run with Node, MDK_FACADE_DIST (conformance) and MDK_TEST_SIGNER.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const dist = path.resolve(process.env.MDK_FACADE_DIST);
const { initSync, BrowserSession } = await import(pathToFileURL(path.join(dist, 'ilchon_mdk_wasm.js')));
initSync({ module: readFileSync(path.join(dist, 'ilchon_mdk_wasm_bg.wasm')) });
globalThis.self = globalThis;
const start = Date.now();
let elapsed = 0;
Date.now = () => start + elapsed;
Object.defineProperty(performance, 'now', { value: () => elapsed });

const relay = 'wss://relay.example';
function sign(actor, operation, input = {}) {
  return JSON.parse(execFileSync(process.env.MDK_TEST_SIGNER, {
    input: JSON.stringify({ actor, operation, ...input }),
  }));
}
async function call(peer, method, input = {}) {
  const result = JSON.parse(await peer.session.call(method, JSON.stringify(input)));
  assert.ok(!result?.error, method + ': ' + result?.error);
  return result;
}
async function open(peer) {
  peer.session = await BrowserSession.open(JSON.stringify({
    account: peer.account, slot: 'ab'.repeat(32), origin_relays: [relay], image: peer.image,
  }), (method, data) => {
    const input = JSON.parse(data);
    switch (method) {
      case 'persist': peer.image = input; return 'null';
      case 'subscriptions': return 'null';
      case 'sign': return JSON.stringify(sign(peer.actor, 'sign', { unsigned: input }));
      case 'wrap': return JSON.stringify(sign(peer.actor, 'wrap', { unsigned: input.rumor, recipient: input.recipient }));
      case 'unwrap': return JSON.stringify({ ...sign(peer.actor, 'unwrap', { event: input }), wrap_id: input.id });
      case 'publish': peer.frames.push(input.event); return JSON.stringify('accepted');
      default: throw Error(method);
    }
  });
  await call(peer, 'start');
}
const peers = ['A', 'B'].map(actor => ({ actor, account: sign(actor, 'public'), frames: [] }));
const [winner, loser] = peers.sort((a, b) => a.account < b.account ? -1 : 1);
for (const peer of peers) await open(peer);
const ingest = (peer, event) => call(peer, 'ingest', { relay, event, live_drained: true });
await call(loser, 'key_package');
const tag = '01'.repeat(32);
const { group } = await call(winner, 'create', {
  group: tag, tag, package: loser.frames.find(e => e.kind === 30443), peer: loser.account, peer_relays: [relay],
});
const invite = await ingest(loser, winner.frames.find(e => e.kind === 1059));
await call(loser, 'accept', { id: invite.events.find(e => e.type === 'invite').id });
const send = (peer, key) => call(peer, 'send', {
  group, key, kind: 4242, tags: [], text: JSON.stringify({ t: 'chat', text: key }), created_at: Math.floor(Date.now() / 1000),
});

// Two isolated epoch updates and a chat on each branch, as in CP-13.
for (const peer of peers) {
  await call(peer, 'eose', { group });
  peer.frames.length = 0;
  await call(peer, 'diff_update', { group });
  await send(peer, 'contest');
  await call(peer, 'resume');
}
for (const peer of peers) {
  const other = peer === winner ? loser : winner;
  for (const event of other.frames.filter(e => e.kind === 445)) await ingest(peer, event);
}
for (let i = 0; i < 3; i++) {
  elapsed += 5500;
  for (const peer of peers) await call(peer, 'resume');
}
const status = peer => call(peer, 'conformance_observe', { group });
assert.equal((await status(loser)).own.find(row => row.outbox_key === 'contest').status, 'resend_owed');
loser.session.free();
await open(loser);

// Establish ordinary bidirectional traffic in the selected branch.
for (const [sender, receiver] of [[loser, winner], [winner, loser]]) {
  sender.frames.length = 0;
  await send(sender, 'after reopen');
  await call(sender, 'resume');
  assert.equal(sender.frames.length, 1);
  await ingest(receiver, sender.frames[0]);
  await ingest(sender, sender.frames[0]);
  elapsed += 1000;
}

loser.frames.length = 0;
await send(loser, 'waiting chat');
const wake = () => call(loser, 'resume');
const first = await wake();
assert.deepEqual(loser.frames, []);
const pending = (await status(loser)).own.find(row => row.outbox_key === 'waiting chat');
assert.equal(pending.queued_intent, true);
assert.equal(first.queued_send_wake_ms, 1000);
elapsed += first.queued_send_wake_ms - 1;
assert.equal((await wake()).queued_send_wake_ms, 1);
assert.deepEqual(loser.frames, []);
elapsed += 1;
assert.equal((await wake()).queued_send_wake_ms, undefined);
await wake();
assert.equal(loser.frames.length, 1);
const delivered = await ingest(winner, loser.frames[0]);
assert.equal(delivered.outcome, 'processed');
assert.equal(delivered.events.filter(e => e.type === 'inbox' && JSON.parse(e.content).text === 'waiting chat').length, 1);

// The received chat leaves convergence input on the winner. Start a pass
// while its queue is empty, then submit a commit without another resume.
elapsed += 5500;
const idle = await call(winner, 'resume');
assert.equal(idle.queued_send_wake_ms, undefined);
winner.frames.length = 0;
const epoch = (await status(winner)).group.epoch;
const update = await call(winner, 'conformance_update', { group });
const queued = await status(winner);
assert.equal(queued.group.queued, 1);
assert.equal(queued.pending_convergence_groups, 1);
assert.deepEqual(queued.obligations, []);
assert.deepEqual(winner.frames, []);
assert.deepEqual(update, { confirmed: false, rolled_back: false, epoch, queued_send_wake_ms: 1000 });

elapsed += 400;
const checkpoint = await call(winner, 'eose', { group });
assert.equal(checkpoint.queued_send_wake_ms, 600);
assert.equal(await call(winner, 'lookup', { key: 'unknown' }), null);
elapsed += checkpoint.queued_send_wake_ms - 1;
const early = await call(winner, 'resume');
assert.equal(early.queued_send_wake_ms, 1);
assert.deepEqual(winner.frames, []);
elapsed += early.queued_send_wake_ms;
assert.equal((await call(winner, 'resume')).queued_send_wake_ms, undefined);
assert.deepEqual(winner.frames.map(event => event.kind), [445]);
assert.equal((await status(winner)).group.epoch, epoch + 1);
await call(winner, 'resume');
assert.equal(winner.frames.length, 1);
for (const peer of peers) peer.session.free();
