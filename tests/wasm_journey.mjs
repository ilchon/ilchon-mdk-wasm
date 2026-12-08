import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
const variant = process.argv[2] ?? 'release';
const { initSync, Facade } = await import(pathToFileURL(`${process.cwd()}/dist/${variant}/ilchon_mdk_wasm.js`));
const wasm = initSync({ module: readFileSync(`dist/${variant}/ilchon_mdk_wasm_bg.wasm`) });
const signTool = input => JSON.parse(execFileSync('target/debug/examples/test_signer', { input: JSON.stringify(input), maxBuffer: 16 * 1024 * 1024 }));
const call = (f, name, input = {}) => {
  const value = JSON.parse(f[name](JSON.stringify(input)));
  assert.equal(value.ok, true, `${name}: ${JSON.stringify(value)}`);
  return value.value;
};
const keys = Object.fromEntries(['A','B'].map(actor => [actor, signTool({actor, operation: 'public'})]));
const complete = (f, actor, request) => {
  const result = {request_id: request.request_id};
  if (request.purpose === 'event') result.sig = signTool({actor, operation:'sign', unsigned:request.unsigned});
  else result.wrap = signTool({actor, operation:'wrap', unsigned:request.unsigned, recipient:request.recipient});
  return call(f, 'sign_complete', {results:[result]});
};
let clients = {};
for (const actor of ['A','B']) {
  const f = new Facade();
  const opened = call(f,'open',{state:null, now_ms:Date.now(),identity_pubkey:keys[actor]});
  complete(f,actor,opened.sign_requests[0]); clients[actor]=f;
}
const publishing=call(clients.B,'key_package_publish',{slot_d:'ab'.repeat(32),targets:['wss://relay.example'],created_at:Math.floor(Date.now()/1000)});
const kp=complete(clients.B,'B',publishing.sign_requests[0]).obligations.find(o=>o.kind==='key_package').event;
const created=call(clients.A,'room_create',{members_kp_events:[kp],name:'room',description:'',relays:['wss://relay.example'],inbox_targets:{[keys.B]:['wss://relay.example']},created_at:Math.floor(Date.now()/1000)});
const welcome=complete(clients.A,'A',created.sign_requests[0]).obligations.find(o=>o.kind==='welcome').event;
const unwrapped=signTool({actor:'B',operation:'unwrap',event:welcome});
const input={wrap_id:welcome.id,...unwrapped};
const before=call(clients.B,'export_state');
call(clients.B,'welcome_preview',input);
assert.deepEqual(call(clients.B,'export_state'),before);
call(clients.B,'welcome_join',input);
for(let index=0;index<10;index++) {
 const sender=index%2?'B':'A', recipient=sender==='A'?'B':'A';
 const sent=call(clients[sender],'app_send',{room_id:created.room_id,kind:9,tags:[],content:`message ${index}`,created_at:Math.floor(Date.now()/1000)});
 assert.equal(sent.queued,false);
 const received=call(clients[recipient],'ingest',{event:sent.obligations[0].event});
 assert.ok(received.effects.some(e=>e.type==='delivered'&&e.content===`message ${index}`));
}
for (const actor of ['A','B']) {
 const state=call(clients[actor],'export_state');clients[actor].free();
 const f=new Facade();const opened=call(f,'open',{state,now_ms:Date.now(),identity_pubkey:keys[actor]});
 assert.equal(opened.sign_requests.length,0);assert.equal(opened.hydration_rollbacks.length,0);clients[actor]=f;
 const secret=Buffer.alloc(32,actor==='A'?0xa5:0x5a);
 for (const bytes of [Buffer.from(wasm.memory.buffer),Buffer.from(state)]) {
   assert.equal(bytes.indexOf(secret),-1);
   assert.equal(bytes.indexOf(secret.toString('hex')),-1);
   assert.equal(bytes.indexOf(secret.toString('hex').slice(0,16)),-1);
 }
}
if (variant === 'conformance') {
 const a = call(clients.A,'conformance_snapshot',{room_id:created.room_id});
 const b = call(clients.B,'conformance_snapshot',{room_id:created.room_id});
 for (const field of ['epoch','group_context_sha256','exporter_commitment_sha256','leaves','sorted_member_identities_hex','app_components']) assert.deepEqual(a[field],b[field],field);
 const future = Date.now()+31*86400000;
 const original = Date.now;
 call(clients.B,'set_clock_ms',{ms:future});
 const expired = call(clients.B,'key_package_check',{event:kp,expected_pubkey:keys.B});
 assert.equal(expired.ok,false);
 assert.ok(expired.reasons.includes('kp_expired'));
 assert.equal(Date.now,original);
}
for(const f of Object.values(clients)){call(f,'close');f.free();}
console.log('WASM two identities, 10 messages, reopen, account secret scan: PASS');
