import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const variant = process.argv[2] ?? 'release';
const { initSync, Facade } = await import(pathToFileURL(`${process.cwd()}/dist/${variant}/ilchon_mdk_wasm.js`));
const wasm = initSync({ module: readFileSync(`dist/${variant}/ilchon_mdk_wasm_bg.wasm`) });
const original = Date.now;
const f = new Facade();
const call = (name, input = {}) => JSON.parse(f[name](JSON.stringify(input)));
assert.equal(call('info').value.facade_api, '1.1');
const opening = call('open', {
  state: null, now_ms: 1800000000123,
  identity_pubkey: '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
});
assert.equal(opening.ok, true, JSON.stringify(opening));
assert.equal(opening.value.sign_requests[0].unsigned.created_at, 1800000000);
assert.equal(Date.now, original);
assert.equal(call('sign_complete', {results:[{request_id:opening.value.sign_requests[0].request_id,sig:'00'.repeat(64)}]}).code,'bad_input');
assert.equal(Date.now, original);
assert.equal(call('open', { state: [1], now_ms: 2, identity_pubkey: '00'.repeat(32) }).ok, false);
assert.equal(Date.now, original);
assert.equal(call('close').ok, true);
assert.equal(call('info').code, 'closed');
assert.equal(call('close').ok, true);
f.free();
assert.ok(wasm.memory.buffer.byteLength > 0);
console.log('WASM info/open/sign_complete/close + clock restore: PASS');
