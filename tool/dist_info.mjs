import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { homedir } from 'node:os';

const variant = process.argv[2];
const wasm = readFileSync(`dist/${variant}/ilchon_mdk_wasm_bg.wasm`);
const js = readFileSync(`dist/${variant}/ilchon_mdk_wasm.js`);
if (wasm.includes(Buffer.from(homedir())) || js.includes(Buffer.from(homedir()))) {
  throw new Error('private path in distribution');
}
const module = new WebAssembly.Module(wasm);
const names = new Set(WebAssembly.Module.exports(module).map(item => item.name));
for (const symbol of ['conformance_snapshot', 'set_clock_ms']) {
  const present = [...names].some(name => name.includes(symbol));
  if (present !== (variant === 'conformance')) throw new Error(`unexpected ${symbol} export`);
}
if (/snippets\//.test(js.toString())) throw new Error('distribution requires an extra JavaScript module');
writeFileSync(`dist/${variant}/info.json`, JSON.stringify({
  facade_api: '1.1', facade_build: '0.1.0', mdk_tag: 'v0.17.0',
  mdk_commit: '4df811aea99269b437a6023be9446a5141e93cbe',
  state_format: 1, features: variant === 'release' ? [] : ['conformance'],
  wasm_bytes: wasm.length, wasm_sha256: createHash('sha256').update(wasm).digest('hex'),
  js_bytes: js.length, js_sha256: createHash('sha256').update(js).digest('hex'),
}, null, 2) + '\n');
