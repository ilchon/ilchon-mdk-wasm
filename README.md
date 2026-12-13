# MDK JSON facade

A synchronous JSON boundary for MDK v0.17.0. Relay connections, durable storage and account signing belong to the caller. Account private keys never enter the browser module.

The engine is pinned to `4df811aea99269b437a6023be9446a5141e93cbe`, OpenMLS to `6100df3fb1d8c3eeab53e349fcbd621f98c44fe2`, Rust to 1.97.1 and wasm-bindgen to 0.2.118. Browser patches 0001–0007 apply in order; patch 0004 excludes Cargo.toml and patch 0007 supplies its workspace members. The two generated workspace placeholders contain no implementation and are not dependencies of the facade.

Build and verify:

```sh
bash tool/prepare_mdk.sh
cargo test --locked
cargo test --locked --features conformance
bash tool/check_seam.sh
bash tool/build_wasm.sh
bash tool/build_wasm.sh --conformance
node tests/wasm_smoke.mjs
cargo build --locked --example test_signer
node tests/wasm_journey.mjs
bash tool/diff.sh DIFF-02
```

`MDK_SOURCE` can name an existing clone. Otherwise preparation clones the public URL in `mdk.pin`. The prepared checkout, build outputs and distribution files are ignored. The native comparison tool has its own manifest and lockfile; from `diff-native/`, run `cargo run -p diff-native -- --scenario DIFF-02 --out <trace.jsonl>`. DIFF-02 currently compares three terminal relay refusals and commit rollback using the original `AccountDeviceRuntime`, its audit records and a scripted adapter.

DIFF-01 and DIFF-05 compare the original `AccountDeviceRuntime` with the conformance facade running in Chromium. They use the same scripted relay replies and clock, and compare normalized native and browser JSONL byte for byte. DIFF-01 checks the secondary relay retry after 5 seconds. DIFF-05 checks reopening the stored queue and publishing its application event once the commit is confirmed after the 30-second retry.

```sh
cargo build --locked --manifest-path diff-native/Cargo.toml --target-dir target
bash tool/diff.sh --scenario DIFF-01
bash tool/diff.sh --scenario DIFF-05
```

These two commands use the conformance distribution and the disposable test signer built above. Set `ILCHON_APP_ROOT` to an app checkout containing `tool/e2e_web/runtime.mjs`, and `ILCHON_PLAYWRIGHT_CORE` to its installed Playwright core directory. `E2E_CHROME` can select an installed Chromium binary. Evidence defaults to `build/diff/<scenario>` and can be directed elsewhere with `MDK_DIFF_EVIDENCE`.

Each facade method takes one JSON string and returns one JSON string. Use `{}` for methods with no fields. Success is `{"ok":true,"value":...}`; errors carry fixed `code`, `retry` and `detail` fields. Mutations expose `dirty` and `revision`; nullable and array values keep this metadata on the outer envelope. `call(name, json)` is equivalent to the named method.

```js
import init, { Facade } from './dist/release/ilchon_mdk_wasm.js';
await init();
const facade = new Facade();
const info = JSON.parse(facade.info('{}'));
const opened = JSON.parse(facade.open(JSON.stringify({
  state: null,
  now_ms: Date.now(),
  identity_pubkey: publicKeyHex,
})));
```

A first open returns a kind-450 `sign_requests` entry. The caller signs its unsigned event and submits `{results:[{request_id,sig}]}` to `sign_complete`. Other account events use the same flow. Welcome requests use `purpose:"welcome_wrap"`; the caller supplies a signed NIP-59 wrap. An engine awaiting its identity proof permits open, export, signature completion and the conformance clock. A valid stored proof is reused on reopen.

`export_state` returns a JSON byte array: `IMDK`, a two-byte big-endian format number, the 20-byte MDK commit, and a SQLite image. The caller encrypts and persists it before sending returned obligations. Before each send, call `attempts_begin`; when `persist_required` is true, persist again before sending. Report relay outcomes through `attempt_report`. The module contains no WebSocket or IndexedDB implementation and does not link the Nostr SDK client or `marmot-session` in its browser dependency graph.

`conformance` adds `conformance_snapshot` and `set_clock_ms`. Release exports omit both. During each browser call the bridge temporarily fixes `Date.now` to the call time, including identity-proof retries, and restores it on return. Engine wall and convergence clocks share that time.

Boundary examples are generated and decoded by `tests/boundary.rs`. Regenerate with `UPDATE_VECTORS=1 cargo test --locked --features conformance --test boundary`. `vectors/boundary.json` contains disposable test identities and randomized cryptographic outputs; it supports cross-language JSON decoding checks rather than byte-for-byte replay of fresh cryptography.

Distribution measurements from the verified build (uncompressed bytes):

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| release wasm | 15,184,076 | `d694f9d0b86fc9e9ad244f64964f05ffae8d4c154234e277e339a0ae09905bc1` |
| release JavaScript | 37,394 | `ba5627a8fca4e5b801214bb294d15bee521a97a77c72674a1f1e0cfea6792732` |
| conformance wasm | 15,237,202 | `6b965e3e322afcf8c373c9f295b1a6c8d8ac0f20a214686a776bad0bb1b90ccb` |
| conformance JavaScript | 38,614 | `236e29341ff3f98f2d349771bfc110c2a4783cc961940b1595fce8f2e226cb1a` |

Each variant includes `info.json`, `SHA256SUMS` and TypeScript declarations. The JavaScript and wasm files need no additional JavaScript module. Embedded build paths are remapped before publication checks.

Validation covers host invariants, Node wasm smoke tests, two identities exchanging ten messages, snapshot reopening, external account signing and the DIFF-01, DIFF-02 and DIFF-05 comparisons. Tests named `fi_<n>_...` in `tests/invariants.rs` are the numbered host invariants; the rest of each name says what it checks. The padded `wire_notice.json` fixture comparison remains unverified. The Dart integration harness is maintained separately.

MIT licensed; NOTICE preserves upstream attribution.
