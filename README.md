# MDK JSON facade

MDK v0.17.0 exposes the synchronous JSON facade and the asynchronous browser session API. Relay connections, durable storage and account signing belong to the caller. Account private keys never enter the browser module.

The engine is pinned to `4df811aea99269b437a6023be9446a5141e93cbe`, OpenMLS to `6100df3fb1d8c3eeab53e349fcbd621f98c44fe2`, Rust to 1.97.1 and wasm-bindgen to 0.2.118. Browser patches 0001–0007 apply in order; patch 0004 excludes Cargo.toml and patch 0007 supplies its workspace members. The two generated workspace placeholders contain no implementation and are not dependencies of the facade.

To reproduce the browser artifacts, use Ubuntu 24.04 with Ubuntu Clang 18.1.3 (1ubuntu1) and set `CC_wasm32_unknown_unknown=clang-18`. The build prefers `clang-18` when available. SQLite embeds the compiler version in the module, so other compilers can change the SHA-256 digest.

The browser build uses Python 3.12+ and Cargo's crates.io archive cache. It verifies the pinned `sqlite-wasm-rs` archive and builds a local copy without SQLite's file URI option for disabling VFS locks. Regular file locking stays enabled. In-memory databases, the native dependency and the SQLite image format are unchanged.

For test selection, review steps and changes shared with the app, see
[Contributing](CONTRIBUTING.md).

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

The following command compares the original `AccountDeviceRuntime` with the conformance facade running in Chromium across all eight scenarios (`bash tool/diff.sh --all`). Both use the same scripted relay replies and clock, and compare normalized native and browser JSONL byte for byte. DIFF-01 checks the secondary relay retry after 5 seconds. DIFF-02 checks rollback after three refusals. DIFF-03 checks that a commit stored by the relay before an interrupted acknowledgement is sent again with identical bytes after reopening. DIFF-04 checks concurrent self-updates converging to the same selected winner and final epoch. DIFF-05 checks reopening the stored queue and publishing its application event once the commit is confirmed after the 30-second retry. DIFF-06 checks reopening immediately after an invite commit confirms so the held Welcome publishes once and replay is rejected as duplicate. DIFF-07 checks eight missing acknowledgements, the retry delays up to one hour and a single confirmation. DIFF-08 checks a deferred future-epoch application arriving before its commit, converging to deliver once and ignoring replay.

```sh
cargo build --locked --manifest-path diff-native/Cargo.toml --target-dir target
bash tool/diff.sh --all
```

The browser comparisons use the conformance distribution and the disposable test signer built above. Set `ILCHON_APP_ROOT` to an app checkout containing `tool/e2e_web/runtime.mjs`, and `ILCHON_PLAYWRIGHT_CORE` to its installed Playwright core directory. `E2E_CHROME` can select an installed Chromium binary. Evidence defaults to `build/diff/<scenario>` and can be directed elsewhere with `MDK_DIFF_EVIDENCE`.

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

`export_state` returns a JSON byte array: `IMDK`, a two-byte big-endian format number, the 20-byte MDK commit, and a SQLite image. The caller encrypts and persists it before sending returned obligations. Before each send, call `attempts_begin`; when `persist_required` is true, persist again before sending. Report relay outcomes through `attempt_report`. The module contains no WebSocket or IndexedDB implementation and does not link the Nostr SDK client.

### Browser sessions

Both browser distributions enable `browser-session`, which links `marmot-session` and exposes `BrowserSession.apiVersion() == 1`. The default Cargo build without this feature keeps the original facade. The browser build also applies the session clock adjustment in `tool/patch_session_clock.py`.

Use `BrowserSession.open` and its host callbacks for new sessions. The MDK account-device runtime manages session state, delivery obligations and retries. The caller provides signing, subscriptions, publishing and durable storage. The session image and its slot must be saved together. Keep existing JSON facade state on its original API. Its exported bytes cannot be opened as a browser session image.

When a confirmed commit has only one accepting relay, the facade keeps the original event for up to seven days. `call('retained_commits', '{}')` lists retired entries with `event_id`, `room_id`, `acknowledged_relay` and `check_at_ms`. At or after that time, check the accepting relay for the event. Only after a completed lookup reports it missing, call `republish_same_bytes` with `event_id` and `now_ms`. If `staged` is true, persist the new state before submitting the returned obligations. A second relay acceptance or a peer advancing beyond the source epoch ends retention. The facade observes peer progress from engine events. An adapter that independently verifies peer progress can also report `room_id` and `epoch` through `peer_progress_seen`.

`conformance` adds `conformance_snapshot` and `set_clock_ms`. Release exports omit both. During each browser call the bridge temporarily fixes `Date.now` to the call time, including identity-proof retries, and restores it on return. Engine wall and convergence clocks share that time.

Boundary examples are generated and decoded by `tests/boundary.rs`. Regenerate with `UPDATE_VECTORS=1 cargo test --locked --features conformance --test boundary`. `vectors/boundary.json` contains disposable test identities and randomized cryptographic outputs; it supports cross-language JSON decoding checks rather than byte-for-byte replay of fresh cryptography.

After a resume, `queued_send_wake_ms` includes pending network retry deadlines from MDK. Use the earlier of this deadline and the ordinary host wake. A connectivity change can still wake the session immediately.

The browser reports each relay's history range through `history_begin`, `history_finish` and `history_stuck`. MDK owns the initial post-join fetch deadline and outcome. A partial response, an old subscription or an undrained event cannot complete the fetch. If it expires, outstanding per-relay ranges remain available for recovery.

Reference measurements for the browser session distribution (uncompressed bytes). When reproducing a pinned build, check out the exact source commit recorded in the application lock before generating `info.json`.

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| release wasm | 17,282,948 | `256b2536cd1d76907b1065b520a9914bce948cb8bfad2b886bbf81dc9c1db318` |
| release JavaScript | 45,479 | `fef63eb1fa2aa3ff0a69db87397c1d02e2ea13b0b4409ec690e606b2b93e5f74` |
| conformance wasm | 17,509,323 | `560272eb94350edfa5631d3e99a01d4330b5235ec5b067e1c65388b7bef2f5a3` |
| conformance JavaScript | 46,699 | `83f0771dc1bfb830db91f0a71731d87f9b71744000b0a28e736a1532ef86d637` |

Each variant includes `info.json`, `SHA256SUMS` and TypeScript declarations. The JavaScript and wasm files need no additional JavaScript module. Embedded build paths are remapped before publication checks.

Validation covers host invariants, Node wasm smoke tests, two identities exchanging ten messages, snapshot reopening, external account signing and the DIFF-01 through DIFF-08 comparisons. Tests named `fi_<n>_...` in `tests/invariants.rs` are the numbered host invariants; the rest of each name says what it checks. The padded `wire_notice.json` fixture comparison remains unverified. The Dart integration harness is maintained separately.

MIT licensed; NOTICE preserves upstream attribution.
