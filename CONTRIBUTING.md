# Contributing to the MDK WebAssembly module

This repository contains the Rust implementation of the JSON boundary and
the WebAssembly build. The [ilchon app](https://github.com/ilchon/ilchon)
owns the user interface, relay connections and durable storage.

For a problem that spans both repositories, report the two revisions and
link the corresponding changes. Include a small example using disposable
test data. Keep real account data, recovery words, keys, state snapshots
and raw logs private.

## Run a focused test

Use the tool versions and prerequisites in the [README](README.md).
From a clean checkout, prepare the pinned dependency before running Cargo.

```sh
bash tool/prepare_mdk.sh
cargo test --locked --test invariants
```

| What changed | Where to look | Focused check |
| --- | --- | --- |
| Queues, retry timing or delivery | [Invariants](tests/invariants.rs) | `cargo test --locked --test invariants` |
| JSON input or output | [Boundary examples](tests/boundary.rs) | `cargo test --locked --features conformance --test boundary` |
| Message exchange | [Journey](tests/journey.rs) | `cargo test --locked --test journey` |
| Browser module | [Smoke test](tests/wasm_smoke.mjs) and [journey](tests/wasm_journey.mjs) | Follow the build and Node commands in the [README](README.md) |

## Prepare a pull request

1. Keep the change focused. For a bug, include a regression test that fails
   on the base revision and passes with the change.
2. Run the relevant tests first, then the [full check sequence](.github/workflows/check.yml).
   Report skipped or blocked checks and distinguish the release and conformance builds.
3. Describe any changes to the JSON contract, stored state, or pinned dependencies.
   For a contract change, explain how the app reads data written by the prior version.
4. If the app needs a matching change, link both pull requests and record the exact
   pair of commits tested together. Recheck the app against the final module revision
   if the revision changes during review.

## Review an update

Compare the expected and observed results on the same test case. Check whether
the regression test would catch the original failure. For an integration result,
record the browser, build variant and module checksum so another contributor can
identify the artifact used.
