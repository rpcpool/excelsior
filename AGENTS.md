# AGENTS.md

Guidance for anyone, human or agent, changing the code in this repository. [README.md](README.md) shows how to use the client; this file says how to work on it.

## What this repository holds

The Rust client for excelsior's event stream, and the protocol it speaks. The server isn't here: [`PROTOCOL.md`](crates/excelsior-protobuf-src/proto/excelsior/v1/PROTOCOL.md) is the contract between the two, with the messages in `session.proto` and `events.proto`.

| Crate | Role |
|---|---|
| `excelsior-client` | The library users depend on: the API, the IO thread, TLS, allocators, metrics. Its `tls` module is TLS 1.3's record layer after the handshake. |
| `excelsior-proto` | The client side of the protocol without IO: subscriptions, rules, filter changes, key tables, account deltas and entries. |
| `excelsior-protoview` | Allocation-free read views of the `.proto` messages, generated at build time. |
| `excelsior-prost` | The same messages as `prost` types: what the client encodes, and what the tests' fake server sends. |
| `excelsior-protobuf-src` | The `.proto` files and `PROTOCOL.md`, with their paths for build scripts. No dependency. |
| `excelsior-wire` | The framing every codec shares: the preamble, the 8-byte frame header, the hello and terminal frames, ZLE. |

The build needs no `protoc`: `protox` compiles the `.proto` files in Rust.

## The protocol is the contract

- **Read `PROTOCOL.md` before changing anything a client sends or expects.** A change to the wire changes `PROTOCOL.md`, the `.proto` files and the code together.
- **Nothing is released yet, so nothing is kept for compatibility.** Field numbers, codes and APIs change when a change needs it: no `reserved` entries, shims or migration paths.
- **Size optimizations stay in the frame.** Compression and key tables are frame flags, expanded by the frame reader. Applications never see them, and the `.proto` messages never mention them.

## Goals of the client, in order

1. **A small API that is hard to misuse.** Users never handle frames, request ids or sockets. The types enforce the order: connect, then join, then send and receive.
2. **Low latency, with no lock and no boxing on the data path.** One IO thread owns the sockets and hands each receiver its frames through a lock-free ring.
3. **No allocation per event when the user brings a pool.**

**Whatever the priority, the client stays portable.** It must work on Linux x86_64 and macOS arm64; Windows is a bonus. Prefer cross-platform crates to platform interfaces: TLS runs rustls for the handshake and its own record layer on aws-lc-rs, never a kernel's TLS.

## Code conventions

- **Workspace:** every crate under `crates/<name>`. Dependency versions are declared once, in the root `[workspace.dependencies]`. Keep every dependency list sorted, alphabetically or in commented groups.
- **Toolchain:** pinned by `rust-toolchain.toml`. Rust 2024 edition.
- **Errors** are typed enums with `thiserror`, one per module. No `anyhow` in the libraries. No `unwrap` or `expect` outside tests unless the reason it can't fail is written next to it.
- **`unsafe`:** every block has a `// SAFETY:` comment, and every atomic says why its ordering is correct.
- **Secrets** (auth tokens, TLS keys): every copy the code makes is wiped with `zeroize` when its use ends, on every path, errors included. No type holding one derives `Debug`, and no error or log line prints one. What a dependency keeps unwiped is written at the call site.
- **Names say what they belong to:** `connection_index`, `subscriber_id`, `payload_len`, never a bare `slot`, `id`, `index` or `len`. A bare `slot` is a Solana slot. Spell words out: `index`, not `idx`.
- **At most four parameters per function,** `self` not counted. Past four, bundle the values that travel together into a struct named for what they do together.
- **No implicit order between calls.** When calls must happen in an order, one type owns the sequence and its methods consume `self` to move on. A comment such as "call X first" is a sign the order belongs in a type.
- **A type with a lifecycle is one enum** whose variants own exactly what exists in that state, not a set of `Option`s and `bool`s read together.

### Doc comments

- **Say what the signature and body don't, then stop:** a summary naming the parameters that matter, plus `# Errors`, `# Panics` and `# Safety` where they apply. No `# Arguments` or `# Returns` sections. One line at most on tests and test helpers.
- **Every item mentioned is an intra-doc link,** and a public item never links to a private one.
- **A `pub` or `pub(crate)` type with behavior ends with an `# Examples` section,** showing its own API as its callers use it.
- **Public docs speak the user's vocabulary:** connections, sessions, events, filters. Never the server's internals. A terminal code is explained by what the client should do about it.
- **A `//` comment goes above every line that relies on a fact it doesn't show:** a constant's value, a bit trick, an order that matters, a protocol rule. It names the fact and where it comes from.
- **Comments describe the code as it is,** never how it used to be: history goes in the commit message.

## Tests

Every change ships with its tests, in the same change.

- **Every new module has unit tests,** beside the code, in its `tests.rs`.
- **Every error variant, early return, panic and boundary has a test of its own:** exactly at a limit and one past it; a resource exactly full, one past full, and freed then reused; untrusted input cut at every byte and changed at every byte.
- **Code built on atomics gets a loom model,** in a `loom_tests` module beside its unit tests, run under `--cfg client_loom`.
- **Expectations come from the design,** not from what the code does today. A failing test is never weakened to pass, and a flaky test is diagnosed before it is fixed, never retried.
- **The integration tests** (`crates/excelsior-client/tests/`) run real sockets against a scripted fake server (`tests/support/mod.rs`). After changing the IO thread, the rings or the frame reader, run them several times to catch a race.
- **Allocation tests** count each thread's allocations with a counting global allocator: the library's unit tests share one (`test_alloc`), and an integration test that needs one is a binary of its own.

## Definition of done

A change is done when all of these pass with no warnings, from the workspace root:

```sh
cargo fmt --all --check
cargo build
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p excelsior-client --all-targets --no-default-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace
RUSTFLAGS="--cfg client_loom" cargo test -p excelsior-client --release --lib loom_tests --target-dir target/loom
cargo check -p excelsior-client --no-default-features --target aarch64-apple-darwin
```

- **`client_loom`, not `loom`:** tokio, a dev-dependency, reads `--cfg loom` too.
- **The last line keeps the client compiling on macOS** without its `tls` feature, which needs a C cross-compiler for `aws-lc-rs`.
- **Two of the client's unit tests read `/proc/sys/net/core/rmem_max`** (`rt::mio::tcp::tests`), and fail where it doesn't exist, as in some containers.

## Commits

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/): `<type>(<scope>): <description>`, such as `fix(client): ...` or `docs(protocol): ...`.
