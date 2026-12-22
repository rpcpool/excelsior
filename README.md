# excelsior

**Solana's event stream, 5–30× lighter.** Excelsior streams account writes, transactions and blocks from a Solana validator as it processes them. On the full firehose it sends 5 to 30 times fewer bytes than yellowstone-grpc, with lower latency on average and in the tail.

Built for traders who want the lowest latency and the lowest overhead.

This repository holds the Rust client.

## Who it's for

Trading systems that act on chain events and need them first, with the least bandwidth spent to receive them. If you need replay from a past slot, a confirmed commitment level or filters on millions of addresses, excelsior is not built for that: see [Strict by design](#strict-by-design).

## Why excelsior

- **Lower latency, average and tail.** The server sends each event as the validator produces it.
- **5–30× less bandwidth.** The same events in far fewer bytes. The client restores every event before your code sees it, so you change nothing.
- **No copy, no deserialization.** Each event is a [protoview](crates/excelsior-protoview) view over the bytes the client received. One pass checks the message, then every getter reads its field in place: nothing is decoded into structs, and no account data is copied. With a buffer pool, the client allocates nothing per event.
- **Consistent, focused types.** Every hash, pubkey and signature is raw bytes, everywhere: never a base58 string in one message and bytes in the next. Token amounts are `u64`. Each message has one job and holds its fields directly: an `Account` is the account, a `Transaction` is the transaction, with no wrapper around them.
- **Only what you need.** Transaction logs are off by default: they are about 40% of a transaction's bytes. Turn them on with `fetch_log()` when you use them.
- **Token accounts are first-class.** One rule selects token accounts by mint, wallet, delegate or close authority, and mints by mint or freeze authority. You name the fields; you don't compute `memcmp` offsets. The rule covers SPL Token and Token-2022, also Token-2022 accounts with extensions, which a `datasize` filter misses.
- **Whole blocks, in order.** Each block arrives whole and in order, then is marked processed, then finalized or discarded.
- **Filters that do the work on the server.** Program accounts by type, and transactions by the accounts they touch, write or only read.
- **Live filter changes.** Add or remove rules and addresses without reconnecting.
- **An easy move from yellowstone-grpc.** A guide maps every update, field and filter (see below).

## Strict by design

These rules keep latency low for every trader on the server: no client slows the stream down for the others. Expect excelsior to be stricter than the streams you know:

- **Keep up, or filter more.** The server holds a limited, bounded backlog for you. A client that falls past its end is cut off early, and the server never skips events to let you catch up. If you can't keep up, narrow your filter.
- **Filter by category, not by a list of millions of accounts.** A session lists at most 4,000 addresses by default. Subscribe by owner, and exclude the few noisy accounts you don't want:

  ```rust
  subscription.account_rule(
      account()
          .owner_is_one_of([address("<your program>")])
          .address_is_none_of([address("<a spammy account>")]),
  );
  ```

- **Need more filters? Open more connections.** Each connection has its own filter and its own limits, such as 16 rules per kind by default.
- **Filter updates are small and few.** By default, a session sends at most 10 updates a second, each up to 256 KiB. An update adds or removes some addresses; it can't carry hundreds of thousands of accounts.
- **Need a very granular filter? Filter locally.** Take a broader filter from the server and finish the job in your code. Even then, excelsior cuts your bandwidth about 10 times compared with yellowstone-grpc.

## Compared with yellowstone-grpc

Excelsior carries the same data as yellowstone-grpc's `Subscribe` stream. The two differ in how they deliver it:

| | yellowstone-grpc | excelsior |
|---|---|---|
| Transport | gRPC | TCP or TLS |
| Commitment | `processed`, `confirmed` or `finalized`, chosen per request | none: every event as it is processed, then each bank's `PROCESSED`, `FINALIZED` or `BankDiscarded` |
| Forks | `SLOT_DEAD` for a dead slot | `BankDiscarded` for every bank that will never be final, also on a fork that lost |
| Account filters | address, owner, `memcmp`, `datasize`, `lamports`, token account state | address, owner, token account and mint fields, discriminator with a pubkey at an offset |
| Transaction filters | include, exclude, required accounts; vote; failed; signature | addresses touched, written or only read, each as one of or none of a list |
| Filter changes | a new request replaces the old one | rules and address lists change in place, and `FilterUpdated` marks where |
| Whole blocks | the `blocks` update | none: collect a bank's events by `bank_id` |
| Transaction logs | always sent | sent on request, with `fetch_log()` |
| Replay | `from_slot` | none: a new session starts at its join |

### A simpler filter API

A yellowstone-grpc `SubscribeRequest` has eight maps of named filters, and each kind has options of its own: base58 strings, `memcmp` offsets in three encodings, `datasize`, lamport comparisons, `vote` and `failed` flags, include, exclude and required account lists. To change one filter, you send the whole request again.

Excelsior has one model for every kind:

```
events of a kind = rule₁ OR rule₂ OR …
rule             = condition₁ AND condition₂ AND …
condition        = field is one of [addresses]  |  field is none of [addresses]
```

- **The same shape everywhere.** Accounts, token accounts, mints, program accounts and transactions all use rules of `_one_of` and `_none_of` conditions. Every address is 32 bytes.
- **Fields by name, checked by the compiler.** `token_account()` offers `mint_is_one_of`, and `transaction()` offers `writes_one_of`. A condition that doesn't fit the kind doesn't compile. A rule with no condition doesn't compile either: write `any()` to ask for every event of a kind, so a missing condition never turns into a firehose.
- **Address lists, shared.** Name a set of addresses once and use it in several rules. Add or remove addresses later, and every rule that uses the list changes at the same point.
- **Changes in place.** Replace or remove one rule by its id, or change one list. `Message::FilterUpdated` marks the exact point in your stream where the change applies.

### Migrating from yellowstone-grpc

Each `SubscribeUpdate` variant has an excelsior `Payload`, except these: `block`, `entry_update_parent` and `ping`.

| `SubscribeUpdate` | excelsior `Payload` |
|---|---|
| `account` | `Account`, or `Program` and `ProgramBuffer` for the upgradeable BPF loader's accounts; a token account's close also as `ClosedTokenAccount` |
| `transaction`, `transaction_status` | `Transaction` |
| `slot` | `SlotStatus`, `BankStarted`, `BankDiscarded` |
| `block_meta`, `entry`, `block_footer` | `BlockMeta`, `Entry`, `BlockFooter` |
| `deshred_transaction` | `DeshredTransaction` |

[docs/migrating-from-yellowstone-grpc.md](docs/migrating-from-yellowstone-grpc.md) maps every field and filter, with the same examples written for both clients.

## Getting started

Add the client to your project:

```sh
cargo add excelsior-client
```

The client's API is async, but it needs no async runtime: its own IO thread does every socket's work, and its futures run on any executor. The examples below use tokio, and [`bs58`](https://crates.io/crates/bs58) to write addresses in base58.

```rust
use excelsior_client::{Client, Message, MioRuntime, Subscription, filter::account};

/// An address, from base58.
fn address(base58: &str) -> [u8; 32] {
    let bytes = bs58::decode(base58).into_vec().expect("base58");
    bytes.try_into().expect("32 bytes")
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::builder().start(MioRuntime::default())?;

    // Every account the SPL token program owns, and every block's metadata.
    let mut subscription = Subscription::new();
    subscription.account_rule(
        account().owner_is_one_of([address("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")]),
    );
    subscription.block_meta();

    let connection = client.connect("127.0.0.1:7700").await?;
    let (_sender, mut receiver) = connection.join(subscription).await?;
    println!("joined as session {}", receiver.session_id());

    let mut messages = Vec::with_capacity(64);
    loop {
        receiver.recv_into_extend(&mut messages, 64).await?;
        for message in messages.drain(..) {
            if let Message::Event(event) = message {
                println!("{event:?}");
            }
        }
    }
}
```

`recv_into_extend` waits for a message, then appends every message that is ready, up to its limit. Reuse the same `Vec` with room for the limit, and receiving allocates nothing.

## Choosing what you receive

A `Subscription` holds rules, one kind of event each. An event matches if any rule of its kind matches it, and a rule matches if all its conditions hold. A kind with no rule receives nothing.

| Rule | Matches | Conditions |
|---|---|---|
| `account()` | account writes | `address_is_one_of`, `owner_is_one_of` |
| `token_account()` | SPL token and Token-2022 token accounts | `mint_is_one_of`, `token_owner_is_one_of`, `delegate_is_one_of`, `close_authority_is_one_of` |
| `token_mint()` | SPL token and Token-2022 mints | `mint_authority_is_one_of`, `freeze_authority_is_one_of` |
| `discriminated_account(..)`, `discriminated_account_at(..)` | accounts whose data starts with a discriminator, by owner or by address | `pubkey_at(offset)`, then `is_one_of` |
| `transaction()` | executed transactions | `touches_one_of`, `writes_one_of`, `reads_one_of` |
| `program()` | program deploys and upgrades | the address of the program or of its program data account |

Every `_one_of` condition has a `_none_of` twin. The rule functions are in `excelsior_client::filter`.

Each rule can also be `any()`, every event of its kind. `Subscription::every([Kind::Transaction, Kind::BlockMeta])` builds one `any()` rule per kind. Entries, block metadata and block footers take no rule: `entry()`, `block_meta()` and `block_footer()` turn them on.

Every session also receives the bank events, whatever its filter: `BankStarted`, then the bank's events, then the slot status `PROCESSED` once every event of the bank was sent, then `FINALIZED`, or `BankDiscarded` for a bank that will never be final.

The snippets below reuse `client` and `address` from the example above.

### Token accounts of a list of wallets

An address list can be shared by several rules, and changed later without replacing them:

```rust
use excelsior_client::{Subscription, filter::token_account};

let usdc = address("EPjFWdd5AufqSSqeM2qNyx2qmyUmHhRwHg6ZjZ6R5Fbx");
let mut subscription = Subscription::new();
let wallets = subscription.address_list([address("<a wallet, in base58>")]);
subscription.account_rule(token_account().mint_is_one_of([usdc]).token_owner_is_one_of(&wallets));
```

### Transactions, with their logs

Transactions arrive **without their log messages** unless you ask for them: logs are about 40% of a transaction's bytes. Ask with `fetch_log()`. Like the kinds, it is fixed when the session joins.

```rust
use excelsior_client::{Message, Subscription, filter::transaction, views::event::Payload};

let mut subscription = Subscription::new();
subscription.transaction_rule(
    transaction().touches_one_of([address("JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4")]),
);
subscription.fetch_log();

let connection = client.connect("127.0.0.1:7700").await?;
let (_sender, mut receiver) = connection.join(subscription).await?;

let mut messages = Vec::with_capacity(64);
loop {
    receiver.recv_into_extend(&mut messages, 64).await?;
    for message in messages.drain(..) {
        let Message::Event(event) = message else { continue };
        let Some(Payload::Transaction(transaction)) = event.payload() else { continue };
        let Some(meta) = transaction.meta() else { continue };
        // Still `None` when the validator recorded no logs.
        let Some(logs) = meta.log_messages() else { continue };
        for line in logs.items_bytes() {
            println!("{}: {}", transaction.slot(), String::from_utf8_lossy(line));
        }
    }
}
```

### Closed accounts

A closed account comes as an `Account` write with 0 lamports, with its owner and data gone. A token account's close also comes as a `ClosedTokenAccount`, with its token program, mint, token owner and balance before the close. Your account rules match it as the account was before the close: the token accounts of a list of wallets above get their closes too.

To get every closed account, whatever your account rules, call `send_all_closed_account()`. Like `fetch_log()`, it is fixed when the session joins. It sends a lot of events: every account the cluster closes.

```rust
use excelsior_client::Subscription;

let mut subscription = Subscription::new();
subscription.send_all_closed_account();
```

[PROTOCOL.md](crates/excelsior-protobuf-src/proto/excelsior/v1/PROTOCOL.md#closed-accounts) has the details.

## Changing the filter

Keep the ids a `Subscription` hands out: a change replaces or removes a rule by its id, and adds or removes a list's addresses by the list. A change applies as a whole, and `Message::FilterUpdated` marks where it takes effect: every event after it is matched with the new rules.

```rust
use excelsior_client::{Message, Subscription, filter::token_account};

let mut subscription = Subscription::new();
let usdc = address("EPjFWdd5AufqSSqeM2qNyx2qmyUmHhRwHg6ZjZ6R5Fbx");
let wallets = subscription.address_list([address("<wallet A>")]);
let usdc_rule = subscription
    .account_rule(token_account().mint_is_one_of([usdc]).token_owner_is_one_of(&wallets));
let connection = client.connect("127.0.0.1:7700").await?;
let (mut sender, mut receiver) = connection.join(subscription).await?;

// One more wallet, and every mint those wallets hold instead of USDC alone.
let mut change = sender.change_filter();
change.add_addresses(&wallets, [address("<wallet B>")]);
change.replace_rule(usdc_rule, token_account().token_owner_is_one_of(&wallets));
let request_id = change.send()?;

let mut messages = Vec::with_capacity(64);
loop {
    receiver.recv_into_extend(&mut messages, 64).await?;
    for message in messages.drain(..) {
        match message {
            Message::FilterUpdated(id) if id == request_id => println!("new rules from here"),
            message => println!("{message:?}"),
        }
    }
}
```

## TLS and authentication

A server that authenticates takes a token when the session joins. A server that listens for TLS needs a `TlsConnector` (the `tls` feature, on by default). Connect by the name on the server's certificate: the connector checks the certificate against it.

```rust
use excelsior_client::{Client, MioRuntime, TlsConnector, Subscription, Kind};

// Trusts the system's certificate store; `TlsConnector::builder().ca_file(..)` adds a
// private CA.
let runtime = MioRuntime::new(TlsConnector::new()?);
let client = Client::builder()
    .token(std::env::var("EXCELSIOR_TOKEN").ok())
    .start(runtime)?;

let connection = client.connect("stream.example.com:7700").await?;
let (_sender, _receiver) = connection.join(Subscription::every([Kind::BlockMeta])).await?;
```

A wrong or missing token ends the join with `JoinError::Terminated` and `ErrorCode::Unauthenticated`. A certificate that doesn't match the name fails the connect.

## The session id

Every session has an id, a UUIDv7. Quote it whenever you ask your RPC provider for help. The provider tracks each session in detail: when it joined, how much it received, when it started to fall behind, and why it ended. With the id, your provider finds your session at once, and can tell you what happened to it instead of guessing.

Log the id when you join, and with every error:

- Once joined, `receiver.session_id()` returns it.
- A refused join's error message starts with it, as `0190e7a4-…: <reason>`.
- A `RecvError` or `UpdateError` doesn't name the session: log the id beside it.

## More

- **Allocation-free receiving:** give the session a `PoolAllocator` (`excelsior_client::alloc`), and receiving allocates nothing per event.
- **Busy polling:** `receiver.try_recv()` takes one message without waiting.
- **Metrics:** `Client::metrics` reports what the runtime counts as OpenTelemetry instruments of your application's meter.
- **Owned types:** the `prost` feature adds `ToProst`, which decodes an event again into `prost`'s owned types.
- **Quotas:** the server limits the addresses, rules and filter changes of one session. The client's crate docs list the defaults and the error each one gives.

The crate docs (`cargo doc -p excelsior-client --open`) cover each of these, with examples.

## Crates

| Crate | What it is |
|---|---|
| [`excelsior-client`](crates/excelsior-client) | The client: connect, join with a filter, receive events, change the filter, over TCP or TLS. Start here. |
| [`excelsior-proto`](crates/excelsior-proto) | The protocol's client side, without IO. |
| [`excelsior-protoview`](crates/excelsior-protoview) | Read-only, allocation-free views of the protobuf messages, generated at build time. The events you receive are these views. |
| [`excelsior-prost`](crates/excelsior-prost) | The same messages as `prost` types, for code that wants owned values. |
| [`excelsior-wire`](crates/excelsior-wire) | The wire framing. |
| [`excelsior-protobuf-src`](crates/excelsior-protobuf-src) | The `.proto` files and the protocol's specification, `PROTOCOL.md`, for build scripts that generate their own code. |

## License

Apache-2.0. See [LICENSE](LICENSE).
