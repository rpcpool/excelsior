# Migrating from yellowstone-grpc

This guide maps yellowstone-grpc's `SubscribeRequest` and `SubscribeUpdate` to excelsior's `Subscription` and `Event`. It is for code that uses the Dragon's Mouth `Subscribe` stream from Rust. The excelsior names are those of `excelsior-client`.

## What changes

- **A TCP or TLS stream, not gRPC.** `Client::connect`, then `Connection::join`, replaces `GeyserGrpcClient::connect`, then `subscribe`. The token goes to `ClientBuilder::token`, not to an `x-token` header.
- **Rules, not named filters.** A `SubscribeRequest` holds maps of named filters, and every update lists the names it matched in `filters`. A `Subscription` holds rules, and an event doesn't say which rule matched it.
- **No commitment level.** You receive each event as the validator processes it. Each bank then ends with `PROCESSED` and `FINALIZED`, or with `BankDiscarded`. To receive finalized data only, hold a bank's events until its `FINALIZED` (see [Commitment](#commitment)).
- **No confirmed status.** Choose between `PROCESSED` and `FINALIZED`.
- **Bytes and numbers, not strings.** Yellowstone sends block hashes, token balance addresses and token amounts as strings. Excelsior sends 32-byte arrays and `u64`.
- **Logs only on request.** A transaction comes without its log messages unless the subscription calls `fetch_log()`.
- **Filter changes in place.** Yellowstone replaces the whole request when you send a new one. Excelsior changes the rules and address lists you name, and `Message::FilterUpdated` marks the point in your stream where the change applies.
- **No replay and no snapshot.** There is no `from_slot`, and no `is_startup` accounts. After a reconnect, your stream starts at the new join.
- **No ping.** The client runs TCP keepalive. Every session also receives the slot statuses, a few per slot.
- **No events are dropped for you.** A client that reads too slowly is disconnected with `SLOW_CONSUMER`. Narrow your rules rather than subscribe to everything.

## Updates and events

Each `SubscribeUpdate` variant, and the `Payload` of `excelsior_client::views::event` that carries the same data:

| `SubscribeUpdate` | excelsior `Payload` | Notes |
|---|---|---|
| `account` | `Account` | An account the upgradeable BPF loader owns comes as `Program` or `ProgramBuffer` instead, never as `Account`. A token account's close also comes as `ClosedTokenAccount`, with its mint and token owner. |
| `slot` | `SlotStatus`, `BankStarted`, `BankDiscarded` | See [Slot statuses](#slot-statuses). Every session receives them, whatever its rules. |
| `transaction` | `Transaction` | |
| `transaction_status` | `Transaction` | There is no smaller variant. Read the error in `meta().err()`. |
| `block` | none | Collect a bank's events by `bank_id`: its `PROCESSED` comes after the last one. |
| `block_meta` | `BlockMeta` | |
| `entry` | `Entry` | |
| `block_footer` | `BlockFooter` | The certificates are always included. |
| `entry_update_parent` | none | The cleared bank ends with `BankDiscarded`. The replacement bank starts with its own `BankStarted`. |
| `ping`, `pong` | none | |
| `deshred_transaction` (`SubscribeDeshred`) | `DeshredTransaction` | It comes on the same stream as the other events. |
| `deshred_update_parent` (`SubscribeDeshred`) | none | |

### Slot statuses

| Yellowstone `SlotStatus` | excelsior | Difference |
|---|---|---|
| `SLOT_CREATED_BANK` | `BankStarted` | `BankStarted` comes before every event of the bank, also before the account writes made when the bank was created. It has no parent: take the parent from `PROCESSED` or `BlockMeta`. |
| `SLOT_PROCESSED` | `SlotStatus` with `SlotStatusKind::Processed` | It comes after every event of the bank: its account writes, transactions, entries, `BlockMeta` and `BlockFooter`. The validator's processed status can come before the last entries and transactions. |
| `SLOT_CONFIRMED` | none | |
| `SLOT_FINALIZED` | `SlotStatus` with `SlotStatusKind::Finalized` | Once per bank, with its `bank_id`, after its `PROCESSED`. Not in slot order across banks. |
| `SLOT_FIRST_SHRED_RECEIVED`, `SLOT_COMPLETED` | none | |
| `SLOT_DEAD` | `BankDiscarded` | Also sent for a bank on a fork that lost, which yellowstone doesn't report. There is no `dead_error`. |

`SubscribeUpdateSlot.parent` is optional. `PROCESSED` and `FINALIZED` always carry the parent slot.

Every bank you receive ends in one of three ways: `PROCESSED`, then `FINALIZED`; `PROCESSED`, then `BankDiscarded`; or `BankDiscarded` alone. Key your state on `bank_id`, not on `slot`: one slot can have several banks.

## Fields

### Account

Yellowstone wraps a `SubscribeUpdateAccountInfo` in a `SubscribeUpdateAccount`. Excelsior's `Account` holds all the fields itself.

| Yellowstone | excelsior `Account` |
|---|---|
| `slot` | `slot()` |
| `bank_id`, absent for startup accounts | `bank_id()`, always set |
| `is_startup` | none: no snapshot is sent |
| `account.pubkey`, `account.owner` | `pubkey()`, `owner()`: `[u8; 32]` |
| `account.lamports`, `account.executable`, `account.rent_epoch` | `lamports()`, `executable()`, `rent_epoch()` |
| `account.data`, cut by `accounts_data_slice` | `data()`, always whole |
| `account.write_version` | `write_version()`: order the writes to one account in one bank by it |
| `account.txn_signature` | `txn_signature()` |
| `account.txn_id` | none: the transaction's `message_hash()` |

### Transaction

Yellowstone nests a `SubscribeUpdateTransactionInfo`, with a `solana.storage` transaction and meta, in a `SubscribeUpdateTransaction`. Excelsior's `Transaction` is flat.

| Yellowstone | excelsior `Transaction` |
|---|---|
| `slot`, `bank_id` | `slot()`, `bank_id()` |
| `transaction.index` | `index()`: the position in the block; transactions can arrive in another order |
| `transaction.signature`, `transaction.is_vote` | `signature()`, `is_vote()` |
| `transaction.txn_id` | `message_hash()` |
| `transaction.transaction.signatures` | `signatures()` |
| `transaction.transaction.message` | `message()` |
| `message.versioned` | `message().version()`: `Legacy`, `V0` or `V1` |
| `transaction.meta` | `meta()` |

The meta differs in these fields. The others (`fee`, balances, rewards, `compute_units_consumed`, `cost_units`) have the same names.

| `solana.storage.TransactionStatusMeta` | excelsior `TransactionStatusMeta` |
|---|---|
| `err`: the validator's error, bincode-encoded | `err()`: a structured `TransactionError`, with its `kind()`, the instruction's index, the instruction error and the custom code |
| `log_messages` and `log_messages_none` | `log_messages()`: `None` unless the subscription called `fetch_log()`, or when the validator recorded none |
| `inner_instructions` and `inner_instructions_none` | `inner_instructions()`: `None` when the validator recorded none |
| `return_data` and `return_data_none` | `return_data()` |
| `loaded_writable_addresses`, `loaded_readonly_addresses` | `loaded_addresses()`: `writable()`, `readonly()` |
| `pre_token_balances`, `post_token_balances`: `mint`, `owner` and `program_id` as base58 strings; `ui_token_amount` with the amount as a string | the same, with `mint()`, `owner()` and `program_id()` as `[u8; 32]`, and `amount()` as a `u64` beside `decimals()` |

### Block meta, entry, footer

| Yellowstone | excelsior |
|---|---|
| `SubscribeUpdateBlockMeta.blockhash`, `parent_blockhash`: base58 strings | `BlockMeta::blockhash()`, `parent_blockhash()`: `[u8; 32]` |
| `SubscribeUpdateBlockMeta.block_time`, `block_height`: wrapper messages | `block_time()`, `block_height()`: `Option` |
| `SubscribeUpdateBlockMeta.rewards`: rewards and `num_partitions` | `rewards()`, `num_partitions()` |
| `SubscribeUpdateBlockMeta.entries_count` | `entry_count()`: 0 for a block this validator produced |
| `SubscribeUpdateEntry` | `Entry`: the same fields |
| `SubscribeUpdateBlockFooter.block_producer_time_nanos`, `block_user_agent` | `BlockFooter::producer_time_nanos()`, `user_agent()` |
| `SubscribeUpdateBlockFooter.block_final_cert`, `skip_reward_cert`, `notar_reward_cert` | `final_cert()`, `skip_reward_cert()`, `notar_reward_cert()`, in their own layout: see [`events.proto`](../crates/excelsior-protobuf-src/proto/excelsior/v1/events.proto) |

## Filters

Each named filter of a `SubscribeRequest` map becomes one rule. As in yellowstone, an event matches when any rule of its kind matches, and a rule matches when all its conditions hold. The rule functions are in `excelsior_client::filter`.

| `SubscribeRequest` | excelsior `Subscription` |
|---|---|
| `accounts[_].account` | `account().address_is_one_of([..])` |
| `accounts[_].owner` | `account().owner_is_one_of([..])`. With `account` in the same filter, both conditions in one rule. |
| `accounts[_]` with `owner` = the token program, and a `memcmp` on the mint or the owner | `token_account().mint_is_one_of([..])`, `.token_owner_is_one_of([..])`. It covers SPL Token and Token-2022; `.on(TokenProgram::Token)` keeps one. |
| `accounts[_].filters`: `token_account_state` | `token_account()` |
| `accounts[_].filters`: `memcmp` on a discriminator, and on a pubkey at an offset | `discriminated_account(owners, discriminator).pubkey_at(offset).is_one_of([..])` |
| `accounts[_].filters`: any other `memcmp`, `datasize`, `lamports` | none: test `data()` or `lamports()` in your code |
| `accounts[_].nonempty_txn_signature` | none: test `txn_signature()` |
| `accounts_data_slice` | none |
| `accounts[_].owner` = `BPFLoaderUpgradeab1e11111111111111111111111` | `program()` rules. Give each the program id and its program data address: `program_addresses(&program_id)` returns both. |
| `transactions[_].account_include` | `transaction().touches_one_of([..])` |
| `transactions[_].account_exclude` | `transaction().touches_none_of([..])` |
| `transactions[_].account_required` | one `touches_one_of([address])` condition per address, in one rule |
| `transactions[_].vote` | none: test `is_vote()`. `reads_none_of([vote program])` drops vote transactions at the server. |
| `transactions[_].failed` | none: test `meta().err()` |
| `transactions[_].signature` | none |
| `transactions_status` | transaction rules, as `transactions` |
| `blocks` | none |
| `blocks_meta` | `block_meta()` |
| `entry` | `entry()` |
| `block_footer` | `block_footer()` |
| `SubscribeRequestFilterDeshredTransactions` | `deshred_transaction_rule(..)`, with the same conditions as a transaction rule |
| `commitment` | none: see [Commitment](#commitment) |
| `from_slot`, `ping` | none |

Excelsior also has `writes_one_of` and `reads_one_of`, which test only the addresses a transaction may write or only reads. An address list (`Subscription::address_list`) can be shared by several rules and changed address by address later.

## Examples

The examples below write addresses in base58, with [`bs58`](https://crates.io/crates/bs58):

```rust
/// An address, from base58.
fn address(base58: &str) -> [u8; 32] {
    let bytes = bs58::decode(base58).into_vec().expect("base58");
    bytes.try_into().expect("32 bytes")
}
```

### Subscribing

The USDC token accounts, the successful transactions that touch Jupiter, and every block's metadata. With yellowstone:

```rust
use std::collections::HashMap;
use yellowstone_grpc_proto::prelude::{
    CommitmentLevel, SubscribeRequest, SubscribeRequestFilterAccounts,
    SubscribeRequestFilterAccountsFilter, SubscribeRequestFilterBlocksMeta,
    SubscribeRequestFilterTransactions, subscribe_request_filter_accounts_filter::Filter,
    subscribe_request_filter_accounts_filter_memcmp::Data,
    SubscribeRequestFilterAccountsFilterMemcmp,
};

let usdc_accounts = SubscribeRequestFilterAccounts {
    owner: vec!["TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA".to_owned()],
    filters: vec![
        SubscribeRequestFilterAccountsFilter { filter: Some(Filter::Datasize(165)) },
        SubscribeRequestFilterAccountsFilter {
            filter: Some(Filter::Memcmp(SubscribeRequestFilterAccountsFilterMemcmp {
                offset: 0,
                data: Some(Data::Base58("EPjFWdd5AufqSSqeM2qNyx2qmyUmHhRwHg6ZjZ6R5Fbx".to_owned())),
            })),
        },
    ],
    ..Default::default()
};
let jupiter = SubscribeRequestFilterTransactions {
    failed: Some(false),
    account_include: vec!["JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4".to_owned()],
    ..Default::default()
};
let request = SubscribeRequest {
    accounts: HashMap::from([("usdc".to_owned(), usdc_accounts)]),
    transactions: HashMap::from([("jupiter".to_owned(), jupiter)]),
    blocks_meta: HashMap::from([("meta".to_owned(), SubscribeRequestFilterBlocksMeta {})]),
    commitment: Some(CommitmentLevel::Processed as i32),
    ..Default::default()
};
let (_sink, mut stream) = client.subscribe_with_request(Some(request)).await?;
```

With excelsior. The token rule also matches Token-2022 accounts of the mint, and the failed transactions are dropped in the receive loop below:

```rust
use excelsior_client::{
    Client, MioRuntime, Subscription,
    filter::{token_account, transaction},
};

let client = Client::builder()
    .token(std::env::var("EXCELSIOR_TOKEN").ok())
    .start(MioRuntime::default())?;

let mut subscription = Subscription::new();
subscription.account_rule(
    token_account().mint_is_one_of([address("EPjFWdd5AufqSSqeM2qNyx2qmyUmHhRwHg6ZjZ6R5Fbx")]),
);
subscription.transaction_rule(
    transaction().touches_one_of([address("JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4")]),
);
subscription.block_meta();

let connection = client.connect("127.0.0.1:7700").await?;
let (_sender, mut receiver) = connection.join(subscription).await?;
```

### Receiving

With yellowstone, each update is a `SubscribeUpdate` whose `update_oneof` holds the data:

```rust
use futures::StreamExt;
use yellowstone_grpc_proto::prelude::subscribe_update::UpdateOneof;

while let Some(update) = stream.next().await {
    match update?.update_oneof {
        Some(UpdateOneof::Account(update)) => {
            let account = update.account.expect("account");
            println!("{} lamports at slot {}", account.lamports, update.slot);
        }
        Some(UpdateOneof::Transaction(update)) => {
            let transaction = update.transaction.expect("transaction");
            println!("transaction {} at slot {}", transaction.index, update.slot);
        }
        Some(UpdateOneof::BlockMeta(meta)) => {
            println!("block {} at {:?}", meta.slot, meta.block_time.map(|time| time.timestamp));
        }
        _ => {}
    }
}
```

With excelsior, each message is an `Event` whose `payload()` reads the data in place, without copying it:

```rust
use excelsior_client::{Message, views::event::Payload};

let mut messages = Vec::with_capacity(64);
loop {
    receiver.recv_into_extend(&mut messages, 64).await?;
    for message in messages.drain(..) {
        let Message::Event(event) = message else { continue };
        match event.payload() {
            Some(Payload::Account(account)) => {
                println!("{} lamports at slot {}", account.lamports(), account.slot());
            }
            Some(Payload::Transaction(transaction)) => {
                // The filter can't drop failed transactions: test the error here.
                let failed = transaction.meta().is_some_and(|meta| meta.err().is_some());
                if !failed {
                    println!("transaction {} at slot {}", transaction.index(), transaction.slot());
                }
            }
            Some(Payload::BlockMeta(meta)) => {
                println!("block {} at {:?}", meta.slot(), meta.block_time());
            }
            _ => {}
        }
    }
}
```

### Commitment

Yellowstone's `commitment: Finalized` holds every update until its slot is finalized. With excelsior, hold each bank's events yourself, from its `BankStarted` to its `FINALIZED`, and drop them at its `BankDiscarded`. A `Message::Event` owns its buffer, so you can keep it:

```rust
use std::collections::HashMap;

use excelsior_client::{
    Event, Message,
    views::{SlotStatusKind, event::Payload},
};

/// A finalized bank's events, in the order the server sent them.
fn on_finalized(events: Vec<Event>) {
    println!("{} finalized events", events.len());
}

// The events of each bank that isn't final yet, by `bank_id`.
let mut pending: HashMap<u64, Vec<Event>> = HashMap::new();
let mut messages = Vec::with_capacity(64);
loop {
    receiver.recv_into_extend(&mut messages, 64).await?;
    for message in messages.drain(..) {
        let Message::Event(event) = message else { continue };
        let bank_id = match event.payload() {
            Some(Payload::BankStarted(bank)) => {
                pending.insert(bank.bank_id(), Vec::new());
                continue;
            }
            Some(Payload::BankDiscarded(bank)) => {
                pending.remove(&bank.bank_id());
                continue;
            }
            Some(Payload::SlotStatus(status)) => {
                if status.status() == SlotStatusKind::Finalized
                    && let Some(events) = pending.remove(&status.bank_id())
                {
                    on_finalized(events);
                }
                continue;
            }
            Some(Payload::Account(account)) => account.bank_id(),
            Some(Payload::Transaction(transaction)) => transaction.bank_id(),
            Some(Payload::BlockMeta(meta)) => meta.bank_id(),
            _ => continue,
        };
        // Every bank you receive starts with its `BankStarted`.
        if let Some(events) = pending.get_mut(&bank_id) {
            events.push(event);
        }
    }
}
```

For `commitment: Processed` with whole banks, release them at `SlotStatusKind::Processed` instead. Keep them until `FINALIZED` or `BankDiscarded` if you must undo a bank on a fork that lost.

### Changing the filter

With yellowstone, you send a whole new `SubscribeRequest` on the sink, and it replaces the old one. With excelsior, put the addresses you will change in an address list, keep its handle and the rule ids, and change them through the `Sender`:

```rust
use excelsior_client::{Message, Subscription, filter::token_account};

let usdc = address("EPjFWdd5AufqSSqeM2qNyx2qmyUmHhRwHg6ZjZ6R5Fbx");
let mut subscription = Subscription::new();
let wallets = subscription.address_list([address("<wallet A>")]);
subscription.account_rule(token_account().mint_is_one_of([usdc]).token_owner_is_one_of(&wallets));
let connection = client.connect("127.0.0.1:7700").await?;
let (mut sender, mut receiver) = connection.join(subscription).await?;

// Later: one more wallet. The rule stays, and its list changes.
let mut change = sender.change_filter();
change.add_addresses(&wallets, [address("<wallet B>")]);
let request_id = change.send()?;

let mut messages = Vec::with_capacity(64);
loop {
    receiver.recv_into_extend(&mut messages, 64).await?;
    for message in messages.drain(..) {
        match message {
            Message::FilterUpdated(id) if id == request_id => println!("wallet B from here"),
            message => println!("{message:?}"),
        }
    }
}
```
