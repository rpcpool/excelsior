//! The client side of excelsior's protocol, without IO, as quinn-proto is to quinn: what a
//! client sends and what it makes of what it receives. It never touches a socket, a thread
//! or a clock; `excelsior-client` drives it.
//!
//! * [`rules`]: the rules and address lists a client subscribes with ([`Subscription`]),
//!   and a change to them ([`FilterChange`]).
//! * [`kind`]: the event [`Kind`]s a subscription receives.
//! * [`message`]: the messages a client sends ([`ClientMessage`]).
//! * [`encoder`]: how they are encoded ([`ClientMessageEncoder`]), with prost by default
//!   ([`ProstEncoder`]).
//! * [`program`]: the addresses to list to follow a program ([`program_addresses`]).
//! * [`blocks`]: where a session's delta entries and account entries take their blocks
//!   ([`blocks::BlockSource`]).
//! * [`delta`]: a session's delta entries, and the plain payload each account delta
//!   frame expands to ([`delta::DeltaEntries`]).
//! * [`entries`]: a session's account entries, and the plain payload each account entry
//!   frame rebuilds ([`entries::Entries`]).
//! * [`key_table`]: a session's key table, which key table frames set and a KEYS frame's
//!   table references read ([`key_table::KeyTable`]).

pub mod blocks;
pub mod delta;
pub mod encoder;
pub mod entries;
pub mod key_table;
pub mod kind;
pub mod message;
pub mod program;
pub mod rules;

#[cfg(feature = "prost")]
pub use self::encoder::ProstEncoder;
pub use self::{
    encoder::ClientMessageEncoder,
    kind::{Key, Kind, Kinds},
    message::ClientMessage,
    program::{UPGRADEABLE_LOADER, program_addresses, program_data_address},
    rules::{FilterChange, FilterChangeRequest, RequestId, Subscription},
};
