//! The rules a client subscribes with: what it sends in a `Join` and an `UpdateFilter`.
//!
//! A kind's filter is a list of rules, and an event matches if any rule matches it. A
//! rule is a set of conditions, and it matches if all of them hold. These types only
//! hold what a client asked for; the server matches events against them.
//!
//! * Rules start from their kind: [`account`], [`transaction`], [`program`], or a data
//!   shape: [`discriminated_account`], [`discriminated_account_at`], [`token_account`],
//!   [`token_mint`].
//! * A condition's addresses are written in place or come from an [`AddressList`]; a
//!   [`CollectableAddressList`] is one that rules may also collect into.
//! * A [`Subscription`] gathers the rules and lists of a join. A [`FilterChange`] changes
//!   them, built against a [`ChangeSender`]: a client's sender, or a [`Session`], which
//!   records the changes instead of sending them.
//! * With the `prost` feature, [`subscription_message`] and [`change_message`] build the
//!   schema's messages.

mod account;
mod addresses;
mod change;
mod condition;
mod discriminated;
#[cfg(feature = "prost")]
mod encode;
mod error;
mod macros;
mod program;
mod rule_id;
mod session;
mod subscription;
mod token;
mod transaction;

#[cfg(test)]
mod tests;

#[cfg(feature = "prost")]
pub use self::encode::{change_message, subscription_message};
pub use self::{
    account::{AccountConditions, AccountField, AccountRule, NewAccountRule, account},
    addresses::{
        AddressList, AddressListId, AddressListSeed, Addresses, CollectableAddressList, ListKind,
    },
    change::{
        AddressListDelta, ChangeSender, FilterChange, FilterChangeRequest, RequestId, RuleChange,
    },
    condition::{AddressTest, Collect, Condition, Membership},
    discriminated::{
        AtOffset, DataConditions, DataField, DataRule, DiscriminatedAccount,
        DiscriminatedAccountAt, Discriminator, Owners, PubkeyAt, discriminated_account,
        discriminated_account_at,
    },
    error::FilterError,
    program::{NewProgramRule, ProgramConditions, ProgramField, ProgramRule, program},
    rule_id::{RuleEntry, RuleId, RuleKind, SessionIds, kind},
    session::Session,
    subscription::{Subscription, SubscriptionParts, UnfilteredKinds},
    token::{
        TokenAccount, TokenAccountField, TokenMint, TokenMintField, TokenProgram, token_account,
        token_mint,
    },
    transaction::{
        NewTransactionRule, TransactionConditions, TransactionField, TransactionRule, transaction,
    },
};
pub use crate::{Key, program_addresses};
