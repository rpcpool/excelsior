//! Rule ids, typed by their kind so a rule can't be replaced by a rule of another kind,
//! and the counters a session assigns ids from.

use std::{
    fmt,
    hash::{Hash, Hasher},
    marker::PhantomData,
    num::NonZeroU32,
};

use super::{
    account::AccountRule, addresses::AddressListId, change::RequestId, change::RuleChange,
    program::ProgramRule, transaction::TransactionRule,
};

/// The kinds of event a rule filters. Each is a type that can't be built: it only marks
/// a [`RuleId`]'s kind.
pub mod kind {
    /// Account writes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum Account {}

    /// Transactions.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum Transaction {}

    /// Deshred transactions, which have rules of their own.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum DeshredTransaction {}

    /// Program deploys and upgrades.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum Program {}
}

/// A kind of event that takes rules: what its rules are, and how a change puts one.
pub trait RuleKind: Sized {
    /// The kind's finished rule.
    type Rule;

    /// Wraps a rule of this kind in the change that adds or replaces it.
    ///
    /// # Arguments
    ///
    /// * `entry` - The rule and its id.
    ///
    /// # Returns
    ///
    /// The change that puts it.
    fn put(entry: RuleEntry<Self>) -> RuleChange;
}

impl RuleKind for kind::Account {
    type Rule = AccountRule;

    fn put(entry: RuleEntry<Self>) -> RuleChange {
        RuleChange::PutAccount(entry)
    }
}

impl RuleKind for kind::Transaction {
    type Rule = TransactionRule;

    fn put(entry: RuleEntry<Self>) -> RuleChange {
        RuleChange::PutTransaction(entry)
    }
}

impl RuleKind for kind::DeshredTransaction {
    type Rule = TransactionRule;

    fn put(entry: RuleEntry<Self>) -> RuleChange {
        RuleChange::PutDeshredTransaction(entry)
    }
}

impl RuleKind for kind::Program {
    type Rule = ProgramRule;

    fn put(entry: RuleEntry<Self>) -> RuleChange {
        RuleChange::PutProgram(entry)
    }
}

/// A rule's id: unique in the session, across kinds, from 1. Its kind is part of its
/// type, so replacing an account rule with a transaction rule doesn't compile.
///
/// Its trait impls are written by hand: a derive would require them of `K` too, and a
/// rule's kind is only a marker.
pub struct RuleId<K> {
    /// The number sent on the wire.
    pub(crate) number: NonZeroU32,
    /// The rule's kind, only in the type.
    pub(crate) kind: PhantomData<K>,
}

impl<K> Clone for RuleId<K> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<K> Copy for RuleId<K> {}

impl<K> PartialEq for RuleId<K> {
    fn eq(&self, other: &Self) -> bool {
        self.number == other.number
    }
}

impl<K> Eq for RuleId<K> {}

impl<K> Hash for RuleId<K> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.number.hash(state);
    }
}

impl<K> fmt::Debug for RuleId<K> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("RuleId").field(&self.number).finish()
    }
}

impl<K> RuleId<K> {
    /// Wraps a rule's number, as a decoder reads it off the wire. A client takes its rule
    /// ids from [`Subscription`](super::Subscription) and [`FilterChange`](super::FilterChange)
    /// instead, which assign them.
    ///
    /// # Arguments
    ///
    /// * `number` - The number sent on the wire.
    ///
    /// # Returns
    ///
    /// The id, of the kind the caller names.
    pub const fn new(number: NonZeroU32) -> Self {
        Self {
            number,
            kind: PhantomData,
        }
    }

    /// Returns the number sent on the wire, which is never 0.
    ///
    /// # Returns
    ///
    /// The rule's number.
    pub const fn number(self) -> NonZeroU32 {
        self.number
    }

    /// Returns the number sent on the wire.
    ///
    /// # Returns
    ///
    /// The rule's number, at least 1.
    pub fn get(self) -> u32 {
        self.number.get()
    }
}

/// A rule of a kind, with its id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleEntry<K: RuleKind> {
    /// The rule's id.
    pub rule_id: RuleId<K>,
    /// The rule.
    pub rule: K::Rule,
}

/// The counters a session assigns rule, list and request ids from. A
/// [`Subscription`](super::Subscription) starts them, and its session continues them: a
/// [`ChangeSender`](super::ChangeSender) keeps them for its changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionIds {
    /// The last rule id assigned, 0 before the first.
    last_rule_id: u32,
    /// The last address list id assigned, 0 before the first.
    last_address_list_id: u32,
    /// The last request id assigned, 0 before the first.
    last_request_id: u64,
}

impl SessionIds {
    /// Starts every counter before its first id.
    ///
    /// # Returns
    ///
    /// The counters.
    pub(crate) fn new() -> Self {
        Self {
            last_rule_id: 0,
            last_address_list_id: 0,
            last_request_id: 0,
        }
    }

    /// Assigns the next rule id.
    ///
    /// # Returns
    ///
    /// The id, of the kind the caller names.
    ///
    /// # Panics
    ///
    /// When a session has assigned `u32::MAX` rule ids.
    pub(crate) fn next_rule_id<K>(&mut self) -> RuleId<K> {
        self.last_rule_id = self
            .last_rule_id
            .checked_add(1)
            .expect("a session ran out of rule ids");
        // Counting starts at 0 and the addition above checked it, so the id is at least 1.
        let number = NonZeroU32::new(self.last_rule_id).expect("rule ids start at 1");
        RuleId {
            number,
            kind: PhantomData,
        }
    }

    /// Assigns the next address list id.
    ///
    /// # Returns
    ///
    /// The id.
    ///
    /// # Panics
    ///
    /// When a session has assigned `u32::MAX` address list ids.
    pub(crate) fn next_address_list_id(&mut self) -> AddressListId {
        self.last_address_list_id = self
            .last_address_list_id
            .checked_add(1)
            .expect("a session ran out of address list ids");
        let number =
            NonZeroU32::new(self.last_address_list_id).expect("address list ids start at 1");
        AddressListId { number }
    }

    /// Returns the request id the next change sent takes, without assigning it: a change
    /// that isn't sent takes none.
    ///
    /// # Returns
    ///
    /// The id.
    ///
    /// # Panics
    ///
    /// When a session has sent `u64::MAX` changes.
    pub(crate) fn next_request_id(&self) -> RequestId {
        let request_id = self
            .last_request_id
            .checked_add(1)
            .expect("a session ran out of request ids");
        RequestId::new(request_id)
    }

    /// Records that the change with `request_id` was sent.
    ///
    /// # Arguments
    ///
    /// * `request_id` - The id [`SessionIds::next_request_id`] gave it.
    pub(crate) fn request_sent(&mut self, request_id: RequestId) {
        self.last_request_id = request_id.get();
    }

    /// Moves every counter past the ids a decoded subscription already uses.
    ///
    /// # Arguments
    ///
    /// * `last_rule_id` - The highest rule id used.
    /// * `last_address_list_id` - The highest address list id used.
    ///
    /// # Returns
    ///
    /// The counters.
    pub(crate) fn after(last_rule_id: u32, last_address_list_id: u32) -> Self {
        Self {
            last_rule_id,
            last_address_list_id,
            last_request_id: 0,
        }
    }
}
