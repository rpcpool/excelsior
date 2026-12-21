//! A change to a session's rules and address lists: rules added, replaced or removed,
//! lists created, and addresses added to and removed from lists.

use std::num::NonZeroU32;

use crate::Key;

use super::{
    account::AccountRule,
    addresses::{AddressList, AddressListId, AddressListSeed, CollectableAddressList, ListKind},
    program::ProgramRule,
    rule_id::{RuleEntry, RuleId, RuleKind, SessionIds, kind},
    session::Session,
    transaction::TransactionRule,
};

/// The id of a change, echoed when it takes effect: every event after that point is
/// matched with the new rules and lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RequestId {
    /// The number sent on the wire.
    request_id: u64,
}

impl RequestId {
    /// Wraps a change's number, as a decoder reads it off the wire. A client takes request
    /// ids from [`FilterChange::send`], which assigns them.
    ///
    /// # Arguments
    ///
    /// * `request_id` - The number sent on the wire.
    ///
    /// # Returns
    ///
    /// The id.
    pub const fn new(request_id: u64) -> Self {
        Self { request_id }
    }

    /// Returns the number sent on the wire.
    ///
    /// # Returns
    ///
    /// The change's number, at least 1.
    pub fn get(self) -> u64 {
        self.request_id
    }
}

/// One change to a rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleChange {
    /// Adds an account rule, or replaces the one with its id.
    PutAccount(RuleEntry<kind::Account>),
    /// Adds a transaction rule, or replaces the one with its id.
    PutTransaction(RuleEntry<kind::Transaction>),
    /// Adds a deshred transaction rule, or replaces the one with its id.
    PutDeshredTransaction(RuleEntry<kind::DeshredTransaction>),
    /// Adds a program rule, or replaces the one with its id.
    PutProgram(RuleEntry<kind::Program>),
    /// Removes a rule. One that names no rule does nothing.
    Remove {
        /// The rule's number.
        rule_id: NonZeroU32,
    },
}

/// Addresses added to and removed from one list. Adding one the list has, or removing one
/// it doesn't, does nothing. On a collectable list, a removal also keeps the address
/// from being collected again until it is added back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressListDelta {
    /// The list changed.
    pub address_list_id: AddressListId,
    /// The addresses added, in the order given.
    pub add: Vec<Key>,
    /// The addresses removed, in the order given.
    pub remove: Vec<Key>,
}

/// A change as it was sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterChangeRequest {
    /// Its id.
    pub request_id: RequestId,
    /// The rules added, replaced and removed, in the order given.
    pub rule_changes: Vec<RuleChange>,
    /// The lists created, in the order created.
    pub new_address_lists: Vec<AddressListSeed>,
    /// The addresses added to and removed from lists, one delta per list.
    pub address_list_deltas: Vec<AddressListDelta>,
}

impl FilterChangeRequest {
    /// Counts the addresses the change carries: those written in its rules, those its new
    /// lists start with, and those its deltas add and remove.
    ///
    /// # Returns
    ///
    /// The count, an address given twice counted twice.
    pub fn address_count(&self) -> usize {
        let in_rules: usize = self
            .rule_changes
            .iter()
            .map(|change| match change {
                RuleChange::PutAccount(entry) => entry.rule.address_count(),
                RuleChange::PutTransaction(entry) => entry.rule.address_count(),
                RuleChange::PutDeshredTransaction(entry) => entry.rule.address_count(),
                RuleChange::PutProgram(entry) => entry.rule.address_count(),
                RuleChange::Remove { .. } => 0,
            })
            .sum();
        let in_lists: usize = self
            .new_address_lists
            .iter()
            .map(|list| list.addresses.len())
            .sum();
        let in_deltas: usize = self
            .address_list_deltas
            .iter()
            .map(|delta| delta.add.len() + delta.remove.len())
            .sum();
        in_rules + in_lists + in_deltas
    }
}

/// What a [`FilterChange`] is built against and sent through: the session's id counters,
/// and the connection the change goes out on. A client's sender is one; a [`Session`]
/// records the changes instead.
pub trait ChangeSender {
    /// Why a change wasn't sent.
    type Error;

    /// Returns the session's id counters, which a change assigns its rules' and lists'
    /// ids from.
    ///
    /// # Returns
    ///
    /// The counters.
    fn ids(&mut self) -> &mut SessionIds;

    /// Sends a finished change, its request id assigned.
    ///
    /// # Arguments
    ///
    /// * `request` - The change.
    ///
    /// # Returns
    ///
    /// `Ok(())` once it is queued or recorded.
    ///
    /// # Errors
    ///
    /// Why it wasn't sent: the change then takes no request id.
    fn send_change(&mut self, request: FilterChangeRequest) -> Result<(), Self::Error>;
}

/// A change being built: rules and lists to add, replace and remove, applied as a whole
/// when sent. It borrows its sender, which assigns the ids: a client's sender, or a
/// [`Session`].
///
/// # Examples
///
/// ```ignore
/// let mut change = session.change_filter();
/// change.add_addresses(&wallets, [W3]);
/// change.remove_addresses(&wallets, [W1]);
/// let eurc_rule = change.account_rule(
///     token_account().mint_is_one_of([EURC]).token_owner_is_one_of(&wallets),
/// );
/// change.replace_rule(
///     pool_rule,
///     discriminated_account(X, POOL_DISCRIMINATOR).pubkey_at(8).is_one_of([MINT_B]),
/// );
/// change.remove_rule(usdc_rule);
/// let request_id = change.send()?;
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct FilterChange<'a, S: ChangeSender + ?Sized = Session> {
    /// The sender changed, which assigns ids and sends the change.
    sender: &'a mut S,
    /// The rules added, replaced and removed, in the order given.
    rule_changes: Vec<RuleChange>,
    /// The lists created, in the order created.
    new_address_lists: Vec<AddressListSeed>,
    /// The addresses added to and removed from lists, one delta per list.
    address_list_deltas: Vec<AddressListDelta>,
}

impl<'a, S: ChangeSender + ?Sized> FilterChange<'a, S> {
    /// Starts an empty change sent through `sender`.
    ///
    /// # Arguments
    ///
    /// * `sender` - The sender, which assigns the ids and sends the change.
    ///
    /// # Returns
    ///
    /// The change, with nothing in it.
    pub fn new(sender: &'a mut S) -> Self {
        Self {
            sender,
            rule_changes: Vec::new(),
            new_address_lists: Vec::new(),
            address_list_deltas: Vec::new(),
        }
    }

    /// Adds an account rule.
    ///
    /// # Arguments
    ///
    /// * `rule` - The rule, of any account shape.
    ///
    /// # Returns
    ///
    /// Its id.
    pub fn account_rule(&mut self, rule: impl Into<AccountRule>) -> RuleId<kind::Account> {
        self.add_rule(rule.into())
    }

    /// Adds a transaction rule.
    ///
    /// # Arguments
    ///
    /// * `rule` - The rule.
    ///
    /// # Returns
    ///
    /// Its id.
    pub fn transaction_rule(
        &mut self,
        rule: impl Into<TransactionRule>,
    ) -> RuleId<kind::Transaction> {
        self.add_rule(rule.into())
    }

    /// Adds a deshred transaction rule.
    ///
    /// # Arguments
    ///
    /// * `rule` - The rule.
    ///
    /// # Returns
    ///
    /// Its id.
    pub fn deshred_transaction_rule(
        &mut self,
        rule: impl Into<TransactionRule>,
    ) -> RuleId<kind::DeshredTransaction> {
        self.add_rule(rule.into())
    }

    /// Adds a program rule.
    ///
    /// # Arguments
    ///
    /// * `rule` - The rule.
    ///
    /// # Returns
    ///
    /// Its id.
    pub fn program_rule(&mut self, rule: impl Into<ProgramRule>) -> RuleId<kind::Program> {
        self.add_rule(rule.into())
    }

    /// Replaces a rule in place, with a rule of the same kind. A rule of another kind
    /// doesn't compile.
    ///
    /// # Arguments
    ///
    /// * `rule_id` - The rule replaced; it keeps its id.
    /// * `rule` - The new rule.
    pub fn replace_rule<K: RuleKind>(&mut self, rule_id: RuleId<K>, rule: impl Into<K::Rule>) {
        self.rule_changes.push(K::put(RuleEntry {
            rule_id,
            rule: rule.into(),
        }));
    }

    /// Removes a rule. Removing one already removed does nothing.
    ///
    /// # Arguments
    ///
    /// * `rule_id` - The rule removed.
    pub fn remove_rule<K>(&mut self, rule_id: RuleId<K>) {
        self.rule_changes.push(RuleChange::Remove {
            rule_id: rule_id.number,
        });
    }

    /// Creates an address list, for a rule this change adds.
    ///
    /// # Arguments
    ///
    /// * `addresses` - The addresses it starts with; may be none.
    ///
    /// # Returns
    ///
    /// Its handle.
    pub fn address_list(&mut self, addresses: impl IntoIterator<Item = Key>) -> AddressList {
        let address_list_id = self.create_list(ListKind::Plain, addresses);
        AddressList { address_list_id }
    }

    /// Creates a collectable address list, for a rule this change adds (the collectable
    /// address lists extension).
    ///
    /// # Arguments
    ///
    /// * `addresses` - The addresses it starts with; may be none.
    ///
    /// # Returns
    ///
    /// Its handle.
    pub fn collectable_address_list(
        &mut self,
        addresses: impl IntoIterator<Item = Key>,
    ) -> CollectableAddressList {
        let address_list_id = self.create_list(ListKind::Collectable, addresses);
        CollectableAddressList { address_list_id }
    }

    /// Adds addresses to a list. Only these addresses are sent, whatever the list's size.
    ///
    /// # Arguments
    ///
    /// * `list` - The list, plain or collectable.
    /// * `addresses` - The addresses added.
    pub fn add_addresses(
        &mut self,
        list: impl Into<AddressListId>,
        addresses: impl IntoIterator<Item = Key>,
    ) {
        self.delta_mut(list.into()).add.extend(addresses);
    }

    /// Removes addresses from a list. On a collectable list, they also stay out: no rule
    /// collects them again until they are added back.
    ///
    /// # Arguments
    ///
    /// * `list` - The list, plain or collectable.
    /// * `addresses` - The addresses removed.
    pub fn remove_addresses(
        &mut self,
        list: impl Into<AddressListId>,
        addresses: impl IntoIterator<Item = Key>,
    ) {
        self.delta_mut(list.into()).remove.extend(addresses);
    }

    /// Sends the change, applied as a whole. Every event after the point it takes effect
    /// is matched with the new rules and lists.
    ///
    /// # Returns
    ///
    /// The change's request id: the server echoes it where the change takes effect.
    ///
    /// # Errors
    ///
    /// The sender's error, and the change takes no request id. The library doesn't check
    /// lists yet: a [`FilterError`](super::FilterError) for a list of another session, a list no rule refers
    /// to any more, or a new list no rule refers to, is the server's refusal for now.
    pub fn send(self) -> Result<RequestId, S::Error> {
        let Self {
            sender,
            rule_changes,
            new_address_lists,
            address_list_deltas,
        } = self;
        let request_id = sender.ids().next_request_id();
        sender.send_change(FilterChangeRequest {
            request_id,
            rule_changes,
            new_address_lists,
            address_list_deltas,
        })?;
        sender.ids().request_sent(request_id);
        Ok(request_id)
    }

    /// Adds a rule of any kind under a new id.
    ///
    /// # Arguments
    ///
    /// * `rule` - The rule.
    ///
    /// # Returns
    ///
    /// Its id.
    fn add_rule<K: RuleKind>(&mut self, rule: K::Rule) -> RuleId<K> {
        let rule_id = self.sender.ids().next_rule_id();
        self.rule_changes.push(K::put(RuleEntry { rule_id, rule }));
        rule_id
    }

    /// Creates a list under a new id.
    ///
    /// # Arguments
    ///
    /// * `kind` - Whether rules may collect into it.
    /// * `addresses` - The addresses it starts with.
    ///
    /// # Returns
    ///
    /// Its id.
    fn create_list(
        &mut self,
        kind: ListKind,
        addresses: impl IntoIterator<Item = Key>,
    ) -> AddressListId {
        let address_list_id = self.sender.ids().next_address_list_id();
        self.new_address_lists.push(AddressListSeed {
            address_list_id,
            kind,
            addresses: addresses.into_iter().collect(),
        });
        address_list_id
    }

    /// Returns the change's delta for a list, creating an empty one the first time.
    ///
    /// # Arguments
    ///
    /// * `address_list_id` - The list.
    ///
    /// # Returns
    ///
    /// The list's one delta in this change.
    fn delta_mut(&mut self, address_list_id: AddressListId) -> &mut AddressListDelta {
        let delta_index = match self
            .address_list_deltas
            .iter()
            .position(|delta| delta.address_list_id == address_list_id)
        {
            Some(delta_index) => delta_index,
            None => {
                self.address_list_deltas.push(AddressListDelta {
                    address_list_id,
                    add: Vec::new(),
                    remove: Vec::new(),
                });
                self.address_list_deltas.len() - 1
            }
        };
        &mut self.address_list_deltas[delta_index]
    }
}
