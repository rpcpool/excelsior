//! A subscription: the rules, address lists and kinds a client joins with.

use crate::{Key, Kind, Kinds};

use super::{
    account::AccountRule,
    addresses::{AddressList, AddressListSeed, CollectableAddressList, ListKind},
    program::ProgramRule,
    rule_id::{RuleEntry, RuleId, SessionIds, kind},
    transaction::TransactionRule,
};

/// The kinds that take no filter, each subscribed to or not.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnfilteredKinds {
    /// Entries.
    pub entry: bool,
    /// Block meta.
    pub block_meta: bool,
    /// Block footers.
    pub block_footer: bool,
}

/// The rules, address lists and kinds a client joins with. The kinds subscribed are the
/// kinds given rules, plus the unfiltered kinds named; they never change after the join.
///
/// # Examples
///
/// ```ignore
/// let mut subscription = Subscription::new();
/// let wallets = subscription.address_list([W1, W2]);
/// let usdc_rule = subscription.account_rule(
///     token_account().mint_is_one_of([USDC]).token_owner_is_one_of(&wallets),
/// );
/// subscription.transaction_rule(transaction().touches_one_of(&wallets));
/// subscription.block_meta();
/// let session = Session::join(subscription)?;
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subscription {
    /// The id counters; the session continues them after the join.
    ids: SessionIds,
    /// The account rules, in the order given.
    account_rules: Vec<RuleEntry<kind::Account>>,
    /// The transaction rules, in the order given.
    transaction_rules: Vec<RuleEntry<kind::Transaction>>,
    /// The deshred transaction rules, in the order given.
    deshred_transaction_rules: Vec<RuleEntry<kind::DeshredTransaction>>,
    /// The program rules, in the order given.
    program_rules: Vec<RuleEntry<kind::Program>>,
    /// The address lists the rules refer to, in the order created.
    address_lists: Vec<AddressListSeed>,
    /// The kinds that take no filter.
    unfiltered: UnfilteredKinds,
    /// Whether transactions carry their log messages.
    fetch_log: bool,
    /// Whether every closed account's write comes, whatever the account rules say.
    send_all_closed_account: bool,
}

/// A subscription's rules, lists and unfiltered kinds, field by field: what a decoder
/// reads off the wire, with the client's ids.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubscriptionParts {
    /// The account rules.
    pub account_rules: Vec<RuleEntry<kind::Account>>,
    /// The transaction rules.
    pub transaction_rules: Vec<RuleEntry<kind::Transaction>>,
    /// The deshred transaction rules.
    pub deshred_transaction_rules: Vec<RuleEntry<kind::DeshredTransaction>>,
    /// The program rules.
    pub program_rules: Vec<RuleEntry<kind::Program>>,
    /// The address lists.
    pub address_lists: Vec<AddressListSeed>,
    /// The kinds that take no filter.
    pub unfiltered: UnfilteredKinds,
    /// Whether transactions carry their log messages.
    pub fetch_log: bool,
    /// Whether every closed account's write comes, whatever the account rules say.
    pub send_all_closed_account: bool,
}

impl Default for Subscription {
    fn default() -> Self {
        Self::new()
    }
}

impl Subscription {
    /// Starts an empty subscription.
    ///
    /// # Returns
    ///
    /// A subscription with no rule, no list and no kind.
    pub fn new() -> Self {
        Self {
            ids: SessionIds::new(),
            account_rules: Vec::new(),
            transaction_rules: Vec::new(),
            deshred_transaction_rules: Vec::new(),
            program_rules: Vec::new(),
            address_lists: Vec::new(),
            unfiltered: UnfilteredKinds::default(),
            fetch_log: false,
            send_all_closed_account: false,
        }
    }

    /// Builds a subscription to every event of `kinds`: an `any` rule for each kind that
    /// takes rules, and each unfiltered kind named.
    ///
    /// # Arguments
    ///
    /// * `kinds` - The kinds; one given twice counts once.
    ///
    /// # Returns
    ///
    /// The subscription.
    pub fn every(kinds: impl IntoIterator<Item = Kind>) -> Self {
        let mut subscription = Self::new();
        for kind in kinds.into_iter().collect::<Kinds>().iter() {
            match kind {
                Kind::Account => {
                    subscription.account_rule(AccountRule::Any);
                }
                Kind::Transaction => {
                    subscription.transaction_rule(TransactionRule::Any);
                }
                Kind::DeshredTransaction => {
                    subscription.deshred_transaction_rule(TransactionRule::Any);
                }
                Kind::Program => {
                    subscription.program_rule(ProgramRule::Any);
                }
                Kind::Entry => subscription.entry(),
                Kind::BlockMeta => subscription.block_meta(),
                Kind::BlockFooter => subscription.block_footer(),
            }
        }
        subscription
    }

    /// Builds a subscription from its parts, as a decoder reads them. Its ids continue
    /// past the highest rule and list ids the parts use.
    ///
    /// # Arguments
    ///
    /// * `parts` - The rules and lists, with their ids, and the unfiltered kinds.
    ///
    /// # Returns
    ///
    /// The subscription.
    pub fn from_parts(parts: SubscriptionParts) -> Self {
        let SubscriptionParts {
            account_rules,
            transaction_rules,
            deshred_transaction_rules,
            program_rules,
            address_lists,
            unfiltered,
            fetch_log,
            send_all_closed_account,
        } = parts;
        let last_rule_id = account_rules
            .iter()
            .map(|entry| entry.rule_id.get())
            .chain(transaction_rules.iter().map(|entry| entry.rule_id.get()))
            .chain(
                deshred_transaction_rules
                    .iter()
                    .map(|entry| entry.rule_id.get()),
            )
            .chain(program_rules.iter().map(|entry| entry.rule_id.get()))
            .max()
            .unwrap_or(0);
        let last_address_list_id = address_lists
            .iter()
            .map(|list| list.address_list_id.get())
            .max()
            .unwrap_or(0);
        Self {
            ids: SessionIds::after(last_rule_id, last_address_list_id),
            account_rules,
            transaction_rules,
            deshred_transaction_rules,
            program_rules,
            address_lists,
            unfiltered,
            fetch_log,
            send_all_closed_account,
        }
    }

    /// Returns the id counters a session continues after the join.
    ///
    /// # Returns
    ///
    /// The counters, past every id the subscription assigned.
    pub fn session_ids(&self) -> SessionIds {
        self.ids
    }

    /// Returns the account rules.
    ///
    /// # Returns
    ///
    /// Each rule with its id, in the order given.
    pub fn account_rules(&self) -> &[RuleEntry<kind::Account>] {
        &self.account_rules
    }

    /// Returns the transaction rules.
    ///
    /// # Returns
    ///
    /// Each rule with its id, in the order given.
    pub fn transaction_rules(&self) -> &[RuleEntry<kind::Transaction>] {
        &self.transaction_rules
    }

    /// Returns the deshred transaction rules.
    ///
    /// # Returns
    ///
    /// Each rule with its id, in the order given.
    pub fn deshred_transaction_rules(&self) -> &[RuleEntry<kind::DeshredTransaction>] {
        &self.deshred_transaction_rules
    }

    /// Returns the program rules.
    ///
    /// # Returns
    ///
    /// Each rule with its id, in the order given.
    pub fn program_rules(&self) -> &[RuleEntry<kind::Program>] {
        &self.program_rules
    }

    /// Returns the address lists the rules refer to.
    ///
    /// # Returns
    ///
    /// Each list as created, in the order created.
    pub fn address_lists(&self) -> &[AddressListSeed] {
        &self.address_lists
    }

    /// Returns the kinds that take no filter.
    ///
    /// # Returns
    ///
    /// Each subscribed to or not.
    pub fn unfiltered(&self) -> UnfilteredKinds {
        self.unfiltered
    }

    /// Returns whether transactions carry their log messages ([`Subscription::fetch_log`]).
    pub fn fetches_log(&self) -> bool {
        self.fetch_log
    }

    /// Returns whether every closed account's write comes, whatever the account rules say
    /// ([`Subscription::send_all_closed_account`]).
    pub fn sends_all_closed_accounts(&self) -> bool {
        self.send_all_closed_account
    }

    /// Returns the kinds the subscription subscribes to: the kinds given rules, the
    /// unfiltered kinds named, and the account kind for
    /// [`Subscription::send_all_closed_account`].
    ///
    /// # Returns
    ///
    /// The kinds; empty for a subscription with no rule and no kind named.
    pub fn kinds(&self) -> Kinds {
        let unfiltered = self.unfiltered;
        [
            (
                !self.account_rules.is_empty() || self.send_all_closed_account,
                Kind::Account,
            ),
            (!self.transaction_rules.is_empty(), Kind::Transaction),
            (
                !self.deshred_transaction_rules.is_empty(),
                Kind::DeshredTransaction,
            ),
            (!self.program_rules.is_empty(), Kind::Program),
            (unfiltered.entry, Kind::Entry),
            (unfiltered.block_meta, Kind::BlockMeta),
            (unfiltered.block_footer, Kind::BlockFooter),
        ]
        .into_iter()
        .filter_map(|(subscribed, kind)| subscribed.then_some(kind))
        .collect()
    }

    /// Counts the addresses the subscription carries: those its rules write in place, and
    /// those its lists start with.
    ///
    /// # Returns
    ///
    /// The count, an address given twice counted twice.
    pub fn address_count(&self) -> usize {
        let in_rules = self
            .account_rules
            .iter()
            .map(|entry| entry.rule.address_count())
            .chain(
                self.transaction_rules
                    .iter()
                    .map(|entry| entry.rule.address_count()),
            )
            .chain(
                self.deshred_transaction_rules
                    .iter()
                    .map(|entry| entry.rule.address_count()),
            )
            .chain(
                self.program_rules
                    .iter()
                    .map(|entry| entry.rule.address_count()),
            )
            .sum::<usize>();
        let in_lists = self
            .address_lists
            .iter()
            .map(|list| list.addresses.len())
            .sum::<usize>();
        in_rules + in_lists
    }

    /// Creates an address list that will change, address by address.
    ///
    /// # Arguments
    ///
    /// * `addresses` - The addresses it starts with; may be none.
    ///
    /// # Returns
    ///
    /// Its handle, which conditions and changes name it by.
    pub fn address_list(&mut self, addresses: impl IntoIterator<Item = Key>) -> AddressList {
        let address_list_id = self.ids.next_address_list_id();
        self.address_lists.push(AddressListSeed {
            address_list_id,
            kind: ListKind::Plain,
            addresses: addresses.into_iter().collect(),
        });
        AddressList { address_list_id }
    }

    /// Creates a collectable address list: one the client library also adds to, from
    /// what rules collect (the collectable address lists extension).
    ///
    /// # Arguments
    ///
    /// * `addresses` - The addresses it starts with, such as accounts that already exist;
    ///   may be none.
    ///
    /// # Returns
    ///
    /// Its handle, which conditions, collects and changes name it by.
    pub fn collectable_address_list(
        &mut self,
        addresses: impl IntoIterator<Item = Key>,
    ) -> CollectableAddressList {
        let address_list_id = self.ids.next_address_list_id();
        self.address_lists.push(AddressListSeed {
            address_list_id,
            kind: ListKind::Collectable,
            addresses: addresses.into_iter().collect(),
        });
        CollectableAddressList { address_list_id }
    }

    /// Adds an account rule.
    ///
    /// # Arguments
    ///
    /// * `rule` - The rule, of any account shape.
    ///
    /// # Returns
    ///
    /// Its id, to replace or remove it later.
    pub fn account_rule(&mut self, rule: impl Into<AccountRule>) -> RuleId<kind::Account> {
        let rule_id = self.ids.next_rule_id();
        self.account_rules.push(RuleEntry {
            rule_id,
            rule: rule.into(),
        });
        rule_id
    }

    /// Adds a transaction rule.
    ///
    /// # Arguments
    ///
    /// * `rule` - The rule.
    ///
    /// # Returns
    ///
    /// Its id, to replace or remove it later.
    pub fn transaction_rule(
        &mut self,
        rule: impl Into<TransactionRule>,
    ) -> RuleId<kind::Transaction> {
        let rule_id = self.ids.next_rule_id();
        self.transaction_rules.push(RuleEntry {
            rule_id,
            rule: rule.into(),
        });
        rule_id
    }

    /// Adds a deshred transaction rule.
    ///
    /// # Arguments
    ///
    /// * `rule` - The rule.
    ///
    /// # Returns
    ///
    /// Its id, to replace or remove it later.
    pub fn deshred_transaction_rule(
        &mut self,
        rule: impl Into<TransactionRule>,
    ) -> RuleId<kind::DeshredTransaction> {
        let rule_id = self.ids.next_rule_id();
        self.deshred_transaction_rules.push(RuleEntry {
            rule_id,
            rule: rule.into(),
        });
        rule_id
    }

    /// Adds a program rule.
    ///
    /// # Arguments
    ///
    /// * `rule` - The rule.
    ///
    /// # Returns
    ///
    /// Its id, to replace or remove it later.
    pub fn program_rule(&mut self, rule: impl Into<ProgramRule>) -> RuleId<kind::Program> {
        let rule_id = self.ids.next_rule_id();
        self.program_rules.push(RuleEntry {
            rule_id,
            rule: rule.into(),
        });
        rule_id
    }

    /// Subscribes to entries.
    pub fn entry(&mut self) {
        self.unfiltered.entry = true;
    }

    /// Subscribes to block meta.
    pub fn block_meta(&mut self) {
        self.unfiltered.block_meta = true;
    }

    /// Subscribes to block footers.
    pub fn block_footer(&mut self) {
        self.unfiltered.block_footer = true;
    }

    /// Asks for each transaction's log messages: without it, a transaction arrives with
    /// none. Fixed at the join; it changes nothing without a transaction rule.
    pub fn fetch_log(&mut self) {
        self.fetch_log = true;
    }

    /// Asks for every account write that leaves the account with 0 lamports (a closed
    /// account), whatever the account rules say. Subscribes the account kind, with or
    /// without account rules. Fixed at the join.
    pub fn send_all_closed_account(&mut self) {
        self.send_all_closed_account = true;
    }
}
