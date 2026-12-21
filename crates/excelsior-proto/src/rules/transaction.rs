//! Transaction rules, for transactions and for deshred transactions: on the addresses a
//! transaction touches, writes or only reads.

use super::{
    addresses::Addresses,
    condition::{Condition, Membership, in_place_count},
    macros::address_tests,
};

/// The address sets of a transaction that a condition tests. Each holds static addresses
/// and addresses loaded from lookup tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactionField {
    /// Every address of the transaction, writable or read-only.
    Touches,
    /// The addresses it may write.
    Writes,
    /// The addresses it only reads.
    Reads,
}

/// Starts a transaction rule.
///
/// # Returns
///
/// A rule with no condition yet: [`NewTransactionRule::any`], or a first condition.
pub fn transaction() -> NewTransactionRule {
    NewTransactionRule { _private: () }
}

/// A transaction rule before its first condition: it becomes a rule with
/// [`NewTransactionRule::any`] or a first condition.
///
/// # Examples
///
/// ```ignore
/// // transactions that touch the Jupiter program and write this pool
/// let rule = transaction().touches_one_of([JUPITER]).writes_one_of([POOL]);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewTransactionRule {
    /// Keeps it built only by [`transaction`].
    _private: (),
}

impl NewTransactionRule {
    /// Finishes the rule as every transaction.
    ///
    /// # Returns
    ///
    /// A finished rule, with no condition methods.
    pub fn any(self) -> TransactionRule {
        TransactionRule::Any
    }

    address_tests!(
        TransactionConditions,
        with_condition,
        TransactionField::Touches,
        touches_one_of,
        touches_none_of,
        "an address the transaction touches"
    );
    address_tests!(
        TransactionConditions,
        with_condition,
        TransactionField::Writes,
        writes_one_of,
        writes_none_of,
        "an address the transaction may write"
    );
    address_tests!(
        TransactionConditions,
        with_condition,
        TransactionField::Reads,
        reads_one_of,
        reads_none_of,
        "an address the transaction only reads"
    );

    /// Starts the rule's conditions with one.
    ///
    /// # Arguments
    ///
    /// * `field` - The address set the condition tests.
    /// * `membership` - Whether a listed value makes it hold or fail.
    /// * `addresses` - The addresses it tests against.
    ///
    /// # Returns
    ///
    /// The rule, with that one condition.
    fn with_condition(
        self,
        field: TransactionField,
        membership: Membership,
        addresses: Addresses,
    ) -> TransactionConditions {
        TransactionConditions {
            conditions: vec![Condition::new(field, membership, addresses)],
        }
    }
}

/// A transaction rule with at least one condition.
///
/// # Examples
///
/// ```ignore
/// // transactions that write both pools
/// let rule = transaction().writes_one_of([POOL_A]).writes_one_of([POOL_B]);
/// subscription.transaction_rule(rule);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionConditions {
    /// Its conditions, in the order given; never empty.
    pub conditions: Vec<Condition<TransactionField>>,
}

impl TransactionConditions {
    address_tests!(
        Self,
        with_condition,
        TransactionField::Touches,
        touches_one_of,
        touches_none_of,
        "an address the transaction touches"
    );
    address_tests!(
        Self,
        with_condition,
        TransactionField::Writes,
        writes_one_of,
        writes_none_of,
        "an address the transaction may write"
    );
    address_tests!(
        Self,
        with_condition,
        TransactionField::Reads,
        reads_one_of,
        reads_none_of,
        "an address the transaction only reads"
    );

    /// Adds a condition.
    ///
    /// # Arguments
    ///
    /// * `field` - The address set the condition tests.
    /// * `membership` - Whether a listed value makes it hold or fail.
    /// * `addresses` - The addresses it tests against.
    ///
    /// # Returns
    ///
    /// The rule, with the condition added.
    fn with_condition(
        mut self,
        field: TransactionField,
        membership: Membership,
        addresses: Addresses,
    ) -> Self {
        self.conditions
            .push(Condition::new(field, membership, addresses));
        self
    }
}

/// A finished transaction rule: what
/// [`Subscription::transaction_rule`](crate::rules::Subscription::transaction_rule) and
/// [`Subscription::deshred_transaction_rule`](crate::rules::Subscription::deshred_transaction_rule)
/// take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransactionRule {
    /// Every transaction.
    Any,
    /// Conditions on the transaction's addresses.
    Conditions(TransactionConditions),
}

impl TransactionRule {
    /// Counts the addresses the rule writes in place.
    ///
    /// # Returns
    ///
    /// The count; a list's addresses count with the list.
    pub fn address_count(&self) -> usize {
        match self {
            Self::Any => 0,
            Self::Conditions(rule) => in_place_count(&rule.conditions),
        }
    }
}

impl From<TransactionConditions> for TransactionRule {
    fn from(rule: TransactionConditions) -> Self {
        Self::Conditions(rule)
    }
}
