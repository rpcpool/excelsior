//! Account rules: on an account's address and owner, or on a data shape
//! ([`DiscriminatedAccount`], [`DiscriminatedAccountAt`], [`TokenAccount`], [`TokenMint`]).

use super::{
    addresses::{Addresses, CollectableAddressList},
    condition::{Collect, Condition, Membership, in_place_count},
    discriminated::{DiscriminatedAccount, DiscriminatedAccountAt},
    macros::address_tests,
    token::{TokenAccount, TokenMint},
};

/// The fields of an account that a condition tests, outside its data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountField {
    /// The account's address.
    Address,
    /// The program that owns the account.
    Owner,
}

/// Starts an account rule on the account's address and owner.
///
/// # Returns
///
/// A rule with no condition yet: [`NewAccountRule::any`], or a first condition.
pub fn account() -> NewAccountRule {
    NewAccountRule { _private: () }
}

/// An account rule before its first condition. It isn't a rule yet: it becomes one with
/// [`NewAccountRule::any`] (every account) or with a first condition, so a rule that
/// forgot its conditions doesn't compile.
///
/// # Examples
///
/// ```ignore
/// let firehose = account().any();
/// let mine = account().owner_is_one_of([MY_PROGRAM]).address_is_none_of([MY_CONFIG]);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewAccountRule {
    /// Keeps it built only by [`account`].
    _private: (),
}

impl NewAccountRule {
    /// Finishes the rule as every account: the firehose, said explicitly.
    ///
    /// # Returns
    ///
    /// A finished rule, with no condition methods.
    pub fn any(self) -> AccountRule {
        AccountRule::Any
    }

    address_tests!(
        AccountConditions,
        with_condition,
        AccountField::Address,
        address_is_one_of,
        address_is_none_of,
        "the account's address"
    );
    address_tests!(
        AccountConditions,
        with_condition,
        AccountField::Owner,
        owner_is_one_of,
        owner_is_none_of,
        "the account's owner"
    );

    /// Starts the rule's conditions with one.
    ///
    /// # Arguments
    ///
    /// * `field` - The field the condition tests.
    /// * `membership` - Whether a listed value makes it hold or fail.
    /// * `addresses` - The addresses it tests against.
    ///
    /// # Returns
    ///
    /// The rule, with that one condition.
    fn with_condition(
        self,
        field: AccountField,
        membership: Membership,
        addresses: Addresses,
    ) -> AccountConditions {
        AccountConditions {
            conditions: vec![Condition::new(field, membership, addresses)],
            collects: Vec::new(),
        }
    }
}

/// An account rule on the account's address and owner, with at least one condition.
///
/// # Examples
///
/// ```ignore
/// // every account of my program, except its config account
/// let rule = account().owner_is_one_of([MY_PROGRAM]).address_is_none_of([MY_CONFIG]);
/// subscription.account_rule(rule);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountConditions {
    /// Its conditions, in the order given; never empty.
    pub conditions: Vec<Condition<AccountField>>,
    /// What it collects (the collectable address lists extension): only the address.
    pub collects: Vec<Collect<AccountField>>,
}

impl AccountConditions {
    address_tests!(
        Self,
        with_condition,
        AccountField::Address,
        address_is_one_of,
        address_is_none_of,
        "the account's address"
    );
    address_tests!(
        Self,
        with_condition,
        AccountField::Owner,
        owner_is_one_of,
        owner_is_none_of,
        "the account's owner"
    );

    /// Collects the address of each account the rule matches into `list`.
    ///
    /// # Arguments
    ///
    /// * `list` - The collectable list the client library adds to.
    ///
    /// # Returns
    ///
    /// The rule, with the collect added.
    pub fn collect_address_into(mut self, list: &CollectableAddressList) -> Self {
        self.collects.push(Collect {
            address_list_id: list.address_list_id,
            field: AccountField::Address,
        });
        self
    }

    /// Adds a condition.
    ///
    /// # Arguments
    ///
    /// * `field` - The field the condition tests.
    /// * `membership` - Whether a listed value makes it hold or fail.
    /// * `addresses` - The addresses it tests against.
    ///
    /// # Returns
    ///
    /// The rule, with the condition added.
    fn with_condition(
        mut self,
        field: AccountField,
        membership: Membership,
        addresses: Addresses,
    ) -> Self {
        self.conditions
            .push(Condition::new(field, membership, addresses));
        self
    }
}

/// A finished account rule, of any shape: what
/// [`Subscription::account_rule`](crate::rules::Subscription::account_rule) takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountRule {
    /// Every account.
    Any,
    /// Conditions on the account's address and owner.
    Conditions(AccountConditions),
    /// Accounts of named owners whose data starts with a discriminator.
    DiscriminatedAccount(DiscriminatedAccount),
    /// Accounts at named addresses whose data starts with a discriminator.
    DiscriminatedAccountAt(DiscriminatedAccountAt),
    /// SPL Token and Token-2022 token accounts.
    TokenAccount(TokenAccount),
    /// SPL Token and Token-2022 mints.
    TokenMint(TokenMint),
}

impl AccountRule {
    /// Counts the addresses the rule writes in place: its conditions', and a
    /// discriminated rule's owners.
    ///
    /// # Returns
    ///
    /// The count; a list's addresses count with the list.
    pub fn address_count(&self) -> usize {
        match self {
            Self::Any => 0,
            Self::Conditions(rule) => in_place_count(&rule.conditions),
            Self::DiscriminatedAccount(rule) => {
                rule.owners.owners.len()
                    + in_place_count(&rule.data.field_conditions)
                    + in_place_count(&rule.conditions)
            }
            Self::DiscriminatedAccountAt(rule) => {
                rule.addresses.in_place_count()
                    + in_place_count(&rule.data.field_conditions)
                    + in_place_count(&rule.conditions)
            }
            Self::TokenAccount(rule) => in_place_count(&rule.conditions),
            Self::TokenMint(rule) => in_place_count(&rule.conditions),
        }
    }
}

impl From<AccountConditions> for AccountRule {
    fn from(rule: AccountConditions) -> Self {
        Self::Conditions(rule)
    }
}

impl From<DiscriminatedAccount> for AccountRule {
    fn from(rule: DiscriminatedAccount) -> Self {
        Self::DiscriminatedAccount(rule)
    }
}

impl From<DiscriminatedAccountAt> for AccountRule {
    fn from(rule: DiscriminatedAccountAt) -> Self {
        Self::DiscriminatedAccountAt(rule)
    }
}

impl From<TokenAccount> for AccountRule {
    fn from(rule: TokenAccount) -> Self {
        Self::TokenAccount(rule)
    }
}

impl From<TokenMint> for AccountRule {
    fn from(rule: TokenMint) -> Self {
        Self::TokenMint(rule)
    }
}
