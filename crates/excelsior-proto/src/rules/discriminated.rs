//! Discriminated accounts: accounts whose data starts with a discriminator, found by
//! their owners ([`discriminated_account`]) or their addresses
//! ([`discriminated_account_at`]), with conditions on the pubkeys at fixed offsets.

use crate::Key;

use super::{
    account::AccountField,
    addresses::{Addresses, CollectableAddressList},
    condition::{Collect, Condition, Membership},
    macros::address_tests,
};

/// The bytes a program writes first in an account's data to say which of its account
/// types it is: `data[0..len]`, `len` from 1 to 8.
///
/// # Examples
///
/// ```ignore
/// // Made up. Anchor's discriminator for an account type `Pool` is sha256("account:Pool")[..8].
/// let pool = Discriminator::new([1, 2, 3, 4, 5, 6, 7, 8]);
/// assert_eq!(pool.as_bytes().len(), 8);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Discriminator {
    /// The discriminator's bytes, then zeros up to 8.
    bytes: [u8; 8],
    /// How many of `bytes` are the discriminator: 1 to 8.
    len: u8,
}

impl Discriminator {
    /// Builds a discriminator of `N` bytes. An `N` of 0 or over 8 doesn't compile.
    ///
    /// # Arguments
    ///
    /// * `discriminator` - Its bytes, as they start the account's data.
    ///
    /// # Returns
    ///
    /// The discriminator.
    pub fn new<const N: usize>(discriminator: [u8; N]) -> Self {
        // Evaluated when the function is instantiated for an `N`, so a wrong length fails
        // the build, not the run.
        const { assert!(N >= 1 && N <= 8, "a discriminator is 1 to 8 bytes") };
        let mut bytes = [0; 8];
        bytes[..N].copy_from_slice(&discriminator);
        // `N` is at most 8, checked above, so it fits a `u8`.
        Self {
            bytes,
            len: N as u8,
        }
    }

    /// Builds a discriminator of the length a client sent.
    ///
    /// # Arguments
    ///
    /// * `discriminator` - Its bytes, as they start the account's data.
    ///
    /// # Returns
    ///
    /// The discriminator, or [`None`] when it isn't 1 to 8 bytes.
    pub fn from_slice(discriminator: &[u8]) -> Option<Self> {
        if !(1..=8).contains(&discriminator.len()) {
            return None;
        }
        let mut bytes = [0; 8];
        bytes[..discriminator.len()].copy_from_slice(discriminator);
        // At most 8, checked above, so it fits a `u8`.
        Some(Self {
            bytes,
            len: discriminator.len() as u8,
        })
    }

    /// Returns the discriminator's bytes.
    ///
    /// # Returns
    ///
    /// The 1 to 8 bytes the account's data must start with.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

/// The owners a discriminated-account rule is anchored by: one or several, never none.
/// Several owners serve a program and its forks, which keep its discriminators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owners {
    /// The owners, in the order given; never empty.
    pub owners: Vec<Key>,
}

impl From<Key> for Owners {
    fn from(owner: Key) -> Self {
        Self {
            owners: vec![owner],
        }
    }
}

impl<const N: usize> From<[Key; N]> for Owners {
    fn from(owners: [Key; N]) -> Self {
        // Evaluated when the impl is instantiated for an `N`: an empty array fails the build.
        const {
            assert!(
                N >= 1,
                "a discriminated-account rule names at least one owner"
            )
        };
        Self {
            owners: owners.to_vec(),
        }
    }
}

/// A field inside an account's data: the 32 bytes at `data[offset..offset + 32]`, read as
/// a pubkey.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PubkeyAt {
    /// Where the pubkey starts in the account's data.
    pub offset: u32,
}

/// What a discriminated-account rule collects from a matching account: part of the
/// collectable address lists extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataField {
    /// The account's address.
    Address,
    /// A pubkey inside its data.
    PubkeyAt(PubkeyAt),
}

/// What both discriminated-account rules hold about the data: its discriminator, the
/// conditions on its fields and what is collected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataConditions {
    /// The bytes the data must start with.
    pub discriminator: Discriminator,
    /// The conditions on the pubkeys at fixed offsets, in the order given.
    pub field_conditions: Vec<Condition<PubkeyAt>>,
    /// What the rule collects, in the order given.
    pub collects: Vec<Collect<DataField>>,
}

impl DataConditions {
    /// Starts with a discriminator and nothing else.
    ///
    /// # Arguments
    ///
    /// * `discriminator` - The bytes the data must start with.
    ///
    /// # Returns
    ///
    /// The data part of a rule, with no field condition and no collect.
    fn new(discriminator: Discriminator) -> Self {
        Self {
            discriminator,
            field_conditions: Vec::new(),
            collects: Vec::new(),
        }
    }
}

/// The rules that read pubkeys at offsets in an account's data: [`DiscriminatedAccount`]
/// and [`DiscriminatedAccountAt`]. It lets [`AtOffset`] serve both.
pub trait DataRule: Sized {
    /// Returns the rule's data part, to add a field condition or a collect to.
    ///
    /// # Returns
    ///
    /// The rule's discriminator, field conditions and collects.
    fn data_mut(&mut self) -> &mut DataConditions;
}

/// A rule waiting for what to do with the pubkey at an offset: test it
/// ([`AtOffset::is_one_of`], [`AtOffset::is_none_of`]) or collect it
/// ([`AtOffset::collect_into`]). Each gives the rule back, so conditions chain.
///
/// # Examples
///
/// ```ignore
/// // pools of program X trading MINT_A against MINT_B
/// let rule = discriminated_account(X, POOL_DISCRIMINATOR)
///     .pubkey_at(8).is_one_of([MINT_A])
///     .pubkey_at(40).is_one_of([MINT_B]);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtOffset<R> {
    /// The rule the condition or collect goes to.
    rule: R,
    /// Where the pubkey starts in the account's data.
    offset: u32,
}

impl<R: DataRule> AtOffset<R> {
    /// Adds a condition: the pubkey at the offset is one of `addresses`.
    ///
    /// # Arguments
    ///
    /// * `addresses` - The addresses, written in place or from an address list. None
    ///   listed: the condition never holds.
    ///
    /// # Returns
    ///
    /// The rule, with the condition added.
    pub fn is_one_of(self, addresses: impl Into<Addresses>) -> R {
        self.with_condition(Membership::OneOf, addresses.into())
    }

    /// Adds a condition: the pubkey at the offset is none of `addresses`.
    ///
    /// # Arguments
    ///
    /// * `addresses` - The addresses, written in place or from an address list. None
    ///   listed: the condition always holds.
    ///
    /// # Returns
    ///
    /// The rule, with the condition added.
    pub fn is_none_of(self, addresses: impl Into<Addresses>) -> R {
        self.with_condition(Membership::NoneOf, addresses.into())
    }

    /// Collects the pubkey at the offset of each account the rule matches into `list`.
    ///
    /// # Arguments
    ///
    /// * `list` - The collectable list the client library adds to.
    ///
    /// # Returns
    ///
    /// The rule, with the collect added.
    pub fn collect_into(self, list: &CollectableAddressList) -> R {
        let Self { mut rule, offset } = self;
        rule.data_mut().collects.push(Collect {
            address_list_id: list.address_list_id,
            field: DataField::PubkeyAt(PubkeyAt { offset }),
        });
        rule
    }

    /// Adds a condition on the pubkey at the offset.
    ///
    /// # Arguments
    ///
    /// * `membership` - Whether a listed value makes it hold or fail.
    /// * `addresses` - The addresses it tests against.
    ///
    /// # Returns
    ///
    /// The rule, with the condition added.
    fn with_condition(self, membership: Membership, addresses: Addresses) -> R {
        let Self { mut rule, offset } = self;
        rule.data_mut().field_conditions.push(Condition::new(
            PubkeyAt { offset },
            membership,
            addresses,
        ));
        rule
    }
}

/// Starts a rule on the accounts of `owners` whose data starts with `discriminator`.
///
/// # Arguments
///
/// * `owners` - One owner, or an array of one or more.
/// * `discriminator` - The 1 to 8 bytes the data starts with; another length doesn't
///   compile.
///
/// # Returns
///
/// A finished rule, which takes more conditions: on the address, and on the pubkeys at
/// fixed offsets.
pub fn discriminated_account<const N: usize>(
    owners: impl Into<Owners>,
    discriminator: [u8; N],
) -> DiscriminatedAccount {
    DiscriminatedAccount {
        owners: owners.into(),
        data: DataConditions::new(Discriminator::new(discriminator)),
        conditions: Vec::new(),
    }
}

/// Starts a rule on the accounts at `addresses` whose data starts with `discriminator`,
/// whoever owns them.
///
/// # Arguments
///
/// * `addresses` - The addresses, written in place or from an address list. An empty list
///   matches nothing until it has an address.
/// * `discriminator` - The 1 to 8 bytes the data starts with; another length doesn't
///   compile.
///
/// # Returns
///
/// A finished rule, which takes more conditions: on the owner, and on the pubkeys at
/// fixed offsets.
pub fn discriminated_account_at<const N: usize>(
    addresses: impl Into<Addresses>,
    discriminator: [u8; N],
) -> DiscriminatedAccountAt {
    DiscriminatedAccountAt {
        addresses: addresses.into(),
        data: DataConditions::new(Discriminator::new(discriminator)),
        conditions: Vec::new(),
    }
}

/// A rule on the accounts of named owners whose data starts with a discriminator. Its
/// owners are its anchor, so it has no `owner_is_*`.
///
/// # Examples
///
/// ```ignore
/// // the same account type under a program and its forks
/// let rule = discriminated_account([X, FORK_1, FORK_2], POOL_DISCRIMINATOR)
///     .pubkey_at(8).is_one_of([MINT_A]);
/// subscription.account_rule(rule);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscriminatedAccount {
    /// The owners an account must have one of.
    pub owners: Owners,
    /// Its discriminator, field conditions and collects.
    pub data: DataConditions,
    /// Its conditions on the account's address, in the order given.
    pub conditions: Vec<Condition<AccountField>>,
}

impl DiscriminatedAccount {
    address_tests!(
        Self,
        with_condition,
        AccountField::Address,
        address_is_one_of,
        address_is_none_of,
        "the account's address"
    );

    /// Names a pubkey inside the data, to test or collect.
    ///
    /// # Arguments
    ///
    /// * `offset` - Where the 32 bytes start in the account's data.
    ///
    /// # Returns
    ///
    /// The rule, waiting for what to do with the pubkey.
    pub fn pubkey_at(self, offset: u32) -> AtOffset<Self> {
        AtOffset { rule: self, offset }
    }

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
        self.data.collects.push(Collect {
            address_list_id: list.address_list_id,
            field: DataField::Address,
        });
        self
    }

    /// Adds a condition on the account's address.
    ///
    /// # Arguments
    ///
    /// * `field` - The field the condition tests: always the address here.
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

impl DataRule for DiscriminatedAccount {
    fn data_mut(&mut self) -> &mut DataConditions {
        &mut self.data
    }
}

/// A rule on the accounts at named addresses whose data starts with a discriminator,
/// whoever owns them. Its addresses are its anchor, so it has no `address_is_*`.
///
/// # Examples
///
/// ```ignore
/// // the watched pools, while they trade MINT_A: the list changes, the rule doesn't
/// let rule = discriminated_account_at(&watched_pools, POOL_DISCRIMINATOR)
///     .pubkey_at(8).is_one_of([MINT_A]);
/// subscription.account_rule(rule);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscriminatedAccountAt {
    /// The addresses an account must have one of.
    pub addresses: Addresses,
    /// Its discriminator, field conditions and collects.
    pub data: DataConditions,
    /// Its conditions on the account's owner, in the order given.
    pub conditions: Vec<Condition<AccountField>>,
}

impl DiscriminatedAccountAt {
    address_tests!(
        Self,
        with_condition,
        AccountField::Owner,
        owner_is_one_of,
        owner_is_none_of,
        "the account's owner"
    );

    /// Names a pubkey inside the data, to test or collect.
    ///
    /// # Arguments
    ///
    /// * `offset` - Where the 32 bytes start in the account's data.
    ///
    /// # Returns
    ///
    /// The rule, waiting for what to do with the pubkey.
    pub fn pubkey_at(self, offset: u32) -> AtOffset<Self> {
        AtOffset { rule: self, offset }
    }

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
        self.data.collects.push(Collect {
            address_list_id: list.address_list_id,
            field: DataField::Address,
        });
        self
    }

    /// Adds a condition on the account's owner.
    ///
    /// # Arguments
    ///
    /// * `field` - The field the condition tests: always the owner here.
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

impl DataRule for DiscriminatedAccountAt {
    fn data_mut(&mut self) -> &mut DataConditions {
        &mut self.data
    }
}
