//! What a condition tests, and what a rule collects.

use super::addresses::{AddressListId, Addresses};

/// Whether a condition holds when a value of its field is listed, or when none is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Membership {
    /// Holds if some value of the field is listed. With no address listed, never holds.
    OneOf,
    /// Holds if no value of the field is listed. With no address listed, always holds.
    NoneOf,
}

/// A test of a field's values against addresses: `is_one_of` or `is_none_of`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressTest {
    /// Whether a listed value makes the test hold or fail.
    pub membership: Membership,
    /// The addresses, written in place or from an address list.
    pub addresses: Addresses,
}

/// One condition of a rule: a field of the event, and the test its values must pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition<F> {
    /// The field tested, such as an account's owner or a token account's mint.
    pub field: F,
    /// The test the field's values must pass.
    pub test: AddressTest,
}

impl<F> Condition<F> {
    /// Builds a condition on `field`.
    ///
    /// # Arguments
    ///
    /// * `field` - The field tested.
    /// * `membership` - Whether a listed value makes the condition hold or fail.
    /// * `addresses` - The addresses its values are tested against.
    ///
    /// # Returns
    ///
    /// The condition.
    pub fn new(field: F, membership: Membership, addresses: Addresses) -> Self {
        Self {
            field,
            test: AddressTest {
                membership,
                addresses,
            },
        }
    }
}

/// Counts the addresses conditions write in place; a list's count none, since the list
/// carries them.
///
/// # Arguments
///
/// * `conditions` - The conditions.
///
/// # Returns
///
/// The count.
pub(crate) fn in_place_count<F>(conditions: &[Condition<F>]) -> usize {
    conditions
        .iter()
        .map(|condition| condition.test.addresses.in_place_count())
        .sum()
}

/// What a rule adds to a collectable list from each account it matches: part of the
/// collectable address lists extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Collect<F> {
    /// The collectable list the client library adds to.
    pub address_list_id: AddressListId,
    /// The value added: the account's address, or a pubkey inside its data.
    pub field: F,
}
