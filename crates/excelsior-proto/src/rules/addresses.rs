//! A condition's addresses, and the address lists a client names once and changes
//! address by address.

use std::num::NonZeroU32;

use crate::Key;

/// The number a session gives an address list: unique in the session, from 1. The
/// library assigns it; a client only keeps the list's handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AddressListId {
    /// The number sent on the wire.
    pub(crate) number: NonZeroU32,
}

impl AddressListId {
    /// Wraps a list's number, as a decoder reads it off the wire. A client never needs
    /// this: it names a list by the handle that created it.
    ///
    /// # Arguments
    ///
    /// * `number` - The number sent on the wire.
    ///
    /// # Returns
    ///
    /// The id.
    pub const fn new(number: NonZeroU32) -> Self {
        Self { number }
    }

    /// Returns the number sent on the wire, which is never 0.
    ///
    /// # Returns
    ///
    /// The list's number.
    pub const fn number(self) -> NonZeroU32 {
        self.number
    }

    /// Returns the number sent on the wire.
    ///
    /// # Returns
    ///
    /// The list's number, at least 1.
    pub fn get(self) -> u32 {
        self.number.get()
    }
}

/// A condition's addresses: written in place, or those of an address list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Addresses {
    /// Written in place: they change only when the rule is replaced.
    InPlace(Vec<Key>),
    /// The current addresses of a list, which change address by address.
    List(AddressListId),
}

impl Addresses {
    /// Counts the addresses written in place.
    ///
    /// # Returns
    ///
    /// Their count, or 0 for a list's.
    pub fn in_place_count(&self) -> usize {
        match self {
            Self::InPlace(addresses) => addresses.len(),
            Self::List(_) => 0,
        }
    }
}

impl<const N: usize> From<[Key; N]> for Addresses {
    fn from(addresses: [Key; N]) -> Self {
        Self::InPlace(addresses.to_vec())
    }
}

impl From<Vec<Key>> for Addresses {
    fn from(addresses: Vec<Key>) -> Self {
        Self::InPlace(addresses)
    }
}

impl From<&AddressList> for Addresses {
    fn from(list: &AddressList) -> Self {
        Self::List(list.address_list_id)
    }
}

impl From<&CollectableAddressList> for Addresses {
    fn from(list: &CollectableAddressList) -> Self {
        Self::List(list.address_list_id)
    }
}

/// A handle on an address list: all a client keeps to name the list in conditions and
/// changes. The only way to a handle is to create the list, with
/// [`Subscription::address_list`](crate::rules::Subscription::address_list) or
/// [`FilterChange::address_list`](crate::rules::FilterChange::address_list).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressList {
    /// The list's number in its session.
    pub(crate) address_list_id: AddressListId,
}

impl AddressList {
    /// Returns the list's number in its session.
    ///
    /// # Returns
    ///
    /// The number the library assigned.
    pub fn address_list_id(&self) -> AddressListId {
        self.address_list_id
    }
}

/// A handle on a collectable address list: an address list that rules may also collect
/// into, part of the collectable address lists extension. Created with
/// [`Subscription::collectable_address_list`](crate::rules::Subscription::collectable_address_list)
/// or [`FilterChange::collectable_address_list`](crate::rules::FilterChange::collectable_address_list).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectableAddressList {
    /// The list's number in its session.
    pub(crate) address_list_id: AddressListId,
}

impl CollectableAddressList {
    /// Returns the list's number in its session.
    ///
    /// # Returns
    ///
    /// The number the library assigned.
    pub fn address_list_id(&self) -> AddressListId {
        self.address_list_id
    }
}

impl From<&AddressList> for AddressListId {
    fn from(list: &AddressList) -> Self {
        list.address_list_id
    }
}

impl From<&CollectableAddressList> for AddressListId {
    fn from(list: &CollectableAddressList) -> Self {
        list.address_list_id
    }
}

/// Whether rules may collect into a list. Fixed when the list is created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListKind {
    /// Only the client changes it.
    Plain,
    /// The client library also adds what rules collect.
    Collectable,
}

/// A list as the client creates it: its number, its kind and the addresses it starts
/// with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressListSeed {
    /// The list's number in its session.
    pub address_list_id: AddressListId,
    /// Whether rules may collect into it.
    pub kind: ListKind,
    /// The addresses it starts with; may be empty.
    pub addresses: Vec<Key>,
}
