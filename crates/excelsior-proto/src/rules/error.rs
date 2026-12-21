//! What a join or a change can be refused for, before anything is sent.

use thiserror::Error;

/// A mistake with an address list, which the library sees before anything is sent. The
/// session is untouched.
///
/// The library doesn't check any of these yet: [`Session::join`](crate::rules::Session::join)
/// and [`FilterChange::send`](crate::rules::FilterChange::send) never return one, and the
/// server refuses such a list instead.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FilterError {
    /// A condition or a change names a list another session created.
    #[error("address list {address_list_id} belongs to another session")]
    ListOfAnotherSession {
        /// The list's number.
        address_list_id: u32,
    },
    /// A change names a list that no rule refers to any more, so it was dropped.
    #[error("no rule refers to address list {address_list_id} any more")]
    ListNoLongerReferenced {
        /// The list's number.
        address_list_id: u32,
    },
    /// A join or a change creates a list that no rule refers to.
    #[error("no rule refers to the new address list {address_list_id}")]
    NewListNotReferenced {
        /// The list's number.
        address_list_id: u32,
    },
}
