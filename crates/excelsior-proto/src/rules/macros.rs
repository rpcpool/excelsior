//! The methods every rule repeats for each field it tests or collects, written once.

/// Writes a field's `<field>_is_one_of` and `<field>_is_none_of` methods.
///
/// Each calls `self.$add(field, membership, addresses)` and returns what it returns: the
/// rule itself for a rule that has conditions, the first conditions for a new rule.
macro_rules! address_tests {
    ($returns:ty, $add:ident, $field:expr, $one_of:ident, $none_of:ident, $what:literal) => {
        #[doc = concat!("Adds a condition: ", $what, " is one of `addresses`.")]
        ///
        /// # Arguments
        ///
        /// * `addresses` - The addresses, written in place or from an address list. None
        ///   listed: the condition never holds.
        ///
        /// # Returns
        ///
        /// The rule, with the condition added.
        pub fn $one_of(self, addresses: impl Into<$crate::rules::Addresses>) -> $returns {
            self.$add($field, $crate::rules::Membership::OneOf, addresses.into())
        }

        #[doc = concat!("Adds a condition: ", $what, " is none of `addresses`.")]
        ///
        /// # Arguments
        ///
        /// * `addresses` - The addresses, written in place or from an address list. None
        ///   listed: the condition always holds.
        ///
        /// # Returns
        ///
        /// The rule, with the condition added.
        pub fn $none_of(self, addresses: impl Into<$crate::rules::Addresses>) -> $returns {
            self.$add($field, $crate::rules::Membership::NoneOf, addresses.into())
        }
    };
}

/// Writes a `collect_<field>_into` method, part of the collectable address lists
/// extension.
///
/// It calls `self.with_collect(field, list)` and returns the rule.
macro_rules! collects {
    ($field:expr, $name:ident, $what:literal) => {
        #[doc = concat!("Collects ", $what, " of each account the rule matches into `list`.")]
        ///
        /// # Arguments
        ///
        /// * `list` - The collectable list the client library adds to.
        ///
        /// # Returns
        ///
        /// The rule, with the collect added.
        pub fn $name(self, list: &$crate::rules::CollectableAddressList) -> Self {
            self.with_collect($field, list)
        }
    };
}

pub(crate) use {address_tests, collects};
