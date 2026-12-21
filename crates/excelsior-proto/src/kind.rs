//! What a client subscribes to: event [`Kind`]s, fixed for the connection's life, and the
//! [`Key`] its rules list.

/// An address in a filter list: a 32-byte public key.
pub type Key = [u8; 32];

/// An event kind a client can subscribe to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// Account writes.
    Account,
    /// Executed transactions.
    Transaction,
    /// Transactions as soon as their shreds form entries, before execution.
    DeshredTransaction,
    /// Entries.
    Entry,
    /// A block's metadata, once its bank is frozen.
    BlockMeta,
    /// Alpenglow block footers.
    BlockFooter,
    /// Writes to accounts the upgradeable BPF loader owns: programs and their program
    /// data, in full, and buffers, without the code being uploaded. Never sent as
    /// [`Kind::Account`].
    Program,
}

impl Kind {
    /// Every kind, in the schema's order.
    pub const ALL: [Kind; 7] = [
        Kind::Account,
        Kind::Transaction,
        Kind::DeshredTransaction,
        Kind::Entry,
        Kind::BlockMeta,
        Kind::BlockFooter,
        Kind::Program,
    ];

    /// Returns the kind's bit in a [`Kinds`].
    ///
    /// # Returns
    ///
    /// One bit, at the kind's place in [`Kind::ALL`].
    const fn bit(self) -> u16 {
        1 << self as u8
    }
}

/// A set of [`Kind`]s: what a client subscribes to.
///
/// # Examples
///
/// ```ignore
/// let kinds: Kinds = [Kind::BlockMeta, Kind::Account, Kind::BlockMeta]
///     .into_iter()
///     .collect();
/// assert_eq!(kinds.len(), 2);
/// assert!(kinds.contains(Kind::Account));
/// assert_eq!(
///     kinds.iter().collect::<Vec<_>>(),
///     [Kind::Account, Kind::BlockMeta]
/// );
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Kinds {
    /// One bit per [`Kind`], in [`Kind::ALL`]'s order.
    bits: u16,
}

impl Kinds {
    /// Returns the empty set.
    ///
    /// # Returns
    ///
    /// A set with no kind.
    pub const fn new() -> Self {
        Self { bits: 0 }
    }

    /// Returns whether the set holds `kind`.
    ///
    /// # Arguments
    ///
    /// * `kind` - The kind to look for.
    ///
    /// # Returns
    ///
    /// `true` if `kind` is in the set.
    pub fn contains(&self, kind: Kind) -> bool {
        self.bits & kind.bit() != 0
    }

    /// Returns how many kinds the set holds.
    ///
    /// # Returns
    ///
    /// The number of kinds, 0 to 9.
    pub fn len(&self) -> usize {
        self.bits.count_ones() as usize
    }

    /// Returns whether the set is empty.
    ///
    /// # Returns
    ///
    /// `true` if the set holds no kind.
    pub fn is_empty(&self) -> bool {
        self.bits == 0
    }

    /// Returns the set's kinds.
    ///
    /// # Returns
    ///
    /// Each kind once, in [`Kind::ALL`]'s order.
    pub fn iter(&self) -> impl Iterator<Item = Kind> + '_ {
        Kind::ALL.into_iter().filter(|kind| self.contains(*kind))
    }
}

impl FromIterator<Kind> for Kinds {
    /// Collects kinds into a set; a kind given twice is held once.
    ///
    /// # Arguments
    ///
    /// * `kinds` - The kinds.
    ///
    /// # Returns
    ///
    /// The set of `kinds`.
    fn from_iter<I: IntoIterator<Item = Kind>>(kinds: I) -> Self {
        let bits = kinds.into_iter().fold(0, |bits, kind| bits | kind.bit());
        Self { bits }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The variants' order is the schema's: `Kind::ALL` lists each in the order of its bit.
    #[test]
    fn all_lists_every_variant_in_order() {
        for (i, kind) in Kind::ALL.into_iter().enumerate() {
            assert_eq!(kind.bit(), 1 << i);
        }
    }

    /// A set holds each kind once, and iterates in the schema's order.
    #[test]
    fn kinds_are_a_set_in_schema_order() {
        let kinds: Kinds = [Kind::BlockMeta, Kind::Account, Kind::BlockMeta]
            .into_iter()
            .collect();
        assert_eq!(kinds.len(), 2);
        assert!(!kinds.is_empty());
        assert!(kinds.contains(Kind::Account));
        assert!(kinds.contains(Kind::BlockMeta));
        assert!(!kinds.contains(Kind::Entry));
        assert_eq!(
            kinds.iter().collect::<Vec<_>>(),
            [Kind::Account, Kind::BlockMeta]
        );
    }

    /// The empty set and the full one.
    #[test]
    fn no_kind_and_every_kind() {
        let none = Kinds::new();
        assert!(none.is_empty());
        assert_eq!(none.len(), 0);
        assert_eq!(none, Kinds::default());
        assert_eq!(none.iter().count(), 0);
        assert_eq!(Kinds::from_iter([]), none);

        let all: Kinds = Kind::ALL.into_iter().collect();
        assert_eq!(all.len(), 7);
        assert!(all.contains(Kind::Program));
        assert_eq!(all.iter().collect::<Vec<_>>(), Kind::ALL);
    }
}
