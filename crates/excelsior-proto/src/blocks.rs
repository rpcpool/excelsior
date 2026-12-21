//! [`BlockSource`]: where a session's delta entries keep their account data
//! ([`DeltaEntries`](crate::delta::DeltaEntries)) and its account entries their payloads
//! ([`Entries`](crate::entries::Entries)).

/// Where the blocks of delta entries and account entries come from: the client's delta
/// pool, or plain vectors in tests.
pub trait BlockSource {
    /// A block: one delta entry's data, or one account entry's payload.
    type Block: AsRef<[u8]> + AsMut<[u8]>;

    /// Takes a block of exactly `len` bytes, whatever they hold: a byte is read only after
    /// it was written.
    fn take(&mut self, len: usize) -> Self::Block;

    /// Gives back a block [`BlockSource::take`] returned.
    fn give_back(&mut self, block: Self::Block);
}
