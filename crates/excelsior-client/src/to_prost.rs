//! [`ToProst`]: an event read in place, decoded again into prost's owned types, for an
//! application that would rather hold prost structs than views.

use excelsior_prost::v1;
use excelsior_protoview::event::Payload;
use prost::Message as _;

/// Decodes an event into prost's owned types.
///
/// The event was read in place and checked once already; this decodes its bytes a second
/// time into [`excelsior_prost::v1::Event`], allocating each field. Use it where owned,
/// mutable structs are worth that cost, and the views otherwise.
///
/// # Examples
///
/// ```ignore
/// use excelsior_client::ToProst;
///
/// let mut messages = Vec::with_capacity(64);
/// receiver.recv_into_extend(&mut messages, 64).await?;
/// for message in messages.drain(..) {
///     if let Message::Event(event) = message {
///         let event: excelsior_prost::v1::Event = event.to_prost()?;
///         store(event);
///     }
/// }
/// ```
pub trait ToProst {
    /// Decodes the event into prost's types.
    ///
    /// # Returns
    ///
    /// The event, owned. One whose kind this client doesn't know has no payload.
    ///
    /// # Errors
    ///
    /// [`prost::DecodeError`] if prost refuses what the view accepts: a `string` field
    /// that isn't UTF-8, which a view reports only when that field is read.
    fn to_prost(&self) -> Result<v1::Event, prost::DecodeError>;
}

impl<B: AsRef<[u8]>> ToProst for excelsior_protoview::Event<B> {
    fn to_prost(&self) -> Result<v1::Event, prost::DecodeError> {
        use v1::event::Payload as P;
        let payload = match self.payload() {
            None => None,
            Some(Payload::Account(m)) => Some(P::Account(v1::Account::decode(m.into_inner())?)),
            Some(Payload::Transaction(m)) => {
                Some(P::Transaction(v1::Transaction::decode(m.into_inner())?))
            }
            Some(Payload::Entry(m)) => Some(P::Entry(v1::Entry::decode(m.into_inner())?)),
            Some(Payload::DeshredTransaction(m)) => Some(P::DeshredTransaction(
                v1::DeshredTransaction::decode(m.into_inner())?,
            )),
            Some(Payload::SlotStatus(m)) => {
                Some(P::SlotStatus(v1::SlotStatus::decode(m.into_inner())?))
            }
            Some(Payload::BankStarted(m)) => {
                Some(P::BankStarted(v1::BankStarted::decode(m.into_inner())?))
            }
            Some(Payload::BankDiscarded(m)) => {
                Some(P::BankDiscarded(v1::BankDiscarded::decode(m.into_inner())?))
            }
            Some(Payload::BlockMeta(m)) => {
                Some(P::BlockMeta(v1::BlockMeta::decode(m.into_inner())?))
            }
            Some(Payload::BlockFooter(m)) => {
                Some(P::BlockFooter(v1::BlockFooter::decode(m.into_inner())?))
            }
            Some(Payload::ClosedTokenAccount(m)) => Some(P::ClosedTokenAccount(
                v1::ClosedTokenAccount::decode(m.into_inner())?,
            )),
            Some(Payload::Program(m)) => Some(P::Program(v1::Account::decode(m.into_inner())?)),
            Some(Payload::ProgramBuffer(m)) => {
                Some(P::ProgramBuffer(v1::ProgramBuffer::decode(m.into_inner())?))
            }
        };
        Ok(v1::Event { payload })
    }
}

#[cfg(test)]
mod tests;
