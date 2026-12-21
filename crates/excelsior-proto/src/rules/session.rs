//! A session: what a client holds after the join, in place of the client's sender. It
//! keeps the subscription and the changes sent, and assigns the ids of new rules and
//! lists.

use super::{
    change::{ChangeSender, FilterChange, FilterChangeRequest},
    error::FilterError,
    rule_id::SessionIds,
    subscription::Subscription,
};

/// A joined subscription, and the changes sent since, with no connection: a change is
/// only recorded. It builds what a client's sender would send, for tests and tools.
///
/// # Examples
///
/// ```ignore
/// let mut session = Session::join(subscription)?;
/// let mut change = session.change_filter();
/// change.add_addresses(&wallets, [W3]);
/// change.remove_rule(usdc_rule);
/// let request_id = change.send()?;
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// The subscription joined with, and the id counters it started.
    subscription: Subscription,
    /// The id counters, continued from the subscription's.
    ids: SessionIds,
    /// The changes sent, in order.
    sent: Vec<FilterChangeRequest>,
}

impl Session {
    /// Joins with a subscription.
    ///
    /// # Arguments
    ///
    /// * `subscription` - The rules, lists and kinds to join with.
    ///
    /// # Returns
    ///
    /// The session.
    ///
    /// # Errors
    ///
    /// None yet. A client would return [`FilterError::NewListNotReferenced`] for a list no
    /// rule refers to; the library doesn't check it yet.
    pub fn join(subscription: Subscription) -> Result<Self, FilterError> {
        Ok(Self {
            ids: subscription.session_ids(),
            subscription,
            sent: Vec::new(),
        })
    }

    /// Starts a change to the session's rules and address lists, applied as a whole.
    ///
    /// # Returns
    ///
    /// An empty change, which assigns the ids of the rules and lists it adds.
    pub fn change_filter(&mut self) -> FilterChange<'_> {
        FilterChange::new(self)
    }

    /// Returns the subscription joined with.
    ///
    /// # Returns
    ///
    /// The subscription, as it was at the join.
    pub fn subscription(&self) -> &Subscription {
        &self.subscription
    }

    /// Returns the changes sent, in order.
    ///
    /// # Returns
    ///
    /// Each change as it was sent, with its request id.
    pub fn sent(&self) -> &[FilterChangeRequest] {
        &self.sent
    }
}

impl ChangeSender for Session {
    type Error = FilterError;

    /// Returns the session's id counters.
    ///
    /// # Returns
    ///
    /// The counters, continued from the subscription's.
    fn ids(&mut self) -> &mut SessionIds {
        &mut self.ids
    }

    /// Records a change as sent.
    ///
    /// # Arguments
    ///
    /// * `request` - The change.
    ///
    /// # Returns
    ///
    /// `Ok(())`.
    ///
    /// # Errors
    ///
    /// Never.
    fn send_change(&mut self, request: FilterChangeRequest) -> Result<(), FilterError> {
        self.sent.push(request);
        Ok(())
    }
}
