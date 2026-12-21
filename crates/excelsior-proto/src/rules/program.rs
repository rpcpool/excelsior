//! Program rules: on the address of a program's account or its program data account,
//! for deploys and upgrades.

use super::{
    addresses::Addresses,
    condition::{Condition, Membership, in_place_count},
    macros::address_tests,
};

/// The fields of a program event that a condition tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgramField {
    /// The address of the account written: the program, or its program data.
    Address,
}

/// Starts a program rule.
///
/// # Returns
///
/// A rule with no condition yet: [`NewProgramRule::any`], or a first condition.
pub fn program() -> NewProgramRule {
    NewProgramRule { _private: () }
}

/// A program rule before its first condition: it becomes a rule with
/// [`NewProgramRule::any`] or a first condition.
///
/// # Examples
///
/// ```ignore
/// // deploys and upgrades of a program
/// let rule = program().address_is_one_of(program_addresses(&MY_PROGRAM));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewProgramRule {
    /// Keeps it built only by [`program`].
    _private: (),
}

impl NewProgramRule {
    /// Finishes the rule as every program event.
    ///
    /// # Returns
    ///
    /// A finished rule, with no condition methods.
    pub fn any(self) -> ProgramRule {
        ProgramRule::Any
    }

    address_tests!(
        ProgramConditions,
        with_condition,
        ProgramField::Address,
        address_is_one_of,
        address_is_none_of,
        "the address written"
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
        field: ProgramField,
        membership: Membership,
        addresses: Addresses,
    ) -> ProgramConditions {
        ProgramConditions {
            conditions: vec![Condition::new(field, membership, addresses)],
        }
    }
}

/// A program rule with at least one condition.
///
/// # Examples
///
/// ```ignore
/// let rule = program().address_is_one_of(program_addresses(&MY_PROGRAM));
/// subscription.program_rule(rule);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramConditions {
    /// Its conditions, in the order given; never empty.
    pub conditions: Vec<Condition<ProgramField>>,
}

impl ProgramConditions {
    address_tests!(
        Self,
        with_condition,
        ProgramField::Address,
        address_is_one_of,
        address_is_none_of,
        "the address written"
    );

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
        field: ProgramField,
        membership: Membership,
        addresses: Addresses,
    ) -> Self {
        self.conditions
            .push(Condition::new(field, membership, addresses));
        self
    }
}

/// A finished program rule: what
/// [`Subscription::program_rule`](crate::rules::Subscription::program_rule) takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProgramRule {
    /// Every program event.
    Any,
    /// Conditions on the address written.
    Conditions(ProgramConditions),
}

impl ProgramRule {
    /// Counts the addresses the rule writes in place.
    ///
    /// # Returns
    ///
    /// The count; a list's addresses count with the list.
    pub fn address_count(&self) -> usize {
        match self {
            Self::Any => 0,
            Self::Conditions(rule) => in_place_count(&rule.conditions),
        }
    }
}

impl From<ProgramConditions> for ProgramRule {
    fn from(rule: ProgramConditions) -> Self {
        Self::Conditions(rule)
    }
}
