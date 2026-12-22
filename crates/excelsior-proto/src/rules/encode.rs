//! A [`Subscription`] and a [`FilterChangeRequest`] as the schema's messages, built with
//! `excelsior-prost`'s types.
//!
//! Collects are the client library's, so they never go on the wire, and a collectable list
//! goes as a plain one.

#[cfg(test)]
mod tests;

use excelsior_prost::v1;

use super::{
    AccountField, AccountRule, AddressListDelta, AddressListSeed, Addresses, Condition,
    DataConditions, FilterChangeRequest, Membership, ProgramRule, RuleChange, Subscription,
    TokenAccountField, TokenMintField, TokenProgram, TransactionField, TransactionRule,
};

/// Builds a `Subscription` message.
///
/// # Arguments
///
/// * `subscription` - The subscription.
///
/// # Returns
///
/// The message, its rules and lists in the subscription's order.
pub fn subscription_message(subscription: &Subscription) -> v1::Subscription {
    let unfiltered = subscription.unfiltered();
    v1::Subscription {
        account: subscription
            .account_rules()
            .iter()
            .map(|entry| account_rule(entry.rule_id.get(), &entry.rule))
            .collect(),
        transaction: subscription
            .transaction_rules()
            .iter()
            .map(|entry| transaction_rule(entry.rule_id.get(), &entry.rule))
            .collect(),
        deshred_transaction: subscription
            .deshred_transaction_rules()
            .iter()
            .map(|entry| transaction_rule(entry.rule_id.get(), &entry.rule))
            .collect(),
        program: subscription
            .program_rules()
            .iter()
            .map(|entry| program_rule(entry.rule_id.get(), &entry.rule))
            .collect(),
        entry: unfiltered.entry,
        block_meta: unfiltered.block_meta,
        fetch_log: subscription.fetches_log(),
        send_all_closed_account: subscription.sends_all_closed_accounts(),
        block_footer: unfiltered.block_footer,
        address_list: subscription
            .address_lists()
            .iter()
            .map(address_list)
            .collect(),
    }
}

/// Builds a `FilterChange` message; the request id goes in the `UpdateFilter` around it.
///
/// # Arguments
///
/// * `request` - The change.
///
/// # Returns
///
/// The message, its rule changes and lists in the change's order.
pub fn change_message(request: &FilterChangeRequest) -> v1::FilterChange {
    use v1::rule_change::Change;
    v1::FilterChange {
        changes: request
            .rule_changes
            .iter()
            .map(|change| v1::RuleChange {
                change: Some(match change {
                    RuleChange::PutAccount(entry) => {
                        Change::PutAccount(account_rule(entry.rule_id.get(), &entry.rule))
                    }
                    RuleChange::PutTransaction(entry) => {
                        Change::PutTransaction(transaction_rule(entry.rule_id.get(), &entry.rule))
                    }
                    RuleChange::PutDeshredTransaction(entry) => Change::PutDeshredTransaction(
                        transaction_rule(entry.rule_id.get(), &entry.rule),
                    ),
                    RuleChange::PutProgram(entry) => {
                        Change::PutProgram(program_rule(entry.rule_id.get(), &entry.rule))
                    }
                    RuleChange::Remove { rule_id } => Change::Remove(rule_id.get()),
                }),
            })
            .collect(),
        add_address_lists: request.new_address_lists.iter().map(address_list).collect(),
        address_list_deltas: request
            .address_list_deltas
            .iter()
            .map(address_list_delta)
            .collect(),
    }
}

/// Builds an `AddressList`.
///
/// # Arguments
///
/// * `list` - The list as created.
///
/// # Returns
///
/// The message.
fn address_list(list: &AddressListSeed) -> v1::AddressList {
    v1::AddressList {
        address_list_id: list.address_list_id.get(),
        addresses: list.addresses.iter().map(|key| key.to_vec()).collect(),
    }
}

/// Builds an `AddressListDelta`.
///
/// # Arguments
///
/// * `delta` - The addresses added to and removed from one list.
///
/// # Returns
///
/// The message.
fn address_list_delta(delta: &AddressListDelta) -> v1::AddressListDelta {
    v1::AddressListDelta {
        address_list_id: delta.address_list_id.get(),
        add: delta.add.iter().map(|key| key.to_vec()).collect(),
        remove: delta.remove.iter().map(|key| key.to_vec()).collect(),
    }
}

/// Builds an `Addresses`: written in place, or a list's id.
///
/// # Arguments
///
/// * `addresses` - The condition's addresses.
///
/// # Returns
///
/// The message.
fn addresses(addresses: &Addresses) -> v1::Addresses {
    match addresses {
        Addresses::InPlace(keys) => v1::Addresses {
            addresses: keys.iter().map(|key| key.to_vec()).collect(),
            address_list_id: 0,
        },
        Addresses::List(address_list_id) => v1::Addresses {
            addresses: Vec::new(),
            address_list_id: address_list_id.get(),
        },
    }
}

/// Builds a condition's oneof member, picking the `one_of` or the `none_of` variant.
///
/// # Arguments
///
/// * `condition` - The condition.
/// * `one_of` - The member for [`Membership::OneOf`].
/// * `none_of` - The member for [`Membership::NoneOf`].
///
/// # Returns
///
/// The member, holding the condition's addresses.
fn member<F, C>(
    condition: &Condition<F>,
    one_of: fn(v1::Addresses) -> C,
    none_of: fn(v1::Addresses) -> C,
) -> C {
    let addresses = addresses(&condition.test.addresses);
    match condition.test.membership {
        Membership::OneOf => one_of(addresses),
        Membership::NoneOf => none_of(addresses),
    }
}

/// Builds an account condition on an address or an owner.
///
/// # Arguments
///
/// * `condition` - The condition.
///
/// # Returns
///
/// The message.
fn account_condition(condition: &Condition<AccountField>) -> v1::AccountCondition {
    use v1::account_condition::Condition as C;
    let member = match condition.field {
        AccountField::Address => member(condition, C::AddressIsOneOf, C::AddressIsNoneOf),
        AccountField::Owner => member(condition, C::OwnerIsOneOf, C::OwnerIsNoneOf),
    };
    v1::AccountCondition {
        condition: Some(member),
    }
}

/// Builds an address condition of a token rule, which the schema carries as an account
/// condition beside the token shape.
///
/// # Arguments
///
/// * `condition` - The condition, of any field.
///
/// # Returns
///
/// The account condition on its address.
fn address_condition<F>(condition: &Condition<F>) -> v1::AccountCondition {
    use v1::account_condition::Condition as C;
    v1::AccountCondition {
        condition: Some(member(condition, C::AddressIsOneOf, C::AddressIsNoneOf)),
    }
}

/// Builds a discriminated-account shape's discriminator and field conditions.
///
/// # Arguments
///
/// * `data` - The data conditions.
/// * `owners` - The owners that anchor the rule; empty for one anchored by addresses.
/// * `anchor` - The addresses that anchor the rule, if it isn't anchored by owners.
///
/// # Returns
///
/// The `DiscriminatedAccountRule`.
fn discriminated(
    data: &DataConditions,
    owners: &[crate::Key],
    anchor: Option<&Addresses>,
) -> v1::DiscriminatedAccountRule {
    use v1::field_condition::Condition as C;
    v1::DiscriminatedAccountRule {
        owners: owners.iter().map(|key| key.to_vec()).collect(),
        discriminator: data.discriminator.as_bytes().to_vec(),
        all_of: data
            .field_conditions
            .iter()
            .map(|condition| v1::FieldCondition {
                offset: condition.field.offset,
                condition: Some(member(condition, C::PubkeyIsOneOf, C::PubkeyIsNoneOf)),
            })
            .collect(),
        addresses: anchor.map(addresses),
    }
}

/// Maps a token rule's programs to the schema's.
///
/// # Arguments
///
/// * `program` - The programs.
///
/// # Returns
///
/// The schema's `TokenProgram`, as prost carries it.
fn token_program(program: TokenProgram) -> i32 {
    match program {
        TokenProgram::Both => v1::TokenProgram::Both as i32,
        TokenProgram::Token => v1::TokenProgram::Token as i32,
        TokenProgram::Token2022 => v1::TokenProgram::Token2022 as i32,
    }
}

/// Builds an `AccountRule`.
///
/// # Arguments
///
/// * `rule_id` - The rule's id.
/// * `rule` - The rule, of any shape.
///
/// # Returns
///
/// The message: a token rule's address conditions go to its `all_of`, its token
/// conditions to the shape's.
fn account_rule(rule_id: u32, rule: &AccountRule) -> v1::AccountRule {
    use v1::account_rule::Data;
    let mut message = v1::AccountRule {
        rule_id,
        ..v1::AccountRule::default()
    };
    match rule {
        AccountRule::Any => message.any = true,
        AccountRule::Conditions(rule) => {
            message.all_of = rule.conditions.iter().map(account_condition).collect();
        }
        AccountRule::DiscriminatedAccount(rule) => {
            message.all_of = rule.conditions.iter().map(account_condition).collect();
            message.data = Some(Data::DiscriminatedAccount(discriminated(
                &rule.data,
                &rule.owners.owners,
                None,
            )));
        }
        AccountRule::DiscriminatedAccountAt(rule) => {
            message.all_of = rule.conditions.iter().map(account_condition).collect();
            message.data = Some(Data::DiscriminatedAccount(discriminated(
                &rule.data,
                &[],
                Some(&rule.addresses),
            )));
        }
        AccountRule::TokenAccount(rule) => {
            use v1::token_account_condition::Condition as C;
            let mut all_of = Vec::new();
            for condition in &rule.conditions {
                let member = match condition.field {
                    TokenAccountField::Address => {
                        message.all_of.push(address_condition(condition));
                        continue;
                    }
                    TokenAccountField::Mint => member(condition, C::MintIsOneOf, C::MintIsNoneOf),
                    TokenAccountField::TokenOwner => {
                        member(condition, C::TokenOwnerIsOneOf, C::TokenOwnerIsNoneOf)
                    }
                    TokenAccountField::Delegate => {
                        member(condition, C::DelegateIsOneOf, C::DelegateIsNoneOf)
                    }
                    TokenAccountField::CloseAuthority => member(
                        condition,
                        C::CloseAuthorityIsOneOf,
                        C::CloseAuthorityIsNoneOf,
                    ),
                };
                all_of.push(v1::TokenAccountCondition {
                    condition: Some(member),
                });
            }
            message.data = Some(Data::TokenAccount(v1::TokenAccountRule {
                program: token_program(rule.program),
                all_of,
            }));
        }
        AccountRule::TokenMint(rule) => {
            use v1::token_mint_condition::Condition as C;
            let mut all_of = Vec::new();
            for condition in &rule.conditions {
                let member = match condition.field {
                    TokenMintField::Address => {
                        message.all_of.push(address_condition(condition));
                        continue;
                    }
                    TokenMintField::MintAuthority => {
                        member(condition, C::MintAuthorityIsOneOf, C::MintAuthorityIsNoneOf)
                    }
                    TokenMintField::FreezeAuthority => member(
                        condition,
                        C::FreezeAuthorityIsOneOf,
                        C::FreezeAuthorityIsNoneOf,
                    ),
                };
                all_of.push(v1::TokenMintCondition {
                    condition: Some(member),
                });
            }
            message.data = Some(Data::TokenMint(v1::TokenMintRule {
                program: token_program(rule.program),
                all_of,
            }));
        }
    }
    message
}

/// Builds a `TransactionRule`, of transactions or deshred transactions.
///
/// # Arguments
///
/// * `rule_id` - The rule's id.
/// * `rule` - The rule.
///
/// # Returns
///
/// The message.
fn transaction_rule(rule_id: u32, rule: &TransactionRule) -> v1::TransactionRule {
    use v1::transaction_condition::Condition as C;
    match rule {
        TransactionRule::Any => v1::TransactionRule {
            rule_id,
            any: true,
            all_of: Vec::new(),
        },
        TransactionRule::Conditions(rule) => v1::TransactionRule {
            rule_id,
            any: false,
            all_of: rule
                .conditions
                .iter()
                .map(|condition| v1::TransactionCondition {
                    condition: Some(match condition.field {
                        TransactionField::Touches => {
                            member(condition, C::TouchesOneOf, C::TouchesNoneOf)
                        }
                        TransactionField::Writes => {
                            member(condition, C::WritesOneOf, C::WritesNoneOf)
                        }
                        TransactionField::Reads => member(condition, C::ReadsOneOf, C::ReadsNoneOf),
                    }),
                })
                .collect(),
        },
    }
}

/// Builds a `ProgramRule`.
///
/// # Arguments
///
/// * `rule_id` - The rule's id.
/// * `rule` - The rule.
///
/// # Returns
///
/// The message.
fn program_rule(rule_id: u32, rule: &ProgramRule) -> v1::ProgramRule {
    use v1::program_condition::Condition as C;
    match rule {
        ProgramRule::Any => v1::ProgramRule {
            rule_id,
            any: true,
            all_of: Vec::new(),
        },
        ProgramRule::Conditions(rule) => v1::ProgramRule {
            rule_id,
            any: false,
            all_of: rule
                .conditions
                .iter()
                .map(|condition| v1::ProgramCondition {
                    condition: Some(member(condition, C::AddressIsOneOf, C::AddressIsNoneOf)),
                })
                .collect(),
        },
    }
}
