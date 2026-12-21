//! Each rule shape, a list and a change, as the schema's messages.

use excelsior_prost::v1::{
    self, account_condition::Condition as A, account_rule::Data, rule_change::Change,
};

use super::*;
use crate::{
    Key,
    rules::{
        Session, account, discriminated_account, discriminated_account_at, program, token_account,
        token_mint, transaction,
    },
};

const K1: Key = [1; 32];
const K2: Key = [2; 32];
const K3: Key = [3; 32];

/// Addresses written in place.
///
/// # Arguments
///
/// * `keys` - The addresses.
///
/// # Returns
///
/// The message.
fn in_place(keys: &[Key]) -> v1::Addresses {
    v1::Addresses {
        addresses: keys.iter().map(|key| key.to_vec()).collect(),
        address_list_id: 0,
    }
}

/// Encodes a subscription of one account rule.
///
/// # Arguments
///
/// * `rule` - The rule.
///
/// # Returns
///
/// The rule's message.
fn one_account_rule(rule: impl Into<AccountRule>) -> v1::AccountRule {
    let mut subscription = Subscription::new();
    subscription.account_rule(rule);
    subscription_message(&subscription).account.remove(0)
}

/// `any` sets `any` and nothing else.
#[test]
fn an_any_rule_sets_any() {
    let rule = one_account_rule(account().any());
    assert_eq!(
        rule,
        v1::AccountRule {
            rule_id: 1,
            any: true,
            ..v1::AccountRule::default()
        }
    );
}

/// Account conditions go to `all_of`, each in its member, a list by its id.
#[test]
fn account_conditions_go_to_all_of() {
    let mut subscription = Subscription::new();
    let list = subscription.address_list([K3]);
    subscription.account_rule(account().owner_is_one_of([K1]).address_is_none_of(&list));
    let message = subscription_message(&subscription);
    assert_eq!(
        message.address_list,
        [v1::AddressList {
            address_list_id: 1,
            addresses: vec![K3.to_vec()],
        }]
    );
    let conditions: Vec<_> = message.account[0]
        .all_of
        .iter()
        .map(|condition| condition.condition.clone())
        .collect();
    assert_eq!(
        conditions,
        [
            Some(A::OwnerIsOneOf(in_place(&[K1]))),
            Some(A::AddressIsNoneOf(v1::Addresses {
                addresses: Vec::new(),
                address_list_id: 1,
            })),
        ]
    );
}

/// A discriminated rule names its owners, its discriminator and its field conditions.
#[test]
fn a_discriminated_rule_names_its_owners() {
    let rule = one_account_rule(
        discriminated_account(K1, [7, 8])
            .pubkey_at(40)
            .is_none_of([K2]),
    );
    let Some(Data::DiscriminatedAccount(shape)) = rule.data else {
        panic!("expected a discriminated shape, got {:?}", rule.data);
    };
    assert_eq!(shape.owners, [K1.to_vec()]);
    assert_eq!(shape.discriminator, [7, 8]);
    assert_eq!(shape.all_of[0].offset, 40);
    assert_eq!(
        shape.all_of[0].condition,
        Some(v1::field_condition::Condition::PubkeyIsNoneOf(in_place(&[
            K2
        ])))
    );
    assert_eq!(shape.addresses, None);
}

/// A discriminated rule at addresses names them instead of owners.
#[test]
fn a_discriminated_rule_at_addresses_names_them() {
    let rule = one_account_rule(discriminated_account_at([K1, K2], [9]));
    let Some(Data::DiscriminatedAccount(shape)) = rule.data else {
        panic!("expected a discriminated shape, got {:?}", rule.data);
    };
    assert!(shape.owners.is_empty());
    assert_eq!(shape.addresses, Some(in_place(&[K1, K2])));
}

/// A token-account rule's address condition is an account condition; its token
/// conditions are the shape's.
#[test]
fn a_token_account_rule_splits_its_conditions() {
    let rule = one_account_rule(
        token_account()
            .on(TokenProgram::Token2022)
            .address_is_one_of([K1])
            .mint_is_one_of([K2]),
    );
    assert_eq!(
        rule.all_of[0].condition,
        Some(A::AddressIsOneOf(in_place(&[K1])))
    );
    let Some(Data::TokenAccount(shape)) = rule.data else {
        panic!("expected a token-account shape, got {:?}", rule.data);
    };
    assert_eq!(shape.program, v1::TokenProgram::Token2022 as i32);
    assert_eq!(
        shape.all_of[0].condition,
        Some(v1::token_account_condition::Condition::MintIsOneOf(
            in_place(&[K2])
        ))
    );
}

/// A mint rule's conditions are the shape's.
#[test]
fn a_mint_rule_names_its_authorities() {
    let rule = one_account_rule(token_mint().mint_authority_is_none_of([K3]));
    let Some(Data::TokenMint(shape)) = rule.data else {
        panic!("expected a mint shape, got {:?}", rule.data);
    };
    assert_eq!(shape.program, v1::TokenProgram::Both as i32);
    assert_eq!(
        shape.all_of[0].condition,
        Some(v1::token_mint_condition::Condition::MintAuthorityIsNoneOf(
            in_place(&[K3])
        ))
    );
}

/// Transaction, deshred transaction and program rules carry their conditions.
#[test]
fn transaction_and_program_rules_carry_their_conditions() {
    let mut subscription = Subscription::new();
    subscription.transaction_rule(transaction().reads_one_of([K1]));
    subscription.deshred_transaction_rule(transaction().any());
    subscription.program_rule(program().address_is_none_of([K2]));
    let message = subscription_message(&subscription);
    assert_eq!(
        message.transaction[0].all_of[0].condition,
        Some(v1::transaction_condition::Condition::ReadsOneOf(in_place(
            &[K1]
        )))
    );
    assert!(message.deshred_transaction[0].any);
    assert_eq!(message.deshred_transaction[0].rule_id, 2);
    assert_eq!(
        message.program[0].all_of[0].condition,
        Some(v1::program_condition::Condition::AddressIsNoneOf(in_place(
            &[K2]
        )))
    );
}

/// A change carries its rule changes in order, its new lists and its deltas.
#[test]
fn a_change_carries_rules_lists_and_deltas() {
    let mut subscription = Subscription::new();
    let wallets = subscription.address_list([K1]);
    let old = subscription.account_rule(account().any());
    let mut session = Session::join(subscription).expect("joins");
    let mut change = session.change_filter();
    let list = change.address_list([K2]);
    change.transaction_rule(transaction().touches_one_of(&list));
    change.remove_rule(old);
    change.add_addresses(&wallets, [K3]);
    change.send().expect("recorded");
    let message = change_message(&session.sent()[0]);
    let changes: Vec<_> = message.changes.into_iter().map(|c| c.change).collect();
    assert!(matches!(changes[0], Some(Change::PutTransaction(ref rule)) if rule.rule_id == 2));
    assert_eq!(changes[1], Some(Change::Remove(1)));
    assert_eq!(
        message.add_address_lists,
        [v1::AddressList {
            address_list_id: 2,
            addresses: vec![K2.to_vec()],
        }]
    );
    assert_eq!(
        message.address_list_deltas,
        [v1::AddressListDelta {
            address_list_id: 1,
            add: vec![K3.to_vec()],
            remove: Vec::new(),
        }]
    );
}
