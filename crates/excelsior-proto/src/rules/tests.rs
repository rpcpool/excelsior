//! The proposal's client examples, built with the API: each records what it says.
//!
//! What must not compile (a condition after `any`, a discriminator of 0 or 9 bytes, no
//! owner, a rule replaced by one of another kind) isn't tested here: it needs a
//! compile-fail harness.

use super::*;
use crate::Kind;

const MY_PROGRAM: Key = [1; 32];
const MY_CONFIG: Key = [2; 32];
const USDC: Key = [3; 32];
const WSOL: Key = [4; 32];
const WALLET: Key = [5; 32];
const W1: Key = [6; 32];
const W2: Key = [7; 32];
const W3: Key = [8; 32];
const X: Key = [9; 32];
const FORK: Key = [10; 32];
const POOL: Key = [11; 32];
const MINT_A: Key = [12; 32];
const POOL_DISCRIMINATOR: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

/// Builds the condition a test expects.
///
/// # Arguments
///
/// * `field` - The field tested.
/// * `membership` - One of, or none of.
/// * `addresses` - The addresses.
///
/// # Returns
///
/// The condition.
fn condition<F>(field: F, membership: Membership, addresses: impl Into<Addresses>) -> Condition<F> {
    Condition::new(field, membership, addresses.into())
}

#[test]
fn any_is_a_finished_rule_of_its_kind() {
    assert_eq!(account().any(), AccountRule::Any);
    assert_eq!(transaction().any(), TransactionRule::Any);
    assert_eq!(program().any(), ProgramRule::Any);
}

#[test]
fn account_conditions_are_kept_in_order() {
    let rule = account()
        .owner_is_one_of([MY_PROGRAM])
        .address_is_none_of([MY_CONFIG]);
    assert_eq!(
        rule.conditions,
        [
            condition(AccountField::Owner, Membership::OneOf, [MY_PROGRAM]),
            condition(AccountField::Address, Membership::NoneOf, [MY_CONFIG]),
        ],
    );
}

#[test]
fn two_conditions_on_one_field_are_both_kept() {
    let rule = transaction().writes_one_of([W1]).writes_one_of([W2]);
    assert_eq!(
        rule.conditions,
        [
            condition(TransactionField::Writes, Membership::OneOf, [W1]),
            condition(TransactionField::Writes, Membership::OneOf, [W2]),
        ],
    );
}

#[test]
fn an_empty_address_array_is_an_empty_in_place_list() {
    let rule = account().address_is_one_of([]);
    assert_eq!(
        rule.conditions[0].test.addresses,
        Addresses::InPlace(Vec::new())
    );
}

#[test]
fn program_addresses_give_the_program_and_its_data() {
    let rule = program().address_is_one_of(program_addresses(&MY_PROGRAM));
    let Addresses::InPlace(addresses) = &rule.conditions[0].test.addresses else {
        panic!("program addresses are written in place");
    };
    assert_eq!(addresses.len(), 2);
    assert_eq!(addresses[0], MY_PROGRAM);
}

#[test]
fn a_discriminator_keeps_its_length() {
    assert_eq!(Discriminator::new([7]).as_bytes(), [7]);
    assert_eq!(
        Discriminator::new(POOL_DISCRIMINATOR).as_bytes(),
        POOL_DISCRIMINATOR
    );
}

#[test]
fn a_discriminated_account_takes_one_owner_or_several() {
    assert_eq!(
        discriminated_account(X, POOL_DISCRIMINATOR).owners.owners,
        [X]
    );
    assert_eq!(
        discriminated_account([X, FORK], POOL_DISCRIMINATOR)
            .owners
            .owners,
        [X, FORK]
    );
}

#[test]
fn pubkey_conditions_keep_their_offsets_in_order() {
    let rule = discriminated_account(X, POOL_DISCRIMINATOR)
        .pubkey_at(8)
        .is_one_of([MINT_A])
        .pubkey_at(40)
        .is_none_of([USDC])
        .address_is_none_of([POOL]);
    assert_eq!(rule.data.discriminator.as_bytes(), POOL_DISCRIMINATOR);
    assert_eq!(
        rule.data.field_conditions,
        [
            condition(PubkeyAt { offset: 8 }, Membership::OneOf, [MINT_A]),
            condition(PubkeyAt { offset: 40 }, Membership::NoneOf, [USDC]),
        ],
    );
    assert_eq!(
        rule.conditions,
        [condition(AccountField::Address, Membership::NoneOf, [POOL])]
    );
}

#[test]
fn a_discriminated_account_at_a_list_reads_the_list() {
    let mut subscription = Subscription::new();
    let watched = subscription.address_list([POOL]);
    let rule = discriminated_account_at(&watched, POOL_DISCRIMINATOR).owner_is_none_of([FORK]);
    assert_eq!(rule.addresses, Addresses::List(watched.address_list_id()));
    assert_eq!(
        rule.conditions,
        [condition(AccountField::Owner, Membership::NoneOf, [FORK])]
    );
}

#[test]
fn a_token_rule_is_on_both_programs_until_narrowed() {
    assert_eq!(token_account().program, TokenProgram::Both);
    assert_eq!(
        token_mint().on(TokenProgram::Token).program,
        TokenProgram::Token
    );
    let rule = token_account()
        .mint_is_one_of([USDC])
        .token_owner_is_one_of([WALLET])
        .on(TokenProgram::Token2022);
    assert_eq!(rule.program, TokenProgram::Token2022);
    assert_eq!(
        rule.conditions,
        [
            condition(TokenAccountField::Mint, Membership::OneOf, [USDC]),
            condition(TokenAccountField::TokenOwner, Membership::OneOf, [WALLET]),
        ],
    );
}

#[test]
fn rule_ids_are_unique_across_kinds_and_list_ids_start_at_one() {
    let mut subscription = Subscription::new();
    let wallets = subscription.address_list([W1, W2]);
    let account_rule = subscription.account_rule(token_account().token_owner_is_one_of(&wallets));
    let transaction_rule = subscription.transaction_rule(transaction().touches_one_of(&wallets));
    let program_rule = subscription.program_rule(program().any());
    subscription.block_meta();
    assert_eq!(wallets.address_list_id().get(), 1);
    assert_eq!(
        [
            account_rule.get(),
            transaction_rule.get(),
            program_rule.get()
        ],
        [1, 2, 3]
    );
    assert!(subscription.unfiltered().block_meta);
    assert!(!subscription.unfiltered().entry);
}

#[test]
fn collects_are_recorded_where_the_rule_names_them() {
    let mut subscription = Subscription::new();
    let pools = subscription.collectable_address_list([]);
    let vaults = subscription.collectable_address_list([]);
    let rule = discriminated_account(X, POOL_DISCRIMINATOR)
        .pubkey_at(101)
        .is_one_of([WSOL])
        .collect_address_into(&pools)
        .pubkey_at(133)
        .collect_into(&vaults);
    assert_eq!(
        rule.data.collects,
        [
            Collect {
                address_list_id: pools.address_list_id(),
                field: DataField::Address
            },
            Collect {
                address_list_id: vaults.address_list_id(),
                field: DataField::PubkeyAt(PubkeyAt { offset: 133 })
            },
        ],
    );
    assert_eq!(subscription.address_lists()[0].kind, ListKind::Collectable);
}

#[test]
fn a_change_continues_the_ids_and_merges_deltas_per_list() {
    let mut subscription = Subscription::new();
    let wallets = subscription.address_list([W1]);
    let usdc_rule = subscription.account_rule(
        token_account()
            .mint_is_one_of([USDC])
            .token_owner_is_one_of(&wallets),
    );
    let mut session = Session::join(subscription).expect("a session checks nothing at the join");

    let mut change = session.change_filter();
    change.add_addresses(&wallets, [W2]);
    change.remove_addresses(&wallets, [W1]);
    change.add_addresses(&wallets, [W3]);
    let new_rule = change.account_rule(account().address_is_one_of([POOL]));
    change.replace_rule(usdc_rule, token_account().mint_is_one_of([USDC]));
    change.remove_rule(new_rule);
    let request_id = change
        .send()
        .expect("a session checks nothing when sending");

    assert_eq!(request_id.get(), 1);
    assert_eq!(new_rule.get(), 2);
    let [sent] = session.sent() else {
        panic!("one change was sent")
    };
    assert_eq!(
        sent.address_list_deltas,
        [AddressListDelta {
            address_list_id: wallets.address_list_id(),
            add: vec![W2, W3],
            remove: vec![W1]
        }],
    );
    assert!(
        matches!(&sent.rule_changes[1], RuleChange::PutAccount(entry) if entry.rule_id == usdc_rule)
    );
    assert!(matches!(sent.rule_changes[2], RuleChange::Remove { rule_id } if rule_id.get() == 2));

    let second = session
        .change_filter()
        .send()
        .expect("an empty change is sent");
    assert_eq!(second.get(), 2);
}

/// `every` gives each kind that takes rules an `any` rule, names the unfiltered kinds, and
/// subscribes to exactly the kinds given.
#[test]
fn every_subscribes_to_exactly_the_kinds_given() {
    let subscription = Subscription::every(Kind::ALL);
    assert_eq!(subscription.kinds(), Kind::ALL.into_iter().collect());
    assert_eq!(subscription.account_rules()[0].rule, AccountRule::Any);
    assert_eq!(subscription.address_count(), 0);
    let some = Subscription::every([Kind::BlockMeta, Kind::Program, Kind::BlockMeta]);
    assert_eq!(
        some.kinds(),
        [Kind::Program, Kind::BlockMeta].into_iter().collect()
    );
    assert_eq!(some.program_rules().len(), 1);
    assert!(Subscription::new().kinds().is_empty());
}

/// A subscription counts the addresses its rules write and its lists start with; a
/// condition on a list counts none.
#[test]
fn address_count_counts_rules_and_lists() {
    let mut subscription = Subscription::new();
    let wallets = subscription.address_list([W1, W2]);
    subscription.account_rule(
        account()
            .owner_is_one_of([USDC, WSOL])
            .address_is_none_of(&wallets),
    );
    subscription.transaction_rule(transaction().touches_one_of([W3]));
    subscription.account_rule(
        discriminated_account(X, POOL_DISCRIMINATOR)
            .pubkey_at(8)
            .is_one_of([MINT_A]),
    );
    // The lists' 2, the owners' 2, the transaction's 1, the owner and pubkey of the last.
    assert_eq!(subscription.address_count(), 2 + 2 + 1 + 2);
}

/// A subscription built from parts continues its ids past the highest it holds.
#[test]
fn from_parts_continues_the_ids() {
    let mut subscription = Subscription::new();
    subscription.address_list([W1]);
    subscription.address_list([W2]);
    let rule_id = subscription.account_rule(account().any());
    subscription.transaction_rule(transaction().any());
    let parts = SubscriptionParts {
        account_rules: subscription.account_rules().to_vec(),
        transaction_rules: subscription.transaction_rules().to_vec(),
        address_lists: subscription.address_lists().to_vec(),
        ..SubscriptionParts::default()
    };
    let mut rebuilt = Subscription::from_parts(parts);
    assert_eq!(rebuilt.account_rules()[0].rule_id, rule_id);
    assert_eq!(rebuilt.program_rule(program().any()).get(), 3);
    assert_eq!(rebuilt.address_list([W3]).address_list_id().get(), 3);
}

/// A subscription fetches no logs until asked; its parts carry the choice back.
#[test]
fn fetch_log_is_off_until_asked_and_kept_by_from_parts() {
    let mut subscription = Subscription::new();
    assert!(!subscription.fetches_log());
    subscription.fetch_log();
    assert!(subscription.fetches_log());
    let parts = SubscriptionParts {
        fetch_log: true,
        ..SubscriptionParts::default()
    };
    assert!(Subscription::from_parts(parts).fetches_log());
    assert!(!Subscription::from_parts(SubscriptionParts::default()).fetches_log());
}

/// A subscription takes no closed accounts beyond its rules until asked; its parts carry
/// the choice back.
#[test]
fn send_all_closed_account_is_off_until_asked_and_kept_by_from_parts() {
    let mut subscription = Subscription::new();
    assert!(!subscription.sends_all_closed_accounts());
    subscription.send_all_closed_account();
    assert!(subscription.sends_all_closed_accounts());
    let parts = SubscriptionParts {
        send_all_closed_account: true,
        ..SubscriptionParts::default()
    };
    assert!(Subscription::from_parts(parts).sends_all_closed_accounts());
    let plain = Subscription::from_parts(SubscriptionParts::default());
    assert!(!plain.sends_all_closed_accounts());
}

/// The flag subscribes the account kind on its own, without an account rule, and
/// nothing else.
#[test]
fn send_all_closed_account_subscribes_the_account_kind() {
    let mut subscription = Subscription::new();
    subscription.send_all_closed_account();
    assert_eq!(subscription.kinds(), [Kind::Account].into_iter().collect());
    assert!(subscription.account_rules().is_empty());
}

/// A sender that refuses a change: the change takes no request id, and the next one
/// sent takes the id the refused one would have.
#[test]
fn a_refused_change_takes_no_request_id() {
    /// Refuses its first change, then records.
    struct Refusing {
        /// The session's ids.
        ids: SessionIds,
        /// Whether it has refused one.
        refused: bool,
        /// The changes recorded.
        sent: Vec<FilterChangeRequest>,
    }

    impl ChangeSender for Refusing {
        type Error = ();

        fn ids(&mut self) -> &mut SessionIds {
            &mut self.ids
        }

        fn send_change(&mut self, request: FilterChangeRequest) -> Result<(), ()> {
            if !self.refused {
                self.refused = true;
                return Err(());
            }
            self.sent.push(request);
            Ok(())
        }
    }

    let mut sender = Refusing {
        ids: Subscription::new().session_ids(),
        refused: false,
        sent: Vec::new(),
    };
    assert_eq!(FilterChange::new(&mut sender).send(), Err(()));
    let request_id = FilterChange::new(&mut sender).send().expect("recorded");
    assert_eq!(request_id.get(), 1);
    assert_eq!(sender.sent[0].request_id, request_id);
}
