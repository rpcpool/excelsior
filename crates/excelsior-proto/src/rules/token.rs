//! SPL Token rules, for Token and Token-2022: token accounts and mints, with their
//! fields by name instead of offsets.

use super::{
    addresses::{Addresses, CollectableAddressList},
    condition::{Collect, Condition, Membership},
    macros::{address_tests, collects},
};

/// Which token program's accounts a token rule matches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TokenProgram {
    /// Both, the default: a client asking for a mint's accounts needn't know its program.
    #[default]
    Both,
    /// SPL Token only.
    Token,
    /// Token-2022 only.
    Token2022,
}

/// The fields of a token account that a condition tests or a rule collects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenAccountField {
    /// The token account's address.
    Address,
    /// The mint of its tokens.
    Mint,
    /// The wallet that holds its tokens: never called "owner", which is also the program.
    TokenOwner,
    /// The delegate, if one is set.
    Delegate,
    /// The close authority, if one is set.
    CloseAuthority,
}

/// The fields of a mint that a condition tests or a rule collects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenMintField {
    /// The mint's address.
    Address,
    /// The mint authority, if one is set.
    MintAuthority,
    /// The freeze authority, if one is set.
    FreezeAuthority,
}

/// Starts a rule on token accounts, of both token programs.
///
/// # Returns
///
/// A finished rule (every token account), which takes conditions.
pub fn token_account() -> TokenAccount {
    TokenAccount {
        program: TokenProgram::Both,
        conditions: Vec::new(),
        collects: Vec::new(),
    }
}

/// Starts a rule on mints, of both token programs.
///
/// # Returns
///
/// A finished rule (every mint), which takes conditions.
pub fn token_mint() -> TokenMint {
    TokenMint {
        program: TokenProgram::Both,
        conditions: Vec::new(),
        collects: Vec::new(),
    }
}

/// A rule on SPL Token and Token-2022 token accounts. An unset optional field (no
/// delegate) makes its `one_of` false and its `none_of` true.
///
/// # Examples
///
/// ```ignore
/// // a wallet's USDC account
/// let rule = token_account().mint_is_one_of([USDC]).token_owner_is_one_of([WALLET]);
/// // every holder of a Token-2022 mint
/// let holders = token_account().mint_is_one_of([MY_MINT]).on(TokenProgram::Token2022);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenAccount {
    /// The token programs whose accounts it matches.
    pub program: TokenProgram,
    /// Its conditions, in the order given.
    pub conditions: Vec<Condition<TokenAccountField>>,
    /// What it collects, in the order given.
    pub collects: Vec<Collect<TokenAccountField>>,
}

impl TokenAccount {
    address_tests!(
        Self,
        with_condition,
        TokenAccountField::Address,
        address_is_one_of,
        address_is_none_of,
        "the token account's address"
    );
    address_tests!(
        Self,
        with_condition,
        TokenAccountField::Mint,
        mint_is_one_of,
        mint_is_none_of,
        "the mint"
    );
    address_tests!(
        Self,
        with_condition,
        TokenAccountField::TokenOwner,
        token_owner_is_one_of,
        token_owner_is_none_of,
        "the token owner"
    );
    address_tests!(
        Self,
        with_condition,
        TokenAccountField::Delegate,
        delegate_is_one_of,
        delegate_is_none_of,
        "the delegate"
    );
    address_tests!(
        Self,
        with_condition,
        TokenAccountField::CloseAuthority,
        close_authority_is_one_of,
        close_authority_is_none_of,
        "the close authority"
    );

    collects!(
        TokenAccountField::Address,
        collect_address_into,
        "the address"
    );
    collects!(TokenAccountField::Mint, collect_mint_into, "the mint");
    collects!(
        TokenAccountField::TokenOwner,
        collect_token_owner_into,
        "the token owner"
    );
    collects!(
        TokenAccountField::Delegate,
        collect_delegate_into,
        "the delegate, if set,"
    );
    collects!(
        TokenAccountField::CloseAuthority,
        collect_close_authority_into,
        "the close authority, if set,"
    );

    /// Narrows the rule to one token program's accounts.
    ///
    /// # Arguments
    ///
    /// * `program` - The program; [`TokenProgram::Both`] undoes an earlier narrowing.
    ///
    /// # Returns
    ///
    /// The rule, on that program.
    pub fn on(mut self, program: TokenProgram) -> Self {
        self.program = program;
        self
    }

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
        field: TokenAccountField,
        membership: Membership,
        addresses: Addresses,
    ) -> Self {
        self.conditions
            .push(Condition::new(field, membership, addresses));
        self
    }

    /// Adds a collect.
    ///
    /// # Arguments
    ///
    /// * `field` - The field collected.
    /// * `list` - The collectable list the client library adds to.
    ///
    /// # Returns
    ///
    /// The rule, with the collect added.
    fn with_collect(mut self, field: TokenAccountField, list: &CollectableAddressList) -> Self {
        self.collects.push(Collect {
            address_list_id: list.address_list_id,
            field,
        });
        self
    }
}

/// A rule on SPL Token and Token-2022 mints. An unset optional field (no freeze
/// authority) makes its `one_of` false and its `none_of` true.
///
/// # Examples
///
/// ```ignore
/// // mints whose mint authority is A
/// let rule = token_mint().mint_authority_is_one_of([A]);
/// subscription.account_rule(rule);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenMint {
    /// The token programs whose mints it matches.
    pub program: TokenProgram,
    /// Its conditions, in the order given.
    pub conditions: Vec<Condition<TokenMintField>>,
    /// What it collects, in the order given.
    pub collects: Vec<Collect<TokenMintField>>,
}

impl TokenMint {
    address_tests!(
        Self,
        with_condition,
        TokenMintField::Address,
        address_is_one_of,
        address_is_none_of,
        "the mint's address"
    );
    address_tests!(
        Self,
        with_condition,
        TokenMintField::MintAuthority,
        mint_authority_is_one_of,
        mint_authority_is_none_of,
        "the mint authority"
    );
    address_tests!(
        Self,
        with_condition,
        TokenMintField::FreezeAuthority,
        freeze_authority_is_one_of,
        freeze_authority_is_none_of,
        "the freeze authority"
    );

    collects!(TokenMintField::Address, collect_address_into, "the address");
    collects!(
        TokenMintField::MintAuthority,
        collect_mint_authority_into,
        "the mint authority, if set,"
    );
    collects!(
        TokenMintField::FreezeAuthority,
        collect_freeze_authority_into,
        "the freeze authority, if set,"
    );

    /// Narrows the rule to one token program's mints.
    ///
    /// # Arguments
    ///
    /// * `program` - The program; [`TokenProgram::Both`] undoes an earlier narrowing.
    ///
    /// # Returns
    ///
    /// The rule, on that program.
    pub fn on(mut self, program: TokenProgram) -> Self {
        self.program = program;
        self
    }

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
        field: TokenMintField,
        membership: Membership,
        addresses: Addresses,
    ) -> Self {
        self.conditions
            .push(Condition::new(field, membership, addresses));
        self
    }

    /// Adds a collect.
    ///
    /// # Arguments
    ///
    /// * `field` - The field collected.
    /// * `list` - The collectable list the client library adds to.
    ///
    /// # Returns
    ///
    /// The rule, with the collect added.
    fn with_collect(mut self, field: TokenMintField, list: &CollectableAddressList) -> Self {
        self.collects.push(Collect {
            address_list_id: list.address_list_id,
            field,
        });
        self
    }
}
