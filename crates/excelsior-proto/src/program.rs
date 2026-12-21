//! The addresses to list to follow a program's deploys and upgrades.
//!
//! A program deployed by the upgradeable BPF loader lives in two accounts: the program
//! account, at the program id, which is written once, when the program is first
//! deployed; and its program data account, which holds the code and is written by every
//! later upgrade, extension, authority change and close. Program events name the account
//! written, so following a program means listing both addresses ([`program_addresses`]).
//! The program data address is derived from the program id, so a client can list it
//! before the program is even deployed.

use curve25519_dalek::edwards::CompressedEdwardsY;
use sha2::{Digest, Sha256};

use crate::kind::Key;

/// The upgradeable BPF loader's program id, `BPFLoaderUpgradeab1e11111111111111111111111`:
/// the owner of every account a program event names.
pub const UPGRADEABLE_LOADER: Key = [
    2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43, 0, 194, 185, 61, 22,
    193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0,
];

/// The marker hashed last into a derived address, so it can't collide with a hash of
/// anything else (Solana's `PDA_MARKER`).
const DERIVED_ADDRESS_MARKER: &[u8] = b"ProgramDerivedAddress";

/// Returns the addresses to list to follow a program: its program id, then its program
/// data address.
///
/// List both in a program rule's `address_is_one_of`
/// ([`ProgramConditions`](crate::rules::ProgramConditions)): the
/// program account is written only by the first deploy, and every later change
/// (an upgrade, an extension, an authority change, a close) writes only the program data.
///
/// # Arguments
///
/// * `program_id` - The program's id: the address users call it by.
///
/// # Returns
///
/// `[program_id, program_data_address(program_id)]`.
///
/// # Panics
///
/// See [`program_data_address`]; never for a program id the loader can deploy.
pub fn program_addresses(program_id: &Key) -> [Key; 2] {
    [*program_id, program_data_address(program_id)]
}

/// Returns the address of a program's program data account: the address the upgradeable
/// BPF loader derives from the program id, as Solana's `find_program_address` with the
/// program id as the only seed.
///
/// The derivation tries bump seeds from 255 down, and keeps the first hash that isn't a
/// point on the ed25519 curve, so no private key can sign for it.
///
/// # Arguments
///
/// * `program_id` - The program's id.
///
/// # Returns
///
/// The program data account's address.
///
/// # Panics
///
/// Panics if every bump seed from 255 to 1 gives a curve point. The loader derives the
/// same address when it deploys a program, and fails the same way, so no deployed
/// program has such an id; for any other id the odds are about 2^-255.
pub fn program_data_address(program_id: &Key) -> Key {
    // Solana's `find_program_address` tries 255 down to 1, never 0.
    (1..=u8::MAX)
        .rev()
        .find_map(|bump| derived_address(program_id, bump))
        .expect("an off-curve bump exists for every program id the loader can deploy")
}

/// Hashes one candidate program data address, as Solana's `create_program_address` with
/// the seeds `[program_id, [bump]]` under the upgradeable BPF loader.
///
/// # Arguments
///
/// * `program_id` - The program's id, the first seed.
/// * `bump` - The bump seed, the second.
///
/// # Returns
///
/// [`Some`] with the address, or [`None`] if the hash is a point on the ed25519 curve,
/// which a derived address must not be.
fn derived_address(program_id: &Key, bump: u8) -> Option<Key> {
    let hash: Key = Sha256::new()
        .chain_update(program_id)
        .chain_update([bump])
        .chain_update(UPGRADEABLE_LOADER)
        .chain_update(DERIVED_ADDRESS_MARKER)
        .finalize()
        .into();
    // A hash that decompresses is a curve point: it could have a private key.
    CompressedEdwardsY(hash)
        .decompress()
        .is_none()
        .then_some(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Expected addresses from the Solana 4.4.0 CLI:
    // `solana find-program-derived-address BPFLoaderUpgradeab1e11111111111111111111111
    // pubkey:<program id>`.

    /// `DAFoiyM3N6kpfK7tMmqTBL2kX9d3i9MP8aQSjw7MDzxw`, deployed on a local validator.
    const DEPLOYED: Key = [
        180, 171, 54, 12, 1, 147, 93, 255, 219, 153, 60, 87, 159, 187, 142, 76, 166, 160, 53, 0,
        251, 41, 14, 22, 61, 224, 241, 229, 114, 60, 208, 16,
    ];
    /// `A9F1pCsYrsjH6XyMd4a5WDGi1hbYeCm5TBfCZnviWoz4`, the program data the validator
    /// wrote for it.
    const DEPLOYED_DATA: Key = [
        135, 213, 172, 173, 198, 198, 227, 186, 57, 54, 209, 20, 248, 68, 161, 146, 200, 137, 132,
        216, 240, 98, 95, 204, 139, 29, 128, 39, 70, 254, 25, 221,
    ];
    /// `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`.
    const TOKEN: Key = [
        6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133,
        237, 95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169,
    ];
    /// `3gvYRKWyXRR9xKWe1ZjPhLY5ZJRN7KDB4rFZFGoJfFk2`.
    const TOKEN_DATA: Key = [
        39, 241, 144, 177, 211, 175, 152, 184, 206, 113, 76, 68, 232, 202, 223, 249, 248, 252, 69,
        203, 142, 95, 172, 66, 2, 239, 248, 17, 13, 151, 221, 55,
    ];
    /// `JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4`.
    const JUPITER: Key = [
        4, 121, 213, 91, 242, 49, 192, 110, 238, 116, 197, 110, 206, 104, 21, 7, 253, 177, 178,
        222, 163, 244, 142, 81, 2, 177, 205, 162, 86, 188, 19, 143,
    ];
    /// `4Ec7ZxZS6Sbdg5UGSLHbAnM7GQHp2eFd4KYWRexAipQT`.
    const JUPITER_DATA: Key = [
        48, 15, 80, 96, 91, 190, 183, 48, 135, 137, 230, 192, 251, 227, 228, 163, 96, 32, 67, 111,
        110, 160, 202, 218, 128, 38, 13, 180, 111, 246, 96, 132,
    ];
    /// `5ReXsszTZPmCZuH7wHPoEkxqRq3Bb1xWWcim13zDH6LX`, for the all-zero id, at bump 253.
    const ZERO_DATA: Key = [
        65, 191, 32, 6, 220, 215, 252, 31, 175, 237, 61, 177, 201, 255, 146, 156, 49, 9, 114, 251,
        21, 206, 249, 134, 189, 72, 61, 169, 144, 234, 156, 128,
    ];

    /// Each program id derives the address Solana's CLI derives, and the program data the
    /// validator actually wrote.
    #[test]
    fn derives_what_solana_derives() {
        for (program_id, expected) in [
            (DEPLOYED, DEPLOYED_DATA),
            (TOKEN, TOKEN_DATA),
            (JUPITER, JUPITER_DATA),
            ([0; 32], ZERO_DATA),
        ] {
            assert_eq!(program_data_address(&program_id), expected);
        }
    }

    /// The first bump is 255 when its hash is off the curve; the all-zero id's hashes for
    /// 255 and 254 are on it, so the search goes down to 253.
    #[test]
    fn the_first_off_curve_bump_wins() {
        assert_eq!(derived_address(&TOKEN, 255), None);
        assert_eq!(derived_address(&TOKEN, 254), Some(TOKEN_DATA));
        assert_eq!(derived_address(&[0; 32], 255), None);
        assert_eq!(derived_address(&[0; 32], 254), None);
        assert_eq!(derived_address(&[0; 32], 253), Some(ZERO_DATA));
    }

    /// The pair is the program id, then its program data address.
    #[test]
    fn program_addresses_are_the_id_then_its_data() {
        assert_eq!(program_addresses(&DEPLOYED), [DEPLOYED, DEPLOYED_DATA]);
    }
}
