//! Generates the read views of `proto/excelsior/v1` with `protoview-build`, one file per
//! package: `OUT_DIR/excelsior.v1.rs`, included at the crate's root.
//!
//! `protoview-build` compiles the `.proto` files with `protox`, so the build needs no
//! `protoc`.

use std::{error::Error, path::PathBuf};

/// The protocol's files, relative to the include root.
const FILES: [&str; 2] = ["excelsior/v1/session.proto", "excelsior/v1/events.proto"];

/// Compiles the `.proto` files and generates their views.
///
/// # Returns
///
/// `Ok(())` once the code is written.
///
/// # Errors
///
/// Returns the error if a `.proto` file doesn't compile, uses something `protoview-build`
/// doesn't support, or the code can't be written.
fn main() -> Result<(), Box<dyn Error>> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto");
    let files = FILES.map(|file| root.join(file));
    // The schema lives outside this crate, where Cargo doesn't look on its own: without
    // these, a changed `.proto` file would leave the views stale.
    println!("cargo:rerun-if-changed=build.rs");
    for file in &files {
        println!("cargo:rerun-if-changed={}", file.display());
    }
    protoview_build::Config::new()
        .include(&root)
        // A UUID: parsing refuses any other length, an absent id included.
        .fixed_bytes(".excelsior.v1.Joined.session_id", 16)
        .fixed_bytes(".excelsior.v1.Account.pubkey", 32)
        .fixed_bytes(".excelsior.v1.Account.owner", 32)
        .fixed_bytes(".excelsior.v1.ProgramBuffer.pubkey", 32)
        .fixed_bytes(".excelsior.v1.ProgramBuffer.owner", 32)
        .fixed_bytes(".excelsior.v1.ProgramBuffer.authority", 32)
        .fixed_bytes(".excelsior.v1.Transaction.message_hash", 32)
        .fixed_bytes(".excelsior.v1.Message.recent_blockhash", 32)
        .fixed_bytes(".excelsior.v1.AddressTableLookup.account_key", 32)
        .fixed_bytes(".excelsior.v1.TokenBalance.mint", 32)
        .fixed_bytes(".excelsior.v1.TokenBalance.owner", 32)
        .fixed_bytes(".excelsior.v1.TokenBalance.program_id", 32)
        .fixed_bytes(".excelsior.v1.BlockMeta.parent_blockhash", 32)
        .fixed_bytes(".excelsior.v1.BlockMeta.blockhash", 32)
        .fixed_bytes(".excelsior.v1.BlockFooter.bank_hash", 32)
        .fixed_bytes(".excelsior.v1.Reward.pubkey", 32)
        .fixed_bytes(".excelsior.v1.Entry.hash", 32)
        .compile(&files)?;
    Ok(())
}
