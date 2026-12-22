//! Generates the Rust types of the excelsior wire protocol from the `.proto` files of
//! `excelsior-protobuf-src`.
//!
//! The `.proto` files are compiled by `protox`, a protobuf compiler written in Rust, so the
//! build needs no `protoc`. `prost-build` then turns the compiled descriptors into Rust,
//! written to `OUT_DIR/excelsior.v1.rs`.

use std::{error::Error, path::Path};

use excelsior_protobuf_src::{FILES, INCLUDE_DIR};

/// Compiles the `.proto` files and generates their Rust types.
///
/// # Returns
///
/// `Ok(())` once the code is written.
///
/// # Errors
///
/// Returns the error if a `.proto` file doesn't compile, or the code can't be written.
fn main() -> Result<(), Box<dyn Error>> {
    let root = Path::new(INCLUDE_DIR);
    let files = FILES.map(|file| root.join(file));
    for file in &files {
        println!("cargo:rerun-if-changed={}", file.display());
    }
    let descriptors = protox::compile(&files, [root])?;
    prost_build::Config::new().compile_fds(descriptors)?;
    Ok(())
}
