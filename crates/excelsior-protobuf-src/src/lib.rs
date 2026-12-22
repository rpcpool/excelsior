//! The excelsior protocol's schema, package `excelsior.v1`: the `.proto` files below
//! [`INCLUDE_DIR`], beside `PROTOCOL.md`, the specification for client authors.
//!
//! For a build script that generates code from the schema, with this crate as a build
//! dependency. It depends on no protobuf library: the build script picks its own.
//!
//! ```
//! use std::path::Path;
//!
//! let root = Path::new(excelsior_protobuf_src::INCLUDE_DIR);
//! let files = excelsior_protobuf_src::FILES.map(|file| root.join(file));
//! for file in &files {
//!     // Regenerates the code when a `.proto` file changes.
//!     println!("cargo:rerun-if-changed={}", file.display());
//! }
//! // Then compile `files` with `root` as the include root, e.g. `protox::compile(&files, [root])`.
//! ```

/// The include root of the `.proto` files: each of [`FILES`] is below it.
pub const INCLUDE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/proto");

/// Every `.proto` file of the schema, relative to [`INCLUDE_DIR`].
pub const FILES: [&str; 2] = ["excelsior/v1/session.proto", "excelsior/v1/events.proto"];

#[cfg(test)]
mod tests;
