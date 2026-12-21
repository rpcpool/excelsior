//! How the client encodes what it sends. The default, [`ProstEncoder`], suits almost every
//! client; implement [`ClientMessageEncoder`] and pass it to
//! [`ClientBuilder::encoder`](crate::ClientBuilder::encoder) to use another.

pub use excelsior_proto::{ClientMessage, ClientMessageEncoder, ProstEncoder};
