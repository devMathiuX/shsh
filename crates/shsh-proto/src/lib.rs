//! Wire protocol types and serialization shared by the client and the server.
//!
//! The formats are specified in `docs/PROTOCOL.md`.

#![forbid(unsafe_code)]

pub mod content;
pub mod names;
pub mod signing;

/// Raw public identity keys of an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IdentityKeys {
    pub ed25519: [u8; 32],
    pub curve25519: [u8; 32],
}
