//! Wire protocol types and serialization shared by the client and the server.
//!
//! The formats are specified in `docs/PROTOCOL.md`.

#![forbid(unsafe_code)]

pub mod content;
pub mod group;
pub mod group_content;
pub mod mailbox;
pub mod names;
mod padding;
pub mod signing;
pub mod transport;

use names::Username;
use serde::{Deserialize, Serialize};

/// Raw public identity keys of an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityKeys {
    pub ed25519: [u8; 32],
    pub curve25519: [u8; 32],
}

/// An Ed25519 signature that nobody has checked yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "[[u8; 32]; 2]", into = "[[u8; 32]; 2]")]
pub struct Signature(pub [u8; 64]);

impl From<[[u8; 32]; 2]> for Signature {
    fn from(halves: [[u8; 32]; 2]) -> Self {
        let mut bytes = [0; 64];
        bytes.copy_from_slice(halves.as_flattened());
        Self(bytes)
    }
}

impl From<Signature> for [[u8; 32]; 2] {
    fn from(signature: Signature) -> Self {
        let mut halves = [[0; 32]; 2];
        halves
            .as_flattened_mut()
            .copy_from_slice(signature.0.as_slice());
        halves
    }
}

/// An account's public identity as published on a server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedIdentity {
    pub username: Username,
    pub keys: IdentityKeys,
    pub signature: Signature,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyKind {
    OneTime,
    Fallback,
}

/// A one-time or fallback key as published on a server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedKey {
    pub kind: KeyKind,
    pub key: [u8; 32],
    pub signature: Signature,
}

/// The key that contact requests for an account are sealed with, as published.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSealingKey {
    pub key: [u8; 32],
    pub signature: Signature,
}
