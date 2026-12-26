//! Encryption, storage and application logic, independent of any interface.

#![forbid(unsafe_code)]

pub mod contacts;
pub mod display;
pub mod engine;
mod error;
pub mod group;
pub mod group_access;
pub mod group_chat;
pub mod group_deletion;
pub mod group_invites;
pub mod group_mailbox;
pub mod identity;
pub mod mailbox;
mod megolm;
pub mod passphrase;
pub mod privacy;
pub mod profile;
pub mod receiving;
pub mod reconnect;
pub mod seal;
mod session;
mod store;
mod vault;
pub mod verification;

pub use error::{Error, Result};
pub use vault::MIN_PASSWORD_CHARS;
