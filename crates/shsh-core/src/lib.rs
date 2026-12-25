//! Encryption, storage and application logic, independent of any interface.

#![forbid(unsafe_code)]

mod error;
pub mod identity;
pub mod profile;
mod session;
mod store;
mod vault;
pub mod verification;

pub use error::{Error, Result};
pub use vault::MIN_PASSWORD_CHARS;
