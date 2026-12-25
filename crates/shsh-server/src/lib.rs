//! Relay server for Shsh. It stores public keys and encrypted messages in transit.

#![forbid(unsafe_code)]

mod address;
pub mod clock;
pub mod config;
mod connection;
mod database;
mod hub;
mod limits;
mod server;

pub use server::{Server, StartError};
