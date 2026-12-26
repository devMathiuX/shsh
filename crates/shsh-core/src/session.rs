//! Olm sessions.

use serde::{Deserialize, Serialize};
use shsh_proto::IdentityKeys;
use vodozemac::{
    Curve25519PublicKey,
    olm::{Account, OlmMessage, PreKeyMessage, Session, SessionConfig, SessionPickle},
};
use zeroize::Zeroizing;

use crate::{Error, Result, identity::VerifiedKey};

/// How many messages can be sent without receiving any.
///
/// `vodozemac` rejects gaps over 2000 messages, so a chain must never get that long.
#[derive(Clone, Copy)]
pub enum Window {
    /// What people write.
    Text = 1000,
    /// What the application needs to say even if no more texts fit.
    Control = 1900,
}

/// A session loaded from the database and what is needed to choose the one to send with.
///
/// It is a copy: nothing changes until it is stored again.
pub struct StoredSession {
    pub session: Session,
    created: u64,
    last_received: u64,
}

#[derive(Serialize, Deserialize)]
struct Record {
    pickle: SessionPickle,
    created: u64,
    last_received: u64,
}

impl StoredSession {
    /// `clock` is a counter per contact that only grows.
    pub fn new(session: Session, clock: u64) -> Self {
        Self {
            session,
            created: clock,
            last_received: 0,
        }
    }

    pub fn mark_received(&mut self, clock: u64) {
        self.last_received = clock;
    }

    /// The session with the highest value is the one to send with.
    pub fn priority(&self) -> (u64, u64) {
        (self.last_received, self.created)
    }

    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        // Olm states need a self-describing format, which `postcard` is not.
        serde_json::to_vec(self)
            .map(Zeroizing::new)
            .map_err(|_| Error::Encryption)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        serde_json::from_slice(bytes).map_err(|_| Error::CorruptDatabase)
    }

    fn record(&self) -> Record {
        Record {
            pickle: self.session.pickle(),
            created: self.created,
            last_received: self.last_received,
        }
    }
}

impl Serialize for StoredSession {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.record().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for StoredSession {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        Record::deserialize(deserializer).map(Self::from)
    }
}

impl From<Record> for StoredSession {
    fn from(record: Record) -> Self {
        Self {
            session: Session::from_pickle(record.pickle),
            created: record.created,
            last_received: record.last_received,
        }
    }
}

pub fn start(account: &Account, recipient: &VerifiedKey) -> Result<Session> {
    account
        .create_outbound_session(
            SessionConfig::version_1(),
            Curve25519PublicKey::from_bytes(recipient.owner.curve25519),
            recipient.key,
        )
        .map_err(|_| Error::InvalidKey)
}

/// Creates the receiving side of a session and decrypts its first message.
///
/// Returns `None` if the message was not written by `sender` for this account.
pub fn accept(
    account: &mut Account,
    sender: &IdentityKeys,
    message: &PreKeyMessage,
) -> Option<(Session, Zeroizing<Vec<u8>>)> {
    account
        .create_inbound_session(
            SessionConfig::version_1(),
            Curve25519PublicKey::from_bytes(sender.curve25519),
            message,
        )
        .ok()
        .map(|created| (created.session, Zeroizing::new(created.plaintext)))
}

pub fn encrypt(session: &mut Session, padded: &[u8], window: Window) -> Result<OlmMessage> {
    let message = session.encrypt(padded).map_err(|_| Error::Encryption)?;
    let chain_index = match &message {
        OlmMessage::Normal(message) => message.chain_index(),
        OlmMessage::PreKey(message) => message.message().chain_index(),
    };
    if chain_index >= window as u64 {
        return Err(Error::SendWindowFull);
    }
    Ok(message)
}
