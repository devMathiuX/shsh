//! A user's local profile: identity, contacts, sessions and messages.
//!
//! The database is the only source of truth. Every operation loads what it needs,
//! works on that copy and stores the result in one transaction.

use std::path::Path;

use secrecy::SecretString;
use shsh_proto::{
    IdentityKeys, KeyKind, Signature, SignedIdentity, SignedKey,
    content::{Body, Envelope, MAX_IDS, MAX_TEXT_LEN, MessageId, Text},
    names::{ServerName, Username},
};
use vodozemac::olm::Account;

use crate::{
    Error, Result,
    contacts::Status,
    identity::{self, Purpose, identity_keys},
    session::{self, StoredSession, Window},
    store::{
        AccountRecord, AccountStatus, ContactRecord, MessageRecord, OutboxRecord, Records, Store,
    },
    vault::random,
};

pub use crate::store::Delivery;

/// The server deletes what nobody collected after this time.
const EXPIRES_AFTER_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// How long a fallback key is handed out.
const FALLBACK_KEY_LIFE_MS: u64 = 7 * 24 * 60 * 60 * 1000;
const MAX_SESSIONS: usize = 4;

/// An open profile. Dropping it wipes the master key and closes the database.
pub struct Profile {
    pub(crate) store: Store,
    server: ServerName,
    pub(crate) username: Username,
    pub(crate) keys: IdentityKeys,
}

/// An encrypted message, ready to be handed to the server as it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outgoing {
    pub delivery_id: [u8; 16],
    pub recipient: Username,
    pub olm_type: u8,
    pub ciphertext: Vec<u8>,
}

/// An encrypted message as the server delivered it.
#[derive(Clone, Debug)]
pub struct Incoming {
    pub delivery_id: [u8; 16],
    pub sender: Username,
    pub olm_type: u8,
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub id: MessageId,
    /// How far it went. `None` if the contact wrote it.
    pub delivery: Option<Delivery>,
    pub seq: u64,
    pub sent_at_ms: u64,
    pub text: Text,
}

impl Delivery {
    /// Whether the message may have expired in the server before anyone collected it.
    pub fn is_overdue(self, now_ms: u64) -> bool {
        matches!(self, Self::Sent { at_ms } if now_ms.saturating_sub(at_ms) >= EXPIRES_AFTER_MS)
    }
}

impl Profile {
    /// Creates the identity keys and a new database. It fails if `path` exists.
    pub fn create(
        path: &Path,
        password: &SecretString,
        server: ServerName,
        username: Username,
    ) -> Result<Self> {
        let account = AccountRecord {
            server,
            username,
            account: Account::new(),
            unconfirmed_fallback: None,
            status: AccountStatus::default(),
        };
        let store = Store::create(path, password, &account)?;
        Ok(Self::new(store, account))
    }

    pub fn open(path: &Path, password: &SecretString) -> Result<Self> {
        let mut store = Store::open(path, password)?;
        let account = store.transaction(|records| records.account())?;
        Ok(Self::new(store, account))
    }

    fn new(store: Store, account: AccountRecord) -> Self {
        Self {
            store,
            keys: identity_keys(&account.account),
            server: account.server,
            username: account.username,
        }
    }

    pub fn server(&self) -> &ServerName {
        &self.server
    }

    pub fn username(&self) -> &Username {
        &self.username
    }

    /// Whether the server confirmed the registration.
    pub fn is_registered(&mut self) -> Result<bool> {
        Ok(self.status()?.registered)
    }

    pub fn mark_registered(&mut self) -> Result<()> {
        self.store.transaction(|records| {
            let mut record = records.account()?;
            record.status.registered = true;
            records.save_account(&record)
        })
    }

    /// Whether there is a fallback key that the server did not confirm, or none at all.
    pub fn needs_fallback_key(&mut self) -> Result<bool> {
        let account = self.store.transaction(|records| records.account())?;
        let never = account.status.fallback_confirmed_at_ms.is_none();
        Ok(never || account.unconfirmed_fallback.is_some())
    }

    /// Whether it is time to replace the fallback key that the server has.
    pub fn is_fallback_key_old(&mut self, now_ms: u64) -> Result<bool> {
        let confirmed = self.status()?.fallback_confirmed_at_ms;
        Ok(confirmed.is_some_and(|at| now_ms.saturating_sub(at) >= FALLBACK_KEY_LIFE_MS))
    }

    fn status(&mut self) -> Result<AccountStatus> {
        Ok(self.store.transaction(|records| records.account())?.status)
    }

    pub fn signed_identity(&mut self) -> Result<SignedIdentity> {
        let account = self.store.transaction(|records| records.account())?;
        identity::sign_identity(&account.account, &account.server, &account.username)
    }

    /// Signs a challenge from the server this profile belongs to.
    pub fn sign_challenge(&mut self, purpose: Purpose, challenge: &[u8; 32]) -> Result<Signature> {
        let account = self.store.transaction(|records| records.account())?;
        identity::sign_challenge(
            &account.account,
            &account.server,
            &account.username,
            purpose,
            challenge,
        )
    }

    /// Creates one-time keys to publish. Each one is returned only once.
    ///
    /// If the server's answer is lost, create new ones. Publishing a key again could
    /// give it to two people, because the server forgets the keys it hands out.
    pub fn generate_one_time_keys(&mut self, count: usize) -> Result<Vec<SignedKey>> {
        self.store.transaction(|records| {
            let mut record = records.account()?;
            record.account.generate_one_time_keys(count);
            let keys = record
                .account
                .one_time_keys()
                .into_values()
                .map(|key| sign_key(&record, KeyKind::OneTime, key))
                .collect();
            record.account.mark_keys_as_published();
            records.save_account(&record)?;
            keys
        })
    }

    /// Replaces the fallback key and returns the new one to publish.
    ///
    /// It returns the same key until [`Self::confirm_fallback_key`]. Otherwise, failed
    /// attempts could discard the private key of the one the server still hands out.
    /// Only the previous key keeps working, so process every pending message first.
    pub fn rotate_fallback_key(&mut self) -> Result<SignedKey> {
        self.store.transaction(|records| {
            let mut record = records.account()?;
            if let Some(key) = record.unconfirmed_fallback {
                return Ok(key);
            }
            record.account.generate_fallback_key();
            let key = record
                .account
                .fallback_key()
                .into_values()
                .next()
                .ok_or(Error::Encryption)?;
            let key = sign_key(&record, KeyKind::Fallback, key)?;
            record.account.mark_keys_as_published();
            record.unconfirmed_fallback = Some(key.clone());
            records.save_account(&record)?;
            Ok(key)
        })
    }

    /// Call it when the server confirms that it stored the fallback key.
    pub fn confirm_fallback_key(&mut self, now_ms: u64) -> Result<()> {
        self.store.transaction(|records| {
            let mut record = records.account()?;
            record.unconfirmed_fallback = None;
            record.status.fallback_confirmed_at_ms = Some(now_ms);
            records.save_account(&record)
        })
    }

    /// Encrypts a message and stores it with the new session state before returning it.
    pub fn send_text(&mut self, contact: &Username, text: Text, now_ms: u64) -> Result<Outgoing> {
        if text.as_str().len() > MAX_TEXT_LEN {
            return Err(Error::MessageTooLarge);
        }
        let me = (&self.username, &self.keys);
        self.store.transaction(|records| {
            let (contact_id, mut contact) = records.contact(contact)?;
            contact.check_can_write()?;
            let body = Body::Text {
                text,
                expires_after_secs: None,
                temporary: false,
            };
            send(records, me, (contact_id, &mut contact), body, now_ms)
        })
    }

    /// Messages the server has not accepted yet, oldest first and with their exact bytes.
    pub fn pending(&mut self) -> Result<Vec<Outgoing>> {
        self.store.transaction(|records| {
            let outbox = records.outbox()?;
            Ok(outbox
                .into_iter()
                .map(|(delivery_id, record)| Outgoing {
                    delivery_id,
                    recipient: record.recipient,
                    olm_type: record.olm_type,
                    ciphertext: record.ciphertext,
                })
                .collect())
        })
    }

    /// Call it when the server confirms that it has a message.
    pub fn mark_accepted(&mut self, delivery_id: &[u8; 16], now_ms: u64) -> Result<()> {
        self.finish_pending(delivery_id, Delivery::Sent { at_ms: now_ms })
    }

    /// Call it when the server says that the recipient does not exist.
    pub fn mark_failed(&mut self, delivery_id: &[u8; 16]) -> Result<()> {
        self.finish_pending(delivery_id, Delivery::Failed)
    }

    fn finish_pending(&mut self, delivery_id: &[u8; 16], delivery: Delivery) -> Result<()> {
        self.store.transaction(|records| {
            let sent = records.take_outbox(delivery_id)?;
            let Some((contact_id, message_id)) = sent.and_then(|sent| sent.message) else {
                return Ok(());
            };
            match records.message(contact_id, &message_id)? {
                // The receipt can arrive before the answer of the server.
                Some(mut message) if message.delivery == Some(Delivery::Pending) => {
                    message.delivery = Some(delivery);
                    records.save_message(contact_id, &message_id, &message)
                }
                _ => Ok(()),
            }
        })
    }

    /// Writes the receipts that are due, one message for each contact.
    pub fn write_receipts(&mut self, now_ms: u64) -> Result<()> {
        let me = (&self.username, &self.keys);
        self.store.transaction(|records| {
            for (id, mut contact) in records.contacts()? {
                if contact.receipts_due.is_empty() || contact.status() != Status::Accepted {
                    continue;
                }
                let count = contact.receipts_due.len().min(MAX_IDS);
                let message_ids = contact.receipts_due.drain(..count).collect();
                let body = Body::Receipt { message_ids };
                match send(records, me, (id, &mut contact), body, now_ms) {
                    // They stay due, because the change to the contact was not stored.
                    Ok(_) | Err(Error::SendWindowFull | Error::NoSession) => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(())
        })
    }

    pub fn messages(&mut self, contact: &Username) -> Result<Vec<Message>> {
        self.store.transaction(|records| {
            let (contact_id, _) = records.contact(contact)?;
            let messages = records.messages(contact_id)?;
            Ok(messages
                .into_iter()
                .map(|(id, record)| Message {
                    id,
                    delivery: record.delivery,
                    seq: record.seq,
                    sent_at_ms: record.sent_at_ms,
                    text: record.text,
                })
                .collect())
        })
    }
}

/// Encrypts `body` and stores it with the new session state, ready to be delivered.
pub(crate) fn send(
    records: &Records<'_>,
    me: (&Username, &IdentityKeys),
    (contact_id, contact): (i64, &mut ContactRecord),
    body: Body,
    now_ms: u64,
) -> Result<Outgoing> {
    let (session_id, mut stored) = records
        .sessions(contact_id)?
        .into_iter()
        .max_by_key(|(_, stored)| stored.priority())
        .ok_or(Error::NoSession)?;

    contact.last_sent_seq += 1;
    let envelope = Envelope {
        sender: me.0.clone(),
        recipient: contact.username.clone(),
        sender_ed25519: me.1.ed25519,
        recipient_ed25519: contact.keys.ed25519,
        message_id: random()?,
        seq: contact.last_sent_seq,
        sent_at_ms: now_ms,
        body,
    };
    let padded = envelope.encode().map_err(|_| Error::MessageTooLarge)?;
    let is_text = matches!(envelope.body, Body::Text { .. });
    let window = if is_text {
        Window::Text
    } else {
        Window::Control
    };
    let message = session::encrypt(&mut stored.session, &padded, window)?;
    let (olm_type, ciphertext) = message.to_parts();
    let outgoing = Outgoing {
        delivery_id: random()?,
        recipient: contact.username.clone(),
        olm_type: u8::try_from(olm_type).map_err(|_| Error::Encryption)?,
        ciphertext,
    };

    records.save_session(contact_id, session_id, &stored)?;
    records.save_contact(contact_id, contact)?;
    if let Body::Text { text, .. } = &envelope.body {
        records.insert_message(
            contact_id,
            &envelope.message_id,
            &MessageRecord {
                delivery: Some(Delivery::Pending),
                seq: envelope.seq,
                sent_at_ms: now_ms,
                text: text.clone(),
            },
        )?;
    }
    records.insert_outbox(
        &outgoing.delivery_id,
        &OutboxRecord {
            recipient: outgoing.recipient.clone(),
            olm_type: outgoing.olm_type,
            ciphertext: outgoing.ciphertext.clone(),
            message: is_text.then_some((contact_id, envelope.message_id)),
        },
    )?;
    Ok(outgoing)
}

/// Stores a new session and drops the least recently used one if there are too many.
pub(crate) fn add_session(
    records: &Records<'_>,
    contact_id: i64,
    session: &StoredSession,
) -> Result<()> {
    let existing = records.sessions(contact_id)?;
    if existing.len() >= MAX_SESSIONS
        && let Some((oldest, _)) = existing.iter().min_by_key(|(_, stored)| stored.priority())
    {
        records.delete_session(*oldest)?;
    }
    records.insert_session(contact_id, session)
}

fn sign_key(
    record: &AccountRecord,
    kind: KeyKind,
    key: vodozemac::Curve25519PublicKey,
) -> Result<SignedKey> {
    identity::sign_key(&record.account, &record.server, &record.username, kind, key)
}
