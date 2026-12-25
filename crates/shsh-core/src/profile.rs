//! A user's local profile: identity, contacts, sessions and messages.
//!
//! The database is the only source of truth. Every operation loads what it needs,
//! works on that copy and stores the result in one transaction.

use std::path::Path;

use secrecy::SecretString;
use shsh_proto::{
    IdentityKeys, KeyKind, Signature, SignedIdentity, SignedKey,
    content::{Body, ContentError, Envelope, MAX_TEXT_LEN, MessageId, Text},
    names::{ServerName, Username},
};
use vodozemac::olm::{Account, OlmMessage};

use crate::{
    Error, Result,
    identity::{self, Purpose, VerifiedIdentity, VerifiedKey, identity_keys},
    session::{self, StoredSession},
    store::{AccountRecord, ContactRecord, MessageRecord, OutboxRecord, Records, Store},
    vault::random,
    verification::VerificationCode,
};

const MAX_SESSIONS: usize = 4;

/// An open profile. Dropping it wipes the master key and closes the database.
pub struct Profile {
    store: Store,
    server: ServerName,
    username: Username,
    keys: IdentityKeys,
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

/// The result of a delivery. In every case it can be acknowledged to the server.
#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    New(Envelope),
    Duplicate,
    /// It was not possible to decrypt it, or it did not come from who it claims.
    Unreadable,
    /// The contact sent something that this version does not understand.
    Unsupported,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub id: MessageId,
    pub from_me: bool,
    pub seq: u64,
    pub sent_at_ms: u64,
    pub text: Text,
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
    pub fn confirm_fallback_key(&mut self) -> Result<()> {
        self.store.transaction(|records| {
            let mut record = records.account()?;
            record.unconfirmed_fallback = None;
            records.save_account(&record)
        })
    }

    /// Pins the first identity seen for a contact.
    ///
    /// Pinning the same one again does nothing. A different one is an error and leaves
    /// the pinned identity as it was.
    pub fn pin_contact(&mut self, identity: &VerifiedIdentity) -> Result<()> {
        self.store
            .transaction(|records| match records.contact(identity.username()) {
                Ok((_, contact)) if contact.keys == *identity.keys() => Ok(()),
                Ok(_) => Err(Error::IdentityChanged),
                Err(Error::UnknownContact) => records.insert_contact(&ContactRecord {
                    username: identity.username().clone(),
                    keys: *identity.keys(),
                    last_sent_seq: 0,
                    session_clock: 0,
                }),
                Err(error) => Err(error),
            })
    }

    pub fn contacts(&mut self) -> Result<Vec<Username>> {
        self.store.transaction(|records| {
            let contacts = records.contacts()?;
            Ok(contacts.into_iter().map(|(_, c)| c.username).collect())
        })
    }

    pub fn verification_code(&mut self, contact: &Username) -> Result<VerificationCode> {
        let (_, contact) = self.store.transaction(|records| records.contact(contact))?;
        VerificationCode::new(
            (&self.username, &self.keys),
            (&contact.username, &contact.keys),
        )
    }

    /// Starts a session with a key that the contact published.
    pub fn start_session(&mut self, contact: &Username, key: &VerifiedKey) -> Result<()> {
        self.store.transaction(|records| {
            let (id, mut contact) = records.contact(contact)?;
            if contact.keys != key.owner {
                return Err(Error::IdentityChanged);
            }
            let session = session::start(&records.account()?.account, key)?;
            contact.session_clock += 1;
            let stored = StoredSession::new(session, contact.session_clock);
            add_session(records, id, &stored)?;
            records.save_contact(id, &contact)
        })
    }

    /// Encrypts a message and stores it with the new session state before returning it.
    pub fn send_text(&mut self, contact: &Username, text: Text, now_ms: u64) -> Result<Outgoing> {
        if text.as_str().len() > MAX_TEXT_LEN {
            return Err(Error::MessageTooLarge);
        }
        let (username, keys) = (&self.username, &self.keys);

        self.store.transaction(|records| {
            let (contact_id, mut contact) = records.contact(contact)?;
            let (session_id, mut stored) = records
                .sessions(contact_id)?
                .into_iter()
                .max_by_key(|(_, stored)| stored.priority())
                .ok_or(Error::NoSession)?;

            contact.last_sent_seq += 1;
            let envelope = Envelope {
                sender: username.clone(),
                recipient: contact.username.clone(),
                sender_ed25519: keys.ed25519,
                recipient_ed25519: contact.keys.ed25519,
                message_id: random()?,
                seq: contact.last_sent_seq,
                sent_at_ms: now_ms,
                body: Body::Text {
                    text: text.clone(),
                    expires_after_secs: None,
                    temporary: false,
                },
            };
            let padded = envelope.encode().map_err(|_| Error::MessageTooLarge)?;
            let (olm_type, ciphertext) = session::encrypt(&mut stored.session, &padded)?.to_parts();
            let outgoing = Outgoing {
                delivery_id: random()?,
                recipient: contact.username.clone(),
                olm_type: u8::try_from(olm_type).map_err(|_| Error::Encryption)?,
                ciphertext,
            };

            records.save_session(contact_id, session_id, &stored)?;
            records.save_contact(contact_id, &contact)?;
            records.insert_message(
                contact_id,
                &envelope.message_id,
                &MessageRecord {
                    from_me: true,
                    seq: envelope.seq,
                    sent_at_ms: now_ms,
                    text,
                },
            )?;
            records.insert_outbox(
                &outgoing.delivery_id,
                &OutboxRecord {
                    recipient: outgoing.recipient.clone(),
                    olm_type: outgoing.olm_type,
                    ciphertext: outgoing.ciphertext.clone(),
                },
            )?;
            Ok(outgoing)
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

    pub fn mark_accepted(&mut self, delivery_id: &[u8; 16]) -> Result<()> {
        self.store
            .transaction(|records| records.delete_outbox(delivery_id))
    }

    /// Decrypts a delivery and stores its result with the new session state.
    ///
    /// An error means a local problem: the delivery must not be acknowledged.
    pub fn receive(&mut self, incoming: &Incoming) -> Result<Received> {
        let me = (&self.username, &self.keys);
        self.store
            .transaction(|records| receive(records, me, incoming))
    }

    pub fn messages(&mut self, contact: &Username) -> Result<Vec<Message>> {
        self.store.transaction(|records| {
            let (contact_id, _) = records.contact(contact)?;
            let messages = records.messages(contact_id)?;
            Ok(messages
                .into_iter()
                .map(|(id, record)| Message {
                    id,
                    from_me: record.from_me,
                    seq: record.seq,
                    sent_at_ms: record.sent_at_ms,
                    text: record.text,
                })
                .collect())
        })
    }
}

fn receive(
    records: &Records<'_>,
    me: (&Username, &IdentityKeys),
    incoming: &Incoming,
) -> Result<Received> {
    let (contact_id, mut contact) = records.contact(&incoming.sender)?;
    if records.is_delivery_seen(contact_id, &incoming.delivery_id)? {
        return Ok(Received::Duplicate);
    }
    let Ok(message) = OlmMessage::from_parts(incoming.olm_type.into(), &incoming.ciphertext) else {
        return Ok(Received::Unreadable);
    };

    contact.session_clock += 1;
    let clock = contact.session_clock;
    let decode = |plaintext: &[u8]| -> std::result::Result<Envelope, ContentError> {
        let envelope = Envelope::decode(plaintext)?;
        if envelope.is_between((&contact.username, &contact.keys), me) {
            Ok(envelope)
        } else {
            Err(ContentError::Unsupported)
        }
    };

    let known = decrypt_with_known(records.sessions(contact_id)?, &message);
    let result = match known {
        Decrypted::Yes(session_id, mut stored, plaintext) => {
            stored.mark_received(clock);
            records.save_session(contact_id, session_id, &stored)?;
            match decode(&plaintext) {
                Ok(envelope) if records.mark_message_seen(contact_id, &envelope.message_id)? => {
                    Received::New(envelope)
                }
                Ok(_) => Received::Duplicate,
                Err(_) => Received::Unsupported,
            }
        }
        Decrypted::No => return Ok(Received::Unreadable),
        Decrypted::NewSession => {
            let OlmMessage::PreKey(first) = &message else {
                return Ok(Received::Unreadable);
            };
            let mut account = records.account()?;
            let Some((session, plaintext)) =
                session::accept(&mut account.account, &contact.keys, first)
            else {
                return Ok(Received::Unreadable);
            };
            // A replayed first message must not leave a session behind, so nothing is
            // stored until its content proves to be valid and new.
            let Ok(envelope) = decode(&plaintext) else {
                return Ok(Received::Unreadable);
            };
            if !records.mark_message_seen(contact_id, &envelope.message_id)? {
                return Ok(Received::Duplicate);
            }
            let mut stored = StoredSession::new(session, clock);
            stored.mark_received(clock);
            add_session(records, contact_id, &stored)?;
            records.save_account(&account)?;
            Received::New(envelope)
        }
    };

    if let Received::New(envelope) = &result
        && let Body::Text {
            text,
            temporary: false,
            ..
        } = &envelope.body
    {
        records.insert_message(
            contact_id,
            &envelope.message_id,
            &MessageRecord {
                from_me: false,
                seq: envelope.seq,
                sent_at_ms: envelope.sent_at_ms,
                text: text.clone(),
            },
        )?;
    }
    records.mark_delivery_seen(contact_id, &incoming.delivery_id)?;
    records.save_contact(contact_id, &contact)?;
    Ok(result)
}

enum Decrypted {
    Yes(i64, Box<StoredSession>, zeroize::Zeroizing<Vec<u8>>),
    No,
    /// It is the first message of a session that does not exist yet.
    NewSession,
}

fn decrypt_with_known(sessions: Vec<(i64, StoredSession)>, message: &OlmMessage) -> Decrypted {
    let first_message_of = match message {
        OlmMessage::PreKey(message) => Some(message.session_id()),
        OlmMessage::Normal(_) => None,
    };
    for (id, mut stored) in sessions {
        if let Some(session_id) = &first_message_of
            && stored.session.session_id() != *session_id
        {
            continue;
        }
        match stored.session.decrypt(message) {
            Ok(plaintext) => return Decrypted::Yes(id, Box::new(stored), plaintext.into()),
            Err(_) if first_message_of.is_some() => return Decrypted::No,
            Err(_) => {}
        }
    }
    if first_message_of.is_some() {
        Decrypted::NewSession
    } else {
        Decrypted::No
    }
}

/// Stores a new session and drops the least recently used one if there are too many.
fn add_session(records: &Records<'_>, contact_id: i64, session: &StoredSession) -> Result<()> {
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
