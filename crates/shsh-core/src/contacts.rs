//! Who can write to this account, and with which identity.

use shsh_proto::{content::Body, names::Username};

use crate::{
    Error, Result,
    identity::{VerifiedIdentity, VerifiedKey},
    privacy::Shared,
    profile::{Incoming, Outgoing, Profile, add_session, send},
    session::{self, StoredSession},
    store::{ContactRecord, Delivery, Records},
    verification::VerificationCode,
};

pub use crate::store::Introduction;

/// Requests that can wait for an answer. The ones that come after are discarded.
pub const MAX_REQUESTS: usize = 100;

/// A contact that keeps sending garbage cannot use up keys any faster than this.
const RESET_INTERVAL_MS: u64 = 60 * 60 * 1000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    pub username: Username,
    pub status: Status,
    pub verified: bool,
    pub unread: u32,
    /// Messages discarded because they came with a different identity.
    pub discarded: u32,
    /// Deletions that the contact did not confirm.
    pub unconfirmed_deletions: usize,
    /// After how many seconds new messages expire.
    pub expires_after_secs: Option<u32>,
    /// Whether new messages stay only in memory.
    pub temporary: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    RequestSent,
    RequestReceived,
    Accepted,
    Rejected,
    Blocked,
    /// The server gave another identity. Nothing is sent until the code is compared.
    KeyChanged,
    /// They deleted their account.
    Gone,
}

impl ContactRecord {
    pub(crate) fn status(&self) -> Status {
        if self.gone {
            return Status::Gone;
        }
        if self.blocked {
            return Status::Blocked;
        }
        match self.introduction {
            Introduction::Rejected => Status::Rejected,
            _ if self.changed_keys.is_some() => Status::KeyChanged,
            Introduction::RequestSent => Status::RequestSent,
            Introduction::RequestReceived => Status::RequestReceived,
            Introduction::Accepted => Status::Accepted,
        }
    }

    pub(crate) fn check_can_write(&self) -> Result<()> {
        match self.status() {
            Status::Accepted => Ok(()),
            Status::KeyChanged => Err(Error::IdentityChanged),
            _ => Err(Error::NotAllowed),
        }
    }

    pub(crate) fn new(identity: &VerifiedIdentity, introduction: Introduction) -> Self {
        Self {
            username: identity.username().clone(),
            keys: *identity.keys(),
            introduction,
            blocked: false,
            verified: false,
            changed_keys: None,
            discarded: 0,
            unread: 0,
            last_sent_seq: 0,
            session_clock: 0,
            receipts_due: Vec::new(),
            needs_reset: false,
            last_reset_ms: None,
            gone: false,
            last_received_seq: 0,
            cleared_up_to: 0,
            last_number: 0,
            orders: Vec::new(),
            confirmations_due: Vec::new(),
            expiry: Shared::default(),
            temporary: Shared::default(),
            mailboxes: Vec::new(),
            address: None,
        }
    }
}

impl From<ContactRecord> for Contact {
    fn from(record: ContactRecord) -> Self {
        Self {
            status: record.status(),
            username: record.username,
            verified: record.verified,
            unread: record.unread,
            discarded: record.discarded,
            unconfirmed_deletions: record.orders.len(),
            expires_after_secs: record.expiry.value,
            temporary: record.temporary.value,
        }
    }
}

impl Profile {
    pub fn contacts(&mut self) -> Result<Vec<Contact>> {
        let contacts = self.store.transaction(|records| records.contacts())?;
        Ok(contacts
            .into_iter()
            .map(|(_, record)| self.describe(record))
            .collect())
    }

    pub fn contact(&mut self, username: &Username) -> Result<Contact> {
        let (_, record) = self
            .store
            .transaction(|records| records.contact(username))?;
        Ok(self.describe(record))
    }

    fn describe(&self, record: ContactRecord) -> Contact {
        let mut contact = Contact::from(record);
        if let Some(temporary) = self.temporary.get(&contact.username) {
            contact.unread = contact.unread.saturating_add(temporary.unread);
        }
        contact
    }

    /// Pins the first identity seen for a contact.
    ///
    /// Pinning the same one again does nothing. A different one is an error and leaves
    /// the pinned identity as it was.
    pub fn pin_contact(
        &mut self,
        identity: &VerifiedIdentity,
        introduction: Introduction,
    ) -> Result<()> {
        self.store
            .transaction(|records| match records.contact(identity.username()) {
                Ok((_, contact)) if contact.keys == *identity.keys() => Ok(()),
                Ok(_) => Err(Error::IdentityChanged),
                Err(Error::UnknownContact) => {
                    records.insert_contact(&ContactRecord::new(identity, introduction))
                }
                Err(error) => Err(error),
            })
    }

    /// Notes the identity that the server gives for a contact now.
    ///
    /// Returns whether it differs from the pinned one. If so, sending is blocked until
    /// someone compares the new code. Nothing here ever accepts the change.
    pub fn observe_identity(&mut self, identity: &VerifiedIdentity) -> Result<bool> {
        self.store.transaction(|records| {
            let (id, mut contact) = records.contact(identity.username())?;
            let differs = contact.keys != *identity.keys();
            if !differs && contact.changed_keys.is_none() {
                return Ok(false);
            }
            contact.changed_keys = Some(*identity.keys());
            contact.verified = false;
            records.save_contact(id, &contact)?;
            Ok(differs)
        })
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

    /// Notes that a delivery of this contact could not be read, so it is not tried again.
    pub fn note_unreadable(&mut self, incoming: &Incoming) -> Result<()> {
        self.store.transaction(|records| {
            let (id, mut contact) = records.contact(&incoming.sender)?;
            records.mark_delivery_seen(id, &incoming.delivery_id)?;
            contact.needs_reset = true;
            records.save_contact(id, &contact)
        })
    }

    /// Whether to replace the session with a contact, because something was unreadable.
    pub fn should_reset_session(&mut self, contact: &Username, now_ms: u64) -> Result<bool> {
        self.store.transaction(|records| {
            let (_, contact) = records.contact(contact)?;
            let recent = contact
                .last_reset_ms
                .is_some_and(|last| now_ms.saturating_sub(last) < RESET_INTERVAL_MS);
            Ok(contact.needs_reset && !recent && contact.status() == Status::Accepted)
        })
    }

    /// Starts a new session, tells the contact and uses it from now on.
    ///
    /// The old ones stay, because messages written with them may still arrive.
    pub fn reset_session(
        &mut self,
        contact: &Username,
        key: &VerifiedKey,
        now_ms: u64,
    ) -> Result<Outgoing> {
        let me = (&self.username, &self.keys);
        self.store.transaction(|records| {
            let (id, mut contact) = records.contact(contact)?;
            contact.check_can_write()?;
            if contact.keys != key.owner {
                return Err(Error::IdentityChanged);
            }
            contact.session_clock += 1;
            contact.needs_reset = false;
            contact.last_reset_ms = Some(now_ms);
            let session = session::start(&records.account()?.account, key)?;
            let mut stored = StoredSession::new(session, contact.session_clock);
            // Otherwise the session that failed would still be the one to send with.
            stored.mark_received(contact.session_clock);
            add_session(records, id, &stored)?;
            let body = Body::SessionReset;
            Ok(send(records, me, (id, &mut contact), body, now_ms)?.outgoing)
        })
    }

    /// Adds someone new and prepares the request to talk to them.
    pub fn request_contact(
        &mut self,
        identity: &VerifiedIdentity,
        key: &VerifiedKey,
        now_ms: u64,
    ) -> Result<Outgoing> {
        self.pin_contact(identity, Introduction::RequestSent)?;
        self.start_session(identity.username(), key)?;
        self.repeat_request(identity.username(), now_ms)
    }

    /// Sends the request again, in case the first one expired without an answer.
    pub fn repeat_request(&mut self, contact: &Username, now_ms: u64) -> Result<Outgoing> {
        self.introduce(contact, Introduction::RequestSent, now_ms)
    }

    /// Accepts a request, even one that was rejected before.
    pub fn accept_contact(&mut self, contact: &Username, now_ms: u64) -> Result<Outgoing> {
        self.introduce(contact, Introduction::Accepted, now_ms)
    }

    fn introduce(&mut self, contact: &Username, to: Introduction, now_ms: u64) -> Result<Outgoing> {
        let me = (&self.username, &self.keys);
        self.store.transaction(|records| {
            let (id, mut contact) = records.contact(contact)?;
            let mailbox = contact.own_mailbox()?;
            let body = match (contact.introduction, to) {
                (Introduction::RequestSent, Introduction::RequestSent) => {
                    Body::ContactRequest { mailbox }
                }
                (
                    Introduction::RequestReceived | Introduction::Rejected,
                    Introduction::Accepted,
                ) => Body::ContactAccept { mailbox },
                _ => return Err(Error::NotAllowed),
            };
            contact.introduction = to;
            if contact.changed_keys.is_some() {
                return Err(Error::IdentityChanged);
            }
            if contact.blocked || contact.gone {
                return Err(Error::NotAllowed);
            }
            Ok(send(records, me, (id, &mut contact), body, now_ms)?.outgoing)
        })
    }

    /// The other person is not told.
    pub fn reject_contact(&mut self, contact: &Username) -> Result<()> {
        self.change_contact(contact, |contact| {
            if contact.introduction != Introduction::RequestReceived {
                return Err(Error::NotAllowed);
            }
            contact.introduction = Introduction::Rejected;
            Ok(())
        })
    }

    /// The other person is not told.
    pub fn set_blocked(&mut self, contact: &Username, blocked: bool) -> Result<()> {
        self.change_contact(contact, |contact| {
            contact.blocked = blocked;
            Ok(())
        })
    }

    pub fn mark_read(&mut self, contact: &Username) -> Result<()> {
        if let Some(temporary) = self.temporary.get_mut(contact) {
            temporary.unread = 0;
        }
        self.change_contact(contact, |contact| {
            contact.unread = 0;
            Ok(())
        })
    }

    /// The code to compare with the contact. If their identity changed, it is the code of
    /// the new one, because comparing it is the only way to accept it.
    pub fn verification_code(&mut self, contact: &Username) -> Result<VerificationCode> {
        let (_, contact) = self.store.transaction(|records| records.contact(contact))?;
        let keys = contact.changed_keys.unwrap_or(contact.keys);
        VerificationCode::new((&self.username, &self.keys), (&contact.username, &keys))
    }

    /// Call it only when a person says that both devices show `code`.
    ///
    /// If the identity had changed, the new one gets pinned, and everything that belonged
    /// to the old one is dropped: sessions, mailboxes and what was not sent. The contact
    /// then needs a new request, because nobody knows yet where to write to them. The code
    /// makes sure it is still the identity that was compared.
    pub fn confirm_code(&mut self, contact: &Username, code: &VerificationCode) -> Result<()> {
        if self.verification_code(contact)? != *code {
            return Err(Error::IdentityChanged);
        }
        self.store.transaction(|records| {
            let (id, mut contact) = records.contact(contact)?;
            if let Some(keys) = contact.changed_keys.take()
                && keys != contact.keys
            {
                contact.keys = keys;
                // Whoever has the new keys starts counting again.
                contact.last_received_seq = 0;
                contact.cleared_up_to = 0;
                contact.orders.clear();
                contact.confirmations_due.clear();
                contact.receipts_due.clear();
                records.delete_sessions(id)?;
                contact.close_mailboxes();
                contact.address = None;
                if contact.introduction != Introduction::Rejected {
                    contact.introduction = Introduction::RequestSent;
                }
                fail_pending(records, id, &contact.username)?;
            }
            contact.verified = true;
            contact.discarded = 0;
            records.save_contact(id, &contact)
        })
    }

    /// Whether writing to the contact needs a new session first.
    pub fn needs_session(&mut self, contact: &Username) -> Result<bool> {
        self.store.transaction(|records| {
            let (id, _) = records.contact(contact)?;
            Ok(records.sessions(id)?.is_empty())
        })
    }

    /// Whether a request to the contact could not even be written, for lack of a session.
    pub fn needs_request(&mut self, contact: &Username) -> Result<bool> {
        let needs_session = self.needs_session(contact)?;
        Ok(needs_session && self.contact(contact)?.status == Status::RequestSent)
    }

    fn change_contact(
        &mut self,
        contact: &Username,
        change: impl FnOnce(&mut ContactRecord) -> Result<()>,
    ) -> Result<()> {
        self.store.transaction(|records| {
            let (id, mut contact) = records.contact(contact)?;
            change(&mut contact)?;
            records.save_contact(id, &contact)
        })
    }
}

/// Gives up on what was not sent to a contact.
fn fail_pending(records: &Records<'_>, contact_id: i64, contact: &Username) -> Result<()> {
    for (delivery_id, pending) in records.outbox()? {
        if pending.recipient != *contact {
            continue;
        }
        records.take_outbox(&delivery_id)?;
        if let Some(message) = pending.message
            && let Some(mut record) = records.message(contact_id, &message.id)?
        {
            record.delivery = Some(Delivery::Failed);
            records.save_message(contact_id, &message.id, &record)?;
        }
    }
    Ok(())
}
