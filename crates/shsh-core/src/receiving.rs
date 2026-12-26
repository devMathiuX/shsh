//! What happens to a delivery, from the encrypted bytes to the stored message.

use shsh_proto::{
    IdentityKeys,
    content::{Body, ContentError, Envelope},
    names::Username,
};
use vodozemac::olm::OlmMessage;
use zeroize::Zeroizing;

use crate::{
    Error, Result,
    contacts::{Introduction, MAX_REQUESTS, Status},
    group_invites::obey_invitation,
    identity::VerifiedIdentity,
    privacy::obey,
    profile::{Incoming, Profile, add_session, expiry, send},
    session::{self, StoredSession},
    store::{ContactRecord, Delivery, MessageRecord, Records},
};

/// The result of a delivery. It can be acknowledged to the server, except where noted.
#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    New(Box<Envelope>),
    Duplicate,
    /// It was not possible to decrypt it, or it did not come from who it claims.
    Unreadable,
    /// The contact sent something that this version does not understand.
    Unsupported,
    /// It was discarded because this contact cannot write now.
    Discarded,
    /// Its time was over before it arrived.
    Expired,
    /// Not processed yet. It needs [`Profile::receive_from_stranger`].
    Stranger,
    /// Not processed yet. It came with an identity that is not the pinned one, so ask
    /// the server for the current one, call [`Profile::observe_identity`] and try again.
    OtherIdentity,
}

impl Profile {
    /// Decrypts a delivery and stores its result with the new session state.
    ///
    /// An error means a local problem: the delivery must not be acknowledged.
    pub fn receive(&mut self, incoming: &Incoming, now_ms: u64) -> Result<Received> {
        let me = (&self.username, &self.keys);
        let mut temporary = None;
        let received = self.store.transaction(|records| {
            let (id, contact) = match records.contact(&incoming.sender) {
                Err(Error::UnknownContact) => return Ok(Received::Stranger),
                found => found?,
            };
            let contact = (id, contact);
            receive(records, me, contact, incoming, now_ms, &mut temporary)
        })?;
        if let Received::New(envelope) = &received {
            self.update_memory(envelope, temporary, now_ms);
        }
        Ok(received)
    }

    /// Does with the temporary messages what was already done with the saved ones.
    fn update_memory(
        &mut self,
        envelope: &Envelope,
        temporary: Option<MessageRecord>,
        now_ms: u64,
    ) {
        let sender = &envelope.sender;
        match &envelope.body {
            Body::Text {
                expires_after_secs, ..
            } => {
                let from = envelope.sent_at_ms.min(now_ms);
                self.note_expiry(expires_after_secs.map(|secs| expiry(from, secs)));
                if let Some(message) = temporary {
                    self.keep_temporary(sender, envelope.message_id, message);
                }
            }
            Body::Receipt { message_ids } => {
                if let Some(temporary) = self.temporary.get_mut(sender) {
                    for (id, message) in &mut temporary.messages {
                        if message.delivery.is_some() && message_ids.contains(id) {
                            message.delivery = Some(Delivery::Delivered);
                        }
                    }
                }
            }
            body => self.obey_in_memory(sender, body),
        }
    }

    /// Handles the first delivery of someone unknown, given the identity that the server
    /// has for them. Only a request is accepted, and anything else leaves no trace.
    pub fn receive_from_stranger(
        &mut self,
        identity: &VerifiedIdentity,
        incoming: &Incoming,
        now_ms: u64,
    ) -> Result<Received> {
        if *identity.username() != incoming.sender {
            return Err(Error::InvalidKey);
        }
        let me = (&self.username, &self.keys);
        let result = self.store.transaction(|records| {
            let contacts = records.contacts()?;
            if contacts.iter().any(|(_, c)| c.username == incoming.sender) {
                return Err(Error::NotAllowed);
            }
            let waiting = contacts
                .iter()
                .filter(|(_, c)| c.status() == Status::RequestReceived)
                .count();
            if waiting >= MAX_REQUESTS {
                return Err(Error::NotAllowed);
            }

            records.insert_contact(&ContactRecord::new(identity, Introduction::RequestReceived))?;
            let contact = records.contact(&incoming.sender)?;
            match receive(records, me, contact, incoming, now_ms, &mut None)? {
                Received::New(envelope) => Ok(Received::New(envelope)),
                // The error undoes everything, including the new contact.
                _ => Err(Error::NotAllowed),
            }
        });
        match result {
            Err(Error::NotAllowed) => Ok(Received::Discarded),
            result => result,
        }
    }
}

fn receive(
    records: &Records<'_>,
    me: (&Username, &IdentityKeys),
    (contact_id, mut contact): (i64, ContactRecord),
    incoming: &Incoming,
    now_ms: u64,
    temporary: &mut Option<MessageRecord>,
) -> Result<Received> {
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
    let envelope = match known {
        Decrypted::Yes(session_id, mut stored, plaintext) => {
            stored.mark_received(clock);
            records.save_session(contact_id, session_id, &stored)?;
            match decode(&plaintext) {
                Ok(envelope) if records.mark_message_seen(contact_id, &envelope.message_id)? => {
                    Ok(envelope)
                }
                Ok(_) => Err(Received::Duplicate),
                Err(_) => Err(Received::Unsupported),
            }
        }
        Decrypted::No => return Ok(Received::Unreadable),
        Decrypted::NewSession => {
            let OlmMessage::PreKey(first) = &message else {
                return Ok(Received::Unreadable);
            };
            let author = first.identity_key().to_bytes();
            if author != contact.keys.curve25519 {
                let known_change = contact
                    .changed_keys
                    .is_some_and(|keys| keys.curve25519 == author);
                if !known_change {
                    return Ok(Received::OtherIdentity);
                }
                contact.discarded = contact.discarded.saturating_add(1);
                records.mark_delivery_seen(contact_id, &incoming.delivery_id)?;
                records.save_contact(contact_id, &contact)?;
                return Ok(Received::Discarded);
            }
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
            Ok(envelope)
        }
    };

    records.mark_delivery_seen(contact_id, &incoming.delivery_id)?;
    let result = match envelope {
        Ok(envelope) => {
            contact.last_received_seq = contact.last_received_seq.max(envelope.seq);
            let from = (contact_id, &mut contact);
            apply(records, me, from, envelope, now_ms, temporary)?
        }
        Err(result) => result,
    };
    records.save_contact(contact_id, &contact)?;
    Ok(result)
}

/// Carries out a valid message, if this contact is allowed to send it.
fn apply(
    records: &Records<'_>,
    me: (&Username, &IdentityKeys),
    (contact_id, contact): (i64, &mut ContactRecord),
    envelope: Envelope,
    now_ms: u64,
    temporary: &mut Option<MessageRecord>,
) -> Result<Received> {
    if matches!(envelope.body, Body::Text { .. }) && envelope.seq <= contact.cleared_up_to {
        return Ok(Received::Discarded);
    }
    match (contact.status(), &envelope.body) {
        (Status::Accepted, Body::ContactRequest { .. }) => {
            // They did not get the first answer.
            let mailbox = contact.own_mailbox()?;
            let to = (contact_id, &mut *contact);
            match send(records, me, to, Body::ContactAccept { mailbox }, now_ms) {
                Ok(_) | Err(Error::SendWindowFull) => {}
                Err(error) => return Err(error),
            }
        }
        (Status::Accepted, _) => {}
        (
            Status::RequestSent,
            Body::ContactAccept { .. } | Body::ContactRequest { .. } | Body::Text { .. },
        ) => {
            contact.introduction = Introduction::Accepted;
        }
        (Status::RequestReceived, Body::ContactRequest { .. }) => {}
        // Neither blocking someone nor what the server says about their identity changes
        // what happens to older messages. Only the pinned identity gets this far.
        (Status::Blocked | Status::KeyChanged, body)
            if body.is_order()
                || matches!(body, Body::Receipt { .. } | Body::DeletionApplied { .. }) => {}
        _ => return Ok(Received::Discarded),
    }

    match &envelope.body {
        Body::ContactRequest { mailbox } | Body::ContactAccept { mailbox } => {
            contact.address = Some(mailbox.clone());
        }
        Body::Text { .. } => contact.receipts_due.push(envelope.message_id),
        Body::Receipt { message_ids } => {
            for id in message_ids {
                if let Some(mut message) = records.message(contact_id, id)?
                    && message.delivery.is_some()
                {
                    message.delivery = Some(Delivery::Delivered);
                    records.save_message(contact_id, id, &message)?;
                }
            }
        }
        Body::GroupInvite { .. }
        | Body::GroupDecline { .. }
        | Body::GroupKeys { .. }
        | Body::GroupAccept { .. }
        | Body::GroupWelcome { .. } => {
            let from = (contact_id, &mut *contact);
            match obey_invitation(records, me, from, &envelope.body, now_ms) {
                Ok(true) => {}
                // What the contact sent is not valid, or not valid any more.
                Ok(false)
                | Err(
                    Error::NotAllowedInGroup
                    | Error::InvalidGroupChange
                    | Error::InvalidKey
                    | Error::GroupFull,
                ) => return Ok(Received::Discarded),
                Err(error) => return Err(error),
            }
        }
        body => {
            obey(records, (contact_id, contact), body, envelope.message_id)?;
        }
    }

    if let Body::Text {
        text,
        expires_after_secs,
        temporary: only_in_memory,
    } = &envelope.body
    {
        // A sender whose clock is ahead must not make the message last longer.
        let from = envelope.sent_at_ms.min(now_ms);
        let expires_at_ms = expires_after_secs.map(|secs| expiry(from, secs));
        if expires_at_ms.is_some_and(|at| at <= now_ms) {
            return Ok(Received::Expired);
        }
        contact.last_number += 1;
        let message = MessageRecord {
            number: contact.last_number,
            delivery: None,
            seq: envelope.seq,
            sent_at_ms: envelope.sent_at_ms,
            expires_at_ms,
            text: text.clone(),
        };
        if *only_in_memory {
            *temporary = Some(message);
        } else {
            contact.unread = contact.unread.saturating_add(1);
            records.insert_message(contact_id, &envelope.message_id, &message)?;
        }
    }
    Ok(Received::New(Box::new(envelope)))
}

enum Decrypted {
    Yes(i64, Box<StoredSession>, Zeroizing<Vec<u8>>),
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

#[cfg(test)]
mod tests {
    use vodozemac::olm::Account;

    use super::*;
    use crate::identity::sign_identity;

    #[test]
    fn requests_have_a_limit() {
        let folder = tempfile::tempdir().unwrap();
        let server: shsh_proto::names::ServerName = "chat.example.org".parse().unwrap();
        let new = |name: &str| {
            let path = folder.path().join(name);
            let password = "una clave de prueba".into();
            Profile::create(&path, &password, server.clone(), name.parse().unwrap()).unwrap()
        };
        let (mut ana, mut beto) = (new("ana"), new("beto"));
        let check = |signed| VerifiedIdentity::check(&signed, &server).unwrap();
        let from_ana = check(ana.signed_identity().unwrap());
        let to_beto = check(beto.signed_identity().unwrap());
        for number in 1..=MAX_REQUESTS {
            let name = format!("persona_{number}").parse().unwrap();
            let identity = sign_identity(&Account::new(), &server, &name).unwrap();
            beto.pin_contact(&check(identity), Introduction::RequestReceived)
                .unwrap();
        }

        let key = beto.generate_one_time_keys(1).unwrap().remove(0);
        let key = to_beto.verify_key(&key).unwrap();
        let request = ana.request_contact(&to_beto, &key, 0).unwrap();
        let incoming = Incoming {
            delivery_id: request.delivery_id,
            sender: ana.username().clone(),
            olm_type: request.olm_type,
            ciphertext: request.ciphertext,
        };
        let received = beto.receive_from_stranger(&from_ana, &incoming, 0).unwrap();
        assert_eq!(received, Received::Discarded);
        // Answering one makes room for the next.
        let answered = "persona_1".parse().unwrap();
        beto.reject_contact(&answered).unwrap();
        let received = beto.receive_from_stranger(&from_ana, &incoming, 0).unwrap();
        assert!(matches!(received, Received::New(_)));
    }
}
