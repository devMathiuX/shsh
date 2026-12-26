//! Deleting messages for both people, messages that expire and chats that are not saved.
//!
//! Deleting for the other person is a request. Nothing here can make sure that their
//! program honors it.

use std::collections::HashMap;

use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use shsh_proto::{
    content::{Body, MessageId},
    names::Username,
};

use crate::{
    Error, Result,
    contacts::Status,
    profile::{Profile, send},
    store::{ContactRecord, Introduction, MessageRecord, OutboxMessage, Records},
};

/// The server keeps up to 100 orders in each mailbox, and the answer to a request counts as
/// one. The last two places are for the orders that make the others unnecessary.
const MAX_DELETIONS: usize = 97;
const MAX_CLEARS: usize = 98;
/// A contact never waits for more confirmations than that. One that sends more orders is
/// not using this program, and must not make this list grow while they are blocked.
const MAX_CONFIRMATIONS: usize = 100;

/// A setting that both people share. The highest revision wins.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shared<T> {
    pub value: T,
    pub revision: u32,
}

impl<T: Copy> Shared<T> {
    fn next(self, value: T) -> Self {
        Self {
            value,
            revision: self.revision.saturating_add(1),
        }
    }

    /// If both changed it at once, `is_more_private` decides, so that the two devices
    /// agree.
    fn merge(&mut self, other: Self, is_more_private: impl Fn(T, T) -> bool) {
        let tie = other.revision == self.revision;
        if other.revision > self.revision || (tie && is_more_private(other.value, self.value)) {
            *self = other;
        }
    }
}

/// An order whose fulfillment the contact has not confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Order {
    pub id: MessageId,
    pub clears: bool,
}

/// What happened to the copy of the other person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deleted {
    /// The order is on its way.
    Requested,
    /// It was not possible to write to them, so it was deleted only from this device.
    OnlyHere,
}

/// Which messages to delete.
pub(crate) enum Scope {
    One(MessageId),
    /// Up to a sequence number of each side.
    UpTo {
        mine: u64,
        theirs: u64,
    },
    ExpiredAt(u64),
}

impl Scope {
    fn covers(&self, id: &MessageId, mine: bool, seq: u64, expires_at_ms: Option<u64>) -> bool {
        match self {
            Self::One(one) => id == one,
            Self::UpTo { mine: up_to, .. } if mine => seq <= *up_to,
            Self::UpTo { theirs, .. } => seq <= *theirs,
            Self::ExpiredAt(now_ms) => expires_at_ms.is_some_and(|at| at <= *now_ms),
        }
    }

    fn covers_record(&self, id: &MessageId, message: &MessageRecord) -> bool {
        let mine = message.delivery.is_some();
        self.covers(id, mine, message.seq, message.expires_at_ms)
    }

    fn covers_pending(&self, message: &OutboxMessage) -> bool {
        self.covers(&message.id, true, message.seq, message.expires_at_ms)
    }
}

/// The messages of one chat that only exist in memory.
#[derive(Default)]
pub(crate) struct Temporary {
    pub messages: Vec<(MessageId, MessageRecord)>,
    pub unread: u32,
}

impl Temporary {
    /// Returns whether anything was removed.
    fn forget(&mut self, scope: &Scope) -> bool {
        let before = self.messages.len();
        let unread = usize::try_from(self.unread).unwrap_or(usize::MAX);
        let kept = kept_unread(&self.messages, unread, scope);
        self.messages
            .retain(|(id, message)| !scope.covers_record(id, message));
        self.unread = kept;
        self.messages.len() != before
    }
}

/// How many of the last `unread` messages of the contact stay after deleting `scope`.
fn kept_unread(messages: &[(MessageId, MessageRecord)], unread: usize, scope: &Scope) -> u32 {
    let kept = messages
        .iter()
        .rev()
        .filter(|(_, message)| message.delivery.is_none())
        .take(unread)
        .filter(|(id, message)| !scope.covers_record(id, message))
        .count();
    u32::try_from(kept).unwrap_or(u32::MAX)
}

/// Deletes the saved messages in `scope`, and what was still waiting to be sent.
///
/// Returns whether any saved message was removed. The caller stores the contact.
pub(crate) fn forget(
    records: &Records<'_>,
    contact_id: i64,
    contact: &mut ContactRecord,
    scope: &Scope,
) -> Result<bool> {
    let messages = records.messages(contact_id)?;
    let unread = usize::try_from(contact.unread).unwrap_or(usize::MAX);
    contact.unread = kept_unread(&messages, unread, scope);
    let mut removed = false;
    for (id, message) in &messages {
        if scope.covers_record(id, message) {
            records.delete_message(contact_id, id)?;
            removed = true;
        }
    }
    // If the server already has one of these, the contact gets the order after it.
    for (delivery_id, pending) in records.outbox()? {
        if let Some(message) = &pending.message
            && message.contact_id == contact_id
            && scope.covers_pending(message)
        {
            records.take_outbox(&delivery_id)?;
        }
    }
    Ok(removed)
}

/// Carries out an order or a change of settings that the contact sent.
pub(crate) fn obey(
    records: &Records<'_>,
    (contact_id, contact): (i64, &mut ContactRecord),
    body: &Body,
    order_id: MessageId,
) -> Result<()> {
    match body {
        Body::DeleteMessage { message_id } => {
            // If it did not arrive yet, it will be discarded when it does.
            records.mark_message_seen(contact_id, message_id)?;
            contact.owe_confirmation(order_id);
        }
        Body::ClearChat {
            up_to_sender_seq, ..
        } => {
            contact.cleared_up_to = contact.cleared_up_to.max(*up_to_sender_seq);
            contact.owe_confirmation(order_id);
        }
        Body::AccountDeleted { .. } => {
            contact.gone = true;
            contact.verified = false;
            contact.confirmations_due.clear();
            contact.receipts_due.clear();
            contact.orders.clear();
            contact.close_mailboxes();
        }
        Body::SetExpiry { secs, revision } => {
            let other = Shared {
                value: *secs,
                revision: *revision,
            };
            contact.expiry.merge(other, |a, b| match (a, b) {
                (Some(a), Some(b)) => a < b,
                (a, b) => a.is_some() && b.is_none(),
            });
        }
        Body::SetTemporary { enabled, revision } => {
            let other = Shared {
                value: *enabled,
                revision: *revision,
            };
            contact.temporary.merge(other, |a, b| a && !b);
        }
        Body::DeletionApplied { order_ids } => {
            for id in order_ids {
                if let Some(index) = contact.orders.iter().position(|order| order.id == *id) {
                    if contact.orders[index].clears {
                        // It covers everything that was asked for before.
                        contact.orders.drain(..=index);
                    } else {
                        contact.orders.remove(index);
                    }
                }
            }
        }
        _ => {}
    }
    if let Some(scope) = scope_of(body) {
        forget(records, contact_id, contact, &scope)?;
        if !matches!(body, Body::DeleteMessage { .. }) {
            records.change_chat_key(contact_id)?;
        }
    }
    Ok(())
}

/// What an order of the contact covers, seen from this side.
fn scope_of(body: &Body) -> Option<Scope> {
    match body {
        Body::DeleteMessage { message_id } => Some(Scope::One(*message_id)),
        Body::ClearChat {
            up_to_sender_seq,
            up_to_recipient_seq,
        }
        | Body::AccountDeleted {
            up_to_sender_seq,
            up_to_recipient_seq,
        } => Some(Scope::UpTo {
            mine: *up_to_recipient_seq,
            theirs: *up_to_sender_seq,
        }),
        _ => None,
    }
}

impl ContactRecord {
    fn owe_confirmation(&mut self, order: MessageId) {
        if self.confirmations_due.len() < MAX_CONFIRMATIONS {
            self.confirmations_due.push(order);
        }
    }

    /// Orders also reach a contact that is blocked, because they concern older messages.
    fn can_get_orders(&self) -> bool {
        self.introduction == Introduction::Accepted && self.changed_keys.is_none() && !self.gone
    }
}

impl Profile {
    /// Deletes a message of either person, and asks the contact to delete it too.
    pub fn delete_message(
        &mut self,
        contact: &Username,
        id: &MessageId,
        now_ms: u64,
    ) -> Result<Deleted> {
        let me = (&self.username, &self.keys);
        let scope = Scope::One(*id);
        let result = self.store.transaction(|records| {
            let (contact_id, mut contact) = records.contact(contact)?;
            if contact.can_get_orders() && contact.orders.len() >= MAX_DELETIONS {
                return Err(Error::TooManyDeletions);
            }
            forget(records, contact_id, &mut contact, &scope)?;
            let body = Body::DeleteMessage { message_id: *id };
            order(records, me, (contact_id, &mut contact), body, now_ms)
        })?;
        self.forget_temporary(contact, &scope);
        Ok(result)
    }

    /// Deletes a whole chat, changes its key and asks the contact to do the same.
    pub fn clear_chat(&mut self, contact: &Username, now_ms: u64) -> Result<Deleted> {
        let result = self.clear(contact, now_ms, false)?;
        self.temporary.remove(contact);
        Ok(result)
    }

    fn clear(&mut self, contact: &Username, now_ms: u64, leaving: bool) -> Result<Deleted> {
        let me = (&self.username, &self.keys);
        self.store.transaction(|records| {
            let (contact_id, mut contact) = records.contact(contact)?;
            clear(records, me, (contact_id, &mut contact), now_ms, leaving)
        })
    }

    /// Clears every chat. Returns how many contacts could not be asked.
    pub fn clear_every_chat(&mut self, now_ms: u64) -> Result<usize> {
        let mut only_here = 0;
        for contact in self.contacts()? {
            if self.clear_chat(&contact.username, now_ms)? == Deleted::OnlyHere {
                only_here += 1;
            }
        }
        Ok(only_here)
    }

    /// Makes the new messages of both people expire after `secs`, or not at all.
    pub fn set_expiry(&mut self, contact: &Username, secs: Option<u32>, now_ms: u64) -> Result<()> {
        self.change_setting(contact, now_ms, |contact| {
            contact.expiry = contact.expiry.next(secs);
            Body::SetExpiry {
                secs,
                revision: contact.expiry.revision,
            }
        })
    }

    /// Makes the new messages of both people exist only in memory, or not anymore.
    pub fn set_temporary(&mut self, contact: &Username, enabled: bool, now_ms: u64) -> Result<()> {
        self.change_setting(contact, now_ms, |contact| {
            contact.temporary = contact.temporary.next(enabled);
            Body::SetTemporary {
                enabled,
                revision: contact.temporary.revision,
            }
        })
    }

    fn change_setting(
        &mut self,
        contact: &Username,
        now_ms: u64,
        change: impl FnOnce(&mut ContactRecord) -> Body,
    ) -> Result<()> {
        let me = (&self.username, &self.keys);
        self.store.transaction(|records| {
            let (contact_id, mut contact) = records.contact(contact)?;
            contact.check_can_write()?;
            let body = change(&mut contact);
            send(records, me, (contact_id, &mut contact), body, now_ms)?;
            Ok(())
        })
    }

    /// Deletes the messages whose time is over, and returns the chats that changed.
    ///
    /// Call it before showing anything, and often. It only reads the messages when one of
    /// them has expired.
    pub fn delete_expired(&mut self, now_ms: u64) -> Result<Vec<Username>> {
        if self.next_expiry_ms.is_none_or(|at| now_ms < at) {
            return Ok(Vec::new());
        }
        let scope = Scope::ExpiredAt(now_ms);
        let (mut changed, mut next) = self.store.transaction(|records| {
            let (mut changed, mut next) = (Vec::new(), None);
            for (contact_id, mut contact) in records.contacts()? {
                if forget(records, contact_id, &mut contact, &scope)? {
                    records.save_contact(contact_id, &contact)?;
                    changed.push(contact.username.clone());
                }
                for (_, message) in records.messages(contact_id)? {
                    next = sooner(next, message.expires_at_ms);
                }
            }
            for (_, pending) in records.outbox()? {
                next = sooner(next, pending.message.and_then(|m| m.expires_at_ms));
            }
            Ok((changed, next))
        })?;
        for (username, temporary) in &mut self.temporary {
            if temporary.forget(&scope) && !changed.contains(username) {
                changed.push(username.clone());
            }
            for (_, message) in &temporary.messages {
                next = sooner(next, message.expires_at_ms);
            }
        }
        self.next_expiry_ms = next;
        Ok(changed)
    }

    pub(crate) fn note_expiry(&mut self, expires_at_ms: Option<u64>) {
        self.next_expiry_ms = sooner(self.next_expiry_ms, expires_at_ms);
    }

    pub(crate) fn forget_temporary(&mut self, contact: &Username, scope: &Scope) {
        if let Some(temporary) = self.temporary.get_mut(contact) {
            temporary.forget(scope);
        }
    }

    /// Does in memory what an order of the contact did in the database.
    pub(crate) fn obey_in_memory(&mut self, contact: &Username, body: &Body) {
        if let Some(scope) = scope_of(body) {
            self.forget_temporary(contact, &scope);
        }
    }

    // Leaving.

    /// Fails with [`Error::WrongPassword`] if it is not the one that opens this profile.
    pub fn check_password(&self, password: &SecretString) -> Result<()> {
        self.store.check_password(password)
    }

    /// Clears every chat and tells the contacts that this account is going away.
    ///
    /// There is no way back: opening the profile again goes on with it.
    pub fn start_leaving(&mut self, now_ms: u64) -> Result<()> {
        let contacts = self.contacts()?;
        for contact in &contacts {
            if contact.status != Status::Gone {
                self.clear(&contact.username, now_ms, true)?;
            }
        }
        self.temporary = HashMap::new();
        self.leave_every_group(now_ms)?;
        self.store.transaction(|records| {
            let mut record = records.account()?;
            record.status.leaving = true;
            records.save_account(&record)
        })
    }

    pub fn is_leaving(&mut self) -> Result<bool> {
        Ok(self.status()?.leaving)
    }

    /// Overwrites the key of everything in the database. Delete the files afterwards.
    pub fn destroy(mut self) -> Result<()> {
        self.store.destroy_keys()
    }
}

fn clear(
    records: &Records<'_>,
    me: (&Username, &shsh_proto::IdentityKeys),
    (contact_id, contact): (i64, &mut ContactRecord),
    now_ms: u64,
    leaving: bool,
) -> Result<Deleted> {
    let (mine, theirs) = (contact.last_sent_seq, contact.last_received_seq);
    forget(records, contact_id, contact, &Scope::UpTo { mine, theirs })?;
    records.change_chat_key(contact_id)?;
    contact.cleared_up_to = contact.cleared_up_to.max(theirs);
    let body = if leaving {
        Body::AccountDeleted {
            up_to_sender_seq: mine,
            up_to_recipient_seq: theirs,
        }
    } else {
        if contact.orders.len() >= MAX_CLEARS {
            records.save_contact(contact_id, contact)?;
            return Ok(Deleted::OnlyHere);
        }
        Body::ClearChat {
            up_to_sender_seq: mine,
            up_to_recipient_seq: theirs,
        }
    };
    order(records, me, (contact_id, contact), body, now_ms)
}

/// Sends an order if the contact can get it, and stores the contact in any case.
fn order(
    records: &Records<'_>,
    me: (&Username, &shsh_proto::IdentityKeys),
    (contact_id, contact): (i64, &mut ContactRecord),
    body: Body,
    now_ms: u64,
) -> Result<Deleted> {
    let clears = !matches!(body, Body::DeleteMessage { .. });
    if contact.can_get_orders() {
        match send(records, me, (contact_id, &mut *contact), body, now_ms) {
            Ok(sent) => {
                contact.orders.push(Order {
                    id: sent.id,
                    clears,
                });
                records.save_contact(contact_id, contact)?;
                return Ok(Deleted::Requested);
            }
            Err(Error::NoSession | Error::SendWindowFull) => {}
            Err(error) => return Err(error),
        }
    }
    records.save_contact(contact_id, contact)?;
    Ok(Deleted::OnlyHere)
}

pub(crate) fn sooner(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{contacts::Introduction, identity::VerifiedIdentity};

    #[test]
    fn a_contact_that_sends_too_many_orders_does_not_make_the_profile_grow() {
        let server = "chat.example.org".parse().unwrap();
        let name = "beto".parse().unwrap();
        let account = vodozemac::olm::Account::new();
        let signed = crate::identity::sign_identity(&account, &server, &name).unwrap();
        let identity = VerifiedIdentity::check(&signed, &server).unwrap();
        let mut contact = ContactRecord::new(&identity, Introduction::Accepted);
        for order in 0..=u8::MAX {
            contact.owe_confirmation([order; 16]);
        }
        assert_eq!(contact.confirmations_due.len(), MAX_CONFIRMATIONS);
    }

    #[test]
    fn both_devices_agree_on_a_setting_that_changed_at_once() {
        let more_private = |a: bool, b: bool| a && !b;
        let start = Shared::default();
        let (on, off) = (start.next(true), start.next(false));
        for (mut mine, other) in [(on, off), (off, on)] {
            mine.merge(other, more_private);
            assert!(mine.value);
        }
        // An older change that arrives late has no effect.
        let mut later = on.next(false);
        later.merge(on, more_private);
        assert!(!later.value);
    }
}
