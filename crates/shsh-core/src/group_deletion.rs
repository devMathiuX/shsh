//! Deleting in groups: messages, whole chats, what expires, and the group itself.
//!
//! As between two people, deleting for the others is a request.

use serde::{Deserialize, Serialize};
use shsh_proto::{
    content::{MAX_IDS, MessageId},
    group::{Action, GroupId, Role},
    group_content::GroupBody,
    names::Username,
};

use crate::{
    Error, Result,
    group_access::MailboxState,
    group_chat::{GroupNews, GroupRecord, Held, MessageRecord, Outbox, Work, in_group},
    privacy::{Deleted, sooner},
    profile::Profile,
    store::Item,
};

/// In larger groups nobody confirms anything, because every message would cause as many
/// answers as there are members.
const MAX_CONFIRMING: usize = 20;
/// Deleted messages that did not arrive yet, for each person who asked for it.
const MAX_GONE: usize = 200;
const MAX_ORDERS: usize = 100;
/// What is owed to people who cannot be written to yet.
const MAX_DUE: usize = 500;

/// Something that this account asked the other members to delete.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupOrder {
    pub id: MessageId,
    /// Whether it is about the whole chat.
    pub clears: bool,
    pub confirmed_by: Vec<Username>,
    /// How many should confirm it, or 0 if the group is too large for that.
    pub recipients: usize,
}

/// What to delete from the chat of a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClearGroup {
    /// Everything, only on this device.
    Here,
    /// Everything on this device, and for the others what this account wrote.
    Mine,
    /// Everything, for everyone. It needs the permission.
    Everyone,
}

/// Who asked to delete a message that did not arrive yet.
#[derive(Serialize, Deserialize)]
pub(crate) struct Gone {
    by: Username,
    /// Whether they could delete the messages of others then.
    any: bool,
}

impl Item for Gone {
    const KIND: i64 = 5;
}

/// The messages of one group that only exist in memory.
#[derive(Default)]
pub(crate) struct GroupMemory {
    pub messages: Vec<(MessageId, MessageRecord)>,
    pub unread: u32,
}

type Update = Box<dyn FnOnce(&mut MessageRecord)>;

/// Something to do with [`GroupMemory`] after the database has the rest.
pub(crate) enum Effect {
    Keep(MessageId, MessageRecord),
    Forget(Scope),
    /// Only if this person wrote it, when there is one.
    ForgetOf {
        id: MessageId,
        author: Option<Username>,
    },
    Update(MessageId, Update),
    /// A saved message expires then.
    Expires(Option<u64>),
}

#[derive(Clone)]
pub(crate) enum Scope {
    One(MessageId),
    /// What each one wrote, up to a sequence number. With `former`, also everything of who
    /// is not among these `members`.
    UpTo {
        authors: Vec<(Username, u64)>,
        former: Option<Vec<Username>>,
    },
    ExpiredAt(u64),
    All,
}

impl Scope {
    fn covers(&self, id: &MessageId, message: &MessageRecord) -> bool {
        match self {
            Self::One(one) => id == one,
            Self::UpTo { authors, former } => {
                let author = &message.author;
                let is_former = former.as_ref().is_some_and(|m| !m.contains(author));
                let mut limits = authors.iter().filter(|(name, _)| name == author);
                is_former || limits.any(|(_, up_to)| message.seq <= *up_to)
            }
            Self::ExpiredAt(now_ms) => message.expires_at_ms.is_some_and(|at| at <= *now_ms),
            Self::All => true,
        }
    }
}

/// How many of the last `unread` messages of others stay after deleting `scope`.
fn kept_unread(messages: &[(MessageId, MessageRecord)], unread: u32, scope: &Scope) -> u32 {
    let others = messages.iter().rev().filter(|(_, m)| m.delivery.is_none());
    let unread = others.take(usize::try_from(unread).unwrap_or(usize::MAX));
    let kept = unread.filter(|(id, message)| !scope.covers(id, message));
    u32::try_from(kept.count()).unwrap_or(u32::MAX)
}

impl GroupMemory {
    /// Returns whether anything was removed.
    fn forget(&mut self, scope: &Scope) -> bool {
        let before = self.messages.len();
        self.unread = kept_unread(&self.messages, self.unread, scope);
        self.messages.retain(|(id, m)| !scope.covers(id, m));
        self.messages.len() != before
    }
}

impl GroupRecord {
    pub fn start_leaving(&mut self, now_ms: u64) {
        self.mailbox.state = MailboxState::Leaving;
        self.left_at_ms = now_ms;
    }

    fn is_in(&self) -> bool {
        matches!(self.mailbox.state, MailboxState::New | MailboxState::Open)
    }
}

impl Profile {
    /// Deletes a message, and asks the others to delete it too.
    ///
    /// Someone else's needs a permission, unless this account is not in the group any
    /// more: then it is deleted only here.
    pub fn delete_group_message(
        &mut self,
        group: &GroupId,
        id: &MessageId,
        now_ms: u64,
    ) -> Result<Deleted> {
        let messages = self.group_messages(group)?;
        let Some(message) = messages.into_iter().find(|message| message.id == *id) else {
            return Ok(Deleted::OnlyHere);
        };
        self.in_group(group, now_ms, |work| {
            let is_in = work.group.is_in();
            if is_in && message.author != *work.me.0 && !work.may(|p| p.delete_others) {
                return Err(Error::NotAllowedInGroup);
            }
            work.forget(Scope::One(*id))?;
            if !is_in {
                return Ok(Deleted::OnlyHere);
            }
            work.order(GroupBody::Delete { message_id: *id })
        })
    }

    /// Deletes the whole chat from this device and changes its key.
    pub fn clear_group(
        &mut self,
        group: &GroupId,
        what: ClearGroup,
        now_ms: u64,
    ) -> Result<Deleted> {
        self.in_group(group, now_ms, |work| work.clear(what))
    }

    /// Clears every group as far as this account may, and returns how many still have
    /// messages of others on their devices.
    pub fn clear_every_group(&mut self, now_ms: u64) -> Result<usize> {
        let mut partly = 0;
        for group in self.groups()? {
            let complete = self.in_group(group.chain.group(), now_ms, |work| {
                let may_clear = work.may(|p| p.clear);
                work.clear(if may_clear {
                    ClearGroup::Everyone
                } else {
                    ClearGroup::Mine
                })?;
                Ok(may_clear && work.group.is_in())
            })?;
            partly += usize::from(!complete);
        }
        Ok(partly)
    }

    /// Deletes what is left of a group that this account is not in any more.
    pub fn forget_group(&mut self, group: &GroupId) -> Result<()> {
        self.store.transaction(|records| {
            let (id, record) = records.group(group)?;
            if record.mailbox.state != MailboxState::Closed {
                return Err(Error::NotAllowedInGroup);
            }
            records.delete_group(id)
        })?;
        self.group_memory.remove(group);
        Ok(())
    }

    /// Destroys the group for everyone. Only its owner can, and there is no way back.
    pub fn dissolve_group(&mut self, group: &GroupId, now_ms: u64) -> Result<()> {
        self.in_group(group, now_ms, |work| work.dissolve())
    }

    /// Who gets the group if this account, its owner, goes away: the admin who has been in
    /// it the longest or, if there are none, the member. `None` if nobody has to.
    pub fn group_successor(&mut self, group: &GroupId) -> Result<Option<Username>> {
        self.in_group(group, 0, |work| Ok(work.successor()))
    }

    /// Deletes the messages of groups whose time is over, and returns which ones changed.
    ///
    /// See [`Profile::delete_expired`].
    pub fn delete_expired_in_groups(&mut self, now_ms: u64) -> Result<Vec<GroupId>> {
        if self.next_group_expiry_ms.is_none_or(|at| now_ms < at) {
            return Ok(Vec::new());
        }
        let scope = Scope::ExpiredAt(now_ms);
        let server = self.server().clone();
        let me = (&self.username, &self.keys);
        let (mut changed, mut next) = self.store.transaction(|records| {
            let (mut changed, mut next) = (Vec::new(), None);
            for (_, group) in records.groups()? {
                let group = *group.chain.group();
                in_group(records, &server, me, &group, now_ms, |work| {
                    if work.forget(scope.clone())? {
                        changed.push(group);
                    }
                    for (_, message) in records.items::<MessageRecord>(work.id)? {
                        next = sooner(next, message.expires_at_ms);
                    }
                    for (_, pending) in records.items::<Outbox>(work.id)? {
                        next = sooner(next, pending.message.and_then(|(_, at)| at));
                    }
                    Ok(())
                })?;
            }
            Ok((changed, next))
        })?;
        for (group, memory) in &mut self.group_memory {
            if memory.forget(&scope) && !changed.contains(group) {
                changed.push(*group);
            }
            for (_, message) in &memory.messages {
                next = sooner(next, message.expires_at_ms);
            }
        }
        self.next_group_expiry_ms = next;
        Ok(changed)
    }

    /// Writes what the others are owed: that their messages arrived, and that their orders
    /// were carried out.
    pub fn write_group_receipts(&mut self, now_ms: u64) -> Result<()> {
        let server = self.server().clone();
        let me = (&self.username, &self.keys);
        self.store.transaction(|records| {
            for (_, group) in records.groups()? {
                if group.receipts_due.is_empty() && group.confirmations_due.is_empty() {
                    continue;
                }
                let group = *group.chain.group();
                in_group(records, &server, me, &group, now_ms, |work| {
                    work.write_receipts()
                })?;
            }
            Ok(())
        })
    }

    /// Leaves every group before the account is deleted, and deletes them from here.
    pub(crate) fn leave_every_group(&mut self, now_ms: u64) -> Result<()> {
        for group in self.groups()? {
            self.in_group(group.chain.group(), now_ms, |work| {
                if !work.group.is_in() {
                    return work.wipe();
                }
                let is_owner = work.role() == Some(Role::Owner);
                let successor = work.successor();
                if is_owner && successor.is_none() {
                    return work.dissolve();
                }
                work.clear(ClearGroup::Mine)?;
                if let Some(username) = successor {
                    let role = Role::Owner;
                    work.change(Action::SetRole { username, role })?;
                }
                work.change(Action::Remove(work.me.0.clone()))?;
                work.group.start_leaving(now_ms);
                Ok(())
            })?;
        }
        self.group_memory.clear();
        self.store.transaction(|records| {
            for (id, _) in records.invitations()? {
                records.delete_invitation(id)?;
            }
            Ok(())
        })
    }

    pub(crate) fn apply_effects(&mut self, group: &GroupId, effects: Vec<Effect>) {
        for effect in effects {
            let expires_at_ms = match &effect {
                Effect::Keep(_, message) => message.expires_at_ms,
                Effect::Expires(at) => *at,
                _ => None,
            };
            self.next_group_expiry_ms = sooner(self.next_group_expiry_ms, expires_at_ms);
            let memory = self.group_memory.entry(*group).or_default();
            match effect {
                Effect::Keep(id, message) => {
                    if message.delivery.is_none() {
                        memory.unread = memory.unread.saturating_add(1);
                    }
                    memory.messages.push((id, message));
                }
                Effect::Forget(scope) => {
                    memory.forget(&scope);
                }
                Effect::ForgetOf { id, author } => {
                    let mut messages = memory.messages.iter();
                    let is_theirs = messages.any(|(other, message)| {
                        *other == id && author.as_ref().is_none_or(|a| *a == message.author)
                    });
                    if is_theirs {
                        memory.forget(&Scope::One(id));
                    }
                }
                Effect::Update(id, update) => {
                    if let Some((_, message)) = memory.messages.iter_mut().find(|m| m.0 == id) {
                        update(message);
                    }
                }
                Effect::Expires(_) => {}
            }
        }
        self.group_memory.retain(|_, m| !m.messages.is_empty());
    }
}

impl Work<'_, '_> {
    fn role(&self) -> Option<Role> {
        let member = self.group.chain.member(self.me.0);
        member.map(|member| member.role)
    }

    fn may(&self, permission: impl Fn(&shsh_proto::group::Permissions) -> Role) -> bool {
        self.can(self.me.0, permission)
    }

    fn can(
        &self,
        username: &Username,
        permission: impl Fn(&shsh_proto::group::Permissions) -> Role,
    ) -> bool {
        let needed = permission(&self.group.chain.state().permissions);
        let member = self.group.chain.member(username);
        member.is_some_and(|member| member.role >= needed)
    }

    /// Whether the members of this group confirm what they get.
    pub fn is_small(&self) -> bool {
        self.group.chain.state().members.len() <= MAX_CONFIRMING
    }

    fn successor(&self) -> Option<Username> {
        if self.role() != Some(Role::Owner) {
            return None;
        }
        let members = &self.group.chain.state().members;
        let others = || members.iter().filter(|m| m.username != *self.me.0);
        let admin = others().find(|member| member.role == Role::Admin);
        admin.or(others().next()).map(|m| m.username.clone())
    }

    /// Changes a message wherever it is.
    pub fn update_message(
        &mut self,
        id: MessageId,
        update: impl FnOnce(&mut MessageRecord) + 'static,
    ) -> Result<()> {
        if let Some(mut message) = self.records.item::<MessageRecord>(self.id, &id)? {
            update(&mut message);
            self.records.save_item(self.id, &id, &message)?;
        } else {
            self.effects.push(Effect::Update(id, Box::new(update)));
        }
        Ok(())
    }

    /// Deletes the messages in `scope`, and what was still waiting to be sent. Returns
    /// whether any saved message was removed.
    fn forget(&mut self, scope: Scope) -> Result<bool> {
        let messages = self.records.items::<MessageRecord>(self.id)?;
        self.group.unread = kept_unread(&messages, self.group.unread, &scope);
        let mut removed = Vec::new();
        for (id, message) in &messages {
            if scope.covers(id, message) {
                self.records.delete_item::<MessageRecord>(self.id, id)?;
                removed.push(*id);
            }
        }
        // If the server already has one of these, the others get the order after it.
        for (id, pending) in self.records.items::<Outbox>(self.id)? {
            let Some((message, expires_at_ms)) = pending.message else {
                continue;
            };
            let is_over = match &scope {
                Scope::One(one) => message == *one,
                Scope::ExpiredAt(now_ms) => expires_at_ms.is_some_and(|at| at <= *now_ms),
                Scope::All => true,
                Scope::UpTo { .. } => removed.contains(&message),
            };
            if is_over {
                self.records.delete_item::<Outbox>(self.id, &id)?;
            }
        }
        self.effects.push(Effect::Forget(scope));
        Ok(!removed.is_empty())
    }

    /// Asks the others to delete something.
    fn order(&mut self, body: GroupBody) -> Result<Deleted> {
        let clears = matches!(body, GroupBody::Clear { .. });
        let others = self.group.peers.len();
        let (id, _) = self.write(body)?;
        if clears {
            // It covers everything that was asked for before.
            self.group.orders.clear();
        }
        if self.group.orders.len() >= MAX_ORDERS {
            self.group.orders.remove(0);
        }
        self.group.orders.push(GroupOrder {
            id,
            clears,
            confirmed_by: Vec::new(),
            recipients: if self.is_small() { others } else { 0 },
        });
        Ok(Deleted::Requested)
    }

    fn clear(&mut self, what: ClearGroup) -> Result<Deleted> {
        let is_in = self.group.is_in();
        if is_in && what == ClearGroup::Everyone && !self.may(|p| p.clear) {
            return Err(Error::NotAllowedInGroup);
        }
        let mut up_to = vec![(self.me.0.clone(), self.group.last_sent_seq)];
        let names: Vec<_> = self.group.peers.iter().map(|(n, _)| n.clone()).collect();
        for name in names {
            let mut last = 0;
            self.change_peer(&name, |peer| {
                peer.cleared_up_to = peer.last_received_seq;
                last = peer.last_received_seq;
            })?;
            if what == ClearGroup::Everyone && last > 0 {
                up_to.push((name, last));
            }
        }
        self.forget(Scope::All)?;
        self.records.change_group_key(self.id)?;
        if !is_in || what == ClearGroup::Here {
            return Ok(Deleted::OnlyHere);
        }
        self.order(GroupBody::Clear { up_to })
    }

    /// Whether a message that arrives now was deleted before.
    pub fn was_deleted(&mut self, author: &Username, id: &MessageId, seq: u64) -> Result<bool> {
        let peer = self.peer(author)?;
        if peer.is_some_and(|(_, peer)| seq <= peer.cleared_up_to) {
            return Ok(true);
        }
        let Some(gone) = self.records.item::<Gone>(self.id, id)? else {
            return Ok(false);
        };
        self.records.delete_item::<Gone>(self.id, id)?;
        Ok(gone.any || gone.by == *author)
    }

    pub fn obey_delete(
        &mut self,
        sender: &Username,
        id: MessageId,
        order: MessageId,
    ) -> Result<()> {
        let any = self.can(sender, |p| p.delete_others);
        if let Some(message) = self.records.item::<MessageRecord>(self.id, &id)? {
            if !any && message.author != *sender {
                return Ok(());
            }
            self.forget(Scope::One(id))?;
        } else {
            let gone = self.records.items::<Gone>(self.id)?;
            let mut of_sender = gone.iter().filter(|(_, gone)| gone.by == *sender);
            if of_sender.clone().count() >= MAX_GONE
                && let Some((oldest, _)) = of_sender.next()
            {
                self.records.delete_item::<Gone>(self.id, oldest)?;
            }
            // It may be in memory, or not have arrived.
            let by = sender.clone();
            let author = by.clone();
            self.records.save_item(self.id, &id, &Gone { by, any })?;
            self.effects.push(Effect::ForgetOf {
                id,
                author: (!any).then_some(author),
            });
        }
        self.confirm(sender, order);
        Ok(())
    }

    pub fn obey_clear(
        &mut self,
        sender: &Username,
        up_to: &[(Username, u64)],
        order: MessageId,
    ) -> Result<()> {
        let any = self.can(sender, |p| p.clear);
        let mut authors = up_to.to_vec();
        authors.retain(|(name, _)| any || name == sender);
        let held = self.records.items::<Held>(self.id)?;
        for (name, up_to) in &authors {
            let is_waiting = held.iter().any(|(_, held)| held.author() == Some(name));
            self.change_peer(name, |peer| {
                // Nobody can silence someone by deleting what they have not written yet.
                let up_to = if name == sender || is_waiting {
                    *up_to
                } else {
                    peer.last_received_seq.min(*up_to)
                };
                peer.cleared_up_to = peer.cleared_up_to.max(up_to);
            })?;
        }
        // Who asks for it may not know who was here before.
        let members = &self.group.chain.state().members;
        let members = members.iter().map(|member| member.username.clone());
        let former = any.then(|| members.collect());
        self.forget(Scope::UpTo { authors, former })?;
        self.records.change_group_key(self.id)?;
        self.confirm(sender, order);
        Ok(())
    }

    fn confirm(&mut self, sender: &Username, order: MessageId) {
        self.news.push(GroupNews::Deleted(sender.clone()));
        if self.is_small() && self.group.confirmations_due.len() < MAX_DUE {
            let due = (sender.clone(), order);
            self.group.confirmations_due.push(due);
        }
    }

    pub fn owe_receipt(&mut self, author: &Username, id: MessageId) -> Result<()> {
        // Someone who is blocked does not find out anything.
        let contact = self.records.contact(author);
        let is_blocked = contact.is_ok_and(|(_, contact)| contact.blocked);
        if self.is_small() && !is_blocked && self.group.receipts_due.len() < MAX_DUE {
            self.group.receipts_due.push((author.clone(), id));
        }
        Ok(())
    }

    fn write_receipts(&mut self) -> Result<()> {
        let receipts = std::mem::take(&mut self.group.receipts_due);
        self.group.receipts_due =
            self.pay_ids(receipts, |message_ids| GroupBody::Receipt { message_ids })?;
        let applied = std::mem::take(&mut self.group.confirmations_due);
        self.group.confirmations_due = self.pay_ids(applied, |order_ids| {
            GroupBody::DeletionApplied { order_ids }
        })?;
        Ok(())
    }

    /// Returns what could not be written yet.
    fn pay_ids(
        &mut self,
        mut due: Vec<(Username, MessageId)>,
        body: impl Fn(Vec<MessageId>) -> GroupBody,
    ) -> Result<Vec<(Username, MessageId)>> {
        let mut left = Vec::new();
        while let Some((name, _)) = due.first().cloned() {
            let (mine, others): (Vec<_>, Vec<_>) = due.into_iter().partition(|d| d.0 == name);
            due = others;
            for part in mine.chunks(MAX_IDS) {
                let ids = part.iter().map(|(_, id)| *id).collect();
                if !self.write_to(&name, body(ids))? {
                    left.extend_from_slice(part);
                }
            }
        }
        Ok(left)
    }

    pub fn note_received(&mut self, sender: &Username, ids: &[MessageId]) -> Result<()> {
        for id in ids {
            let sender = sender.clone();
            self.update_message(*id, move |message| {
                let is_new = !message.received_by.contains(&sender);
                // Only the author is told.
                if message.delivery.is_some() && is_new {
                    message.received_by.push(sender);
                }
            })?;
        }
        if !ids.is_empty() {
            self.news.push(GroupNews::Confirmed);
        }
        Ok(())
    }

    pub fn note_applied(&mut self, sender: &Username, ids: &[MessageId]) {
        for order in &mut self.group.orders {
            if ids.contains(&order.id) && !order.confirmed_by.contains(sender) {
                order.confirmed_by.push(sender.clone());
            }
        }
        self.news.push(GroupNews::Confirmed);
    }

    // The end of the group.

    /// Deletes every message and changes the key that they were encrypted with.
    fn wipe(&mut self) -> Result<()> {
        self.forget(Scope::All)?;
        self.records.delete_items::<Held>(self.id)?;
        self.records.delete_items::<Gone>(self.id)?;
        self.group.orders.clear();
        self.records.change_group_key(self.id)
    }

    fn dissolve(&mut self) -> Result<()> {
        // What was not sent yet must not arrive before the end.
        self.wipe()?;
        self.change(Action::Dissolve)?;
        self.rotate(false)?;
        self.group.start_leaving(self.now_ms);
        Ok(())
    }

    /// Does what the owner asked for by destroying the group.
    pub fn end(&mut self, by: &Username) -> Result<()> {
        if self.group.is_in() {
            let name = self.group.chain.state().name.clone();
            let by = by.clone();
            self.news.push(GroupNews::Dissolved { by, name });
        }
        self.wipe()?;
        self.forget_everyone()?;
        self.group.rotation = None;
        self.group.new_readers.clear();
        self.group.mailbox.manage_key = None;
        self.group.start_leaving(self.now_ms);
        Ok(())
    }
}
