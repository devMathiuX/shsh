//! What this account does in its groups: write, read, and keep up with the others.
//!
//! Texts and changes are encrypted once, with the Megolm key of their author. The keys
//! themselves go from one member to another through Olm sessions that are only for the
//! group.

use serde::{Deserialize, Serialize};
use shsh_proto::{
    IdentityKeys, SignedKey,
    content::{MAX_TEXT_LEN, MessageId, Text},
    group::{Action, GroupId, GroupName, Hash, SignedChange},
    group_content::{
        Encryption, GroupBody, GroupEnvelope, GroupLetter, MAX_CHANGES_PER_MESSAGE,
        MAX_NEWCOMER_KEYS, SharedKey,
    },
    mailbox::{MailboxId, Secret, is_sealed_size},
    names::{ServerName, Username},
};
use vodozemac::{
    Ed25519SecretKey,
    olm::{OlmMessage, Session},
};
use zeroize::Zeroizing;

use crate::{
    Error, Result,
    group::{Chain, Outcome, Snapshot},
    group_access::{MailboxState, Rotation},
    group_deletion::{Effect, GroupOrder},
    identity::VerifiedIdentity,
    megolm::{Decrypted, OwnKey, TheirKey},
    profile::{Delivery, Profile, expiry},
    seal::{self, Destination},
    session::{self, StoredSession, Window},
    store::{Item, Records},
    vault::random,
};

/// Letters that wait for a key or for a change, for each group.
const MAX_HELD: usize = 100;
/// After this, a letter is judged with what is known, even if a change is missing.
const HOLD_MS: u64 = 60 * 60 * 1000;
/// Over how long the identities of new members are asked for, at random.
const CHECKS_SPREAD_MS: u64 = 24 * 60 * 60 * 1000;
/// How long someone who was added has to connect before their keys are looked for.
const MEET_WAIT_MS: u64 = 10 * 60 * 1000;
/// How often the same person is asked for their key.
const ASK_INTERVAL_MS: u64 = 60 * 60 * 1000;
/// Keys of the same person that are kept, for letters that arrive late.
const MAX_KEYS: usize = 4;
const MAX_SESSIONS: usize = 4;

/// How to use the mailbox that a group shares.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct GroupMailbox {
    pub id: MailboxId,
    /// The Ed25519 key that this account reads with.
    pub read_key: Secret,
    pub permit: Secret,
    /// The current X25519 key, and the one before for letters that were on their way.
    pub sealing_keys: Vec<Secret>,
    /// Only the owner and the admins have it.
    pub manage_key: Option<Secret>,
    pub state: MailboxState,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct GroupRecord {
    pub chain: Chain,
    pub mailbox: GroupMailbox,
    own_key: Option<OwnKey>,
    /// Who does not have `own_key` yet, and from which message on they have to read.
    pub owed_keys: Vec<(Username, SharedKey)>,
    /// When this account asked to leave, if it did.
    pub left_at_ms: u64,
    /// Who has to be told how to use the mailbox now.
    pub owed_access: Vec<Username>,
    /// Where the record of each of the others is.
    pub peers: Vec<(Username, [u8; 16])>,
    /// The others who can manage the mailbox.
    pub managers: Vec<Username>,
    /// People who were let in, until the server knows the key they read with.
    pub new_readers: Vec<(Username, [u8; 32])>,
    pub rotation: Option<Rotation>,
    pub last_sent_seq: u64,
    last_number: u64,
    pub unread: u32,
    /// Messages that arrived, and orders that were carried out, whose author does not know
    /// it yet.
    pub receipts_due: Vec<(Username, MessageId)>,
    pub confirmations_due: Vec<(Username, MessageId)>,
    /// What this account asked the others to delete, oldest first.
    pub orders: Vec<GroupOrder>,
}

impl GroupRecord {
    pub fn new(chain: Chain, mailbox: GroupMailbox) -> Self {
        Self {
            chain,
            mailbox,
            own_key: None,
            owed_keys: Vec::new(),
            left_at_ms: 0,
            owed_access: Vec::new(),
            peers: Vec::new(),
            managers: Vec::new(),
            new_readers: Vec::new(),
            rotation: None,
            last_sent_seq: 0,
            last_number: 0,
            unread: 0,
            receipts_due: Vec::new(),
            confirmations_due: Vec::new(),
            orders: Vec::new(),
        }
    }
}

/// Another member, as this account knows them.
#[derive(Serialize, Deserialize)]
pub(crate) struct Peer {
    pub keys: IdentityKeys,
    identity: Checked,
    since_ms: u64,
    /// The key that they read the mailbox with, once someone said it.
    pub reader: Option<[u8; 32]>,
    /// The latest first.
    group_keys: Vec<TheirKey>,
    sessions: Vec<StoredSession>,
    /// Orders the sessions by last use.
    session_clock: u64,
    last_asked_ms: Option<u64>,
    /// The last change that was known when they were asked for the next ones.
    asked_after: Option<Hash>,
    /// The last message of theirs that was read.
    pub last_received_seq: u64,
    /// What they wrote up to this one was deleted.
    pub cleared_up_to: u64,
}

/// Whether the server gives the same identity as the one who added this person.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Checked {
    /// It has to be asked at this moment. Asking for everyone at once would tell the
    /// server who is in the group.
    At(u64),
    Same,
    /// One of the two lies, so nothing is written for this person.
    Different,
}

impl Item for Peer {
    const KIND: i64 = 1;
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct MessageRecord {
    pub number: u64,
    pub author: Username,
    /// `None` if someone else wrote it.
    pub delivery: Option<Delivery>,
    /// Who has it, in a group where the members say so, and how many should.
    pub received_by: Vec<Username>,
    pub recipients: usize,
    pub seq: u64,
    pub sent_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub text: Text,
}

impl Item for MessageRecord {
    const KIND: i64 = 2;
}

/// A letter that cannot be read or judged yet. Its identifier is the one of its delivery.
#[derive(Serialize, Deserialize)]
pub(crate) struct Held {
    letter: HeldLetter,
    since_ms: u64,
}

#[derive(Serialize, Deserialize)]
enum HeldLetter {
    Open(GroupLetter),
    /// Its key was not known. Whoever tells it may be slower than whoever uses it.
    Sealed(Vec<u8>),
}

impl Held {
    pub fn author(&self) -> Option<&Username> {
        match &self.letter {
            HeldLetter::Open(letter) => Some(&letter.author),
            HeldLetter::Sealed(_) => None,
        }
    }
}

impl Item for Held {
    const KIND: i64 = 3;
}

/// A letter that the server did not accept yet, without its seal.
#[derive(Serialize, Deserialize)]
pub(crate) struct Outbox {
    letter: GroupLetter,
    /// What everyone could open when it was written.
    sealing_key: [u8; 32],
    /// Whether it says how to use the mailbox.
    pub is_access: bool,
    persistent: bool,
    only: Option<[u8; 32]>,
    /// The message it carries, if it is one that is shown, and when it expires.
    pub message: Option<(MessageId, Option<u64>)>,
}

impl Item for Outbox {
    const KIND: i64 = 4;
}

/// A letter for a group, ready to be handed to the server as it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupOutgoing {
    pub mailbox: MailboxId,
    pub permit: Secret,
    pub delivery_id: [u8; 16],
    pub persistent: bool,
    /// The only reader it is for, or everyone.
    pub only: Option<[u8; 32]>,
    pub sealed: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMessage {
    pub id: MessageId,
    pub number: u64,
    pub author: Username,
    /// How far it went. `None` if someone else wrote it.
    pub delivery: Option<Delivery>,
    /// Who has it. It is known only in small groups, where `recipients` is not 0.
    pub received_by: Vec<Username>,
    pub recipients: usize,
    pub sent_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    /// Whether it exists only in memory.
    pub temporary: bool,
    pub text: Text,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub chain: Chain,
    pub unread: u32,
    /// Who wrote each of the letters that cannot be read yet.
    pub waiting_for: Vec<Username>,
    /// Whether there are others whose author is not known.
    pub has_sealed: bool,
    /// Whether this account is not in it any more. Only what it read is left.
    pub is_over: bool,
    /// What this account asked the others to delete, oldest first.
    pub orders: Vec<GroupOrder>,
}

/// Something that happened in a group because of what arrived.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GroupNews {
    Message(Username),
    Changed,
    /// The owner signed two different versions of the group.
    Contradiction,
    /// This account is no longer a member.
    Removed,
    /// The owner destroyed the group.
    Dissolved {
        by: Username,
        name: GroupName,
    },
    /// Someone asked to delete messages.
    Deleted(Username),
    /// Someone confirmed that they have messages of this account or deleted them.
    Confirmed,
    /// Who added this person and the server do not agree on who they are.
    DifferentIdentity(Username),
}

/// Everything that someone needs to be in a group, given by whoever lets them in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Welcome {
    pub group: GroupId,
    pub mailbox: MailboxId,
    pub permit: Secret,
    pub sealing_key: Secret,
    pub current: Snapshot,
    /// The key that each member reads with, as far as it is known.
    pub readers: Vec<(Username, [u8; 32])>,
}

pub(crate) fn public_key_of(key: &Secret) -> [u8; 32] {
    *Ed25519SecretKey::from_slice(&key.0).public_key().as_bytes()
}

impl Profile {
    pub fn create_group(&mut self, name: GroupName) -> Result<GroupId> {
        let group = random()?;
        let chain = Chain::create(group, name, &self.username, &self.keys)?;
        let mailbox = GroupMailbox {
            id: random()?,
            read_key: Secret(random()?),
            permit: Secret(random()?),
            sealing_keys: vec![seal::generate().0],
            manage_key: Some(Secret(random()?)),
            state: MailboxState::New,
        };
        let record = GroupRecord::new(chain, mailbox);
        self.store
            .transaction(|records| records.insert_group(&record))?;
        Ok(group)
    }

    /// The ones that were destroyed are not here, even if the server has not been told.
    pub fn groups(&mut self) -> Result<Vec<Group>> {
        let memory = &self.group_memory;
        self.store.transaction(|records| {
            let groups = records.groups()?.into_iter();
            groups
                .filter(|(_, record)| !record.chain.state().dissolved)
                .map(|(id, record)| {
                    let held = records.items::<Held>(id)?;
                    let waiting_for: Vec<_> = held
                        .iter()
                        .filter_map(|(_, held)| held.author().cloned())
                        .collect();
                    let in_memory = memory.get(record.chain.group()).map_or(0, |m| m.unread);
                    Ok(Group {
                        is_over: matches!(
                            record.mailbox.state,
                            MailboxState::Leaving | MailboxState::Closed
                        ),
                        orders: record.orders,
                        chain: record.chain,
                        unread: record.unread.saturating_add(in_memory),
                        has_sealed: held.len() > waiting_for.len(),
                        waiting_for,
                    })
                })
                .collect()
        })
    }

    pub fn group_messages(&mut self, group: &GroupId) -> Result<Vec<GroupMessage>> {
        let saved = self.store.transaction(|records| {
            let (id, _) = records.group(group)?;
            records.items::<MessageRecord>(id)
        })?;
        let memory = self.group_memory.get(group);
        let memory = memory.map_or(&[][..], |memory| &memory.messages);
        let saved = saved.into_iter().map(|(id, record)| (id, record, false));
        let temporary = memory.iter().cloned();
        let temporary = temporary.map(|(id, record)| (id, record, true));
        let mut messages: Vec<_> = saved
            .chain(temporary)
            .map(|(id, record, temporary)| GroupMessage {
                id,
                number: record.number,
                author: record.author,
                delivery: record.delivery,
                received_by: record.received_by,
                recipients: record.recipients,
                sent_at_ms: record.sent_at_ms,
                expires_at_ms: record.expires_at_ms,
                temporary,
                text: record.text,
            })
            .collect();
        messages.sort_by_key(|message| message.number);
        Ok(messages)
    }

    pub fn mark_group_read(&mut self, group: &GroupId) -> Result<()> {
        self.store.transaction(|records| {
            let (id, mut record) = records.group(group)?;
            record.unread = 0;
            records.save_group(id, &record)
        })?;
        if let Some(memory) = self.group_memory.get_mut(group) {
            memory.unread = 0;
        }
        Ok(())
    }

    pub fn send_group_text(&mut self, group: &GroupId, text: Text, now_ms: u64) -> Result<()> {
        if text.as_str().len() > MAX_TEXT_LEN {
            return Err(Error::MessageTooLarge);
        }
        self.in_group(group, now_ms, |work| work.write_text(text))
    }

    /// Changes a group and tells the other members.
    pub fn change_group(
        &mut self,
        group: &GroupId,
        action: Action,
        now_ms: u64,
    ) -> Result<SignedChange> {
        self.in_group(group, now_ms, |work| work.change(action))
    }

    /// Processes a letter from the mailbox of a group. After it, the delivery can be
    /// acknowledged: what could not be read yet is stored.
    ///
    /// An error means a local problem: the delivery must not be acknowledged.
    pub fn receive_group(
        &mut self,
        group: &GroupId,
        delivery_id: [u8; 16],
        sealed: &[u8],
        now_ms: u64,
    ) -> Result<Vec<GroupNews>> {
        self.in_group(group, now_ms, |work| {
            work.receive(delivery_id, sealed)?;
            Ok(std::mem::take(&mut work.news))
        })
    }

    /// Tries again with the letters that waited too long. Call it from time to time.
    pub fn retry_group(&mut self, group: &GroupId, now_ms: u64) -> Result<Vec<GroupNews>> {
        self.in_group(group, now_ms, |work| {
            work.retry(None)?;
            Ok(std::mem::take(&mut work.news))
        })
    }

    /// Letters that the server has not accepted yet, oldest first.
    pub fn pending_for_group(&mut self, group: &GroupId) -> Result<Vec<GroupOutgoing>> {
        let server = self.server().clone();
        self.store.transaction(|records| {
            let (id, record) = records.group(group)?;
            let mailbox = &record.mailbox;
            let place = Destination::Group(&mailbox.id);
            let outbox = records.items::<Outbox>(id)?.into_iter();
            outbox
                .map(|(delivery_id, item)| {
                    Ok(GroupOutgoing {
                        mailbox: mailbox.id,
                        permit: mailbox.permit.clone(),
                        delivery_id,
                        persistent: item.persistent,
                        only: item.only,
                        sealed: seal::seal(
                            &server,
                            place,
                            &delivery_id,
                            &item.sealing_key,
                            &item.letter,
                        )?,
                    })
                })
                .collect()
        })
    }

    /// Call it when the server confirms that it has a letter for a group.
    pub fn mark_group_accepted(
        &mut self,
        group: &GroupId,
        delivery_id: &[u8; 16],
        now_ms: u64,
    ) -> Result<()> {
        self.in_group(group, now_ms, |work| {
            let Some(sent) = work.records.item::<Outbox>(work.id, delivery_id)? else {
                return Ok(());
            };
            work.records.delete_item::<Outbox>(work.id, delivery_id)?;
            let Some((message_id, _)) = sent.message else {
                return Ok(());
            };
            work.update_message(message_id, move |message| {
                message.delivery = Some(Delivery::Sent { at_ms: now_ms });
            })
        })
    }

    /// The members whose identity has to be asked to the server now.
    pub fn members_to_check(&mut self, now_ms: u64) -> Result<Vec<Username>> {
        self.find_peers(|_, _, peer| matches!(peer.identity, Checked::At(at) if at <= now_ms))
    }

    /// The members who did not connect since they could write to each other, and who need
    /// the key of this account.
    pub fn members_to_meet(&mut self, now_ms: u64) -> Result<Vec<Username>> {
        self.find_peers(|group, name, peer| {
            peer.sessions.is_empty()
                && peer.identity != Checked::Different
                && now_ms.saturating_sub(peer.since_ms) >= MEET_WAIT_MS
                && group.owed_keys.iter().any(|(owed, _)| owed == name)
        })
    }

    fn find_peers(
        &mut self,
        is_wanted: impl Fn(&GroupRecord, &Username, &Peer) -> bool,
    ) -> Result<Vec<Username>> {
        self.store.transaction(|records| {
            let mut found = Vec::new();
            for (id, group) in records.groups()? {
                for (name, peer_id) in &group.peers {
                    let peer: Option<Peer> = records.item(id, peer_id)?;
                    if peer.is_some_and(|peer| is_wanted(&group, name, &peer))
                        && !found.contains(name)
                    {
                        found.push(name.clone());
                    }
                }
            }
            Ok(found)
        })
    }

    /// Compares the identity that the server gives for someone with the one they have in
    /// each group, and starts a session with `key` where it was missing.
    pub fn note_member(
        &mut self,
        identity: &VerifiedIdentity,
        key: Option<&SignedKey>,
        now_ms: u64,
    ) -> Result<Vec<(GroupId, GroupNews)>> {
        let mut news = Vec::new();
        for group in self.groups()? {
            let group = *group.chain.group();
            let happened = self.in_group(&group, now_ms, |work| {
                work.check_peer(identity.username(), identity.keys())?;
                if let Some((_, peer)) = work.peer(identity.username())?
                    && peer.identity == Checked::Same
                    && peer.sessions.is_empty()
                    && let Some(key) = key
                {
                    work.start_with(identity.username(), key)?;
                }
                Ok(std::mem::take(&mut work.news))
            })?;
            news.extend(happened.into_iter().map(|news| (group, news)));
        }
        Ok(news)
    }

    /// Runs `work` on a group and stores the result, completely or not at all.
    pub(crate) fn in_group<T>(
        &mut self,
        group: &GroupId,
        now_ms: u64,
        work: impl FnOnce(&mut Work<'_, '_>) -> Result<T>,
    ) -> Result<T> {
        let server = self.server().clone();
        let me = (&self.username, &self.keys);
        let mut effects = Vec::new();
        let result = self.store.transaction(|records| {
            in_group(records, &server, me, group, now_ms, |state| {
                let result = work(state)?;
                effects = std::mem::take(&mut state.effects);
                Ok(result)
            })
        })?;
        // Only once it is in the database.
        self.apply_effects(group, effects);
        Ok(result)
    }
}

/// See [`Profile::in_group`].
pub(crate) fn in_group<T>(
    records: &Records<'_>,
    server: &ServerName,
    me: (&Username, &IdentityKeys),
    group: &GroupId,
    now_ms: u64,
    work: impl FnOnce(&mut Work<'_, '_>) -> Result<T>,
) -> Result<T> {
    let (id, group) = records.group(group)?;
    let mut state = Work {
        records,
        server,
        me,
        id,
        group,
        now_ms,
        news: Vec::new(),
        effects: Vec::new(),
    };
    let result = work(&mut state)?;
    records.save_group(id, &state.group)?;
    Ok(result)
}

/// Enters a group with what whoever let this account in gave.
pub(crate) fn join(
    records: &Records<'_>,
    server: &ServerName,
    me: (&Username, &IdentityKeys),
    welcome: Welcome,
    read_key: Secret,
    now_ms: u64,
) -> Result<()> {
    let chain = Chain::join(welcome.group, welcome.current)?;
    if chain.member(me.0).is_none_or(|member| member.keys != *me.1) {
        return Err(Error::NotAllowedInGroup);
    }
    // It is checked now, so that a useless one is not found out when writing.
    seal::public_key(&welcome.sealing_key)?;
    let mailbox = GroupMailbox {
        id: welcome.mailbox,
        read_key,
        permit: welcome.permit,
        sealing_keys: vec![welcome.sealing_key],
        manage_key: None,
        state: MailboxState::Open,
    };
    let group = welcome.group;
    let mut record = GroupRecord::new(chain, mailbox);
    match records.group(&group) {
        Err(Error::UnknownGroup) => {
            records.insert_group(&record)?;
        }
        // They were in it before. What they read then stays.
        Ok((id, old)) if old.mailbox.state == MailboxState::Closed => {
            record.last_number = old.last_number;
            record.last_sent_seq = old.last_sent_seq;
            record.unread = old.unread;
            records.save_group(id, &record)?;
        }
        Ok(_) => return Err(Error::NotAllowedInGroup),
        Err(error) => return Err(error),
    }
    in_group(records, server, me, &group, now_ms, |work| {
        work.settle()?;
        work.update_managers(false)?;
        for (username, reader) in welcome.readers {
            work.change_peer(&username, |peer| peer.reader = Some(reader))?;
        }
        Ok(())
    })
}

/// A group inside a transaction.
pub(crate) struct Work<'a, 'r> {
    pub records: &'a Records<'r>,
    pub server: &'a ServerName,
    pub me: (&'a Username, &'a IdentityKeys),
    pub id: i64,
    pub group: GroupRecord,
    pub now_ms: u64,
    pub news: Vec<GroupNews>,
    /// What to do with the messages that are only in memory.
    pub effects: Vec<Effect>,
}

/// What to do with a letter after trying to read it.
enum Read {
    /// There is nothing else to do with it.
    Done,
    Later,
}

impl Work<'_, '_> {
    // The other members.

    pub fn peer(&self, username: &Username) -> Result<Option<([u8; 16], Peer)>> {
        let Some((_, id)) = self.group.peers.iter().find(|(name, _)| name == username) else {
            return Ok(None);
        };
        let peer = self.records.item(self.id, id)?;
        Ok(Some((*id, peer.ok_or(Error::CorruptDatabase)?)))
    }

    pub fn change_peer(&self, username: &Username, change: impl FnOnce(&mut Peer)) -> Result<()> {
        if let Some((id, mut peer)) = self.peer(username)? {
            change(&mut peer);
            self.records.save_item(self.id, &id, &peer)?;
        }
        Ok(())
    }

    /// Makes the records of the others match the members that there are now.
    fn settle(&mut self) -> Result<()> {
        let mut kept = Vec::new();
        for (username, id) in std::mem::take(&mut self.group.peers) {
            let peer: Peer = self
                .records
                .item(self.id, &id)?
                .ok_or(Error::CorruptDatabase)?;
            let member = self.group.chain.member(&username);
            if member.is_some_and(|member| member.keys == peer.keys) {
                kept.push((username, id));
            } else {
                self.records.delete_item::<Peer>(self.id, &id)?;
                self.forget_key();
            }
        }
        for member in &self.group.chain.state().members {
            let is_known = kept.iter().any(|(name, _)| *name == member.username);
            if is_known || member.username == *self.me.0 {
                continue;
            }
            let id = random()?;
            let identity = match self.records.contact(&member.username) {
                Ok((_, contact)) if contact.keys == member.keys => Checked::Same,
                Ok(_) => Checked::Different,
                Err(Error::UnknownContact) => {
                    let wait_ms = u64::from_le_bytes(random()?) % CHECKS_SPREAD_MS;
                    Checked::At(self.now_ms.saturating_add(wait_ms))
                }
                Err(error) => return Err(error),
            };
            if identity == Checked::Different {
                self.news
                    .push(GroupNews::DifferentIdentity(member.username.clone()));
            } else if let Some(key) = &self.group.own_key {
                let key = SharedKey(key.share().to_vec());
                self.group.owed_keys.push((member.username.clone(), key));
            }
            let peer = Peer {
                keys: member.keys,
                identity,
                since_ms: self.now_ms,
                reader: None,
                group_keys: Vec::new(),
                sessions: Vec::new(),
                session_clock: 0,
                last_asked_ms: None,
                asked_after: None,
                last_received_seq: 0,
                cleared_up_to: 0,
            };
            self.records.save_item(self.id, &id, &peer)?;
            kept.push((member.username.clone(), id));
        }
        self.group.peers = kept;
        let chain = &self.group.chain;
        let is_in = |name: &Username| chain.member(name).is_some();
        self.group.new_readers.retain(|(name, _)| is_in(name));
        self.group.receipts_due.retain(|(name, _)| is_in(name));
        self.group.confirmations_due.retain(|(name, _)| is_in(name));
        Ok(())
    }

    /// Drops the keys of a group that is over for this account.
    pub fn forget_everyone(&mut self) -> Result<()> {
        self.forget_key();
        for (_, id) in std::mem::take(&mut self.group.peers) {
            self.records.delete_item::<Peer>(self.id, &id)?;
        }
        self.group.receipts_due.clear();
        self.group.confirmations_due.clear();
        self.records.delete_items::<Held>(self.id)?;
        self.records.delete_items::<Outbox>(self.id)
    }

    /// The next message gets another key, which only the members of that moment receive.
    fn forget_key(&mut self) {
        self.group.own_key = None;
        self.group.owed_keys.clear();
    }

    /// Notes the identity that the server gives for a member.
    fn check_peer(&mut self, username: &Username, keys: &IdentityKeys) -> Result<()> {
        let Some((id, mut peer)) = self.peer(username)? else {
            return Ok(());
        };
        if peer.keys == *keys {
            peer.identity = Checked::Same;
        } else if peer.identity != Checked::Different {
            peer.identity = Checked::Different;
            self.forget_key();
            self.news
                .push(GroupNews::DifferentIdentity(username.clone()));
        }
        self.records.save_item(self.id, &id, &peer)
    }

    // Writing.

    fn write_text(&mut self, text: Text) -> Result<()> {
        let state = self.group.chain.state();
        let member = self.group.chain.member(self.me.0);
        if state.dissolved || member.is_none_or(|member| member.role < state.permissions.write) {
            return Err(Error::NotAllowedInGroup);
        }
        let (expires_after_secs, temporary) = (state.expiry, state.temporary);
        let body = GroupBody::Text {
            text: text.clone(),
            expires_after_secs,
            temporary,
        };
        let (id, seq) = self.write(body)?;
        let others = self.group.peers.len();
        let message = MessageRecord {
            number: 0,
            author: self.me.0.clone(),
            delivery: Some(Delivery::Pending),
            received_by: Vec::new(),
            recipients: if self.is_small() { others } else { 0 },
            seq,
            sent_at_ms: self.now_ms,
            expires_at_ms: expires_after_secs.map(|secs| expiry(self.now_ms, secs)),
            text,
        };
        self.keep(id, message, temporary)
    }

    /// Stores a message, or leaves it in memory.
    fn keep(&mut self, id: MessageId, mut message: MessageRecord, temporary: bool) -> Result<()> {
        self.group.last_number += 1;
        message.number = self.group.last_number;
        if temporary {
            self.effects.push(Effect::Keep(id, message));
            return Ok(());
        }
        self.effects.push(Effect::Expires(message.expires_at_ms));
        self.records.save_item(self.id, &id, &message)
    }

    pub fn change(&mut self, action: Action) -> Result<SignedChange> {
        let account = self.records.account()?.account;
        let chain = &mut self.group.chain;
        let change = chain.propose(&account, self.server, self.me.0, action)?;
        // It is encrypted before settling, so that whoever is removed also learns it.
        self.write(GroupBody::Changes(vec![change.clone()]))?;
        self.settle()?;
        if matches!(&change.change.action, Action::Remove(name) if name != self.me.0) {
            self.rotate(false)?;
        }
        self.update_managers(true)?;
        Ok(change)
    }

    /// Lets someone in who agreed to it. `reader` is the key that they will read the
    /// mailbox with, and `one_time_keys` are to share among the members.
    ///
    /// The server has to know the reader before they get the welcome.
    pub fn admit(
        &mut self,
        username: &Username,
        keys: &IdentityKeys,
        reader: [u8; 32],
        one_time_keys: Vec<SignedKey>,
    ) -> Result<()> {
        let others: Vec<_> = self.group.peers.iter().map(|(n, _)| n.clone()).collect();
        self.change(Action::Add {
            username: username.clone(),
            keys: *keys,
        })?;
        self.group.new_readers.push((username.clone(), reader));
        let mut one_time_keys = one_time_keys.into_iter();
        let own = one_time_keys.next();
        let shared: Vec<_> = others.into_iter().zip(one_time_keys).collect();
        for part in 0..shared.len().div_ceil(MAX_NEWCOMER_KEYS).max(1) {
            let from = part * MAX_NEWCOMER_KEYS;
            let to = shared.len().min(from + MAX_NEWCOMER_KEYS);
            self.write(GroupBody::Newcomer {
                username: username.clone(),
                reader,
                keys: shared[from..to].to_vec(),
            })?;
        }
        self.meet(username, reader, own.as_ref())
    }

    /// What someone needs to enter, as the group is now.
    pub fn welcome(&self) -> Result<Welcome> {
        let mailbox = &self.group.mailbox;
        let mut readers = vec![(self.me.0.clone(), public_key_of(&mailbox.read_key))];
        for (name, id) in &self.group.peers {
            let peer: Option<Peer> = self.records.item(self.id, id)?;
            if let Some(reader) = peer.and_then(|peer| peer.reader) {
                readers.push((name.clone(), reader));
            }
        }
        let sealing_key = mailbox.sealing_keys.first().ok_or(Error::InvalidKey)?;
        Ok(Welcome {
            group: *self.group.chain.group(),
            mailbox: mailbox.id,
            permit: mailbox.permit.clone(),
            sealing_key: sealing_key.clone(),
            current: self.group.chain.snapshot().clone(),
            readers,
        })
    }

    /// Starts to deal with someone who was just added.
    fn meet(
        &mut self,
        username: &Username,
        reader: [u8; 32],
        key: Option<&SignedKey>,
    ) -> Result<()> {
        self.change_peer(username, |peer| {
            peer.reader.get_or_insert(reader);
        })?;
        match key {
            Some(key) => self.start_with(username, key),
            None => Ok(()),
        }
    }

    /// Starts a session with a one-time key of someone, unless there is one, and gives them
    /// the key of this account. A key that is not valid is ignored.
    fn start_with(&mut self, username: &Username, key: &SignedKey) -> Result<()> {
        let Some((id, mut peer)) = self.peer(username)? else {
            return Ok(());
        };
        let identity = VerifiedIdentity::of_member(self.server, username, &peer.keys);
        let Ok(key) = identity.verify_key(key) else {
            return Ok(());
        };
        if !peer.sessions.is_empty() {
            return Ok(());
        }
        let Ok(session) = session::start(&self.records.account()?.account, &key) else {
            return Ok(());
        };
        peer.add_session(session);
        self.records.save_item(self.id, &id, &peer)?;
        // They need a letter of the session to answer, even if nobody writes.
        self.renew_key();
        self.pay(username)
    }

    /// Gives someone what they had to get as soon as there was a session with them.
    fn pay(&mut self, username: &Username) -> Result<()> {
        let owed = |(name, _): &(Username, _)| name == username;
        if let Some(position) = self.group.owed_keys.iter().position(owed) {
            let (_, key) = self.group.owed_keys[position].clone();
            if self.write_to(username, GroupBody::Key(key))? {
                self.group.owed_keys.remove(position);
            }
        }
        if self.group.owed_access.contains(username) && self.give_access(username)? {
            self.group.owed_access.retain(|name| name != username);
        }
        Ok(())
    }

    /// Makes sure that there is a key that can still encrypt something.
    fn renew_key(&mut self) {
        let is_spent = |key: &OwnKey| key.is_spent(self.now_ms);
        if self.group.own_key.as_ref().is_none_or(is_spent) {
            let key = OwnKey::new(self.now_ms);
            let shared = SharedKey(key.share().to_vec());
            let names = self.group.peers.iter().map(|(name, _)| name);
            self.group.owed_keys = names.map(|name| (name.clone(), shared.clone())).collect();
            self.group.own_key = Some(key);
        }
    }

    /// Writes to everyone, after giving the key to whoever does not have it.
    pub fn write(&mut self, body: GroupBody) -> Result<(MessageId, u64)> {
        self.renew_key();
        for (username, _) in self.group.owed_keys.clone() {
            self.pay(&username)?;
        }

        // The server keeps the changes until everyone has them.
        let persistent = body.is_persistent();
        let expires_at_ms = match &body {
            GroupBody::Text {
                expires_after_secs, ..
            } => Some(expires_after_secs.map(|secs| expiry(self.now_ms, secs))),
            _ => None,
        };
        let envelope = self.envelope(None, body)?;
        let padded = envelope.encode().map_err(|_| Error::MessageTooLarge)?;
        let key = self.group.own_key.as_mut().ok_or(Error::NoSession)?;
        let ciphertext = key.encrypt(&padded)?;
        let outbox = Outbox {
            letter: self.letter(Encryption::Megolm, ciphertext),
            sealing_key: self.sealing_key(0)?,
            is_access: false,
            persistent,
            only: None,
            message: expires_at_ms.map(|at| (envelope.message_id, at)),
        };
        self.records.save_item(self.id, &random()?, &outbox)?;
        Ok((envelope.message_id, envelope.seq))
    }

    /// Writes to one member. Returns `false` if there is no session with them.
    pub fn write_to(&mut self, username: &Username, body: GroupBody) -> Result<bool> {
        let Some((id, mut peer)) = self.peer(username)? else {
            return Ok(false);
        };
        if peer.identity == Checked::Different {
            return Ok(false);
        }
        let is_access = matches!(body, GroupBody::Access { .. });
        let persistent = body.is_persistent();
        let envelope = self.envelope(Some(peer.keys.ed25519), body)?;
        let padded = envelope.encode().map_err(|_| Error::MessageTooLarge)?;
        let latest = peer.sessions.iter_mut().max_by_key(|s| s.priority());
        let Some(stored) = latest else {
            return Ok(false);
        };
        let message = match session::encrypt(&mut stored.session, &padded, Window::Control) {
            Ok(message) => message,
            Err(Error::SendWindowFull) => return Ok(false),
            Err(error) => return Err(error),
        };
        self.records.save_item(self.id, &id, &peer)?;
        let (olm_type, ciphertext) = message.to_parts();
        let encryption = if olm_type == 0 {
            Encryption::OlmFirst
        } else {
            Encryption::OlmNormal
        };
        let outbox = Outbox {
            letter: self.letter(encryption, ciphertext),
            // They do not have the new one yet if this letter tells it.
            sealing_key: self.sealing_key(usize::from(is_access))?,
            is_access,
            persistent,
            // If the reader is not known, everyone gets it but only one can open it.
            only: peer.reader,
            message: None,
        };
        self.records.save_item(self.id, &random()?, &outbox)?;
        Ok(true)
    }

    fn envelope(&mut self, recipient: Option<[u8; 32]>, body: GroupBody) -> Result<GroupEnvelope> {
        self.group.last_sent_seq += 1;
        Ok(GroupEnvelope {
            group: *self.group.chain.group(),
            sender: self.me.0.clone(),
            sender_ed25519: self.me.1.ed25519,
            recipient_ed25519: recipient,
            message_id: random()?,
            seq: self.group.last_sent_seq,
            sent_at_ms: self.now_ms,
            known: *self.group.chain.hash(),
            body,
        })
    }

    /// What to seal with: the current key is 0, and the one before is 1 if there is one.
    fn sealing_key(&self, age: usize) -> Result<[u8; 32]> {
        let keys = &self.group.mailbox.sealing_keys;
        let key = keys.get(age).or(keys.first()).ok_or(Error::InvalidKey)?;
        seal::public_key(key)
    }

    fn letter(&self, encryption: Encryption, ciphertext: Vec<u8>) -> GroupLetter {
        GroupLetter {
            author: self.me.0.clone(),
            encryption,
            ciphertext,
        }
    }

    // Reading.

    fn receive(&mut self, delivery_id: [u8; 16], sealed: &[u8]) -> Result<()> {
        let letter = match self.open(&delivery_id, sealed) {
            Some(letter) if letter.author == *self.me.0 => return Ok(()),
            Some(letter) => match self.read(&letter, false)? {
                Read::Done => return Ok(()),
                Read::Later => HeldLetter::Open(letter),
            },
            None if is_sealed_size(sealed.len()) => HeldLetter::Sealed(sealed.to_vec()),
            None => return Ok(()),
        };
        let since_ms = self.now_ms;
        self.hold(&delivery_id, &Held { letter, since_ms })
    }

    fn open(&self, delivery_id: &[u8; 16], sealed: &[u8]) -> Option<GroupLetter> {
        let mailbox = &self.group.mailbox;
        let place = Destination::Group(&mailbox.id);
        let mut keys = mailbox.sealing_keys.iter();
        keys.find_map(|key| seal::open(self.server, place, delivery_id, key, sealed))
    }

    fn hold(&mut self, delivery_id: &[u8; 16], letter: &Held) -> Result<()> {
        let held = self.records.items::<Held>(self.id)?;
        // Someone who only writes what nobody can read must not push out the others.
        let mut of_author = held.iter().filter(|(_, h)| h.author() == letter.author());
        let excess = if of_author.clone().count() >= MAX_HELD / 4 {
            of_author.next()
        } else if held.len() >= MAX_HELD {
            held.first()
        } else {
            None
        };
        if let Some((oldest, _)) = excess {
            self.records.delete_item::<Held>(self.id, oldest)?;
        }
        self.records.save_item(self.id, delivery_id, letter)
    }

    /// Tries again with what was waiting. The letters of `answered` are not held any more
    /// because of a change that is not known, since they already said what they know.
    pub fn retry(&mut self, answered: Option<&Username>) -> Result<()> {
        for (id, mut held) in self.records.items::<Held>(self.id)? {
            let is_old = self.now_ms.saturating_sub(held.since_ms) >= HOLD_MS;
            let judge = is_old || answered.is_some_and(|name| held.author() == Some(name));
            // Reading it may retry the rest, so it must not be there twice.
            if !self.records.delete_item::<Held>(self.id, &id)? {
                continue;
            }
            if let HeldLetter::Sealed(sealed) = &held.letter {
                match self.open(&id, sealed) {
                    Some(letter) if letter.author == *self.me.0 => continue,
                    Some(letter) => held.letter = HeldLetter::Open(letter),
                    None if is_old => continue,
                    None => {}
                }
            }
            let is_done = match &held.letter {
                HeldLetter::Open(letter) => matches!(self.read(letter, judge)?, Read::Done),
                HeldLetter::Sealed(_) => false,
            };
            if !is_done {
                self.records.save_item(self.id, &id, &held)?;
            }
        }
        Ok(())
    }

    /// With `judge`, it does not matter if the author knows changes that this account
    /// does not.
    fn read(&mut self, letter: &GroupLetter, judge: bool) -> Result<Read> {
        let author = &letter.author;
        let Some((id, mut peer)) = self.peer(author)? else {
            // They may have been added by a change that did not arrive yet.
            return Ok(if self.group.chain.was_removed(author) {
                Read::Done
            } else {
                Read::Later
            });
        };
        let is_direct = letter.encryption != Encryption::Megolm;
        let padded = if is_direct {
            self.decrypt_direct(&mut peer, letter)?
        } else {
            match peer.decrypt(&letter.ciphertext) {
                Decrypted::Yes(padded) => Some(padded),
                Decrypted::Never => None,
                Decrypted::OtherKey => {
                    self.ask_for_key(author)?;
                    return Ok(Read::Later);
                }
            }
        };
        let Some(padded) = padded else {
            return Ok(Read::Done);
        };
        let is_for = is_direct.then_some(self.me.1.ed25519);
        let envelope = GroupEnvelope::decode(&padded).ok().filter(|envelope| {
            envelope.group == *self.group.chain.group()
                && envelope.sender == *author
                && envelope.sender_ed25519 == peer.keys.ed25519
                && envelope.recipient_ed25519 == is_for
        });
        // The state before a change says nothing about the change itself.
        let depends = matches!(
            &envelope,
            Some(GroupEnvelope {
                body: GroupBody::Text { .. }
                    | GroupBody::Newcomer { .. }
                    | GroupBody::Access { .. }
                    | GroupBody::Delete { .. }
                    | GroupBody::Clear { .. },
                ..
            })
        );
        if let Some(envelope) = envelope.as_ref().filter(|_| depends && !judge)
            && !self.group.chain.knows(&envelope.known)
        {
            // What was read is not stored, so that it can be read again later.
            self.ask_for_changes(author)?;
            return Ok(Read::Later);
        }
        self.records.save_item(self.id, &id, &peer)?;
        if is_direct {
            // It may have started the session that was missing.
            self.pay(author)?;
        }
        if let Some(envelope) = envelope {
            self.obey(envelope)?;
        }
        Ok(Read::Done)
    }

    fn decrypt_direct(
        &self,
        peer: &mut Peer,
        letter: &GroupLetter,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let olm_type = usize::from(letter.encryption == Encryption::OlmNormal);
        let Ok(message) = OlmMessage::from_parts(olm_type, &letter.ciphertext) else {
            return Ok(None);
        };
        peer.session_clock += 1;
        for stored in &mut peer.sessions {
            let is_first = if let OlmMessage::PreKey(first) = &message {
                if first.session_id() != stored.session.session_id() {
                    continue;
                }
                true
            } else {
                false
            };
            match stored.session.decrypt(&message) {
                Ok(plaintext) => {
                    stored.mark_received(peer.session_clock);
                    return Ok(Some(plaintext.into()));
                }
                // It was read before. It must not start the same session again.
                Err(_) if is_first => return Ok(None),
                Err(_) => {}
            }
        }
        let OlmMessage::PreKey(first) = &message else {
            return Ok(None);
        };
        let mut account = self.records.account()?;
        let Some((session, plaintext)) = session::accept(&mut account.account, &peer.keys, first)
        else {
            return Ok(None);
        };
        self.records.save_account(&account)?;
        peer.add_session(session);
        if let Some(stored) = peer.sessions.last_mut() {
            stored.mark_received(peer.session_clock);
        }
        Ok(Some(plaintext))
    }

    fn ask_for_key(&mut self, username: &Username) -> Result<()> {
        let now_ms = self.now_ms;
        let Some((_, peer)) = self.peer(username)? else {
            return Ok(());
        };
        let is_recent = |asked: u64| now_ms.saturating_sub(asked) < ASK_INTERVAL_MS;
        if !peer.last_asked_ms.is_some_and(is_recent)
            && self.write_to(username, GroupBody::NeedKey)?
        {
            self.change_peer(username, |peer| peer.last_asked_ms = Some(now_ms))?;
        }
        Ok(())
    }

    /// Asks once for each state: if the answer did not help, the same one would not either.
    fn ask_for_changes(&mut self, username: &Username) -> Result<()> {
        let after = *self.group.chain.hash();
        let Some((_, peer)) = self.peer(username)? else {
            return Ok(());
        };
        if peer.asked_after != Some(after)
            && self.write_to(username, GroupBody::NeedChanges { after })?
        {
            self.change_peer(username, |peer| peer.asked_after = Some(after))?;
        }
        Ok(())
    }

    /// Carries out what a member wrote, if they may.
    fn obey(&mut self, envelope: GroupEnvelope) -> Result<()> {
        let sender = envelope.sender.clone();
        match envelope.body {
            GroupBody::Text {
                ref text,
                expires_after_secs,
                temporary,
            } => {
                let from = envelope.sent_at_ms.min(self.now_ms);
                let expires_at_ms = expires_after_secs.map(|secs| expiry(from, secs));
                let state = self.group.chain.state();
                let is_allowed = self
                    .group
                    .chain
                    .member(&sender)
                    .is_some_and(|member| member.role >= state.permissions.write);
                let is_over = expires_at_ms.is_some_and(|at| at <= self.now_ms);
                let id = envelope.message_id;
                // Another member may repeat the identifier of a message.
                let is_known = self.records.item::<MessageRecord>(self.id, &id)?.is_some();
                if state.dissolved || !is_allowed || is_known {
                    return Ok(());
                }
                let is_deleted = self.was_deleted(&sender, &id, envelope.seq)?;
                self.change_peer(&sender, |peer| {
                    peer.last_received_seq = peer.last_received_seq.max(envelope.seq);
                })?;
                self.owe_receipt(&sender, id)?;
                if is_over || is_deleted {
                    return Ok(());
                }
                if !temporary {
                    self.group.unread = self.group.unread.saturating_add(1);
                }
                let message = MessageRecord {
                    number: 0,
                    author: sender.clone(),
                    delivery: None,
                    received_by: Vec::new(),
                    recipients: 0,
                    seq: envelope.seq,
                    sent_at_ms: envelope.sent_at_ms,
                    expires_at_ms,
                    text: text.clone(),
                };
                self.keep(id, message, temporary)?;
                self.news.push(GroupNews::Message(sender));
            }
            GroupBody::Changes(changes) => self.follow(&sender, &changes)?,
            GroupBody::Newcomer {
                username,
                reader,
                keys,
            } => {
                let state = self.group.chain.state();
                let may_invite = self
                    .group
                    .chain
                    .member(&sender)
                    .is_some_and(|member| member.role >= state.permissions.invite);
                if may_invite {
                    let own = keys.iter().find(|(name, _)| name == self.me.0);
                    self.meet(&username, reader, own.map(|(_, key)| key))?;
                }
            }
            GroupBody::Key(key) => {
                if let Ok(key) = TheirKey::accept(&key.0) {
                    self.change_peer(&sender, |peer| peer.add_key(key))?;
                    self.retry(None)?;
                }
            }
            GroupBody::NeedKey => {
                self.renew_key();
                let is_owed = self.group.owed_keys.iter().any(|(name, _)| *name == sender);
                if let Some(key) = self.group.own_key.as_ref().filter(|_| !is_owed) {
                    let key = SharedKey(key.share().to_vec());
                    self.group.owed_keys.push((sender.clone(), key));
                }
                self.pay(&sender)?;
            }
            GroupBody::NeedChanges { after } => self.tell_changes(&sender, &after)?,
            GroupBody::Access {
                permit,
                sealing_key,
                manage_key,
            } => {
                let known = envelope.known == *self.group.chain.hash();
                self.take_access(&sender, permit, sealing_key, manage_key, known)?;
            }
            GroupBody::Delete { message_id } => {
                self.obey_delete(&sender, message_id, envelope.message_id)?;
            }
            GroupBody::Clear { up_to } => {
                self.obey_clear(&sender, &up_to, envelope.message_id)?;
            }
            GroupBody::Receipt { message_ids } => self.note_received(&sender, &message_ids)?,
            GroupBody::DeletionApplied { order_ids } => self.note_applied(&sender, &order_ids),
        }
        Ok(())
    }

    fn follow(&mut self, sender: &Username, changes: &[SignedChange]) -> Result<()> {
        let Some(first) = changes.first() else {
            return Ok(());
        };
        if self.group.chain.state().dissolved {
            return Ok(());
        }
        let previous = first.change.previous;
        let outcome = match self.group.chain.receive(self.server, changes) {
            Ok(outcome) => outcome,
            // They sent something that is not valid. It changes nothing.
            Err(
                Error::NotAllowedInGroup
                | Error::InvalidGroupChange
                | Error::InvalidKey
                | Error::GroupFull,
            ) => return Ok(()),
            Err(error) => return Err(error),
        };
        let mut lost = Vec::new();
        match outcome {
            Outcome::Known => {}
            Outcome::Extended => self.news.push(GroupNews::Changed),
            Outcome::Replaced(changes) => {
                self.news.push(GroupNews::Changed);
                lost = changes;
            }
            Outcome::Lost => self.tell_changes(sender, &previous)?,
            Outcome::Missing => self.ask_for_changes(sender)?,
            Outcome::Contradiction => self.news.push(GroupNews::Contradiction),
        }
        if self.group.chain.state().dissolved {
            return self.end(sender);
        }
        self.settle()?;
        if self.group.chain.member(self.me.0).is_none() {
            self.news.push(GroupNews::Removed);
            return self.close();
        }
        // Whoever removes someone takes care of the mailbox, but whoever leaves cannot.
        let left = changes.iter().map(|signed| &signed.change).any(|change| {
            change.action == Action::Remove(change.author.clone())
                && self.group.chain.member(&change.author).is_none()
        });
        self.update_managers(false)?;
        if left {
            self.rotate(true)?;
        }
        for signed in lost {
            if signed.change.author == *self.me.0 {
                match self.change(signed.change.action) {
                    // Someone else already did it, or it is no longer allowed.
                    Err(
                        Error::NotAllowedInGroup | Error::InvalidGroupChange | Error::GroupFull,
                    ) => {}
                    result => drop(result?),
                }
            }
        }
        self.retry(Some(sender))
    }

    /// Gives someone the changes that follow the one they know.
    fn tell_changes(&mut self, username: &Username, after: &[u8; 32]) -> Result<()> {
        let changes = self.group.chain.changes_after(after).to_vec();
        for part in changes.chunks(MAX_CHANGES_PER_MESSAGE) {
            self.write_to(username, GroupBody::Changes(part.to_vec()))?;
        }
        Ok(())
    }
}

impl Peer {
    fn add_session(&mut self, session: Session) {
        if self.sessions.len() >= MAX_SESSIONS {
            let oldest = (0..self.sessions.len()).min_by_key(|i| self.sessions[*i].priority());
            self.sessions.remove(oldest.unwrap_or(0));
        }
        self.session_clock += 1;
        self.sessions
            .push(StoredSession::new(session, self.session_clock));
    }

    fn add_key(&mut self, key: TheirKey) {
        // The same key given again would allow reading what was already read.
        if self.group_keys.iter().all(|known| known.id() != key.id()) {
            self.group_keys.insert(0, key);
            self.group_keys.truncate(MAX_KEYS);
        }
    }

    fn decrypt(&mut self, ciphertext: &[u8]) -> Decrypted {
        for key in &mut self.group_keys {
            match key.decrypt(ciphertext) {
                Decrypted::OtherKey => {}
                result => return result,
            }
        }
        Decrypted::OtherKey
    }
}
