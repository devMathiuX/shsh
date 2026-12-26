//! Who can use the mailbox of a group, and what the server has to be told about it.
//!
//! The server knows no roles. It obeys whoever has the manage key, which only the owner
//! and the admins get. When someone leaves, one of them replaces everything that person
//! knew.

use serde::{Deserialize, Serialize};
use shsh_proto::{
    content::MessageId,
    group::{Action, GroupId, Role},
    group_content::GroupBody,
    mailbox::{MailboxId, Secret},
    names::Username,
    transport::ClientMessage,
};
use vodozemac::Ed25519SecretKey;

use crate::{
    Error, Result,
    group_chat::{GroupOutgoing, Outbox, Peer, Work, public_key_of},
    group_mailbox::{GroupPurpose, sign_group_challenge},
    mailbox::hash_permit,
    profile::Profile,
    seal,
    vault::random,
};

/// Previous sealing keys that still open what was on its way.
const MAX_SEALING_KEYS: usize = 4;
/// How long the person who was removed has to find out from the group itself.
const FAREWELL_MS: u64 = 60_000;

/// How far this account went with the mailbox of a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MailboxState {
    /// This account created the group and the server does not know it yet.
    New,
    Open,
    /// This account left, and the server did not confirm that it knows it.
    Leaving,
    /// There is nothing else to read or to write.
    Closed,
}

/// The next permit and keys. They are stored before the server knows them, because its
/// answer may be lost.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Rotation {
    permit: Secret,
    sealing_key: Secret,
    /// Only if someone who had the current one should not have it.
    manage_key: Option<Secret>,
    /// Whether any admin could do it, because the person left on their own.
    is_shared: bool,
    since_ms: u64,
    /// Whether the server may already have the new manage key.
    use_new: bool,
    /// Whether the server was asked for it. From then on it cannot change.
    sent: bool,
    /// Whether someone else left after that, so another one has to follow.
    again: bool,
    /// Whether the one that follows has to replace the manage key.
    again_manage: bool,
}

/// What the server needs for a group. Each thing goes in a connection of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupNeeds {
    pub group: GroupId,
    pub mailbox: MailboxId,
    pub state: MailboxState,
    /// Whether there is something to write, or a reader to add.
    pub write: bool,
    /// Whether the readers and the permit have to be replaced.
    pub update: bool,
    /// Whether the others could already be told that this account is leaving.
    pub leave: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GroupAccess {
    Create,
    Open,
    Leave,
    Update,
}

/// Something to do in a connection to write to a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GroupWrite {
    /// Call [`Profile::reader_added`] after it.
    AddReader {
        mailbox: MailboxId,
        permit: Secret,
        reader: [u8; 32],
    },
    /// Call [`Profile::mark_group_accepted`] after it.
    Letter(GroupOutgoing),
}

impl Profile {
    /// What each group needs from the server now.
    pub fn group_needs(&mut self, now_ms: u64) -> Result<Vec<GroupNeeds>> {
        self.store.transaction(|records| {
            let groups = records.groups()?.into_iter();
            groups
                .map(|(id, group)| {
                    let state = group.mailbox.state;
                    let is_open = matches!(state, MailboxState::Open | MailboxState::Leaving);
                    let has_letters = records.has_items::<Outbox>(id)?;
                    let mut knows_readers = true;
                    let peers = group.peers.iter().filter(|_| group.rotation.is_some());
                    for (_, peer) in peers {
                        let peer: Option<Peer> = records.item(id, peer)?;
                        knows_readers &= peer.is_some_and(|peer| peer.reader.is_some());
                    }
                    let dissolved = group.chain.state().dissolved;
                    let update = group.rotation.as_ref().is_some_and(|rotation| {
                        let waited = now_ms.saturating_sub(rotation.since_ms) >= FAREWELL_MS;
                        // Whoever is not in the list loses the access.
                        // Once it was asked for, the letters may need the new permit.
                        knows_readers && (waited || rotation.sent || !has_letters)
                    });
                    // The key to read the farewell may have to wait for the first letter of
                    // someone, if this account has just entered.
                    let waited = now_ms.saturating_sub(group.left_at_ms) >= FAREWELL_MS;
                    let is_told = if dissolved {
                        // Nobody else will change what gives access.
                        waited || group.rotation.is_none()
                    } else {
                        waited || group.owed_keys.is_empty()
                    };
                    let leave = !has_letters && is_told;
                    Ok(GroupNeeds {
                        group: *group.chain.group(),
                        mailbox: group.mailbox.id,
                        state,
                        write: is_open && (has_letters || !group.new_readers.is_empty()),
                        update: is_open && update,
                        leave: state == MailboxState::Leaving && leave,
                    })
                })
                .collect()
        })
    }

    /// Whether the server has nothing left of this account in any group.
    pub fn is_out_of_groups(&mut self) -> Result<bool> {
        self.store.transaction(|records| {
            let groups = records.groups()?;
            let mut states = groups.iter().map(|(_, group)| group.mailbox.state);
            Ok(states.all(|state| state == MailboxState::Closed))
        })
    }

    /// The answer to the greeting of the server for each thing.
    pub fn group_access(
        &mut self,
        group: &GroupId,
        access: GroupAccess,
        challenge: &[u8; 32],
    ) -> Result<ClientMessage> {
        let server = self.server().clone();
        self.in_group(group, 0, |work| {
            if access == GroupAccess::Update
                && let Some(rotation) = &mut work.group.rotation
            {
                rotation.sent = true;
            }
            let mailbox = &work.group.mailbox;
            let id = mailbox.id;
            let reader = public_key_of(&mailbox.read_key);
            let sign = |key: &Secret, purpose| {
                let key = Ed25519SecretKey::from_slice(&key.0);
                sign_group_challenge(&server, &id, &key, purpose, challenge)
            };
            let manage_key = mailbox.manage_key.as_ref();
            Ok(match access {
                GroupAccess::Create => {
                    let manage_key = manage_key.ok_or(Error::NotAllowedInGroup)?;
                    let permit_hash = hash_permit(&mailbox.permit);
                    let purpose = GroupPurpose::Create {
                        reader: &reader,
                        permit_hash: &permit_hash,
                    };
                    ClientMessage::CreateGroup {
                        group: id,
                        manage_key: public_key_of(manage_key),
                        reader,
                        permit_hash,
                        challenge_signature: sign(manage_key, purpose)?,
                    }
                }
                GroupAccess::Open => ClientMessage::OpenGroup {
                    group: id,
                    reader,
                    challenge_signature: sign(&mailbox.read_key, GroupPurpose::Open)?,
                },
                GroupAccess::Leave => ClientMessage::LeaveGroup {
                    group: id,
                    reader,
                    challenge_signature: sign(&mailbox.read_key, GroupPurpose::Leave)?,
                },
                GroupAccess::Update => {
                    let rotation = work.group.rotation.as_ref();
                    let rotation = rotation.ok_or(Error::NotAllowedInGroup)?;
                    let current = manage_key.ok_or(Error::NotAllowedInGroup)?;
                    let next = rotation.manage_key.as_ref().unwrap_or(current);
                    let readers: Vec<_> = work.welcome()?.readers;
                    let readers: Vec<_> = readers.into_iter().map(|(_, key)| key).collect();
                    let permit_hash = hash_permit(&rotation.permit);
                    let manage_key = public_key_of(next);
                    let purpose = GroupPurpose::Update {
                        readers: &readers,
                        permit_hash: &permit_hash,
                        manage_key: &manage_key,
                    };
                    let signer = if rotation.use_new { next } else { current };
                    ClientMessage::UpdateGroup {
                        group: id,
                        challenge_signature: sign(signer, purpose)?,
                        readers,
                        permit_hash,
                        manage_key,
                    }
                }
            })
        })
    }

    /// Call it when the server confirms that it has the mailbox of a new group.
    pub fn mark_group_created(&mut self, group: &GroupId) -> Result<()> {
        self.in_group(group, 0, |work| {
            if work.group.mailbox.state == MailboxState::New {
                work.group.mailbox.state = MailboxState::Open;
            }
            Ok(())
        })
    }

    /// Call it when the server says that this account is not a reader, or confirms it.
    ///
    /// Returns whether this account still expected to be in.
    pub fn mark_group_closed(&mut self, group: &GroupId) -> Result<bool> {
        self.in_group(group, 0, |work| {
            let was_in = work.group.mailbox.state == MailboxState::Open;
            work.close()?;
            if work.group.chain.state().dissolved {
                work.records.delete_group(work.id)?;
            }
            Ok(was_in)
        })
    }

    /// Call it when the server confirms the new readers and permit.
    pub fn mark_group_updated(&mut self, group: &GroupId, now_ms: u64) -> Result<()> {
        self.in_group(group, now_ms, |work| work.finish_rotation())
    }

    /// Call it when the server does not accept the signature of an update. The answer to
    /// one that it had accepted may have been lost.
    pub fn note_update_refused(&mut self, group: &GroupId) -> Result<()> {
        self.in_group(group, 0, |work| {
            if let Some(rotation) = &mut work.group.rotation {
                rotation.use_new = rotation.manage_key.is_some() && !rotation.use_new;
            }
            Ok(())
        })
    }

    /// The oldest thing to write, one at a time, so that everything arrives in order.
    pub fn next_group_write(&mut self, group: &GroupId) -> Result<Option<GroupWrite>> {
        let (mailbox, new_reader) = self.in_group(group, 0, |work| {
            let new_reader = work.group.new_readers.first().cloned();
            Ok((work.group.mailbox.clone(), new_reader))
        })?;
        if let Some((_, reader)) = new_reader {
            return Ok(Some(GroupWrite::AddReader {
                mailbox: mailbox.id,
                permit: mailbox.permit,
                reader,
            }));
        }
        let mut letters = self.pending_for_group(group)?.into_iter();
        Ok(letters.next().map(GroupWrite::Letter))
    }

    /// Whether a group is still entered with `permit`, as far as this account knows.
    pub fn is_group_permit(&mut self, group: &GroupId, permit: &Secret) -> Result<bool> {
        self.in_group(group, 0, |work| Ok(work.group.mailbox.permit == *permit))
    }

    /// Gives up on a letter whose reader is no longer in the group.
    pub fn drop_group_letter(&mut self, group: &GroupId, id: &MessageId) -> Result<()> {
        self.in_group(group, 0, |work| {
            work.records.delete_item::<Outbox>(work.id, id).map(drop)
        })
    }

    /// The owner has to give the group to someone else first.
    pub fn leave_group(&mut self, group: &GroupId, now_ms: u64) -> Result<()> {
        self.in_group(group, now_ms, |work| {
            work.change(Action::Remove(work.me.0.clone()))?;
            work.group.start_leaving(now_ms);
            Ok(())
        })
    }
}

impl Work<'_, '_> {
    fn is_admin(&self, username: &Username) -> bool {
        let member = self.group.chain.member(username);
        member.is_some_and(|member| member.role >= Role::Admin)
    }

    /// Notes who should have the manage key. With `is_author`, the change that brought
    /// this is of this account, which then takes care of what it means for the mailbox.
    pub fn update_managers(&mut self, is_author: bool) -> Result<()> {
        let names = self.group.peers.iter().map(|(name, _)| name);
        let managers: Vec<_> = names.filter(|name| self.is_admin(name)).cloned().collect();
        let before = std::mem::replace(&mut self.group.managers, managers.clone());
        if is_author {
            for name in managers.iter().filter(|name| !before.contains(name)) {
                self.group.owed_access.push(name.clone());
                if self.give_access(name)? {
                    self.group.owed_access.retain(|owed| owed != name);
                }
            }
        }
        let lost = before.iter().any(|name| !managers.contains(name));
        if lost && self.group.mailbox.manage_key.is_some() {
            if let Some(rotation) = &mut self.group.rotation {
                rotation.renew_manage_key()?;
            }
            if is_author {
                self.rotate(false)?;
                if let Some(rotation) = &mut self.group.rotation {
                    rotation.renew_manage_key()?;
                }
            }
        }
        if !self.is_admin(self.me.0) {
            self.group.mailbox.manage_key = None;
            self.group.rotation = None;
        }
        Ok(())
    }

    /// Prepares everything that has to be replaced after someone is out.
    pub fn rotate(&mut self, is_shared: bool) -> Result<()> {
        if self.group.mailbox.manage_key.is_none() || !self.is_admin(self.me.0) {
            return Ok(());
        }
        if let Some(rotation) = &mut self.group.rotation {
            rotation.again |= rotation.sent;
            rotation.is_shared &= is_shared;
            return Ok(());
        }
        self.group.rotation = Some(Rotation {
            permit: Secret(random()?),
            sealing_key: seal::generate().0,
            manage_key: None,
            is_shared,
            since_ms: self.now_ms,
            use_new: false,
            sent: false,
            again: false,
            again_manage: false,
        });
        Ok(())
    }

    fn finish_rotation(&mut self) -> Result<()> {
        let Some(rotation) = self.group.rotation.take() else {
            return Ok(());
        };
        let mailbox = &mut self.group.mailbox;
        mailbox.permit = rotation.permit;
        mailbox.sealing_keys.insert(0, rotation.sealing_key);
        mailbox.sealing_keys.truncate(MAX_SEALING_KEYS);
        if let Some(manage_key) = rotation.manage_key {
            mailbox.manage_key = Some(manage_key);
        }
        if self.group.chain.state().dissolved {
            // Nobody has to write any more.
            return Ok(());
        }
        let names: Vec<_> = self.group.peers.iter().map(|(n, _)| n.clone()).collect();
        self.group.owed_access = Vec::new();
        for name in names {
            if !self.give_access(&name)? {
                self.group.owed_access.push(name);
            }
        }
        if rotation.again {
            self.rotate(rotation.is_shared)?;
            if let Some(next) = self.group.rotation.as_mut()
                && rotation.again_manage
            {
                next.renew_manage_key()?;
            }
        }
        Ok(())
    }

    /// Returns `false` if there is no session with them.
    pub fn give_access(&mut self, username: &Username) -> Result<bool> {
        let mailbox = &self.group.mailbox;
        let sealing_key = mailbox.sealing_keys.first().ok_or(Error::InvalidKey)?;
        let manage_key = mailbox.manage_key.as_ref();
        let body = GroupBody::Access {
            permit: mailbox.permit.clone(),
            sealing_key: sealing_key.clone(),
            manage_key: manage_key.filter(|_| self.is_admin(username)).cloned(),
        };
        self.write_to(username, body)
    }

    /// Uses what an admin says from now on. `is_current` is whether they knew the same
    /// members as this account.
    pub fn take_access(
        &mut self,
        sender: &Username,
        permit: Secret,
        sealing_key: Secret,
        manage_key: Option<Secret>,
        is_current: bool,
    ) -> Result<()> {
        if !self.is_admin(sender) || seal::public_key(&sealing_key).is_err() {
            return Ok(());
        }
        let is_admin = self.is_admin(self.me.0);
        let mailbox = &mut self.group.mailbox;
        mailbox.permit = permit;
        if !mailbox.sealing_keys.contains(&sealing_key) {
            mailbox.sealing_keys.insert(0, sealing_key);
            mailbox.sealing_keys.truncate(MAX_SEALING_KEYS);
        }
        if manage_key.is_some() && is_admin {
            mailbox.manage_key = manage_key;
        }
        // What this account was going to say about it is older.
        self.group.owed_access.clear();
        for (id, letter) in self.records.items::<Outbox>(self.id)? {
            if letter.is_access {
                self.records.delete_item::<Outbox>(self.id, &id)?;
            }
        }
        if is_current {
            let is_needless = |rotation: &mut Rotation| rotation.is_shared && !rotation.sent;
            self.group.rotation.take_if(is_needless);
        }
        self.retry(None)
    }

    /// Forgets everything that was needed to read and write, but not what was read.
    pub fn close(&mut self) -> Result<()> {
        self.group.mailbox.state = MailboxState::Closed;
        self.group.mailbox.manage_key = None;
        self.group.rotation = None;
        self.group.new_readers.clear();
        self.group.owed_access.clear();
        self.forget_everyone()
    }
}

impl Rotation {
    fn renew_manage_key(&mut self) -> Result<()> {
        if self.sent {
            self.again = true;
            self.again_manage = true;
        } else if self.manage_key.is_none() {
            self.manage_key = Some(Secret(random()?));
        }
        Ok(())
    }
}
