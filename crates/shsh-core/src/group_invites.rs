//! How a contact enters a group. All of it goes through the chat between the two.
//!
//! 1. Someone who may invite says which group it is and who is in it.
//! 2. The contact accepts with the key to read with and one-time keys for the members.
//! 3. The one who invited adds them, tells the server, and only then gives the rest.

use serde::{Deserialize, Serialize};
use shsh_proto::{
    IdentityKeys, SignedKey,
    content::{Body, MAX_GROUP_KEYS, WELCOME_PART_LEN},
    group::{GroupId, GroupName, MAX_MEMBERS, Permissions},
    group_content::SharedKey,
    mailbox::Secret,
    names::Username,
};
use zeroize::Zeroizing;

use crate::{
    Error, Result,
    group_access::MailboxState,
    group_chat::{Welcome, in_group, join, public_key_of},
    profile::{Profile, send},
    store::{ContactRecord, Records},
    vault::random,
};

/// Invitations without an answer, in each direction.
const MAX_INVITATIONS: usize = 20;

#[derive(Serialize, Deserialize)]
pub(crate) struct Invitation {
    contact: Username,
    group: GroupId,
    name: GroupName,
    members: Vec<Username>,
    permissions: Permissions,
    step: Step,
}

#[derive(Serialize, Deserialize)]
enum Step {
    /// This account invited, and these are the one-time keys that came so far.
    Sent(Vec<SignedKey>),
    Received,
    /// This account accepted, and these are the parts of the welcome that came so far.
    Accepted {
        read_key: Secret,
        parts: Vec<Option<SharedKey>>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupInvitation {
    /// Who invited, or who was invited.
    pub contact: Username,
    pub group: GroupId,
    pub name: GroupName,
    pub members: Vec<Username>,
    pub permissions: Permissions,
    pub state: InvitationState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvitationState {
    Sent,
    Received,
    /// Accepted by this account. Whoever invited has to connect.
    Accepted,
}

impl Profile {
    pub fn invitations(&mut self) -> Result<Vec<GroupInvitation>> {
        let invitations = self.store.transaction(|records| records.invitations())?;
        Ok(invitations
            .into_iter()
            .map(|(_, invitation)| GroupInvitation {
                contact: invitation.contact,
                group: invitation.group,
                name: invitation.name,
                members: invitation.members,
                permissions: invitation.permissions,
                state: match invitation.step {
                    Step::Sent(_) => InvitationState::Sent,
                    Step::Received => InvitationState::Received,
                    Step::Accepted { .. } => InvitationState::Accepted,
                },
            })
            .collect())
    }

    /// Inviting again replaces the previous invitation, in case it was lost.
    pub fn invite_to_group(
        &mut self,
        group: &GroupId,
        contact: &Username,
        now_ms: u64,
    ) -> Result<()> {
        let me = (&self.username, &self.keys);
        self.store.transaction(|records| {
            let (contact_id, mut contact) = records.contact(contact)?;
            contact.check_can_write()?;
            let (_, record) = records.group(group)?;
            let state = record.chain.state();
            let role = record.chain.member(me.0).map(|member| member.role);
            let is_over = state.dissolved || record.mailbox.state == MailboxState::Closed;
            if is_over || role.is_none_or(|role| role < state.permissions.invite) {
                return Err(Error::NotAllowedInGroup);
            }
            if record.chain.member(&contact.username).is_some() {
                return Err(Error::AlreadyInGroup);
            }
            if state.members.len() >= MAX_MEMBERS {
                return Err(Error::GroupFull);
            }
            forget(records, group, &contact.username, |step| {
                matches!(step, Step::Sent(_))
            })?;
            check_room(records, |step| matches!(step, Step::Sent(_)))?;

            let members: Vec<_> = state.members.iter().map(|m| m.username.clone()).collect();
            let invitation = Invitation {
                contact: contact.username.clone(),
                group: *group,
                name: state.name.clone(),
                members: members.clone(),
                permissions: state.permissions,
                step: Step::Sent(Vec::new()),
            };
            records.insert_invitation(&invitation)?;
            let body = Body::GroupInvite {
                group: *group,
                name: invitation.name,
                members,
                permissions: invitation.permissions,
            };
            send(records, me, (contact_id, &mut contact), body, now_ms).map(drop)
        })
    }

    pub fn accept_invitation(
        &mut self,
        group: &GroupId,
        contact: &Username,
        now_ms: u64,
    ) -> Result<()> {
        let members = self
            .invitations()?
            .into_iter()
            .find(|i| i.group == *group && i.contact == *contact)
            .filter(|i| i.state == InvitationState::Received)
            .ok_or(Error::UnknownInvitation)?
            .members;
        // Others may enter before this account, and they need one too.
        let wanted = (members.len() + MAX_INVITATIONS).min(MAX_MEMBERS);
        let mut keys = Vec::new();
        while keys.len() < wanted {
            let missing = (wanted - keys.len()).min(MAX_GROUP_KEYS);
            keys.extend(self.generate_one_time_keys(missing)?);
        }
        let me = (&self.username, &self.keys);
        self.store.transaction(|records| {
            let (contact_id, mut from) = records.contact(contact)?;
            from.check_can_write()?;
            let (id, mut invitation) = find(records, group, contact, |step| {
                matches!(step, Step::Received)
            })?
            .ok_or(Error::UnknownInvitation)?;
            let read_key = Secret(random()?);
            let reader = public_key_of(&read_key);
            for part in keys.chunks(MAX_GROUP_KEYS) {
                let body = Body::GroupKeys {
                    group: *group,
                    keys: part.to_vec(),
                };
                send(records, me, (contact_id, &mut from), body, now_ms)?;
            }
            let body = Body::GroupAccept {
                group: *group,
                reader,
            };
            send(records, me, (contact_id, &mut from), body, now_ms)?;
            invitation.step = Step::Accepted {
                read_key,
                parts: Vec::new(),
            };
            records.save_invitation(id, &invitation)
        })
    }

    pub fn decline_invitation(
        &mut self,
        group: &GroupId,
        contact: &Username,
        now_ms: u64,
    ) -> Result<()> {
        let me = (&self.username, &self.keys);
        self.store.transaction(|records| {
            let (contact_id, mut from) = records.contact(contact)?;
            let was_there = forget(records, group, contact, |step| {
                matches!(step, Step::Received)
            })?;
            if !was_there {
                return Err(Error::UnknownInvitation);
            }
            if from.check_can_write().is_ok() {
                let body = Body::GroupDecline { group: *group };
                send(records, me, (contact_id, &mut from), body, now_ms)?;
            }
            Ok(())
        })
    }

    /// Call it when the server confirms that it knows a new reader. It gives them the
    /// welcome, which is as late as possible so that they miss no change.
    pub fn reader_added(&mut self, group: &GroupId, reader: &[u8; 32], now_ms: u64) -> Result<()> {
        let server = self.server().clone();
        let me = (&self.username, &self.keys);
        self.store.transaction(|records| {
            let added = in_group(records, &server, me, group, now_ms, |work| {
                let mut readers = work.group.new_readers.iter();
                let Some(position) = readers.position(|(_, key)| key == reader) else {
                    return Ok(None);
                };
                let (username, _) = work.group.new_readers.remove(position);
                Ok(Some((username, work.welcome()?)))
            })?;
            let Some((username, welcome)) = added else {
                return Ok(());
            };
            let (contact_id, mut contact) = records.contact(&username)?;
            let bytes = postcard::to_allocvec(&welcome).map_err(|_| Error::Encryption)?;
            let bytes = Zeroizing::new(bytes);
            let parts = bytes.chunks(WELCOME_PART_LEN);
            let count = u8::try_from(parts.len()).map_err(|_| Error::MessageTooLarge)?;
            for (part, bytes) in (0..count).zip(parts) {
                let body = Body::GroupWelcome {
                    group: *group,
                    part,
                    parts: count,
                    bytes: SharedKey(bytes.to_vec()),
                };
                match send(records, me, (contact_id, &mut contact), body, now_ms) {
                    Ok(_) => {}
                    // They can be removed and invited again.
                    Err(Error::SendWindowFull | Error::NoSession) => break,
                    Err(error) => return Err(error),
                }
            }
            Ok(())
        })
    }
}

fn find(
    records: &Records<'_>,
    group: &GroupId,
    contact: &Username,
    is_wanted: impl Fn(&Step) -> bool,
) -> Result<Option<(i64, Invitation)>> {
    let mut invitations = records.invitations()?.into_iter();
    Ok(invitations.find(|(_, invitation)| {
        invitation.group == *group && invitation.contact == *contact && is_wanted(&invitation.step)
    }))
}

/// Returns whether it was there.
fn forget(
    records: &Records<'_>,
    group: &GroupId,
    contact: &Username,
    is_wanted: impl Fn(&Step) -> bool,
) -> Result<bool> {
    let found = find(records, group, contact, is_wanted)?;
    if let Some((id, _)) = &found {
        records.delete_invitation(*id)?;
    }
    Ok(found.is_some())
}

fn check_room(records: &Records<'_>, is_wanted: impl Fn(&Step) -> bool) -> Result<()> {
    let invitations = records.invitations()?;
    if invitations
        .iter()
        .filter(|(_, i)| is_wanted(&i.step))
        .count()
        >= MAX_INVITATIONS
    {
        return Err(Error::TooManyInvitations);
    }
    Ok(())
}

/// Whether what a contact sent cannot be done, as opposed to a local problem.
fn is_their_fault(error: &Error) -> bool {
    matches!(
        error,
        Error::UnknownGroup
            | Error::NotAllowedInGroup
            | Error::InvalidGroupChange
            | Error::GroupFull
            | Error::InvalidKey
            | Error::TooManyInvitations
    )
}

/// Carries out what a contact says about an invitation. Returns `false` if it was not
/// expected or was useless, which at most ends the invitation.
pub(crate) fn obey_invitation(
    records: &Records<'_>,
    me: (&Username, &IdentityKeys),
    (_, contact): (i64, &mut ContactRecord),
    body: &Body,
    now_ms: u64,
) -> Result<bool> {
    match carry_out(records, me, contact, body, now_ms) {
        Err(error) if is_their_fault(&error) => Ok(false),
        result => result,
    }
}

fn carry_out(
    records: &Records<'_>,
    me: (&Username, &IdentityKeys),
    contact: &ContactRecord,
    body: &Body,
    now_ms: u64,
) -> Result<bool> {
    let name = &contact.username;
    let is_sent = |step: &Step| matches!(step, Step::Sent(_));
    match body {
        Body::GroupInvite {
            group,
            name: group_name,
            members,
            permissions,
        } => {
            // They may invite again if the answer or the welcome was lost.
            forget(records, group, name, |step| !matches!(step, Step::Sent(_)))?;
            let is_member = match records.group(group) {
                Ok((_, record)) => record.mailbox.state != MailboxState::Closed,
                Err(Error::UnknownGroup) => false,
                Err(error) => return Err(error),
            };
            if is_member || !members.contains(name) || members.contains(me.0) {
                return Ok(false);
            }
            check_room(records, |step| !matches!(step, Step::Sent(_)))?;
            records.insert_invitation(&Invitation {
                contact: name.clone(),
                group: *group,
                name: group_name.clone(),
                members: members.clone(),
                permissions: *permissions,
                step: Step::Received,
            })?;
            Ok(true)
        }
        Body::GroupDecline { group } => forget(records, group, name, is_sent),
        Body::GroupKeys { group, keys } => {
            let Some((id, mut invitation)) = find(records, group, name, is_sent)? else {
                return Ok(false);
            };
            if let Step::Sent(known) = &mut invitation.step {
                known.extend_from_slice(keys);
                known.truncate(MAX_MEMBERS);
            }
            records.save_invitation(id, &invitation)?;
            Ok(true)
        }
        Body::GroupAccept { group, reader } => {
            let Some((id, invitation)) = find(records, group, name, is_sent)? else {
                return Ok(false);
            };
            records.delete_invitation(id)?;
            let Step::Sent(keys) = invitation.step else {
                return Ok(false);
            };
            let server = records.account()?.server;
            in_group(records, &server, me, group, now_ms, |work| {
                work.admit(name, &contact.keys, *reader, keys)
            })?;
            Ok(true)
        }
        Body::GroupWelcome {
            group,
            part,
            parts: count,
            bytes,
        } => {
            let is_accepted = |step: &Step| matches!(step, Step::Accepted { .. });
            let Some((id, mut invitation)) = find(records, group, name, is_accepted)? else {
                return Ok(false);
            };
            let Step::Accepted { read_key, parts } = &mut invitation.step else {
                return Ok(false);
            };
            parts.resize(usize::from(*count), None);
            if let Some(place) = parts.get_mut(usize::from(*part)) {
                *place = Some(bytes.clone());
            }
            if parts.iter().any(Option::is_none) {
                records.save_invitation(id, &invitation)?;
                return Ok(true);
            }
            records.delete_invitation(id)?;
            let bytes: Vec<u8> = parts.iter().flatten().flat_map(|p| p.0.clone()).collect();
            let bytes = Zeroizing::new(bytes);
            let welcome: Welcome =
                postcard::from_bytes(&bytes).map_err(|_| Error::InvalidGroupChange)?;
            if welcome.group != *group {
                return Err(Error::InvalidGroupChange);
            }
            let server = records.account()?.server;
            join(records, &server, me, welcome, read_key.clone(), now_ms)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}
