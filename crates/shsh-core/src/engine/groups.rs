//! What the engine does for groups.

use shsh_proto::{
    content::Text,
    group::{Action as GroupAction, GroupId, GroupName},
    transport::{ClientMessage, ErrorCode, ServerMessage},
};

use super::*;
use crate::{
    group_access::{GroupWrite, MailboxState},
    group_deletion::ClearGroup,
};

/// How often to look at the letters that wait and at the members who did not connect.
const CHECK_INTERVAL_MS: u64 = 60_000;

/// Why nothing is written to a group for a while.
pub(super) struct Hold {
    pub until_ms: u64,
    /// Whether the permit was not valid, so there may be another in the next letters.
    is_stale: bool,
}

pub(super) struct Refusal {
    pub code: ErrorCode,
    pub until_ms: u64,
    pub least_ms: u64,
}

impl Engine {
    // What a person can ask for.

    pub fn create_group(&mut self, name: GroupName, now_ms: u64) -> Result<GroupId> {
        let group = self.profile.create_group(name)?;
        self.events.push_back(Event::GroupsChanged);
        self.advance(now_ms)?;
        Ok(group)
    }

    pub fn send_group_text(&mut self, group: &GroupId, text: Text, now_ms: u64) -> Result<()> {
        self.profile.send_group_text(group, text, now_ms)?;
        self.events.push_back(Event::GroupMessagesChanged(*group));
        // Someone is waiting for it, so it does not wait for its turn.
        self.hurry(&Goal::GroupWriter(*group));
        self.advance(now_ms)
    }

    pub fn change_group(
        &mut self,
        group: &GroupId,
        action: GroupAction,
        now_ms: u64,
    ) -> Result<()> {
        self.profile.change_group(group, action, now_ms)?;
        self.events.push_back(Event::GroupsChanged);
        self.advance(now_ms)
    }

    pub fn invite_to_group(
        &mut self,
        group: &GroupId,
        contact: &Username,
        now_ms: u64,
    ) -> Result<()> {
        self.profile.invite_to_group(group, contact, now_ms)?;
        self.events.push_back(Event::GroupsChanged);
        self.advance(now_ms)
    }

    pub fn accept_invitation(
        &mut self,
        group: &GroupId,
        contact: &Username,
        now_ms: u64,
    ) -> Result<()> {
        self.profile.accept_invitation(group, contact, now_ms)?;
        self.events.push_back(Event::GroupsChanged);
        self.advance(now_ms)
    }

    pub fn decline_invitation(
        &mut self,
        group: &GroupId,
        contact: &Username,
        now_ms: u64,
    ) -> Result<()> {
        self.profile.decline_invitation(group, contact, now_ms)?;
        self.events.push_back(Event::GroupsChanged);
        self.advance(now_ms)
    }

    pub fn leave_group(&mut self, group: &GroupId, now_ms: u64) -> Result<()> {
        self.profile.leave_group(group, now_ms)?;
        self.events.push_back(Event::GroupsChanged);
        self.advance(now_ms)
    }

    pub fn delete_group_message(
        &mut self,
        group: &GroupId,
        id: &MessageId,
        now_ms: u64,
    ) -> Result<Deleted> {
        let deleted = self.profile.delete_group_message(group, id, now_ms)?;
        self.events.push_back(Event::GroupMessagesChanged(*group));
        self.advance(now_ms)?;
        Ok(deleted)
    }

    pub fn clear_group(
        &mut self,
        group: &GroupId,
        what: ClearGroup,
        now_ms: u64,
    ) -> Result<Deleted> {
        let deleted = self.profile.clear_group(group, what, now_ms)?;
        self.events.push_back(Event::GroupMessagesChanged(*group));
        self.advance(now_ms)?;
        Ok(deleted)
    }

    /// See [`Profile::clear_every_group`].
    pub fn clear_every_group(&mut self, now_ms: u64) -> Result<usize> {
        let partly = self.profile.clear_every_group(now_ms)?;
        for group in self.profile.groups()? {
            let changed = Event::GroupMessagesChanged(*group.chain.group());
            self.events.push_back(changed);
        }
        self.advance(now_ms)?;
        Ok(partly)
    }

    /// See [`Profile::forget_group`].
    pub fn forget_group(&mut self, group: &GroupId, now_ms: u64) -> Result<()> {
        self.profile.forget_group(group)?;
        self.leave_links(group);
        self.events.push_back(Event::GroupsChanged);
        self.advance(now_ms)
    }

    /// See [`Profile::dissolve_group`]. If there is no connection, it goes on later.
    pub fn dissolve_group(&mut self, group: &GroupId, now_ms: u64) -> Result<()> {
        self.profile.dissolve_group(group, now_ms)?;
        self.events.push_back(Event::GroupsChanged);
        self.hurry(&Goal::GroupWriter(*group));
        self.advance(now_ms)
    }

    // Which connections there are.

    pub(super) fn group_goals(&mut self, now_ms: u64) -> Result<Vec<Goal>> {
        let mut goals = Vec::new();
        for needs in self.profile.group_needs(now_ms)? {
            let group = needs.group;
            let access = match needs.state {
                MailboxState::New => GroupAccess::Create,
                MailboxState::Open => GroupAccess::Open,
                // The others have to know it before.
                MailboxState::Leaving if needs.leave => GroupAccess::Leave,
                MailboxState::Leaving => GroupAccess::Open,
                MailboxState::Closed => continue,
            };
            goals.push(Goal::Group(group, access));
            if needs.write && !self.held_groups.contains_key(&group) {
                goals.push(Goal::GroupWriter(group));
            }
            if needs.update {
                goals.push(Goal::Group(group, GroupAccess::Update));
            }
        }
        Ok(goals)
    }

    /// Tries again with what waits, and asks the server about members when it is time.
    pub(super) fn check_groups(&mut self, now_ms: u64) -> Result<()> {
        if self.stopped || now_ms < self.check_groups_at_ms {
            return Ok(());
        }
        self.check_groups_at_ms = now_ms.saturating_add(CHECK_INTERVAL_MS);
        for group in self.profile.groups()? {
            let is_waiting = !group.waiting_for.is_empty() || group.has_sealed;
            let group = *group.chain.group();
            if is_waiting {
                let news = self.profile.retry_group(&group, now_ms)?;
                self.tell(&group, news);
            }
        }
        for username in self.profile.members_to_check(now_ms)? {
            if !self.refused_claims.contains(&username) {
                self.lookups.entry(username).or_default().check = true;
            }
        }
        for username in self.profile.members_to_meet(now_ms)? {
            let asked = self
                .lookups
                .get(&username)
                .is_some_and(|l| l.claim.is_some());
            if !asked && !self.refused_claims.contains(&username) {
                self.claim(&username, Claim::Member);
            }
        }
        Ok(())
    }

    /// Closes a connection that already did the only thing it was for.
    fn end(&mut self, link: LinkId, goal: &Goal) {
        self.plans.remove(goal);
        if self.links.remove(&link).is_some() {
            self.actions.push_back(Action::Close(link));
        }
    }

    /// Closes everything about a group that is over.
    fn leave_links(&mut self, group: &GroupId) {
        let is_of =
            |goal: &Goal| matches!(goal, Goal::Group(of, _) | Goal::GroupWriter(of) if of == group);
        let goals: Vec<_> = self.plans.keys().filter(|g| is_of(g)).cloned().collect();
        for goal in goals {
            if let Some(link) = self.plans.remove(&goal).and_then(|plan| plan.link) {
                self.end(link, &goal);
            }
        }
        self.held_groups.remove(group);
    }

    // What each connection does.

    pub(super) fn write_group(&mut self, link: LinkId, group: &GroupId, now_ms: u64) -> Result<()> {
        if self.held_groups.contains_key(group) {
            return Ok(());
        }
        let (message, waiting) = match self.profile.next_group_write(group)? {
            None => return Ok(()),
            Some(GroupWrite::AddReader {
                mailbox,
                permit,
                reader,
            }) => (
                ClientMessage::AddReader {
                    group: mailbox,
                    permit: permit.clone(),
                    reader,
                },
                Waiting::GroupReader(reader, permit),
            ),
            Some(GroupWrite::Letter(letter)) => (
                ClientMessage::WriteGroup {
                    group: letter.mailbox,
                    permit: letter.permit.clone(),
                    delivery_id: letter.delivery_id,
                    persistent: letter.persistent,
                    only: letter.only,
                    sealed: letter.sealed,
                },
                Waiting::GroupLetter(letter.delivery_id, letter.permit),
            ),
        };
        self.start(link, message, waiting);
        self.note_use(link, now_ms);
        Ok(())
    }

    // What the server says.

    pub(super) fn handle_group_answer(
        &mut self,
        link: LinkId,
        goal: &Goal,
        waiting: Waiting,
        message: ServerMessage,
        now_ms: u64,
    ) -> std::result::Result<(), Fault> {
        let (Goal::Group(group, _) | Goal::GroupWriter(group)) = goal else {
            return Err(Fault::Protocol);
        };
        match (waiting, message) {
            (Waiting::Group(GroupAccess::Create), ServerMessage::GroupChanged) => {
                self.profile.mark_group_created(group)?;
                self.end(link, goal);
            }
            (Waiting::Group(GroupAccess::Open), ServerMessage::GroupOpened { missed }) => {
                self.is_ready(link, now_ms);
                if missed {
                    self.events.push_back(Event::GroupMissed(*group));
                    let queue_ids = Vec::new();
                    self.request(link, ClientMessage::Ack { queue_ids }, Waiting::Ack);
                }
            }
            (Waiting::Group(GroupAccess::Update), ServerMessage::GroupChanged) => {
                self.profile.mark_group_updated(group, now_ms)?;
                self.try_new_permit(group);
                self.end(link, goal);
            }
            (Waiting::Group(GroupAccess::Leave), ServerMessage::GroupRemoved) => {
                self.profile.mark_group_closed(group)?;
                self.events.push_back(Event::GroupsChanged);
                self.leave_links(group);
            }
            (Waiting::GroupReader(reader, _), ServerMessage::GroupChanged) => {
                self.finish(link);
                self.profile.reader_added(group, &reader, now_ms)?;
            }
            (Waiting::GroupLetter(id, _), ServerMessage::Accepted) => {
                self.finish(link);
                self.profile.mark_group_accepted(group, &id, now_ms)?;
                self.events.push_back(Event::GroupMessagesChanged(*group));
            }
            _ => return Err(Fault::Protocol),
        }
        Ok(())
    }

    pub(super) fn handle_group_refusal(
        &mut self,
        link: LinkId,
        goal: &Goal,
        group: &GroupId,
        waiting: Option<Waiting>,
        refusal: Refusal,
        now_ms: u64,
    ) -> Result<()> {
        let Refusal { code, .. } = refusal;
        // The server says the same when the group is gone and when this account is out.
        if code == ErrorCode::UnknownMailbox {
            let was_in = self.profile.mark_group_closed(group)?;
            self.events.push_back(Event::GroupsChanged);
            if was_in {
                let removed = Event::Group(*group, GroupNews::Removed);
                self.events.push_back(removed);
            }
            self.leave_links(group);
            return Ok(());
        }
        match (waiting, code) {
            // It was created before, and the answer was lost. Opening it will tell.
            (Some(Waiting::Group(GroupAccess::Create)), ErrorCode::AuthFailed) => {
                self.profile.mark_group_created(group)?;
                self.end(link, goal);
            }
            (Some(Waiting::Group(GroupAccess::Update)), ErrorCode::AuthFailed) => {
                self.profile.note_update_refused(group)?;
                self.fail_link(link, now_ms, 0);
            }
            (Some(Waiting::GroupLetter(id, _)), ErrorCode::UnknownReader) => {
                self.finish(link);
                self.profile.drop_group_letter(group, &id)?;
            }
            (Some(Waiting::GroupLetter(_, permit) | Waiting::GroupReader(_, permit)), _) => {
                self.finish(link);
                let is_stale = code == ErrorCode::AuthFailed;
                // The new permit may have arrived before this answer.
                if !is_stale || self.profile.is_group_permit(group, &permit)? {
                    let until_ms = refusal.until_ms;
                    self.held_groups.insert(*group, Hold { until_ms, is_stale });
                }
            }
            (Some(Waiting::Ack), _) => {}
            _ => {
                self.events.push_back(Event::Trouble(code));
                self.fail_link(link, now_ms, refusal.least_ms);
            }
        }
        Ok(())
    }

    // Deliveries.

    pub(super) fn open_group_letter(
        &mut self,
        delivery: (LinkId, u64),
        group: &GroupId,
        delivery_id: [u8; 16],
        sealed: &[u8],
        now_ms: u64,
    ) -> Result<()> {
        let news = self
            .profile
            .receive_group(group, delivery_id, sealed, now_ms)?;
        self.acknowledge(delivery);
        self.try_new_permit(group);
        self.tell(group, news);
        Ok(())
    }

    /// Stops waiting because of a permit that was not valid.
    fn try_new_permit(&mut self, group: &GroupId) {
        self.held_groups
            .retain(|held, hold| held != group || !hold.is_stale);
    }

    fn tell(&mut self, group: &GroupId, news: Vec<GroupNews>) {
        for news in news {
            self.events.push_back(match news {
                GroupNews::Message(_) | GroupNews::Deleted(_) | GroupNews::Confirmed => {
                    Event::GroupMessagesChanged(*group)
                }
                _ => Event::GroupsChanged,
            });
            self.events.push_back(Event::Group(*group, news));
        }
    }

    /// Compares what the server says about someone with what the groups say.
    pub(super) fn note_member(
        &mut self,
        username: &Username,
        identity: Option<&VerifiedIdentity>,
        key: Option<&SignedKey>,
        now_ms: u64,
    ) -> Result<()> {
        if let Some(lookup) = self.lookups.get_mut(username) {
            lookup.check = false;
        }
        if let Some(identity) = identity {
            for (group, news) in self.profile.note_member(identity, key, now_ms)? {
                self.tell(&group, vec![news]);
            }
        }
        Ok(())
    }
}
