//! Speaks the transport protocol for an open profile.
//!
//! It never touches the network: it says which connections to open and what to send, and
//! takes what arrives. That way every step can be tested without a server.
//!
//! The server must not learn which mailboxes belong to the same person. That is why each
//! connection has a single [`Goal`], and why the ones that are needed after opening the
//! application do not start all at once.

mod groups;

use std::collections::{HashMap, HashSet, VecDeque};

use shsh_proto::{
    SignedIdentity, SignedKey, SignedSealingKey,
    content::{Body, MessageId, Text},
    group::GroupId,
    mailbox::{Letter, MailboxId, Secret},
    names::Username,
    transport::{
        ClientFrame, ClientMessage, ErrorCode, LOW_KEYS, MAX_ACKS, MAX_PUBLISHED_KEYS,
        PROTOCOL_VERSION, ServerFrame, ServerMessage,
    },
};

use crate::{
    Error, Result,
    contacts::Status,
    group_access::GroupAccess,
    group_chat::GroupNews,
    identity::{Purpose, VerifiedIdentity},
    mailbox::{MailboxState, OwnMailbox},
    privacy::Deleted,
    profile::{Incoming, Outgoing, Profile},
    receiving::Received,
    reconnect::Backoff,
    seal::{Destination, seal},
    vault::random,
    verification::VerificationCode,
};

/// Wait before trying again what the server refused without saying for how long.
const DEFAULT_PAUSE_MS: u64 = 60_000;
/// A connection that is replaced sooner than this after opening is opened again. Another
/// copy of the profile would replace it later too, and then it stops.
const REPLACED_AGAIN_MS: u64 = 10_000;
/// Without deliveries for this long, the server has nothing else waiting.
const QUIET_MS: u64 = 30_000;
/// How long a connection to write to a contact stays open without being used.
const WRITER_LIFE_MS: u64 = 5 * 60_000;

/// Over how long the first connections are spread, at random.
#[derive(Clone, Copy, Debug)]
pub struct Schedule {
    pub mailboxes_ms: u64,
    pub account_ms: u64,
}

impl Default for Schedule {
    fn default() -> Self {
        Self {
            mailboxes_ms: 30_000,
            account_ms: 120_000,
        }
    }
}

impl Schedule {
    /// Everything at once, which lets the server relate the mailboxes. Only for tests and
    /// development.
    pub const AT_ONCE: Self = Self {
        mailboxes_ms: 0,
        account_ms: 0,
    };
}

/// Names one connection. It is never used again for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LinkId(u64);

/// Something to do with the network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Open a connection that has nothing in common with the others, and then call
    /// [`Engine::opened`] or [`Engine::closed`].
    Open(LinkId),
    Send(LinkId, Vec<u8>),
    Close(LinkId),
}

/// Why the connection cannot go on.
#[derive(Debug, thiserror::Error)]
pub enum Fault {
    /// Nothing that was being processed may be acknowledged.
    #[error(transparent)]
    Local(#[from] Error),
    #[error("the server does not follow the protocol")]
    Protocol,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The server accepted a connection, after there was none.
    Online,
    /// The server does not want this program or this account, so nothing else connects.
    Refused(ErrorCode),
    /// The server ended a connection. It is tried again later.
    Trouble(ErrorCode),
    ContactsChanged,
    MessagesChanged(Username),
    /// The groups, their members or the invitations are not the same as before.
    GroupsChanged,
    GroupMessagesChanged(GroupId),
    /// Something happened in a group that a person should know.
    Group(GroupId, GroupNews),
    /// The server deleted letters of a group before this account collected them.
    GroupMissed(GroupId),
    /// A contact invites this account to a group.
    Invited(Username),
    InvitationDeclined(Username),
    /// The server deleted this account. Only the local files are left.
    AccountRemoved,
    Notice(Notice),
}

/// Something to tell the person about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    NotConnected,
    /// They tried to add themselves.
    Yourself,
    AlreadyAdded(Username),
    ContactBlocked(Username),
    UnknownUser(Username),
    RequestSent(Username),
    /// The connection ended before the request could be written.
    RequestNotSent(Username),
    RequestReceived(Username),
    RequestAccepted(Username),
    KeyChanged(Username),
    /// The server gave data for this name that its owner did not sign.
    InvalidIdentity(Username),
    /// A message could not be delivered because the account no longer exists.
    NotDelivered(Username),
    Unreadable(Username),
    Unsupported(Username),
    /// The contact was asked to delete something.
    DeletionRequested(Username),
    /// The contact could not be asked, so their copy stays.
    DeletedOnlyHere(Username),
    /// The client of the contact answered that it deleted what was asked.
    DeletionConfirmed(Username),
    /// The contact deleted a message for both.
    MessageDeleted(Username),
    /// The contact cleared the chat for both.
    ChatCleared(Username),
    /// After how many seconds the new messages of the chat expire.
    ExpiryChanged(Username, Option<u32>),
    TemporaryChanged(Username, bool),
    AccountGone(Username),
    TooManyRequests,
}

/// What a connection is for. It never does anything else.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Goal {
    /// Keys, and requests from others.
    Account,
    /// Reading one mailbox of this account.
    Mailbox(MailboxId),
    /// Writing to the mailbox of a contact.
    Writer(Username),
    /// Asking about an account, and leaving a request for it, without saying who asks.
    Lookup(Username),
    /// Reading the mailbox of a group, or one step of managing it.
    Group(GroupId, GroupAccess),
    /// Writing to the mailbox of a group. The server must not relate it to a reader.
    GroupWriter(GroupId),
}

/// A goal that needs a connection now or later.
#[derive(Default)]
struct Plan {
    link: Option<LinkId>,
    open_at_ms: u64,
    /// Whether it only waits so that everything does not start at once.
    spread: bool,
    backoff: Backoff,
}

/// What an answer from the server is for.
enum Waiting {
    Hello,
    Access,
    Mailbox(MailboxState),
    Keys {
        fallback: bool,
    },
    Claim(Claim),
    Identity,
    Delivery([u8; 16]),
    Ack,
    /// The challenge to sign before deleting the account.
    LeaveChallenge,
    Leave,
    Group(GroupAccess),
    GroupReader([u8; 32], Secret),
    GroupLetter([u8; 16], Secret),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Claim {
    Request,
    /// To replace a session that failed.
    Reset,
    /// To give the key of this account to someone who shares a group and is not connected.
    Member,
}

struct Connection {
    goal: Goal,
    last_request: u32,
    waiting: HashMap<u32, Waiting>,
    /// Whether it can be used for what it is for.
    ready: bool,
    /// Whether the server accepted it.
    accepted: bool,
    /// Whether it waits for an answer before doing anything else.
    busy: bool,
    opened_at_ms: u64,
    last_use_ms: u64,
    /// For an account: the one-time keys that the server has, if it said it.
    one_time_keys: Option<u32>,
    /// For a lookup: the key to seal requests with.
    sealing_key: Option<[u8; 32]>,
}

/// What is needed from the server about an account.
#[derive(Default)]
struct Lookup {
    claim: Option<Claim>,
    /// Whether their identity has to be compared with the one that a group has.
    check: bool,
    /// Deliveries that wait for the identity of their sender, in order.
    waiting: Vec<(LinkId, u64, Incoming)>,
}

impl Lookup {
    fn is_needed(&self) -> bool {
        self.claim.is_some() || self.check || !self.waiting.is_empty()
    }
}

pub struct Engine {
    profile: Profile,
    schedule: Schedule,
    /// Whether the first connections were planned.
    started: bool,
    /// Whether nothing else has to connect.
    stopped: bool,
    last_link: u64,
    plans: HashMap<Goal, Plan>,
    links: HashMap<LinkId, Connection>,
    lookups: HashMap<Username, Lookup>,
    /// Contacts whose keys were asked for on its own initiative, and the server refused.
    refused_claims: HashSet<Username>,
    actions: VecDeque<Action>,
    events: VecDeque<Event>,
    /// When it makes sense to write again to a contact.
    held_until_ms: HashMap<Username, u64>,
    /// When it makes sense to write again to a group.
    held_groups: HashMap<GroupId, groups::Hold>,
    /// When to look again at what waits in the groups.
    check_groups_at_ms: u64,
    /// When something last arrived, or a connection to read started.
    last_delivery_ms: u64,
    /// How many of the steps before deleting the account do not have to be waited for.
    skipped: u8,
}

impl Engine {
    pub fn new(profile: Profile) -> Self {
        Self::with_schedule(profile, Schedule::default())
    }

    pub fn with_schedule(profile: Profile, schedule: Schedule) -> Self {
        Self {
            profile,
            schedule,
            started: false,
            stopped: false,
            last_link: 0,
            plans: HashMap::new(),
            links: HashMap::new(),
            lookups: HashMap::new(),
            refused_claims: HashSet::new(),
            actions: VecDeque::new(),
            events: VecDeque::new(),
            held_until_ms: HashMap::new(),
            held_groups: HashMap::new(),
            check_groups_at_ms: 0,
            last_delivery_ms: 0,
            skipped: 0,
        }
    }

    pub fn profile(&mut self) -> &mut Profile {
        &mut self.profile
    }

    /// Forgets the connections and gives the profile back.
    pub fn into_profile(self) -> Profile {
        self.profile
    }

    pub fn is_online(&self) -> bool {
        self.links.values().any(|connection| connection.accepted)
    }

    /// The next thing to do with the network.
    pub fn next_action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }

    pub fn next_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// When to call [`Self::tick`] at the latest.
    pub fn wake_at_ms(&self) -> Option<u64> {
        let plans = self.plans.values().filter(|plan| plan.link.is_none());
        plans
            .map(|plan| plan.open_at_ms)
            .chain(self.held_until_ms.values().copied())
            .chain(self.held_groups.values().map(|hold| hold.until_ms))
            .min()
            .filter(|_| !self.stopped)
    }

    /// Call it to start, and then every second or so.
    pub fn tick(&mut self, now_ms: u64) -> Result<()> {
        self.held_until_ms.retain(|_, until| *until > now_ms);
        self.held_groups.retain(|_, hold| hold.until_ms > now_ms);
        self.check_groups(now_ms)?;
        self.delete_expired(now_ms)?;
        self.advance(now_ms)
    }

    pub fn opened(&mut self, link: LinkId, now_ms: u64) -> Result<()> {
        let hello = ClientMessage::ClientHello {
            min_version: PROTOCOL_VERSION,
            max_version: PROTOCOL_VERSION,
        };
        self.request(link, hello, Waiting::Hello);
        // These have nothing to sign, so there is no need to wait for the challenge.
        if let Some(connection) = self.links.get_mut(&link)
            && matches!(
                connection.goal,
                Goal::Writer(_) | Goal::Lookup(_) | Goal::GroupWriter(_)
            )
        {
            connection.ready = true;
            connection.last_use_ms = now_ms;
        }
        self.advance(now_ms)
    }

    /// Call it when a connection could not be opened or ended. What was on its way stays
    /// stored, except for the requests to add someone.
    pub fn closed(&mut self, link: LinkId, now_ms: u64) -> Result<()> {
        self.drop_link(link, now_ms, 0);
        self.advance(now_ms)
    }

    /// Processes a frame from the server. After an error, the connection is closed and
    /// tried again later.
    pub fn receive(
        &mut self,
        link: LinkId,
        bytes: &[u8],
        now_ms: u64,
    ) -> std::result::Result<(), Fault> {
        // It could have been on its way when the connection was closed.
        if !self.links.contains_key(&link) {
            return Ok(());
        }
        let result = self
            .handle(link, bytes, now_ms)
            .and_then(|()| Ok(self.advance(now_ms)?));
        if result.is_err() {
            self.fail_link(link, now_ms, 0);
        }
        result
    }

    /// Call it before showing anything, besides [`Self::tick`].
    pub fn delete_expired(&mut self, now_ms: u64) -> Result<()> {
        for contact in self.profile.delete_expired(now_ms)? {
            self.events.push_back(Event::MessagesChanged(contact));
        }
        for group in self.profile.delete_expired_in_groups(now_ms)? {
            self.events.push_back(Event::GroupMessagesChanged(group));
        }
        Ok(())
    }

    // What a person can ask for.

    pub fn add_contact(&mut self, username: &Username, now_ms: u64) -> Result<()> {
        if username == self.profile.username() {
            self.notify(Notice::Yourself);
            return Ok(());
        }
        let status = match self.profile.contact(username) {
            Ok(contact) => Some(contact.status),
            Err(Error::UnknownContact) => None,
            Err(error) => return Err(error),
        };
        match status {
            Some(Status::Accepted) => self.notify(Notice::AlreadyAdded(username.clone())),
            Some(Status::Blocked) => self.notify(Notice::ContactBlocked(username.clone())),
            Some(Status::KeyChanged) => self.notify(Notice::KeyChanged(username.clone())),
            // They asked first, so adding them is the same as accepting.
            Some(Status::RequestReceived | Status::Rejected) => {
                self.accept_contact(username, now_ms)?;
            }
            Some(Status::RequestSent) if !self.profile.needs_session(username)? => {
                self.profile.repeat_request(username, now_ms)?;
                self.notify(Notice::RequestSent(username.clone()));
            }
            Some(Status::Gone) => self.notify(Notice::AccountGone(username.clone())),
            Some(Status::RequestSent) | None => {
                if self.is_online() {
                    self.claim(username, Claim::Request);
                } else {
                    self.notify(Notice::NotConnected);
                }
            }
        }
        self.advance(now_ms)
    }

    pub fn accept_contact(&mut self, contact: &Username, now_ms: u64) -> Result<()> {
        self.profile.accept_contact(contact, now_ms)?;
        self.events.push_back(Event::ContactsChanged);
        self.advance(now_ms)
    }

    pub fn send_text(&mut self, contact: &Username, text: Text, now_ms: u64) -> Result<()> {
        self.profile.send_text(contact, text, now_ms)?;
        self.events
            .push_back(Event::MessagesChanged(contact.clone()));
        // Someone is waiting for it, so it does not wait for its turn.
        self.hurry(&Goal::Writer(contact.clone()));
        self.advance(now_ms)
    }

    pub fn delete_message(
        &mut self,
        contact: &Username,
        id: &MessageId,
        now_ms: u64,
    ) -> Result<()> {
        let deleted = self.profile.delete_message(contact, id, now_ms)?;
        self.report_deletion(contact, deleted, now_ms)
    }

    pub fn clear_chat(&mut self, contact: &Username, now_ms: u64) -> Result<()> {
        let deleted = self.profile.clear_chat(contact, now_ms)?;
        self.report_deletion(contact, deleted, now_ms)
    }

    fn report_deletion(&mut self, contact: &Username, deleted: Deleted, now_ms: u64) -> Result<()> {
        self.events
            .push_back(Event::MessagesChanged(contact.clone()));
        self.notify(match deleted {
            Deleted::Requested => Notice::DeletionRequested(contact.clone()),
            Deleted::OnlyHere => Notice::DeletedOnlyHere(contact.clone()),
        });
        self.advance(now_ms)
    }

    /// Returns how many contacts could not be asked to do the same.
    pub fn clear_every_chat(&mut self, now_ms: u64) -> Result<usize> {
        let only_here = self.profile.clear_every_chat(now_ms)?;
        for contact in self.profile.contacts()? {
            self.events
                .push_back(Event::MessagesChanged(contact.username));
        }
        self.advance(now_ms)?;
        Ok(only_here)
    }

    pub fn set_expiry(&mut self, contact: &Username, secs: Option<u32>, now_ms: u64) -> Result<()> {
        self.profile.set_expiry(contact, secs, now_ms)?;
        self.events.push_back(Event::ContactsChanged);
        self.notify(Notice::ExpiryChanged(contact.clone(), secs));
        self.advance(now_ms)
    }

    pub fn set_temporary(&mut self, contact: &Username, enabled: bool, now_ms: u64) -> Result<()> {
        self.profile.set_temporary(contact, enabled, now_ms)?;
        self.events.push_back(Event::ContactsChanged);
        self.notify(Notice::TemporaryChanged(contact.clone(), enabled));
        self.advance(now_ms)
    }

    /// Tells every contact to delete their chat, and then deletes the mailboxes and the
    /// account. It ends with [`Event::AccountRemoved`]. If the connection is lost, it goes
    /// on later.
    pub fn leave(&mut self, now_ms: u64) -> Result<()> {
        self.profile.start_leaving(now_ms)?;
        self.events.push_back(Event::ContactsChanged);
        for plan in self.plans.values_mut().filter(|plan| plan.spread) {
            plan.open_at_ms = 0;
        }
        self.advance(now_ms)
    }

    /// Goes on with [`Self::leave`] without waiting for the contacts that are left. The
    /// second time, it does not wait for the mailboxes either.
    pub fn leave_now(&mut self, now_ms: u64) -> Result<()> {
        self.skipped = self.skipped.saturating_add(1);
        self.advance(now_ms)
    }

    /// See [`Profile::confirm_code`].
    pub fn confirm_code(
        &mut self,
        contact: &Username,
        code: &VerificationCode,
        now_ms: u64,
    ) -> Result<()> {
        self.profile.confirm_code(contact, code)?;
        self.events.push_back(Event::ContactsChanged);
        self.refused_claims.remove(contact);
        self.advance(now_ms)
    }

    // Which connections there are.

    /// Opens, uses and closes connections according to what is left to do.
    fn advance(&mut self, now_ms: u64) -> Result<()> {
        if self.stopped {
            return Ok(());
        }
        self.plan_claims(now_ms)?;
        self.leave_mailboxes()?;
        self.plan(now_ms)?;

        let due = |plan: &Plan| plan.link.is_none() && plan.open_at_ms <= now_ms;
        for (goal, plan) in self.plans.iter_mut().filter(|(_, plan)| due(plan)) {
            self.last_link += 1;
            let link = LinkId(self.last_link);
            plan.link = Some(link);
            plan.spread = false;
            self.links
                .insert(link, Connection::new(goal.clone(), now_ms));
            self.actions.push_back(Action::Open(link));
        }

        let idle: Vec<_> = self
            .links
            .iter()
            .filter(|(_, connection)| connection.ready && !connection.busy)
            .map(|(link, connection)| (*link, connection.goal.clone()))
            .collect();
        for (link, goal) in idle {
            match goal {
                Goal::Account => self.use_account(link, now_ms)?,
                Goal::Mailbox(_) | Goal::Group(..) => {}
                Goal::GroupWriter(group) => self.write_group(link, &group, now_ms)?,
                Goal::Writer(contact) => self.write(link, &contact, now_ms)?,
                Goal::Lookup(username) => self.look_up(link, &username, now_ms)?,
            }
        }
        Ok(())
    }

    /// Compares the goals of this moment with the ones that already had a plan.
    fn plan(&mut self, now_ms: u64) -> Result<()> {
        let registered = self.profile.is_registered()?;
        let mut goals = HashSet::from([Goal::Account]);
        let mut closing = Vec::new();
        // Before that there is nothing to read, and nobody can answer.
        if registered {
            if !self.profile.is_leaving()? {
                self.profile.write_receipts(now_ms)?;
                self.profile.write_group_receipts(now_ms)?;
            }
            for (_, mailbox) in self.profile.mailboxes()? {
                goals.insert(Goal::Mailbox(mailbox.id));
                if mailbox.state == MailboxState::Closing {
                    closing.push(mailbox.id);
                }
            }
            for (recipient, message) in self.next_messages()? {
                let held = self.held_until_ms.contains_key(&recipient);
                let can_go = !held && self.can_go(&message)?;
                let goal = if message.request {
                    Goal::Lookup(recipient)
                } else {
                    Goal::Writer(recipient)
                };
                // Its mailbox may be on its way. There is no need to connect again then.
                if can_go || (message.request && self.plans.contains_key(&goal)) {
                    goals.insert(goal);
                }
            }
            goals.extend(self.group_goals(now_ms)?);
            for (username, _) in self.lookups.iter().filter(|(_, l)| l.is_needed()) {
                goals.insert(Goal::Lookup(username.clone()));
            }
        }
        for connection in self.links.values() {
            let used = now_ms.saturating_sub(connection.last_use_ms) < WRITER_LIFE_MS;
            let writes = matches!(connection.goal, Goal::Writer(_) | Goal::GroupWriter(_));
            if writes && (connection.busy || used) {
                goals.insert(connection.goal.clone());
            }
        }

        let over: Vec<_> = self
            .plans
            .keys()
            .filter(|goal| !goals.contains(goal))
            .cloned()
            .collect();
        for goal in over {
            if let Some(link) = self.plans.remove(&goal).and_then(|plan| plan.link) {
                self.links.remove(&link);
                self.forget_deliveries(link);
                self.actions.push_back(Action::Close(link));
            }
        }

        let alone = !goals.iter().any(|goal| *goal != Goal::Account);
        let spread = registered && !self.started && !alone && !self.profile.is_leaving()?;
        goals.retain(|goal| !self.plans.contains_key(goal));
        let mut waits = Vec::new();
        for goal in goals {
            let wait_ms = match goal {
                _ if !spread => 0,
                Goal::Account => random_up_to(self.schedule.account_ms),
                _ => random_up_to(self.schedule.mailboxes_ms),
            };
            waits.push((goal, wait_ms));
        }
        // The first one does not wait. The server does not know when the application was
        // opened, only how far apart the connections are, and that stays the same.
        let least_ms = waits.iter().map(|(_, wait_ms)| *wait_ms).min();
        for (goal, wait_ms) in waits {
            let wait_ms = wait_ms - least_ms.unwrap_or_default();
            let plan = Plan {
                open_at_ms: now_ms.saturating_add(wait_ms),
                spread,
                ..Plan::default()
            };
            self.plans.insert(goal, plan);
        }
        self.started |= registered;

        // A mailbox is deleted with another connection, because the challenge of the one
        // that is reading it was already used.
        for id in closing {
            let Some(plan) = self.plans.get_mut(&Goal::Mailbox(id)) else {
                continue;
            };
            let reads = |link: &LinkId| self.links.get(link).is_some_and(|c| c.ready);
            if let Some(link) = plan.link.take_if(|link| reads(link)) {
                plan.open_at_ms = now_ms;
                self.links.remove(&link);
                self.forget_deliveries(link);
                self.actions.push_back(Action::Close(link));
            }
        }
        Ok(())
    }

    /// Asks for the keys that are missing, even if nobody is waiting for them.
    fn plan_claims(&mut self, now_ms: u64) -> Result<()> {
        // The person on the other side needs the keys of this account to answer.
        if self.profile.needs_fallback_key()? {
            return Ok(());
        }
        for contact in self.profile.contacts()? {
            let username = &contact.username;
            let claim = match contact.status {
                Status::RequestSent if self.profile.needs_request(username)? => Claim::Request,
                Status::Accepted if self.profile.should_reset_session(username, now_ms)? => {
                    Claim::Reset
                }
                _ => continue,
            };
            let asked = self
                .lookups
                .get(username)
                .is_some_and(|l| l.claim.is_some());
            if !asked && !self.refused_claims.contains(username) {
                self.claim(username, claim);
            }
        }
        Ok(())
    }

    fn claim(&mut self, username: &Username, claim: Claim) {
        self.lookups.entry(username.clone()).or_default().claim = Some(claim);
    }

    /// Opens at once a connection that only waited so that not all start together.
    fn hurry(&mut self, goal: &Goal) {
        if let Some(plan) = self.plans.get_mut(goal)
            && plan.spread
        {
            plan.open_at_ms = 0;
        }
    }

    /// Closes a connection that still works, and tries again later.
    fn fail_link(&mut self, link: LinkId, now_ms: u64, least_ms: u64) {
        if self.drop_link(link, now_ms, least_ms) {
            self.actions.push_back(Action::Close(link));
        }
    }

    /// Returns whether it was still in use.
    fn drop_link(&mut self, link: LinkId, now_ms: u64, least_ms: u64) -> bool {
        let Some(connection) = self.links.remove(&link) else {
            return false;
        };
        self.forget_deliveries(link);
        if let Some(plan) = self.plans.get_mut(&connection.goal) {
            let wait = plan.backoff.next_wait().as_millis();
            let wait_ms = u64::try_from(wait).unwrap_or(u64::MAX).max(least_ms);
            plan.link = None;
            plan.open_at_ms = now_ms.saturating_add(wait_ms);
        }
        // Nobody would expect it to be sent much later. For a contact it goes on.
        if let Goal::Lookup(username) = connection.goal
            && self.profile.contact(&username).is_err()
            && let Some(lookup) = self.lookups.get_mut(&username)
            && lookup
                .claim
                .take_if(|claim| *claim == Claim::Request)
                .is_some()
        {
            self.notify(Notice::RequestNotSent(username));
        }
        true
    }

    /// The server delivers again what was not acknowledged.
    fn forget_deliveries(&mut self, link: LinkId) {
        for lookup in self.lookups.values_mut() {
            lookup.waiting.retain(|(from, _, _)| *from != link);
        }
    }

    fn stop(&mut self) {
        self.stopped = true;
        self.plans.clear();
        self.lookups.clear();
        for (link, _) in self.links.drain() {
            self.actions.push_back(Action::Close(link));
        }
    }

    // What each connection does.

    fn use_account(&mut self, link: LinkId, now_ms: u64) -> Result<()> {
        if self.profile.is_leaving()? && self.can_leave()? {
            self.start(
                link,
                ClientMessage::RequestChallenge,
                Waiting::LeaveChallenge,
            );
            return Ok(());
        }
        let needs_fallback = self.profile.needs_fallback_key()?;
        let stored = self.links.get(&link).and_then(|c| c.one_time_keys);
        let few = stored.filter(|stored| *stored < LOW_KEYS);
        if few.is_some() || needs_fallback {
            let stored = few.and_then(|stored| usize::try_from(stored).ok());
            let missing = MAX_PUBLISHED_KEYS.saturating_sub(stored.unwrap_or(MAX_PUBLISHED_KEYS));
            return self.publish(link, missing, needs_fallback);
        }
        // Only the previous fallback key keeps working. That is why a new one waits until
        // everything that could be using it was read.
        if self.is_quiet(now_ms) && self.profile.is_fallback_key_old(now_ms)? {
            // No one-time keys: the server says on its own when it needs more.
            self.publish(link, 0, true)?;
        }
        Ok(())
    }

    /// Whether nothing is left to read in any mailbox.
    fn is_quiet(&self, now_ms: u64) -> bool {
        let is_reading = |(goal, plan): (&Goal, &Plan)| match goal {
            Goal::Mailbox(_) | Goal::Group(_, GroupAccess::Open) => plan
                .link
                .and_then(|link| self.links.get(&link))
                .is_some_and(|connection| connection.ready),
            _ => true,
        };
        now_ms.saturating_sub(self.last_delivery_ms) >= QUIET_MS
            && self.plans.iter().all(is_reading)
            && self.lookups.values().all(|l| l.waiting.is_empty())
    }

    fn publish(&mut self, link: LinkId, one_time_keys: usize, with_fallback: bool) -> Result<()> {
        let one_time = self.profile.generate_one_time_keys(one_time_keys)?;
        let (mut fallback, mut sealing) = (None, None);
        if with_fallback {
            fallback = Some(self.profile.rotate_fallback_key()?);
            sealing = Some(self.profile.sealing_key()?);
        }
        let waiting = Waiting::Keys {
            fallback: with_fallback,
        };
        let message = ClientMessage::PublishKeys {
            one_time,
            fallback,
            sealing,
        };
        self.start(link, message, waiting);
        Ok(())
    }

    /// Whether there is nothing to wait for before deleting the account.
    fn can_leave(&mut self) -> Result<bool> {
        Ok(self.skipped >= 2 || (self.is_told()? && self.profile.mailboxes()?.is_empty()))
    }

    /// Whether the contacts were told that this account is leaving.
    fn is_told(&mut self) -> Result<bool> {
        if self.skipped >= 1 {
            return Ok(true);
        }
        let is_out = self.profile.is_out_of_groups()?;
        Ok(is_out && self.profile.pending()?.iter().all(|m| !m.persistent))
    }

    /// Asks for the mailboxes to be deleted once the contacts were told.
    fn leave_mailboxes(&mut self) -> Result<()> {
        if self.profile.is_leaving()? && self.is_told()? {
            self.profile.close_every_mailbox()?;
        }
        Ok(())
    }

    /// The oldest message for each contact. One at a time, so they arrive in order.
    fn next_messages(&mut self) -> Result<HashMap<Username, Outgoing>> {
        let mut next = HashMap::new();
        for message in self.profile.pending()? {
            next.entry(message.recipient.clone()).or_insert(message);
        }
        Ok(next)
    }

    /// Whether the contact could answer, and it is known where to write to them.
    fn can_go(&mut self, message: &Outgoing) -> Result<bool> {
        let route = self.profile.route(&message.recipient)?;
        Ok(route.ready && (message.request || route.address.is_some()))
    }

    fn next_message(&mut self, contact: &Username, request: bool) -> Result<Option<Outgoing>> {
        if self.held_until_ms.contains_key(contact) {
            return Ok(None);
        }
        let mut next = self.next_messages()?.remove(contact);
        if let Some(message) = &next
            && (message.request != request || !self.can_go(message)?)
        {
            next = None;
        }
        Ok(next)
    }

    fn write(&mut self, link: LinkId, contact: &Username, now_ms: u64) -> Result<()> {
        let Some(message) = self.next_message(contact, false)? else {
            return Ok(());
        };
        let Some(address) = self.profile.route(contact)?.address else {
            return Ok(());
        };
        let place = Destination::Mailbox(&address.id);
        let Some(sealed) = self.seal(&message, place, &address.sealing_key)? else {
            return Ok(());
        };
        let write = ClientMessage::Write {
            mailbox: address.id,
            permit: address.permit,
            delivery_id: message.delivery_id,
            persistent: message.persistent,
            sealed,
        };
        self.start(link, write, Waiting::Delivery(message.delivery_id));
        self.note_use(link, now_ms);
        Ok(())
    }

    fn look_up(&mut self, link: LinkId, username: &Username, now_ms: u64) -> Result<()> {
        let lookup = self.lookups.get(username);
        let claim = lookup.and_then(|lookup| lookup.claim);
        let is_awaited = lookup.is_some_and(|lookup| lookup.check || !lookup.waiting.is_empty());
        let request = self.next_message(username, true)?;
        let sealing_key = self.links.get(&link).and_then(|c| c.sealing_key);

        let username = username.clone();
        if let Some(claim) = claim {
            let message = ClientMessage::ClaimKey { username };
            self.start(link, message, Waiting::Claim(claim));
        } else if is_awaited || (request.is_some() && sealing_key.is_none()) {
            let message = ClientMessage::GetIdentity { username };
            self.start(link, message, Waiting::Identity);
        } else if let (Some(message), Some(key)) = (request, sealing_key) {
            let place = Destination::Requests(&username);
            let Some(sealed) = self.seal(&message, place, &key)? else {
                return Ok(());
            };
            let send = ClientMessage::SendRequest {
                username,
                delivery_id: message.delivery_id,
                sealed,
            };
            self.start(link, send, Waiting::Delivery(message.delivery_id));
        }
        self.note_use(link, now_ms);
        Ok(())
    }

    /// Returns `None`, and gives up on the message, if its recipient gave a useless key.
    fn seal(
        &mut self,
        message: &Outgoing,
        place: Destination<'_>,
        key: &[u8; 32],
    ) -> Result<Option<Vec<u8>>> {
        let letter = Letter {
            sender: message.request.then(|| self.profile.username().clone()),
            olm_type: message.olm_type,
            ciphertext: message.ciphertext.clone(),
        };
        match seal(
            self.profile.server(),
            place,
            &message.delivery_id,
            key,
            &letter,
        ) {
            Ok(sealed) => Ok(Some(sealed)),
            Err(Error::InvalidKey) => {
                self.give_up(&message.recipient, &message.delivery_id)?;
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    fn give_up(&mut self, recipient: &Username, delivery_id: &[u8; 16]) -> Result<()> {
        self.profile.mark_failed(delivery_id)?;
        self.events
            .push_back(Event::MessagesChanged(recipient.clone()));
        self.notify(Notice::NotDelivered(recipient.clone()));
        Ok(())
    }

    // What the server says.

    fn handle(
        &mut self,
        link: LinkId,
        bytes: &[u8],
        now_ms: u64,
    ) -> std::result::Result<(), Fault> {
        let frame = ServerFrame::decode(bytes).map_err(|_| Fault::Protocol)?;
        let connection = self.links.get_mut(&link).ok_or(Fault::Protocol)?;
        let goal = connection.goal.clone();
        let waiting = match frame.request_id {
            Some(id) => Some(connection.waiting.remove(&id).ok_or(Fault::Protocol)?),
            None => None,
        };
        match (waiting, frame.message) {
            (
                waiting,
                ServerMessage::Error {
                    code,
                    retry_after_secs,
                },
            ) => self.handle_refusal(link, &goal, waiting, code, retry_after_secs, now_ms)?,
            (Some(waiting), message) => self.handle_answer(link, goal, waiting, message, now_ms)?,
            (
                None,
                ServerMessage::Deliver {
                    queue_id,
                    delivery_id,
                    sealed,
                },
            ) if connection.ready => {
                self.last_delivery_ms = now_ms;
                match goal {
                    Goal::Account => {
                        self.open_request((link, queue_id), delivery_id, &sealed, now_ms)?;
                    }
                    Goal::Mailbox(id) => {
                        self.open_letter((link, queue_id), &id, delivery_id, &sealed, now_ms)?;
                    }
                    Goal::Group(group, GroupAccess::Open) => {
                        self.open_group_letter(
                            (link, queue_id),
                            &group,
                            delivery_id,
                            &sealed,
                            now_ms,
                        )?;
                    }
                    Goal::Writer(_) | Goal::Lookup(_) | Goal::Group(..) | Goal::GroupWriter(_) => {
                        return Err(Fault::Protocol);
                    }
                }
            }
            (None, ServerMessage::KeysLow { one_time_keys })
                if connection.ready && goal == Goal::Account =>
            {
                connection.one_time_keys = Some(one_time_keys);
            }
            _ => return Err(Fault::Protocol),
        }
        Ok(())
    }

    fn handle_answer(
        &mut self,
        link: LinkId,
        goal: Goal,
        waiting: Waiting,
        message: ServerMessage,
        now_ms: u64,
    ) -> std::result::Result<(), Fault> {
        match (waiting, message) {
            (Waiting::Hello, ServerMessage::ServerHello { version, challenge }) => {
                if version != PROTOCOL_VERSION {
                    return Err(Fault::Protocol);
                }
                self.present(link, &goal, &challenge, now_ms)?;
            }
            (Waiting::Access, ServerMessage::Authenticated { one_time_keys, .. }) => {
                if !self.profile.is_registered()? {
                    self.profile.mark_registered()?;
                }
                if let Some(connection) = self.links.get_mut(&link) {
                    connection.one_time_keys = Some(one_time_keys);
                }
                self.is_ready(link, now_ms);
            }
            (Waiting::Mailbox(state), ServerMessage::MailboxOpened)
                if state != MailboxState::Closing =>
            {
                if let Goal::Mailbox(id) = goal {
                    self.profile.mark_mailbox(&id, MailboxState::Open)?;
                    self.is_ready(link, now_ms);
                }
            }
            (Waiting::Mailbox(MailboxState::Closing), ServerMessage::MailboxRemoved) => {
                if let Goal::Mailbox(id) = goal {
                    self.profile.forget_mailbox(&id)?;
                }
            }
            (Waiting::Keys { fallback }, ServerMessage::KeysPublished { one_time_keys }) => {
                if fallback {
                    self.profile.confirm_fallback_key(now_ms)?;
                }
                self.finish(link);
                if let Some(connection) = self.links.get_mut(&link) {
                    // Whatever it says, more are created only when it asks again.
                    connection.one_time_keys = Some(one_time_keys.max(LOW_KEYS));
                }
            }
            (
                Waiting::Claim(claim),
                ServerMessage::ClaimedKey {
                    identity,
                    key,
                    sealing,
                },
            ) => {
                let Goal::Lookup(username) = goal else {
                    return Err(Fault::Protocol);
                };
                self.finish(link);
                if let Some(lookup) = self.lookups.get_mut(&username) {
                    lookup.claim = None;
                }
                let claimed = (&identity, &key, &sealing);
                match self.use_claimed(link, &username, claim, claimed, now_ms) {
                    // Its owner signed something that is not a key. If this was a local
                    // failure, a contact could end the connection every time.
                    Err(Error::InvalidKey) => self.report_invalid(&username),
                    result => result?,
                }
            }
            (Waiting::Identity, ServerMessage::Identity { identity, sealing }) => {
                let Goal::Lookup(username) = goal else {
                    return Err(Fault::Protocol);
                };
                self.finish(link);
                let identity = self.check(&username, &identity);
                if identity.is_none() {
                    self.report_invalid(&username);
                }
                self.finish_lookup(&username, identity.as_ref(), now_ms)?;
                self.note_member(&username, identity.as_ref(), None, now_ms)?;
                self.note_sealing_key(link, &username, identity.as_ref(), &sealing, now_ms)?;
            }
            (Waiting::Delivery(delivery_id), ServerMessage::Accepted) => {
                let (Goal::Writer(recipient) | Goal::Lookup(recipient)) = goal else {
                    return Err(Fault::Protocol);
                };
                self.finish(link);
                self.profile.mark_accepted(&delivery_id, now_ms)?;
                self.events.push_back(Event::MessagesChanged(recipient));
            }
            (Waiting::Ack, ServerMessage::Acked) => {}
            (Waiting::LeaveChallenge, ServerMessage::Challenge { challenge }) => {
                let challenge_signature = self
                    .profile
                    .sign_challenge(Purpose::DeleteAccount, &challenge)?;
                let message = ClientMessage::DeleteAccount {
                    challenge_signature,
                };
                self.start(link, message, Waiting::Leave);
            }
            (
                waiting @ (Waiting::Group(_) | Waiting::GroupReader(..) | Waiting::GroupLetter(..)),
                message,
            ) => self.handle_group_answer(link, &goal, waiting, message, now_ms)?,
            (Waiting::Leave, ServerMessage::AccountRemoved) => {
                self.events.push_back(Event::AccountRemoved);
                self.stop();
            }
            _ => return Err(Fault::Protocol),
        }
        Ok(())
    }

    /// Says to the server what the connection is for, if it has to be said first.
    fn present(
        &mut self,
        link: LinkId,
        goal: &Goal,
        challenge: &[u8; 32],
        now_ms: u64,
    ) -> Result<()> {
        match goal {
            Goal::Account => {
                let message = if self.profile.is_registered()? {
                    ClientMessage::Login {
                        username: self.profile.username().clone(),
                        challenge_signature: self
                            .profile
                            .sign_challenge(Purpose::Login, challenge)?,
                    }
                } else {
                    ClientMessage::Register {
                        identity: self.profile.signed_identity()?,
                        challenge_signature: self
                            .profile
                            .sign_challenge(Purpose::Register, challenge)?,
                    }
                };
                self.request(link, message, Waiting::Access);
            }
            Goal::Mailbox(id) => {
                if let Some(mailbox) = self.mailbox(id)? {
                    let message = mailbox.1.access(self.profile.server(), challenge)?;
                    self.request(link, message, Waiting::Mailbox(mailbox.1.state));
                }
            }
            Goal::Group(group, access) => {
                let message = self.profile.group_access(group, *access, challenge)?;
                self.request(link, message, Waiting::Group(*access));
            }
            Goal::Writer(_) | Goal::Lookup(_) | Goal::GroupWriter(_) => {
                self.is_ready(link, now_ms);
            }
        }
        Ok(())
    }

    fn mailbox(&mut self, id: &MailboxId) -> Result<Option<(Username, OwnMailbox)>> {
        let mailboxes = self.profile.mailboxes()?;
        Ok(mailboxes.into_iter().find(|(_, mailbox)| mailbox.id == *id))
    }

    /// The server did not do something.
    fn handle_refusal(
        &mut self,
        link: LinkId,
        goal: &Goal,
        waiting: Option<Waiting>,
        code: ErrorCode,
        retry_after_secs: Option<u32>,
        now_ms: u64,
    ) -> Result<()> {
        let asked = retry_after_secs.map(|secs| u64::from(secs) * 1000);
        let until_ms = now_ms.saturating_add(asked.unwrap_or(DEFAULT_PAUSE_MS));
        // The server may still have been processing what an older connection of this same
        // program sent before it was lost.
        let is_recent = self
            .links
            .get(&link)
            .is_some_and(|c| now_ms.saturating_sub(c.opened_at_ms) < REPLACED_AGAIN_MS);
        if code == ErrorCode::SessionReplaced && is_recent {
            self.fail_link(link, now_ms, 0);
            return Ok(());
        }
        let is_final = match code {
            // Another copy of this profile has the mailboxes now.
            ErrorCode::UnsupportedVersion | ErrorCode::SessionReplaced => true,
            ErrorCode::AuthFailed | ErrorCode::InvalidKey | ErrorCode::UsernameUnavailable => {
                *goal == Goal::Account
            }
            _ => false,
        };
        if is_final {
            self.events.push_back(Event::Refused(code));
            self.stop();
            return Ok(());
        }
        if let Goal::Group(group, _) | Goal::GroupWriter(group) = goal {
            let refusal = groups::Refusal {
                code,
                until_ms,
                least_ms: asked.unwrap_or(0),
            };
            return self.handle_group_refusal(link, goal, group, waiting, refusal, now_ms);
        }
        let is_missing = matches!(
            code,
            ErrorCode::UnknownUser | ErrorCode::UnknownMailbox | ErrorCode::AuthFailed
        );
        match (waiting, goal) {
            (Some(Waiting::Mailbox(state)), Goal::Mailbox(id))
                if code == ErrorCode::UnknownMailbox =>
            {
                if state == MailboxState::Closing {
                    return self.profile.forget_mailbox(id);
                }
                // The server deletes the ones that nobody opens for a year. The contact
                // still has the address, so it is created again as it was.
                self.profile.mark_mailbox(id, MailboxState::New)?;
                self.fail_link(link, now_ms, 0);
            }
            (Some(Waiting::Keys { .. }), _) => {
                self.finish(link);
                if let Some(connection) = self.links.get_mut(&link) {
                    connection.one_time_keys = None;
                }
                if self.profile.needs_fallback_key()? {
                    self.fail_link(link, now_ms, asked.unwrap_or(DEFAULT_PAUSE_MS));
                }
            }
            (Some(Waiting::Claim(claim)), Goal::Lookup(username)) => {
                self.finish(link);
                if let Some(lookup) = self.lookups.get_mut(username) {
                    lookup.claim = None;
                }
                // Only the next time that the application opens, or if someone asks.
                self.refused_claims.insert(username.clone());
                if claim == Claim::Request {
                    self.notify(match code {
                        ErrorCode::UnknownUser => Notice::UnknownUser(username.clone()),
                        _ => Notice::TooManyRequests,
                    });
                }
            }
            (Some(Waiting::Identity), Goal::Lookup(username)) => {
                self.finish(link);
                if is_missing && let Some(message) = self.next_message(username, true)? {
                    self.give_up(username, &message.delivery_id)?;
                }
                self.held_until_ms.insert(username.clone(), until_ms);
                let lookup = self.lookups.get_mut(username);
                let was_check = lookup.is_some_and(|lookup| std::mem::take(&mut lookup.check));
                if was_check && code == ErrorCode::UnknownUser {
                    // A member whose account is gone. Asking every minute would not help.
                    self.refused_claims.insert(username.clone());
                }
                // Keeping these deliveries would hold back the ones that come after.
                self.finish_lookup(username, None, now_ms)?;
            }
            (
                Some(Waiting::Delivery(delivery_id)),
                Goal::Writer(recipient) | Goal::Lookup(recipient),
            ) => {
                self.finish(link);
                if is_missing {
                    self.give_up(recipient, &delivery_id)?;
                } else {
                    self.held_until_ms.insert(recipient.clone(), until_ms);
                }
            }
            (Some(Waiting::Ack), _) => {}
            // The next tick asks again.
            (Some(Waiting::LeaveChallenge | Waiting::Leave), _) => self.finish(link),
            _ => {
                self.events.push_back(Event::Trouble(code));
                self.fail_link(link, now_ms, asked.unwrap_or(0));
            }
        }
        Ok(())
    }

    fn use_claimed(
        &mut self,
        link: LinkId,
        username: &Username,
        claim: Claim,
        (identity, signed_key, sealing): (&SignedIdentity, &SignedKey, &SignedSealingKey),
        now_ms: u64,
    ) -> Result<()> {
        let checked = self
            .check(username, identity)
            .and_then(|identity| Some((identity.verify_key(signed_key).ok()?, identity)));
        let Some((key, identity)) = checked else {
            self.report_invalid(username);
            return Ok(());
        };
        if claim == Claim::Member {
            return self.note_member(username, Some(&identity), Some(signed_key), now_ms);
        }
        let status = match self.profile.contact(username) {
            Ok(contact) => Some(contact.status),
            Err(Error::UnknownContact) => None,
            Err(error) => return Err(error),
        };
        if status.is_some() && self.profile.observe_identity(&identity)? {
            self.report_changed_key(username);
            return Ok(());
        }
        match (claim, status) {
            (Claim::Request, None | Some(Status::RequestSent)) => {
                self.profile.request_contact(&identity, &key, now_ms)?;
                self.events.push_back(Event::ContactsChanged);
                self.notify(Notice::RequestSent(username.clone()));
                self.note_sealing_key(link, username, Some(&identity), sealing, now_ms)?;
            }
            // Their request arrived while the key was on its way.
            (Claim::Request, Some(Status::RequestReceived)) => {
                self.accept_contact(username, now_ms)?;
            }
            (Claim::Reset, Some(Status::Accepted)) => {
                self.profile.reset_session(username, &key, now_ms)?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Keeps the key to seal requests with, if it is from the contact as they are known.
    fn note_sealing_key(
        &mut self,
        link: LinkId,
        username: &Username,
        identity: Option<&VerifiedIdentity>,
        sealing: &SignedSealingKey,
        now_ms: u64,
    ) -> Result<()> {
        let is_known = match self.profile.contact(username) {
            Ok(contact) => contact.status != Status::KeyChanged,
            Err(Error::UnknownContact) => false,
            Err(error) => return Err(error),
        };
        let key = identity
            .filter(|_| is_known)
            .and_then(|identity| identity.verify_sealing_key(sealing).ok());
        match self.links.get_mut(&link) {
            Some(connection) if key.is_some() => connection.sealing_key = key,
            // Asking again right away would give the same.
            _ => {
                let until_ms = now_ms.saturating_add(DEFAULT_PAUSE_MS);
                self.held_until_ms.insert(username.clone(), until_ms);
            }
        }
        Ok(())
    }

    // Deliveries.

    fn open_request(
        &mut self,
        delivery: (LinkId, u64),
        delivery_id: [u8; 16],
        sealed: &[u8],
        now_ms: u64,
    ) -> std::result::Result<(), Fault> {
        match self.profile.open_request(&delivery_id, sealed)? {
            Some(Letter {
                sender: Some(sender),
                olm_type,
                ciphertext,
            }) => {
                let incoming = Incoming {
                    delivery_id,
                    sender,
                    olm_type,
                    ciphertext,
                };
                self.handle_delivery(delivery, incoming, now_ms)
            }
            // Anyone can leave something here. Nobody has to know about what is useless.
            _ => {
                self.acknowledge(delivery);
                Ok(())
            }
        }
    }

    fn open_letter(
        &mut self,
        delivery: (LinkId, u64),
        mailbox: &MailboxId,
        delivery_id: [u8; 16],
        sealed: &[u8],
        now_ms: u64,
    ) -> std::result::Result<(), Fault> {
        let Some((sender, mailbox)) = self.mailbox(mailbox)? else {
            return Ok(());
        };
        let letter = mailbox.open_letter(self.profile.server(), &delivery_id, sealed);
        let incoming = Incoming {
            delivery_id,
            sender,
            // An empty message is unreadable, which is what this is.
            olm_type: letter.as_ref().map_or(0, |letter| letter.olm_type),
            ciphertext: letter.map(|letter| letter.ciphertext).unwrap_or_default(),
        };
        self.handle_delivery(delivery, incoming, now_ms)
    }

    fn handle_delivery(
        &mut self,
        delivery: (LinkId, u64),
        incoming: Incoming,
        now_ms: u64,
    ) -> std::result::Result<(), Fault> {
        let (link, queue_id) = delivery;
        // Only a server that breaks its own limit gets here, to use up the memory.
        let waiting = self.lookups.values().flat_map(|lookup| &lookup.waiting);
        if waiting.filter(|(from, _, _)| *from == link).count() >= MAX_ACKS {
            return Err(Fault::Protocol);
        }
        let sender = incoming.sender.clone();
        if let Some(lookup) = self.lookups.get_mut(&sender)
            && !lookup.waiting.is_empty()
        {
            lookup.waiting.push((link, queue_id, incoming));
            return Ok(());
        }

        let status = self.profile.contact(&sender).ok().map(|c| c.status);
        match self.profile.receive(&incoming, now_ms)? {
            Received::Stranger | Received::OtherIdentity => {
                let lookup = self.lookups.entry(sender).or_default();
                lookup.waiting.push((link, queue_id, incoming));
                Ok(())
            }
            received => {
                self.recover(&incoming, status, &received)?;
                Ok(self.finish_delivery(delivery, &sender, status, received)?)
            }
        }
    }

    /// Processes the deliveries that waited for `identity`, or discards them without it.
    fn finish_lookup(
        &mut self,
        username: &Username,
        identity: Option<&VerifiedIdentity>,
        now_ms: u64,
    ) -> Result<()> {
        let waiting = self
            .lookups
            .get_mut(username)
            .map(|lookup| std::mem::take(&mut lookup.waiting))
            .unwrap_or_default();

        if let Some(identity) = identity {
            match self.profile.observe_identity(identity) {
                Ok(true) => self.report_changed_key(username),
                Ok(false) | Err(Error::UnknownContact) => {}
                Err(error) => return Err(error),
            }
        }
        for (link, queue_id, incoming) in waiting {
            let status = self.profile.contact(username).ok().map(|c| c.status);
            let received = match (self.profile.receive(&incoming, now_ms)?, identity) {
                (Received::Stranger, Some(identity)) => self
                    .profile
                    .receive_from_stranger(identity, &incoming, now_ms)?,
                (Received::Stranger, None) => Received::Discarded,
                // It was not written with the identity that the server gives either.
                (Received::OtherIdentity, _) => Received::Unreadable,
                (received, _) => received,
            };
            self.recover(&incoming, status, &received)?;
            self.finish_delivery((link, queue_id), username, status, received)?;
        }
        Ok(())
    }

    /// After something unreadable, notes that a new session is needed so that it does not
    /// go on.
    fn recover(
        &mut self,
        incoming: &Incoming,
        status: Option<Status>,
        received: &Received,
    ) -> Result<()> {
        if *received == Received::Unreadable && status.is_some() {
            self.profile.note_unreadable(incoming)?;
        }
        Ok(())
    }

    /// Reports the result and acknowledges the delivery, which is stored by now.
    fn finish_delivery(
        &mut self,
        (link, queue_id): (LinkId, u64),
        sender: &Username,
        status_before: Option<Status>,
        received: Received,
    ) -> Result<()> {
        match received {
            Received::New(envelope) => {
                self.events.push_back(Event::ContactsChanged);
                match (status_before, &envelope.body) {
                    (None, _) => self.notify(Notice::RequestReceived(sender.clone())),
                    (Some(Status::RequestSent), _) => {
                        self.notify(Notice::RequestAccepted(sender.clone()));
                    }
                    _ => {}
                }
                self.events
                    .push_back(Event::MessagesChanged(sender.clone()));
                let sender = sender.clone();
                match envelope.body {
                    Body::GroupInvite { .. } => {
                        self.events.push_back(Event::GroupsChanged);
                        self.events.push_back(Event::Invited(sender));
                    }
                    Body::GroupDecline { .. } => {
                        self.events.push_back(Event::GroupsChanged);
                        self.events.push_back(Event::InvitationDeclined(sender));
                    }
                    Body::GroupAccept { .. } | Body::GroupWelcome { .. } => {
                        self.events.push_back(Event::GroupsChanged);
                    }
                    Body::DeleteMessage { .. } => self.notify(Notice::MessageDeleted(sender)),
                    Body::ClearChat { .. } => self.notify(Notice::ChatCleared(sender)),
                    Body::AccountDeleted { .. } => self.notify(Notice::AccountGone(sender)),
                    Body::DeletionApplied { .. } => {
                        self.notify(Notice::DeletionConfirmed(sender));
                    }
                    // What was decided may not be what this message asked for.
                    Body::SetExpiry { .. } => {
                        let secs = self.profile.contact(&sender)?.expires_after_secs;
                        self.notify(Notice::ExpiryChanged(sender, secs));
                    }
                    Body::SetTemporary { .. } => {
                        let enabled = self.profile.contact(&sender)?.temporary;
                        self.notify(Notice::TemporaryChanged(sender, enabled));
                    }
                    _ => {}
                }
            }
            Received::Unreadable => self.notify(Notice::Unreadable(sender.clone())),
            Received::Unsupported => self.notify(Notice::Unsupported(sender.clone())),
            Received::Discarded | Received::Expired => {
                self.events.push_back(Event::ContactsChanged)
            }
            Received::Duplicate | Received::Stranger | Received::OtherIdentity => {}
        }
        self.acknowledge((link, queue_id));
        Ok(())
    }

    fn acknowledge(&mut self, (link, queue_id): (LinkId, u64)) {
        let queue_ids = vec![queue_id];
        self.request(link, ClientMessage::Ack { queue_ids }, Waiting::Ack);
    }

    // Helpers.

    /// Returns `None` if the identity is not from the person that was asked for.
    fn check(&self, username: &Username, identity: &SignedIdentity) -> Option<VerifiedIdentity> {
        VerifiedIdentity::check(identity, self.profile.server())
            .ok()
            .filter(|identity| identity.username() == username)
    }

    fn report_changed_key(&mut self, contact: &Username) {
        self.events.push_back(Event::ContactsChanged);
        self.notify(Notice::KeyChanged(contact.clone()));
    }

    /// The server gave something that its owner did not sign. It would do it again.
    fn report_invalid(&mut self, username: &Username) {
        self.refused_claims.insert(username.clone());
        self.notify(Notice::InvalidIdentity(username.clone()));
    }

    fn notify(&mut self, notice: Notice) {
        self.events.push_back(Event::Notice(notice));
    }

    fn is_ready(&mut self, link: LinkId, now_ms: u64) {
        let was_online = self.is_online();
        let Some(connection) = self.links.get_mut(&link) else {
            return;
        };
        connection.ready = true;
        connection.accepted = true;
        connection.last_use_ms = now_ms;
        if let Some(plan) = self.plans.get_mut(&connection.goal) {
            plan.backoff.reset();
        }
        self.last_delivery_ms = now_ms;
        if !was_online {
            self.events.push_back(Event::Online);
        }
    }

    fn note_use(&mut self, link: LinkId, now_ms: u64) {
        if let Some(connection) = self.links.get_mut(&link) {
            connection.last_use_ms = now_ms;
        }
    }

    /// Asks for something that has to be answered before asking for anything else.
    fn start(&mut self, link: LinkId, message: ClientMessage, waiting: Waiting) {
        self.request(link, message, waiting);
        if let Some(connection) = self.links.get_mut(&link) {
            connection.busy = true;
        }
    }

    fn finish(&mut self, link: LinkId) {
        if let Some(connection) = self.links.get_mut(&link) {
            connection.busy = false;
        }
    }

    fn request(&mut self, link: LinkId, message: ClientMessage, waiting: Waiting) {
        let Some(connection) = self.links.get_mut(&link) else {
            return;
        };
        connection.last_request = connection.last_request.wrapping_add(1);
        let request_id = connection.last_request;
        let frame = ClientFrame {
            request_id,
            message,
        };
        // Everything that this program creates fits in a frame.
        if let Ok(bytes) = frame.encode() {
            connection.waiting.insert(request_id, waiting);
            self.actions.push_back(Action::Send(link, bytes));
        }
    }
}

impl Connection {
    fn new(goal: Goal, now_ms: u64) -> Self {
        Self {
            goal,
            last_request: 0,
            waiting: HashMap::new(),
            ready: false,
            accepted: false,
            busy: false,
            opened_at_ms: now_ms,
            last_use_ms: now_ms,
            one_time_keys: None,
            sealing_key: None,
        }
    }
}

/// A number between 0 and `limit`, both included.
fn random_up_to(limit: u64) -> u64 {
    // Without randomness, waiting the most is the safe choice.
    random().map_or(limit, |bytes| u64::from_be_bytes(bytes) % (limit + 1))
}
