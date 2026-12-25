//! Speaks the transport protocol for an open profile.
//!
//! It never touches the network: it takes the frames that arrive, returns the ones to
//! send and reports what changed. That way every step can be tested without a server.

use std::collections::{HashMap, VecDeque};

use shsh_proto::{
    SignedIdentity, SignedKey,
    content::{Body, MessageId, Text},
    names::Username,
    transport::{
        ClientFrame, ClientMessage, ErrorCode, LOW_KEYS, MAX_ACKS, MAX_PUBLISHED_KEYS,
        PROTOCOL_VERSION, ServerFrame, ServerMessage,
    },
};

use crate::{
    Error, Result,
    contacts::Status,
    identity::{Purpose, VerifiedIdentity},
    privacy::Deleted,
    profile::{Incoming, Outgoing, Profile},
    receiving::Received,
    verification::VerificationCode,
};

/// Wait before trying again what the server refused without saying for how long.
const DEFAULT_PAUSE_MS: u64 = 60_000;
/// Without deliveries for this long, the server has nothing else waiting.
const QUIET_MS: u64 = 30_000;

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
    /// The server accepted this account.
    Online,
    /// The server does not want this connection, so close it.
    Refused {
        code: ErrorCode,
        retry_after_secs: Option<u32>,
    },
    ContactsChanged,
    MessagesChanged(Username),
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

/// What an answer from the server is for.
enum Waiting {
    Hello,
    Access,
    Keys {
        fallback: bool,
    },
    Claim {
        username: Username,
        purpose: Claim,
    },
    Identity(Username),
    Delivery([u8; 16], Username),
    Ack,
    /// The challenge to sign before deleting the account.
    LeaveChallenge,
    Leave,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Claim {
    Request,
    Session,
    /// To replace a session that failed.
    Reset,
}

#[derive(Default)]
struct Connection {
    last_request: u32,
    waiting: HashMap<u32, Waiting>,
    online: bool,
    publishing: bool,
    /// Whether a message was sent and the server has not answered.
    sending: bool,
    /// Deliveries that wait for the identity of their sender, in order.
    lookups: HashMap<Username, Vec<(u64, Incoming)>>,
    /// When the account was accepted or something last arrived.
    last_delivery_ms: u64,
    /// Whether the server was asked to delete the account.
    removing: bool,
}

pub struct Engine {
    profile: Profile,
    connection: Option<Connection>,
    frames: VecDeque<Vec<u8>>,
    events: VecDeque<Event>,
    /// When it makes sense to send again, to anyone and to each contact.
    paused_until_ms: u64,
    held_until_ms: HashMap<Username, u64>,
    /// Whether to delete the account without waiting for the contacts to be told.
    leave_now: bool,
}

impl Engine {
    pub fn new(profile: Profile) -> Self {
        Self {
            profile,
            connection: None,
            frames: VecDeque::new(),
            events: VecDeque::new(),
            paused_until_ms: 0,
            held_until_ms: HashMap::new(),
            leave_now: false,
        }
    }

    pub fn profile(&mut self) -> &mut Profile {
        &mut self.profile
    }

    /// Closes the connection and gives the profile back.
    pub fn into_profile(self) -> Profile {
        self.profile
    }

    pub fn is_online(&self) -> bool {
        self.connection.as_ref().is_some_and(|c| c.online)
    }

    /// The next frame to send, already encoded.
    pub fn next_frame(&mut self) -> Option<Vec<u8>> {
        self.frames.pop_front()
    }

    pub fn next_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Starts over with a new connection.
    pub fn connected(&mut self) {
        self.disconnected();
        self.connection = Some(Connection::default());
        self.request(
            ClientMessage::ClientHello {
                min_version: PROTOCOL_VERSION,
                max_version: PROTOCOL_VERSION,
            },
            Waiting::Hello,
        );
    }

    /// What was on its way stays stored, except for the requests to add someone.
    pub fn disconnected(&mut self) {
        self.frames.clear();
        let Some(connection) = self.connection.take() else {
            return;
        };
        for waiting in connection.waiting.into_values() {
            if let Waiting::Claim {
                username,
                purpose: Claim::Request,
            } = waiting
            {
                self.notify(Notice::RequestNotSent(username));
            }
        }
    }

    /// Call it every second or so, to send what had to wait.
    pub fn tick(&mut self, now_ms: u64) -> Result<()> {
        self.held_until_ms.retain(|_, until| *until > now_ms);
        self.delete_expired(now_ms)?;
        self.replace_old_fallback_key(now_ms)?;
        self.send_pending(now_ms)?;
        self.continue_leaving()
    }

    /// Processes a frame from the server. After an error, close the connection.
    pub fn receive(&mut self, bytes: &[u8], now_ms: u64) -> std::result::Result<(), Fault> {
        let frame = ServerFrame::decode(bytes).map_err(|_| Fault::Protocol)?;
        let connection = self.connection.as_mut().ok_or(Fault::Protocol)?;
        let waiting = match frame.request_id {
            Some(id) => Some(connection.waiting.remove(&id).ok_or(Fault::Protocol)?),
            None => None,
        };
        match (waiting, frame.message) {
            (None, message) => self.handle_unasked(message, now_ms)?,
            (
                Some(_),
                ServerMessage::Error {
                    code,
                    retry_after_secs,
                },
            ) if ends_connection(code) => self.refused(code, retry_after_secs),
            (
                Some(waiting),
                ServerMessage::Error {
                    code,
                    retry_after_secs,
                },
            ) => self.handle_refusal(waiting, code, retry_after_secs, now_ms)?,
            (Some(waiting), message) => self.handle_answer(waiting, message, now_ms)?,
        }
        self.send_pending(now_ms)?;
        self.continue_leaving()?;
        Ok(())
    }

    /// Call it before showing anything, besides [`Self::tick`].
    pub fn delete_expired(&mut self, now_ms: u64) -> Result<()> {
        for contact in self.profile.delete_expired(now_ms)? {
            self.events.push_back(Event::MessagesChanged(contact));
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
                self.send_pending(now_ms)?;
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
        Ok(())
    }

    pub fn accept_contact(&mut self, contact: &Username, now_ms: u64) -> Result<()> {
        self.profile.accept_contact(contact, now_ms)?;
        self.events.push_back(Event::ContactsChanged);
        self.send_pending(now_ms)
    }

    pub fn send_text(&mut self, contact: &Username, text: Text, now_ms: u64) -> Result<()> {
        self.profile.send_text(contact, text, now_ms)?;
        self.events
            .push_back(Event::MessagesChanged(contact.clone()));
        self.send_pending(now_ms)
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
        self.send_pending(now_ms)
    }

    /// Returns how many contacts could not be asked to do the same.
    pub fn clear_every_chat(&mut self, now_ms: u64) -> Result<usize> {
        let only_here = self.profile.clear_every_chat(now_ms)?;
        for contact in self.profile.contacts()? {
            self.events
                .push_back(Event::MessagesChanged(contact.username));
        }
        self.send_pending(now_ms)?;
        Ok(only_here)
    }

    pub fn set_expiry(&mut self, contact: &Username, secs: Option<u32>, now_ms: u64) -> Result<()> {
        self.profile.set_expiry(contact, secs, now_ms)?;
        self.events.push_back(Event::ContactsChanged);
        self.notify(Notice::ExpiryChanged(contact.clone(), secs));
        self.send_pending(now_ms)
    }

    pub fn set_temporary(&mut self, contact: &Username, enabled: bool, now_ms: u64) -> Result<()> {
        self.profile.set_temporary(contact, enabled, now_ms)?;
        self.events.push_back(Event::ContactsChanged);
        self.notify(Notice::TemporaryChanged(contact.clone(), enabled));
        self.send_pending(now_ms)
    }

    /// Tells every contact to delete their chat, and then deletes the account. It ends
    /// with [`Event::AccountRemoved`]. If the connection is lost, it goes on later.
    pub fn leave(&mut self, now_ms: u64) -> Result<()> {
        self.profile.start_leaving(now_ms)?;
        self.events.push_back(Event::ContactsChanged);
        self.send_pending(now_ms)?;
        self.continue_leaving()
    }

    /// Goes on with [`Self::leave`] without waiting for the contacts that are left.
    pub fn leave_now(&mut self) -> Result<()> {
        self.leave_now = true;
        self.continue_leaving()
    }

    fn continue_leaving(&mut self) -> Result<()> {
        let ready = self
            .connection
            .as_ref()
            .is_some_and(|c| c.online && !c.removing);
        if !ready || !self.profile.is_leaving()? {
            return Ok(());
        }
        let told = self.profile.pending()?.iter().all(|m| !m.persistent);
        if told || self.leave_now {
            self.set_removing(true);
            self.request(ClientMessage::RequestChallenge, Waiting::LeaveChallenge);
        }
        Ok(())
    }

    fn set_removing(&mut self, removing: bool) {
        if let Some(connection) = &mut self.connection {
            connection.removing = removing;
        }
    }

    /// See [`Profile::confirm_code`].
    pub fn confirm_code(&mut self, contact: &Username, code: &VerificationCode) -> Result<()> {
        self.profile.confirm_code(contact, code)?;
        self.events.push_back(Event::ContactsChanged);
        if self.is_online() {
            self.claim_missing_session(contact)?;
        }
        Ok(())
    }

    // What the server says.

    fn handle_unasked(
        &mut self,
        message: ServerMessage,
        now_ms: u64,
    ) -> std::result::Result<(), Fault> {
        match message {
            ServerMessage::Deliver {
                queue_id,
                delivery_id,
                sender,
                olm_type,
                ciphertext,
            } if self.is_online() => {
                let incoming = Incoming {
                    delivery_id,
                    sender,
                    olm_type,
                    ciphertext,
                };
                self.handle_delivery(queue_id, incoming, now_ms)?;
            }
            ServerMessage::KeysLow { one_time_keys } if self.is_online() => {
                self.publish_keys(one_time_keys)?;
            }
            ServerMessage::Error {
                code,
                retry_after_secs,
            } => self.refused(code, retry_after_secs),
            _ => return Err(Fault::Protocol),
        }
        Ok(())
    }

    fn handle_answer(
        &mut self,
        waiting: Waiting,
        message: ServerMessage,
        now_ms: u64,
    ) -> std::result::Result<(), Fault> {
        match (waiting, message) {
            (Waiting::Hello, ServerMessage::ServerHello { version, challenge }) => {
                if version != PROTOCOL_VERSION {
                    return Err(Fault::Protocol);
                }
                self.authenticate(&challenge)?;
            }
            (Waiting::Access, ServerMessage::Authenticated { one_time_keys, .. }) => {
                if !self.profile.is_registered()? {
                    self.profile.mark_registered()?;
                }
                if let Some(connection) = &mut self.connection {
                    connection.online = true;
                    connection.last_delivery_ms = now_ms;
                }
                self.events.push_back(Event::Online);
                self.publish_keys(one_time_keys)?;
                for contact in self.profile.contacts()? {
                    if contact.status == Status::Accepted {
                        self.claim_missing_session(&contact.username)?;
                        self.claim_reset(&contact.username, now_ms)?;
                    }
                }
            }
            (Waiting::Keys { fallback }, ServerMessage::KeysPublished { .. }) => {
                if fallback {
                    self.profile.confirm_fallback_key(now_ms)?;
                }
                if let Some(connection) = &mut self.connection {
                    connection.publishing = false;
                }
            }
            (Waiting::Claim { username, purpose }, ServerMessage::ClaimedKey { identity, key }) => {
                self.handle_claimed(&username, purpose, &identity, &key, now_ms)?;
            }
            (Waiting::Identity(username), ServerMessage::Identity(identity)) => {
                let identity = self.check(&username, &identity);
                if identity.is_none() {
                    self.notify(Notice::InvalidIdentity(username.clone()));
                }
                self.finish_lookup(&username, identity.as_ref(), now_ms)?;
            }
            (Waiting::Delivery(delivery_id, recipient), ServerMessage::Accepted) => {
                self.profile.mark_accepted(&delivery_id, now_ms)?;
                self.set_sending(false);
                self.events.push_back(Event::MessagesChanged(recipient));
            }
            (Waiting::Ack, ServerMessage::Acked) => {}
            (Waiting::LeaveChallenge, ServerMessage::Challenge { challenge }) => {
                let challenge_signature = self
                    .profile
                    .sign_challenge(Purpose::DeleteAccount, &challenge)?;
                self.request(
                    ClientMessage::DeleteAccount {
                        challenge_signature,
                    },
                    Waiting::Leave,
                );
            }
            (Waiting::Leave, ServerMessage::AccountRemoved) => {
                self.events.push_back(Event::AccountRemoved);
            }
            _ => return Err(Fault::Protocol),
        }
        Ok(())
    }

    /// The server did not do something, but the connection goes on.
    fn handle_refusal(
        &mut self,
        waiting: Waiting,
        code: ErrorCode,
        retry_after_secs: Option<u32>,
        now_ms: u64,
    ) -> std::result::Result<(), Fault> {
        let pause_ms = retry_after_secs.map_or(DEFAULT_PAUSE_MS, |secs| u64::from(secs) * 1000);
        let until_ms = now_ms.saturating_add(pause_ms);
        match waiting {
            Waiting::Hello | Waiting::Access => self.refused(code, retry_after_secs),
            Waiting::Keys { .. } => {
                if let Some(connection) = &mut self.connection {
                    connection.publishing = false;
                }
            }
            // Nobody asked for this one. The next connection tries again.
            Waiting::Claim {
                purpose: Claim::Reset,
                ..
            } => {}
            Waiting::Claim { username, .. } => self.notify(match code {
                ErrorCode::UnknownUser => Notice::UnknownUser(username),
                _ => Notice::TooManyRequests,
            }),
            // Keeping these deliveries would hold back the ones that come after.
            Waiting::Identity(username) => self.finish_lookup(&username, None, now_ms)?,
            Waiting::Delivery(delivery_id, recipient) => {
                self.set_sending(false);
                match code {
                    ErrorCode::UnknownUser => {
                        self.profile.mark_failed(&delivery_id)?;
                        self.events
                            .push_back(Event::MessagesChanged(recipient.clone()));
                        self.notify(Notice::NotDelivered(recipient));
                    }
                    ErrorCode::RateLimited => self.paused_until_ms = until_ms,
                    _ => {
                        self.held_until_ms.insert(recipient, until_ms);
                    }
                }
            }
            Waiting::Ack => {}
            // The next tick asks again.
            Waiting::LeaveChallenge | Waiting::Leave => self.set_removing(false),
        }
        Ok(())
    }

    fn authenticate(&mut self, challenge: &[u8; 32]) -> Result<()> {
        let message = if self.profile.is_registered()? {
            ClientMessage::Login {
                username: self.profile.username().clone(),
                challenge_signature: self.profile.sign_challenge(Purpose::Login, challenge)?,
            }
        } else {
            ClientMessage::Register {
                identity: self.profile.signed_identity()?,
                challenge_signature: self.profile.sign_challenge(Purpose::Register, challenge)?,
            }
        };
        self.request(message, Waiting::Access);
        Ok(())
    }

    fn publish_keys(&mut self, one_time_keys: u32) -> Result<()> {
        let needs_fallback = self.profile.needs_fallback_key()?;
        if self.is_publishing() || (one_time_keys >= LOW_KEYS && !needs_fallback) {
            return Ok(());
        }
        let stored = usize::try_from(one_time_keys).unwrap_or(usize::MAX);
        self.publish(MAX_PUBLISHED_KEYS.saturating_sub(stored), needs_fallback)
    }

    /// Only the previous fallback key keeps working. That is why a new one waits until
    /// everything that could be using it was read.
    fn replace_old_fallback_key(&mut self, now_ms: u64) -> Result<()> {
        let quiet = self.connection.as_ref().is_some_and(|c| {
            let idle_ms = now_ms.saturating_sub(c.last_delivery_ms);
            c.online && !c.publishing && c.lookups.is_empty() && idle_ms >= QUIET_MS
        });
        if quiet && self.profile.is_fallback_key_old(now_ms)? {
            // No one-time keys: the server says on its own when it needs more.
            self.publish(0, true)?;
        }
        Ok(())
    }

    fn is_publishing(&self) -> bool {
        self.connection.as_ref().is_none_or(|c| c.publishing)
    }

    fn publish(&mut self, one_time_keys: usize, with_fallback: bool) -> Result<()> {
        let one_time = self.profile.generate_one_time_keys(one_time_keys)?;
        let fallback = if with_fallback {
            Some(self.profile.rotate_fallback_key()?)
        } else {
            None
        };
        if let Some(connection) = &mut self.connection {
            connection.publishing = true;
        }
        let waiting = Waiting::Keys {
            fallback: fallback.is_some(),
        };
        self.request(ClientMessage::PublishKeys { one_time, fallback }, waiting);
        Ok(())
    }

    fn handle_claimed(
        &mut self,
        username: &Username,
        purpose: Claim,
        identity: &SignedIdentity,
        key: &SignedKey,
        now_ms: u64,
    ) -> Result<()> {
        match self.use_claimed(username, purpose, identity, key, now_ms) {
            // Its owner signed something that is not a key. If this was a local failure,
            // a contact could end the connection every time.
            Err(Error::InvalidKey) => self.notify(Notice::InvalidIdentity(username.clone())),
            result => result?,
        }
        Ok(())
    }

    fn use_claimed(
        &mut self,
        username: &Username,
        purpose: Claim,
        identity: &SignedIdentity,
        key: &SignedKey,
        now_ms: u64,
    ) -> Result<()> {
        let checked = self
            .check(username, identity)
            .and_then(|identity| Some((identity.verify_key(key).ok()?, identity)));
        let Some((key, identity)) = checked else {
            self.notify(Notice::InvalidIdentity(username.clone()));
            return Ok(());
        };
        let status = match self.profile.contact(username) {
            Ok(contact) => Some(contact.status),
            Err(Error::UnknownContact) => None,
            Err(error) => return Err(error),
        };
        if status.is_some() && self.profile.observe_identity(&identity)? {
            self.report_changed_key(username);
            return Ok(());
        }
        match (purpose, status) {
            (Claim::Request, None | Some(Status::RequestSent)) => {
                self.profile.request_contact(&identity, &key, now_ms)?;
                self.events.push_back(Event::ContactsChanged);
                self.notify(Notice::RequestSent(username.clone()));
            }
            // Their request arrived while the key was on its way.
            (Claim::Request, Some(Status::RequestReceived)) => {
                self.accept_contact(username, now_ms)?;
            }
            (Claim::Session, Some(Status::Accepted)) if self.profile.needs_session(username)? => {
                self.profile.start_session(username, &key)?;
            }
            (Claim::Reset, Some(Status::Accepted)) => {
                self.profile.reset_session(username, &key, now_ms)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_delivery(
        &mut self,
        queue_id: u64,
        incoming: Incoming,
        now_ms: u64,
    ) -> std::result::Result<(), Fault> {
        // Only a server that breaks its own limit gets here, to use up the memory.
        let waiting = self.connection.iter().flat_map(|c| c.lookups.values());
        if waiting.map(Vec::len).sum::<usize>() >= MAX_ACKS {
            return Err(Fault::Protocol);
        }
        let sender = incoming.sender.clone();
        if let Some(connection) = &mut self.connection {
            connection.last_delivery_ms = now_ms;
        }
        let lookups = self.connection.as_mut().map(|c| &mut c.lookups);
        if let Some(waiting) = lookups.and_then(|lookups| lookups.get_mut(&sender)) {
            waiting.push((queue_id, incoming));
            return Ok(());
        }

        let status = self.profile.contact(&sender).ok().map(|c| c.status);
        match self.profile.receive(&incoming, now_ms)? {
            Received::Stranger | Received::OtherIdentity => {
                if let Some(connection) = &mut self.connection {
                    connection
                        .lookups
                        .insert(sender.clone(), vec![(queue_id, incoming)]);
                }
                let username = sender.clone();
                self.request(
                    ClientMessage::GetIdentity { username },
                    Waiting::Identity(sender),
                );
                Ok(())
            }
            received => {
                self.recover(&incoming, status, &received, now_ms)?;
                Ok(self.finish_delivery(queue_id, &sender, status, received)?)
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
        let lookups = self.connection.as_mut().map(|c| &mut c.lookups);
        let waiting = lookups.and_then(|l| l.remove(username)).unwrap_or_default();

        if let Some(identity) = identity {
            match self.profile.observe_identity(identity) {
                Ok(true) => self.report_changed_key(username),
                Ok(false) | Err(Error::UnknownContact) => {}
                Err(error) => return Err(error),
            }
        }
        for (queue_id, incoming) in waiting {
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
            self.recover(&incoming, status, &received, now_ms)?;
            self.finish_delivery(queue_id, username, status, received)?;
        }
        Ok(())
    }

    /// After something unreadable, prepares a new session so that it does not go on.
    fn recover(
        &mut self,
        incoming: &Incoming,
        status: Option<Status>,
        received: &Received,
        now_ms: u64,
    ) -> Result<()> {
        if *received == Received::Unreadable && status.is_some() {
            self.profile.note_unreadable(incoming)?;
            self.claim_reset(&incoming.sender, now_ms)?;
        }
        Ok(())
    }

    fn claim_reset(&mut self, contact: &Username, now_ms: u64) -> Result<()> {
        let is_reset = |waiting: &Waiting| matches!(waiting, Waiting::Claim { username, purpose: Claim::Reset } if username == contact);
        let claimed = self
            .connection
            .as_ref()
            .is_some_and(|c| c.waiting.values().any(is_reset));
        if !claimed && self.profile.should_reset_session(contact, now_ms)? {
            self.claim(contact, Claim::Reset);
        }
        Ok(())
    }

    /// Reports the result and acknowledges the delivery, which is stored by now.
    fn finish_delivery(
        &mut self,
        queue_id: u64,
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
        let queue_ids = vec![queue_id];
        self.request(ClientMessage::Ack { queue_ids }, Waiting::Ack);
        Ok(())
    }

    // Helpers.

    /// Sends the oldest message that can go now. One at a time, so they arrive in order.
    fn send_pending(&mut self, now_ms: u64) -> Result<()> {
        let busy = self.connection.as_ref().is_none_or(|c| c.sending);
        if busy || !self.is_online() || now_ms < self.paused_until_ms {
            return Ok(());
        }
        let mut next = self.next_pending(now_ms)?;
        if next.is_none() && !self.profile.is_leaving()? {
            // Receipts go last. While other messages are sent, more of them join.
            self.profile.write_receipts(now_ms)?;
            next = self.next_pending(now_ms)?;
        }
        if let Some(message) = next {
            self.set_sending(true);
            let waiting = Waiting::Delivery(message.delivery_id, message.recipient.clone());
            self.request(
                ClientMessage::Send {
                    delivery_id: message.delivery_id,
                    recipient: message.recipient,
                    persistent: message.persistent,
                    olm_type: message.olm_type,
                    ciphertext: message.ciphertext,
                },
                waiting,
            );
        }
        Ok(())
    }

    fn next_pending(&mut self, now_ms: u64) -> Result<Option<Outgoing>> {
        let pending = self.profile.pending()?;
        Ok(pending.into_iter().find(|message| {
            let held = self.held_until_ms.get(&message.recipient);
            held.is_none_or(|until| now_ms >= *until)
        }))
    }

    fn set_sending(&mut self, sending: bool) {
        if let Some(connection) = &mut self.connection {
            connection.sending = sending;
        }
    }

    fn claim_missing_session(&mut self, contact: &Username) -> Result<()> {
        if self.profile.needs_session(contact)? {
            self.claim(contact, Claim::Session);
        }
        Ok(())
    }

    fn claim(&mut self, username: &Username, purpose: Claim) {
        let username = username.clone();
        self.request(
            ClientMessage::ClaimKey {
                username: username.clone(),
            },
            Waiting::Claim { username, purpose },
        );
    }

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

    fn refused(&mut self, code: ErrorCode, retry_after_secs: Option<u32>) {
        self.events.push_back(Event::Refused {
            code,
            retry_after_secs,
        });
    }

    fn notify(&mut self, notice: Notice) {
        self.events.push_back(Event::Notice(notice));
    }

    fn request(&mut self, message: ClientMessage, waiting: Waiting) {
        let Some(connection) = &mut self.connection else {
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
            self.frames.push_back(bytes);
        }
    }
}

fn ends_connection(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::Malformed
            | ErrorCode::UnsupportedVersion
            | ErrorCode::AuthFailed
            | ErrorCode::ChallengeExpired
            | ErrorCode::SessionReplaced
    )
}
