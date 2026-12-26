//! One WebSocket connection, from the greeting to the end.
//!
//! The first message after the greeting decides what the connection is for, and it can do
//! nothing else. That way no client can show by accident that two mailboxes, or a mailbox
//! and an account, are from the same person.

use std::{sync::Arc, time::Duration};

use axum::extract::ws::{Message, WebSocket};
use shsh_core::{
    group_mailbox::{GroupPurpose, check_group_challenge},
    identity::{Purpose, VerifiedIdentity},
    mailbox::{MailboxPurpose, check_mailbox_challenge, hash_permit},
};
use shsh_proto::{
    KeyKind, Signature, SignedIdentity, SignedKey,
    mailbox::{MailboxId, Secret},
    names::Username,
    transport::{
        ClientFrame, ClientMessage, ErrorCode, LOW_KEYS, MAX_ACKS, PROTOCOL_VERSION, ServerFrame,
        ServerMessage,
    },
};
use tokio::{
    sync::mpsc,
    time::{Instant, interval, sleep_until, timeout},
};

use crate::{
    database::{Account, DatabaseError, Enqueued, NewLetter, Published},
    groups::{Added, GroupUpdate, NewGroup, ReaderKey},
    hub::{Event, Inbox},
    limits::{Bucket, RetryAfterSecs, Subject},
    server::Shared,
};

/// How long a connection can take to say what it is for.
const START_LIMIT: Duration = Duration::from_secs(30);
const CHALLENGE_LIFETIME_MS: u64 = 30_000;
const PING_PERIOD: Duration = Duration::from_secs(30);
const IDLE_LIMIT: Duration = Duration::from_secs(90);
const SEND_LIMIT: Duration = Duration::from_secs(30);
const CLOSE_LIMIT: Duration = Duration::from_secs(5);
const MAX_IN_FLIGHT: usize = MAX_ACKS;

/// The connection is over. There is nobody left to tell.
struct Closed;

/// Why a request was not fulfilled.
struct Refusal {
    code: ErrorCode,
    retry_after_secs: Option<u32>,
}

impl From<ErrorCode> for Refusal {
    fn from(code: ErrorCode) -> Self {
        Self {
            code,
            retry_after_secs: None,
        }
    }
}

impl From<RetryAfterSecs> for Refusal {
    fn from(RetryAfterSecs(secs): RetryAfterSecs) -> Self {
        Self {
            code: ErrorCode::RateLimited,
            retry_after_secs: Some(secs),
        }
    }
}

impl From<DatabaseError> for Refusal {
    fn from(error: DatabaseError) -> Self {
        eprintln!("a request failed: {error}");
        ErrorCode::Internal.into()
    }
}

struct Challenge {
    bytes: [u8; 32],
    issued_at_ms: u64,
}

/// What a connection is for.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Purposed {
    Account(Username),
    Reader(MailboxId),
    Writer(MailboxId),
    Lookup(Username),
    GroupReader(MailboxId, ReaderKey),
    GroupWriter(MailboxId),
    GroupManager(MailboxId),
}

struct Connection {
    socket: WebSocket,
    shared: Arc<Shared>,
    frames: Bucket,
    challenge: Option<Challenge>,
    purpose: Option<Purposed>,
    /// The account that proved who it is.
    account: Option<(Account, VerifiedIdentity)>,
    reading: Option<Reading>,
}

/// An inbox whose owner proved that it is theirs.
struct Reading {
    inbox: Inbox,
    id: u64,
    events: mpsc::Receiver<Event>,
    /// What was delivered here and the client has not acknowledged, with its position.
    in_flight: Vec<(u64, i64)>,
    /// The last thing of the inbox that was delivered here.
    position: i64,
}

impl Reading {
    async fn next_event(reading: &mut Option<Self>) -> Option<Event> {
        match reading {
            Some(reading) => reading.events.recv().await,
            None => std::future::pending().await,
        }
    }

    /// The position up to which nothing is left to acknowledge.
    fn done(&self) -> i64 {
        let positions = self.in_flight.iter().map(|(_, position)| *position);
        positions
            .min()
            .map_or(self.position, |first| first.saturating_sub(1))
    }
}

pub async fn serve(socket: WebSocket, shared: Arc<Shared>) {
    let frames = Bucket::new(
        shared.config.limits.frames_per_connection,
        shared.clock.now_ms(),
    );
    let mut connection = Connection {
        socket,
        shared: Arc::clone(&shared),
        frames,
        challenge: None,
        purpose: None,
        account: None,
        reading: None,
    };
    // Every way out is an error, because only a closed socket ends it.
    let Err(Closed) = connection.run().await;
    if let Some(reading) = connection.reading {
        shared.hub.disconnect(&reading.inbox, reading.id);
    }
}

impl Connection {
    async fn run(&mut self) -> Result<std::convert::Infallible, Closed> {
        let deadline = Instant::now() + START_LIMIT;
        let mut greeted = false;
        let mut ping = interval(PING_PERIOD);
        let mut last_seen = Instant::now();
        loop {
            self.deliver().await?;
            let started = match self.purpose {
                Some(Purposed::Account(_) | Purposed::Reader(_) | Purposed::GroupReader(..)) => {
                    self.reading.is_some()
                }
                Some(_) => true,
                None => false,
            };
            tokio::select! {
                event = Reading::next_event(&mut self.reading) => match event {
                    Some(Event::Mail) => {}
                    Some(Event::KeysLow(one_time_keys)) => {
                        self.send(None, ServerMessage::KeysLow { one_time_keys }).await?;
                    }
                    None => return self.end_reading().await,
                },
                message = self.socket.recv() => {
                    last_seen = Instant::now();
                    if let Some(frame) = self.read(message).await? {
                        if greeted {
                            self.handle(frame).await?;
                        } else {
                            self.greet(frame).await?;
                            greeted = true;
                        }
                    }
                }
                _ = ping.tick() => {
                    if last_seen.elapsed() > IDLE_LIMIT {
                        return self.close().await;
                    }
                    self.send_raw(Message::Ping(Vec::new().into())).await?;
                }
                () = sleep_until(deadline), if !started => return self.close().await,
            }
        }
    }

    async fn greet(&mut self, hello: ClientFrame) -> Result<(), Closed> {
        let request = Some(hello.request_id);
        let ClientMessage::ClientHello {
            min_version,
            max_version,
        } = hello.message
        else {
            return self.fail(request, ErrorCode::Malformed).await;
        };
        let version = PROTOCOL_VERSION;
        if !(min_version..=max_version).contains(&version) {
            return self.fail(request, ErrorCode::UnsupportedVersion).await;
        }
        let Ok(challenge) = self.new_challenge() else {
            return self.fail(request, ErrorCode::Internal).await;
        };
        self.send(request, ServerMessage::ServerHello { version, challenge })
            .await
    }

    async fn handle(&mut self, frame: ClientFrame) -> Result<(), Closed> {
        let request = Some(frame.request_id);
        match self.fulfill(frame.message).await {
            Ok(
                answer @ (ServerMessage::AccountRemoved
                | ServerMessage::MailboxRemoved
                | ServerMessage::GroupRemoved),
            ) => {
                self.send(request, answer).await?;
                self.close().await
            }
            Ok(answer) => self.send(request, answer).await,
            Err(refusal) => {
                let ends = matches!(
                    refusal.code,
                    ErrorCode::Malformed | ErrorCode::AuthFailed | ErrorCode::ChallengeExpired
                );
                self.refuse(request, refusal).await?;
                if ends { self.close().await } else { Ok(()) }
            }
        }
    }

    /// Notes what the connection is for, or makes sure that it is still for that.
    fn is_for(&mut self, purpose: Purposed) -> Result<(), Refusal> {
        if *self.purpose.get_or_insert_with(|| purpose.clone()) == purpose {
            Ok(())
        } else {
            Err(ErrorCode::Malformed.into())
        }
    }

    async fn fulfill(&mut self, message: ClientMessage) -> Result<ServerMessage, Refusal> {
        match message {
            ClientMessage::ClientHello { .. } => Err(ErrorCode::Malformed.into()),
            ClientMessage::RequestChallenge => Ok(ServerMessage::Challenge {
                challenge: self.new_challenge()?,
            }),

            ClientMessage::Register {
                identity,
                challenge_signature,
            } => self.register(identity, &challenge_signature).await,
            ClientMessage::Login {
                username,
                challenge_signature,
            } => self.log_in(username, &challenge_signature).await,
            ClientMessage::PublishKeys {
                one_time,
                fallback,
                sealing,
            } => {
                let (account, identity) = self.account.as_ref().ok_or(ErrorCode::Malformed)?;
                check_keys(identity, &one_time, KeyKind::OneTime)?;
                check_keys(identity, fallback.as_slice(), KeyKind::Fallback)?;
                if let Some(key) = &sealing {
                    identity
                        .verify_sealing_key(key)
                        .map_err(|_| ErrorCode::InvalidKey)?;
                }
                let id = account.id;
                let publish = move |database: &mut crate::database::Database| {
                    database.publish_keys(id, &one_time, fallback.as_ref(), sealing.as_ref())
                };
                let one_time_keys = self
                    .shared
                    .with_database(publish)
                    .await?
                    .ok_or(ErrorCode::RateLimited)?;
                Ok(ServerMessage::KeysPublished { one_time_keys })
            }
            ClientMessage::DeleteAccount {
                challenge_signature,
            } => {
                let account = self.account.as_ref().ok_or(ErrorCode::Malformed)?;
                let account = account.0.clone();
                let purpose = Purpose::DeleteAccount;
                self.check_identity(&account.identity, purpose, &challenge_signature)?;
                self.shared
                    .with_database(move |database| database.delete_account(&account))
                    .await?;
                Ok(ServerMessage::AccountRemoved)
            }

            ClientMessage::GetIdentity { username } => {
                self.is_for(Purposed::Lookup(username.clone()))?;
                let Published { identity, sealing } = self.look_up(&username).await?;
                Ok(ServerMessage::Identity { identity, sealing })
            }
            ClientMessage::ClaimKey { username } => {
                self.is_for(Purposed::Lookup(username.clone()))?;
                self.look_up(&username).await?;
                self.claim_key(username).await
            }
            ClientMessage::SendRequest {
                username,
                delivery_id,
                sealed,
            } => {
                self.is_for(Purposed::Lookup(username.clone()))?;
                self.leave_request(username, delivery_id, sealed).await
            }

            ClientMessage::CreateMailbox {
                mailbox,
                read_key,
                permit_hash,
                challenge_signature,
            } => {
                self.is_for(Purposed::Reader(mailbox))?;
                let purpose = MailboxPurpose::Create {
                    permit_hash: &permit_hash,
                };
                self.check_mailbox(&mailbox, &read_key, purpose, &challenge_signature)?;
                self.create_mailbox(mailbox, read_key, permit_hash).await?;
                self.read_mailbox(mailbox).await
            }
            ClientMessage::OpenMailbox {
                mailbox,
                challenge_signature,
            } => {
                self.is_for(Purposed::Reader(mailbox))?;
                let read_key = self.read_key(mailbox).await?;
                let purpose = MailboxPurpose::Open;
                self.check_mailbox(&mailbox, &read_key, purpose, &challenge_signature)?;
                self.read_mailbox(mailbox).await
            }
            ClientMessage::DeleteMailbox {
                mailbox,
                challenge_signature,
            } => {
                self.is_for(Purposed::Reader(mailbox))?;
                let read_key = self.read_key(mailbox).await?;
                let purpose = MailboxPurpose::Delete;
                self.check_mailbox(&mailbox, &read_key, purpose, &challenge_signature)?;
                self.shared
                    .with_database(move |database| database.delete_mailbox(&mailbox))
                    .await?;
                Ok(ServerMessage::MailboxRemoved)
            }
            ClientMessage::Write {
                mailbox,
                permit,
                delivery_id,
                persistent,
                sealed,
            } => {
                self.is_for(Purposed::Writer(mailbox))?;
                let letter = NewLetter {
                    mailbox,
                    delivery_id,
                    persistent,
                    sealed,
                };
                self.write(letter, &permit).await
            }

            ClientMessage::Ack { queue_ids } => {
                let reading = self.reading.as_mut().ok_or(ErrorCode::Malformed)?;
                reading.in_flight.retain(|(id, _)| !queue_ids.contains(id));
                let (inbox, done) = (reading.inbox.clone(), reading.done());
                self.shared
                    .with_database(move |database| database.acknowledge(&inbox, &queue_ids, done))
                    .await?;
                Ok(ServerMessage::Acked)
            }

            message @ (ClientMessage::CreateGroup { .. }
            | ClientMessage::OpenGroup { .. }
            | ClientMessage::LeaveGroup { .. }
            | ClientMessage::AddReader { .. }
            | ClientMessage::UpdateGroup { .. }
            | ClientMessage::DeleteGroup { .. }
            | ClientMessage::WriteGroup { .. }) => self.fulfill_for_group(message).await,
        }
    }

    async fn fulfill_for_group(
        &mut self,
        message: ClientMessage,
    ) -> Result<ServerMessage, Refusal> {
        match message {
            ClientMessage::CreateGroup {
                group,
                manage_key,
                reader,
                permit_hash,
                challenge_signature,
            } => {
                self.is_for(Purposed::GroupManager(group))?;
                let purpose = GroupPurpose::Create {
                    reader: &reader,
                    permit_hash: &permit_hash,
                };
                self.check_group(&group, &manage_key, purpose, &challenge_signature)?;
                let group = NewGroup {
                    id: group,
                    manage_key,
                    reader,
                    permit_hash,
                };
                self.create_group(group).await
            }
            ClientMessage::OpenGroup {
                group,
                reader,
                challenge_signature,
            } => {
                self.is_for(Purposed::GroupReader(group, reader))?;
                let purpose = GroupPurpose::Open;
                self.check_group(&group, &reader, purpose, &challenge_signature)?;
                self.open_group(group, reader).await
            }
            ClientMessage::LeaveGroup {
                group,
                reader,
                challenge_signature,
            } => {
                self.is_for(Purposed::GroupReader(group, reader))?;
                let purpose = GroupPurpose::Leave;
                self.check_group(&group, &reader, purpose, &challenge_signature)?;
                self.shared
                    .with_database(move |database| database.leave_group(&group, &reader))
                    .await?;
                self.shared.hub.end(&Inbox::Group(group, reader));
                Ok(ServerMessage::GroupRemoved)
            }
            ClientMessage::AddReader {
                group,
                permit,
                reader,
            } => {
                self.is_for(Purposed::GroupWriter(group))?;
                self.check_group_permit(group, &permit).await?;
                let now_ms = self.shared.clock.now_ms();
                let added = self
                    .shared
                    .with_database(move |database| database.add_reader(&group, &reader, now_ms))
                    .await?;
                match added {
                    Added::Yes => Ok(ServerMessage::GroupChanged),
                    Added::UnknownGroup => Err(ErrorCode::UnknownMailbox.into()),
                    Added::Full => Err(ErrorCode::GroupFull.into()),
                }
            }
            ClientMessage::UpdateGroup {
                group,
                readers,
                permit_hash,
                manage_key,
                challenge_signature,
            } => {
                self.is_for(Purposed::GroupManager(group))?;
                let current = self.manage_key(group).await?;
                let purpose = GroupPurpose::Update {
                    readers: &readers,
                    permit_hash: &permit_hash,
                    manage_key: &manage_key,
                };
                self.check_group(&group, &current, purpose, &challenge_signature)?;
                let update = GroupUpdate {
                    readers,
                    permit_hash,
                    manage_key,
                };
                let removed = self
                    .shared
                    .with_database(move |database| database.update_group(&group, &update))
                    .await?;
                self.end_readers(group, removed);
                Ok(ServerMessage::GroupChanged)
            }
            ClientMessage::DeleteGroup {
                group,
                challenge_signature,
            } => {
                self.is_for(Purposed::GroupManager(group))?;
                let current = self.manage_key(group).await?;
                let purpose = GroupPurpose::Delete;
                self.check_group(&group, &current, purpose, &challenge_signature)?;
                let readers = self
                    .shared
                    .with_database(move |database| database.delete_group(&group))
                    .await?;
                self.end_readers(group, readers);
                Ok(ServerMessage::GroupRemoved)
            }
            ClientMessage::WriteGroup {
                group,
                permit,
                delivery_id,
                persistent,
                only,
                sealed,
            } => {
                self.is_for(Purposed::GroupWriter(group))?;
                self.check_group_permit(group, &permit).await?;
                let letter = NewLetter {
                    mailbox: group,
                    delivery_id,
                    persistent,
                    sealed,
                };
                self.write_group(letter, only).await
            }
            _ => Err(ErrorCode::Malformed.into()),
        }
    }

    // Accounts.

    async fn register(
        &mut self,
        identity: SignedIdentity,
        signature: &Signature,
    ) -> Result<ServerMessage, Refusal> {
        self.is_for(Purposed::Account(identity.username.clone()))?;
        if self.account.is_some() {
            return Err(ErrorCode::Malformed.into());
        }
        let verified = self.check_identity(&identity, Purpose::Register, signature)?;
        self.take(Subject::NewAccounts, self.shared.config.limits.new_accounts)?;
        let account = self
            .shared
            .with_database(move |database| database.register(&identity))
            .await?
            .ok_or(ErrorCode::UsernameUnavailable)?;
        self.start_session(account, verified).await
    }

    async fn log_in(
        &mut self,
        username: Username,
        signature: &Signature,
    ) -> Result<ServerMessage, Refusal> {
        self.is_for(Purposed::Account(username.clone()))?;
        if self.account.is_some() {
            return Err(ErrorCode::Malformed.into());
        }
        let account = self
            .shared
            .with_database(move |database| database.account(&username))
            .await?;
        let Some(account) = account else {
            self.challenge = None;
            return Err(ErrorCode::AuthFailed.into());
        };
        let verified = self.check_identity(&account.identity, Purpose::Login, signature)?;
        self.start_session(account, verified).await
    }

    async fn start_session(
        &mut self,
        account: Account,
        identity: VerifiedIdentity,
    ) -> Result<ServerMessage, Refusal> {
        let id = account.id;
        let one_time_keys = self
            .shared
            .with_database(move |database| database.one_time_key_count(id))
            .await?;
        self.start_reading(Inbox::Requests(account.identity.username.clone()));
        self.account = Some((account, identity));
        Ok(ServerMessage::Authenticated {
            server_time_ms: self.shared.clock.now_ms(),
            one_time_keys,
        })
    }

    /// Uses up the challenge, whatever the result.
    fn check_identity(
        &mut self,
        identity: &SignedIdentity,
        purpose: Purpose,
        signature: &Signature,
    ) -> Result<VerifiedIdentity, Refusal> {
        let challenge = self.take_challenge()?;
        let verified = VerifiedIdentity::check(identity, &self.shared.config.server_name)
            .map_err(|_| ErrorCode::AuthFailed)?;
        verified
            .check_challenge(purpose, &challenge, signature)
            .map_err(|_| ErrorCode::AuthFailed)?;
        Ok(verified)
    }

    fn new_challenge(&mut self) -> Result<[u8; 32], Refusal> {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).map_err(|_| ErrorCode::Internal)?;
        self.challenge = Some(Challenge {
            bytes,
            issued_at_ms: self.shared.clock.now_ms(),
        });
        Ok(bytes)
    }

    fn take_challenge(&mut self) -> Result<[u8; 32], Refusal> {
        let challenge = self.challenge.take().ok_or(ErrorCode::ChallengeExpired)?;
        let now_ms = self.shared.clock.now_ms();
        if now_ms.saturating_sub(challenge.issued_at_ms) > CHALLENGE_LIFETIME_MS {
            return Err(ErrorCode::ChallengeExpired.into());
        }
        Ok(challenge.bytes)
    }

    // What anyone can ask about an account.

    async fn look_up(&mut self, username: &Username) -> Result<Published, Refusal> {
        let target = username.clone();
        let published = self
            .shared
            .with_database(move |database| database.published(&target))
            .await?
            .ok_or(ErrorCode::UnknownUser)?;
        // Only names that exist are counted, so that made up ones do not use up memory.
        let rate = self.shared.config.limits.lookups_per_account;
        self.take(Subject::Lookups(username.clone()), rate)?;
        Ok(published)
    }

    async fn claim_key(&mut self, username: Username) -> Result<ServerMessage, Refusal> {
        // Past this limit the fallback key is used, so nobody can drain the rest.
        let rate = self.shared.config.limits.one_time_keys_per_account;
        let allow_one_time = self
            .take(Subject::OneTimeKeys(username.clone()), rate)
            .is_ok();
        let target = username.clone();
        let claimed = self
            .shared
            .with_database(move |database| database.claim_key(&target, allow_one_time))
            .await?
            .ok_or(ErrorCode::UnknownUser)?;
        if claimed.remaining < LOW_KEYS {
            self.shared.hub.notify(
                &Inbox::Requests(username),
                Event::KeysLow(claimed.remaining),
            );
        }
        Ok(ServerMessage::ClaimedKey {
            identity: claimed.published.identity,
            key: claimed.key,
            sealing: claimed.published.sealing,
        })
    }

    async fn leave_request(
        &mut self,
        username: Username,
        delivery_id: [u8; 16],
        sealed: Vec<u8>,
    ) -> Result<ServerMessage, Refusal> {
        self.look_up(&username).await?;
        let rate = self.shared.config.limits.requests_per_account;
        self.take(Subject::Requests(username.clone()), rate)?;
        let limits = self.shared.config.limits.clone();
        let now_ms = self.shared.clock.now_ms();
        let target = username.clone();
        let result = self
            .shared
            .with_database(move |database| {
                database.enqueue_request(&target, &delivery_id, &sealed, &limits, now_ms)
            })
            .await?;
        if result == Enqueued::Unknown {
            return Err(ErrorCode::UnknownUser.into());
        }
        self.stored(result, &Inbox::Requests(username))
    }

    // Mailboxes.

    /// Uses up the challenge, whatever the result.
    fn check_mailbox(
        &mut self,
        mailbox: &MailboxId,
        read_key: &[u8; 32],
        purpose: MailboxPurpose<'_>,
        signature: &Signature,
    ) -> Result<(), Refusal> {
        let challenge = self.take_challenge()?;
        let server = &self.shared.config.server_name;
        check_mailbox_challenge(server, mailbox, read_key, purpose, &challenge, signature)
            .map_err(|_| ErrorCode::AuthFailed.into())
    }

    async fn read_key(&mut self, mailbox: MailboxId) -> Result<[u8; 32], Refusal> {
        let read_key = self
            .shared
            .with_database(move |database| database.read_key(&mailbox))
            .await?;
        Ok(read_key.ok_or(ErrorCode::UnknownMailbox)?)
    }

    async fn create_mailbox(
        &mut self,
        mailbox: MailboxId,
        read_key: [u8; 32],
        permit_hash: [u8; 32],
    ) -> Result<(), Refusal> {
        let now_ms = self.shared.clock.now_ms();
        self.take(
            Subject::NewMailboxes,
            self.shared.config.limits.new_mailboxes,
        )?;
        let created = self
            .shared
            .with_database(move |database| {
                database.create_mailbox(&mailbox, &read_key, &permit_hash, now_ms)
            })
            .await?;
        if created {
            Ok(())
        } else {
            Err(ErrorCode::AuthFailed.into())
        }
    }

    async fn read_mailbox(&mut self, mailbox: MailboxId) -> Result<ServerMessage, Refusal> {
        let now_ms = self.shared.clock.now_ms();
        self.shared
            .with_database(move |database| database.note_opened(&mailbox, now_ms))
            .await?;
        self.start_reading(Inbox::Mailbox(mailbox));
        Ok(ServerMessage::MailboxOpened)
    }

    async fn write(
        &mut self,
        letter: NewLetter,
        permit: &Secret,
    ) -> Result<ServerMessage, Refusal> {
        let mailbox = letter.mailbox;
        let expected = self
            .shared
            .with_database(move |database| database.permit_hash(&mailbox))
            .await?
            .ok_or(ErrorCode::UnknownMailbox)?;
        // Comparing the hashes takes a time that says nothing about the permit.
        if hash_permit(permit) != expected {
            return Err(ErrorCode::AuthFailed.into());
        }
        let limits = self.shared.config.limits.clone();
        self.take(Subject::Writes(mailbox), limits.writes_per_mailbox)?;
        let now_ms = self.shared.clock.now_ms();
        let result = self
            .shared
            .with_database(move |database| database.enqueue(&letter, &limits, now_ms))
            .await?;
        if result == Enqueued::Unknown {
            return Err(ErrorCode::UnknownMailbox.into());
        }
        self.stored(result, &Inbox::Mailbox(mailbox))
    }

    // Groups.

    /// Uses up the challenge, whatever the result.
    fn check_group(
        &mut self,
        group: &MailboxId,
        key: &[u8; 32],
        purpose: GroupPurpose<'_>,
        signature: &Signature,
    ) -> Result<(), Refusal> {
        let challenge = self.take_challenge()?;
        let server = &self.shared.config.server_name;
        check_group_challenge(server, group, key, purpose, &challenge, signature)
            .map_err(|_| ErrorCode::AuthFailed.into())
    }

    async fn manage_key(&mut self, group: MailboxId) -> Result<[u8; 32], Refusal> {
        let key = self
            .shared
            .with_database(move |database| database.manage_key(&group))
            .await?;
        Ok(key.ok_or(ErrorCode::UnknownMailbox)?)
    }

    /// What is spent of the limit is counted after checking the permit, so that a stranger
    /// cannot use it up.
    async fn check_group_permit(
        &mut self,
        group: MailboxId,
        permit: &Secret,
    ) -> Result<(), Refusal> {
        let expected = self
            .shared
            .with_database(move |database| database.group_permit_hash(&group))
            .await?
            .ok_or(ErrorCode::UnknownMailbox)?;
        if hash_permit(permit) != expected {
            return Err(ErrorCode::AuthFailed.into());
        }
        let rate = self.shared.config.limits.writes_per_group;
        Ok(self.take(Subject::GroupWrites(group), rate)?)
    }

    async fn create_group(&mut self, group: NewGroup) -> Result<ServerMessage, Refusal> {
        self.take(Subject::NewGroups, self.shared.config.limits.new_groups)?;
        let now_ms = self.shared.clock.now_ms();
        let created = self
            .shared
            .with_database(move |database| database.create_group(&group, now_ms))
            .await?;
        if created {
            Ok(ServerMessage::GroupChanged)
        } else {
            Err(ErrorCode::AuthFailed.into())
        }
    }

    async fn open_group(
        &mut self,
        group: MailboxId,
        reader: ReaderKey,
    ) -> Result<ServerMessage, Refusal> {
        let now_ms = self.shared.clock.now_ms();
        let missed = self
            .shared
            .with_database(move |database| database.open_group(&group, &reader, now_ms))
            .await?
            .ok_or(ErrorCode::UnknownMailbox)?;
        self.start_reading(Inbox::Group(group, reader));
        Ok(ServerMessage::GroupOpened { missed })
    }

    fn end_readers(&self, group: MailboxId, readers: Vec<ReaderKey>) {
        for reader in readers {
            self.shared.hub.end(&Inbox::Group(group, reader));
        }
    }

    async fn write_group(
        &mut self,
        letter: NewLetter,
        only: Option<ReaderKey>,
    ) -> Result<ServerMessage, Refusal> {
        let group = letter.mailbox;
        let limits = self.shared.config.limits.clone();
        let now_ms = self.shared.clock.now_ms();
        let (result, readers) = self
            .shared
            .with_database(move |database| {
                let result = database.enqueue_for_group(&letter, only.as_ref(), &limits, now_ms)?;
                let readers = match only {
                    Some(reader) => vec![reader],
                    None => database.group_readers(&group)?,
                };
                Ok::<_, DatabaseError>((result, readers))
            })
            .await?;
        match result {
            Enqueued::Stored => {
                for reader in readers {
                    let inbox = Inbox::Group(group, reader);
                    self.shared.hub.notify(&inbox, Event::Mail);
                }
                Ok(ServerMessage::Accepted)
            }
            Enqueued::Unknown => Err(ErrorCode::UnknownMailbox.into()),
            Enqueued::UnknownReader => Err(ErrorCode::UnknownReader.into()),
            Enqueued::QueueFull => Err(ErrorCode::QueueFull.into()),
            Enqueued::PersistentQuota => Err(ErrorCode::PersistentQuota.into()),
        }
    }

    // What waits to be collected.

    /// Says why this connection is not the one that reads anymore.
    async fn end_reading<T>(&mut self) -> Result<T, Closed> {
        let mut code = ErrorCode::SessionReplaced;
        if let Some(Purposed::GroupReader(group, reader)) = self.purpose {
            let is_reader = self
                .shared
                .with_database(move |database| database.is_reader(&group, &reader))
                .await;
            match is_reader {
                Ok(true) => {}
                Ok(false) => code = ErrorCode::UnknownMailbox,
                Err(_) => code = ErrorCode::Internal,
            }
        }
        self.fail(None, code).await
    }

    fn stored(&self, result: Enqueued, inbox: &Inbox) -> Result<ServerMessage, Refusal> {
        match result {
            Enqueued::Stored => {
                self.shared.hub.notify(inbox, Event::Mail);
                Ok(ServerMessage::Accepted)
            }
            Enqueued::QueueFull => Err(ErrorCode::QueueFull.into()),
            Enqueued::PersistentQuota => Err(ErrorCode::PersistentQuota.into()),
            Enqueued::Unknown | Enqueued::UnknownReader => Err(ErrorCode::Internal.into()),
        }
    }

    fn start_reading(&mut self, inbox: Inbox) {
        let (id, events) = self.shared.hub.connect(&inbox);
        self.reading = Some(Reading {
            inbox,
            id,
            events,
            in_flight: Vec::new(),
            position: 0,
        });
    }

    /// Sends what is pending until there is nothing left or too much waits for an answer.
    async fn deliver(&mut self) -> Result<(), Closed> {
        while let Some(reading) = &self.reading
            && reading.in_flight.len() < MAX_IN_FLIGHT
        {
            let (inbox, position) = (reading.inbox.clone(), reading.position);
            let room = MAX_IN_FLIGHT - reading.in_flight.len();
            let now_ms = self.shared.clock.now_ms();
            let pending = self
                .shared
                .with_database(move |database| database.pending(&inbox, position, room, now_ms))
                .await;
            let pending = match pending {
                Ok(pending) => pending,
                Err(error) => {
                    self.refuse(None, error.into()).await?;
                    return self.close().await;
                }
            };
            if pending.is_empty() {
                break;
            }
            for message in pending {
                if let Some(reading) = &mut self.reading {
                    reading.position = message.position;
                    reading.in_flight.push((message.queue_id, message.position));
                }
                self.send(
                    None,
                    ServerMessage::Deliver {
                        queue_id: message.queue_id,
                        delivery_id: message.delivery_id,
                        sealed: message.sealed,
                    },
                )
                .await?;
            }
        }
        Ok(())
    }

    // The socket.

    fn take(&self, subject: Subject, rate: crate::config::Rate) -> Result<(), RetryAfterSecs> {
        let now_ms = self.shared.clock.now_ms();
        self.shared.limiter.take(subject, rate, now_ms)
    }

    /// Returns `None` if there is nothing to do with the message.
    async fn read(
        &mut self,
        message: Option<Result<Message, axum::Error>>,
    ) -> Result<Option<ClientFrame>, Closed> {
        let bytes = match message {
            Some(Ok(Message::Binary(bytes))) => bytes,
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => return Ok(None),
            Some(Ok(Message::Text(_))) => return self.fail(None, ErrorCode::Malformed).await,
            Some(Ok(Message::Close(_)) | Err(_)) | None => return Err(Closed),
        };
        let Ok(frame) = ClientFrame::decode(&bytes) else {
            return self.fail(None, ErrorCode::Malformed).await;
        };
        if let Err(retry) = self.frames.take(self.shared.clock.now_ms()) {
            self.refuse(Some(frame.request_id), retry.into()).await?;
            return Ok(None);
        }
        Ok(Some(frame))
    }

    async fn send(
        &mut self,
        request_id: Option<u32>,
        message: ServerMessage,
    ) -> Result<(), Closed> {
        let frame = ServerFrame {
            request_id,
            message,
        };
        let bytes = frame.encode().map_err(|_| Closed)?;
        self.send_raw(Message::Binary(bytes.into())).await
    }

    /// A client that stops reading must not hold the connection forever.
    async fn send_raw(&mut self, message: Message) -> Result<(), Closed> {
        match timeout(SEND_LIMIT, self.socket.send(message)).await {
            Ok(Ok(())) => Ok(()),
            _ => Err(Closed),
        }
    }

    async fn refuse(&mut self, request_id: Option<u32>, refusal: Refusal) -> Result<(), Closed> {
        self.send(
            request_id,
            ServerMessage::Error {
                code: refusal.code,
                retry_after_secs: refusal.retry_after_secs,
            },
        )
        .await
    }

    /// Reports an error that ends the connection.
    async fn fail<T>(&mut self, request_id: Option<u32>, code: ErrorCode) -> Result<T, Closed> {
        self.refuse(request_id, code.into()).await?;
        self.close().await
    }

    /// Says goodbye and waits for the client to do the same.
    ///
    /// Dropping the socket while the client is still sending would reset the connection,
    /// and the client could lose the reason before reading it.
    async fn close<T>(&mut self) -> Result<T, Closed> {
        if self.send_raw(Message::Close(None)).await.is_ok() {
            let _ = timeout(CLOSE_LIMIT, async {
                while let Some(Ok(_)) = self.socket.recv().await {}
            })
            .await;
        }
        Err(Closed)
    }
}

fn check_keys(owner: &VerifiedIdentity, keys: &[SignedKey], kind: KeyKind) -> Result<(), Refusal> {
    let valid = keys
        .iter()
        .all(|key| key.kind == kind && owner.verify_key(key).is_ok());
    if valid {
        Ok(())
    } else {
        Err(ErrorCode::InvalidKey.into())
    }
}
