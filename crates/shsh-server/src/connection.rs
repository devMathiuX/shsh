//! One WebSocket connection, from the greeting to the end.

use std::{net::IpAddr, sync::Arc, time::Duration};

use axum::extract::ws::{Message, WebSocket};
use shsh_core::identity::{Purpose, VerifiedIdentity};
use shsh_proto::{
    KeyKind, Signature, SignedIdentity, SignedKey,
    names::Username,
    transport::{
        ClientFrame, ClientMessage, ErrorCode, LOW_KEYS, MAX_ACKS, PROTOCOL_VERSION, ServerFrame,
        ServerMessage,
    },
};
use tokio::{
    sync::mpsc,
    time::{Instant, interval, timeout, timeout_at},
};

use crate::{
    database::{Account, DatabaseError, Enqueued, NewMessage},
    hub::Event,
    limits::{Bucket, RetryAfterSecs, Subject},
    server::Shared,
};

const AUTHENTICATION_TIME: Duration = Duration::from_secs(30);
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

struct Connection {
    socket: WebSocket,
    shared: Arc<Shared>,
    address: IpAddr,
    frames: Bucket,
    challenge: Option<Challenge>,
}

struct Session {
    account: Account,
    identity: VerifiedIdentity,
    /// Messages delivered here that the client has not acknowledged.
    in_flight: Vec<u64>,
    /// The last message of the queue that was delivered here.
    position: i64,
}

pub async fn serve(socket: WebSocket, shared: Arc<Shared>, address: IpAddr) {
    let frames = Bucket::new(
        shared.config.limits.frames_per_connection,
        shared.clock.now_ms(),
    );
    let mut connection = Connection {
        socket,
        shared: Arc::clone(&shared),
        address,
        frames,
        challenge: None,
    };

    let deadline = Instant::now() + AUTHENTICATION_TIME;
    let Ok(Ok(mut session)) = timeout_at(deadline, connection.authenticate()).await else {
        return;
    };
    let username = session.account.identity.username.clone();
    let (id, events) = shared.hub.connect(&username);
    // Every way out of the session is an error, because only a closed socket ends it.
    let Err(Closed) = connection.run(&mut session, events).await;
    shared.hub.disconnect(&username, id);
}

impl Connection {
    async fn authenticate(&mut self) -> Result<Session, Closed> {
        let hello = self.receive().await?;
        let ClientMessage::ClientHello {
            min_version,
            max_version,
        } = hello.message
        else {
            return self
                .fail(Some(hello.request_id), ErrorCode::Malformed)
                .await;
        };
        if !(min_version..=max_version).contains(&PROTOCOL_VERSION) {
            return self
                .fail(Some(hello.request_id), ErrorCode::UnsupportedVersion)
                .await;
        }
        let Ok(challenge) = self.new_challenge() else {
            return self.fail(Some(hello.request_id), ErrorCode::Internal).await;
        };
        let version = PROTOCOL_VERSION;
        self.send(
            Some(hello.request_id),
            ServerMessage::ServerHello { version, challenge },
        )
        .await?;

        loop {
            let frame = self.receive().await?;
            let request = Some(frame.request_id);
            let result = match frame.message {
                ClientMessage::RequestChallenge => match self.new_challenge() {
                    Ok(challenge) => {
                        self.send(request, ServerMessage::Challenge { challenge })
                            .await?;
                        continue;
                    }
                    Err(refusal) => Err(refusal),
                },
                ClientMessage::Register {
                    identity,
                    challenge_signature,
                } => self.register(&identity, &challenge_signature).await,
                ClientMessage::Login {
                    username,
                    challenge_signature,
                } => self.log_in(username, &challenge_signature).await,
                _ => Err(ErrorCode::Malformed.into()),
            };

            match result {
                Ok((session, one_time_keys)) => {
                    let server_time_ms = self.shared.clock.now_ms();
                    self.send(
                        request,
                        ServerMessage::Authenticated {
                            server_time_ms,
                            one_time_keys,
                        },
                    )
                    .await?;
                    return Ok(session);
                }
                Err(refusal) => {
                    let ends = matches!(
                        refusal.code,
                        ErrorCode::Malformed | ErrorCode::AuthFailed | ErrorCode::ChallengeExpired
                    );
                    self.refuse(request, refusal).await?;
                    if ends {
                        return self.close().await;
                    }
                }
            }
        }
    }

    async fn register(
        &mut self,
        identity: &SignedIdentity,
        signature: &Signature,
    ) -> Result<(Session, u32), Refusal> {
        let verified = self.check_identity(identity, Purpose::Register, signature)?;
        self.shared.limiter.take(
            Subject::Registrations(self.address),
            self.shared.config.limits.registrations_per_ip,
            self.shared.clock.now_ms(),
        )?;
        let identity = identity.clone();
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
    ) -> Result<(Session, u32), Refusal> {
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
    ) -> Result<(Session, u32), Refusal> {
        let id = account.id;
        let one_time_keys = self
            .shared
            .with_database(move |database| database.one_time_key_count(id))
            .await?;
        let session = Session {
            account,
            identity,
            in_flight: Vec::new(),
            position: 0,
        };
        Ok((session, one_time_keys))
    }

    /// Uses up the challenge, whatever the result.
    fn check_identity(
        &mut self,
        identity: &SignedIdentity,
        purpose: Purpose,
        signature: &Signature,
    ) -> Result<VerifiedIdentity, Refusal> {
        let challenge = self.challenge.take().ok_or(ErrorCode::ChallengeExpired)?;
        let age = self
            .shared
            .clock
            .now_ms()
            .saturating_sub(challenge.issued_at_ms);
        if age > CHALLENGE_LIFETIME_MS {
            return Err(ErrorCode::ChallengeExpired.into());
        }
        let verified = VerifiedIdentity::check(identity, &self.shared.config.server_name)
            .map_err(|_| ErrorCode::AuthFailed)?;
        verified
            .check_challenge(purpose, &challenge.bytes, signature)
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

    async fn run(
        &mut self,
        session: &mut Session,
        mut events: mpsc::Receiver<Event>,
    ) -> Result<std::convert::Infallible, Closed> {
        let mut ping = interval(PING_PERIOD);
        let mut last_seen = Instant::now();
        loop {
            self.deliver(session).await?;
            tokio::select! {
                event = events.recv() => match event {
                    Some(Event::Mail) => {}
                    Some(Event::KeysLow(one_time_keys)) => {
                        self.send(None, ServerMessage::KeysLow { one_time_keys }).await?;
                    }
                    None => return self.fail(None, ErrorCode::SessionReplaced).await,
                },
                message = self.socket.recv() => {
                    last_seen = Instant::now();
                    if let Some(frame) = self.read(message).await? {
                        self.handle(session, frame).await?;
                    }
                }
                _ = ping.tick() => {
                    if last_seen.elapsed() > IDLE_LIMIT {
                        return self.close().await;
                    }
                    self.send_raw(Message::Ping(Vec::new().into())).await?;
                }
            }
        }
    }

    /// Sends pending messages until there are none or too many wait for an answer.
    async fn deliver(&mut self, session: &mut Session) -> Result<(), Closed> {
        while session.in_flight.len() < MAX_IN_FLIGHT {
            let (id, position) = (session.account.id, session.position);
            let room = MAX_IN_FLIGHT - session.in_flight.len();
            let now_ms = self.shared.clock.now_ms();
            let pending = self
                .shared
                .with_database(move |database| database.pending(id, position, room, now_ms))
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
                session.position = message.position;
                session.in_flight.push(message.queue_id);
                self.send(
                    None,
                    ServerMessage::Deliver {
                        queue_id: message.queue_id,
                        delivery_id: message.delivery_id,
                        sender: message.sender,
                        olm_type: message.olm_type,
                        ciphertext: message.ciphertext,
                    },
                )
                .await?;
            }
        }
        Ok(())
    }

    async fn handle(&mut self, session: &mut Session, frame: ClientFrame) -> Result<(), Closed> {
        let request = Some(frame.request_id);
        match self.fulfill(session, frame.message).await {
            Ok(ServerMessage::AccountRemoved) => {
                self.send(request, ServerMessage::AccountRemoved).await?;
                self.close().await
            }
            Ok(answer) => self.send(request, answer).await,
            Err(refusal) => {
                let ends = refusal.code == ErrorCode::Malformed;
                self.refuse(request, refusal).await?;
                if ends { self.close().await } else { Ok(()) }
            }
        }
    }

    async fn fulfill(
        &mut self,
        session: &mut Session,
        message: ClientMessage,
    ) -> Result<ServerMessage, Refusal> {
        let me = session.account.identity.username.clone();
        let account_id = session.account.id;
        let shared = Arc::clone(&self.shared);
        let limits = &shared.config.limits;
        let now_ms = shared.clock.now_ms();

        match message {
            ClientMessage::ClientHello { .. }
            | ClientMessage::Register { .. }
            | ClientMessage::Login { .. } => Err(ErrorCode::Malformed.into()),

            ClientMessage::PublishKeys { one_time, fallback } => {
                check_keys(&session.identity, &one_time, KeyKind::OneTime)?;
                check_keys(&session.identity, fallback.as_slice(), KeyKind::Fallback)?;
                let one_time_keys = shared
                    .with_database(move |database| {
                        database.publish_keys(account_id, &one_time, fallback.as_ref())
                    })
                    .await?
                    .ok_or(ErrorCode::RateLimited)?;
                Ok(ServerMessage::KeysPublished { one_time_keys })
            }

            ClientMessage::GetIdentity { username } => {
                let rate = limits.identities_per_account;
                shared.limiter.take(Subject::Identities(me), rate, now_ms)?;
                let account = shared
                    .with_database(move |database| database.account(&username))
                    .await?
                    .ok_or(ErrorCode::UnknownUser)?;
                Ok(ServerMessage::Identity(account.identity))
            }

            ClientMessage::ClaimKey { username } => {
                let rate = limits.claims_per_account;
                shared.limiter.take(Subject::Claims(me), rate, now_ms)?;
                // Past this limit the fallback key is used, so nobody can drain the rest.
                let subject = Subject::ClaimsOf(username.clone());
                let allow_one_time = shared
                    .limiter
                    .take(subject, limits.claims_per_target, now_ms)
                    .is_ok();
                let target = username.clone();
                let claimed = shared
                    .with_database(move |database| database.claim_key(&target, allow_one_time))
                    .await?
                    .ok_or(ErrorCode::UnknownUser)?;
                if claimed.remaining < LOW_KEYS {
                    shared
                        .hub
                        .notify(&username, Event::KeysLow(claimed.remaining));
                }
                Ok(ServerMessage::ClaimedKey {
                    identity: claimed.identity,
                    key: claimed.key,
                })
            }

            ClientMessage::Send {
                delivery_id,
                recipient,
                persistent,
                olm_type,
                ciphertext,
            } => {
                let rate = limits.messages_per_account;
                shared
                    .limiter
                    .take(Subject::Messages(me.clone()), rate, now_ms)?;
                let message = NewMessage {
                    delivery_id,
                    sender: me,
                    recipient: recipient.clone(),
                    persistent,
                    olm_type,
                    ciphertext,
                };
                let limits = limits.clone();
                let result = shared
                    .with_database(move |database| database.enqueue(&message, &limits, now_ms))
                    .await?;
                match result {
                    Enqueued::Stored => {
                        shared.hub.notify(&recipient, Event::Mail);
                        Ok(ServerMessage::Accepted)
                    }
                    Enqueued::UnknownUser => Err(ErrorCode::UnknownUser.into()),
                    Enqueued::QueueFull => Err(ErrorCode::QueueFull.into()),
                    Enqueued::PersistentQuota => Err(ErrorCode::PersistentQuota.into()),
                }
            }

            ClientMessage::Ack { queue_ids } => {
                session.in_flight.retain(|id| !queue_ids.contains(id));
                shared
                    .with_database(move |database| database.acknowledge(account_id, &queue_ids))
                    .await?;
                Ok(ServerMessage::Acked)
            }

            ClientMessage::RequestChallenge => Ok(ServerMessage::Challenge {
                challenge: self.new_challenge()?,
            }),

            ClientMessage::DeleteAccount {
                challenge_signature,
            } => {
                self.check_identity(
                    &session.account.identity,
                    Purpose::DeleteAccount,
                    &challenge_signature,
                )?;
                let account = session.account.clone();
                shared
                    .with_database(move |database| database.delete_account(&account))
                    .await?;
                Ok(ServerMessage::AccountRemoved)
            }
        }
    }

    /// Waits for the next frame, answering what is not one.
    async fn receive(&mut self) -> Result<ClientFrame, Closed> {
        loop {
            let message = self.socket.recv().await;
            if let Some(frame) = self.read(message).await? {
                return Ok(frame);
            }
        }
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
