//! A real server on a free port, and clients that speak the protocol to it.
#![allow(dead_code, reason = "each test file uses a different part")]

use std::{path::PathBuf, time::Duration};

use futures_util::{SinkExt, StreamExt};
use shsh_core::{
    contacts::Introduction,
    identity::{Purpose, VerifiedIdentity},
    profile::{Incoming, Outgoing, Profile},
    receiving::Received,
};
use shsh_proto::{
    KeyKind, SignedIdentity, SignedKey,
    content::Body,
    names::{ServerName, Username},
    transport::{ClientFrame, ClientMessage, ErrorCode, ServerFrame, ServerMessage},
};
use shsh_server::{
    Server,
    clock::Clock,
    config::{Config, Limits, Rate},
};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message as WsMessage,
};

pub const START_MS: u64 = 1_800_000_000_000;
pub const DAY: Duration = Duration::from_secs(24 * 60 * 60);

pub fn server_name() -> ServerName {
    "chat.example.org".parse().unwrap()
}

pub fn name(name: &str) -> Username {
    name.parse().unwrap()
}

pub struct TestServer {
    pub server: Server,
    pub clock: Clock,
    pub folder: TempDir,
    pub address: std::net::SocketAddr,
}

/// Limits that no test reaches by accident.
pub fn relaxed_limits() -> Limits {
    let plenty = Rate {
        burst: 100_000,
        period_secs: 1,
    };
    Limits {
        connections_per_ip: plenty,
        registrations_per_ip: plenty,
        frames_per_connection: plenty,
        messages_per_account: plenty,
        ..Limits::default()
    }
}

pub fn config(folder: &TempDir, limits: Limits) -> Config {
    Config {
        server_name: server_name(),
        database: folder.path().join("server.db"),
        secret_file: folder.path().join("names.key"),
        trusted_proxies: Vec::new(),
        limits,
    }
}

impl TestServer {
    pub async fn start() -> Self {
        Self::with_limits(relaxed_limits()).await
    }

    pub async fn with_limits(limits: Limits) -> Self {
        let folder = tempfile::tempdir().unwrap();
        let clock = Clock::manual(START_MS);
        let server = Server::new(config(&folder, limits), clock.clone()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(server.clone().run(listener, std::future::pending()));
        Self {
            server,
            clock,
            folder,
            address,
        }
    }

    pub fn database(&self) -> PathBuf {
        self.folder.path().join("server.db")
    }

    pub fn count(&self, sql: &str) -> i64 {
        rusqlite::Connection::open(self.database())
            .unwrap()
            .query_row(sql, [], |row| row.get(0))
            .unwrap()
    }

    /// Whether any file of the database has these bytes, even in free space.
    pub fn stores(&self, needle: &[u8]) -> bool {
        ["server.db", "server.db-wal"].iter().any(|file| {
            std::fs::read(self.folder.path().join(file))
                .unwrap_or_default()
                .windows(needle.len())
                .any(|window| window == needle)
        })
    }

    pub async fn connect(&self) -> Connection {
        let url = format!("ws://{}/v1/ws", self.address);
        let (socket, _) = connect_async(url).await.unwrap();
        Connection {
            socket,
            next_request: 0,
            unasked: Vec::new(),
        }
    }

    /// Connects and returns the first challenge.
    pub async fn greet(&self) -> (Connection, [u8; 32]) {
        let mut connection = self.connect().await;
        let hello = ClientMessage::ClientHello {
            min_version: 1,
            max_version: 1,
        };
        match connection.ask(hello).await {
            ServerMessage::ServerHello {
                version: 1,
                challenge,
            } => (connection, challenge),
            other => panic!("unexpected answer: {other:?}"),
        }
    }
}

pub struct Connection {
    socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
    next_request: u32,
    /// What the server sent on its own while an answer was expected.
    unasked: Vec<ServerMessage>,
}

impl Connection {
    /// Returns `None` if the server closed the connection.
    async fn read(&mut self) -> Option<ServerFrame> {
        let limit = Duration::from_secs(20);
        loop {
            let message = tokio::time::timeout(limit, self.socket.next())
                .await
                .expect("the server did not answer in time");
            match message {
                Some(Ok(WsMessage::Binary(bytes))) => {
                    return Some(ServerFrame::decode(&bytes).unwrap());
                }
                Some(Ok(WsMessage::Ping(_) | WsMessage::Pong(_))) => {}
                _ => return None,
            }
        }
    }

    pub async fn send_raw(&mut self, bytes: Vec<u8>) {
        self.socket
            .send(WsMessage::Binary(bytes.into()))
            .await
            .unwrap();
    }

    pub async fn ask(&mut self, message: ClientMessage) -> ServerMessage {
        self.next_request += 1;
        let request_id = self.next_request;
        let frame = ClientFrame {
            request_id,
            message,
        };
        self.send_raw(frame.encode().unwrap()).await;
        loop {
            let frame = self.read().await.expect("the connection was closed");
            if frame.request_id == Some(request_id) {
                return frame.message;
            }
            self.unasked.push(frame.message);
        }
    }

    /// The next message that is not an answer, or `None` if the connection ended.
    pub async fn next(&mut self) -> Option<ServerMessage> {
        if !self.unasked.is_empty() {
            return Some(self.unasked.remove(0));
        }
        Some(self.read().await?.message)
    }

    /// Checks that the server has nothing else to say, by asking something harmless.
    pub async fn is_quiet(&mut self) -> bool {
        self.ask(ClientMessage::RequestChallenge).await;
        self.unasked.is_empty()
    }

    pub async fn challenge(&mut self) -> [u8; 32] {
        match self.ask(ClientMessage::RequestChallenge).await {
            ServerMessage::Challenge { challenge } => challenge,
            other => panic!("unexpected answer: {other:?}"),
        }
    }

    pub async fn next_delivery(&mut self) -> Delivery {
        match self.next().await {
            Some(ServerMessage::Deliver {
                queue_id,
                delivery_id,
                sender,
                olm_type,
                ciphertext,
            }) => Delivery {
                queue_id,
                incoming: Incoming {
                    delivery_id,
                    sender,
                    olm_type,
                    ciphertext,
                },
            },
            other => panic!("not a delivery: {other:?}"),
        }
    }

    pub async fn ack(&mut self, queue_id: u64) {
        let queue_ids = vec![queue_id];
        assert_eq!(
            self.ask(ClientMessage::Ack { queue_ids }).await,
            ServerMessage::Acked
        );
    }
}

pub struct Delivery {
    pub queue_id: u64,
    pub incoming: Incoming,
}

/// A person with a local profile and, most of the time, a connection.
pub struct Client {
    pub profile: Profile,
    pub name: Username,
    pub connection: Connection,
    _folder: TempDir,
}

pub fn new_profile(username: &str, server: ServerName) -> (Profile, TempDir) {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("shsh.db");
    let password = "una clave de prueba".into();
    let profile = Profile::create(&path, &password, server, name(username)).unwrap();
    (profile, folder)
}

pub fn register_message(profile: &mut Profile, challenge: &[u8; 32]) -> ClientMessage {
    ClientMessage::Register {
        identity: profile.signed_identity().unwrap(),
        challenge_signature: profile
            .sign_challenge(Purpose::Register, challenge)
            .unwrap(),
    }
}

pub fn login_message(profile: &mut Profile, challenge: &[u8; 32]) -> ClientMessage {
    ClientMessage::Login {
        username: profile.username().clone(),
        challenge_signature: profile.sign_challenge(Purpose::Login, challenge).unwrap(),
    }
}

pub fn error(code: ErrorCode) -> ServerMessage {
    ServerMessage::Error {
        code,
        retry_after_secs: None,
    }
}

impl Client {
    /// Registers an account and publishes a few keys.
    pub async fn new(server: &TestServer, username: &str) -> Self {
        let (mut profile, folder) = new_profile(username, server_name());
        let (mut connection, challenge) = server.greet().await;
        let answer = connection
            .ask(register_message(&mut profile, &challenge))
            .await;
        assert!(matches!(answer, ServerMessage::Authenticated { .. }));

        let mut client = Self {
            name: name(username),
            profile,
            connection,
            _folder: folder,
        };
        client.publish_keys(30).await;
        client
    }

    pub async fn publish_keys(&mut self, count: usize) {
        let one_time = self.profile.generate_one_time_keys(count).unwrap();
        let fallback = Some(self.profile.rotate_fallback_key().unwrap());
        let answer = self
            .connection
            .ask(ClientMessage::PublishKeys { one_time, fallback })
            .await;
        assert!(matches!(answer, ServerMessage::KeysPublished { .. }));
        self.profile.confirm_fallback_key(0).unwrap();
    }

    pub async fn log_in(&mut self, server: &TestServer) {
        let (connection, challenge) = server.greet().await;
        self.connection = connection;
        let login = login_message(&mut self.profile, &challenge);
        let answer = self.connection.ask(login).await;
        assert!(matches!(answer, ServerMessage::Authenticated { .. }));
    }

    pub async fn claim(&mut self, username: &Username) -> (SignedIdentity, SignedKey) {
        let username = username.clone();
        match self
            .connection
            .ask(ClientMessage::ClaimKey { username })
            .await
        {
            ServerMessage::ClaimedKey { identity, key } => (identity, key),
            other => panic!("unexpected answer: {other:?}"),
        }
    }

    /// Learns the contact's identity from the server and starts a session.
    pub async fn add(&mut self, username: &Username) {
        let (identity, key) = self.claim(username).await;
        let identity = VerifiedIdentity::check(&identity, &server_name()).unwrap();
        self.profile
            .pin_contact(&identity, Introduction::Accepted)
            .unwrap();
        self.profile
            .start_session(username, &identity.verify_key(&key).unwrap())
            .unwrap();
    }

    pub async fn pin(&mut self, username: &Username) {
        let request = ClientMessage::GetIdentity {
            username: username.clone(),
        };
        let ServerMessage::Identity(identity) = self.connection.ask(request).await else {
            panic!("no identity");
        };
        let identity = VerifiedIdentity::check(&identity, &server_name()).unwrap();
        self.profile
            .pin_contact(&identity, Introduction::Accepted)
            .unwrap();
    }

    pub fn write(&mut self, to: &Username, text: &str) -> Outgoing {
        self.profile.send_text(to, text.into(), START_MS).unwrap()
    }

    pub async fn send(&mut self, message: &Outgoing) -> ServerMessage {
        self.connection.ask(send_message(message, false)).await
    }

    /// Receives, stores and acknowledges the next message, and returns its text.
    pub async fn read_text(&mut self) -> String {
        let delivery = self.connection.next_delivery().await;
        let received = self.profile.receive(&delivery.incoming, START_MS).unwrap();
        self.connection.ack(delivery.queue_id).await;
        match received {
            Received::New(envelope) => match envelope.body {
                Body::Text { text, .. } => text.as_str().to_owned(),
                body => panic!("not a text: {body:?}"),
            },
            other => panic!("not a new message: {other:?}"),
        }
    }

    pub async fn delete_account(&mut self) -> ServerMessage {
        let challenge = self.connection.challenge().await;
        let challenge_signature = self
            .profile
            .sign_challenge(Purpose::DeleteAccount, &challenge)
            .unwrap();
        self.connection
            .ask(ClientMessage::DeleteAccount {
                challenge_signature,
            })
            .await
    }
}

pub fn send_message(message: &Outgoing, persistent: bool) -> ClientMessage {
    ClientMessage::Send {
        delivery_id: message.delivery_id,
        recipient: message.recipient.clone(),
        persistent,
        olm_type: message.olm_type,
        ciphertext: message.ciphertext.clone(),
    }
}

/// A message the server cannot tell from a real one.
pub fn opaque(to: &Username, id: u8, persistent: bool) -> ClientMessage {
    ClientMessage::Send {
        delivery_id: [id; 16],
        recipient: to.clone(),
        persistent,
        olm_type: 1,
        ciphertext: vec![id; 320],
    }
}

pub fn is_fallback(key: &SignedKey) -> bool {
    key.kind == KeyKind::Fallback
}
