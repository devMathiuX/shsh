//! The mailboxes of groups: many readers, and keys that decide who they are.

mod common;

use std::time::Duration;

use common::{
    Client, Connection, DAY, Mailbox, START_MS, TestServer, config, error, relaxed_limits, sealed,
    server_name,
};
use shsh_core::{
    group_mailbox::{GroupPurpose, sign_group_challenge},
    mailbox::hash_permit,
};
use shsh_proto::{
    group::MAX_MEMBERS,
    mailbox::{MailboxId, Secret},
    transport::{ClientMessage, ErrorCode, ServerMessage},
};
use shsh_server::{Server, clock::Clock, config::Limits};
use vodozemac::Ed25519SecretKey;

fn key(id: u8) -> Ed25519SecretKey {
    Ed25519SecretKey::from_slice(&[id; 32])
}

fn public(key: &Ed25519SecretKey) -> [u8; 32] {
    *key.public_key().as_bytes()
}

/// Makes a message with the challenge of a new connection.
type Signed<'a> = Box<dyn Fn(&[u8; 32]) -> ClientMessage + 'a>;

/// A group whose readers are the keys 1, 2, 3...
struct Group {
    id: MailboxId,
    manage: Ed25519SecretKey,
    permit: Secret,
}

impl Group {
    /// Creates it with the first reader, and adds the others.
    async fn created(server: &TestServer, readers: u8) -> Self {
        let group = Self {
            id: [100; 16],
            manage: key(200),
            permit: Secret([50; 32]),
        };
        let (mut manager, challenge) = server.greet().await;
        assert_eq!(
            manager.ask(group.create(&challenge)).await,
            ServerMessage::GroupChanged
        );
        let (mut writer, _) = server.greet().await;
        for reader in 2..=readers {
            assert_eq!(
                writer.ask(group.add(public(&key(reader)))).await,
                ServerMessage::GroupChanged
            );
        }
        group
    }

    fn create(&self, challenge: &[u8; 32]) -> ClientMessage {
        let (reader, permit_hash) = (public(&key(1)), hash_permit(&self.permit));
        let purpose = GroupPurpose::Create {
            reader: &reader,
            permit_hash: &permit_hash,
        };
        ClientMessage::CreateGroup {
            group: self.id,
            manage_key: public(&self.manage),
            reader,
            permit_hash,
            challenge_signature: self.sign(&self.manage, purpose, challenge),
        }
    }

    fn sign(
        &self,
        key: &Ed25519SecretKey,
        purpose: GroupPurpose<'_>,
        challenge: &[u8; 32],
    ) -> shsh_proto::Signature {
        sign_group_challenge(&server_name(), &self.id, key, purpose, challenge).unwrap()
    }

    fn add(&self, reader: [u8; 32]) -> ClientMessage {
        ClientMessage::AddReader {
            group: self.id,
            permit: self.permit.clone(),
            reader,
        }
    }

    fn open(&self, reader: u8, challenge: &[u8; 32]) -> ClientMessage {
        let reader = key(reader);
        ClientMessage::OpenGroup {
            group: self.id,
            reader: public(&reader),
            challenge_signature: self.sign(&reader, GroupPurpose::Open, challenge),
        }
    }

    /// Keeps only `readers` and changes the permit and the manage key.
    fn update(
        &self,
        by: &Ed25519SecretKey,
        readers: &[u8],
        new: &Self,
        challenge: &[u8; 32],
    ) -> ClientMessage {
        let readers: Vec<_> = readers.iter().map(|id| public(&key(*id))).collect();
        let (permit_hash, manage_key) = (hash_permit(&new.permit), public(&new.manage));
        let purpose = GroupPurpose::Update {
            readers: &readers,
            permit_hash: &permit_hash,
            manage_key: &manage_key,
        };
        ClientMessage::UpdateGroup {
            group: self.id,
            challenge_signature: self.sign(by, purpose, challenge),
            readers: readers.clone(),
            permit_hash,
            manage_key,
        }
    }

    fn write(&self, id: u8, persistent: bool, only: Option<u8>) -> ClientMessage {
        ClientMessage::WriteGroup {
            group: self.id,
            permit: self.permit.clone(),
            delivery_id: [id; 16],
            persistent,
            only: only.map(|reader| public(&key(reader))),
            sealed: sealed(id),
        }
    }

    async fn opened(&self, server: &TestServer, reader: u8) -> Connection {
        let (connection, missed) = self.try_open(server, reader).await;
        assert!(!missed);
        connection
    }

    async fn try_open(&self, server: &TestServer, reader: u8) -> (Connection, bool) {
        let (mut connection, challenge) = server.greet().await;
        match connection.ask(self.open(reader, &challenge)).await {
            ServerMessage::GroupOpened { missed } => (connection, missed),
            other => panic!("unexpected answer: {other:?}"),
        }
    }
}

async fn accepted(writer: &mut Connection, message: ClientMessage) {
    assert_eq!(writer.ask(message).await, ServerMessage::Accepted);
}

async fn collect(reader: &mut Connection, expected: &[u8]) {
    for id in expected {
        let delivery = reader.next_delivery().await;
        assert_eq!(delivery.delivery_id, [*id; 16]);
        reader.ack(delivery.queue_id).await;
    }
    assert!(reader.is_quiet().await);
}

const LETTERS: &str = "SELECT count(*) FROM group_letters";

#[tokio::test]
async fn a_letter_is_deleted_once_every_reader_has_it() {
    let server = TestServer::start().await;
    let group = Group::created(&server, 3).await;
    let mut ana = group.opened(&server, 1).await;
    let mut beto = group.opened(&server, 2).await;
    let (mut writer, _) = server.greet().await;
    accepted(&mut writer, group.write(1, false, None)).await;
    accepted(&mut writer, group.write(2, false, None)).await;
    // The first answer could have been lost.
    accepted(&mut writer, group.write(2, false, None)).await;
    assert_eq!(server.count(LETTERS), 2);

    collect(&mut ana, &[1, 2]).await;
    collect(&mut beto, &[1, 2]).await;
    // Someone who is away still has them waiting, and only them.
    assert_eq!(server.count(LETTERS), 2);
    drop(ana);
    let mut ana = group.opened(&server, 1).await;
    assert!(ana.is_quiet().await);

    let mut caro = group.opened(&server, 3).await;
    let first = caro.next_delivery().await;
    let second = caro.next_delivery().await;
    // Out of order: the first one is not done yet.
    caro.ack(second.queue_id).await;
    assert_eq!(server.count(LETTERS), 2);
    caro.ack(first.queue_id).await;
    assert_eq!(server.count(LETTERS), 0);
}

#[tokio::test]
async fn a_removed_reader_neither_reads_nor_writes() {
    let server = TestServer::start().await;
    let group = Group::created(&server, 3).await;
    let new = Group {
        id: group.id,
        manage: key(201),
        permit: Secret([51; 32]),
    };
    let mut beto = group.opened(&server, 2).await;
    let mut caro = group.opened(&server, 3).await;
    let (mut writer, _) = server.greet().await;
    accepted(&mut writer, group.write(1, false, None)).await;
    accepted(&mut writer, group.write(2, false, Some(3))).await;
    collect(&mut beto, &[1]).await;
    collect(&mut group.opened(&server, 1).await, &[1]).await;
    caro.next_delivery().await;
    caro.next_delivery().await;

    let (mut manager, challenge) = server.greet().await;
    let update = group.update(&group.manage, &[1, 2], &new, &challenge);
    assert_eq!(manager.ask(update).await, ServerMessage::GroupChanged);

    // Their connection ends, and what waited only for them is gone.
    assert_eq!(caro.next().await, Some(error(ErrorCode::UnknownMailbox)));
    assert_eq!(caro.next().await, None);
    assert_eq!(server.count(LETTERS), 0);
    let (mut caro, challenge) = server.greet().await;
    assert_eq!(
        caro.ask(group.open(3, &challenge)).await,
        error(ErrorCode::UnknownMailbox)
    );

    // Neither the previous permit nor the previous manage key work.
    for message in [group.write(3, false, None), group.add(public(&key(3)))] {
        let (mut writer, _) = server.greet().await;
        assert_eq!(writer.ask(message).await, error(ErrorCode::AuthFailed));
    }
    let (mut manager, challenge) = server.greet().await;
    let update = group.update(&group.manage, &[3], &group, &challenge);
    assert_eq!(manager.ask(update).await, error(ErrorCode::AuthFailed));

    // The others go on, without opening it again.
    let (mut writer, _) = server.greet().await;
    accepted(&mut writer, new.write(4, false, None)).await;
    collect(&mut beto, &[4]).await;
}

#[tokio::test]
async fn a_letter_can_be_for_one_reader() {
    let server = TestServer::start().await;
    let group = Group::created(&server, 3).await;
    let (mut writer, _) = server.greet().await;
    accepted(&mut writer, group.write(1, false, Some(2))).await;
    accepted(&mut writer, group.write(2, false, None)).await;
    assert_eq!(
        writer.ask(group.write(3, false, Some(9))).await,
        error(ErrorCode::UnknownReader)
    );
    collect(&mut group.opened(&server, 1).await, &[2]).await;
    collect(&mut group.opened(&server, 3).await, &[2]).await;
    collect(&mut group.opened(&server, 2).await, &[1, 2]).await;
    assert_eq!(server.count(LETTERS), 0);
}

#[tokio::test]
async fn whoever_joins_does_not_get_what_was_there() {
    let server = TestServer::start().await;
    let group = Group::created(&server, 1).await;
    let (mut writer, _) = server.greet().await;
    accepted(&mut writer, group.write(1, false, None)).await;
    let add = group.add(public(&key(2)));
    // Adding someone again changes nothing.
    for _ in 0..2 {
        assert_eq!(writer.ask(add.clone()).await, ServerMessage::GroupChanged);
    }
    accepted(&mut writer, group.write(2, false, None)).await;
    collect(&mut group.opened(&server, 2).await, &[2]).await;
    collect(&mut group.opened(&server, 1).await, &[1, 2]).await;
}

#[tokio::test]
async fn whoever_was_away_learns_that_something_is_missing() {
    let server = TestServer::start().await;
    let group = Group::created(&server, 2).await;
    let (mut writer, _) = server.greet().await;
    accepted(&mut writer, group.write(1, false, None)).await;
    accepted(&mut writer, group.write(2, true, None)).await;
    collect(&mut group.opened(&server, 1).await, &[1, 2]).await;

    server.clock.advance(DAY * 7 + Duration::from_secs(1));
    server.server.clean().await.unwrap();
    // The deletion order stays.
    assert_eq!(server.count(LETTERS), 1);
    group.opened(&server, 1).await;
    // It is repeated until they acknowledge something.
    let (_, missed) = group.try_open(&server, 2).await;
    assert!(missed);
    let (mut beto, missed) = group.try_open(&server, 2).await;
    assert!(missed);
    let queue_ids = Vec::new();
    assert_eq!(
        beto.ask(ClientMessage::Ack { queue_ids }).await,
        ServerMessage::Acked
    );
    let mut beto = group.opened(&server, 2).await;
    collect(&mut beto, &[2]).await;
    assert_eq!(server.count(LETTERS), 0);
}

#[tokio::test]
async fn a_full_group_loses_the_oldest_and_keeps_the_orders() {
    let server = TestServer::with_limits(Limits {
        pending_per_group: 3,
        persistent_per_group: 1,
        ..relaxed_limits()
    })
    .await;
    let group = Group::created(&server, 2).await;
    let mut ana = group.opened(&server, 1).await;
    let (mut writer, _) = server.greet().await;
    accepted(&mut writer, group.write(1, true, None)).await;
    for id in 2..=5 {
        accepted(&mut writer, group.write(id, false, None)).await;
        if id == 2 {
            collect(&mut ana, &[1, 2]).await;
        }
    }
    assert_eq!(
        writer.ask(group.write(6, true, None)).await,
        error(ErrorCode::PersistentQuota)
    );
    // Ana had the one that was dropped.
    collect(&mut ana, &[3, 4, 5]).await;
    group.opened(&server, 1).await;
    let (mut beto, missed) = group.try_open(&server, 2).await;
    assert!(missed);
    collect(&mut beto, &[1, 3, 4, 5]).await;
}

#[tokio::test]
async fn a_group_obeys_only_its_own_keys() {
    let server = TestServer::start().await;
    let group = Group::created(&server, 2).await;
    let stranger = key(77);
    let refused = async |message: Signed<'_>, code| {
        let (mut connection, challenge) = server.greet().await;
        assert_eq!(connection.ask(message(&challenge)).await, error(code));
    };

    // Creating it again is fine only with the same data.
    let (mut manager, challenge) = server.greet().await;
    let again = manager.ask(group.create(&challenge)).await;
    assert_eq!(again, ServerMessage::GroupChanged);
    let other = Group {
        manage: key(77),
        permit: Secret([50; 32]),
        ..group
    };
    refused(Box::new(|c| other.create(c)), ErrorCode::AuthFailed).await;

    // A reader cannot manage it, and someone else cannot read it.
    for by in [&key(1), &stranger] {
        let update = |c: &[u8; 32]| group.update(by, &[1], &group, c);
        refused(Box::new(update), ErrorCode::AuthFailed).await;
        let delete = |c: &[u8; 32]| ClientMessage::DeleteGroup {
            group: group.id,
            challenge_signature: group.sign(by, GroupPurpose::Delete, c),
        };
        refused(Box::new(delete), ErrorCode::AuthFailed).await;
    }
    refused(Box::new(|c| group.open(77, c)), ErrorCode::UnknownMailbox).await;
    let forged = |c: &[u8; 32]| ClientMessage::OpenGroup {
        group: group.id,
        reader: public(&key(2)),
        challenge_signature: group.sign(&stranger, GroupPurpose::Open, c),
    };
    refused(Box::new(forged), ErrorCode::AuthFailed).await;
    // What was signed to read does not serve to leave.
    let reused = |c: &[u8; 32]| ClientMessage::LeaveGroup {
        group: group.id,
        reader: public(&key(2)),
        challenge_signature: group.sign(&key(2), GroupPurpose::Open, c),
    };
    refused(Box::new(reused), ErrorCode::AuthFailed).await;
    assert_eq!(server.count("SELECT count(*) FROM group_readers"), 2);
    assert!(!server.stores(&group.permit.0));
}

#[tokio::test]
async fn a_connection_does_one_thing_with_a_group() {
    let server = TestServer::start().await;
    let group = Group::created(&server, 2).await;
    let (mailbox, _reader) = Mailbox::created(&server, 1).await;
    let malformed = error(ErrorCode::Malformed);

    for message in [
        group.write(1, false, None),
        mailbox.write(1, false),
        group.add(public(&key(3))),
    ] {
        let mut reader = group.opened(&server, 1).await;
        assert_eq!(reader.ask(message).await, malformed);
    }
    let mut reader = group.opened(&server, 1).await;
    let challenge = reader.challenge().await;
    assert_eq!(reader.ask(group.open(2, &challenge)).await, malformed);

    let (mut writer, _) = server.greet().await;
    accepted(&mut writer, group.write(1, false, None)).await;
    assert_eq!(writer.ask(mailbox.write(1, false)).await, malformed);
}

#[tokio::test]
async fn whoever_stays_away_for_ninety_days_is_removed() {
    let server = TestServer::start().await;
    let group = Group::created(&server, 2).await;
    let (mut writer, _) = server.greet().await;
    accepted(&mut writer, group.write(1, true, None)).await;
    server.clock.advance(DAY * 60);
    collect(&mut group.opened(&server, 1).await, &[1]).await;
    server.server.clean().await.unwrap();
    assert_eq!(server.count("SELECT count(*) FROM group_readers"), 2);

    server.clock.advance(DAY * 31);
    server.server.clean().await.unwrap();
    assert_eq!(server.count("SELECT count(*) FROM group_readers"), 1);
    assert_eq!(server.count(LETTERS), 0);
    group.opened(&server, 1).await;

    server.clock.advance(DAY * 91);
    server.server.clean().await.unwrap();
    assert_eq!(server.count("SELECT count(*) FROM groups"), 0);
}

#[tokio::test]
async fn nothing_is_left_of_a_group_without_readers_or_deleted() {
    let server = TestServer::start().await;
    for delete in [false, true] {
        let group = Group::created(&server, 2).await;
        let mut reader = group.opened(&server, 1).await;
        let (mut writer, _) = server.greet().await;
        accepted(&mut writer, group.write(1, true, None)).await;
        reader.next_delivery().await;
        if delete {
            let (mut manager, challenge) = server.greet().await;
            let challenge_signature = group.sign(&group.manage, GroupPurpose::Delete, &challenge);
            let answer = manager
                .ask(ClientMessage::DeleteGroup {
                    group: group.id,
                    challenge_signature,
                })
                .await;
            assert_eq!(answer, ServerMessage::GroupRemoved);
        } else {
            for id in [1, 2] {
                let (mut connection, challenge) = server.greet().await;
                let answer = connection
                    .ask(ClientMessage::LeaveGroup {
                        group: group.id,
                        reader: public(&key(id)),
                        challenge_signature: group.sign(&key(id), GroupPurpose::Leave, &challenge),
                    })
                    .await;
                assert_eq!(answer, ServerMessage::GroupRemoved);
            }
        }
        assert_eq!(reader.next().await, Some(error(ErrorCode::UnknownMailbox)));
        for table in ["groups", "group_readers", "group_letters"] {
            assert_eq!(server.count(&format!("SELECT count(*) FROM {table}")), 0);
        }
    }
}

#[tokio::test]
async fn a_group_has_a_maximum_size() {
    let server = TestServer::start().await;
    let group = Group::created(&server, u8::try_from(MAX_MEMBERS).unwrap()).await;
    let (mut writer, _) = server.greet().await;
    assert_eq!(
        writer.ask(group.add(public(&key(251)))).await,
        error(ErrorCode::GroupFull)
    );
}

#[tokio::test]
async fn a_database_of_the_first_version_keeps_everything() {
    let old = TestServer::start().await;
    let beto = Client::new(&old, "beto").await;
    let (mailbox, _) = Mailbox::created(&old, 1).await;
    // Version 2 has everything that this version has, except for the groups.
    let folder = tempfile::tempdir().unwrap();
    let copy = config(&folder, relaxed_limits());
    let database = rusqlite::Connection::open(old.database()).unwrap();
    database
        .execute("VACUUM INTO ?1", [copy.database.to_str().unwrap()])
        .unwrap();
    std::fs::copy(old.folder.path().join("names.key"), &copy.secret_file).unwrap();
    let database = rusqlite::Connection::open(&copy.database).unwrap();
    database
        .execute_batch(
            "DROP TABLE group_letters; DROP TABLE group_readers; DROP TABLE groups;
             PRAGMA user_version = 2;",
        )
        .unwrap();
    drop(database);

    let server = Server::new(copy, Clock::manual(START_MS)).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let new = TestServer {
        address: listener.local_addr().unwrap(),
        clock: Clock::manual(START_MS),
        server: server.clone(),
        folder,
    };
    tokio::spawn(server.run(listener, std::future::pending()));
    let (mut lookup, _) = new.greet().await;
    lookup.claim(&beto.name).await;
    mailbox.opened(&new).await;
    Group::created(&new, 2).await;
}
