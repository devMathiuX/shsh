//! Rules from `docs/PROTOCOL.md` that go beyond the acceptance criteria.

mod common;

use std::time::Duration;

use common::{
    Client, DAY, Mailbox, TestServer, config, error, login_message, new_profile, register_message,
    relaxed_limits, request, sealed, server_name,
};
use shsh_proto::{
    mailbox::Secret,
    names::Username,
    transport::{ClientMessage, ErrorCode, MAX_FRAME_LEN, ServerMessage},
};
use shsh_server::{
    Server, StartError,
    clock::Clock,
    config::{Limits, Rate},
};

#[tokio::test]
async fn letters_wait_in_order_for_someone_who_is_away() {
    let server = TestServer::start().await;
    let (mailbox, reader) = Mailbox::created(&server, 1).await;
    drop(reader);

    // More than what the server sends without an acknowledgement.
    let (mut writer, _) = server.greet().await;
    for number in 0..80 {
        let answer = writer.ask(mailbox.write(number, false)).await;
        assert_eq!(answer, ServerMessage::Accepted);
    }
    let mut reader = mailbox.opened(&server).await;
    for number in 0..80 {
        let delivery = reader.next_delivery().await;
        assert_eq!(delivery.delivery_id, [number; 16]);
        reader.ack(delivery.queue_id).await;
    }
    assert!(reader.is_quiet().await);
}

#[tokio::test]
async fn sending_again_what_is_still_pending_does_not_duplicate_it() {
    let server = TestServer::start().await;
    let (mailbox, _reader) = Mailbox::created(&server, 1).await;
    let beto = Client::new(&server, "beto").await;
    let (mut writer, _) = server.greet().await;
    let (mut lookup, _) = server.greet().await;
    for _ in 0..3 {
        let answer = writer.ask(mailbox.write(1, false)).await;
        assert_eq!(answer, ServerMessage::Accepted);
        let answer = lookup.ask(request(&beto.name, 1)).await;
        assert_eq!(answer, ServerMessage::Accepted);
    }
    assert_eq!(server.count("SELECT count(*) FROM letters"), 1);
    assert_eq!(server.count("SELECT count(*) FROM requests"), 1);
}

#[tokio::test]
async fn letters_expire_after_seven_days_but_deletion_orders_do_not() {
    let server = TestServer::start().await;
    let (mailbox, _reader) = Mailbox::created(&server, 1).await;
    let mut beto = Client::new(&server, "beto").await;
    let (mut writer, _) = server.greet().await;
    writer.ask(mailbox.write(1, false)).await;
    writer.ask(mailbox.write(2, true)).await;
    let (mut lookup, _) = server.greet().await;
    lookup.ask(request(&beto.name, 3)).await;

    server.clock.advance(DAY * 7 - Duration::from_secs(1));
    server.server.clean().await.unwrap();
    assert_eq!(server.count("SELECT count(*) FROM letters"), 2);
    assert_eq!(server.count("SELECT count(*) FROM requests"), 1);

    // What expired is not delivered, even before it is deleted.
    server.clock.advance(Duration::from_secs(1));
    let mut reader = mailbox.opened(&server).await;
    assert_eq!(reader.next_delivery().await.delivery_id, [2; 16]);
    assert!(reader.is_quiet().await);
    beto.log_in(&server).await;
    assert!(beto.connection.is_quiet().await);

    server.clock.advance(DAY * 300);
    server.server.clean().await.unwrap();
    assert_eq!(server.count("SELECT count(*) FROM letters"), 1);
    assert_eq!(server.count("SELECT count(*) FROM requests"), 0);
}

#[tokio::test]
async fn a_mailbox_that_nobody_opens_for_a_year_is_deleted() {
    let server = TestServer::start().await;
    let (used, _reader) = Mailbox::created(&server, 1).await;
    let (abandoned, _reader) = Mailbox::created(&server, 2).await;
    let (mut writer, _) = server.greet().await;
    writer.ask(abandoned.write(1, true)).await;

    server.clock.advance(DAY * 200);
    used.opened(&server).await;
    server.clock.advance(DAY * 165);
    server.server.clean().await.unwrap();
    assert_eq!(server.count("SELECT count(*) FROM mailboxes"), 2);

    server.clock.advance(DAY);
    server.server.clean().await.unwrap();
    assert_eq!(server.count("SELECT count(*) FROM mailboxes"), 1);
    assert_eq!(server.count("SELECT count(*) FROM letters"), 0);
    let (mut connection, challenge) = server.greet().await;
    assert_eq!(
        connection.ask(abandoned.open(&challenge)).await,
        error(ErrorCode::UnknownMailbox)
    );
    // Its owner creates it again on the same connection, with the same challenge.
    assert_eq!(
        connection.ask(abandoned.create(&challenge)).await,
        ServerMessage::MailboxOpened
    );
}

/// The purpose of the mailboxes: nothing shows that two of them, or one and an account,
/// belong to the same person.
#[tokio::test]
async fn a_connection_is_for_one_thing_only() {
    let server = TestServer::start().await;
    let mut ana = Client::new(&server, "ana").await;
    let beto = Client::new(&server, "beto").await;
    let (first, _reader) = Mailbox::created(&server, 1).await;
    let (second, _reader) = Mailbox::created(&server, 2).await;
    let lookup = |username: &Username| ClientMessage::GetIdentity {
        username: username.clone(),
    };

    let logged_in = |challenge: &[u8; 32]| login_message(&mut ana.profile, challenge);
    type Start<'a> = Box<dyn FnMut(&[u8; 32]) -> ClientMessage + 'a>;
    let mut starts: [Start<'_>; 5] = [
        Box::new(logged_in),
        Box::new(|challenge| first.open(challenge)),
        Box::new(|_| first.write(1, false)),
        Box::new(|_| lookup(&beto.name)),
        Box::new(|_| request(&beto.name, 1)),
    ];
    for (number, start) in starts.iter_mut().enumerate() {
        for other in 0..5 {
            let (mut connection, challenge) = server.greet().await;
            let answer = connection.ask(start(&challenge)).await;
            assert!(
                !matches!(answer, ServerMessage::Error { .. }),
                "{number}: {answer:?}"
            );
            let challenge = connection.challenge().await;
            let message = match other {
                0 => second.open(&challenge),
                1 => second.create(&challenge),
                2 => second.delete(&challenge),
                3 => second.write(1, false),
                _ => lookup(&"ana".parse().unwrap()),
            };
            assert_eq!(
                connection.ask(message).await,
                error(ErrorCode::Malformed),
                "{number} and then {other}"
            );
            loop {
                match connection.next().await {
                    Some(ServerMessage::Deliver { .. }) => {}
                    Some(other) => panic!("the connection must end: {other:?}"),
                    None => break,
                }
            }
        }
    }
}

#[tokio::test]
async fn a_mailbox_obeys_only_its_own_keys() {
    let server = TestServer::start().await;
    let (mailbox, _reader) = Mailbox::created(&server, 1).await;
    let refused = error(ErrorCode::AuthFailed);

    // The permit of another mailbox does not open this one.
    let mut foreign = Mailbox::new(1);
    foreign.permit = Secret([9; 32]);
    let (mut writer, _) = server.greet().await;
    assert_eq!(writer.ask(foreign.write(1, false)).await, refused);
    assert_eq!(writer.next().await, None);
    assert_eq!(server.count("SELECT count(*) FROM letters"), 0);

    // Neither does the signature of another one, or one made for something else.
    let mut impostor = Mailbox::new(2);
    impostor.id = mailbox.id;
    for access in [Mailbox::open, Mailbox::delete, Mailbox::create] {
        let (mut connection, challenge) = server.greet().await;
        assert_eq!(connection.ask(access(&impostor, &challenge)).await, refused);
    }
    let (mut connection, challenge) = server.greet().await;
    let ClientMessage::OpenMailbox {
        mailbox: id,
        challenge_signature,
    } = mailbox.open(&challenge)
    else {
        unreachable!()
    };
    let delete = ClientMessage::DeleteMailbox {
        mailbox: id,
        challenge_signature,
    };
    assert_eq!(connection.ask(delete).await, refused);

    // Nor does a signature that was already used.
    let (mut first, challenge) = server.greet().await;
    let open = mailbox.open(&challenge);
    assert_eq!(first.ask(open.clone()).await, ServerMessage::MailboxOpened);
    let (mut second, _) = server.greet().await;
    assert_eq!(second.ask(open).await, refused);
    assert_eq!(server.count("SELECT count(*) FROM mailboxes"), 1);
}

#[tokio::test]
async fn a_deleted_mailbox_leaves_nothing() {
    let server = TestServer::start().await;
    let (mailbox, _reader) = Mailbox::created(&server, 0xB1).await;
    let (mut writer, _) = server.greet().await;
    writer.ask(mailbox.write(0xA7, true)).await;

    let (mut connection, challenge) = server.greet().await;
    assert_eq!(
        connection.ask(mailbox.delete(&challenge)).await,
        ServerMessage::MailboxRemoved
    );
    assert_eq!(connection.next().await, None);
    assert_eq!(
        writer.ask(mailbox.write(2, false)).await,
        error(ErrorCode::UnknownMailbox)
    );
    server.server.clean().await.unwrap();
    assert!(!server.stores(&mailbox.id));
    assert!(!server.stores(&mailbox.read_key()));
    assert!(!server.stores(&sealed(0xA7)[..100]));
}

/// Nobody who copies the database can write to a mailbox.
#[tokio::test]
async fn the_permit_is_not_stored() {
    let server = TestServer::start().await;
    let (mailbox, _reader) = Mailbox::created(&server, 0xB1).await;
    let (mut writer, _) = server.greet().await;
    writer.ask(mailbox.write(1, false)).await;
    assert!(server.stores(&mailbox.id));
    assert!(!server.stores(&mailbox.permit.0));
}

#[tokio::test]
async fn a_request_waits_for_its_account() {
    let server = TestServer::start().await;
    let mut beto = Client::new(&server, "beto").await;
    let (mut lookup, _) = server.greet().await;
    assert_eq!(
        lookup.ask(request(&beto.name, 7)).await,
        ServerMessage::Accepted
    );
    let delivery = beto.connection.next_delivery().await;
    assert_eq!(delivery.delivery_id, [7; 16]);
    beto.log_in(&server).await;
    let again = beto.connection.next_delivery().await;
    assert_eq!(again.queue_id, delivery.queue_id);
    beto.connection.ack(again.queue_id).await;
    assert_eq!(server.count("SELECT count(*) FROM requests"), 0);
}

#[tokio::test]
async fn a_challenge_expires() {
    let server = TestServer::start().await;
    let mut ana = Client::new(&server, "ana").await;
    let (mut connection, challenge) = server.greet().await;
    let login = login_message(&mut ana.profile, &challenge);
    server.clock.advance(Duration::from_secs(31));
    assert_eq!(
        connection.ask(login).await,
        error(ErrorCode::ChallengeExpired)
    );
}

#[tokio::test]
async fn a_signature_made_for_another_server_is_rejected() {
    let server = TestServer::start().await;
    let (mut profile, _folder) = new_profile("ana", "evil.example.org".parse().unwrap());
    let (mut connection, challenge) = server.greet().await;
    assert_eq!(
        connection
            .ask(register_message(&mut profile, &challenge))
            .await,
        error(ErrorCode::AuthFailed)
    );
}

#[tokio::test]
async fn registering_again_with_the_same_keys_succeeds() {
    let server = TestServer::start().await;
    let mut ana = Client::new(&server, "ana").await;
    let (mut connection, challenge) = server.greet().await;
    let answer = connection
        .ask(register_message(&mut ana.profile, &challenge))
        .await;
    assert!(matches!(
        answer,
        ServerMessage::Authenticated {
            one_time_keys: 30,
            ..
        }
    ));
    assert_eq!(server.count("SELECT count(*) FROM accounts"), 1);
}

#[tokio::test]
async fn a_new_connection_replaces_the_previous_one() {
    let server = TestServer::start().await;
    let mut ana = Client::new(&server, "ana").await;

    let (mut second, challenge) = server.greet().await;
    second
        .ask(login_message(&mut ana.profile, &challenge))
        .await;
    assert_eq!(
        ana.connection.next().await,
        Some(error(ErrorCode::SessionReplaced))
    );
    assert_eq!(ana.connection.next().await, None);

    // The end of the old connection does not disconnect the new one.
    let (mut other, _) = server.greet().await;
    other.ask(request(&ana.name, 1)).await;
    assert!(matches!(
        second.next().await,
        Some(ServerMessage::Deliver { .. })
    ));
}

/// If the server dropped the connection at once, what the client was sending would reset
/// it, and some systems then discard the reason that was still unread.
#[tokio::test]
async fn the_reason_for_closing_is_not_lost_while_the_client_is_sending() {
    let server = TestServer::start().await;
    let mut ana = Client::new(&server, "ana").await;
    let (mut second, challenge) = server.greet().await;
    second
        .ask(login_message(&mut ana.profile, &challenge))
        .await;

    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        ana.connection.send_raw(vec![1]).await;
    }
    assert_eq!(
        ana.connection.next().await,
        Some(error(ErrorCode::SessionReplaced))
    );
}

#[tokio::test]
async fn only_keys_signed_by_the_account_are_published() {
    let server = TestServer::start().await;
    let mut ana = Client::new(&server, "ana").await;
    let mut eva = Client::new(&server, "eva").await;

    let foreign = eva.profile.generate_one_time_keys(1).unwrap();
    let fallback = ana.profile.rotate_fallback_key().unwrap();
    let sealing = eva.profile.sealing_key().unwrap();
    for message in [
        ClientMessage::PublishKeys {
            one_time: foreign,
            fallback: None,
            sealing: None,
        },
        ClientMessage::PublishKeys {
            one_time: vec![fallback],
            fallback: None,
            sealing: None,
        },
        ClientMessage::PublishKeys {
            one_time: Vec::new(),
            fallback: None,
            sealing: Some(sealing),
        },
    ] {
        assert_eq!(
            ana.connection.ask(message).await,
            error(ErrorCode::InvalidKey)
        );
    }
}

#[tokio::test]
async fn a_client_learns_that_its_keys_are_running_out() {
    let server = TestServer::start().await;
    let mut beto = Client::new(&server, "beto").await;
    let (mut lookup, _) = server.greet().await;
    for _ in 0..6 {
        lookup.claim(&beto.name).await;
    }
    assert_eq!(
        beto.connection.next().await,
        Some(ServerMessage::KeysLow { one_time_keys: 24 })
    );
}

#[tokio::test]
async fn deleting_an_account_leaves_only_the_hash_of_its_name() {
    let server = TestServer::start().await;
    let mut ana = Client::new(&server, "ana").await;
    let _beto = Client::new(&server, "beto").await;
    let ana_name = ana.name.clone();
    let (mut lookup, _) = server.greet().await;
    lookup.ask(request(&ana_name, 3)).await;

    assert_eq!(ana.delete_account().await, ServerMessage::AccountRemoved);
    assert_eq!(server.count("SELECT count(*) FROM accounts"), 1);
    assert_eq!(
        server.count("SELECT count(*) FROM one_time_keys"),
        30,
        "only Beto's keys stay"
    );
    assert_eq!(server.count("SELECT count(*) FROM fallback_keys"), 1);
    assert_eq!(server.count("SELECT count(*) FROM sealing_keys"), 1);
    assert_eq!(server.count("SELECT count(*) FROM requests"), 0);
    assert_eq!(server.count("SELECT count(*) FROM deleted_usernames"), 1);

    let answer = lookup.ask(request(&ana_name, 4)).await;
    assert_eq!(answer, error(ErrorCode::UnknownUser));

    // The name can never be registered again.
    let (mut profile, _folder) = new_profile("ana", server_name());
    let (mut connection, challenge) = server.greet().await;
    assert_eq!(
        connection
            .ask(register_message(&mut profile, &challenge))
            .await,
        error(ErrorCode::UsernameUnavailable)
    );
}

#[tokio::test]
async fn the_server_does_not_start_without_the_key_of_the_deleted_names() {
    let server = TestServer::start().await;
    let mut ana = Client::new(&server, "ana").await;
    ana.delete_account().await;

    let config = config(&server.folder, Limits::default());
    std::fs::remove_file(&config.secret_file).unwrap();
    let result = Server::new(config.clone(), Clock::System);
    assert!(matches!(result, Err(StartError::MissingSecret)));
    // Trying again does not get around it.
    let result = Server::new(config, Clock::System);
    assert!(matches!(result, Err(StartError::MissingSecret)));
}

#[tokio::test]
async fn malformed_frames_and_early_requests_end_the_connection() {
    let server = TestServer::start().await;

    for bytes in [vec![], vec![1, 0, 0], vec![2, 0, 0xff], vec![2; 300]] {
        let (mut connection, _) = server.greet().await;
        connection.send_raw(bytes).await;
        assert_eq!(connection.next().await, Some(error(ErrorCode::Malformed)));
        assert_eq!(connection.next().await, None);
    }

    let (mut connection, _) = server.greet().await;
    connection.send_raw(vec![2; MAX_FRAME_LEN + 1]).await;
    assert_eq!(connection.next().await, None);

    for message in [
        ClientMessage::PublishKeys {
            one_time: Vec::new(),
            fallback: None,
            sealing: None,
        },
        ClientMessage::Ack {
            queue_ids: Vec::new(),
        },
    ] {
        let (mut connection, _) = server.greet().await;
        assert_eq!(connection.ask(message).await, error(ErrorCode::Malformed));
    }

    let mut connection = server.connect().await;
    let hello = ClientMessage::ClientHello {
        min_version: 3,
        max_version: 9,
    };
    assert_eq!(
        connection.ask(hello).await,
        error(ErrorCode::UnsupportedVersion)
    );
}

#[tokio::test]
async fn limits_apply_to_accounts_and_mailboxes() {
    let two = Rate {
        burst: 2,
        period_secs: 10,
    };
    let server = TestServer::with_limits(Limits {
        new_accounts: two,
        new_mailboxes: two,
        writes_per_mailbox: two,
        one_time_keys_per_account: two,
        requests_per_account: two,
        lookups_per_account: Rate {
            burst: 8,
            period_secs: 40,
        },
        ..relaxed_limits()
    })
    .await;
    let limited = ServerMessage::Error {
        code: ErrorCode::RateLimited,
        retry_after_secs: Some(5),
    };
    let _ana = Client::new(&server, "ana").await;
    let beto = Client::new(&server, "beto").await;
    let (mut profile, _folder) = new_profile("eva", server_name());
    let (mut connection, challenge) = server.greet().await;
    let answer = connection
        .ask(register_message(&mut profile, &challenge))
        .await;
    assert_eq!(answer, limited);

    let (mailbox, _reader) = Mailbox::created(&server, 1).await;
    let (other, _reader) = Mailbox::created(&server, 2).await;
    let (mut connection, challenge) = server.greet().await;
    let answer = connection.ask(Mailbox::new(3).create(&challenge)).await;
    assert_eq!(answer, limited);

    // Whoever does not have the permit cannot use up what others can write.
    let mut foreign = Mailbox::new(1);
    foreign.permit = Secret([9; 32]);
    for _ in 0..3 {
        let (mut connection, _) = server.greet().await;
        let answer = connection.ask(foreign.write(1, false)).await;
        assert_eq!(answer, error(ErrorCode::AuthFailed));
    }
    let (mut writer, _) = server.greet().await;
    for id in [1, 2] {
        let answer = writer.ask(mailbox.write(id, false)).await;
        assert_eq!(answer, ServerMessage::Accepted);
    }
    assert_eq!(writer.ask(mailbox.write(3, false)).await, limited);
    let (mut second, _) = server.greet().await;
    let answer = second.ask(other.write(1, false)).await;
    assert_eq!(answer, ServerMessage::Accepted, "each mailbox has its own");
    server.clock.advance(Duration::from_secs(5));
    let answer = writer.ask(mailbox.write(3, false)).await;
    assert_eq!(answer, ServerMessage::Accepted);

    // Someone draining the keys of an account only gets its fallback key.
    let (mut lookup, _) = server.greet().await;
    let mut kinds = Vec::new();
    for _ in 0..3 {
        kinds.push(common::is_fallback(&lookup.claim(&beto.name).await));
    }
    assert_eq!(kinds, [false, false, true]);
    for (id, expected) in [
        (1, &ServerMessage::Accepted),
        (2, &ServerMessage::Accepted),
        (3, &limited),
    ] {
        assert_eq!(lookup.ask(request(&beto.name, id)).await, *expected);
    }

    // Three keys and three requests were six questions about Beto.
    let username = beto.name.clone();
    let ask = ClientMessage::GetIdentity { username };
    for _ in 0..2 {
        let answer = lookup.ask(ask.clone()).await;
        assert!(matches!(answer, ServerMessage::Identity { .. }));
    }
    assert_eq!(lookup.ask(ask).await, limited);
}

async fn refusal(server: &TestServer) -> u16 {
    let url = format!("ws://{}/v2/ws", server.address);
    match tokio_tungstenite::connect_async(url).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => response.status().as_u16(),
        other => panic!("it was not refused: {other:?}"),
    }
}

#[tokio::test]
async fn connections_have_a_limit_for_the_whole_server() {
    let server = TestServer::with_limits(Limits {
        new_connections: Rate {
            burst: 2,
            period_secs: 60,
        },
        ..relaxed_limits()
    })
    .await;
    let _open = (server.connect().await, server.connect().await);
    assert_eq!(refusal(&server).await, 429);

    let server = TestServer::with_limits(Limits {
        open_connections: 2,
        ..relaxed_limits()
    })
    .await;
    let (first, _second) = (server.connect().await, server.connect().await);
    assert_eq!(refusal(&server).await, 503);
    // The place is free again once the connection ends.
    drop(first);
    let url = format!("ws://{}/v2/ws", server.address);
    let mut attempts = 0;
    while tokio_tungstenite::connect_async(&url).await.is_err() {
        attempts += 1;
        assert!(attempts < 100, "the place was not freed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn queues_have_a_maximum_size() {
    let server = TestServer::with_limits(Limits {
        pending_requests: 1,
        pending_per_mailbox: 2,
        persistent_per_mailbox: 1,
        ..relaxed_limits()
    })
    .await;
    let beto = Client::new(&server, "beto").await;
    let (mailbox, _reader) = Mailbox::created(&server, 1).await;
    let (mut writer, _) = server.greet().await;
    let (mut lookup, _) = server.greet().await;

    let accepted = ServerMessage::Accepted;
    let quota = error(ErrorCode::PersistentQuota);
    let full = error(ErrorCode::QueueFull);
    for (id, persistent, expected) in [
        (1, false, &accepted),
        (2, false, &accepted),
        (3, false, &full),
        // A full mailbox still gets the deletion orders.
        (4, true, &accepted),
        (5, true, &quota),
        (1, false, &accepted),
    ] {
        let answer = writer.ask(mailbox.write(id, persistent)).await;
        assert_eq!(answer, *expected, "letter {id}");
    }
    assert_eq!(lookup.ask(request(&beto.name, 1)).await, accepted);
    assert_eq!(lookup.ask(request(&beto.name, 2)).await, full);
}

#[cfg(unix)]
#[tokio::test]
async fn only_the_owner_can_read_the_files_of_the_server() {
    use std::os::unix::fs::PermissionsExt;

    let server = TestServer::start().await;
    let _ana = Client::new(&server, "ana").await;
    for file in std::fs::read_dir(server.folder.path()).unwrap() {
        let file = file.unwrap();
        let mode = file.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "{:?}", file.file_name());
    }
}
