//! Rules from `docs/PROTOCOL.md` that go beyond the acceptance criteria.

mod common;

use std::time::Duration;

use common::{
    Client, DAY, TestServer, config, error, login_message, new_profile, opaque, register_message,
    relaxed_limits, server_name,
};
use shsh_proto::{
    names::Username,
    transport::{ClientMessage, ErrorCode, MAX_FRAME_LEN, ServerMessage},
};
use shsh_server::{
    Server, StartError,
    clock::Clock,
    config::{Limits, Rate},
};

#[tokio::test]
async fn two_people_exchange_encrypted_messages_through_the_server() {
    let server = TestServer::start().await;
    let mut ana = Client::new(&server, "ana").await;
    let mut beto = Client::new(&server, "beto").await;
    let (ana_name, beto_name) = (ana.name.clone(), beto.name.clone());

    ana.add(&beto_name).await;
    beto.pin(&ana_name).await;
    let message = ana.write(&beto_name, "hola beto");
    assert_eq!(ana.send(&message).await, ServerMessage::Accepted);
    assert_eq!(beto.read_text().await, "hola beto");

    let answer = beto.write(&ana_name, "hola ana");
    beto.send(&answer).await;
    assert_eq!(ana.read_text().await, "hola ana");
}

#[tokio::test]
async fn messages_wait_in_order_for_someone_who_is_away() {
    let server = TestServer::start().await;
    let mut ana = Client::new(&server, "ana").await;
    let mut beto = Client::new(&server, "beto").await;
    let (ana_name, beto_name) = (ana.name.clone(), beto.name.clone());
    ana.add(&beto_name).await;
    beto.pin(&ana_name).await;

    // More than what the server sends without an acknowledgement.
    for number in 0..80 {
        let message = ana.write(&beto_name, &number.to_string());
        ana.send(&message).await;
    }
    beto.log_in(&server).await;
    for number in 0..80 {
        assert_eq!(beto.read_text().await, number.to_string());
    }
    assert!(beto.connection.is_quiet().await);
}

#[tokio::test]
async fn sending_again_what_is_still_pending_does_not_duplicate_it() {
    let server = TestServer::start().await;
    let mut ana = Client::new(&server, "ana").await;
    let beto = Client::new(&server, "beto").await;
    for _ in 0..3 {
        let answer = ana.connection.ask(opaque(&beto.name, 1, false)).await;
        assert_eq!(answer, ServerMessage::Accepted);
    }
    assert_eq!(server.count("SELECT count(*) FROM queue"), 1);
}

#[tokio::test]
async fn messages_expire_after_seven_days_but_deletion_orders_do_not() {
    let server = TestServer::start().await;
    let mut ana = Client::new(&server, "ana").await;
    let mut beto = Client::new(&server, "beto").await;
    // Beto's connection already received them. A new one asks for the queue again.
    ana.connection.ask(opaque(&beto.name, 1, false)).await;
    ana.connection.ask(opaque(&beto.name, 2, true)).await;

    server.clock.advance(DAY * 7 - Duration::from_secs(1));
    server.server.clean().await.unwrap();
    assert_eq!(server.count("SELECT count(*) FROM queue"), 2);

    // Expired messages are not delivered, even before they are deleted.
    server.clock.advance(Duration::from_secs(1));
    beto.log_in(&server).await;
    let delivery = beto.connection.next_delivery().await;
    assert_eq!(delivery.incoming.delivery_id, [2; 16]);
    assert!(beto.connection.is_quiet().await);

    server.clock.advance(DAY * 365);
    server.server.clean().await.unwrap();
    assert_eq!(server.count("SELECT count(*) FROM queue"), 1);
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
    let mut other = Client::new(&server, "beto").await;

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
    other.connection.ask(opaque(&ana.name, 1, false)).await;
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
    for message in [
        ClientMessage::PublishKeys {
            one_time: foreign,
            fallback: None,
        },
        ClientMessage::PublishKeys {
            one_time: vec![fallback],
            fallback: None,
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
    let mut ana = Client::new(&server, "ana").await;
    let mut beto = Client::new(&server, "beto").await;
    for _ in 0..6 {
        ana.claim(&beto.name).await;
    }
    assert_eq!(
        beto.connection.next().await,
        Some(ServerMessage::KeysLow { one_time_keys: 24 })
    );
}

#[tokio::test]
async fn deleting_an_account_leaves_only_its_orders_and_the_hash_of_its_name() {
    let server = TestServer::start().await;
    let mut ana = Client::new(&server, "ana").await;
    let mut beto = Client::new(&server, "beto").await;
    let (ana_name, beto_name) = (ana.name.clone(), beto.name.clone());
    ana.connection.ask(opaque(&beto_name, 1, false)).await;
    ana.connection.ask(opaque(&beto_name, 2, true)).await;
    beto.connection.ask(opaque(&ana_name, 3, false)).await;

    assert_eq!(ana.delete_account().await, ServerMessage::AccountRemoved);
    assert_eq!(server.count("SELECT count(*) FROM accounts"), 1);
    assert_eq!(
        server.count("SELECT count(*) FROM one_time_keys"),
        30,
        "only Beto's keys stay"
    );
    assert_eq!(server.count("SELECT count(*) FROM fallback_keys"), 1);
    assert_eq!(
        server.count("SELECT count(*) FROM queue WHERE persistent"),
        1
    );
    assert_eq!(server.count("SELECT count(*) FROM queue"), 1);
    assert_eq!(server.count("SELECT count(*) FROM deleted_usernames"), 1);

    let answer = beto.connection.ask(opaque(&ana_name, 4, false)).await;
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

    beto.log_in(&server).await;
    let order = beto.connection.next_delivery().await;
    assert_eq!(order.incoming.delivery_id, [2; 16]);
    assert_eq!(order.incoming.sender, ana_name);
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

    for bytes in [vec![], vec![2, 0, 0], vec![1, 0, 0xff], vec![1; 300]] {
        let (mut connection, _) = server.greet().await;
        connection.send_raw(bytes).await;
        assert_eq!(connection.next().await, Some(error(ErrorCode::Malformed)));
        assert_eq!(connection.next().await, None);
    }

    let (mut connection, _) = server.greet().await;
    connection.send_raw(vec![1; MAX_FRAME_LEN + 1]).await;
    assert_eq!(connection.next().await, None);

    let (mut connection, _) = server.greet().await;
    let username: Username = "ana".parse().unwrap();
    assert_eq!(
        connection.ask(ClientMessage::ClaimKey { username }).await,
        error(ErrorCode::Malformed)
    );

    let mut connection = server.connect().await;
    let hello = ClientMessage::ClientHello {
        min_version: 2,
        max_version: 9,
    };
    assert_eq!(
        connection.ask(hello).await,
        error(ErrorCode::UnsupportedVersion)
    );
}

#[tokio::test]
async fn limits_apply_to_accounts_and_addresses() {
    let two = Rate {
        burst: 2,
        period_secs: 10,
    };
    let server = TestServer::with_limits(Limits {
        registrations_per_ip: two,
        messages_per_account: two,
        claims_per_target: two,
        ..relaxed_limits()
    })
    .await;
    let limited = ServerMessage::Error {
        code: ErrorCode::RateLimited,
        retry_after_secs: Some(5),
    };
    let mut ana = Client::new(&server, "ana").await;
    let beto = Client::new(&server, "beto").await;

    let (mut profile, _folder) = new_profile("eva", server_name());
    let (mut connection, challenge) = server.greet().await;
    let answer = connection
        .ask(register_message(&mut profile, &challenge))
        .await;
    assert_eq!(answer, limited);

    for id in [1, 2] {
        let answer = ana.connection.ask(opaque(&beto.name, id, false)).await;
        assert_eq!(answer, ServerMessage::Accepted);
    }
    let answer = ana.connection.ask(opaque(&beto.name, 3, false)).await;
    assert_eq!(answer, limited);
    server.clock.advance(Duration::from_secs(5));
    let answer = ana.connection.ask(opaque(&beto.name, 3, false)).await;
    assert_eq!(answer, ServerMessage::Accepted);

    // Someone draining the keys of an account only gets its fallback key.
    let kinds = [
        ana.claim(&beto.name).await.1,
        ana.claim(&beto.name).await.1,
        ana.claim(&beto.name).await.1,
    ]
    .map(|key| common::is_fallback(&key));
    assert_eq!(kinds, [false, false, true]);
}

#[tokio::test]
async fn an_address_cannot_open_connections_without_limit() {
    let server = TestServer::with_limits(Limits {
        connections_per_ip: Rate {
            burst: 2,
            period_secs: 60,
        },
        ..relaxed_limits()
    })
    .await;
    let _open = (server.connect().await, server.connect().await);
    let url = format!("ws://{}/v1/ws", server.address);
    let result = tokio_tungstenite::connect_async(url).await;
    assert!(
        matches!(result, Err(tokio_tungstenite::tungstenite::Error::Http(response))
            if response.status() == 429)
    );
}

#[tokio::test]
async fn queues_have_a_maximum_size() {
    let server = TestServer::with_limits(Limits {
        pending_per_pair: 3,
        pending_per_recipient: 5,
        persistent_per_pair: 1,
        persistent_per_sender: 2,
        ..relaxed_limits()
    })
    .await;
    let mut ana = Client::new(&server, "ana").await;
    let mut eva = Client::new(&server, "eva").await;
    let beto = Client::new(&server, "beto").await.name;
    let leo = Client::new(&server, "leo").await.name;
    let mia = Client::new(&server, "mia").await.name;

    let accepted = ServerMessage::Accepted;
    let quota = error(ErrorCode::PersistentQuota);
    let full = error(ErrorCode::QueueFull);
    for (to, id, persistent, expected) in [
        (&beto, 1, true, &accepted),
        (&beto, 2, true, &quota),
        (&leo, 3, true, &accepted),
        (&mia, 4, true, &quota),
        (&beto, 5, false, &accepted),
        (&beto, 6, false, &accepted),
        (&beto, 7, false, &full),
    ] {
        let answer = ana.connection.ask(opaque(to, id, persistent)).await;
        assert_eq!(answer, *expected, "message {id}");
    }
    for (id, expected) in [(1, &accepted), (2, &accepted), (3, &full)] {
        let answer = eva.connection.ask(opaque(&beto, id, false)).await;
        assert_eq!(answer, *expected, "message {id}");
    }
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
