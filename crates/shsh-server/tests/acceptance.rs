//! One test for each acceptance criterion of phase 2.

mod common;

use std::collections::HashSet;

use common::{Client, TestServer, error, login_message, name, new_profile, opaque, server_name};
use shsh_core::identity::Purpose;
use shsh_proto::transport::{ClientMessage, ErrorCode, ServerMessage};

#[tokio::test]
async fn a_challenge_that_was_used_or_signed_by_another_key_is_rejected() {
    let server = TestServer::start().await;
    let mut ana = Client::new(&server, "ana").await;

    // The same signature, on the same connection and on a new one.
    let (mut first, challenge) = server.greet().await;
    let login = login_message(&mut ana.profile, &challenge);
    let answer = first.ask(login.clone()).await;
    assert!(matches!(answer, ServerMessage::Authenticated { .. }));
    assert_eq!(
        first.ask(login.clone()).await,
        error(ErrorCode::Malformed),
        "a session cannot log in again"
    );
    let (mut second, _) = server.greet().await;
    assert_eq!(second.ask(login).await, error(ErrorCode::AuthFailed));
    assert!(second.next().await.is_none(), "the connection must end");

    // A challenge is used up even by a registration that fails for another reason.
    let (mut third, challenge) = server.greet().await;
    let (mut impostor, _folder) = new_profile("ana", server_name());
    let register = common::register_message(&mut impostor, &challenge);
    assert_eq!(
        third.ask(register.clone()).await,
        error(ErrorCode::UsernameUnavailable)
    );
    assert_eq!(
        third.ask(register).await,
        error(ErrorCode::ChallengeExpired)
    );

    // Another key signs a fresh challenge for Ana's account.
    let (mut fourth, challenge) = server.greet().await;
    let login = login_message(&mut impostor, &challenge);
    assert_eq!(fourth.ask(login).await, error(ErrorCode::AuthFailed));

    // Ana's own key, but the signature was made for something else.
    let (mut fifth, challenge) = server.greet().await;
    let login = ClientMessage::Login {
        username: name("ana"),
        challenge_signature: ana
            .profile
            .sign_challenge(Purpose::DeleteAccount, &challenge)
            .unwrap(),
    };
    assert_eq!(fifth.ask(login).await, error(ErrorCode::AuthFailed));
}

#[tokio::test]
async fn nobody_can_read_or_acknowledge_the_queue_of_another_user() {
    let server = TestServer::start().await;
    let mut ana = Client::new(&server, "ana").await;
    let mut beto = Client::new(&server, "beto").await;
    let mut eva = Client::new(&server, "eva").await;

    let sent = ana.connection.ask(opaque(&beto.name, 1, false)).await;
    assert_eq!(sent, ServerMessage::Accepted);
    let delivery = beto.connection.next_delivery().await;
    assert!(eva.connection.is_quiet().await, "Eva must not receive it");

    // Eva even knows the right identifier.
    eva.connection.ack(delivery.queue_id).await;
    assert_eq!(server.count("SELECT count(*) FROM queue"), 1);
    beto.log_in(&server).await;
    let again = beto.connection.next_delivery().await;
    assert_eq!(again.queue_id, delivery.queue_id);

    beto.connection.ack(delivery.queue_id).await;
    assert_eq!(server.count("SELECT count(*) FROM queue"), 0);
}

#[tokio::test]
async fn two_clients_never_receive_the_same_one_time_key() {
    let server = TestServer::start().await;
    let beto = Client::new(&server, "beto").await;

    let mut tasks = Vec::new();
    for client in ["ana", "eva", "leo"] {
        let mut client = Client::new(&server, client).await;
        let beto = beto.name.clone();
        tasks.push(tokio::spawn(async move {
            let mut keys = Vec::new();
            for _ in 0..12 {
                keys.push(client.claim(&beto).await.1);
            }
            keys
        }));
    }
    let mut claimed = Vec::new();
    for task in tasks {
        claimed.extend(task.await.unwrap());
    }

    let (fallback, one_time): (Vec<_>, Vec<_>) = claimed.into_iter().partition(common::is_fallback);
    let different: HashSet<_> = one_time.iter().map(|key| key.key).collect();
    assert_eq!((one_time.len(), different.len()), (30, 30));
    assert_eq!(fallback.len(), 6);
    assert!(fallback.iter().all(|key| *key == fallback[0]));
}

#[tokio::test]
async fn an_acknowledged_message_disappears_from_the_database() {
    let server = TestServer::start().await;
    let mut ana = Client::new(&server, "ana").await;
    let mut beto = Client::new(&server, "beto").await;
    ana.connection.ask(opaque(&beto.name, 0xA7, false)).await;
    assert!(server.stores(&[0xA7; 100]));

    let delivery = beto.connection.next_delivery().await;
    beto.connection.ack(delivery.queue_id).await;
    assert_eq!(server.count("SELECT count(*) FROM queue"), 0);

    // The server does this by itself every minute.
    server.server.clean().await.unwrap();
    assert!(!server.stores(&[0xA7; 100]));
}
