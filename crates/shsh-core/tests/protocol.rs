//! Rules from `docs/PROTOCOL.md` that go beyond the acceptance criteria.

mod common;

use common::{NOW, Person, ana_and_beto, deliver, password, server, text_of};
use shsh_core::{Error, contacts::Introduction, profile::Profile, receiving::Received};

#[test]
fn a_repeated_delivery_is_shown_once() {
    let (mut ana, mut beto) = ana_and_beto();
    let message = ana.send(&beto, "hola");
    beto.receive(&ana, &message);
    assert_eq!(beto.receive(&ana, &message), Received::Duplicate);

    beto.reopen();
    assert_eq!(beto.receive(&ana, &message), Received::Duplicate);
    assert_eq!(beto.texts(&ana), ["hola"]);
}

#[test]
fn a_replay_with_another_delivery_id_is_not_shown() {
    let (mut ana, mut beto) = ana_and_beto();
    let mut message = ana.send(&beto, "hola");
    beto.receive(&ana, &message);

    message.delivery_id = [7; 16];
    assert_eq!(beto.receive(&ana, &message), Received::Unreadable);
    assert_eq!(beto.texts(&ana), ["hola"]);
}

#[test]
fn a_replayed_first_message_does_not_bring_back_a_dropped_session() {
    let (mut ana, mut beto) = (Person::new("ana"), Person::new("beto"));
    ana.profile()
        .pin_contact(&beto.identity(), Introduction::Accepted)
        .unwrap();
    beto.profile()
        .pin_contact(&ana.identity(), Introduction::Accepted)
        .unwrap();
    // The fallback key can be used many times, so the replay reaches the content.
    let fallback = beto.profile().rotate_fallback_key().unwrap();
    let fallback = beto.verify(&fallback);

    let mut first = None;
    for round in 0..5 {
        ana.profile().start_session(&beto.name, &fallback).unwrap();
        let message = ana.send(&beto, &format!("a{round}"));
        assert_eq!(text_of(&beto.receive(&ana, &message)), format!("a{round}"));
        first.get_or_insert(message);
    }

    let mut replay = first.unwrap();
    replay.delivery_id = [7; 16];
    assert_eq!(beto.receive(&ana, &replay), Received::Duplicate);

    let answer = beto.send(&ana, "b1");
    assert_eq!(text_of(&ana.receive(&beto, &answer)), "b1");
}

#[test]
fn pending_messages_keep_their_exact_bytes_after_a_restart() {
    let (mut ana, mut beto) = ana_and_beto();
    let sent = [ana.send(&beto, "a1"), ana.send(&beto, "a2")];
    ana.reopen();
    assert_eq!(ana.profile().pending().unwrap(), sent);

    ana.profile()
        .mark_accepted(&sent[0].delivery_id, NOW)
        .unwrap();
    assert_eq!(ana.profile().pending().unwrap(), sent[1..]);

    for (message, text) in sent.iter().zip(["a1", "a2"]) {
        assert_eq!(text_of(&beto.receive(&ana, message)), text);
    }
}

#[test]
fn both_can_start_a_session_at_the_same_time() {
    let (mut ana, mut beto) = ana_and_beto();
    let key = ana.one_time_key();
    beto.profile().start_session(&ana.name, &key).unwrap();

    let from_ana = ana.send(&beto, "a1");
    let from_beto = beto.send(&ana, "b1");
    assert_eq!(text_of(&beto.receive(&ana, &from_ana)), "a1");
    assert_eq!(text_of(&ana.receive(&beto, &from_beto)), "b1");

    for round in 0..3 {
        let from_ana = ana.send(&beto, &format!("a{round}"));
        beto.receive(&ana, &from_ana);
        let from_beto = beto.send(&ana, &format!("b{round}"));
        assert_eq!(
            text_of(&ana.receive(&beto, &from_beto)),
            format!("b{round}")
        );
    }
}

#[test]
fn a_different_identity_never_replaces_the_pinned_one() {
    let (mut ana, mut beto) = ana_and_beto();
    let mut impostor = Person::new("beto");

    let result = ana
        .profile()
        .pin_contact(&impostor.identity(), Introduction::Accepted);
    assert!(matches!(result, Err(Error::IdentityChanged)));
    let key = impostor.one_time_key();
    let result = ana.profile().start_session(&beto.name, &key);
    assert!(matches!(result, Err(Error::IdentityChanged)));

    impostor
        .profile()
        .pin_contact(&ana.identity(), Introduction::Accepted)
        .unwrap();
    let key = ana.one_time_key();
    impostor.profile().start_session(&ana.name, &key).unwrap();
    let forged = impostor.send(&ana, "soy beto");
    assert_eq!(ana.receive(&impostor, &forged), Received::OtherIdentity);

    let message = ana.send(&beto, "hola");
    assert_eq!(text_of(&beto.receive(&ana, &message)), "hola");
}

#[test]
fn a_message_is_tied_to_its_sender() {
    let (mut ana, mut beto) = ana_and_beto();
    let mut eva = Person::new("eva");
    beto.profile()
        .pin_contact(&eva.identity(), Introduction::Accepted)
        .unwrap();

    // The server claims that a message from Ana comes from Eva.
    let message = ana.send(&beto, "hola");
    assert_eq!(beto.receive(&eva, &message), Received::OtherIdentity);
    assert_eq!(text_of(&beto.receive(&ana, &message)), "hola");
}

#[test]
fn published_keys_are_never_reused_or_lost() {
    let mut ana = Person::new("ana");
    let first = ana.profile().generate_one_time_keys(3).unwrap();
    let second = ana.profile().generate_one_time_keys(3).unwrap();
    assert_eq!((first.len(), second.len()), (3, 3));
    assert!(first.iter().all(|key| !second.contains(key)));

    let fallback = ana.profile().rotate_fallback_key().unwrap();
    ana.reopen();
    assert_eq!(ana.profile().rotate_fallback_key().unwrap(), fallback);
    ana.profile().confirm_fallback_key(0).unwrap();
    assert_ne!(ana.profile().rotate_fallback_key().unwrap(), fallback);
}

#[test]
fn both_people_see_the_same_verification_code() {
    let (mut ana, mut beto) = ana_and_beto();
    let seen_by_ana = ana.profile().verification_code(&beto.name).unwrap();
    let seen_by_beto = beto.profile().verification_code(&ana.name).unwrap();
    assert_eq!(seen_by_ana, seen_by_beto);
}

#[test]
fn malformed_input_is_unreadable_and_not_a_failure() {
    let (mut ana, mut beto) = ana_and_beto();
    let message = ana.send(&beto, "hola");
    for (olm_type, ciphertext) in [
        (0, vec![]),
        (1, vec![]),
        (9, message.ciphertext.clone()),
        (1, message.ciphertext.clone()),
        (0, vec![0xff; 9000]),
        (0, message.ciphertext[..40].to_vec()),
    ] {
        let mut incoming = deliver(&ana, &message);
        incoming.olm_type = olm_type;
        incoming.ciphertext = ciphertext;
        assert_eq!(
            beto.profile().receive(&incoming, NOW).unwrap(),
            Received::Unreadable
        );
    }
    assert_eq!(text_of(&beto.receive(&ana, &message)), "hola");
}

#[test]
fn sending_stops_before_the_contact_would_be_unable_to_catch_up() {
    let (mut ana, mut beto) = ana_and_beto();
    let mut last = None;
    for _ in 0..1000 {
        last = Some(ana.send(&beto, "a"));
    }
    let result = ana.profile().send_text(&beto.name, "a".into(), 0);
    assert!(matches!(result, Err(Error::SendWindowFull)));
    assert_eq!(ana.texts(&beto).len(), 1000);

    // Even if every other message expired, the last one can be read and answered.
    assert_eq!(text_of(&beto.receive(&ana, &last.unwrap())), "a");
    let answer = beto.send(&ana, "b");
    ana.receive(&beto, &answer);
    ana.send(&beto, "a");
}

#[test]
fn a_database_is_never_overwritten_or_opened_twice() {
    let mut ana = Person::new("ana");
    let result = Profile::open(&ana.path(), &password());
    assert!(matches!(result, Err(Error::DatabaseInUse)));

    ana.close();
    let result = Profile::create(&ana.path(), &password(), server(), ana.name.clone());
    assert!(matches!(result, Err(Error::Io(_))));
    assert!(Profile::open(&ana.path(), &password()).is_ok());
}

#[cfg(unix)]
#[test]
fn only_the_owner_can_read_the_data_files() {
    use std::{fs, os::unix::fs::PermissionsExt};

    let (mut ana, beto) = ana_and_beto();
    ana.send(&beto, "hola");
    for entry in fs::read_dir(ana.folder.path()).unwrap() {
        let mode = entry.unwrap().metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
