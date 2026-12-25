//! One test for each acceptance criterion of phase 1.

mod common;

use std::fs;

use common::{Person, ana_and_beto, password, text_of};
use shsh_core::{
    Error,
    profile::{Profile, Received},
};

#[test]
fn two_accounts_exchange_messages_both_ways_and_out_of_order() {
    let (mut ana, mut beto) = ana_and_beto();

    let first = ana.send(&beto, "a1");
    assert_eq!(text_of(&beto.receive(&ana, &first)), "a1");
    let answer = beto.send(&ana, "b1");
    assert_eq!(text_of(&ana.receive(&beto, &answer)), "b1");

    let [a2, a3, a4] = ["a2", "a3", "a4"].map(|text| ana.send(&beto, text));
    let [b2, b3] = ["b2", "b3"].map(|text| beto.send(&ana, text));
    for (message, text) in [(&a4, "a4"), (&a2, "a2"), (&a3, "a3")] {
        assert_eq!(text_of(&beto.receive(&ana, message)), text);
    }
    for (message, text) in [(&b3, "b3"), (&b2, "b2")] {
        assert_eq!(text_of(&ana.receive(&beto, message)), text);
    }

    // The next messages use new ratchet keys on both sides.
    let a5 = ana.send(&beto, "a5");
    assert_eq!(text_of(&beto.receive(&ana, &a5)), "a5");
    let b4 = beto.send(&ana, "b4");
    assert_eq!(text_of(&ana.receive(&beto, &b4)), "b4");
}

#[test]
fn an_altered_message_is_rejected_without_damaging_the_session() {
    let (mut ana, mut beto) = ana_and_beto();
    let first = ana.send(&beto, "a1");
    beto.receive(&ana, &first);
    let answer = beto.send(&ana, "b1");
    ana.receive(&beto, &answer);

    let original = ana.send(&beto, "a2");
    for position in 0..original.ciphertext.len() {
        let mut altered = original.clone();
        altered.ciphertext[position] ^= 1;
        assert_eq!(beto.receive(&ana, &altered), Received::Unreadable);
    }

    assert_eq!(text_of(&beto.receive(&ana, &original)), "a2");
    let next = ana.send(&beto, "a3");
    assert_eq!(text_of(&beto.receive(&ana, &next)), "a3");
    assert_eq!(beto.texts(&ana), ["a1", "b1", "a2", "a3"]);
}

#[test]
fn a_wrong_password_does_not_open_the_database() {
    let mut ana = Person::new("ana");
    ana.close();

    let result = Profile::open(&ana.path(), &"otra clave de prueba".into());
    assert!(matches!(result, Err(Error::WrongPassword)));
    assert!(Profile::open(&ana.path(), &password()).is_ok());
}

#[test]
fn known_texts_do_not_appear_in_the_data_files() {
    let (mut ana, mut beto) = ana_and_beto();
    let message = ana.send(&beto, "texto muy reconocible");
    beto.receive(&ana, &message);
    let answer = beto.send(&ana, "respuesta reconocible");
    ana.receive(&beto, &answer);

    let needles = [
        "texto muy reconocible",
        "respuesta reconocible",
        "beto",
        "chat.example.org",
        common::PASSWORD,
    ];
    let search = |person: &Person| {
        let mut bytes = 0;
        for entry in fs::read_dir(person.folder.path()).unwrap() {
            let content = fs::read(entry.unwrap().path()).unwrap();
            bytes += content.len();
            for needle in needles {
                let found = content
                    .windows(needle.len())
                    .any(|window| window == needle.as_bytes());
                assert!(!found, "a known text is readable in a data file");
            }
        }
        assert!(bytes > 0);
    };

    search(&ana);
    ana.close();
    search(&ana);
}

#[test]
fn sessions_survive_closing_and_reopening() {
    let (mut ana, mut beto) = ana_and_beto();
    let first = ana.send(&beto, "a1");
    beto.receive(&ana, &first);
    let skipped = ana.send(&beto, "a2");
    let third = ana.send(&beto, "a3");
    beto.receive(&ana, &third);

    ana.reopen();
    beto.reopen();

    // The key of the skipped message was stored too.
    assert_eq!(text_of(&beto.receive(&ana, &skipped)), "a2");
    let answer = beto.send(&ana, "b1");
    assert_eq!(text_of(&ana.receive(&beto, &answer)), "b1");
    assert_eq!(beto.texts(&ana), ["a1", "a3", "a2", "b1"]);
}
