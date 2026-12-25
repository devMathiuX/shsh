//! Deleting for both, messages that expire and chats that are not saved.

mod common;

use common::{NOW, Person, ana_and_beto, password, text_of};
use shsh_core::{
    Error,
    contacts::Status,
    privacy::Deleted,
    profile::{Delivery, Outgoing},
    receiving::Received,
};

const MINUTE: u64 = 60 * 1000;

/// Everything that one person has ready for the server.
fn collect(person: &mut Person) -> Vec<Outgoing> {
    person.profile().write_receipts(NOW).unwrap();
    let pending = person.profile().pending().unwrap();
    for message in &pending {
        let id = &message.delivery_id;
        person.profile().mark_accepted(id, NOW).unwrap();
    }
    pending
}

/// Delivers everything between two people until nobody has anything else to say.
fn deliver_all(ana: &mut Person, beto: &mut Person) {
    loop {
        let (from_ana, from_beto) = (collect(ana), collect(beto));
        if from_ana.is_empty() && from_beto.is_empty() {
            return;
        }
        for message in &from_ana {
            beto.receive(ana, message);
        }
        for message in &from_beto {
            ana.receive(beto, message);
        }
    }
}

/// Two people who already wrote to each other.
fn chat() -> (Person, Person) {
    let (mut ana, mut beto) = ana_and_beto();
    for (from_ana, text) in [(true, "a1"), (false, "b1"), (true, "a2"), (false, "b2")] {
        if from_ana {
            ana.send(&beto, text);
        } else {
            beto.send(&ana, text);
        }
        deliver_all(&mut ana, &mut beto);
    }
    (ana, beto)
}

fn id_of(person: &mut Person, contact: &Person, text: &str) -> [u8; 16] {
    let messages = person.profile().messages(&contact.name).unwrap();
    messages
        .iter()
        .find(|m| m.text.as_str() == text)
        .unwrap()
        .id
}

fn delete(person: &mut Person, contact: &Person, text: &str) -> Deleted {
    let id = id_of(person, contact, text);
    let profile = person.profile();
    profile.delete_message(&contact.name, &id, NOW).unwrap()
}

fn unconfirmed(person: &mut Person, contact: &Person) -> usize {
    let contact = person.profile().contact(&contact.name).unwrap();
    contact.unconfirmed_deletions
}

#[test]
fn a_message_of_either_person_is_deleted_for_both() {
    let (mut ana, mut beto) = chat();
    assert_eq!(delete(&mut ana, &beto, "a1"), Deleted::Requested);
    assert_eq!(delete(&mut ana, &beto, "b2"), Deleted::Requested);
    assert_eq!(ana.texts(&beto), ["b1", "a2"]);
    assert_eq!(unconfirmed(&mut ana, &beto), 2);
    assert!(
        ana.profile()
            .pending()
            .unwrap()
            .iter()
            .all(|m| m.persistent)
    );

    deliver_all(&mut ana, &mut beto);
    assert_eq!(beto.texts(&ana), ["b1", "a2"]);
    assert_eq!(unconfirmed(&mut ana, &beto), 0);

    // The numbers of the others do not move.
    let messages = ana.profile().messages(&beto.name).unwrap();
    let numbers: Vec<_> = messages.iter().map(|m| m.number).collect();
    assert_eq!(numbers, [2, 3]);
}

#[test]
fn an_order_that_arrives_before_its_message_also_works() {
    let (mut ana, mut beto) = chat();
    let message = ana.send(&beto, "secreto");
    ana.profile()
        .mark_accepted(&message.delivery_id, NOW)
        .unwrap();
    delete(&mut ana, &beto, "secreto");
    let order = collect(&mut ana).remove(0);
    assert!(matches!(beto.receive(&ana, &order), Received::New(_)));
    assert_eq!(beto.receive(&ana, &message), Received::Duplicate);
    assert_eq!(beto.texts(&ana), ["a1", "b1", "a2", "b2"]);

    // The same with a whole chat.
    let message = ana.send(&beto, "otro secreto");
    ana.profile()
        .mark_accepted(&message.delivery_id, NOW)
        .unwrap();
    ana.profile().clear_chat(&beto.name, NOW).unwrap();
    let order = collect(&mut ana).remove(0);
    beto.receive(&ana, &order);
    assert_eq!(beto.receive(&ana, &message), Received::Discarded);
    assert!(beto.texts(&ana).is_empty());
}

#[test]
fn a_message_that_was_not_sent_yet_never_leaves() {
    let (mut ana, mut beto) = chat();
    ana.send(&beto, "me arrepentí");
    delete(&mut ana, &beto, "me arrepentí");
    let pending = ana.profile().pending().unwrap();
    assert_eq!(pending.len(), 1);
    assert!(pending[0].persistent);
    deliver_all(&mut ana, &mut beto);
    assert_eq!(beto.texts(&ana), ["a1", "b1", "a2", "b2"]);
}

#[test]
fn repeating_an_order_changes_nothing_and_is_confirmed_again() {
    let (mut ana, mut beto) = chat();
    let id = id_of(&mut ana, &beto, "a1");
    for _ in 0..2 {
        ana.profile().delete_message(&beto.name, &id, NOW).unwrap();
        deliver_all(&mut ana, &mut beto);
        assert_eq!(unconfirmed(&mut ana, &beto), 0);
    }
    assert_eq!(beto.texts(&ana), ["b1", "a2", "b2"]);
}

#[test]
fn clearing_deletes_what_both_had_and_keeps_what_comes_after() {
    let (mut ana, mut beto) = chat();
    // Beto writes this one before he knows that Ana cleared the chat.
    beto.send(&ana, "b3");
    let cleared = ana.profile().clear_chat(&beto.name, NOW).unwrap();
    assert_eq!(cleared, Deleted::Requested);
    assert!(ana.texts(&beto).is_empty());
    ana.send(&beto, "a3");
    deliver_all(&mut ana, &mut beto);
    assert_eq!(unconfirmed(&mut ana, &beto), 0);
    for person_texts in [ana.texts(&beto), beto.texts(&ana)] {
        assert_eq!(person_texts.len(), 2);
        assert!(
            ["a3", "b3"]
                .iter()
                .all(|t| person_texts.iter().any(|p| p == t))
        );
    }

    // The new key of the chat works after opening it again.
    ana.reopen();
    beto.reopen();
    assert_eq!(ana.texts(&beto).len(), 2);
    assert_eq!(beto.texts(&ana).len(), 2);
    ana.send(&beto, "a4");
    deliver_all(&mut ana, &mut beto);
    assert_eq!(beto.texts(&ana).len(), 3);
}

#[test]
fn confirming_a_clear_covers_the_orders_before_it() {
    let (mut ana, mut beto) = chat();
    delete(&mut ana, &beto, "a1");
    // The confirmation of this one gets lost.
    for order in collect(&mut ana) {
        beto.receive(&ana, &order);
    }
    collect(&mut beto);
    ana.profile().clear_chat(&beto.name, NOW).unwrap();
    assert_eq!(unconfirmed(&mut ana, &beto), 2);
    deliver_all(&mut ana, &mut beto);
    assert_eq!(unconfirmed(&mut ana, &beto), 0);
}

#[test]
fn the_unread_count_follows_the_deletions() {
    let (mut ana, mut beto) = ana_and_beto();
    for text in ["a1", "a2", "a3"] {
        ana.send(&beto, text);
    }
    deliver_all(&mut ana, &mut beto);
    let unread =
        |beto: &mut Person, ana: &Person| beto.profile().contact(&ana.name).unwrap().unread;
    assert_eq!(unread(&mut beto, &ana), 3);
    delete(&mut ana, &beto, "a2");
    deliver_all(&mut ana, &mut beto);
    assert_eq!(unread(&mut beto, &ana), 2);
    beto.profile().mark_read(&ana.name).unwrap();
    delete(&mut ana, &beto, "a1");
    deliver_all(&mut ana, &mut beto);
    assert_eq!(unread(&mut beto, &ana), 0);
}

#[test]
fn orders_reach_a_blocked_contact_and_come_from_one() {
    let (mut ana, mut beto) = chat();
    beto.profile().set_blocked(&ana.name, true).unwrap();
    delete(&mut ana, &beto, "a1");
    assert_eq!(delete(&mut beto, &ana, "b1"), Deleted::Requested);
    deliver_all(&mut ana, &mut beto);
    assert_eq!(ana.texts(&beto), ["a2", "b2"]);
    assert_eq!(beto.texts(&ana), ["a2", "b2"]);
    // Being blocked is not revealed, and neither is that it was carried out.
    assert_eq!(unconfirmed(&mut ana, &beto), 1);
    beto.profile().set_blocked(&ana.name, false).unwrap();
    deliver_all(&mut ana, &mut beto);
    assert_eq!(unconfirmed(&mut ana, &beto), 0);
}

#[test]
fn someone_who_cannot_be_asked_only_loses_the_local_copy() {
    let (mut ana, beto) = chat();
    let mut other = Person::new("beto");
    ana.profile().observe_identity(&other.identity()).unwrap();
    assert_eq!(delete(&mut ana, &beto, "a1"), Deleted::OnlyHere);
    let cleared = ana.profile().clear_chat(&beto.name, NOW).unwrap();
    assert_eq!(cleared, Deleted::OnlyHere);
    assert!(ana.texts(&beto).is_empty());
    assert!(ana.profile().pending().unwrap().is_empty());
}

#[test]
fn deletions_leave_room_for_clearing() {
    let (mut ana, beto) = ana_and_beto();
    for _ in 0..98 {
        ana.profile()
            .delete_message(&beto.name, &[1; 16], NOW)
            .unwrap();
    }
    let result = ana.profile().delete_message(&beto.name, &[1; 16], NOW);
    assert!(matches!(result, Err(Error::TooManyDeletions)));
    let mut clear = || ana.profile().clear_chat(&beto.name, NOW).unwrap();
    assert_eq!(clear(), Deleted::Requested);
    assert_eq!(clear(), Deleted::OnlyHere);
    ana.profile().start_leaving(NOW).unwrap();
    assert_eq!(ana.profile().pending().unwrap().len(), 100);
}

#[test]
fn messages_expire_for_both_counting_from_when_they_were_sent() {
    let (mut ana, mut beto) = chat();
    ana.profile().set_expiry(&beto.name, Some(60), NOW).unwrap();
    deliver_all(&mut ana, &mut beto);
    let secs = beto
        .profile()
        .contact(&ana.name)
        .unwrap()
        .expires_after_secs;
    assert_eq!(secs, Some(60));
    ana.send(&beto, "a3");
    beto.send(&ana, "b3");
    deliver_all(&mut ana, &mut beto);

    let names = [beto.name.clone(), ana.name.clone()];
    for (person, contact) in [&mut ana, &mut beto].into_iter().zip(&names) {
        let profile = person.profile();
        profile.delete_expired(NOW).unwrap();
        assert!(profile.delete_expired(NOW + MINUTE - 1).unwrap().is_empty());
        assert_eq!(profile.messages(contact).unwrap().len(), 6);
        // Also if the application was closed when it happened.
        person.reopen();
        let profile = person.profile();
        assert_eq!(
            profile.delete_expired(NOW + MINUTE).unwrap(),
            std::slice::from_ref(contact)
        );
        // The ones from before the change stay.
        assert_eq!(profile.messages(contact).unwrap().len(), 4);
    }

    ana.profile().set_expiry(&beto.name, None, NOW).unwrap();
    ana.send(&beto, "a4");
    deliver_all(&mut ana, &mut beto);
    beto.profile().delete_expired(u64::MAX).unwrap();
    assert!(beto.texts(&ana).contains(&"a4".to_owned()));
}

#[test]
fn an_expired_message_is_neither_shown_nor_sent() {
    let (mut ana, mut beto) = chat();
    ana.profile().set_expiry(&beto.name, Some(60), NOW).unwrap();
    deliver_all(&mut ana, &mut beto);
    let late = ana.send(&beto, "a3");
    let incoming = common::deliver(&ana, &late);
    let received = beto.profile().receive(&incoming, NOW + MINUTE).unwrap();
    assert_eq!(received, Received::Expired);
    assert_eq!(
        beto.profile().receive(&incoming, NOW).unwrap(),
        Received::Duplicate
    );
    assert_eq!(beto.texts(&ana).len(), 4);

    // Ana was offline all that time.
    ana.profile().delete_expired(NOW + MINUTE).unwrap();
    assert!(ana.profile().pending().unwrap().is_empty());
}

#[test]
fn a_clock_that_is_ahead_does_not_make_a_message_last_longer() {
    let (mut ana, mut beto) = ana_and_beto();
    ana.profile().set_expiry(&beto.name, Some(60), NOW).unwrap();
    let text = "del futuro".into();
    let ahead = NOW + 1000 * MINUTE;
    ana.profile().send_text(&beto.name, text, ahead).unwrap();
    deliver_all(&mut ana, &mut beto);
    beto.profile().delete_expired(NOW).unwrap();
    assert_eq!(beto.texts(&ana), ["del futuro"]);
    beto.profile().delete_expired(NOW + MINUTE).unwrap();
    assert!(beto.texts(&ana).is_empty());
}

#[test]
fn temporary_messages_are_never_saved_and_go_away_when_closing() {
    let (mut ana, mut beto) = chat();
    ana.profile().set_temporary(&beto.name, true, NOW).unwrap();
    deliver_all(&mut ana, &mut beto);
    ana.send(&beto, "temporal_a");
    beto.send(&ana, "temporal_b");
    deliver_all(&mut ana, &mut beto);
    ana.profile().set_temporary(&beto.name, false, NOW).unwrap();
    ana.send(&beto, "a3");
    deliver_all(&mut ana, &mut beto);

    // They are shown in their place, with how far they went.
    assert_eq!(beto.texts(&ana).len(), 7);
    assert_eq!(beto.texts(&ana).last().unwrap(), "a3");
    assert_eq!(beto.profile().contact(&ana.name).unwrap().unread, 4);
    let messages = ana.profile().messages(&beto.name).unwrap();
    let mine = messages.iter().find(|m| m.text.as_str() == "temporal_a");
    assert_eq!(mine.unwrap().delivery, Some(Delivery::Delivered));
    assert!(mine.unwrap().temporary);

    ana.reopen();
    beto.reopen();
    assert_eq!(ana.texts(&beto), ["a1", "b1", "a2", "b2", "a3"]);
    assert_eq!(beto.texts(&ana), ["a1", "b1", "a2", "b2", "a3"]);
    // Nothing that is gone counts as unread, and the sessions go on.
    assert_eq!(beto.profile().contact(&ana.name).unwrap().unread, 3);
    let message = beto.send(&ana, "b3");
    assert_eq!(text_of(&ana.receive(&beto, &message)), "b3");
}

#[test]
fn temporary_messages_can_be_deleted_and_expire() {
    let (mut ana, mut beto) = ana_and_beto();
    ana.profile().set_temporary(&beto.name, true, NOW).unwrap();
    ana.profile().set_expiry(&beto.name, Some(60), NOW).unwrap();
    for text in ["a1", "a2", "a3"] {
        ana.send(&beto, text);
    }
    deliver_all(&mut ana, &mut beto);
    delete(&mut ana, &beto, "a2");
    deliver_all(&mut ana, &mut beto);
    assert_eq!(beto.texts(&ana), ["a1", "a3"]);
    assert_eq!(beto.profile().contact(&ana.name).unwrap().unread, 2);
    let changed = beto.profile().delete_expired(NOW + MINUTE).unwrap();
    assert_eq!(changed, [ana.name.clone()]);
    assert!(beto.texts(&ana).is_empty());
    assert_eq!(beto.profile().contact(&ana.name).unwrap().unread, 0);

    ana.profile().clear_chat(&beto.name, NOW).unwrap();
    assert!(ana.texts(&beto).is_empty());
}

#[test]
fn leaving_clears_the_chat_of_the_contact_and_marks_the_account() {
    let (mut ana, mut beto) = chat();
    ana.send(&beto, "nunca salió");
    ana.profile().start_leaving(NOW).unwrap();
    assert!(ana.texts(&beto).is_empty());
    ana.reopen();
    assert!(ana.profile().is_leaving().unwrap());
    for order in collect(&mut ana) {
        beto.receive(&ana, &order);
    }
    assert!(beto.texts(&ana).is_empty());
    let contact = beto.profile().contact(&ana.name).unwrap();
    assert_eq!(contact.status, Status::Gone);
    let result = beto.profile().send_text(&ana.name, "¿estás?".into(), NOW);
    assert!(matches!(result, Err(Error::NotAllowed)));
    // There is nobody to answer to.
    assert!(collect(&mut beto).is_empty());
}

#[test]
fn a_destroyed_profile_cannot_be_opened() {
    let (mut ana, _beto) = chat();
    assert!(matches!(
        ana.profile().check_password(&"una clave equivocada".into()),
        Err(Error::WrongPassword)
    ));
    ana.profile().check_password(&password()).unwrap();
    ana.profile.take().unwrap().destroy().unwrap();
    assert!(shsh_core::profile::Profile::open(&ana.path(), &password()).is_err());
}
