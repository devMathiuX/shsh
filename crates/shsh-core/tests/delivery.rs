//! Receipts, the states of a message and recovering from unreadable ones.

mod common;

use common::{NOW, Person, ana_and_beto, text_of};
use shsh_core::{
    Error,
    profile::{Delivery, Outgoing},
    receiving::Received,
};
use shsh_proto::content::Body;

const HOUR: u64 = 60 * 60 * 1000;
const WEEK: u64 = 7 * 24 * HOUR;

fn deliveries(person: &mut Person, contact: &Person) -> Vec<Option<Delivery>> {
    let messages = person.profile().messages(&contact.name).unwrap();
    messages.iter().map(|message| message.delivery).collect()
}

/// Writes the receipts that are due and returns what the server would get.
fn receipts(person: &mut Person) -> Vec<Outgoing> {
    person.profile().write_receipts(NOW).unwrap();
    let pending = person.profile().pending().unwrap();
    for message in &pending {
        person
            .profile()
            .mark_accepted(&message.delivery_id, NOW)
            .unwrap();
    }
    pending
}

#[test]
fn a_message_goes_from_pending_to_sent_to_delivered() {
    let (mut ana, mut beto) = ana_and_beto();
    let message = ana.send(&beto, "hola");
    assert_eq!(deliveries(&mut ana, &beto), [Some(Delivery::Pending)]);
    ana.profile()
        .mark_accepted(&message.delivery_id, NOW)
        .unwrap();
    let sent = Delivery::Sent { at_ms: NOW };
    assert_eq!(deliveries(&mut ana, &beto), [Some(sent)]);
    assert!(!sent.is_overdue(NOW + WEEK - 1));
    assert!(sent.is_overdue(NOW + WEEK));

    beto.receive(&ana, &message);
    assert_eq!(deliveries(&mut beto, &ana), [None]);
    // Closing before the receipt was written does not lose it.
    beto.reopen();
    let receipts = receipts(&mut beto);
    assert_eq!(receipts.len(), 1);
    ana.receive(&beto, &receipts[0]);
    assert_eq!(deliveries(&mut ana, &beto), [Some(Delivery::Delivered)]);
    // A receipt has no receipt of its own, and is not a message to read.
    ana.profile().write_receipts(NOW).unwrap();
    assert!(ana.profile().pending().unwrap().is_empty());
    assert_eq!(ana.profile().contact(&beto.name).unwrap().unread, 0);
}

#[test]
fn a_late_answer_of_the_server_does_not_undo_the_receipt() {
    let (mut ana, mut beto) = ana_and_beto();
    let message = ana.send(&beto, "hola");
    beto.receive(&ana, &message);
    let receipt = receipts(&mut beto).remove(0);
    ana.receive(&beto, &receipt);
    ana.profile()
        .mark_accepted(&message.delivery_id, NOW)
        .unwrap();
    assert_eq!(deliveries(&mut ana, &beto), [Some(Delivery::Delivered)]);
}

#[test]
fn one_receipt_covers_up_to_32_messages() {
    let (mut ana, mut beto) = ana_and_beto();
    for number in 0..40 {
        let message = ana.send(&beto, &number.to_string());
        beto.receive(&ana, &message);
        // A repeated delivery does not add another receipt.
        beto.receive(&ana, &message);
    }
    for (covered, expected) in [(32, 1), (40, 1), (40, 0)] {
        let receipts = receipts(&mut beto);
        assert_eq!(receipts.len(), expected);
        for receipt in &receipts {
            ana.receive(&beto, receipt);
        }
        let states = deliveries(&mut ana, &beto);
        let delivered = states
            .iter()
            .filter(|state| **state == Some(Delivery::Delivered));
        assert_eq!(delivered.count(), covered);
    }
}

#[test]
fn a_blocked_contact_gets_no_receipts() {
    let (mut ana, mut beto) = ana_and_beto();
    beto.profile().set_blocked(&ana.name, true).unwrap();
    let message = ana.send(&beto, "hola");
    assert_eq!(beto.receive(&ana, &message), Received::Discarded);
    assert!(receipts(&mut beto).is_empty());
    beto.profile().set_blocked(&ana.name, false).unwrap();
    assert!(receipts(&mut beto).is_empty());
}

#[test]
fn a_receipt_cannot_change_what_the_contact_wrote() {
    let (mut ana, mut beto) = ana_and_beto();
    let mut eva = Person::new("eva");
    let from_ana = ana.send(&beto, "hola");
    beto.receive(&ana, &from_ana);
    // Eva answers for a message that was never hers.
    let introduction = shsh_core::contacts::Introduction::Accepted;
    let identity = eva.identity();
    ana.profile().pin_contact(&identity, introduction).unwrap();
    let identity = ana.identity();
    eva.profile().pin_contact(&identity, introduction).unwrap();
    let key = eva.one_time_key();
    ana.profile().start_session(&eva.name, &key).unwrap();
    let to_eva = ana.send(&eva, "hola");
    eva.receive(&ana, &to_eva);
    let receipt = receipts(&mut eva).remove(0);
    ana.receive(&eva, &receipt);
    assert_eq!(deliveries(&mut ana, &eva), [Some(Delivery::Delivered)]);
    assert_eq!(deliveries(&mut ana, &beto), [Some(Delivery::Pending)]);
    assert_eq!(deliveries(&mut beto, &ana), [None]);
}

#[test]
fn a_message_to_an_account_that_is_gone_failed() {
    let (mut ana, beto) = ana_and_beto();
    let message = ana.send(&beto, "hola");
    ana.profile().mark_failed(&message.delivery_id).unwrap();
    assert_eq!(deliveries(&mut ana, &beto), [Some(Delivery::Failed)]);
    assert!(ana.profile().pending().unwrap().is_empty());
}

#[test]
fn an_unreadable_message_leads_to_a_new_session_at_most_once_an_hour() {
    let (mut ana, mut beto) = ana_and_beto();
    let hello = ana.send(&beto, "a1");
    beto.receive(&ana, &hello);
    let answer = beto.send(&ana, "b1");
    ana.receive(&beto, &answer);
    assert!(!beto.profile().should_reset_session(&ana.name, NOW).unwrap());

    let mut broken = ana.send(&beto, "a2");
    broken.ciphertext[40] ^= 1;
    assert_eq!(beto.receive(&ana, &broken), Received::Unreadable);
    beto.profile()
        .note_unreadable(&common::deliver(&ana, &broken))
        .unwrap();
    // It was noted, so it is not reported twice.
    assert_eq!(beto.receive(&ana, &broken), Received::Duplicate);
    beto.reopen();
    assert!(beto.profile().should_reset_session(&ana.name, NOW).unwrap());

    let late = ana.send(&beto, "a3");
    let key = ana.one_time_key();
    let reset = beto.profile().reset_session(&ana.name, &key, NOW).unwrap();
    let received = ana.receive(&beto, &reset);
    assert!(matches!(received, Received::New(e) if e.body == Body::SessionReset));

    // Both use the new session, and what was on its way can still be read.
    assert_eq!(text_of(&beto.receive(&ana, &late)), "a3");
    for round in 0..3 {
        let from_ana = ana.send(&beto, &format!("a{round}"));
        assert_eq!(text_of(&beto.receive(&ana, &from_ana)), format!("a{round}"));
        let from_beto = beto.send(&ana, &format!("b{round}"));
        assert_eq!(
            text_of(&ana.receive(&beto, &from_beto)),
            format!("b{round}")
        );
    }

    let mut broken = ana.send(&beto, "a4");
    broken.ciphertext[40] ^= 1;
    beto.receive(&ana, &broken);
    beto.profile()
        .note_unreadable(&common::deliver(&ana, &broken))
        .unwrap();
    let mut should = |now| beto.profile().should_reset_session(&ana.name, now).unwrap();
    assert!(!should(NOW + HOUR - 1));
    assert!(should(NOW + HOUR));
}

#[test]
fn receipts_still_fit_when_no_more_texts_do() {
    let (mut ana, mut beto) = ana_and_beto();
    let hello = ana.send(&beto, "a");
    beto.receive(&ana, &hello);
    // Ana never answers, so Beto cannot write any more.
    for _ in 0..1000 {
        let sent = beto.send(&ana, "b");
        beto.profile()
            .mark_accepted(&sent.delivery_id, NOW)
            .unwrap();
    }
    let result = beto.profile().send_text(&ana.name, "b".into(), NOW);
    assert!(matches!(result, Err(Error::SendWindowFull)));
    beto.profile().write_receipts(NOW).unwrap();
    let last = beto.profile().pending().unwrap().pop().unwrap();
    ana.receive(&beto, &last);
    assert_eq!(deliveries(&mut ana, &beto)[0], Some(Delivery::Delivered));
}

#[test]
fn the_fallback_key_is_old_after_a_week() {
    let mut ana = Person::new("ana");
    assert!(ana.profile().needs_fallback_key().unwrap());
    assert!(!ana.profile().is_fallback_key_old(NOW).unwrap());
    let first = ana.profile().rotate_fallback_key().unwrap();
    ana.profile().confirm_fallback_key(NOW).unwrap();
    assert!(!ana.profile().needs_fallback_key().unwrap());
    assert!(!ana.profile().is_fallback_key_old(NOW + WEEK - 1).unwrap());
    assert!(ana.profile().is_fallback_key_old(NOW + WEEK).unwrap());

    // An attempt without an answer is repeated with the same key.
    let second = ana.profile().rotate_fallback_key().unwrap();
    assert_ne!(first, second);
    assert!(ana.profile().needs_fallback_key().unwrap());
    assert_eq!(ana.profile().rotate_fallback_key().unwrap(), second);
}
