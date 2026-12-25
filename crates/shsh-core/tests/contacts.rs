//! Requests, blocks and changed identities.

mod common;

use common::{NOW, Person, ana_and_beto, deliver, text_of};
use shsh_core::{
    Error,
    contacts::{Introduction, Status},
    profile::Delivery,
    profile::Outgoing,
    receiving::Received,
};
use shsh_proto::content::Body;

fn request(from: &mut Person, to: &mut Person) -> Outgoing {
    let (identity, key) = (to.identity(), to.one_time_key());
    from.profile()
        .request_contact(&identity, &key, NOW)
        .unwrap()
}

fn receive_from_stranger(to: &mut Person, from: &mut Person, message: &Outgoing) -> Received {
    let incoming = deliver(from, message);
    let result = to.profile().receive(&incoming, NOW).unwrap();
    assert_eq!(result, Received::Stranger);
    let identity = from.identity();
    to.profile()
        .receive_from_stranger(&identity, &incoming, NOW)
        .unwrap()
}

fn status(of: &mut Person, contact: &Person) -> Status {
    of.profile().contact(&contact.name).unwrap().status
}

#[test]
fn two_people_talk_only_after_a_request_is_accepted() {
    let (mut ana, mut beto) = (Person::new("ana"), Person::new("beto"));
    let hello = request(&mut ana, &mut beto);
    assert_eq!(status(&mut ana, &beto), Status::RequestSent);
    let early = ana.profile().send_text(&beto.name, "hola".into(), NOW);
    assert!(matches!(early, Err(Error::NotAllowed)));

    receive_from_stranger(&mut beto, &mut ana, &hello);
    assert_eq!(status(&mut beto, &ana), Status::RequestReceived);
    let early = beto.profile().send_text(&ana.name, "hola".into(), NOW);
    assert!(matches!(early, Err(Error::NotAllowed)));

    let accept = beto.profile().accept_contact(&ana.name, NOW).unwrap();
    ana.receive(&beto, &accept);
    assert_eq!(status(&mut ana, &beto), Status::Accepted);
    let message = ana.send(&beto, "hola");
    assert_eq!(text_of(&beto.receive(&ana, &message)), "hola");
    assert_eq!(beto.profile().contact(&ana.name).unwrap().unread, 1);
    beto.profile().mark_read(&ana.name).unwrap();
    assert_eq!(beto.profile().contact(&ana.name).unwrap().unread, 0);
}

#[test]
fn a_stranger_can_only_send_a_request() {
    let (mut eva, mut beto) = (Person::new("eva"), Person::new("beto"));
    let (identity, key) = (beto.identity(), beto.one_time_key());
    // A modified client that skips the request.
    eva.profile()
        .pin_contact(&identity, Introduction::Accepted)
        .unwrap();
    eva.profile().start_session(&beto.name, &key).unwrap();
    let text = eva.send(&beto, "hola");

    let result = receive_from_stranger(&mut beto, &mut eva, &text);
    assert_eq!(result, Received::Discarded);
    assert!(beto.profile().contacts().unwrap().is_empty());
}

#[test]
fn texts_are_discarded_while_a_request_waits_for_an_answer() {
    let (mut eva, mut beto) = (Person::new("eva"), Person::new("beto"));
    let (identity, key) = (beto.identity(), beto.one_time_key());
    beto.profile()
        .pin_contact(&eva.identity(), Introduction::RequestReceived)
        .unwrap();
    eva.profile()
        .pin_contact(&identity, Introduction::Accepted)
        .unwrap();
    eva.profile().start_session(&beto.name, &key).unwrap();

    let text = eva.send(&beto, "hola");
    assert_eq!(beto.receive(&eva, &text), Received::Discarded);
    assert!(beto.texts(&eva).is_empty());
    assert_eq!(status(&mut beto, &eva), Status::RequestReceived);
}

#[test]
fn both_can_ask_at_the_same_time() {
    let (mut ana, mut beto) = (Person::new("ana"), Person::new("beto"));
    let from_ana = request(&mut ana, &mut beto);
    let from_beto = request(&mut beto, &mut ana);
    beto.receive(&ana, &from_ana);
    ana.receive(&beto, &from_beto);
    assert_eq!(status(&mut ana, &beto), Status::Accepted);
    assert_eq!(status(&mut beto, &ana), Status::Accepted);
    let message = ana.send(&beto, "hola");
    assert_eq!(text_of(&beto.receive(&ana, &message)), "hola");
}

#[test]
fn repeating_an_accepted_request_gets_the_answer_again() {
    let (mut ana, mut beto) = (Person::new("ana"), Person::new("beto"));
    let hello = request(&mut ana, &mut beto);
    receive_from_stranger(&mut beto, &mut ana, &hello);
    // This answer expires in the queue.
    let lost = beto.profile().accept_contact(&ana.name, NOW).unwrap();
    beto.profile()
        .mark_accepted(&lost.delivery_id, NOW)
        .unwrap();

    let again = ana.profile().repeat_request(&beto.name, NOW).unwrap();
    beto.receive(&ana, &again);
    let answer = beto.profile().pending().unwrap().remove(0);
    let received = ana.receive(&beto, &answer);
    assert!(matches!(received, Received::New(e) if matches!(e.body, Body::ContactAccept { .. })));
    assert_eq!(status(&mut ana, &beto), Status::Accepted);
}

#[test]
fn a_rejected_request_can_be_accepted_later() {
    let (mut ana, mut beto) = (Person::new("ana"), Person::new("beto"));
    let hello = request(&mut ana, &mut beto);
    receive_from_stranger(&mut beto, &mut ana, &hello);
    beto.profile().reject_contact(&ana.name).unwrap();
    assert!(beto.profile().pending().unwrap().is_empty());

    let again = ana.profile().repeat_request(&beto.name, NOW).unwrap();
    assert_eq!(beto.receive(&ana, &again), Received::Discarded);
    assert_eq!(status(&mut beto, &ana), Status::Rejected);
    beto.profile().accept_contact(&ana.name, NOW).unwrap();
    assert_eq!(status(&mut beto, &ana), Status::Accepted);
}

#[test]
fn messages_from_a_blocked_contact_are_discarded_without_breaking_the_session() {
    let (mut ana, mut beto) = ana_and_beto();
    let first = ana.send(&beto, "a1");
    beto.receive(&ana, &first);
    beto.profile().set_blocked(&ana.name, true).unwrap();
    let blocked = ana.send(&beto, "a2");
    assert_eq!(beto.receive(&ana, &blocked), Received::Discarded);
    let result = beto.profile().send_text(&ana.name, "b1".into(), NOW);
    assert!(matches!(result, Err(Error::NotAllowed)));

    beto.profile().set_blocked(&ana.name, false).unwrap();
    let last = ana.send(&beto, "a3");
    beto.receive(&ana, &last);
    assert_eq!(beto.texts(&ana), ["a1", "a3"]);
}

#[test]
fn a_changed_identity_blocks_sending_until_the_new_code_is_compared() {
    let (mut ana, mut beto) = ana_and_beto();
    let old_code = ana.profile().verification_code(&beto.name).unwrap();
    ana.profile().confirm_code(&beto.name, &old_code).unwrap();
    assert!(ana.profile().contact(&beto.name).unwrap().verified);

    // The server starts to give another identity with the same name.
    let mut other = Person::new("beto");
    assert!(ana.profile().observe_identity(&other.identity()).unwrap());
    let contact = ana.profile().contact(&beto.name).unwrap();
    assert_eq!(contact.status, Status::KeyChanged);
    assert!(!contact.verified);
    let result = ana.profile().send_text(&beto.name, "hola".into(), NOW);
    assert!(matches!(result, Err(Error::IdentityChanged)));

    // Blocking and unblocking is not a way around it.
    ana.profile().set_blocked(&beto.name, true).unwrap();
    ana.profile().set_blocked(&beto.name, false).unwrap();
    assert_eq!(status(&mut ana, &beto), Status::KeyChanged);

    // Neither is the old code, nor the messages of either identity.
    let result = ana.profile().confirm_code(&beto.name, &old_code);
    assert!(matches!(result, Err(Error::IdentityChanged)));
    let (identity, key) = (ana.identity(), ana.one_time_key());
    other
        .profile()
        .pin_contact(&identity, Introduction::Accepted)
        .unwrap();
    other.profile().start_session(&ana.name, &key).unwrap();
    let message = other.send(&ana, "soy beto");
    assert_eq!(ana.receive(&other, &message), Received::Discarded);
    assert_eq!(ana.profile().contact(&beto.name).unwrap().discarded, 1);

    let new_code = ana.profile().verification_code(&beto.name).unwrap();
    assert_ne!(new_code, old_code);
    ana.profile().confirm_code(&beto.name, &new_code).unwrap();
    // Nobody knows yet where to write to the new identity, so it has to answer first.
    assert_eq!(status(&mut ana, &beto), Status::RequestSent);
    assert!(ana.profile().needs_request(&beto.name).unwrap());
    let message = other.send(&ana, "hola");
    assert_eq!(text_of(&ana.receive(&other, &message)), "hola");
    let key = ana.one_time_key();
    beto.profile().start_session(&ana.name, &key).unwrap();
    let from_old = beto.send(&ana, "vieja");
    assert_eq!(ana.receive(&beto, &from_old), Received::OtherIdentity);
}

#[test]
fn a_change_that_is_undone_still_needs_the_code() {
    let (mut ana, mut beto) = ana_and_beto();
    let mut other = Person::new("beto");
    ana.profile().observe_identity(&other.identity()).unwrap();
    assert!(!ana.profile().observe_identity(&beto.identity()).unwrap());
    assert_eq!(status(&mut ana, &beto), Status::KeyChanged);

    let code = ana.profile().verification_code(&beto.name).unwrap();
    assert_eq!(beto.profile().verification_code(&ana.name).unwrap(), code);
    ana.profile().confirm_code(&beto.name, &code).unwrap();
    let message = ana.send(&beto, "hola");
    assert_eq!(text_of(&beto.receive(&ana, &message)), "hola");
}

#[test]
fn a_new_identity_does_not_get_what_was_for_the_old_one() {
    let (mut ana, mut beto) = (Person::new("ana"), Person::new("beto"));
    let hello = request(&mut ana, &mut beto);
    receive_from_stranger(&mut beto, &mut ana, &hello);
    let accept = beto.profile().accept_contact(&ana.name, NOW).unwrap();
    ana.receive(&beto, &accept);
    let route = ana.profile().route(&beto.name).unwrap();
    assert!(route.address.is_some());
    ana.send(&beto, "para el anterior");

    let mut other = Person::new("beto");
    ana.profile().observe_identity(&other.identity()).unwrap();
    let code = ana.profile().verification_code(&beto.name).unwrap();
    ana.profile().confirm_code(&beto.name, &code).unwrap();
    assert!(ana.profile().route(&beto.name).unwrap().address.is_none());
    assert!(ana.profile().pending().unwrap().is_empty());
    let messages = ana.profile().messages(&beto.name).unwrap();
    assert_eq!(messages[0].delivery, Some(Delivery::Failed));

    // The next request says another mailbox, because the old identity knows the first.
    let (identity, key) = (other.identity(), other.one_time_key());
    ana.profile().request_contact(&identity, &key, NOW).unwrap();
    assert_eq!(ana.profile().mailboxes().unwrap().len(), 2);
}
