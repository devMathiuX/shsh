//! Which connections there are, when they start and what each one is for.

mod common;

use std::collections::HashMap;

use common::{NOW, Person};
use shsh_core::engine::{Action, Engine, LinkId};
use shsh_proto::transport::{ClientFrame, ClientMessage, ServerFrame, ServerMessage};

/// Ana, with the mailboxes of some people that she wrote to.
fn ana_with_mailboxes(count: usize) -> Engine {
    let mut ana = Person::new("ana");
    ana.profile().mark_registered().unwrap();
    for number in 0..count {
        let mut other = Person::new(&format!("persona_{number}"));
        let (identity, key) = (other.identity(), other.one_time_key());
        let profile = ana.profile();
        let request = profile.request_contact(&identity, &key, NOW).unwrap();
        profile.mark_accepted(&request.delivery_id, NOW).unwrap();
    }
    Engine::new(ana.profile.take().unwrap())
}

fn opened(engine: &mut Engine) -> Vec<LinkId> {
    let actions = std::iter::from_fn(|| engine.next_action());
    actions
        .filter_map(|action| match action {
            Action::Open(link) => Some(link),
            _ => None,
        })
        .collect()
}

/// What a connection says it is for.
fn purpose(engine: &mut Engine, link: LinkId, now_ms: u64) -> ClientMessage {
    engine.opened(link, now_ms).unwrap();
    let hello = ServerFrame {
        request_id: Some(1),
        message: ServerMessage::ServerHello {
            version: 2,
            challenge: [7; 32],
        },
    };
    engine
        .receive(link, &hello.encode().unwrap(), now_ms)
        .unwrap();
    let last = std::iter::from_fn(|| engine.next_action()).last();
    let Some(Action::Send(_, frame)) = last else {
        panic!("it said nothing");
    };
    ClientFrame::decode(&frame).unwrap().message
}

/// If they all started together, the server would know that they are from one person.
#[test]
fn the_first_connections_are_spread_and_each_one_is_for_one_thing() {
    const MAILBOXES: usize = 8;
    let mut engine = ana_with_mailboxes(MAILBOXES);
    let mut starts = HashMap::new();
    let mut account = None;
    for ms in (0..=120_000).step_by(100) {
        let now_ms = NOW + ms;
        engine.tick(now_ms).unwrap();
        for link in opened(&mut engine) {
            match purpose(&mut engine, link, now_ms) {
                ClientMessage::CreateMailbox { mailbox, .. } => {
                    assert!(ms <= 30_100, "too late: {ms}");
                    assert!(starts.insert(mailbox, ms).is_none());
                }
                ClientMessage::Login { .. } => assert!(account.replace(ms).is_none()),
                other => panic!("unexpected: {other:?}"),
            }
        }
    }
    // The person does not wait for the first one.
    assert_eq!(starts.values().copied().chain(account).min(), Some(0));
    assert_eq!(starts.len(), MAILBOXES);
    assert!(account.is_some());
    let first = *starts.values().min().unwrap();
    // All of them within three seconds would happen once in millions of times.
    assert!(starts.values().any(|start| start - first > 3000));
}

#[test]
fn someone_without_mailboxes_connects_right_away() {
    let mut engine = ana_with_mailboxes(0);
    engine.tick(NOW).unwrap();
    assert_eq!(opened(&mut engine).len(), 1);
}

#[test]
fn a_connection_that_failed_is_tried_again_and_the_others_go_on() {
    let mut engine = ana_with_mailboxes(1);
    let mut links = Vec::new();
    for ms in (0..=120_000).step_by(1000) {
        engine.tick(NOW + ms).unwrap();
        links.extend(opened(&mut engine));
    }
    assert_eq!(links.len(), 2);
    let now_ms = NOW + 120_000;
    engine.closed(links[0], now_ms).unwrap();
    let wake = engine.wake_at_ms().unwrap();
    assert!((now_ms..=now_ms + 1000).contains(&wake));
    engine.tick(wake).unwrap();
    // It never uses the same name again, so what arrives late cannot be confused.
    let again = opened(&mut engine);
    assert!(again.len() <= 1 && !again.contains(&links[0]));
    engine.closed(links[0], wake).unwrap();
    engine.receive(links[0], &[1, 2, 3], wake).unwrap();
}
