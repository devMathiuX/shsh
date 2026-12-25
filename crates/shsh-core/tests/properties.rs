//! Rules that hold for any order of events, not only for the examples of other tests.

mod common;

use std::collections::BTreeSet;

use common::{NOW, Person, ana_and_beto, deliver, text_of};
use proptest::prelude::*;
use shsh_core::{Error, display::sanitize, profile::Outgoing, receiving::Received};
use shsh_proto::content::MessageId;

#[derive(Clone, Debug)]
enum Step {
    Write,
    /// Delivers one of the messages on their way, not always the oldest.
    Deliver(prop::sample::Index),
    /// Delivers one and leaves it on its way, to be delivered again.
    Repeat(prop::sample::Index),
    Receipts,
    Delete(prop::sample::Index),
    Clear,
    Reopen,
}

fn step() -> impl Strategy<Value = Step> {
    let index = || any::<prop::sample::Index>();
    prop_oneof![
        6 => Just(Step::Write),
        6 => index().prop_map(Step::Deliver),
        2 => index().prop_map(Step::Repeat),
        2 => Just(Step::Receipts),
        3 => index().prop_map(Step::Delete),
        1 => Just(Step::Clear),
        // It derives the key from the password again, which is slow on purpose.
        1 => Just(Step::Reopen),
    ]
}

/// Two people and what the server has for each of them.
struct World {
    people: [Person; 2],
    on_their_way: [Vec<Outgoing>; 2],
    written: u32,
    shown: BTreeSet<String>,
}

impl World {
    fn new() -> Self {
        let (mut ana, mut beto) = ana_and_beto();
        let key = ana.one_time_key();
        beto.profile().start_session(&ana.name, &key).unwrap();
        Self {
            people: [ana, beto],
            on_their_way: [Vec::new(), Vec::new()],
            written: 0,
            shown: BTreeSet::new(),
        }
    }

    fn act(&mut self, who: usize, step: &Step) {
        let other = self.people[1 - who].name.clone();
        let person = self.people[who].profile();
        match step {
            Step::Write => {
                self.written += 1;
                let text = self.written.to_string();
                person.send_text(&other, text.as_str().into(), NOW).unwrap();
            }
            Step::Deliver(index) => self.deliver(who, *index, true),
            Step::Repeat(index) => self.deliver(who, *index, false),
            Step::Receipts => person.write_receipts(NOW).unwrap(),
            Step::Delete(index) => {
                let messages = person.messages(&other).unwrap();
                if !messages.is_empty() {
                    let id = messages[index.index(messages.len())].id;
                    match person.delete_message(&other, &id, NOW) {
                        Ok(_) | Err(Error::TooManyDeletions) => {}
                        Err(error) => panic!("{error:?}"),
                    }
                }
            }
            Step::Clear => {
                person.clear_chat(&other, NOW).unwrap();
            }
            Step::Reopen => self.people[who].reopen(),
        }
        self.collect(who);
    }

    /// The server takes what `who` wrote.
    fn collect(&mut self, who: usize) {
        let person = self.people[who].profile();
        for message in person.pending().unwrap() {
            person.mark_accepted(&message.delivery_id, NOW).unwrap();
            self.on_their_way[1 - who].push(message);
        }
    }

    fn deliver(&mut self, to: usize, index: prop::sample::Index, acknowledged: bool) {
        let waiting = &mut self.on_their_way[to];
        if waiting.is_empty() {
            return;
        }
        let position = index.index(waiting.len());
        let message = if acknowledged {
            waiting.remove(position)
        } else {
            waiting[position].clone()
        };
        self.receive(to, &message);
    }

    fn receive(&mut self, to: usize, message: &Outgoing) {
        let incoming = deliver(&self.people[1 - to], message);
        let received = self.people[to].profile().receive(&incoming, NOW).unwrap();
        assert!(!matches!(
            received,
            Received::Unreadable | Received::Unsupported
        ));
        if let Received::New(envelope) = &received
            && matches!(envelope.body, shsh_proto::content::Body::Text { .. })
        {
            // No text is ever shown twice.
            assert!(self.shown.insert(text_of(&received).to_owned()));
        }
    }

    /// Delivers everything, with the receipts and confirmations, until nothing is left.
    fn settle(&mut self) {
        loop {
            for who in 0..2 {
                self.people[who].profile().write_receipts(NOW).unwrap();
                self.collect(who);
            }
            if self.on_their_way.iter().all(Vec::is_empty) {
                return;
            }
            for to in 0..2 {
                for message in std::mem::take(&mut self.on_their_way[to]) {
                    self.receive(to, &message);
                }
            }
        }
    }

    fn chat(&mut self, who: usize) -> BTreeSet<MessageId> {
        let other = self.people[1 - who].name.clone();
        let messages = self.people[who].profile().messages(&other).unwrap();
        messages.iter().map(|message| message.id).collect()
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 10, failure_persistence: None, ..ProptestConfig::default() })]

    /// Whatever is written, deleted, repeated or delivered late, once everything arrives
    /// both people have the same messages and no deletion is left without an answer.
    #[test]
    fn both_chats_end_with_the_same_messages(
        steps in prop::collection::vec((0..2_usize, step()), 0..50)
    ) {
        let mut world = World::new();
        for (who, step) in &steps {
            world.act(*who, step);
        }
        world.settle();
        prop_assert_eq!(world.chat(0), world.chat(1));
        for who in 0..2 {
            let other = world.people[1 - who].name.clone();
            let contact = world.people[who].profile().contact(&other).unwrap();
            prop_assert_eq!(contact.unconfirmed_deletions, 0);
        }
    }

    /// Changing any part of a message makes it unreadable and does not harm the session.
    #[test]
    fn an_altered_message_is_never_accepted(
        position in any::<prop::sample::Index>(),
        change in 1..=u8::MAX,
        cut in any::<bool>(),
    ) {
        let (mut ana, mut beto) = ana_and_beto();
        let original = ana.send(&beto, "hola");
        let mut altered = original.clone();
        let position = position.index(altered.ciphertext.len());
        if cut {
            altered.ciphertext.truncate(position);
        } else {
            altered.ciphertext[position] ^= change;
        }
        let received = beto.receive(&ana, &altered);
        prop_assert!(!matches!(received, Received::New(_)), "{:?}", received);
        let received = beto.receive(&ana, &original);
        prop_assert_eq!(text_of(&received), "hola");
    }
}

proptest! {
    #[test]
    fn clean_text_cannot_control_the_terminal(
        text in "([\\x00-\\x7f]|[\\x1b\\x9b\\x9d\\u{90}\\u{9c}\\[\\]0-9;mHJ]|\\PC|[\\u{200b}-\\u{206f}]){0,60}"
    ) {
        let clean = sanitize(&text);
        prop_assert!(clean.chars().all(|c| c == '\n' || !c.is_control()));
        let is_hidden = clean.contains(['\u{202e}', '\u{2066}', '\u{200b}']);
        prop_assert!(!is_hidden);
        prop_assert_eq!(sanitize(&clean), clean);
    }

    /// Text without anything dangerous stays as it was written.
    #[test]
    fn ordinary_text_does_not_change(text in "[a-zA-Z0-9áéíóúñü¿?¡!.,:;()日本語 \n]{0,80}") {
        prop_assert_eq!(sanitize(&text), text);
    }
}
