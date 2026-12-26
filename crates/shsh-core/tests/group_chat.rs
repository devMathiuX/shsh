//! Several people in a group, with a mailbox that behaves as the one of the server.

mod common;

use std::collections::HashMap;

use common::{NOW, Person};
use shsh_core::{
    contacts::Introduction,
    group_chat::{GroupNews, GroupOutgoing},
    profile::Delivery,
};
use shsh_proto::{
    group::{Action, GroupId, GroupName, Permissions, Role},
    mailbox::Secret,
};
use vodozemac::Ed25519SecretKey;

const HOUR: u64 = 60 * 60 * 1000;

fn name(value: &str) -> GroupName {
    value.to_owned().try_into().unwrap()
}

struct World {
    group: GroupId,
    people: Vec<Person>,
    readers: Vec<Option<[u8; 32]>>,
    /// What the server has for each person, in order.
    queues: HashMap<usize, Vec<GroupOutgoing>>,
    now: u64,
}

fn reader_of(read_key: &Secret) -> [u8; 32] {
    *Ed25519SecretKey::from_slice(&read_key.0)
        .public_key()
        .as_bytes()
}

impl World {
    /// The first one creates the group. She is a contact of the others, who are not
    /// contacts of each other.
    fn new(names: &[&str]) -> Self {
        let mut people: Vec<_> = names.iter().map(|name| Person::new(name)).collect();
        let group = people[0].profile().create_group(name("viaje")).unwrap();
        for index in 1..people.len() {
            let identity = people[index].identity();
            people[0]
                .profile()
                .pin_contact(&identity, Introduction::Accepted)
                .unwrap();
        }
        let readers = vec![None; people.len()];
        Self {
            group,
            people,
            readers,
            queues: HashMap::new(),
            now: NOW,
        }
    }

    /// Everyone is in, and has everything.
    fn full(names: &[&str]) -> Self {
        let mut world = Self::new(names);
        for index in 1..names.len() {
            world.add(index);
        }
        world.settle();
        world
    }

    fn add(&mut self, index: usize) {
        self.add_with_keys(index, 10);
    }

    fn add_with_keys(&mut self, index: usize, keys: usize) {
        let read_key = Secret([index as u8 + 1; 32]);
        let reader = reader_of(&read_key);
        let keys = self.people[index]
            .profile()
            .generate_one_time_keys(keys)
            .unwrap();
        self.collect(0);
        let (group, now, contact) = (self.group, self.now, self.people[index].name.clone());
        let welcome = self.people[0]
            .profile()
            .admit(&group, &contact, reader, keys, now)
            .unwrap();
        self.readers[index] = Some(reader);
        self.people[index]
            .profile()
            .join_group(welcome, read_key, now)
            .unwrap();
    }

    /// Hands everything that someone wrote to the server.
    fn collect(&mut self, from: usize) {
        let group = self.group;
        for letter in self.people[from]
            .profile()
            .pending_for_group(&group)
            .unwrap()
        {
            for (index, reader) in self.readers.iter().enumerate() {
                let is_reader = index == 0 || reader.is_some();
                let is_for = letter.only.is_none() || letter.only == *reader;
                // Ana's reader key is not known here, so she sees what is for nobody else.
                let is_for_ana = index == 0 && !self.readers.contains(&letter.only);
                if is_reader && (is_for || is_for_ana) {
                    self.queues.entry(index).or_default().push(letter.clone());
                }
            }
            self.people[from]
                .profile()
                .mark_group_accepted(&group, &letter.delivery_id, self.now)
                .unwrap();
        }
    }

    /// Someone connects and gets what was waiting.
    fn deliver(&mut self, to: usize) -> Vec<GroupNews> {
        let mut news = Vec::new();
        for letter in self.queues.remove(&to).unwrap_or_default() {
            news.extend(
                self.people[to]
                    .profile()
                    .receive_group(&self.group, letter.delivery_id, &letter.sealed, self.now)
                    .unwrap(),
            );
        }
        news
    }

    /// Everyone connects until nobody has anything else to say.
    fn settle(&mut self) {
        let everyone: Vec<_> = (0..self.people.len()).collect();
        self.settle_only(&everyone);
    }

    fn settle_only(&mut self, connected: &[usize]) {
        for _ in 0..20 {
            for index in connected {
                self.collect(*index);
            }
            if connected
                .iter()
                .all(|index| !self.queues.contains_key(index))
            {
                return;
            }
            for index in connected {
                self.deliver(*index);
            }
        }
        panic!("they never stop writing");
    }

    fn say(&mut self, from: usize, text: &str) {
        let (group, now) = (self.group, self.now);
        self.people[from]
            .profile()
            .send_group_text(&group, text.into(), now)
            .unwrap();
        self.collect(from);
    }

    fn change(&mut self, from: usize, action: Action) {
        let (group, now) = (self.group, self.now);
        self.people[from]
            .profile()
            .change_group(&group, action, now)
            .unwrap();
        self.collect(from);
    }

    fn texts(&mut self, of: usize) -> Vec<String> {
        let group = self.group;
        let messages = self.people[of].profile().group_messages(&group).unwrap();
        messages
            .iter()
            .map(|message| format!("{}: {}", message.author, message.text.as_str()))
            .collect()
    }

    fn waiting(&mut self, of: usize) -> usize {
        self.people[of].profile().groups().unwrap()[0]
            .waiting_for
            .len()
    }

    fn state_hash(&mut self, of: usize) -> [u8; 32] {
        *self.people[of].profile().groups().unwrap()[0].chain.hash()
    }
}

#[test]
fn three_people_talk_although_two_are_not_contacts() {
    let mut world = World::full(&["ana", "beto", "caro"]);
    world.say(0, "hola");
    world.settle();
    world.say(1, "buenas");
    world.settle();
    world.say(2, "llegué");
    world.settle();
    for index in 0..3 {
        assert_eq!(
            world.texts(index),
            ["ana: hola", "beto: buenas", "caro: llegué"],
            "{index}"
        );
        assert_eq!(world.waiting(index), 0);
        assert_eq!(world.state_hash(index), world.state_hash(0));
    }
    let own = world.people[1]
        .profile()
        .group_messages(&world.group)
        .unwrap();
    assert_eq!(own[1].delivery, Some(Delivery::Sent { at_ms: NOW }));
    assert!(world.people[1].profile().contacts().unwrap().is_empty());
}

#[test]
fn someone_who_was_disconnected_gets_everything_later() {
    let mut world = World::full(&["ana", "beto", "caro"]);
    world.say(0, "uno");
    world.change(0, Action::Rename(name("sur")));
    world.say(1, "dos");
    world.settle_only(&[0, 1]);
    assert!(world.texts(2).is_empty());
    world.people[2].reopen();
    world.settle();
    assert_eq!(world.texts(2), ["ana: uno", "beto: dos"]);
    assert_eq!(world.state_hash(2), world.state_hash(0));
}

#[test]
fn whoever_enters_does_not_read_what_came_before() {
    let mut world = World::new(&["ana", "beto", "caro"]);
    world.add(1);
    world.settle_only(&[0, 1]);
    world.say(0, "antes");
    world.say(1, "también antes");
    // Even if the server gives her what was not for her.
    let before: Vec<_> = world.queues.values().flatten().cloned().collect();
    world.settle_only(&[0, 1]);
    world.add(2);
    world.queues.insert(2, before);
    world.settle();
    world.say(1, "después");
    world.settle();
    assert_eq!(world.texts(2), ["beto: después"]);
}

#[test]
fn whoever_is_out_cannot_read_what_comes_next() {
    let mut world = World::full(&["ana", "beto", "caro"]);
    for index in 0..3 {
        world.say(index, "todos");
        world.settle();
    }
    world.change(0, Action::Remove("caro".parse().unwrap()));
    world.settle();
    world.say(0, "sin caro");
    world.say(1, "tampoco");
    // The server still gives it to her here, so only the encryption protects it.
    world.settle();
    assert_eq!(world.texts(0).len(), 5);
    assert_eq!(world.texts(1).len(), 5);
    assert_eq!(world.texts(2).len(), 3);

    let group = world.group;
    let late = world.people[2]
        .profile()
        .send_group_text(&group, "sigo acá".into(), NOW);
    assert!(late.is_err());
}

#[test]
fn a_letter_that_arrives_twice_is_read_once() {
    let mut world = World::full(&["ana", "beto"]);
    world.say(0, "hola");
    let queue = world.queues[&1].clone();
    world.deliver(1);
    world.people[1].reopen();
    world.queues.insert(1, queue);
    assert_eq!(world.deliver(1), []);
    assert_eq!(world.texts(1), ["ana: hola"]);
    assert_eq!(world.waiting(1), 0);
}

#[test]
fn a_missing_key_is_asked_for_and_the_letter_waits() {
    let mut world = World::full(&["ana", "beto"]);
    // The first letter has the new key. Without it, Beto cannot read the second one.
    world.say(0, "hola");
    world.settle();
    for _ in 0..100 {
        world.say(0, "a");
    }
    let queue = world.queues.get_mut(&1).unwrap();
    let position = queue
        .iter()
        .position(|letter| letter.only.is_some())
        .unwrap();
    queue.remove(position);
    world.deliver(1);
    assert!(world.waiting(1) > 0);
    let known = world.texts(1).len();
    world.settle();
    // What was written before the key was given again cannot be read with it.
    world.say(0, "de nuevo");
    world.settle();
    assert_eq!(world.texts(1).len(), known + 1);
    assert_eq!(world.waiting(1), 0);
}

#[test]
fn a_message_waits_for_the_change_that_its_author_knew() {
    let mut world = World::full(&["ana", "beto", "caro"]);
    let permissions = Permissions {
        write: Role::Admin,
        ..Permissions::default()
    };
    world.change(0, Action::SetPermissions(permissions));
    world.queues.remove(&1);
    world.say(0, "solo leen");
    world.deliver(1);
    assert_eq!(world.waiting(1), 1);
    assert!(world.texts(1).is_empty());
    world.settle();
    assert_eq!(world.texts(1), ["ana: solo leen"]);
    assert_eq!(world.state_hash(1), world.state_hash(0));

    // Caro does not know yet, and what she writes does not count.
    world.now += 1;
    let mut late = World::full(&["ana", "beto", "caro"]);
    late.change(0, Action::SetPermissions(permissions));
    late.deliver(1);
    late.say(2, "yo también");
    late.settle();
    assert!(late.texts(0).is_empty() && late.texts(1).is_empty());
}

#[test]
fn a_letter_does_not_wait_forever() {
    let mut world = World::full(&["ana", "beto"]);
    world.change(0, Action::Rename(name("sur")));
    world.queues.remove(&1);
    world.say(0, "hola");
    world.deliver(1);
    let group = world.group;
    // Ana never answers.
    let mut retry = |at| {
        world.people[1].profile().retry_group(&group, at).unwrap();
        world.texts(1).len()
    };
    assert_eq!(retry(NOW + HOUR - 1), 0);
    assert_eq!(retry(NOW + HOUR), 1);
}

#[test]
fn two_changes_at_once_end_the_same_for_everyone() {
    let mut world = World::full(&["ana", "beto", "caro"]);
    world.change(0, Action::SetPermissions(Permissions::OPEN));
    world.settle();
    world.change(1, Action::Rename(name("sur")));
    world.change(2, Action::SetExpiry(Some(3600)));
    world.settle();
    for index in 0..3 {
        let groups = world.people[index].profile().groups().unwrap();
        let state = groups[0].chain.state();
        // The one that lost was proposed again by its author.
        assert_eq!(
            (state.name.as_str(), state.expiry),
            ("sur", Some(3600)),
            "{index}"
        );
        assert_eq!(world.state_hash(index), world.state_hash(0));
    }
    world.say(2, "listo");
    world.settle();
    assert_eq!(world.texts(1), ["caro: listo"]);
}

#[test]
fn keys_change_after_100_messages_without_losing_any() {
    let mut world = World::full(&["ana", "beto"]);
    for number in 0..250 {
        world.say(0, &number.to_string());
        if number % 60 == 0 {
            world.settle();
        }
    }
    world.settle();
    assert_eq!(world.texts(1).len(), 250);
}

#[test]
fn garbage_and_letters_for_another_group_leave_no_trace() {
    let mut world = World::full(&["ana", "beto"]);
    let mut other = World::full(&["ana", "beto"]);
    other.say(0, "de otro grupo");
    let foreign = other.queues.remove(&1).unwrap();
    world.say(0, "a");
    let mut altered = world.queues[&1].clone();
    altered[0].sealed[100] ^= 1;
    let queue = [foreign, altered].concat();
    world.queues.insert(1, queue);
    assert_eq!(world.deliver(1), []);
    assert_eq!((world.texts(1).len(), world.waiting(1)), (0, 0));
}
