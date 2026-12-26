//! Several people in a group, with a mailbox that behaves as the one of the server.

mod common;

use common::{NOW, Person, deliver};
use shsh_core::{
    Error,
    contacts::Introduction,
    group_access::{GroupAccess, GroupWrite, MailboxState},
    group_chat::GroupNews,
    group_invites::InvitationState,
    group_mailbox::{GroupPurpose, check_group_challenge},
    identity::VerifiedIdentity,
    mailbox::hash_permit,
    profile::Delivery,
};
use shsh_proto::{
    group::{Action, GroupId, GroupName, Permissions, Role},
    names::Username,
    transport::ClientMessage,
};

const HOUR: u64 = 60 * 60 * 1000;
const CHALLENGE: [u8; 32] = [7; 32];

fn name(value: &str) -> GroupName {
    value.to_owned().try_into().unwrap()
}

fn user(value: &str) -> Username {
    value.parse().unwrap()
}

#[derive(Clone)]
struct Letter {
    id: [u8; 16],
    only: Option<[u8; 32]>,
    sealed: Vec<u8>,
}

/// The mailbox of the group, with the rules of the server.
#[derive(Default)]
struct Mailbox {
    manage_key: [u8; 32],
    permit_hash: [u8; 32],
    /// With what waits for each one, in order.
    readers: Vec<([u8; 32], Vec<Letter>)>,
}

struct World {
    group: GroupId,
    people: Vec<Person>,
    mailbox: Mailbox,
    now: u64,
    /// How many things the server or a contact got.
    moves: usize,
}

impl World {
    /// The first one creates the group. She is a contact of the others, who are not
    /// contacts of each other.
    fn new(names: &[&str]) -> Self {
        let mut people: Vec<_> = names.iter().map(|name| Person::new(name)).collect();
        let group = people[0].profile().create_group(name("viaje")).unwrap();
        let (ana, others) = people.split_first_mut().unwrap();
        for other in others {
            ana.profile()
                .pin_contact(&other.identity(), Introduction::Accepted)
                .unwrap();
            other
                .profile()
                .pin_contact(&ana.identity(), Introduction::Accepted)
                .unwrap();
            let key = other.one_time_key();
            ana.profile().start_session(&other.name, &key).unwrap();
        }
        Self {
            group,
            people,
            mailbox: Mailbox::default(),
            now: NOW,
            moves: 0,
        }
    }

    /// Everyone is in, and has everything.
    fn full(names: &[&str]) -> Self {
        let mut world = Self::new(names);
        for index in 1..names.len() {
            world.enter(index);
        }
        world
    }

    fn enter(&mut self, index: usize) {
        let (group, now) = (self.group, self.now);
        let (ana, name) = (self.people[0].name.clone(), self.people[index].name.clone());
        self.people[0]
            .profile()
            .invite_to_group(&group, &name, now)
            .unwrap();
        self.settle();
        self.people[index]
            .profile()
            .accept_invitation(&group, &ana, now)
            .unwrap();
        self.settle();
    }

    fn is_in(&mut self, index: usize) -> bool {
        !self.people[index].profile().groups().unwrap().is_empty()
    }

    /// Someone connects and hands over what they have for the others and for the server.
    fn collect(&mut self, from: usize) {
        self.collect_contacts(from);
        let now = self.now;
        for needs in self.people[from].profile().group_needs(now).unwrap() {
            if needs.state == MailboxState::New {
                self.ask(from, GroupAccess::Create);
            }
            self.write(from);
            let now_needs = self.people[from].profile().group_needs(now).unwrap();
            if now_needs[0].update {
                self.ask(from, GroupAccess::Update);
                self.write(from);
            }
            let needs = &self.people[from].profile().group_needs(now).unwrap()[0];
            if needs.leave {
                self.ask(from, GroupAccess::Leave);
            }
        }
        self.collect_contacts(from);
    }

    fn collect_contacts(&mut self, from: usize) {
        for message in self.people[from].profile().pending().unwrap() {
            self.moves += 1;
            let incoming = deliver(&self.people[from], &message);
            let to = self.people.iter_mut().find(|p| p.name == message.recipient);
            to.unwrap().profile().receive(&incoming, self.now).unwrap();
            self.people[from]
                .profile()
                .mark_accepted(&message.delivery_id, self.now)
                .unwrap();
        }
    }

    fn write(&mut self, from: usize) {
        let (group, now) = (self.group, self.now);
        while let Some(write) = self.people[from]
            .profile()
            .next_group_write(&group)
            .unwrap()
        {
            self.moves += 1;
            let mailbox = &mut self.mailbox;
            match write {
                GroupWrite::AddReader { permit, reader, .. } => {
                    if hash_permit(&permit) != mailbox.permit_hash {
                        self.moves -= 1;
                        return;
                    }
                    mailbox.readers.push((reader, Vec::new()));
                    self.people[from]
                        .profile()
                        .reader_added(&group, &reader, now)
                        .unwrap();
                }
                GroupWrite::Letter(letter) => {
                    if hash_permit(&letter.permit) != mailbox.permit_hash {
                        self.moves -= 1;
                        return;
                    }
                    for (reader, queue) in &mut mailbox.readers {
                        if letter.only.is_none_or(|only| only == *reader) {
                            queue.push(Letter {
                                id: letter.delivery_id,
                                only: letter.only,
                                sealed: letter.sealed.clone(),
                            });
                        }
                    }
                    self.people[from]
                        .profile()
                        .mark_group_accepted(&group, &letter.delivery_id, now)
                        .unwrap();
                }
            }
        }
    }

    /// Does what the server would, and returns whether it accepted it.
    fn ask(&mut self, from: usize, access: GroupAccess) -> bool {
        let (group, now) = (self.group, self.now);
        self.moves += 1;
        let is_valid = self.ask_without_answer(from, access);
        let profile = self.people[from].profile();
        match access {
            GroupAccess::Create => profile.mark_group_created(&group).unwrap(),
            GroupAccess::Update if is_valid => profile.mark_group_updated(&group, now).unwrap(),
            GroupAccess::Update => profile.note_update_refused(&group).unwrap(),
            GroupAccess::Leave => {
                profile.mark_group_closed(&group).unwrap();
            }
            GroupAccess::Open => {}
        }
        is_valid
    }

    fn ask_without_answer(&mut self, from: usize, access: GroupAccess) -> bool {
        let group = self.group;
        let message = self.people[from]
            .profile()
            .group_access(&group, access, &CHALLENGE)
            .unwrap();
        let mailbox = &mut self.mailbox;
        match message {
            ClientMessage::CreateGroup {
                manage_key,
                reader,
                permit_hash,
                ..
            } => {
                mailbox.manage_key = manage_key;
                mailbox.permit_hash = permit_hash;
                mailbox.readers = vec![(reader, Vec::new())];
                true
            }
            ClientMessage::UpdateGroup {
                group,
                readers,
                permit_hash,
                manage_key,
                challenge_signature,
            } => {
                let purpose = GroupPurpose::Update {
                    readers: &readers,
                    permit_hash: &permit_hash,
                    manage_key: &manage_key,
                };
                let is_valid = check_group_challenge(
                    &common::server(),
                    &group,
                    &mailbox.manage_key,
                    purpose,
                    &CHALLENGE,
                    &challenge_signature,
                )
                .is_ok();
                if is_valid {
                    mailbox.manage_key = manage_key;
                    mailbox.permit_hash = permit_hash;
                    mailbox.readers.retain(|(key, _)| readers.contains(key));
                }
                is_valid
            }
            ClientMessage::LeaveGroup { reader, .. } => {
                mailbox.readers.retain(|(key, _)| *key != reader);
                true
            }
            other => panic!("not expected here: {other:?}"),
        }
    }

    fn reader(&mut self, of: usize) -> [u8; 32] {
        let group = self.group;
        let access = GroupAccess::Open;
        let profile = self.people[of].profile();
        match profile.group_access(&group, access, &CHALLENGE).unwrap() {
            ClientMessage::OpenGroup { reader, .. } => reader,
            other => panic!("not expected here: {other:?}"),
        }
    }

    fn queue(&mut self, of: usize) -> &mut Vec<Letter> {
        let reader = self.reader(of);
        let readers = &mut self.mailbox.readers;
        &mut readers
            .iter_mut()
            .find(|(key, _)| *key == reader)
            .unwrap()
            .1
    }

    fn is_reader(&mut self, index: usize) -> bool {
        let reader = self.reader(index);
        self.mailbox.readers.iter().any(|(key, _)| *key == reader)
    }

    /// Someone connects and gets what was waiting.
    fn deliver(&mut self, to: usize) -> Vec<GroupNews> {
        if !self.is_in(to) || !self.is_reader(to) {
            return Vec::new();
        }
        let letters = std::mem::take(self.queue(to));
        self.read(to, &letters)
    }

    fn read(&mut self, to: usize, letters: &[Letter]) -> Vec<GroupNews> {
        let mut news = Vec::new();
        for letter in letters {
            let result = self.people[to].profile().receive_group(
                &self.group,
                letter.id,
                &letter.sealed,
                self.now,
            );
            news.extend(result.unwrap());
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
            let before = self.moves;
            for index in connected {
                self.collect(*index);
            }
            let mut is_quiet = self.moves == before;
            for index in connected {
                // The server says so when they try to read.
                if self.is_in(*index)
                    && self.state(*index) == MailboxState::Open
                    && !self.is_reader(*index)
                {
                    let group = self.group;
                    self.people[*index]
                        .profile()
                        .mark_group_closed(&group)
                        .unwrap();
                }
                if self.is_in(*index) && self.is_reader(*index) && !self.queue(*index).is_empty() {
                    is_quiet = false;
                    self.deliver(*index);
                }
            }
            if is_quiet {
                return;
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

    fn state(&mut self, of: usize) -> MailboxState {
        self.people[of].profile().group_needs(self.now).unwrap()[0].state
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
    let contacts = world.people[1].profile().contacts().unwrap();
    assert_eq!(contacts.len(), 1);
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
    world.enter(1);
    world.say(0, "antes");
    world.say(1, "también antes");
    let before = [world.queue(0).clone(), world.queue(1).clone()].concat();
    world.settle();
    world.enter(2);
    // Even if the server gives her what was not for her.
    world.read(2, &before);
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
    world.change(0, Action::Remove(user("caro")));
    assert!(!world.is_reader(2));
    world.settle_only(&[0, 1]);
    world.say(0, "sin caro");
    world.say(1, "tampoco");
    // Even if the server gives it to her, and she never found out.
    let after = [world.queue(0).clone(), world.queue(1).clone()].concat();
    world.settle_only(&[0, 1]);
    world.read(2, &after);
    assert_eq!(world.texts(0).len(), 5);
    assert_eq!(world.texts(1).len(), 5);
    assert_eq!(world.texts(2).len(), 3);
    // What she writes does not get in, because the permit is another.
    let (group, now) = (world.group, world.now);
    let profile = world.people[2].profile();
    profile
        .send_group_text(&group, "sigo acá".into(), now)
        .unwrap();
    world.collect(2);
    assert!(world.queue(0).is_empty() && world.queue(1).is_empty());
}

#[test]
fn someone_who_was_removed_finds_out_and_can_come_back() {
    let mut world = World::full(&["ana", "beto", "caro"]);
    world.say(2, "hola");
    world.settle();
    let (group, now) = (world.group, world.now);
    world.people[0]
        .profile()
        .change_group(&group, Action::Remove(user("caro")), now)
        .unwrap();
    // She is connected, so she reads the change before losing the access.
    world.write(0);
    assert!(world.deliver(2).contains(&GroupNews::Removed));
    assert_eq!(world.state(2), MailboxState::Closed);
    let late = world.people[2]
        .profile()
        .send_group_text(&group, "hola?".into(), now);
    assert!(matches!(late, Err(Error::NotAllowedInGroup)));
    world.settle();

    world.say(1, "sin caro");
    world.settle();
    world.enter(2);
    world.say(1, "volvió");
    world.settle();
    world.say(2, "sí");
    world.settle();
    assert_eq!(world.texts(2), ["caro: hola", "beto: volvió", "caro: sí"]);
    assert_eq!(world.texts(1).len(), 4);
}

#[test]
fn leaving_changes_what_the_others_use() {
    let mut world = World::full(&["ana", "beto", "caro"]);
    let group = world.group;
    let owner = world.people[0].profile().leave_group(&group, NOW);
    assert!(matches!(owner, Err(Error::NotAllowedInGroup)));

    let before = world.mailbox.permit_hash;
    world.people[2].profile().leave_group(&group, NOW).unwrap();
    world.settle();
    assert_eq!(world.state(2), MailboxState::Closed);
    assert_ne!(world.mailbox.permit_hash, before);
    assert_eq!(world.mailbox.readers.len(), 2);
    world.say(1, "sin caro");
    world.settle();
    assert_eq!(world.texts(0), ["beto: sin caro"]);
}

#[test]
fn an_admin_who_is_removed_loses_the_manage_key() {
    let mut world = World::full(&["ana", "beto", "caro", "dani"]);
    for admin in ["beto", "caro"] {
        world.change(
            0,
            Action::SetRole {
                username: user(admin),
                role: Role::Admin,
            },
        );
        world.settle();
    }
    // An admin can do it without the owner.
    world.change(1, Action::Remove(user("dani")));
    world.settle();
    assert_eq!(world.mailbox.readers.len(), 3);

    let manage_key = world.mailbox.manage_key;
    world.change(0, Action::Remove(user("beto")));
    world.settle();
    assert_ne!(world.mailbox.manage_key, manage_key);
    assert_eq!(world.mailbox.readers.len(), 2);
    // The other admin got the new one.
    world.say(2, "sigo");
    world.settle();
    let permit = world.mailbox.permit_hash;
    world.people.swap(1, 3);
    world.enter(1);
    world.change(2, Action::Remove(user("dani")));
    world.settle_only(&[0, 2]);
    assert_ne!(world.mailbox.permit_hash, permit);
    world.say(0, "listo");
    world.settle_only(&[0, 2]);
    assert_eq!(world.texts(2), ["caro: sigo", "ana: listo"]);
}

#[test]
fn an_update_whose_answer_was_lost_is_repeated() {
    let mut world = World::full(&["ana", "beto", "caro"]);
    world.change(
        0,
        Action::SetRole {
            username: user("beto"),
            role: Role::Admin,
        },
    );
    world.settle();
    let group = world.group;
    world.people[0]
        .profile()
        .change_group(&group, Action::Remove(user("beto")), NOW)
        .unwrap();
    world.write(0);
    assert!(world.ask_without_answer(0, GroupAccess::Update));
    world.people[0].reopen();
    // The server has the new key now, and refuses the first try.
    assert!(!world.ask(0, GroupAccess::Update));
    assert!(world.ask(0, GroupAccess::Update));
    world.settle_only(&[0, 2]);
    world.say(2, "seguimos");
    world.settle_only(&[0, 2]);
    assert_eq!(world.texts(0), ["caro: seguimos"]);
}

#[test]
fn two_admins_can_remove_people_at_once() {
    let mut world = World::full(&["ana", "beto", "caro", "dani", "eli"]);
    world.change(
        0,
        Action::SetRole {
            username: user("beto"),
            role: Role::Admin,
        },
    );
    world.settle();
    let group = world.group;
    for (index, out) in [(0, "dani"), (1, "eli")] {
        world.people[index]
            .profile()
            .change_group(&group, Action::Remove(user(out)), NOW)
            .unwrap();
    }
    let inside = [0, 1, 2];
    world.settle_only(&inside);
    assert_eq!(world.mailbox.readers.len(), 3);
    for index in inside {
        world.say(index, "hola");
        world.settle_only(&inside);
    }
    for index in inside {
        assert_eq!(world.texts(index).len(), 3, "{index}");
        assert_eq!(world.state_hash(index), world.state_hash(0));
    }
}

#[test]
fn nobody_enters_without_accepting() {
    let mut world = World::new(&["ana", "beto"]);
    let (group, beto, ana) = (world.group, user("beto"), user("ana"));
    let invite = |world: &mut World| {
        let profile = world.people[0].profile();
        profile.invite_to_group(&group, &beto, NOW).unwrap();
        world.settle();
    };
    invite(&mut world);
    let received = world.people[1].profile().invitations().unwrap();
    assert_eq!(received[0].state, InvitationState::Received);
    assert_eq!(received[0].members, std::slice::from_ref(&ana));
    assert!(!world.is_in(1));

    let profile = world.people[1].profile();
    profile.decline_invitation(&group, &ana, NOW).unwrap();
    let late = profile.accept_invitation(&group, &ana, NOW);
    assert!(matches!(late, Err(Error::UnknownInvitation)));
    world.settle();
    assert!(world.people[0].profile().invitations().unwrap().is_empty());
    let groups = world.people[0].profile().groups().unwrap();
    assert_eq!(groups[0].chain.state().members.len(), 1);

    // Inviting twice is the same as inviting once.
    invite(&mut world);
    invite(&mut world);
    assert_eq!(world.people[1].profile().invitations().unwrap().len(), 1);
    let profile = world.people[1].profile();
    profile.accept_invitation(&group, &ana, NOW).unwrap();
    world.settle();
    assert!(world.is_in(1));
    let again = world.people[0]
        .profile()
        .invite_to_group(&group, &beto, NOW);
    assert!(matches!(again, Err(Error::AlreadyInGroup)));
}

#[test]
fn an_identity_that_the_server_denies_gets_no_key() {
    let mut world = World::full(&["ana", "beto", "caro"]);
    world.now += 24 * HOUR;
    let now = world.now;
    // Ana knows them, but Beto and Caro only have her word for each other.
    let check = |world: &mut World, index: usize| {
        let profile = world.people[index].profile();
        profile.members_to_check(now).unwrap()
    };
    assert_eq!(check(&mut world, 0), []);
    assert_eq!(check(&mut world, 1), [user("caro")]);
    assert_eq!(check(&mut world, 2), [user("beto")]);

    let real = world.people[2].identity();
    let news = world.people[1].profile().note_member(&real, None, now);
    assert_eq!(news.unwrap(), []);
    assert_eq!(check(&mut world, 1), []);

    let mut other = Person::new("beto");
    let other: VerifiedIdentity = other.identity();
    let news = world.people[2].profile().note_member(&other, None, now);
    let expected = GroupNews::DifferentIdentity(user("beto"));
    assert_eq!(news.unwrap(), [(world.group, expected)]);
    world.say(2, "solo para ana");
    world.settle();
    assert_eq!(world.texts(0), ["caro: solo para ana"]);
    assert!(world.texts(1).is_empty());
}

#[test]
fn someone_without_one_time_keys_is_met_through_the_server() {
    let mut world = World::full(&["ana", "beto", "caro"]);
    // Beto never got the letter with a key of Caro.
    let mut world2 = World::new(&["ana", "beto", "caro"]);
    world2.enter(1);
    std::mem::swap(&mut world, &mut world2);
    let (group, ana) = (world.group, user("ana"));
    world.people[0]
        .profile()
        .invite_to_group(&group, &user("caro"), NOW)
        .unwrap();
    world.settle_only(&[0, 2]);
    world.people[2]
        .profile()
        .accept_invitation(&group, &ana, NOW)
        .unwrap();
    world.settle_only(&[0, 2]);
    world.say(2, "hola a los dos");
    world.settle_only(&[0, 2]);
    assert_eq!(world.texts(0), ["caro: hola a los dos"]);

    world.now += HOUR;
    let now = world.now;
    let missing = world.people[2].profile().members_to_meet(now).unwrap();
    assert_eq!(missing, [user("beto")]);
    let identity = world.people[1].identity();
    let keys = world.people[1].profile().generate_one_time_keys(1).unwrap();
    world.people[2]
        .profile()
        .note_member(&identity, Some(&keys[0]), now)
        .unwrap();
    let missing = world.people[2].profile().members_to_meet(now).unwrap();
    assert!(missing.is_empty());
    world.settle();
    // He reads it although it was written before he got the key.
    assert_eq!(world.texts(1), ["caro: hola a los dos"]);
}

#[test]
fn a_letter_that_arrives_twice_is_read_once() {
    let mut world = World::full(&["ana", "beto"]);
    world.say(0, "hola");
    let queue = world.queue(1).clone();
    world.deliver(1);
    world.people[1].reopen();
    assert_eq!(world.read(1, &queue), []);
    assert_eq!(world.texts(1), ["ana: hola"]);
    assert_eq!(world.waiting(1), 0);
}

#[test]
fn a_missing_key_is_asked_for_and_the_letter_waits() {
    let mut world = World::full(&["ana", "beto"]);
    for _ in 0..100 {
        world.say(0, "a");
    }
    // The letter with the next key is lost.
    let queue = world.queue(1);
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
    let permissions = Permissions {
        write: Role::Admin,
        ..Permissions::default()
    };
    let mut world = World::full(&["ana", "beto", "caro"]);
    world.change(0, Action::SetPermissions(permissions));
    world.queue(1).clear();
    world.say(0, "solo leen");
    world.deliver(1);
    assert_eq!(world.waiting(1), 1);
    assert!(world.texts(1).is_empty());
    world.settle();
    assert_eq!(world.texts(1), ["ana: solo leen"]);
    assert_eq!(world.state_hash(1), world.state_hash(0));

    // Caro does not know yet, and what she writes does not count.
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
    world.queue(1).clear();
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
    world.say(0, "a");
    let mut letters = [other.queue(1).clone(), world.queue(1).clone()].concat();
    letters.last_mut().unwrap().sealed[100] ^= 1;
    assert_eq!(world.read(1, &letters), []);
    assert_eq!((world.texts(1).len(), world.waiting(1)), (0, 0));
}
