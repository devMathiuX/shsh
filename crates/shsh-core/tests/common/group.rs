//! A group whose mailbox behaves as the one of the server.

use shsh_core::{
    contacts::Introduction,
    group_access::{GroupAccess, GroupNeeds, GroupWrite, MailboxState},
    group_chat::GroupNews,
    group_mailbox::{GroupPurpose, check_group_challenge},
    mailbox::hash_permit,
};
use shsh_proto::{
    group::{Action, GroupId, GroupName},
    names::Username,
    transport::ClientMessage,
};

use super::{NOW, Person, deliver, server};

pub const CHALLENGE: [u8; 32] = [7; 32];

pub fn name(value: &str) -> GroupName {
    value.to_owned().try_into().unwrap()
}

pub fn user(value: &str) -> Username {
    value.parse().unwrap()
}

#[derive(Clone)]
pub struct Letter {
    pub id: [u8; 16],
    pub only: Option<[u8; 32]>,
    pub sealed: Vec<u8>,
}

/// The mailbox of the group, with the rules of the server.
#[derive(Default)]
pub struct Mailbox {
    pub manage_key: [u8; 32],
    pub permit_hash: [u8; 32],
    /// With what waits for each one, in order.
    pub readers: Vec<([u8; 32], Vec<Letter>)>,
}

pub struct World {
    pub group: GroupId,
    pub people: Vec<Person>,
    pub mailbox: Mailbox,
    pub now: u64,
    /// How many things the server or a contact got.
    pub moves: usize,
}

impl World {
    /// The first one creates the group. She is a contact of the others, who are not
    /// contacts of each other.
    pub fn new(names: &[&str]) -> Self {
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
    pub fn full(names: &[&str]) -> Self {
        let mut world = Self::new(names);
        for index in 1..names.len() {
            world.enter(index);
        }
        world
    }

    pub fn enter(&mut self, index: usize) {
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

    pub fn needs(&mut self, index: usize) -> Vec<GroupNeeds> {
        self.people[index].profile().group_needs(self.now).unwrap()
    }

    /// Whether the profile has anything of the group.
    pub fn is_in(&mut self, index: usize) -> bool {
        !self.needs(index).is_empty()
    }

    /// Someone connects and hands over what they have for the others and for the server.
    pub fn collect(&mut self, from: usize) {
        self.collect_contacts(from);
        let now = self.now;
        self.people[from]
            .profile()
            .write_group_receipts(now)
            .unwrap();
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

    pub fn collect_contacts(&mut self, from: usize) {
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

    pub fn write(&mut self, from: usize) {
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
    pub fn ask(&mut self, from: usize, access: GroupAccess) -> bool {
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

    pub fn ask_without_answer(&mut self, from: usize, access: GroupAccess) -> bool {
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
                    &server(),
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

    pub fn reader(&mut self, of: usize) -> [u8; 32] {
        let group = self.group;
        let access = GroupAccess::Open;
        let profile = self.people[of].profile();
        match profile.group_access(&group, access, &CHALLENGE).unwrap() {
            ClientMessage::OpenGroup { reader, .. } => reader,
            other => panic!("not expected here: {other:?}"),
        }
    }

    pub fn queue(&mut self, of: usize) -> &mut Vec<Letter> {
        let reader = self.reader(of);
        let readers = &mut self.mailbox.readers;
        &mut readers
            .iter_mut()
            .find(|(key, _)| *key == reader)
            .unwrap()
            .1
    }

    pub fn is_reader(&mut self, index: usize) -> bool {
        let reader = self.reader(index);
        self.mailbox.readers.iter().any(|(key, _)| *key == reader)
    }

    /// Someone connects and gets what was waiting.
    pub fn deliver(&mut self, to: usize) -> Vec<GroupNews> {
        if !self.is_in(to) || !self.is_reader(to) {
            return Vec::new();
        }
        let letters = std::mem::take(self.queue(to));
        self.read(to, &letters)
    }

    pub fn read(&mut self, to: usize, letters: &[Letter]) -> Vec<GroupNews> {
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
    pub fn settle(&mut self) {
        let everyone: Vec<_> = (0..self.people.len()).collect();
        self.settle_only(&everyone);
    }

    pub fn settle_only(&mut self, connected: &[usize]) {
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

    pub fn say(&mut self, from: usize, text: &str) {
        let (group, now) = (self.group, self.now);
        self.people[from]
            .profile()
            .send_group_text(&group, text.into(), now)
            .unwrap();
        self.collect(from);
    }

    pub fn change(&mut self, from: usize, action: Action) {
        let (group, now) = (self.group, self.now);
        self.people[from]
            .profile()
            .change_group(&group, action, now)
            .unwrap();
        self.collect(from);
    }

    pub fn texts(&mut self, of: usize) -> Vec<String> {
        let group = self.group;
        let messages = self.people[of].profile().group_messages(&group).unwrap();
        messages
            .iter()
            .map(|message| format!("{}: {}", message.author, message.text.as_str()))
            .collect()
    }

    pub fn waiting(&mut self, of: usize) -> usize {
        self.people[of].profile().groups().unwrap()[0]
            .waiting_for
            .len()
    }

    pub fn state_hash(&mut self, of: usize) -> [u8; 32] {
        *self.people[of].profile().groups().unwrap()[0].chain.hash()
    }

    pub fn state(&mut self, of: usize) -> MailboxState {
        self.people[of].profile().group_needs(self.now).unwrap()[0].state
    }
}
