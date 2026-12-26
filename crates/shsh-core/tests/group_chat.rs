//! Several people in a group, with a mailbox that behaves as the one of the server.

mod common;

use common::{
    NOW, Person,
    group::{World, name, user},
};
use shsh_core::{
    Error,
    group_access::{GroupAccess, MailboxState},
    group_chat::GroupNews,
    group_invites::InvitationState,
    identity::VerifiedIdentity,
    profile::Delivery,
};
use shsh_proto::group::{Action, Permissions, Role};

const HOUR: u64 = 60 * 60 * 1000;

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
fn people_who_enter_at_once_read_each_other_right_away() {
    let mut world = World::new(&["ana", "beto", "caro", "dani"]);
    let (group, now) = (world.group, world.now);
    for name in ["beto", "caro", "dani"] {
        let ana = world.people[0].profile();
        ana.invite_to_group(&group, &user(name), now).unwrap();
    }
    world.settle();
    for person in &mut world.people[1..4] {
        let profile = person.profile();
        profile
            .accept_invitation(&group, &user("ana"), now)
            .unwrap();
    }
    world.settle();
    for index in 1..4 {
        world.say(index, "llegué");
    }
    world.settle();
    for index in 0..4 {
        assert_eq!(world.texts(index).len(), 3, "{index}");
        assert_eq!(world.waiting(index), 0);
    }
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
