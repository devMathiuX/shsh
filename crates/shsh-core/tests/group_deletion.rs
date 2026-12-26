//! Deleting in groups, with a mailbox that behaves as the one of the server.

mod common;

use common::{
    NOW,
    group::{World, name, user},
};
use shsh_core::{
    Error,
    contacts::Status,
    group_access::MailboxState,
    group_chat::GroupNews,
    group_deletion::{ClearGroup, GroupOrder},
    privacy::Deleted,
};
use shsh_proto::{
    content::MessageId,
    group::{Action, Permissions, Role},
};

const MINUTE: u64 = 60_000;

fn id_of(world: &mut World, of: usize, text: &str) -> MessageId {
    let group = world.group;
    let messages = world.people[of].profile().group_messages(&group).unwrap();
    let found = messages.iter().find(|m| m.text.as_str() == text);
    found.expect("the message is there").id
}

fn delete(world: &mut World, who: usize, text: &str) -> shsh_core::Result<Deleted> {
    let id = id_of(world, who, text);
    let (group, now) = (world.group, world.now);
    let profile = world.people[who].profile();
    profile.delete_group_message(&group, &id, now)
}

fn clear(world: &mut World, who: usize, what: ClearGroup) -> shsh_core::Result<Deleted> {
    let (group, now) = (world.group, world.now);
    world.people[who].profile().clear_group(&group, what, now)
}

fn orders(world: &mut World, of: usize) -> Vec<GroupOrder> {
    world.people[of].profile().groups().unwrap()[0]
        .orders
        .clone()
}

/// Everyone wrote one message.
fn talked(names: &[&str]) -> World {
    let mut world = World::full(names);
    for (index, name) in names.iter().enumerate() {
        world.say(index, &format!("de {name}"));
        world.settle();
    }
    world
}

#[test]
fn a_message_is_deleted_for_everyone_and_each_one_confirms_it() {
    let mut world = talked(&["ana", "beto", "caro"]);
    let before = id_of(&mut world, 1, "de beto");
    assert_eq!(
        delete(&mut world, 1, "de beto").unwrap(),
        Deleted::Requested
    );
    world.settle_only(&[0, 1]);
    for index in 0..2 {
        assert_eq!(world.texts(index), ["ana: de ana", "caro: de caro"]);
    }
    let order = &orders(&mut world, 1)[0];
    assert_eq!((order.confirmed_by.len(), order.recipients), (1, 2));

    // She was disconnected.
    assert_eq!(id_of(&mut world, 2, "de beto"), before);
    world.people[2].reopen();
    world.settle();
    assert_eq!(world.texts(2), ["ana: de ana", "caro: de caro"]);
    assert_eq!(orders(&mut world, 1)[0].confirmed_by.len(), 2);
}

#[test]
fn deleting_messages_of_others_needs_the_permission() {
    let mut world = talked(&["ana", "beto", "caro"]);
    let denied = delete(&mut world, 1, "de caro");
    assert!(matches!(denied, Err(Error::NotAllowedInGroup)));
    assert_eq!(world.texts(1).len(), 3);

    delete(&mut world, 0, "de caro").unwrap();
    world.settle();
    for index in 0..3 {
        assert_eq!(world.texts(index), ["ana: de ana", "beto: de beto"]);
    }

    let role = Role::Admin;
    let username = user("beto");
    world.change(0, Action::SetRole { username, role });
    world.settle();
    delete(&mut world, 1, "de ana").unwrap();
    world.settle();
    assert_eq!(world.texts(2), ["beto: de beto"]);
}

#[test]
fn an_order_without_permission_is_ignored_by_the_others() {
    let mut world = talked(&["ana", "beto", "caro"]);
    // Beto may do it, as far as he knows.
    world.change(0, Action::SetPermissions(Permissions::OPEN));
    world.settle();
    world.change(0, Action::SetPermissions(Permissions::default()));
    world.settle_only(&[0, 2]);
    delete(&mut world, 1, "de caro").unwrap();
    clear(&mut world, 1, ClearGroup::Everyone).unwrap();
    world.settle();
    // Only what he wrote.
    for index in [0, 2] {
        assert_eq!(world.texts(index), ["ana: de ana", "caro: de caro"]);
    }
    assert!(orders(&mut world, 1)[0].confirmed_by.len() == 2);
}

#[test]
fn a_message_that_arrives_after_its_deletion_is_not_shown() {
    let mut world = World::full(&["ana", "beto", "caro"]);
    world.say(1, "primero");
    world.settle_only(&[0, 1]);
    delete(&mut world, 1, "primero").unwrap();
    world.collect(1);
    // The server delivers in another order.
    world.queue(2).reverse();
    world.settle();
    assert!(world.texts(2).is_empty());
    world.say(1, "segundo");
    world.settle();
    assert_eq!(world.texts(2), ["beto: segundo"]);
}

#[test]
fn a_message_that_was_not_sent_yet_never_leaves() {
    let mut world = World::full(&["ana", "beto"]);
    let (group, now) = (world.group, world.now);
    let profile = world.people[1].profile();
    profile.send_group_text(&group, "ups".into(), now).unwrap();
    delete(&mut world, 1, "ups").unwrap();
    world.settle();
    let seen = world.people[0].profile().group_messages(&group).unwrap();
    assert!(seen.is_empty());
}

#[test]
fn clearing_for_everyone_needs_the_permission_and_keeps_what_comes_later() {
    let mut world = talked(&["ana", "beto", "caro"]);
    let denied = clear(&mut world, 1, ClearGroup::Everyone);
    assert!(matches!(denied, Err(Error::NotAllowedInGroup)));

    clear(&mut world, 0, ClearGroup::Everyone).unwrap();
    // It crosses the order.
    world.say(1, "después");
    world.settle();
    world.say(2, "también");
    world.settle();
    for index in 0..3 {
        assert_eq!(world.texts(index), ["beto: después", "caro: también"]);
        world.people[index].reopen();
        assert_eq!(world.texts(index).len(), 2);
    }
    let orders = orders(&mut world, 0);
    assert!(orders[0].clears && orders[0].confirmed_by.len() == 2);
}

#[test]
fn clearing_for_everyone_also_deletes_what_people_who_left_wrote() {
    let mut world = talked(&["ana", "beto", "caro"]);
    world.change(0, Action::Remove(user("caro")));
    world.settle();
    clear(&mut world, 0, ClearGroup::Everyone).unwrap();
    world.settle();
    assert!(world.texts(1).is_empty());
    // She is out, so nobody can ask her.
    assert_eq!(world.texts(2).len(), 3);
    assert_eq!(
        clear(&mut world, 2, ClearGroup::Everyone).unwrap(),
        Deleted::OnlyHere
    );
    assert!(world.texts(2).is_empty());
}

#[test]
fn clearing_only_here_or_only_mine() {
    let mut world = talked(&["ana", "beto", "caro"]);
    let here = clear(&mut world, 1, ClearGroup::Here).unwrap();
    assert_eq!(here, Deleted::OnlyHere);
    world.settle();
    assert!(world.texts(1).is_empty());
    assert_eq!(world.texts(0).len(), 3);

    clear(&mut world, 2, ClearGroup::Mine).unwrap();
    world.settle();
    assert!(world.texts(2).is_empty());
    assert_eq!(world.texts(0), ["ana: de ana", "beto: de beto"]);

    let now = world.now;
    let partly = world.people[1].profile().clear_every_group(now).unwrap();
    assert_eq!(partly, 1);
    let partly = world.people[0].profile().clear_every_group(now).unwrap();
    assert_eq!(partly, 0);
}

#[test]
fn messages_expire_for_everyone() {
    let mut world = World::full(&["ana", "beto", "caro"]);
    world.say(0, "queda");
    world.change(0, Action::SetExpiry(Some(60)));
    world.settle();
    world.say(1, "se va");
    world.settle_only(&[0, 1]);
    let group = world.group;
    for index in 0..2 {
        let profile = world.people[index].profile();
        profile.delete_expired_in_groups(NOW).unwrap();
        let early = profile.delete_expired_in_groups(NOW + MINUTE - 1).unwrap();
        assert!(early.is_empty());
        assert_eq!(world.texts(index).len(), 2);
        // Also if the application was closed when it happened.
        if index == 1 {
            world.people[index].reopen();
        }
        let profile = world.people[index].profile();
        let changed = profile.delete_expired_in_groups(NOW + MINUTE).unwrap();
        assert_eq!(changed, [group]);
        assert_eq!(world.texts(index), ["ana: queda"]);
    }
    // It arrives when its time is already over.
    world.now += MINUTE;
    world.settle();
    assert_eq!(world.texts(2), ["ana: queda"]);
}

#[test]
fn temporary_messages_are_only_in_memory() {
    let mut world = World::full(&["ana", "beto", "caro"]);
    world.say(0, "guardado");
    world.change(0, Action::SetTemporary(true));
    world.settle();
    world.say(1, "en el aire");
    world.say(2, "también");
    world.settle();
    let group = world.group;
    for index in 0..3 {
        assert_eq!(world.texts(index).len(), 3);
    }
    let messages = world.people[1].profile().group_messages(&group).unwrap();
    assert!(messages[1].temporary && !messages[0].temporary);
    assert_eq!(messages[1].received_by.len(), 2);

    delete(&mut world, 2, "también").unwrap();
    // The one of someone else needs the permission in memory too.
    assert!(delete(&mut world, 2, "en el aire").is_err());
    world.settle();
    for index in 0..3 {
        assert_eq!(world.texts(index).len(), 2);
        world.people[index].reopen();
        assert_eq!(world.texts(index), ["ana: guardado"]);
    }
}

#[test]
fn everyone_says_what_they_have_in_a_small_group() {
    let mut world = World::full(&["ana", "beto", "caro"]);
    world.say(0, "hola");
    world.settle_only(&[0, 1]);
    let group = world.group;
    let state = |world: &mut World| {
        let messages = world.people[0].profile().group_messages(&group).unwrap();
        (messages[0].received_by.clone(), messages[0].recipients)
    };
    assert_eq!(state(&mut world), (vec![user("beto")], 2));
    world.settle();
    assert_eq!(state(&mut world).0.len(), 2);

    // Someone who is blocked is not told anything.
    let ana = user("ana");
    world.people[2].profile().set_blocked(&ana, true).unwrap();
    world.say(0, "¿estás?");
    world.settle();
    let messages = world.people[0].profile().group_messages(&group).unwrap();
    assert_eq!(messages[1].received_by, [user("beto")]);
}

#[test]
fn only_the_owner_destroys_the_group_and_nothing_is_left() {
    let mut world = talked(&["ana", "beto", "caro"]);
    let role = Role::Admin;
    let username = user("beto");
    world.change(0, Action::SetRole { username, role });
    world.settle();
    let (group, now) = (world.group, world.now);
    let denied = world.people[1].profile().dissolve_group(&group, now);
    assert!(matches!(denied, Err(Error::NotAllowedInGroup)));
    assert_eq!(world.texts(1).len(), 3);

    let permit = world.mailbox.permit_hash;
    world.people[0]
        .profile()
        .dissolve_group(&group, now)
        .unwrap();
    // It disappears from the list at once, even without a connection.
    assert!(world.people[0].profile().groups().unwrap().is_empty());
    assert!(world.texts(0).is_empty());
    world.people[0].reopen();
    world.collect(0);
    let news = world.deliver(1);
    let expected = GroupNews::Dissolved {
        by: user("ana"),
        name: name("viaje"),
    };
    assert!(news.contains(&expected));
    world.settle_only(&[0, 1]);
    for index in 0..2 {
        assert!(!world.is_in(index), "{index}");
    }
    // Nobody can write any more.
    assert_ne!(world.mailbox.permit_hash, permit);

    // Caro was disconnected.
    assert_eq!(world.texts(2).len(), 3);
    world.people[2].reopen();
    assert!(world.deliver(2).contains(&expected));
    assert!(world.people[2].profile().groups().unwrap().is_empty());
    world.settle_only(&[2]);
    assert!(!world.is_in(2));
    assert!(world.mailbox.readers.is_empty());
}

#[test]
fn a_group_that_the_server_does_not_have_yet_can_be_destroyed() {
    let mut world = World::new(&["ana"]);
    let (group, now) = (world.group, world.now);
    let profile = world.people[0].profile();
    profile.dissolve_group(&group, now).unwrap();
    assert!(profile.groups().unwrap().is_empty());
    // The server says that it does not know it.
    profile.mark_group_closed(&group).unwrap();
    assert!(!world.is_in(0));
}

#[test]
fn someone_who_is_out_can_forget_the_group() {
    let mut world = talked(&["ana", "beto"]);
    let (group, now) = (world.group, world.now);
    let early = world.people[1].profile().forget_group(&group);
    assert!(matches!(early, Err(Error::NotAllowedInGroup)));
    world.people[1].profile().leave_group(&group, now).unwrap();
    world.settle();
    assert_eq!(world.state(1), MailboxState::Closed);
    assert_eq!(world.texts(1).len(), 2);
    world.people[1].profile().forget_group(&group).unwrap();
    assert!(!world.is_in(1));
}

#[test]
fn deleting_the_account_leaves_the_groups_and_gives_them_to_someone() {
    let mut world = talked(&["ana", "beto", "caro"]);
    let role = Role::Admin;
    let username = user("caro");
    world.change(0, Action::SetRole { username, role });
    world.settle();
    let (group, now) = (world.group, world.now);
    let profile = world.people[0].profile();
    assert_eq!(profile.group_successor(&group).unwrap(), Some(user("caro")));
    profile.start_leaving(now).unwrap();
    assert!(!profile.is_out_of_groups().unwrap());
    assert!(profile.group_messages(&group).unwrap().is_empty());
    world.settle();
    assert!(world.people[0].profile().is_out_of_groups().unwrap());
    for index in 1..3 {
        assert_eq!(world.texts(index), ["beto: de beto", "caro: de caro"]);
        let groups = world.people[index].profile().groups().unwrap();
        let state = groups[0].chain.state();
        assert_eq!(state.members.len(), 2);
        let caro = state.members.iter().find(|m| m.username == user("caro"));
        assert_eq!(caro.unwrap().role, Role::Owner);
        // They were contacts.
        let ana = world.people[index].profile().contact(&user("ana")).unwrap();
        assert_eq!(ana.status, Status::Gone);
    }
    // The new owner can do what only owners do.
    world.people[2]
        .profile()
        .dissolve_group(&group, now)
        .unwrap();
    world.settle();
    assert!(!world.is_in(1) && !world.is_in(2));
}

#[test]
fn deleting_the_account_of_someone_alone_destroys_the_group() {
    let mut world = World::new(&["ana"]);
    world.collect(0);
    let now = world.now;
    world.people[0].profile().start_leaving(now).unwrap();
    world.settle();
    assert!(!world.is_in(0));
}
