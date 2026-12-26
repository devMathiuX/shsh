//! Several people in a group, with a real server.

mod common;
#[path = "common/device.rs"]
mod device;

use common::{TestServer, now_ms};
use device::{Cut, Device, PATIENCE};
use futures_util::SinkExt;
use shsh_core::{group_chat::GroupNews, group_deletion::ClearGroup, profile::Delivery};
use shsh_proto::group::{Action, GroupId, GroupName, GroupState, Role};
use tokio::time::{Duration, Instant};
use tokio_tungstenite::tungstenite::Message;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// Ana, who creates the group, and the people that she knows. They do not know each other.
struct World {
    server: TestServer,
    people: Vec<Device>,
    group: GroupId,
}

impl World {
    async fn new(names: &[&str]) -> Self {
        let server = TestServer::start().await;
        let mut people: Vec<_> = names.iter().map(|n| Device::new(n, &server)).collect();
        let name = GroupName::try_from("viaje".to_owned()).unwrap();
        let group = people[0].engine().create_group(name, now_ms()).unwrap();
        let mut world = Self {
            server,
            people,
            group,
        };
        world
            .run_until("everyone is registered", |people| {
                people.iter_mut().all(|person| {
                    let engine = person.engine();
                    engine.is_online() && !engine.profile().needs_fallback_key().unwrap()
                })
            })
            .await;
        for index in 1..names.len() {
            world.meet(index).await;
        }
        world
    }

    async fn full(names: &[&str]) -> Self {
        let mut world = Self::new(names).await;
        for index in 1..names.len() {
            world.enter(index).await;
        }
        world
    }

    /// Everyone is connected.
    async fn run_until(&mut self, what: &str, done: impl FnMut(&mut [Device]) -> bool) {
        let everyone: Vec<_> = (0..self.people.len()).collect();
        self.run_only(&everyone, what, done).await;
    }

    /// Only some are connected.
    async fn run_only(
        &mut self,
        connected: &[usize],
        what: &str,
        mut done: impl FnMut(&mut [Device]) -> bool,
    ) {
        // A machine that stops for a while, with everything in it, is not a failure. Each
        // turn counts as little as what it can take in one that does not.
        let (mut waited, mut longest) = (Duration::ZERO, Duration::ZERO);
        while !done(&mut self.people) {
            if waited > PATIENCE {
                for person in &mut self.people {
                    let state = person.describe();
                    println!("{}: {state}", person.name.as_str());
                }
                panic!("it never happened: {what}. The longest turn: {longest:?}");
            }
            let start = Instant::now();
            for index in connected {
                self.people[*index].step().await;
            }
            longest = longest.max(start.elapsed());
            waited += start.elapsed().min(Duration::from_secs(1));
        }
        if longest > Duration::from_secs(5) {
            println!("{what}: one turn took {longest:?}");
        }
    }

    async fn meet(&mut self, index: usize) {
        let ana = self.people[0].name.clone();
        let other = self.people[index].name.clone();
        let engine = self.people[0].engine();
        engine.add_contact(&other, now_ms()).unwrap();
        self.run_until("the request arrives", |people| {
            people[index].engine().profile().contact(&ana).is_ok()
        })
        .await;
        let engine = self.people[index].engine();
        engine.accept_contact(&ana, now_ms()).unwrap();
        self.run_until("the request is accepted", |people| {
            people[0].has_accepted(&other)
        })
        .await;
    }

    async fn enter(&mut self, index: usize) {
        let group = self.group;
        let ana = self.people[0].name.clone();
        let other = self.people[index].name.clone();
        let now = self.people[0].now();
        let engine = self.people[0].engine();
        engine.invite_to_group(&group, &other, now).unwrap();
        self.run_until("the invitation arrives", |people| {
            let invitations = people[index].engine().profile().invitations().unwrap();
            !invitations.is_empty()
        })
        .await;
        let now = self.people[index].now();
        let engine = self.people[index].engine();
        engine.accept_invitation(&group, &ana, now).unwrap();
        self.agree(index).await;
    }

    /// Until `newcomer` is in and everyone who is in knows the same.
    async fn agree(&mut self, newcomer: usize) {
        let group = self.group;
        self.run_until("everyone agrees", |people| {
            let states: Vec<_> = people.iter_mut().map(|p| state(p, &group)).collect();
            let ana = states[0].as_ref().unwrap();
            let is_in = |index: usize| {
                let name = &people[index].name;
                ana.members.iter().any(|member| member.username == *name)
            };
            let mut inside = (0..states.len()).filter(|index| is_in(*index));
            is_in(newcomer) && inside.all(|index| states[index].as_ref() == Some(ana))
        })
        .await;
    }

    fn say(&mut self, from: usize, text: &str) {
        let now = self.people[from].now();
        let engine = self.people[from].engine();
        engine
            .send_group_text(&self.group, text.into(), now)
            .unwrap();
    }

    fn change(&mut self, from: usize, action: Action) {
        let now = self.people[from].now();
        let engine = self.people[from].engine();
        engine.change_group(&self.group, action, now).unwrap();
    }

    async fn all_have(&mut self, who: &[usize], expected: &[&str]) {
        let group = self.group;
        self.run_only(who, "the messages arrive", |people| {
            who.iter()
                .all(|i| texts(&mut people[*i], &group) == expected)
        })
        .await;
    }

    fn readers(&self) -> u32 {
        self.server.count("SELECT count(*) FROM group_readers")
    }
}

fn state(person: &mut Device, group: &GroupId) -> Option<GroupState> {
    let groups = person.engine().profile().groups().unwrap();
    let group = groups.into_iter().find(|g| g.chain.group() == group)?;
    Some(group.chain.state().clone())
}

/// What someone has, with its author. Sorted, because each one sees their own order.
fn texts(person: &mut Device, group: &GroupId) -> Vec<String> {
    let messages = person.engine().profile().group_messages(group).unwrap();
    let mut texts: Vec<_> = messages
        .iter()
        .map(|message| format!("{}: {}", message.author.as_str(), message.text.as_str()))
        .collect();
    texts.sort();
    texts
}

fn all_sent(person: &mut Device, group: &GroupId) -> bool {
    let messages = person.engine().profile().group_messages(group).unwrap();
    messages
        .iter()
        .all(|message| matches!(message.delivery, None | Some(Delivery::Sent { .. })))
}

#[tokio::test]
async fn three_people_talk_although_one_was_disconnected() {
    let mut world = World::full(&["ana", "beto", "caro"]).await;
    assert_eq!(world.readers(), 3);
    world.say(1, "hola");
    world.all_have(&[0, 1, 2], &["beto: hola"]).await;

    world.people[2].disconnect();
    world.say(0, "uno");
    world.say(1, "dos");
    let all = ["ana: uno", "beto: dos", "beto: hola"];
    world.all_have(&[0, 1], &all).await;
    assert_eq!(texts(&mut world.people[2], &world.group), ["beto: hola"]);
    world.all_have(&[2], &all).await;

    // She and Beto are not contacts.
    world.say(2, "tres");
    let all = ["ana: uno", "beto: dos", "beto: hola", "caro: tres"];
    world.all_have(&[0, 1, 2], &all).await;
    let contacts = world.people[2].engine().profile().contacts().unwrap();
    assert_eq!(contacts.len(), 1);

    // The server kept nothing that everyone has, and could not read it.
    let left = "SELECT count(*) FROM group_letters";
    let server = &world.server;
    let start = Instant::now();
    while server.count(left) > 0 {
        assert!(start.elapsed() < PATIENCE);
        for person in &mut world.people {
            person.step().await;
        }
    }
}

#[tokio::test]
async fn whoever_enters_does_not_read_what_came_before() {
    let mut world = World::new(&["ana", "beto", "caro"]).await;
    world.enter(1).await;
    world.say(0, "antes");
    world.all_have(&[0, 1], &["ana: antes"]).await;
    world.enter(2).await;
    world.say(1, "después");
    world.all_have(&[2], &[]).await;
    world
        .all_have(&[0, 1], &["ana: antes", "beto: después"])
        .await;
    let group = world.group;
    world
        .run_until("only what came later arrives", |people| {
            texts(&mut people[2], &group) == ["beto: después"]
        })
        .await;
}

#[tokio::test]
async fn whoever_is_removed_does_not_read_what_comes_next() {
    let mut world = World::full(&["ana", "beto", "caro"]).await;
    let group = world.group;
    world.people[2].disconnect();
    let caro = world.people[2].name.clone();
    world.change(0, Action::Remove(caro));
    let start = Instant::now();
    while world.readers() > 2 {
        assert!(start.elapsed() < PATIENCE);
        world.people[0].step().await;
        world.people[1].step().await;
    }
    world.say(0, "sin caro");
    world.say(1, "tampoco");
    let all = ["ana: sin caro", "beto: tampoco"];
    world.all_have(&[0, 1], &all).await;

    world
        .run_until("she finds out", |people| {
            people[2].group_news.contains(&GroupNews::Removed)
        })
        .await;
    assert!(texts(&mut world.people[2], &group).is_empty());
    let news = &world.people[2].group_news;
    assert_eq!(news.iter().filter(|n| **n == GroupNews::Removed).count(), 1);

    // And she can come back.
    world.enter(2).await;
    world.say(1, "volvió");
    world
        .run_until("the message arrives", |people| {
            texts(&mut people[2], &group) == ["beto: volvió"]
        })
        .await;
}

#[tokio::test]
async fn whoever_leaves_does_not_read_what_comes_next() {
    let mut world = World::full(&["ana", "beto", "caro"]).await;
    let group = world.group;
    let permits = world.server.blobs("groups");
    let now = world.people[2].now();
    world.people[2].engine().leave_group(&group, now).unwrap();
    let start = Instant::now();
    // Once she is out, the others change what gives access.
    while world.readers() > 2 || world.server.blobs("groups") == permits {
        assert!(start.elapsed() < PATIENCE);
        for person in &mut world.people {
            person.step().await;
        }
    }
    world.say(1, "sin caro");
    world.all_have(&[0, 1], &["beto: sin caro"]).await;
    assert!(texts(&mut world.people[2], &group).is_empty());
    // She did it herself, so nobody has to tell her.
    assert!(!world.people[2].group_news.contains(&GroupNews::Removed));
}

#[tokio::test]
async fn a_key_that_does_not_match_is_detected() {
    let mut world = World::full(&["ana", "beto", "caro"]).await;
    let caro = world.people[2].name.clone();
    // The server says that Caro is someone else. Beto only knows what the group says.
    world.people[2].disconnect();
    let forgotten = world.server.forget_account("caro");
    let mut other = Device::new("caro", &world.server);
    let start = Instant::now();
    while !other.engine().is_online() || other.engine().profile().needs_fallback_key().unwrap() {
        assert!(start.elapsed() < PATIENCE);
        other.step().await;
    }
    assert_eq!(forgotten, 1);
    world.people[1].disconnect();
    world.people[1].ahead_ms += DAY_MS;
    let different = GroupNews::DifferentIdentity(caro);
    world
        .run_only(&[0, 1], "the difference is noticed", |people| {
            people[1].group_news.contains(&different)
        })
        .await;
}

#[tokio::test]
async fn a_destroyed_group_disappears_from_every_device() {
    let mut world = World::full(&["ana", "beto", "caro"]).await;
    let group = world.group;
    world.say(1, "hola");
    world.all_have(&[0, 1, 2], &["beto: hola"]).await;
    world.people[2].disconnect();

    let now = world.people[0].now();
    let engine = world.people[0].engine();
    engine.dissolve_group(&group, now).unwrap();
    let is_gone = |person: &mut Device| person.engine().profile().is_out_of_groups().unwrap();
    world
        .run_only(&[0, 1], "the two who are connected forget it", |people| {
            is_gone(&mut people[0]) && is_gone(&mut people[1])
        })
        .await;
    assert_eq!(world.readers(), 1);
    assert_eq!(texts(&mut world.people[2], &group), ["beto: hola"]);

    world
        .run_only(&[2], "the other one forgets it too", |people| {
            is_gone(&mut people[2])
        })
        .await;
    for person in &mut world.people {
        assert!(person.engine().profile().groups().unwrap().is_empty());
        assert!(person.engine().profile().group_messages(&group).is_err());
    }
    let news = &world.people[2].group_news;
    let is_end = |news: &&GroupNews| matches!(news, GroupNews::Dissolved { .. });
    assert_eq!(news.iter().filter(is_end).count(), 1);
    // Nothing is left in the server.
    for table in ["groups", "group_readers", "group_letters"] {
        let query = format!("SELECT count(*) FROM {table}");
        assert_eq!(world.server.count(&query), 0, "{table}");
    }
}

#[tokio::test]
async fn messages_are_deleted_for_everyone() {
    let mut world = World::full(&["ana", "beto", "caro"]).await;
    let group = world.group;
    world.say(0, "uno");
    world.say(1, "dos");
    let all = ["ana: uno", "beto: dos"];
    world.all_have(&[0, 1, 2], &all).await;
    world.people[2].disconnect();

    let now = world.people[0].now();
    let engine = world.people[0].engine();
    let messages = engine.profile().group_messages(&group).unwrap();
    let id = messages
        .iter()
        .find(|m| m.text.as_str() == "dos")
        .unwrap()
        .id;
    engine.delete_group_message(&group, &id, now).unwrap();
    world.all_have(&[0, 1], &["ana: uno"]).await;
    world.all_have(&[2], &["ana: uno"]).await;

    let now = world.people[0].now();
    let engine = world.people[0].engine();
    engine
        .clear_group(&group, ClearGroup::Everyone, now)
        .unwrap();
    world.all_have(&[0, 1, 2], &[]).await;
    world
        .run_until("everyone confirms it", |people| {
            let groups = people[0].engine().profile().groups().unwrap();
            groups[0].orders[0].confirmed_by.len() == 2
        })
        .await;
}

#[tokio::test]
async fn an_account_that_is_deleted_leaves_its_groups() {
    let mut world = World::full(&["ana", "beto", "caro"]).await;
    let group = world.group;
    world.say(0, "de ana");
    world.say(1, "de beto");
    let all = ["ana: de ana", "beto: de beto"];
    world.all_have(&[0, 1, 2], &all).await;

    let now = world.people[0].now();
    world.people[0].engine().leave(now).unwrap();
    world
        .run_until("the account is deleted", |people| people[0].is_removed)
        .await;
    world.all_have(&[1, 2], &["beto: de beto"]).await;
    world
        .run_only(&[1, 2], "the group goes on", |people| {
            [1, 2].iter().all(|index| {
                let state = state(&mut people[*index], &group).unwrap();
                state.members.len() == 2 && state.members[0].role == Role::Owner
            })
        })
        .await;
    world.say(2, "seguimos");
    world
        .all_have(&[1, 2], &["beto: de beto", "caro: seguimos"])
        .await;
}

/// The connections of Beto end after 0 frames, after 1, and so on.
async fn messages_arrive_once_with(cut: Cut) {
    let mut world = World::full(&["ana", "beto", "caro"]).await;
    let group = world.group;
    let mut expected = Vec::new();
    for frames in 0.. {
        world.people[1].disconnect();
        for from in 0..3 {
            let text = format!("{frames:03}");
            world.say(from, &text);
            expected.push(format!("{}: {text}", world.people[from].name.as_str()));
        }
        expected.sort();
        world.people[1].cut = Some((frames, cut));
        world
            .run_until("everything arrives", |people| {
                people
                    .iter_mut()
                    .all(|p| all_sent(p, &group) && texts(p, &group) == expected)
            })
            .await;
        if world.people[1].cut.take().is_some() {
            println!("{cut:?}: {frames} stages");
            assert!(frames > 8);
            break;
        }
    }
}

#[tokio::test]
async fn messages_arrive_once_after_losing_the_connections_at_every_stage() {
    messages_arrive_once_with(Cut::Connections).await;
}

#[tokio::test]
async fn messages_arrive_once_after_the_program_ends_at_every_stage() {
    messages_arrive_once_with(Cut::Program).await;
}

/// Someone enters and someone is removed while the connections of Ana end.
#[tokio::test]
async fn members_change_although_the_connections_end_at_every_stage() {
    let mut world = World::full(&["ana", "beto", "caro"]).await;
    let group = world.group;
    let caro = world.people[2].name.clone();
    for frames in (0..).step_by(3) {
        world.people[0].disconnect();
        world.people[0].cut = Some((frames, Cut::Program));
        world.change(0, Action::Remove(caro.clone()));
        let start = Instant::now();
        while world.readers() > 2 || state(&mut world.people[1], &group).unwrap().members.len() > 2
        {
            assert!(start.elapsed() < PATIENCE, "removing, {frames}");
            for person in &mut world.people {
                person.step().await;
            }
        }
        world
            .run_until("she finds out", |people| {
                people[2].group_news.contains(&GroupNews::Removed)
            })
            .await;
        world.people[2].group_news.clear();
        let is_over = world.people[0].cut.take().is_some();
        world.enter(2).await;
        let text = format!("{frames:03}");
        world.say(2, &text);
        world.say(1, &text);
        world
            .run_until("they talk again", |people| {
                [("caro", 0), ("caro", 1), ("beto", 2), ("beto", 0)]
                    .iter()
                    .all(|(from, to)| {
                        let expected = format!("{from}: {text}");
                        texts(&mut people[*to], &group).contains(&expected)
                    })
            })
            .await;
        if is_over {
            println!("{frames} stages");
            assert!(frames > 8);
            break;
        }
    }
}

/// The server can process what an old connection sent after the new one is ready, and
/// then it believes that the old one is the latest.
#[tokio::test]
async fn a_late_connection_does_not_replace_the_next_one_forever() {
    let mut world = World::full(&["ana", "beto"]).await;
    let group = world.group;
    let beto = &mut world.people[1];
    beto.disconnect();
    beto.slow_openings = Some(Vec::new());
    world
        .run_until("it is on its way", |people| {
            let slow = people[1].slow_openings.as_ref();
            slow.is_some_and(|slow| !slow.is_empty())
        })
        .await;
    let beto = &mut world.people[1];
    let slow = beto.slow_openings.take().unwrap();
    beto.disconnect();
    beto.restart();
    world.say(0, "primero");
    world.all_have(&[0, 1], &["ana: primero"]).await;
    for (mut socket, frame) in slow {
        socket.send(Message::Binary(frame.into())).await.unwrap();
        // Its program ended, so nobody reads the answer.
        drop(socket);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    world.say(0, "segundo");
    world
        .all_have(&[0, 1], &["ana: primero", "ana: segundo"])
        .await;
    assert!(texts(&mut world.people[1], &group).len() == 2);
}
