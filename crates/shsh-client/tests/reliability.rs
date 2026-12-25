//! Two devices with a real server and connections that end at the worst moment.

mod common;

use std::{collections::HashMap, path::PathBuf, time::Duration};

use common::{PASSWORD, TestServer, now_ms};
use futures_util::{SinkExt, StreamExt};
use shsh_core::{
    contacts::Status,
    engine::{Action, Engine, Event, LinkId, Notice, Schedule},
    profile::{Delivery, Profile},
};
use shsh_proto::{
    names::Username,
    transport::{ClientFrame, ClientMessage},
};
use tempfile::TempDir;
use tokio::{
    net::TcpStream,
    time::{Instant, timeout},
};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message};

const PATIENCE: Duration = Duration::from_secs(30);
const WEEK_MS: u64 = 7 * 24 * 60 * 60 * 1000;

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Cut {
    /// Only the connections end.
    Connections,
    /// The program ends too, and only what reached the disk remains.
    Program,
}

struct Device {
    name: Username,
    engine: Option<Engine>,
    sockets: HashMap<LinkId, Socket>,
    address: String,
    /// Frames, in either direction, until the cut.
    cut: Option<(usize, Cut)>,
    /// Damages the next message on its way out.
    damage_next: bool,
    notices: Vec<Notice>,
    ahead_ms: u64,
    folder: TempDir,
}

impl Device {
    fn new(name: &str, server: &TestServer) -> Self {
        let folder = tempfile::tempdir().unwrap();
        let name: Username = name.parse().unwrap();
        let server_name = server.name.parse().unwrap();
        let path = folder.path().join("profile.db");
        let profile = Profile::create(&path, &PASSWORD.into(), server_name, name.clone()).unwrap();
        Self {
            name,
            engine: Some(Engine::with_schedule(profile, Schedule::AT_ONCE)),
            sockets: HashMap::new(),
            address: format!("ws://{}/v2/ws", server.name),
            cut: None,
            damage_next: false,
            notices: Vec::new(),
            ahead_ms: 0,
            folder,
        }
    }

    fn path(&self) -> PathBuf {
        self.folder.path().join("profile.db")
    }

    fn engine(&mut self) -> &mut Engine {
        self.engine.as_mut().unwrap()
    }

    fn now(&self) -> u64 {
        now_ms() + self.ahead_ms
    }

    fn disconnect(&mut self) {
        let now = self.now();
        for (link, _) in self.sockets.drain().collect::<Vec<_>>() {
            self.engine().closed(link, now).unwrap();
        }
        // There is no need to really wait before connecting again.
        self.ahead_ms += 60_000;
    }

    /// Whether this frame gets through. If it does not, everything ends here.
    fn passes(&mut self) -> bool {
        match &mut self.cut {
            Some((0, cut)) => {
                let cut = *cut;
                self.cut = None;
                self.disconnect();
                if cut == Cut::Program {
                    self.engine = None;
                    let profile = Profile::open(&self.path(), &PASSWORD.into()).unwrap();
                    self.engine = Some(Engine::with_schedule(profile, Schedule::AT_ONCE));
                }
                false
            }
            Some((left, _)) => {
                *left -= 1;
                true
            }
            None => true,
        }
    }

    /// Does what the engine asks for and processes what arrives soon.
    async fn step(&mut self) {
        let now = self.now();
        let is_due = self.engine().wake_at_ms().is_some_and(|at| at <= now);
        // The application does it every second, or when there is something to do.
        if is_due || self.sockets.is_empty() {
            self.engine().tick(now).unwrap();
        }
        while let Some(action) = self.engine().next_action() {
            match action {
                Action::Open(link) => {
                    let socket = connect_async(&self.address).await.unwrap().0;
                    self.sockets.insert(link, socket);
                    self.engine().opened(link, now).unwrap();
                }
                Action::Close(link) => {
                    self.sockets.remove(&link);
                }
                Action::Send(link, mut frame) => {
                    if self.damage_next {
                        frame = self.damage(&frame);
                    }
                    if !self.passes() {
                        return;
                    }
                    // It could be for one that was just cut.
                    let Some(socket) = self.sockets.get_mut(&link) else {
                        continue;
                    };
                    // The server may have ended it, and then reading says so.
                    let _ = socket.send(Message::Binary(frame.into())).await;
                }
            }
        }
        let links: Vec<_> = self.sockets.keys().copied().collect();
        for link in links {
            let Some(socket) = self.sockets.get_mut(&link) else {
                continue;
            };
            let Ok(message) = timeout(Duration::from_millis(2), socket.next()).await else {
                continue;
            };
            let frame = match message {
                Some(Ok(Message::Binary(frame))) => frame,
                Some(Ok(Message::Ping(_))) => continue,
                _ => {
                    self.sockets.remove(&link);
                    self.engine().closed(link, now).unwrap();
                    continue;
                }
            };
            if !self.passes() {
                return;
            }
            self.engine().receive(link, &frame, now).unwrap();
        }
        while let Some(event) = self.engine().next_event() {
            if let Event::Notice(notice) = event {
                self.notices.push(notice);
            }
        }
    }

    fn damage(&mut self, frame: &[u8]) -> Vec<u8> {
        let mut frame = ClientFrame::decode(frame).unwrap();
        if let ClientMessage::Write { sealed, .. } = &mut frame.message {
            let middle = sealed.len() / 2;
            sealed[middle] ^= 1;
            self.damage_next = false;
        }
        frame.encode().unwrap()
    }

    fn write(&mut self, to: &Username, text: &str) {
        let now = self.now();
        self.engine().send_text(to, text.into(), now).unwrap();
    }

    /// The texts of one side of a chat, in order.
    fn texts(&mut self, contact: &Username, mine: bool) -> Vec<String> {
        let messages = self.engine().profile().messages(contact).unwrap();
        messages
            .iter()
            .filter(|message| message.delivery.is_some() == mine)
            .map(|message| message.text.as_str().to_owned())
            .collect()
    }

    fn all_delivered(&mut self, contact: &Username) -> bool {
        let messages = self.engine().profile().messages(contact).unwrap();
        messages
            .iter()
            .all(|message| matches!(message.delivery, None | Some(Delivery::Delivered)))
    }

    fn has_accepted(&mut self, contact: &Username) -> bool {
        let contact = self.engine().profile().contact(contact);
        contact.is_ok_and(|contact| contact.status == Status::Accepted)
    }
}

async fn run_until(
    ana: &mut Device,
    beto: &mut Device,
    mut done: impl FnMut(&mut Device, &mut Device) -> bool,
) {
    let start = Instant::now();
    while !done(ana, beto) {
        assert!(start.elapsed() < PATIENCE, "it never happened");
        ana.step().await;
        beto.step().await;
    }
}

async fn ana_and_beto(server: &TestServer) -> (Device, Device) {
    let (mut ana, mut beto) = (Device::new("ana", server), Device::new("beto", server));
    let (ana_name, beto_name) = (ana.name.clone(), beto.name.clone());
    run_until(&mut ana, &mut beto, |ana, beto| {
        ana.engine().is_online() && !beto.engine().profile().needs_fallback_key().unwrap()
    })
    .await;
    ana.engine().add_contact(&beto_name, now_ms()).unwrap();
    run_until(&mut ana, &mut beto, |_, beto| {
        beto.engine().profile().contact(&ana_name).is_ok()
    })
    .await;
    beto.engine().accept_contact(&ana_name, now_ms()).unwrap();
    run_until(&mut ana, &mut beto, |ana, _| ana.has_accepted(&beto_name)).await;
    (ana, beto)
}

/// Ana's connections end after 0 frames, after 1, after 2, and so on until the whole
/// conversation fits. That covers every stage of signing in, sending and receiving.
async fn messages_arrive_once_with(cut: Cut) {
    let server = TestServer::start().await;
    let (mut ana, mut beto) = ana_and_beto(&server).await;
    let (ana_name, beto_name) = (ana.name.clone(), beto.name.clone());
    let (mut from_ana, mut from_beto) = (Vec::new(), Vec::new());

    for frames in 0.. {
        ana.disconnect();
        for part in ["x", "y"] {
            from_ana.push(format!("a{frames}{part}"));
            ana.write(&beto_name, from_ana.last().unwrap());
            from_beto.push(format!("b{frames}{part}"));
            beto.write(&ana_name, from_beto.last().unwrap());
        }
        ana.cut = Some((frames, cut));
        run_until(&mut ana, &mut beto, |ana, beto| {
            ana.all_delivered(&beto_name) && beto.all_delivered(&ana_name)
        })
        .await;

        assert_eq!(beto.texts(&ana_name, false), from_ana);
        assert_eq!(ana.texts(&beto_name, false), from_beto);
        assert_eq!(ana.texts(&beto_name, true), from_ana);
        if ana.cut.take().is_some() {
            println!("{cut:?}: {frames} stages");
            // Greetings, access, four messages, their answers and the receipts.
            assert!(frames > 15);
            break;
        }
    }
    let trouble = |notice: &Notice| matches!(notice, Notice::Unreadable(_));
    assert!(!ana.notices.iter().chain(&beto.notices).any(trouble));
}

#[tokio::test]
async fn messages_arrive_once_after_losing_the_connections_at_every_stage() {
    messages_arrive_once_with(Cut::Connections).await;
}

#[tokio::test]
async fn messages_arrive_once_after_the_program_ends_at_every_stage() {
    messages_arrive_once_with(Cut::Program).await;
}

#[tokio::test]
async fn a_damaged_message_is_reported_and_the_chat_goes_on() {
    let server = TestServer::start().await;
    let (mut ana, mut beto) = ana_and_beto(&server).await;
    let (ana_name, beto_name) = (ana.name.clone(), beto.name.clone());
    ana.write(&beto_name, "uno");
    beto.write(&ana_name, "dos");
    run_until(&mut ana, &mut beto, |ana, beto| {
        ana.all_delivered(&beto_name) && beto.all_delivered(&ana_name)
    })
    .await;

    ana.damage_next = true;
    ana.write(&beto_name, "dañado");
    // The new session is ready once it is no longer due.
    run_until(&mut ana, &mut beto, |_, beto| {
        let unreadable = Notice::Unreadable(ana_name.clone());
        let now = beto.now();
        let profile = beto.engine().profile();
        let due = profile.should_reset_session(&ana_name, now).unwrap();
        beto.notices.contains(&unreadable) && !due
    })
    .await;
    beto.write(&ana_name, "tres");
    ana.write(&beto_name, "cuatro");
    run_until(&mut ana, &mut beto, |ana, beto| {
        beto.all_delivered(&ana_name)
            && beto.texts(&ana_name, false).len() == 2
            && ana.texts(&beto_name, false).len() == 2
    })
    .await;
    assert_eq!(beto.texts(&ana_name, false), ["uno", "cuatro"]);
    assert_eq!(
        beto.notices
            .iter()
            .filter(|n| matches!(n, Notice::Unreadable(_)))
            .count(),
        1
    );

    // The one that was lost never looks delivered.
    let messages = ana.engine().profile().messages(&beto_name).unwrap();
    let damaged = messages.iter().find(|m| m.text.as_str() == "dañado");
    let delivery = damaged.unwrap().delivery;
    assert!(matches!(delivery, Some(Delivery::Sent { .. })));
}

#[tokio::test]
async fn the_fallback_key_changes_every_week() {
    let server = TestServer::start().await;
    let (mut ana, mut beto) = ana_and_beto(&server).await;
    let (ana_name, beto_name) = (ana.name.clone(), beto.name.clone());
    beto.ahead_ms = WEEK_MS + 1;
    let now = beto.now();
    assert!(beto.engine().profile().is_fallback_key_old(now).unwrap());
    beto.engine().tick(now).unwrap();
    run_until(&mut ana, &mut beto, |_, beto| {
        let now = beto.now();
        let profile = beto.engine().profile();
        !profile.is_fallback_key_old(now).unwrap() && !profile.needs_fallback_key().unwrap()
    })
    .await;
    ana.write(&beto_name, "hola");
    run_until(&mut ana, &mut beto, |_, beto| {
        beto.texts(&ana_name, false) == ["hola"]
    })
    .await;
}
