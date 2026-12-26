//! The engine of someone, driven by hand, with a real server.
#![allow(dead_code, reason = "each test file uses a different part")]

use std::{collections::HashMap, path::PathBuf, time::Duration};

use futures_util::{FutureExt, SinkExt, StreamExt};
use shsh_core::{
    contacts::Status,
    engine::{Action, Engine, Event, LinkId, Notice, Schedule},
    group_chat::GroupNews,
    profile::{Delivery, Profile},
};
use shsh_proto::{
    names::Username,
    transport::{ClientFrame, ClientMessage, ErrorCode},
};
use tempfile::TempDir;
use tokio::{net::TcpStream, time::sleep};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message};

use super::common::{PASSWORD, TestServer, now_ms};

pub const PATIENCE: Duration = Duration::from_secs(30);
pub type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Cut {
    /// Only the connections end.
    Connections,
    /// The program ends too, and only what reached the disk remains.
    Program,
}

pub struct Device {
    pub name: Username,
    pub engine: Option<Engine>,
    pub sockets: HashMap<LinkId, Socket>,
    pub address: String,
    /// Frames, in either direction, until the cut.
    pub cut: Option<(usize, Cut)>,
    /// Keeps what opens a group from reaching the server, with its connection.
    pub slow_openings: Option<Vec<(Socket, Vec<u8>)>>,
    /// Damages the next message on its way out.
    pub damage_next: bool,
    pub notices: Vec<Notice>,
    pub group_news: Vec<GroupNews>,
    /// Why the engine does not connect any more.
    pub refused: Option<ErrorCode>,
    /// Whether the server confirmed that it deleted the account.
    pub is_removed: bool,
    pub ahead_ms: u64,
    last_tick_ms: u64,
    pub folder: TempDir,
}

impl Device {
    pub fn new(name: &str, server: &TestServer) -> Self {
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
            slow_openings: None,
            damage_next: false,
            notices: Vec::new(),
            group_news: Vec::new(),
            refused: None,
            is_removed: false,
            ahead_ms: 0,
            last_tick_ms: 0,
            folder,
        }
    }

    pub fn path(&self) -> PathBuf {
        self.folder.path().join("profile.db")
    }

    pub fn engine(&mut self) -> &mut Engine {
        self.engine.as_mut().unwrap()
    }

    pub fn now(&self) -> u64 {
        now_ms() + self.ahead_ms
    }

    pub fn disconnect(&mut self) {
        let now = self.now();
        for (link, _) in self.sockets.drain().collect::<Vec<_>>() {
            self.engine().closed(link, now).unwrap();
        }
        // There is no need to really wait before connecting again.
        self.ahead_ms += 60_000;
    }

    /// Only what reached the disk remains.
    pub fn restart(&mut self) {
        self.engine = None;
        let profile = Profile::open(&self.path(), &PASSWORD.into()).unwrap();
        self.engine = Some(Engine::with_schedule(profile, Schedule::AT_ONCE));
    }

    /// Whether this frame gets through. If it does not, everything ends here.
    pub fn passes(&mut self) -> bool {
        match &mut self.cut {
            Some((0, cut)) => {
                let cut = *cut;
                self.cut = None;
                self.disconnect();
                if cut == Cut::Program {
                    self.restart();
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
    pub async fn step(&mut self) {
        let now = self.now();
        let is_due = self.engine().wake_at_ms().is_some_and(|at| at <= now);
        // The application does it every second, or when there is something to do.
        if is_due || self.sockets.is_empty() || now - self.last_tick_ms >= 1000 {
            self.last_tick_ms = now;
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
                    if let Some(slow) = &mut self.slow_openings
                        && let Ok(sent) = ClientFrame::decode(&frame)
                        && matches!(sent.message, ClientMessage::OpenGroup { .. })
                        && let Some(socket) = self.sockets.remove(&link)
                    {
                        slow.push((socket, frame));
                        continue;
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
        let mut is_idle = true;
        for link in links {
            let Some(socket) = self.sockets.get_mut(&link) else {
                continue;
            };
            let Some(message) = socket.next().now_or_never() else {
                continue;
            };
            is_idle = false;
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
        if is_idle {
            sleep(Duration::from_millis(1)).await;
        }
        while let Some(event) = self.engine().next_event() {
            match event {
                Event::Notice(notice) => self.notices.push(notice),
                Event::Refused(code) => self.refused = Some(code),
                Event::AccountRemoved => self.is_removed = true,
                Event::Group(_, news) => self.group_news.push(news),
                _ => {}
            }
        }
    }

    /// What it waits for, to explain why something did not happen.
    pub fn describe(&mut self) -> String {
        let now = self.now();
        let sockets = self.sockets.len();
        let engine = self.engine();
        let wake_in = engine.wake_at_ms().map(|at| at.saturating_sub(now));
        let mut text = format!("{sockets} connections, wakes in {wake_in:?} ms");
        let profile = engine.profile();
        let needs = profile.group_needs(now).unwrap();
        for (group, needs) in profile.groups().unwrap().iter().zip(needs) {
            let id = *group.chain.group();
            let pending = profile.pending_for_group(&id).unwrap().len();
            let messages = profile.group_messages(&id).unwrap();
            let messages: Vec<_> = messages
                .iter()
                .map(|m| (m.author.as_str(), m.text.as_str(), m.delivery))
                .collect();
            let last = messages.len().saturating_sub(6);
            text += &format!(
                "\n  revision {}, {pending} to write, waits for {:?}, sealed {}, {:?}, write {}, update {}, messages {}: {:?}",
                group.chain.revision(),
                group.waiting_for,
                group.has_sealed,
                needs.state,
                needs.write,
                needs.update,
                messages.len(),
                &messages[last..],
            );
        }
        text + &format!("\n  refused: {:?}", self.refused)
    }

    pub fn damage(&mut self, frame: &[u8]) -> Vec<u8> {
        let mut frame = ClientFrame::decode(frame).unwrap();
        if let ClientMessage::Write { sealed, .. } = &mut frame.message {
            let middle = sealed.len() / 2;
            sealed[middle] ^= 1;
            self.damage_next = false;
        }
        frame.encode().unwrap()
    }

    pub fn write(&mut self, to: &Username, text: &str) {
        let now = self.now();
        self.engine().send_text(to, text.into(), now).unwrap();
    }

    /// The texts of one side of a chat, in order.
    pub fn texts(&mut self, contact: &Username, mine: bool) -> Vec<String> {
        let messages = self.engine().profile().messages(contact).unwrap();
        messages
            .iter()
            .filter(|message| message.delivery.is_some() == mine)
            .map(|message| message.text.as_str().to_owned())
            .collect()
    }

    pub fn all_delivered(&mut self, contact: &Username) -> bool {
        let messages = self.engine().profile().messages(contact).unwrap();
        messages
            .iter()
            .all(|message| matches!(message.delivery, None | Some(Delivery::Delivered)))
    }

    pub fn has_accepted(&mut self, contact: &Username) -> bool {
        let contact = self.engine().profile().contact(contact);
        contact.is_ok_and(|contact| contact.status == Status::Accepted)
    }
}
