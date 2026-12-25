//! People who use the application with a real server.
#![allow(dead_code, reason = "each test file uses a different part")]

use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{Terminal, backend::TestBackend};
use shsh_client::{app::App, files::Files};
use shsh_server::{
    Server,
    clock::Clock,
    config::{Config, Limits},
};
use tempfile::TempDir;
use tokio::{net::TcpListener, time::timeout};

pub const PASSWORD: &str = "una clave de prueba";
const PATIENCE: Duration = Duration::from_secs(20);

pub struct TestServer {
    pub name: String,
    _folder: TempDir,
}

impl TestServer {
    pub async fn start() -> Self {
        let folder = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let name = listener.local_addr().unwrap().to_string();
        let config = Config {
            server_name: name.parse().unwrap(),
            database: folder.path().join("server.db"),
            secret_file: folder.path().join("names.key"),
            trusted_proxies: Vec::new(),
            limits: Limits::default(),
        };
        let server = Server::new(config, Clock::System).unwrap();
        tokio::spawn(server.run(listener, std::future::pending()));
        Self {
            name,
            _folder: folder,
        }
    }
}

pub struct Person {
    pub app: App,
    pub terminal: Terminal<TestBackend>,
    pub folder: TempDir,
}

impl Person {
    pub fn new(width: u16, height: u16) -> Self {
        let folder = tempfile::tempdir().unwrap();
        Self {
            app: open(&folder),
            terminal: Terminal::new(TestBackend::new(width, height)).unwrap(),
            folder,
        }
    }

    /// Registers someone, all through the interface.
    pub async fn registered(name: &str, server: &TestServer, (width, height): (u16, u16)) -> Self {
        let mut person = Self::new(width, height);
        person.press(KeyCode::Enter);
        person.write(&server.name);
        person.wait_for("nombre de usuario").await;
        person.write(name);
        person.write(PASSWORD);
        person.write(PASSWORD);
        person.wait_for("● conectado").await;
        person
    }

    /// Closes the application and opens it again.
    pub fn restart(&mut self) {
        // The database can be open only once, so the old one goes first.
        let elsewhere = tempfile::tempdir().unwrap();
        self.app = open(&elsewhere);
        self.app = open(&self.folder);
    }

    pub fn press(&mut self, key: KeyCode) {
        self.app.key(KeyEvent::new(key, KeyModifiers::NONE));
        self.settle();
    }

    pub fn control(&mut self, key: char) {
        let key = KeyEvent::new(KeyCode::Char(key), KeyModifiers::CONTROL);
        self.app.key(key);
        self.settle();
    }

    pub fn type_text(&mut self, text: &str) {
        for c in text.chars() {
            self.press(KeyCode::Char(c));
        }
    }

    /// Types a line and presses Enter.
    pub fn write(&mut self, text: &str) {
        self.type_text(text);
        self.press(KeyCode::Enter);
    }

    fn settle(&mut self) {
        while self.app.has_work() {
            self.app.work();
        }
    }

    pub fn screen(&mut self) -> String {
        self.terminal.draw(|frame| self.app.draw(frame)).unwrap();
        let buffer = self.terminal.backend().buffer();
        let width = usize::from(buffer.area.width);
        buffer
            .content()
            .chunks(width)
            .map(|row| {
                let row: String = row.iter().map(|cell| cell.symbol()).collect();
                row.trim_end().to_owned() + "\n"
            })
            .collect()
    }

    /// The screen without the borders and line breaks, to look for long texts.
    pub fn words(&mut self) -> String {
        let screen = self.screen();
        let clean = screen.replace(['│', '\n'], " ");
        clean.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    pub async fn wait_for(&mut self, text: &str) {
        let wait = async {
            while !self.words().contains(text) {
                let event = self.app.next_link_event().await;
                self.app.link_event(event);
            }
        };
        if timeout(PATIENCE, wait).await.is_err() {
            panic!("«{text}» did not appear:\n{}", self.screen());
        }
    }

    /// Processes what already arrived and a little more.
    pub async fn wait_a_moment(&mut self) {
        while let Ok(event) = timeout(Duration::from_millis(300), self.app.next_link_event()).await
        {
            self.app.link_event(event);
        }
    }
}

fn open(folder: &TempDir) -> App {
    App::new(Files::new(Some(folder.path().to_owned())).unwrap(), true)
}

/// Two people who added each other, with their chats open.
pub async fn ana_and_beto(server: &TestServer, size: (u16, u16)) -> (Person, Person) {
    let mut ana = Person::registered("ana", server, size).await;
    let mut beto = Person::registered("beto", server, size).await;
    // The keys of Beto may still be on their way to the server.
    beto.wait_a_moment().await;
    ana.write("/agregar beto");
    ana.wait_for("Solicitud enviada a beto").await;
    beto.wait_for("ana quiere hablar con vos").await;
    beto.press(KeyCode::Enter);
    beto.press(KeyCode::Down);
    beto.press(KeyCode::Enter);
    beto.wait_a_moment().await;
    ana.wait_for("beto aceptó tu solicitud").await;
    ana.press(KeyCode::Enter);
    (ana, beto)
}
