//! People who use the application with a real server.
#![allow(dead_code, reason = "each test file uses a different part")]

use std::{
    net::TcpListener,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{Terminal, backend::TestBackend};
use rusqlite::types::ValueRef;
use shsh_client::{app::App, files::Files};
use shsh_server::{
    Server,
    clock::Clock,
    config::{Config, Limits, Rate},
};
use tempfile::TempDir;
use tokio::{
    runtime::Runtime,
    time::{sleep, timeout},
};

pub const PASSWORD: &str = "una clave de prueba";
const PATIENCE: Duration = Duration::from_secs(20);
/// Longer than a slow machine takes to answer.
const A_MOMENT: Duration = Duration::from_secs(1);

pub struct TestServer {
    pub name: String,
    folder: TempDir,
    clock: Clock,
    /// It has its own threads, so that stopping it leaves nothing behind.
    runtime: Option<Runtime>,
}

impl TestServer {
    pub async fn start() -> Self {
        Self::start_with(Clock::System)
    }

    /// Its time only passes with [`Self::pass`].
    pub async fn start_with_manual_clock() -> Self {
        Self::start_with(Clock::manual(now_ms()))
    }

    pub fn pass(&self, time: Duration) {
        self.clock.advance(time);
    }

    /// How many rows a query counts in the database of the server.
    pub fn count(&self, query: &str) -> u32 {
        let path = self.folder.path().join("server.db");
        let connection = rusqlite::Connection::open(path).unwrap();
        connection.query_row(query, [], |row| row.get(0)).unwrap()
    }

    /// Makes the server deny that an account existed, and returns how many it forgot.
    pub fn forget_account(&self, username: &str) -> usize {
        let path = self.folder.path().join("server.db");
        let connection = rusqlite::Connection::open(path).unwrap();
        connection
            .pragma_update(None, "foreign_keys", true)
            .unwrap();
        connection
            .execute("DELETE FROM accounts WHERE username = ?1", [username])
            .unwrap()
    }

    /// Everything that a table has, one value after another.
    pub fn dump(&self, table: &str) -> Vec<u8> {
        self.values(table).concat()
    }

    /// The keys, signatures and identifiers of a table.
    pub fn blobs(&self, table: &str) -> Vec<Vec<u8>> {
        let mut values = self.values(table);
        values.retain(|value| value.len() >= 16);
        values
    }

    fn values(&self, table: &str) -> Vec<Vec<u8>> {
        let path = self.folder.path().join("server.db");
        let connection = rusqlite::Connection::open(path).unwrap();
        let mut statement = connection
            .prepare(&format!("SELECT * FROM {table}"))
            .unwrap();
        let columns = statement.column_count();
        let mut rows = statement.query([]).unwrap();
        let mut values = Vec::new();
        while let Some(row) = rows.next().unwrap() {
            values.extend(
                (0..columns).map(|column| match row.get_ref(column).unwrap() {
                    ValueRef::Text(value) | ValueRef::Blob(value) => value.to_vec(),
                    ValueRef::Integer(value) => value.to_string().into_bytes(),
                    ValueRef::Null | ValueRef::Real(_) => Vec::new(),
                }),
            );
        }
        values
    }

    fn start_with(clock: Clock) -> Self {
        let mut server = Self {
            clock,
            name: String::new(),
            folder: tempfile::tempdir().unwrap(),
            runtime: None,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        server.name = listener.local_addr().unwrap().to_string();
        server.run(listener);
        server
    }

    /// Cuts every connection, as if the machine had been turned off.
    pub fn stop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }

    /// Starts again with the same name and data.
    pub async fn start_again(&mut self) {
        let bind = async {
            loop {
                match TcpListener::bind(&self.name) {
                    Ok(listener) => break listener,
                    Err(_) => sleep(Duration::from_millis(50)).await,
                }
            }
        };
        let listener = timeout(PATIENCE, bind).await.unwrap();
        self.run(listener);
    }

    fn run(&mut self, listener: TcpListener) {
        // These tests connect far more often than people do.
        let plenty = Rate {
            burst: 10_000,
            period_secs: 1,
        };
        let config = Config {
            server_name: self.name.parse().unwrap(),
            database: self.folder.path().join("server.db"),
            secret_file: self.folder.path().join("names.key"),
            limits: Limits {
                new_connections: plenty,
                frames_per_connection: plenty,
                writes_per_mailbox: plenty,
                ..Limits::default()
            },
        };
        let server = Server::new(config, self.clock.clone()).unwrap();
        listener.set_nonblocking(true).unwrap();
        let runtime = Runtime::new().unwrap();
        runtime.spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            server.run(listener, std::future::pending()).await
        });
        self.runtime = Some(runtime);
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct Person {
    pub app: App,
    pub terminal: Terminal<TestBackend>,
    pub folder: TempDir,
    /// How far the clock of this person is ahead.
    ahead_ms: Arc<AtomicU64>,
}

impl Person {
    pub fn new(width: u16, height: u16) -> Self {
        let folder = tempfile::tempdir().unwrap();
        let ahead_ms = Arc::default();
        Self {
            app: open(&folder, &ahead_ms),
            terminal: Terminal::new(TestBackend::new(width, height)).unwrap(),
            folder,
            ahead_ms,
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
        self.close();
        self.app = open(&self.folder, &self.ahead_ms);
    }

    /// The database can be open only once, so this one has to go before another.
    pub fn close(&mut self) {
        let elsewhere = tempfile::tempdir().unwrap();
        self.app = open(&elsewhere, &self.ahead_ms);
    }

    /// Lets time pass without touching the keyboard.
    pub fn pass(&mut self, time: Duration) {
        self.sleep(time);
        self.app.tick();
    }

    /// Lets time pass without the application running, like a computer that sleeps.
    pub fn sleep(&mut self, time: Duration) {
        let ms = u64::try_from(time.as_millis()).unwrap();
        self.ahead_ms.fetch_add(ms, Ordering::SeqCst);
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

    /// Waits while the application of the other person also runs. What that person did can
    /// still need a connection, however long a slow machine takes to open it.
    pub async fn wait_with(&mut self, other: &mut Self, text: &str) {
        let wait = async {
            while !self.words().contains(text) {
                tokio::select! {
                    event = self.app.next_link_event() => self.app.link_event(event),
                    event = other.app.next_link_event() => other.app.link_event(event),
                }
            }
        };
        if timeout(PATIENCE, wait).await.is_err() {
            panic!("«{text}» did not appear:\n{}", self.screen());
        }
    }

    /// Waits until the server has everything that this person wrote. The first message
    /// needs a connection to the mailbox of the contact.
    pub async fn sent(&mut self) {
        let wait = async {
            while self.words().contains("… vos") {
                let event = self.app.next_link_event().await;
                self.app.link_event(event);
            }
        };
        if timeout(PATIENCE, wait).await.is_err() {
            panic!("it was not sent:\n{}", self.screen());
        }
    }

    /// Processes what already arrived and a little more.
    pub async fn wait_a_moment(&mut self) {
        while let Ok(event) = timeout(A_MOMENT, self.app.next_link_event()).await {
            self.app.link_event(event);
        }
    }
}

fn open(folder: &TempDir, ahead_ms: &Arc<AtomicU64>) -> App {
    let files = Files::new(Some(folder.path().to_owned())).unwrap();
    let ahead_ms = Arc::clone(ahead_ms);
    App::with_clock(files, true, move || {
        now_ms() + ahead_ms.load(Ordering::SeqCst)
    })
}

pub fn now_ms() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    u64::try_from(now.as_millis()).unwrap()
}

/// Two people who added each other, with their chats open.
pub async fn ana_and_beto(server: &TestServer, size: (u16, u16)) -> (Person, Person) {
    ana_and("beto", server, size).await
}

pub async fn ana_and(name: &str, server: &TestServer, size: (u16, u16)) -> (Person, Person) {
    let mut ana = Person::registered("ana", server, size).await;
    let mut beto = Person::registered(name, server, size).await;
    // Until the server has the keys of the other person, it says that they do not exist.
    let ask = async {
        while !ana.words().contains(&format!("Solicitud enviada a {name}")) {
            beto.wait_a_moment().await;
            ana.write(&format!("/agregar {name}"));
            ana.wait_a_moment().await;
        }
    };
    timeout(PATIENCE, ask).await.unwrap();
    beto.wait_with(&mut ana, "ana quiere hablar con vos").await;
    beto.press(KeyCode::Enter);
    beto.press(KeyCode::Down);
    beto.press(KeyCode::Enter);
    let accepted = format!("{name} aceptó tu solicitud");
    ana.wait_with(&mut beto, &accepted).await;
    beto.wait_a_moment().await;
    ana.press(KeyCode::Enter);
    (ana, beto)
}
