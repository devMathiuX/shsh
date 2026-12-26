//! What the application knows and how it reacts. It never reads the terminal itself, so
//! tests can drive it like a person would.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use secrecy::SecretString;
use shsh_core::{
    Error, MIN_PASSWORD_CHARS,
    contacts::{Contact, Status},
    display::sanitize,
    engine::{Action, Engine, Event, Fault, Notice, Schedule},
    passphrase::{self, WordList},
    profile::{Delivery, Profile},
    verification::VerificationCode,
};
use shsh_proto::{
    content::{MAX_TEXT_LEN, MessageId, Text},
    names::{ServerName, Username},
    transport::ErrorCode,
};
use tokio::time::{Instant, timeout};
use zeroize::Zeroizing;

use crate::{
    commands::{self, Command, Definition, show_expiry},
    files::Files,
    input::Input,
    net::{self, LinkEvent, Links, Owner, Reason},
    texts::{Language, Texts},
    tor::Tor,
};

/// The public server, for whoever does not have another one. Any other can be typed.
pub(crate) const DEFAULT_SERVER: &str = "shsh-chat.fly.dev";
const MAX_NAME_LEN: usize = 253;
const MAX_PASSWORD_LEN: usize = 1024;
/// How many lines a page key moves.
const PAGE: usize = 10;
/// Something that keeps failing must not use the whole processor.
const LEAST_WAIT: Duration = Duration::from_millis(50);

pub struct App {
    pub(crate) texts: Texts,
    pub(crate) color: bool,
    pub(crate) screen: Screen,
    /// The last thing worth telling. It stays until something else happens.
    pub(crate) notice: Option<String>,
    files: Files,
    links: Links,
    tor: Tor,
    pub(crate) work: Option<Work>,
    quit: bool,
    /// The time in milliseconds since 1970. Tests replace it.
    now_ms: Box<dyn Fn() -> u64>,
    last_use: LastUse,
    auto_lock: Duration,
}

/// Whether Tor starts before there is a server to connect to. A development build is often
/// used with a local server, which does not need it.
const PREPARES_TOR: bool = !cfg!(debug_assertions);

/// What [`App::next_link_event`] waits for.
pub enum NetworkEvent {
    Link(Owner, LinkEvent),
    /// It is time to connect or to write something.
    Wake,
}

/// When the keyboard was last used.
///
/// One clock can stop while the computer sleeps and the other can be set back, so the
/// one that moved more counts.
struct LastUse {
    at: Instant,
    at_ms: u64,
}

pub(crate) enum Screen {
    Setup(Setup),
    Unlock(Input),
    Chats(Box<Chats>),
}

pub(crate) struct Setup {
    pub step: Step,
    pub input: Input,
    pub language: usize,
    pub suggestion: Zeroizing<String>,
    /// What the screen waits for, as the identifier of a text.
    pub waiting: Option<&'static str>,
    pub server: Option<ServerName>,
    username: Option<Username>,
    password: Zeroizing<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Language,
    Server,
    Username,
    Password,
    Repeat,
}

/// Something slow, done after drawing that it is under way.
pub(crate) enum Work {
    Create,
    Open(SecretString),
    /// Checks the password before something that cannot be undone.
    Check(Danger, SecretString),
}

/// What needs the password and a word, because there is no way back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Danger {
    DeleteAll,
    DeleteAccount,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Network {
    Connecting,
    Online,
    /// It connects again on its own.
    Reconnecting,
    /// Trying again would not help.
    Offline,
}

pub(crate) struct Chats {
    pub engine: Engine,
    pub network: Network,
    /// What was said about losing the connection, to take it back later.
    offline_notice: Option<String>,
    pub contacts: Vec<Contact>,
    pub selected: usize,
    pub open: Option<OpenChat>,
    pub input: Input,
    pub menu: usize,
    pub popup: Option<Popup>,
}

/// What to do with a request. Nothing is chosen at first, so that typing or pressing
/// Enter twice does not accept someone by accident.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    Accept,
    Reject,
}

pub(crate) struct OpenChat {
    pub contact: Contact,
    pub answer: Option<Answer>,
    pub messages: Vec<ShownMessage>,
    /// Lines hidden below the visible ones. Drawing limits it to what exists.
    pub scroll: usize,
}

pub(crate) struct ShownMessage {
    pub number: u64,
    id: MessageId,
    /// `None` if the contact wrote it.
    pub mark: Option<Mark>,
    pub sent_at_ms: u64,
    /// Already safe to show.
    pub text: Zeroizing<String>,
}

/// What is known about a message that was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mark {
    Pending,
    Sent,
    Delivered,
    /// Sent so long ago that it may have expired.
    Overdue,
    Failed,
}

impl Mark {
    fn new(delivery: Delivery, now_ms: u64) -> Self {
        match delivery {
            Delivery::Pending => Self::Pending,
            Delivery::Sent { .. } if delivery.is_overdue(now_ms) => Self::Overdue,
            Delivery::Sent { .. } => Self::Sent,
            Delivery::Delivered => Self::Delivered,
            Delivery::Failed => Self::Failed,
        }
    }
}

pub(crate) enum Popup {
    Help {
        /// First line shown. Drawing limits it to what exists.
        scroll: usize,
    },
    Verify {
        contact: Username,
        code: VerificationCode,
    },
    Clear(Username),
    Danger {
        what: Danger,
        /// What was given in the first step.
        password: Option<Zeroizing<String>>,
        input: Input,
    },
    /// The account cannot be deleted from the server now.
    LeaveOffline,
    /// The account is being deleted.
    Leaving,
}

impl App {
    pub fn new(files: Files, color: bool) -> Self {
        let app = Self::with_clock(files, color, system_now_ms);
        // While the person types the name of a server or a password. Before choosing a
        // language, nothing is created.
        if !matches!(&app.screen, Screen::Setup(setup) if setup.step == Step::Language) {
            app.prepare_tor();
        }
        app
    }

    pub fn with_clock(files: Files, color: bool, now_ms: impl Fn() -> u64 + 'static) -> Self {
        let language = files.language();
        let screen = if files.has_profile() {
            Screen::Unlock(Input::new(MAX_PASSWORD_LEN))
        } else {
            Screen::Setup(Setup::new(match language {
                Some(_) => Step::Server,
                None => Step::Language,
            }))
        };
        Self {
            texts: Texts::new(language.unwrap_or_default()),
            color,
            screen,
            notice: None,
            auto_lock: Duration::from_secs(files.auto_lock_minutes() * 60),
            tor: Tor::new(files.tor()),
            files,
            links: Links::default(),
            work: None,
            quit: false,
            last_use: LastUse {
                at: Instant::now(),
                at_ms: now_ms(),
            },
            now_ms: Box::new(now_ms),
        }
    }

    /// Why the application cannot go on when the Tor network no longer accepts it.
    pub fn old_tor(&self) -> String {
        self.texts.get("error-tor-old")
    }

    pub fn should_quit(&self) -> bool {
        self.quit
    }

    /// Whether [`Self::work`] has something to do. Draw first: it can take a second.
    pub fn has_work(&self) -> bool {
        self.work.is_some()
    }

    pub fn work(&mut self) {
        match self.work.take() {
            Some(Work::Create) => self.create_profile(),
            Some(Work::Open(password)) => self.open_profile(&password),
            Some(Work::Check(what, password)) => self.go_through(what, &password),
            None => {}
        }
    }

    /// Waits for the network, or for the moment to do something with it.
    pub async fn next_link_event(&mut self) -> NetworkEvent {
        let wake_at_ms = match &self.screen {
            Screen::Chats(chats) => chats.engine.wake_at_ms(),
            _ => None,
        };
        let event = self.links.next();
        let Some(wake_at_ms) = wake_at_ms else {
            let (owner, event) = event.await;
            return NetworkEvent::Link(owner, event);
        };
        let wait = Duration::from_millis(wake_at_ms.saturating_sub((self.now_ms)()));
        match timeout(wait.max(LEAST_WAIT), event).await {
            Ok((owner, event)) => NetworkEvent::Link(owner, event),
            Err(_) => NetworkEvent::Wake,
        }
    }

    pub fn tick(&mut self) {
        if self.lock_if_idle() {
            return;
        }
        let now_ms = (self.now_ms)();
        if let Screen::Chats(chats) = &mut self.screen {
            let result = chats.engine.tick(now_ms);
            self.finish(result);
        }
    }

    // Locking.

    /// Forgets the keys and the messages, and closes the connections. Whatever arrives
    /// waits in the server, because nothing acknowledges it.
    fn lock(&mut self) {
        self.links.close_all();
        self.close_tor();
        self.work = None;
        // Leaving the screen closes the database and wipes what was open.
        self.screen = Screen::Unlock(Input::new(MAX_PASSWORD_LEN));
        self.notice = Some(self.texts.get("notice-locked"));
    }

    fn prepare_tor(&self) {
        if PREPARES_TOR {
            self.tor.prepare();
        }
    }

    /// Ends every circuit. The next connection starts Tor again.
    fn close_tor(&mut self) {
        self.tor.close();
        self.tor = Tor::new(self.files.tor());
    }

    fn lock_if_idle(&mut self) -> bool {
        let used = &self.last_use;
        let idle = (self.now_ms)().saturating_sub(used.at_ms);
        let idle = used.at.elapsed().max(Duration::from_millis(idle));
        if idle < self.auto_lock {
            return false;
        }
        match &mut self.screen {
            Screen::Chats(_) => {
                self.lock();
                true
            }
            // A password that was typed and left there would open it for anyone.
            Screen::Unlock(input) => {
                input.clear();
                false
            }
            Screen::Setup(_) => false,
        }
    }

    /// Returns whether the application locked instead, so that what was typed after
    /// waking up a computer does not reach a chat.
    fn used(&mut self) -> bool {
        let locked = self.lock_if_idle();
        self.last_use = LastUse {
            at: Instant::now(),
            at_ms: (self.now_ms)(),
        };
        locked
    }

    // The keyboard.

    pub fn key(&mut self, key: KeyEvent) {
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        if control && key.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        if self.used() {
            return;
        }
        match &self.screen {
            Screen::Setup(setup) if setup.waiting.is_some() => {
                if key.code == KeyCode::Esc && self.work.is_none() {
                    self.stop_waiting();
                }
            }
            Screen::Setup(_) => self.setup_key(key, control),
            Screen::Unlock(_) if self.work.is_some() => {}
            Screen::Unlock(_) => self.unlock_key(key),
            Screen::Chats(_) if self.work.is_some() => {}
            Screen::Chats(_) => self.chats_key(key),
        }
    }

    pub fn paste(&mut self, text: &str) {
        if self.used() || self.work.is_some() {
            return;
        }
        match &mut self.screen {
            Screen::Setup(setup) if setup.waiting.is_none() => setup.input.insert(text),
            Screen::Setup(_) => {}
            Screen::Unlock(input) => input.insert(text),
            Screen::Chats(chats) => {
                if let Some(Popup::Danger { input, .. }) = &mut chats.popup {
                    input.insert(text);
                } else if chats.popup.is_none() && chats.can_type(text) {
                    chats.input.insert(text);
                    chats.menu = 0;
                }
            }
        }
    }

    fn setup_key(&mut self, key: KeyEvent, control: bool) {
        let Screen::Setup(setup) = &mut self.screen else {
            return;
        };
        match (setup.step, key.code) {
            (Step::Language, KeyCode::Up | KeyCode::Down) => {
                setup.language = (setup.language + 1) % Language::ALL.len();
                self.texts = Texts::new(Language::ALL[setup.language]);
            }
            (Step::Password, KeyCode::Tab) => {
                let phrase = setup.suggestion.clone();
                setup.input.set(&phrase);
            }
            (Step::Password, KeyCode::Char('n')) if control => self.suggest_password(),
            (_, KeyCode::Enter) => self.setup_enter(),
            (_, KeyCode::Esc) => {
                self.notice = None;
                let previous = match setup.step {
                    Step::Language | Step::Server => Step::Language,
                    Step::Username => Step::Server,
                    Step::Password => Step::Username,
                    Step::Repeat => Step::Password,
                };
                self.go_to(previous);
            }
            (Step::Language, _) => {}
            _ => edit(&mut setup.input, key),
        }
    }

    fn setup_enter(&mut self) {
        let Screen::Setup(setup) = &mut self.screen else {
            return;
        };
        self.notice = None;
        let typed = match (setup.step, setup.input.as_str().trim()) {
            (Step::Server, "") => DEFAULT_SERVER,
            (_, typed) => typed,
        };
        let mistake = match setup.step {
            Step::Language => {
                // It can be chosen again later, so a failure does not stop anything.
                let _ = self.files.save_language(self.texts.language());
                self.prepare_tor();
                self.go_to(Step::Server);
                return;
            }
            Step::Server => match typed.parse::<ServerName>() {
                Ok(server) => {
                    // Nothing is created until there is a server that answers.
                    self.links.open(None, &server, &self.tor);
                    setup.server = Some(server);
                    setup.waiting = Some("setup-connecting");
                    return;
                }
                Err(_) => "error-server-name",
            },
            Step::Username => match typed.parse::<Username>() {
                Ok(username) => {
                    setup.username = Some(username);
                    self.go_to(Step::Password);
                    return;
                }
                Err(_) => "error-username",
            },
            Step::Password => {
                if setup.input.as_str().chars().count() >= MIN_PASSWORD_CHARS {
                    setup.password = Zeroizing::new(setup.input.as_str().to_owned());
                    self.go_to(Step::Repeat);
                    return;
                }
                "error-password-short"
            }
            Step::Repeat => {
                if setup.input.as_str() == setup.password.as_str() {
                    setup.input.clear();
                    setup.waiting = Some("setup-creating");
                    self.work = Some(Work::Create);
                    return;
                }
                self.go_to(Step::Password);
                "error-password-different"
            }
        };
        self.notice = Some(self.texts.get(mistake));
    }

    fn go_to(&mut self, step: Step) {
        if let Screen::Setup(setup) = &mut self.screen {
            setup.step = step;
            setup.waiting = None;
            setup.input = Input::new(match step {
                Step::Password | Step::Repeat => MAX_PASSWORD_LEN,
                _ => MAX_NAME_LEN,
            });
            match step {
                Step::Server => {
                    if let Some(server) = &setup.server {
                        setup.input.insert(server.as_str());
                    }
                }
                Step::Password => self.suggest_password(),
                _ => {}
            }
        }
    }

    fn suggest_password(&mut self) {
        if let Screen::Setup(setup) = &mut self.screen {
            let list = match self.texts.language() {
                Language::Es => WordList::Spanish,
                Language::En => WordList::English,
            };
            // Without a suggestion, people can still choose their own.
            setup.suggestion = passphrase::suggest(list).unwrap_or_default();
        }
    }

    fn stop_waiting(&mut self) {
        self.links.close_all();
        self.go_to(Step::Server);
    }

    fn unlock_key(&mut self, key: KeyEvent) {
        let Screen::Unlock(input) = &mut self.screen else {
            return;
        };
        // After locking, it was closed.
        if PREPARES_TOR && input.is_empty() {
            self.tor.prepare();
        }
        if key.code == KeyCode::Enter {
            self.notice = None;
            self.work = Some(Work::Open(input.as_str().into()));
            input.clear();
        } else {
            edit(input, key);
        }
    }

    // Opening the profile.

    fn create_profile(&mut self) {
        let Screen::Setup(setup) = &mut self.screen else {
            return;
        };
        let (Some(server), Some(username)) = (setup.server.clone(), setup.username.clone()) else {
            return;
        };
        let password = SecretString::from(setup.password.as_str());
        let created = self
            .files
            .create_folder()
            .map_err(Error::from)
            .and_then(|()| Profile::create(&self.files.profile(), &password, server, username));
        match created {
            Ok(profile) => self.enter(profile),
            Err(error) => {
                self.go_to(Step::Password);
                self.report(&error);
            }
        }
    }

    fn open_profile(&mut self, password: &SecretString) {
        match Profile::open(&self.files.profile(), password) {
            Ok(profile) => self.enter(profile),
            Err(error) => self.report(&error),
        }
    }

    fn enter(&mut self, mut profile: Profile) {
        // What expired while it was closed goes away before anything is shown.
        let ready = profile
            .delete_expired((self.now_ms)())
            .and_then(|_| profile.is_leaving());
        let leaving = match ready {
            Ok(leaving) => leaving,
            Err(error) => return self.report(&error),
        };
        self.notice = None;
        let schedule = if net::is_local(profile.server()) {
            Schedule::AT_ONCE
        } else {
            Schedule::default()
        };
        self.screen = Screen::Chats(Box::new(Chats {
            engine: Engine::with_schedule(profile, schedule),
            network: Network::Connecting,
            offline_notice: None,
            contacts: Vec::new(),
            selected: 0,
            open: None,
            input: Input::new(MAX_TEXT_LEN),
            menu: 0,
            popup: leaving.then_some(Popup::Leaving),
        }));
        self.refresh_contacts();
        self.tick();
    }

    /// Someone else has the name. Nothing was registered, so it starts over.
    fn choose_another_name(&mut self) {
        let Screen::Chats(chats) = &mut self.screen else {
            return;
        };
        let server = chats.engine.profile().server().clone();
        self.links.close_all();
        let mut setup = Setup::new(Step::Username);
        setup.server = Some(server);
        // Leaving the screen closes the database, which has to happen first.
        self.screen = Screen::Setup(setup);
        self.notice = Some(self.texts.get("error-username-taken"));
        if self.files.delete_profile().is_err() {
            self.notice = Some(self.texts.get("error-local"));
        }
    }

    // Chats.

    fn chats_key(&mut self, key: KeyEvent) {
        let Screen::Chats(chats) = &mut self.screen else {
            return;
        };
        if chats.popup.is_some() {
            self.popup_key(key);
            return;
        }
        let menu = commands::matching(chats.input.as_str());
        if !menu.is_empty() {
            let chosen = menu[chats.menu.min(menu.len() - 1)];
            match key.code {
                KeyCode::Up => chats.menu = chats.menu.checked_sub(1).unwrap_or(menu.len() - 1),
                KeyCode::Down => chats.menu = (chats.menu + 1) % menu.len(),
                KeyCode::Tab | KeyCode::Enter => self.choose(chosen, key.code == KeyCode::Enter),
                KeyCode::Esc => chats.input.clear(),
                _ => {
                    edit(&mut chats.input, key);
                    chats.menu = 0;
                }
            }
            return;
        }

        let empty = chats.input.is_empty();
        let ignored = match key.code {
            KeyCode::Char(c) => !chats.can_type(c.encode_utf8(&mut [0; 4])),
            _ => false,
        };
        match (key.code, &mut chats.open) {
            (KeyCode::Enter, _) if !empty => self.submit(),
            (KeyCode::Enter, None) => self.open_selected(),
            (KeyCode::Esc, _) if !empty => chats.input.clear(),
            (KeyCode::Esc, Some(_)) => {
                chats.open = None;
                self.notice = None;
            }
            (KeyCode::Up, None) => chats.selected = chats.selected.saturating_sub(1),
            (KeyCode::Down, None) => {
                let last = chats.contacts.len().saturating_sub(1);
                chats.selected = (chats.selected + 1).min(last);
            }
            (KeyCode::Up | KeyCode::Down, Some(chat))
                if chat.contact.status == Status::RequestReceived =>
            {
                chat.answer = Some(match (key.code, chat.answer) {
                    (_, Some(Answer::Accept)) | (KeyCode::Up, None) => Answer::Reject,
                    _ => Answer::Accept,
                });
            }
            (KeyCode::Enter, Some(chat)) => {
                let contact = chat.contact.username.clone();
                if chat.contact.status == Status::RequestReceived {
                    match chat.answer {
                        Some(Answer::Accept) => self.accept(&contact),
                        Some(Answer::Reject) => self.reject(&contact),
                        None => {}
                    }
                }
            }
            (KeyCode::Up, Some(chat)) => chat.scroll += 1,
            (KeyCode::Down, Some(chat)) => chat.scroll = chat.scroll.saturating_sub(1),
            (KeyCode::PageUp, Some(chat)) => chat.scroll += PAGE,
            (KeyCode::PageDown, Some(chat)) => chat.scroll = chat.scroll.saturating_sub(PAGE),
            _ if ignored => {}
            _ => edit(&mut chats.input, key),
        }
    }

    fn popup_key(&mut self, key: KeyEvent) {
        let Screen::Chats(chats) = &mut self.screen else {
            return;
        };
        let popup = chats.popup.take();
        let yes = matches!(key.code, KeyCode::Char('s' | 'S' | 'y' | 'Y'));
        match (popup, key.code) {
            (Some(Popup::Leaving), _) => {
                chats.popup = Some(Popup::Leaving);
                if yes && chats.engine.is_online() {
                    let result = chats.engine.leave_now((self.now_ms)());
                    self.finish(result);
                } else if yes {
                    self.delete_files("notice-files-deleted");
                }
            }
            (_, KeyCode::Esc) | (Some(Popup::Help { .. }), KeyCode::Enter) => {}
            (Some(Popup::Verify { contact, code }), KeyCode::Char('c' | 'C')) => {
                let result = chats.engine.confirm_code(&contact, &code, (self.now_ms)());
                if result.is_ok() {
                    self.notice = Some(self.about("notice-verified", &contact));
                }
                self.finish(result);
            }
            (Some(Popup::Help { scroll }), key) => {
                let scroll = match key {
                    KeyCode::Up => scroll.saturating_sub(1),
                    KeyCode::Down => scroll + 1,
                    KeyCode::PageUp => scroll.saturating_sub(PAGE),
                    KeyCode::PageDown => scroll + PAGE,
                    _ => scroll,
                };
                chats.popup = Some(Popup::Help { scroll });
            }
            (Some(Popup::Clear(contact)), _) if yes => {
                let result = chats.engine.clear_chat(&contact, (self.now_ms)());
                self.finish(result);
            }
            (Some(Popup::LeaveOffline), _) if yes => self.delete_files("notice-files-deleted"),
            (
                Some(Popup::Danger {
                    what,
                    password,
                    mut input,
                }),
                KeyCode::Enter,
            ) => {
                let Some(password) = password else {
                    let password = Some(Zeroizing::new(input.as_str().to_owned()));
                    input.clear();
                    chats.popup = Some(Popup::Danger {
                        what,
                        password,
                        input,
                    });
                    return;
                };
                if input.as_str().trim() == self.texts.get("danger-word") {
                    self.work = Some(Work::Check(what, password.as_str().into()));
                } else {
                    self.notice = Some(self.texts.get("error-word"));
                }
            }
            (mut popup, _) => {
                if let Some(Popup::Danger { input, .. }) = &mut popup {
                    edit(input, key);
                }
                chats.popup = popup;
            }
        }
    }

    /// Does something that cannot be undone, if the password is right.
    fn go_through(&mut self, what: Danger, password: &SecretString) {
        let now_ms = (self.now_ms)();
        let Screen::Chats(chats) = &mut self.screen else {
            return;
        };
        if let Err(error) = chats.engine.profile().check_password(password) {
            return self.report(&error);
        }
        let result = match what {
            Danger::DeleteAll => chats.engine.clear_every_chat(now_ms).map(|only_here| {
                let only_here = only_here.to_string();
                self.notice = Some(self.texts.with("notice-all-deleted", "count", &only_here));
            }),
            Danger::DeleteAccount if chats.engine.is_online() => {
                chats.open = None;
                chats.popup = Some(Popup::Leaving);
                chats.engine.leave(now_ms)
            }
            Danger::DeleteAccount => {
                chats.popup = Some(Popup::LeaveOffline);
                Ok(())
            }
        };
        self.finish(result);
    }

    /// Destroys everything on this device and goes back to the start.
    fn delete_files(&mut self, notice: &str) {
        self.links.close_all();
        // Windows does not delete files that are in use.
        self.tor.close_and_wait();
        self.close_tor();
        let start = Screen::Setup(Setup::new(Step::Language));
        if let Screen::Chats(chats) = std::mem::replace(&mut self.screen, start) {
            // The files go away in any case, so a failure here changes nothing.
            let _ = chats.engine.into_profile().destroy();
        }
        let deleted = self.files.delete_everything();
        self.notice = Some(self.texts.get(match deleted {
            Ok(()) => notice,
            Err(_) => "error-delete-files",
        }));
        self.auto_lock = Duration::from_secs(self.files.auto_lock_minutes() * 60);
    }

    /// Runs the command highlighted in the menu, or completes it to add its argument.
    fn choose(&mut self, command: &Definition, run: bool) {
        let name = command.name(self.texts.language());
        if let Screen::Chats(chats) = &mut self.screen {
            chats.input.set(name);
            chats.menu = 0;
            if command.argument.is_some() {
                chats.input.insert(" ");
            } else if run {
                self.submit();
            }
        }
    }

    fn submit(&mut self) {
        let Screen::Chats(chats) = &mut self.screen else {
            return;
        };
        self.notice = None;
        if chats.input.as_str().starts_with('/') {
            match commands::parse(chats.input.as_str()) {
                Ok(command) => {
                    chats.input.clear();
                    self.run(command);
                }
                Err(mistake) => self.notice = Some(self.texts.get(mistake)),
            }
            return;
        }
        let Some(chat) = &mut chats.open else {
            return;
        };
        if chats.input.as_str().trim().is_empty() {
            return;
        }
        let contact = chat.contact.username.clone();
        chat.scroll = 0;
        let text = Text::from(chats.input.as_str());
        let result = chats.engine.send_text(&contact, text, (self.now_ms)());
        if result.is_ok() {
            chats.input.clear();
        }
        self.finish(result);
    }

    fn run(&mut self, command: Command) {
        let Screen::Chats(chats) = &mut self.screen else {
            return;
        };
        let open = chats.open.as_ref().map(|chat| chat.contact.clone());
        match command {
            Command::Quit => self.quit = true,
            Command::Lock => self.lock(),
            Command::AutoLock(minutes) => {
                self.notice = Some(match self.files.save_auto_lock_minutes(minutes) {
                    Ok(()) => {
                        self.auto_lock = Duration::from_secs(minutes * 60);
                        let minutes = minutes.to_string();
                        self.texts.with("notice-auto-lock", "minutes", &minutes)
                    }
                    Err(_) => self.texts.get("error-local"),
                });
            }
            Command::Help => chats.popup = Some(Popup::Help { scroll: 0 }),
            Command::Language(language) => {
                self.texts = Texts::new(language);
                self.notice = Some(self.texts.get(match self.files.save_language(language) {
                    Ok(()) => "notice-language",
                    Err(_) => "error-local",
                }));
            }
            Command::Add(username) => {
                let result = chats.engine.add_contact(&username, (self.now_ms)());
                self.finish(result);
            }
            Command::DeleteAll | Command::DeleteAccount => {
                chats.popup = Some(Popup::Danger {
                    what: match command {
                        Command::DeleteAll => Danger::DeleteAll,
                        _ => Danger::DeleteAccount,
                    },
                    password: None,
                    input: Input::new(MAX_PASSWORD_LEN),
                });
            }
            Command::Verify
            | Command::Block
            | Command::Unblock
            | Command::Delete(_)
            | Command::Clear
            | Command::Expire(_)
            | Command::Temporary => {
                let Some(contact) = open else {
                    self.notice = Some(self.texts.get("error-need-chat"));
                    return;
                };
                self.run_on_contact(&command, &contact.username);
            }
        }
    }

    fn run_on_contact(&mut self, command: &Command, contact: &Username) {
        let now_ms = (self.now_ms)();
        let Screen::Chats(chats) = &mut self.screen else {
            return;
        };
        let result = match command {
            Command::Delete(number) => {
                let messages = chats.open.iter().flat_map(|chat| &chat.messages);
                let Some(id) = messages
                    .into_iter()
                    .find(|m| m.number == *number)
                    .map(|m| m.id)
                else {
                    self.notice = Some(self.texts.get("error-no-message"));
                    return;
                };
                chats.engine.delete_message(contact, &id, now_ms)
            }
            Command::Clear => {
                chats.popup = Some(Popup::Clear(contact.clone()));
                Ok(())
            }
            Command::Expire(secs) => chats.engine.set_expiry(contact, *secs, now_ms),
            Command::Temporary => {
                let enabled = chats.open.as_ref().is_some_and(|c| c.contact.temporary);
                chats.engine.set_temporary(contact, !enabled, now_ms)
            }
            Command::Verify => chats
                .engine
                .profile()
                .verification_code(contact)
                .map(|code| {
                    chats.popup = Some(Popup::Verify {
                        contact: contact.clone(),
                        code,
                    });
                }),
            Command::Block => chats.engine.profile().set_blocked(contact, true),
            _ => chats.engine.profile().set_blocked(contact, false),
        };
        if result.is_ok() && matches!(command, Command::Block | Command::Unblock) {
            let id = match command {
                Command::Block => "notice-blocked",
                _ => "notice-unblocked",
            };
            self.notice = Some(self.about(id, contact));
        }
        self.finish(result);
        self.refresh_contacts();
    }

    fn accept(&mut self, contact: &Username) {
        if let Screen::Chats(chats) = &mut self.screen {
            let result = chats.engine.accept_contact(contact, (self.now_ms)());
            self.finish(result);
        }
    }

    fn reject(&mut self, contact: &Username) {
        if let Screen::Chats(chats) = &mut self.screen {
            let result = chats.engine.profile().reject_contact(contact);
            chats.open = None;
            self.finish(result);
            self.refresh_contacts();
        }
    }

    fn open_selected(&mut self) {
        let Screen::Chats(chats) = &mut self.screen else {
            return;
        };
        if let Some(contact) = chats.contacts.get(chats.selected) {
            chats.open = Some(OpenChat {
                contact: contact.clone(),
                answer: None,
                messages: Vec::new(),
                scroll: 0,
            });
            self.notice = None;
            self.refresh_messages();
        }
    }

    // The network.

    pub fn link_event(&mut self, event: NetworkEvent) {
        let NetworkEvent::Link(owner, event) = event else {
            return self.tick();
        };
        let now_ms = (self.now_ms)();
        let chats = match &mut self.screen {
            Screen::Setup(_) => return self.setup_link_event(&event),
            Screen::Unlock(_) => return,
            Screen::Chats(chats) => chats,
        };
        let Some(link) = owner else {
            return;
        };
        match event {
            LinkEvent::Connected => {
                let result = chats.engine.opened(link, now_ms);
                self.finish(result);
            }
            LinkEvent::Frame(bytes) => match chats.engine.receive(link, &bytes, now_ms) {
                Ok(()) => self.finish(Ok(())),
                Err(Fault::Local(error)) => {
                    self.finish(Err(error));
                    self.note_loss("error-local");
                }
                Err(Fault::Protocol) => {
                    self.finish(Ok(()));
                    self.note_loss("error-protocol");
                }
            },
            LinkEvent::Closed(reason) => {
                self.links.close(owner);
                let result = chats.engine.closed(link, now_ms);
                self.finish(result);
                self.note_loss(explain(reason));
            }
        }
    }

    /// The first connection only checks that the server exists.
    fn setup_link_event(&mut self, event: &LinkEvent) {
        self.links.close_all();
        match event {
            LinkEvent::Connected => self.go_to(Step::Username),
            LinkEvent::Closed(reason) => {
                self.go_to(Step::Server);
                self.notice = Some(self.texts.get(explain(*reason)));
            }
            LinkEvent::Frame(_) => {}
        }
    }

    /// Says why a connection ended, if there is no other left. The engine opens it again.
    fn note_loss(&mut self, reason: &str) {
        if let Screen::Chats(chats) = &mut self.screen
            && matches!(chats.network, Network::Connecting | Network::Online)
            && !chats.engine.is_online()
        {
            // Only once, because each failed attempt would cover whatever is being said.
            self.go_offline(reason, Network::Reconnecting);
        }
    }

    fn go_offline(&mut self, reason: &str, network: Network) {
        if let Screen::Chats(chats) = &mut self.screen {
            let notice = self.texts.get(reason);
            chats.offline_notice = Some(notice.clone());
            self.notice = Some(notice);
            chats.network = network;
        }
    }

    /// Takes what an operation left in the engine: things to do, events and maybe an error.
    fn finish(&mut self, result: Result<(), Error>) {
        if let Err(error) = result {
            self.report(&error);
        }
        loop {
            let Screen::Chats(chats) = &mut self.screen else {
                return;
            };
            while let Some(action) = chats.engine.next_action() {
                match action {
                    Action::Open(link) => {
                        let server = chats.engine.profile().server();
                        self.links.open(Some(link), server, &self.tor);
                    }
                    Action::Send(link, frame) => self.links.send(Some(link), frame),
                    Action::Close(link) => self.links.close(Some(link)),
                }
            }
            let Some(event) = chats.engine.next_event() else {
                return;
            };
            match event {
                Event::Online => {
                    chats.network = Network::Online;
                    let notice = chats.offline_notice.take();
                    if notice.is_some() && notice == self.notice {
                        self.notice = None;
                    }
                }
                Event::ContactsChanged => self.refresh_contacts(),
                Event::MessagesChanged(username) => {
                    let open = chats.open.as_ref().map(|chat| &chat.contact.username);
                    if open == Some(&username) {
                        self.refresh_messages();
                    }
                    self.refresh_contacts();
                }
                // The interface does not show groups yet.
                Event::GroupsChanged
                | Event::GroupMessagesChanged(_)
                | Event::Group(..)
                | Event::GroupMissed(_)
                | Event::Invited(_)
                | Event::InvitationDeclined(_) => {}
                Event::AccountRemoved => {
                    self.delete_files("notice-account-deleted");
                    return;
                }
                Event::Notice(notice) => self.notice = Some(self.describe(&notice)),
                Event::Trouble(code) => self.note_loss(match code {
                    ErrorCode::Malformed => "error-protocol",
                    ErrorCode::RateLimited => "notice-too-many-requests",
                    _ => "error-server",
                }),
                Event::Refused(ErrorCode::UsernameUnavailable) => {
                    self.choose_another_name();
                    return;
                }
                Event::Refused(code) => {
                    let reason = match code {
                        ErrorCode::UnsupportedVersion => "error-update",
                        ErrorCode::SessionReplaced => "error-replaced",
                        _ => "error-access",
                    };
                    self.go_offline(reason, Network::Offline);
                }
            }
        }
    }

    fn refresh_contacts(&mut self) {
        let Screen::Chats(chats) = &mut self.screen else {
            return;
        };
        let contacts = match chats.engine.profile().contacts() {
            Ok(contacts) => contacts,
            Err(error) => return self.report(&error),
        };
        if let Some(chat) = &mut chats.open
            && let Some(contact) = contacts
                .iter()
                .find(|contact| contact.username == chat.contact.username)
        {
            chat.contact = contact.clone();
        }
        chats.contacts = contacts
            .into_iter()
            .filter(|contact| contact.status != Status::Rejected)
            .collect();
        chats.selected = chats.selected.min(chats.contacts.len().saturating_sub(1));
    }

    fn refresh_messages(&mut self) {
        let now_ms = (self.now_ms)();
        let Screen::Chats(chats) = &mut self.screen else {
            return;
        };
        let Some(chat) = &mut chats.open else {
            return;
        };
        let profile = chats.engine.profile();
        let username = &chat.contact.username;
        let result = profile
            .mark_read(username)
            .and_then(|()| profile.messages(username));
        match result {
            Ok(messages) => {
                chat.messages = messages
                    .into_iter()
                    .map(|message| ShownMessage {
                        number: message.number,
                        id: message.id,
                        mark: message.delivery.map(|delivery| Mark::new(delivery, now_ms)),
                        sent_at_ms: message.sent_at_ms,
                        text: Zeroizing::new(sanitize(message.text.as_str())),
                    })
                    .collect();
                self.refresh_contacts();
            }
            Err(error) => self.report(&error),
        }
    }

    // Words for what happened.

    fn about(&self, id: &str, name: &Username) -> String {
        self.texts.with(id, "name", name.as_str())
    }

    fn describe(&self, notice: &Notice) -> String {
        let (id, name) = match notice {
            Notice::NotConnected => return self.texts.get("notice-not-connected"),
            Notice::Yourself => return self.texts.get("notice-yourself"),
            Notice::TooManyRequests => return self.texts.get("notice-too-many-requests"),
            Notice::AlreadyAdded(name) => ("notice-already-added", name),
            Notice::ContactBlocked(name) => ("notice-contact-blocked", name),
            Notice::UnknownUser(name) => ("notice-unknown-user", name),
            Notice::RequestSent(name) => ("notice-request-sent", name),
            Notice::RequestNotSent(name) => ("notice-request-not-sent", name),
            Notice::RequestReceived(name) => ("notice-request-received", name),
            Notice::RequestAccepted(name) => ("notice-request-accepted", name),
            Notice::KeyChanged(name) => ("notice-key-changed", name),
            Notice::InvalidIdentity(name) => ("notice-invalid-identity", name),
            Notice::NotDelivered(name) => ("notice-not-delivered", name),
            Notice::Unreadable(name) => ("notice-unreadable", name),
            Notice::DeletionRequested(name) => ("notice-deletion-requested", name),
            Notice::DeletedOnlyHere(name) => ("notice-deleted-only-here", name),
            Notice::DeletionConfirmed(name) => ("notice-deletion-confirmed", name),
            Notice::MessageDeleted(name) => ("notice-message-deleted", name),
            Notice::ChatCleared(name) => ("notice-chat-cleared", name),
            Notice::ExpiryChanged(name, None) => ("notice-expiry-off", name),
            Notice::ExpiryChanged(name, Some(secs)) => {
                let values = [("name", name.as_str()), ("time", &show_expiry(*secs))];
                return self.texts.with_all("notice-expiry-on", &values);
            }
            Notice::TemporaryChanged(name, true) => ("notice-temporary-on", name),
            Notice::TemporaryChanged(name, false) => ("notice-temporary-off", name),
            Notice::AccountGone(name) => ("notice-account-gone", name),
            Notice::Unsupported(name) => ("notice-unsupported", name),
        };
        self.about(id, name)
    }

    fn report(&mut self, error: &Error) {
        let contact = match &self.screen {
            Screen::Chats(chats) => chats.open.as_ref().map(|chat| &chat.contact.username),
            _ => None,
        };
        let id = match error {
            Error::PasswordTooShort => "error-password-short",
            Error::WrongPassword => "error-password-wrong",
            Error::DatabaseInUse => "error-in-use",
            Error::CorruptDatabase | Error::UnsupportedDatabase => "error-damaged",
            Error::MessageTooLarge => "error-too-long",
            Error::TooManyDeletions => "error-too-many-deletions",
            Error::SendWindowFull => "error-window-full",
            Error::NotAllowed if contact.is_some() => "error-not-accepted",
            Error::NoSession if contact.is_some() => "error-no-session",
            Error::IdentityChanged if contact.is_some() => "notice-key-changed",
            _ => "error-local",
        };
        self.notice = Some(match contact {
            Some(name) => self.about(id, name),
            None => self.texts.get(id),
        });
    }
}

impl Setup {
    fn new(step: Step) -> Self {
        Self {
            step,
            input: Input::new(MAX_NAME_LEN),
            language: 0,
            suggestion: Zeroizing::default(),
            waiting: None,
            server: None,
            username: None,
            password: Zeroizing::default(),
        }
    }
}

impl Chats {
    /// Outside a chat, or where writing is not possible, only commands can be typed.
    fn can_type(&self, text: &str) -> bool {
        let can_write = self
            .open
            .as_ref()
            .is_some_and(|chat| chat.contact.status == Status::Accepted);
        can_write || !self.input.is_empty() || text.starts_with('/')
    }
}

fn edit(input: &mut Input, key: KeyEvent) {
    let shortcut = KeyModifiers::CONTROL | KeyModifiers::ALT;
    match key.code {
        // On Windows, AltGr arrives as both keys and does write characters.
        KeyCode::Char(c)
            if !key.modifiers.intersects(shortcut) || key.modifiers.contains(shortcut) =>
        {
            input.insert(c.encode_utf8(&mut [0; 4]));
        }
        KeyCode::Backspace => input.backspace(),
        KeyCode::Delete => input.delete(),
        KeyCode::Left => input.left(),
        KeyCode::Right => input.right(),
        KeyCode::Home => input.home(),
        KeyCode::End => input.end(),
        _ => {}
    }
}

fn explain(reason: Reason) -> &'static str {
    match reason {
        Reason::NoTor => "error-tor",
        Reason::OldTor => "error-tor-old",
        Reason::Unreachable => "error-unreachable",
        Reason::Untrusted => "error-certificate",
        Reason::Lost => "error-lost",
    }
}

fn system_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .unwrap_or_default()
}
