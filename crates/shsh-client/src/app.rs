//! What the application knows and how it reacts. It never reads the terminal itself, so
//! tests can drive it like a person would.

use std::time::{SystemTime, UNIX_EPOCH};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use secrecy::SecretString;
use shsh_core::{
    Error, MIN_PASSWORD_CHARS,
    contacts::{Contact, Status},
    display::sanitize,
    engine::{Engine, Event, Fault, Notice},
    passphrase::{self, WordList},
    profile::Profile,
    verification::VerificationCode,
};
use shsh_proto::{
    content::{MAX_TEXT_LEN, Text},
    names::{ServerName, Username},
    transport::ErrorCode,
};
use zeroize::Zeroizing;

use crate::{
    commands::{self, Command, Definition},
    files::Files,
    input::Input,
    net::{Link, LinkEvent, Reason},
    texts::{Language, Texts},
};

const MAX_NAME_LEN: usize = 253;
const MAX_PASSWORD_LEN: usize = 1024;
/// How many lines a page key moves.
const PAGE: usize = 10;

pub struct App {
    pub(crate) texts: Texts,
    pub(crate) color: bool,
    pub(crate) screen: Screen,
    /// The last thing worth telling. It stays until something else happens.
    pub(crate) notice: Option<String>,
    files: Files,
    link: Option<Link>,
    pub(crate) work: Option<Work>,
    quit: bool,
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Network {
    Connecting,
    Online,
    Offline,
}

pub(crate) struct Chats {
    pub engine: Engine,
    pub network: Network,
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
    pub from_me: bool,
    pub sent_at_ms: u64,
    /// Already safe to show.
    pub text: Zeroizing<String>,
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
}

impl App {
    pub fn new(files: Files, color: bool) -> Self {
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
            files,
            link: None,
            work: None,
            quit: false,
        }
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
            None => {}
        }
    }

    /// Waits for the network. Without a connection it never completes.
    pub async fn next_link_event(&mut self) -> LinkEvent {
        match &mut self.link {
            Some(link) => link.next().await,
            None => std::future::pending().await,
        }
    }

    pub fn tick(&mut self) {
        if let Screen::Chats(chats) = &mut self.screen {
            let result = chats.engine.tick(now_ms());
            self.finish(result);
        }
    }

    // The keyboard.

    pub fn key(&mut self, key: KeyEvent) {
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        if control && key.code == KeyCode::Char('c') {
            self.quit = true;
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
            Screen::Chats(_) => self.chats_key(key),
        }
    }

    pub fn paste(&mut self, text: &str) {
        if self.work.is_some() {
            return;
        }
        match &mut self.screen {
            Screen::Setup(setup) if setup.waiting.is_none() => setup.input.insert(text),
            Screen::Setup(_) => {}
            Screen::Unlock(input) => input.insert(text),
            Screen::Chats(chats) => {
                if chats.popup.is_none() && chats.can_type(text) {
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
        let typed = setup.input.as_str().trim();
        let mistake = match setup.step {
            Step::Language => {
                // It can be chosen again later, so a failure does not stop anything.
                let _ = self.files.save_language(self.texts.language());
                self.go_to(Step::Server);
                return;
            }
            Step::Server => match typed.parse::<ServerName>() {
                Ok(server) => {
                    // Nothing is created until there is a server that answers.
                    self.link = Some(Link::open(&server));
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
        self.link = None;
        self.go_to(Step::Server);
    }

    fn unlock_key(&mut self, key: KeyEvent) {
        let Screen::Unlock(input) = &mut self.screen else {
            return;
        };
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
        match Profile::create(&self.files.profile(), &password, server, username) {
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

    fn enter(&mut self, profile: Profile) {
        self.link = Some(Link::open(profile.server()));
        self.notice = None;
        self.screen = Screen::Chats(Box::new(Chats {
            engine: Engine::new(profile),
            network: Network::Connecting,
            contacts: Vec::new(),
            selected: 0,
            open: None,
            input: Input::new(MAX_TEXT_LEN),
            menu: 0,
            popup: None,
        }));
        self.refresh_contacts();
    }

    /// Someone else has the name. Nothing was registered, so it starts over.
    fn choose_another_name(&mut self) {
        let Screen::Chats(chats) = &mut self.screen else {
            return;
        };
        let server = chats.engine.profile().server().clone();
        self.link = None;
        let mut setup = Setup::new(Step::Username);
        setup.server = Some(server);
        // Leaving the screen closes the database, which has to happen first.
        self.screen = Screen::Setup(setup);
        self.notice = Some(self.texts.get("error-username-taken"));
        if self.files.delete_unregistered_profile().is_err() {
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
        match (popup, key.code) {
            (_, KeyCode::Esc) | (Some(Popup::Help { .. }), KeyCode::Enter) => {}
            (Some(Popup::Verify { contact, code }), KeyCode::Char('c' | 'C')) => {
                let result = chats.engine.confirm_code(&contact, &code);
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
            (popup, _) => chats.popup = popup,
        }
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
        let result = chats.engine.send_text(&contact, text, now_ms());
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
            Command::Help => chats.popup = Some(Popup::Help { scroll: 0 }),
            Command::Language(language) => {
                self.texts = Texts::new(language);
                self.notice = Some(self.texts.get(match self.files.save_language(language) {
                    Ok(()) => "notice-language",
                    Err(_) => "error-local",
                }));
            }
            Command::Add(username) => {
                let result = chats.engine.add_contact(&username, now_ms());
                self.finish(result);
            }
            Command::Verify | Command::Block | Command::Unblock => {
                let Some(contact) = open else {
                    self.notice = Some(self.texts.get("error-need-chat"));
                    return;
                };
                self.run_on_contact(&command, &contact.username);
            }
        }
    }

    fn run_on_contact(&mut self, command: &Command, contact: &Username) {
        let Screen::Chats(chats) = &mut self.screen else {
            return;
        };
        let profile = chats.engine.profile();
        let result = match command {
            Command::Verify => profile.verification_code(contact).map(|code| {
                chats.popup = Some(Popup::Verify {
                    contact: contact.clone(),
                    code,
                });
            }),
            Command::Block => profile.set_blocked(contact, true),
            _ => profile.set_blocked(contact, false),
        };
        if result.is_ok() && *command != Command::Verify {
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
            let result = chats.engine.accept_contact(contact, now_ms());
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

    pub fn link_event(&mut self, event: LinkEvent) {
        match &mut self.screen {
            Screen::Setup(_) => self.setup_link_event(&event),
            Screen::Unlock(_) => self.link = None,
            Screen::Chats(chats) => match event {
                LinkEvent::Connected => {
                    chats.engine.connected();
                    self.finish(Ok(()));
                }
                LinkEvent::Frame(bytes) => match chats.engine.receive(&bytes, now_ms()) {
                    Ok(()) => self.finish(Ok(())),
                    Err(Fault::Local(error)) => {
                        self.finish(Err(error));
                        self.go_offline("error-local");
                    }
                    Err(Fault::Protocol) => self.go_offline("error-protocol"),
                },
                LinkEvent::Closed(reason) => self.go_offline(explain(reason)),
            },
        }
    }

    /// The first connection only checks that the server exists.
    fn setup_link_event(&mut self, event: &LinkEvent) {
        self.link = None;
        match event {
            LinkEvent::Connected => self.go_to(Step::Username),
            LinkEvent::Closed(reason) => {
                self.go_to(Step::Server);
                self.notice = Some(self.texts.get(explain(*reason)));
            }
            LinkEvent::Frame(_) => {}
        }
    }

    fn go_offline(&mut self, reason: &str) {
        self.link = None;
        if let Screen::Chats(chats) = &mut self.screen {
            chats.engine.disconnected();
            // A refusal already gave a better explanation.
            if chats.network != Network::Offline {
                self.notice = Some(self.texts.get(reason));
            }
            chats.network = Network::Offline;
        }
    }

    /// Takes what an operation left in the engine: frames, events and maybe an error.
    fn finish(&mut self, result: Result<(), Error>) {
        if let Err(error) = result {
            self.report(&error);
        }
        loop {
            let Screen::Chats(chats) = &mut self.screen else {
                return;
            };
            while let Some(frame) = chats.engine.next_frame() {
                if let Some(link) = &self.link {
                    link.send(frame);
                }
            }
            let Some(event) = chats.engine.next_event() else {
                return;
            };
            match event {
                Event::Online => chats.network = Network::Online,
                Event::ContactsChanged => self.refresh_contacts(),
                Event::MessagesChanged(username) => {
                    let open = chats.open.as_ref().map(|chat| &chat.contact.username);
                    if open == Some(&username) {
                        self.refresh_messages();
                    }
                    self.refresh_contacts();
                }
                Event::Notice(notice) => self.notice = Some(self.describe(&notice)),
                Event::Refused(ErrorCode::UsernameUnavailable) => self.choose_another_name(),
                Event::Refused(code) => {
                    chats.network = Network::Offline;
                    self.notice = Some(self.texts.get(match code {
                        ErrorCode::UnsupportedVersion => "error-update",
                        ErrorCode::AuthFailed => "error-access",
                        ErrorCode::SessionReplaced => "error-replaced",
                        ErrorCode::Malformed => "error-protocol",
                        ErrorCode::RateLimited => "notice-too-many-requests",
                        _ => "error-server",
                    }));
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
                        from_me: message.from_me,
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
            Notice::RequestReceived(name) => ("notice-request-received", name),
            Notice::RequestAccepted(name) => ("notice-request-accepted", name),
            Notice::KeyChanged(name) => ("notice-key-changed", name),
            Notice::InvalidIdentity(name) => ("notice-invalid-identity", name),
            Notice::NotDelivered(name) => ("notice-not-delivered", name),
            Notice::Unreadable(name) => ("notice-unreadable", name),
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
        Reason::Unreachable => "error-unreachable",
        Reason::Untrusted => "error-certificate",
        Reason::Lost => "error-lost",
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .unwrap_or_default()
}
