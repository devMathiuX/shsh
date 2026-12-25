//! Draws the application. Color only repeats what symbols and words already say.

use jiff::{Timestamp, ZonedDateTime, civil::Date, tz::TimeZone};
use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Layout, Position, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Clear, Paragraph},
};
use shsh_core::contacts::{Contact, Status};
use unicode_width::UnicodeWidthStr;

use crate::{
    app::{
        Answer, App, Chats, DEFAULT_SERVER, Danger, Mark, Network, OpenChat, Popup, Screen, Setup,
        Step,
    },
    commands::{self, COMMANDS, Definition, show_expiry},
    input::Input,
    texts::{Language, Texts},
    wrap::wrap,
};

const MIN_WIDTH: u16 = 24;
const MIN_HEIGHT: u16 = 10;
/// Narrower terminals show one panel at a time.
const TWO_PANELS: u16 = 60;
const LIST_WIDTH: u16 = 24;
const FORM_WIDTH: u16 = 64;
const PROMPT: &str = "> ";
/// The columns for how far a message went, with a space after it.
const MARK_WIDTH: usize = 3;

/// Styles that turn into nothing without color.
#[derive(Clone, Copy)]
struct Theme {
    color: bool,
}

impl Theme {
    fn color(self, color: Color) -> Style {
        if self.color {
            Style::new().fg(color)
        } else {
            Style::new()
        }
    }

    fn accent(self) -> Style {
        self.color(Color::Cyan)
    }

    fn good(self) -> Style {
        self.color(Color::Green)
    }

    fn warning(self) -> Style {
        self.color(Color::Yellow).add_modifier(Modifier::BOLD)
    }

    fn quiet(self) -> Style {
        self.color(Color::DarkGray)
    }
}

const BOLD: Style = Style::new().add_modifier(Modifier::BOLD);
const SELECTED: Style = Style::new().add_modifier(Modifier::REVERSED);

impl App {
    /// It takes the application as mutable only to limit how far it can scroll.
    pub fn draw(&mut self, frame: &mut Frame) {
        let area = frame.area();
        if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
            frame.render_widget(Paragraph::new(self.texts.get("too-small")), area);
            return;
        }
        let theme = Theme { color: self.color };
        let notice = self.notice.as_deref();
        match &mut self.screen {
            Screen::Setup(setup) => draw_setup(frame, &self.texts, theme, setup, notice),
            Screen::Unlock(input) => draw_unlock(
                frame,
                &self.texts,
                theme,
                input,
                notice,
                self.work.is_some(),
            ),
            Screen::Chats(chats) => draw_chats(frame, &self.texts, theme, chats, notice),
        }
    }
}

fn outer<'a>(theme: Theme) -> Block<'a> {
    Block::new()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(theme.quiet())
        .title(Span::styled(
            " shsh ",
            theme.accent().add_modifier(Modifier::BOLD),
        ))
}

/// Text split in lines that fit, all with the same style.
fn lines(text: &str, width: u16, style: Style) -> Vec<Line<'static>> {
    wrap(text, width.into())
        .into_iter()
        .map(|line| Line::styled(line, style))
        .collect()
}

fn height(lines: &[Line]) -> u16 {
    u16::try_from(lines.len()).unwrap_or(u16::MAX)
}

// First start and sign in.

/// A centered column of text, with a line to type in the middle.
struct Form {
    above: Vec<Line<'static>>,
    below: Vec<Line<'static>>,
}

impl Form {
    fn draw(self, frame: &mut Frame, area: Rect, input: Option<(String, usize)>) {
        let input_height = u16::from(input.is_some());
        let total = height(&self.above) + input_height + height(&self.below);
        let [column] = Layout::vertical([Constraint::Length(total)])
            .flex(ratatui::layout::Flex::Center)
            .areas(area);
        let [above, line, below] = Layout::vertical([
            Constraint::Length(height(&self.above)),
            Constraint::Length(input_height),
            Constraint::Fill(1),
        ])
        .areas(column);
        frame.render_widget(Paragraph::new(self.above), above);
        frame.render_widget(Paragraph::new(self.below), below);
        if let Some((text, cursor)) = input {
            draw_input(frame, line, text, cursor);
        }
    }
}

fn form_area(frame: &mut Frame, theme: Theme) -> Rect {
    let block = outer(theme);
    let inner = block.inner(frame.area());
    frame.render_widget(block, frame.area());
    let [column] = Layout::horizontal([Constraint::Max(FORM_WIDTH)])
        .horizontal_margin(1)
        .flex(ratatui::layout::Flex::Center)
        .areas(inner);
    column
}

fn draw_input(frame: &mut Frame, area: Rect, text: String, cursor: usize) {
    frame.render_widget(
        Line::from(vec![Span::styled(PROMPT, BOLD), text.into()]),
        area,
    );
    let column = u16::try_from(PROMPT.len() + cursor).unwrap_or(u16::MAX);
    if column < area.width && area.height > 0 {
        frame.set_cursor_position(Position::new(area.x + column, area.y));
    }
}

fn input_width(area: Rect) -> usize {
    usize::from(area.width).saturating_sub(PROMPT.len())
}

fn draw_setup(frame: &mut Frame, texts: &Texts, theme: Theme, setup: &Setup, notice: Option<&str>) {
    let area = form_area(frame, theme);
    let width = area.width;
    let title = texts.get("setup-title");
    let mut above = vec![Line::styled(title, theme.accent()), Line::default()];

    if let Some(id) = setup.waiting {
        let server = setup.server.as_ref().map_or("", |server| server.as_str());
        above.extend(lines(&texts.with(id, "server", server), width, BOLD));
        let form = Form {
            above,
            below: Vec::new(),
        };
        form.draw(frame, area, None);
        return;
    }

    let (question, hint) = match setup.step {
        Step::Language => ("setup-language", None),
        Step::Server => ("setup-server", Some("setup-server-hint")),
        Step::Username => ("setup-username", Some("setup-username-hint")),
        Step::Password => ("setup-password", Some("setup-password-hint")),
        Step::Repeat => ("setup-repeat", None),
    };
    above.extend(lines(&texts.get(question), width, BOLD));
    if let Some(hint) = hint {
        let hint = texts.with(hint, "server", DEFAULT_SERVER);
        above.extend(lines(&hint, width, theme.quiet()));
    }
    let mut below = Vec::new();
    match setup.step {
        Step::Language => {
            for (index, language) in Language::ALL.iter().enumerate() {
                above.push(option(language.name(), index == setup.language));
            }
        }
        Step::Password if !setup.suggestion.is_empty() => {
            below.push(Line::default());
            below.extend(lines(&texts.get("setup-suggestion"), width, Style::new()));
            below.extend(lines(&setup.suggestion, width, theme.good()));
            below.extend(lines(
                &texts.get("setup-suggestion-keys"),
                width,
                theme.quiet(),
            ));
        }
        _ => {}
    }
    if let Some(notice) = notice {
        below.push(Line::default());
        below.extend(lines(notice, width, theme.warning()));
    }
    let keys = match setup.step {
        Step::Language => "setup-language-keys",
        _ => "setup-keys",
    };
    below.push(Line::default());
    below.extend(lines(&texts.get(keys), width, theme.quiet()));

    let columns = input_width(area);
    let input = match setup.step {
        Step::Language => None,
        Step::Password | Step::Repeat => Some(setup.input.visible_hidden(columns)),
        Step::Server | Step::Username => Some(setup.input.visible(columns)),
    };
    Form { above, below }.draw(frame, area, input);
}

fn option(name: &str, selected: bool) -> Line<'static> {
    if selected {
        Line::styled(format!("> {name} "), SELECTED)
    } else {
        Line::from(format!("  {name} "))
    }
}

fn draw_unlock(
    frame: &mut Frame,
    texts: &Texts,
    theme: Theme,
    input: &Input,
    notice: Option<&str>,
    opening: bool,
) {
    let area = form_area(frame, theme);
    let mut above = vec![
        Line::styled(texts.get("unlock-title"), theme.accent()),
        Line::default(),
    ];
    if opening {
        above.extend(lines(&texts.get("unlock-opening"), area.width, BOLD));
        let form = Form {
            above,
            below: Vec::new(),
        };
        form.draw(frame, area, None);
        return;
    }
    above.push(Line::styled(texts.get("unlock-password"), BOLD));
    let mut below = Vec::new();
    if let Some(notice) = notice {
        below.push(Line::default());
        below.extend(lines(notice, area.width, theme.warning()));
    }
    below.push(Line::default());
    below.extend(lines(&texts.get("unlock-keys"), area.width, theme.quiet()));
    let input = input.visible_hidden(input_width(area));
    Form { above, below }.draw(frame, area, Some(input));
}

// Chats.

fn draw_chats(
    frame: &mut Frame,
    texts: &Texts,
    theme: Theme,
    chats: &mut Chats,
    notice: Option<&str>,
) {
    let area = frame.area();
    let (symbol, status, style) = match chats.network {
        Network::Online => ("●", "status-online", theme.good()),
        Network::Connecting => ("◌", "status-connecting", theme.quiet()),
        Network::Reconnecting => ("○", "status-reconnecting", theme.warning()),
        Network::Offline => ("○", "status-offline", theme.warning()),
    };
    let status = Line::styled(format!(" {symbol} {} ", texts.get(status)), style);
    let block = outer(theme).title(status.alignment(Alignment::Right));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let notice = notice.map_or_else(Vec::new, |notice| {
        lines(notice, inner.width.saturating_sub(2), theme.warning())
    });
    let notice_height = height(&notice).min(inner.height / 3);
    let [body, rule, notice_area, input_area] = Layout::vertical([
        Constraint::Fill(1),
        Constraint::Length(1),
        Constraint::Length(notice_height),
        Constraint::Length(1),
    ])
    .areas(inner);
    draw_rule(frame, rule, theme);
    frame.render_widget(Paragraph::new(notice), pad(notice_area));

    if area.width >= TWO_PANELS {
        let [list, line, chat] = Layout::horizontal([
            Constraint::Length(LIST_WIDTH),
            Constraint::Length(1),
            Constraint::Fill(1),
        ])
        .areas(body);
        let vertical = Block::new()
            .borders(Borders::LEFT)
            .border_style(theme.quiet());
        frame.render_widget(vertical, line);
        draw_list(frame, pad(list), texts, theme, chats);
        match &mut chats.open {
            Some(open) => draw_chat(frame, pad(chat), texts, theme, open),
            None => {
                let area = pad(chat);
                let text = lines(&texts.get("chat-none"), area.width, theme.quiet());
                frame.render_widget(Paragraph::new(text), area);
            }
        }
    } else if let Some(open) = &mut chats.open {
        draw_chat(frame, pad(body), texts, theme, open);
    } else {
        draw_list(frame, pad(body), texts, theme, chats);
    }

    draw_typing(frame, pad(input_area), texts, theme, chats);
    let menu = commands::matching(chats.input.as_str());
    if !menu.is_empty() {
        draw_menu(frame, body, texts, theme, &menu, chats.menu);
    }
    match &mut chats.popup {
        Some(Popup::Help { scroll }) => draw_help(frame, inner, texts, theme, scroll),
        Some(Popup::Verify { contact, code }) => {
            let title = texts.with("verify-title", "name", contact.as_str());
            draw_verify(frame, inner, texts, theme, &title, &code.to_string());
        }
        Some(Popup::Clear(contact)) => {
            let title = texts.with("clear-title", "name", contact.as_str());
            let text = ["clear-explanation", "confirm-keys"];
            draw_question(frame, inner, texts, theme, &title, &text);
        }
        Some(Popup::Danger {
            what,
            password,
            input,
        }) => draw_danger(
            frame,
            inner,
            texts,
            theme,
            (*what, password.is_none(), input),
        ),
        Some(Popup::LeaveOffline) => {
            let title = texts.get("danger-account-title");
            let text = ["leave-offline", "confirm-keys"];
            draw_question(frame, inner, texts, theme, &title, &text);
        }
        Some(Popup::Leaving) => {
            let title = texts.get("danger-account-title");
            let text = if chats.network == Network::Online {
                ["leaving-online", "leaving-online-keys"]
            } else {
                ["leaving-offline", "leaving-offline-keys"]
            };
            draw_question(frame, inner, texts, theme, &title, &text);
        }
        None => {}
    }
}

/// Leaves a column free on each side.
fn pad(area: Rect) -> Rect {
    Rect {
        x: area.x + 1,
        width: area.width.saturating_sub(2),
        ..area
    }
}

fn draw_rule(frame: &mut Frame, area: Rect, theme: Theme) {
    let rule = Block::new()
        .borders(Borders::TOP)
        .border_style(theme.quiet());
    frame.render_widget(rule, area);
}

fn draw_list(frame: &mut Frame, area: Rect, texts: &Texts, theme: Theme, chats: &Chats) {
    let mut rows = vec![Line::styled(texts.get("chats-title"), theme.quiet())];
    if chats.contacts.is_empty() {
        rows.extend(lines(&texts.get("chats-empty"), area.width, Style::new()));
    }
    // The selected contact stays visible.
    let visible = usize::from(area.height).saturating_sub(1);
    let first = (chats.selected + 1).saturating_sub(visible);
    for (index, contact) in chats.contacts.iter().enumerate().skip(first).take(visible) {
        rows.push(contact_row(contact, index == chats.selected, theme));
    }
    frame.render_widget(Paragraph::new(rows), area);
}

fn contact_row(contact: &Contact, selected: bool, theme: Theme) -> Line<'static> {
    let (mark, style) = match contact.status {
        Status::KeyChanged => ("⚠", theme.warning()),
        Status::RequestReceived => ("?", theme.accent()),
        Status::RequestSent => ("…", theme.quiet()),
        Status::Blocked | Status::Rejected | Status::Gone => ("×", theme.quiet()),
        Status::Accepted if contact.verified => ("✓", theme.good()),
        Status::Accepted => (" ", Style::new()),
    };
    let arrow = if selected { "> " } else { "  " };
    let name_style = if selected { BOLD } else { Style::new() };
    let mut row = vec![
        Span::styled(arrow, BOLD),
        Span::styled(contact.username.to_string(), name_style),
        Span::styled(format!(" {mark}"), style),
    ];
    if contact.unread > 0 {
        let unread = format!(" {}", contact.unread);
        row.push(Span::styled(
            unread,
            theme.accent().add_modifier(Modifier::BOLD),
        ));
    }
    Line::from(row)
}

fn draw_chat(frame: &mut Frame, area: Rect, texts: &Texts, theme: Theme, chat: &mut OpenChat) {
    let contact = &chat.contact;
    let name = contact.username.as_str();
    let (mark, style) = if contact.verified {
        ("chat-verified", theme.good())
    } else {
        ("chat-unverified", theme.quiet())
    };
    let header = Line::from(vec![
        Span::styled(name.to_owned(), BOLD),
        Span::raw("  "),
        Span::styled(texts.get(mark), style),
    ]);
    let mut status = match contact.status {
        Status::Accepted => Vec::new(),
        Status::Gone => lines(
            &texts.with("chat-gone", "name", name),
            area.width,
            theme.quiet(),
        ),
        Status::RequestSent => lines(
            &texts.with("chat-request-sent", "name", name),
            area.width,
            theme.quiet(),
        ),
        Status::RequestReceived => {
            let question = texts.with("chat-request-received", "name", name);
            let mut question = lines(&question, area.width, BOLD);
            for (answer, id) in [
                (Answer::Accept, "chat-request-accept"),
                (Answer::Reject, "chat-request-reject"),
            ] {
                question.push(option(&texts.get(id), chat.answer == Some(answer)));
            }
            question.extend(lines(
                &texts.get("chat-request-keys"),
                area.width,
                theme.quiet(),
            ));
            question
        }
        Status::Blocked | Status::Rejected => lines(
            &texts.with("chat-blocked", "name", name),
            area.width,
            theme.quiet(),
        ),
        Status::KeyChanged => {
            let warning = texts.with("chat-key-changed", "name", name);
            let mut warning = lines(&warning, area.width, theme.warning());
            if contact.discarded > 0 {
                let count = contact.discarded.to_string();
                let count = texts.with("chat-discarded", "count", &count);
                warning.extend(lines(&count, area.width, Style::new()));
            }
            warning
        }
    };
    let can_continue = contact.status != Status::Gone;
    if let Some(secs) = contact.expires_after_secs
        && can_continue
    {
        let text = texts.with("chat-expiry", "time", &show_expiry(secs));
        status.extend(lines(&text, area.width, theme.accent()));
    }
    if contact.temporary && can_continue {
        status.extend(lines(
            &texts.get("chat-temporary"),
            area.width,
            theme.accent(),
        ));
    }
    if contact.unconfirmed_deletions > 0 {
        let count = contact.unconfirmed_deletions.to_string();
        let text = texts.with("chat-unconfirmed", "count", &count);
        status.extend(lines(&text, area.width, theme.quiet()));
    }
    let [header_area, status_area, messages_area] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(height(&status)),
        Constraint::Fill(1),
    ])
    .areas(area);
    frame.render_widget(header, header_area);
    frame.render_widget(Paragraph::new(status), status_area);

    let mut rows = message_rows(chat, texts, theme, messages_area.width);
    if rows.is_empty() && chat.contact.status == Status::Accepted {
        rows = lines(&texts.get("chat-empty"), area.width, theme.quiet());
    }
    let visible = usize::from(messages_area.height);
    let hidden = rows.len().saturating_sub(visible);
    chat.scroll = chat.scroll.min(hidden);
    let first = hidden - chat.scroll;
    let rows: Vec<_> = rows.into_iter().skip(first).take(visible).collect();
    // Few messages go at the bottom, next to where they are written.
    let blank = visible - rows.len();
    let blank = u16::try_from(blank).unwrap_or_default();
    let area = Rect {
        y: messages_area.y + blank,
        height: messages_area.height - blank,
        ..messages_area
    };
    frame.render_widget(Paragraph::new(rows), area);
}

fn message_rows(chat: &OpenChat, texts: &Texts, theme: Theme, width: u16) -> Vec<Line<'static>> {
    let me = texts.get("chat-me");
    let author_width = me.width().max(chat.contact.username.as_str().width());
    let last = chat.messages.last().map_or(0, |message| message.number);
    let digits = last.to_string().len();
    let mut rows = Vec::new();
    let mut last_day: Option<Date> = None;
    for message in &chat.messages {
        let time = local_time(message.sent_at_ms);
        if let Some(time) = &time
            && last_day != Some(time.date())
        {
            last_day = Some(time.date());
            rows.push(Line::styled(
                time.strftime("— %Y-%m-%d").to_string(),
                theme.quiet(),
            ));
        }
        let author = if message.mark.is_some() {
            me.as_str()
        } else {
            chat.contact.username.as_str()
        };
        let number = format!("{:>digits$} ", message.number);
        let clock = time.map_or_else(|| "--:-- ".into(), |t| t.strftime("%H:%M ").to_string());
        let author_style = if message.mark.is_some() {
            theme.accent()
        } else {
            theme.good()
        };

        let start = number.width() + clock.width() + MARK_WIDTH + author_width + 2;
        // In narrow terminals the text goes below, to use the whole line.
        let below = usize::from(width) < start + 20;
        // Without the bar, a line of the text could pass for the start of another message.
        let indent = if below {
            "│ ".to_owned()
        } else {
            " ".repeat(start)
        };
        let mut header = vec![
            Span::styled(number, theme.quiet()),
            Span::styled(clock, theme.quiet()),
            draw_mark(message.mark, theme),
            Span::styled(author.to_owned(), author_style.add_modifier(Modifier::BOLD)),
        ];
        let mut text = wrap(
            &message.text,
            usize::from(width).saturating_sub(indent.width()),
        )
        .into_iter();
        if !below {
            let gap = " ".repeat(author_width - author.width() + 2);
            header.push(Span::raw(gap + &text.next().unwrap_or_default()));
        }
        rows.push(Line::from(header));
        rows.extend(text.map(|line| {
            Line::from(vec![
                Span::styled(indent.clone(), theme.quiet()),
                Span::raw(line),
            ])
        }));
    }
    rows
}

/// The help explains these symbols.
fn draw_mark(mark: Option<Mark>, theme: Theme) -> Span<'static> {
    let (symbol, style) = match mark {
        None => ("", Style::new()),
        Some(Mark::Pending) => ("…", theme.quiet()),
        Some(Mark::Sent) => ("✓", theme.quiet()),
        Some(Mark::Delivered) => ("✓✓", theme.good()),
        Some(Mark::Overdue) => ("?", theme.warning()),
        Some(Mark::Failed) => ("×", theme.warning()),
    };
    Span::styled(format!("{symbol:MARK_WIDTH$}"), style)
}

/// The sender chooses the time, so it can be impossible.
fn local_time(ms: u64) -> Option<ZonedDateTime> {
    let time = Timestamp::from_millisecond(i64::try_from(ms).ok()?).ok()?;
    Some(time.to_zoned_datetime(TimeZone::system()))
}

fn draw_typing(frame: &mut Frame, area: Rect, texts: &Texts, theme: Theme, chats: &Chats) {
    if chats.popup.is_some() {
        return;
    }
    let (text, cursor) = chats.input.visible(input_width(area));
    draw_input(frame, area, text, cursor);
    if chats.input.is_empty() {
        let writes = chats
            .open
            .as_ref()
            .is_some_and(|chat| chat.contact.status == Status::Accepted);
        let hint = texts.get(if writes { "input-chat" } else { "input-list" });
        let area = Rect {
            x: area.x + 2,
            width: area.width.saturating_sub(2),
            ..area
        };
        frame.render_widget(Line::styled(hint, theme.quiet()), area);
    }
}

/// The commands that match what was typed, right above it.
fn draw_menu(
    frame: &mut Frame,
    body: Rect,
    texts: &Texts,
    theme: Theme,
    menu: &[&Definition],
    selected: usize,
) {
    let selected = selected.min(menu.len() - 1);
    let visible = menu.len().min(usize::from(body.height).saturating_sub(2));
    let first = (selected + 1).saturating_sub(visible);
    let names: Vec<_> = menu.iter().map(|c| usage(c, texts)).collect();
    let name_width = names.iter().map(|name| name.width()).max().unwrap_or(0);
    let describe = usize::from(body.width) >= name_width + 24;

    let rows: Vec<_> = menu
        .iter()
        .zip(&names)
        .enumerate()
        .skip(first)
        .take(visible)
        .map(|(index, (command, name))| {
            let style = if index == selected {
                SELECTED
            } else {
                Style::new()
            };
            let arrow = if index == selected { "> " } else { "  " };
            let mut row = vec![Span::styled(format!("{arrow}{name:name_width$}"), style)];
            if describe {
                let text = format!("  {}", texts.get(command.description));
                row.push(Span::styled(text, theme.quiet()));
            }
            Line::from(row)
        })
        .collect();
    let menu_height = height(&rows) + 2;
    let area = Rect {
        y: body.bottom().saturating_sub(menu_height),
        height: menu_height.min(body.height),
        ..body
    };
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(theme.accent());
    frame.render_widget(Clear, area);
    frame.render_widget(Paragraph::new(rows).block(block), area);
    if !describe {
        // There is no room at the side, so only the chosen one is explained.
        let text = format!(" {} ", texts.get(menu[selected].description));
        let title = Rect { height: 1, ..area };
        frame.render_widget(Line::styled(text, theme.accent()), pad(title));
    }
}

fn usage(command: &Definition, texts: &Texts) -> String {
    let name = command.name(texts.language());
    match command.argument {
        Some(id @ ("argument-user" | "argument-minutes" | "argument-time")) => {
            format!("{name} <{}>", texts.get(id))
        }
        Some(argument) => format!("{name} <{argument}>"),
        None => name.to_owned(),
    }
}

fn draw_help(frame: &mut Frame, area: Rect, texts: &Texts, theme: Theme, scroll: &mut usize) {
    let width = popup_width(area);
    let mut content = lines(&texts.get("help-keys"), width, Style::new());
    content.push(Line::default());
    content.extend(lines(&texts.get("help-marks"), width, Style::new()));
    content.push(Line::default());
    for command in &COMMANDS {
        content.push(Line::styled(usage(command, texts), BOLD));
        let description = texts.get(command.description);
        content.extend(
            wrap(&description, usize::from(width).saturating_sub(2))
                .into_iter()
                .map(|line| Line::styled(format!("  {line}"), theme.quiet())),
        );
    }
    // Two lines are for the borders.
    let visible = usize::from(area.height).saturating_sub(2);
    *scroll = (*scroll).min(content.len().saturating_sub(visible));
    content.drain(..*scroll);
    draw_popup(frame, area, theme, &texts.get("help-title"), content);
}

fn draw_verify(
    frame: &mut Frame,
    area: Rect,
    texts: &Texts,
    theme: Theme,
    title: &str,
    code: &str,
) {
    let width = popup_width(area);
    let mut content = lines(&texts.get("verify-explanation"), width, Style::new());
    content.push(Line::default());
    let groups: Vec<_> = code.split(' ').collect();
    // Four groups of five digits, with their spaces, take 23 columns.
    let in_row = if width >= 23 { 4 } else { 3 };
    for row in groups.chunks(in_row) {
        content.push(Line::styled(row.join(" "), BOLD).alignment(Alignment::Center));
    }
    content.push(Line::default());
    content.extend(lines(&texts.get("verify-keys"), width, theme.quiet()));
    draw_popup(frame, area, theme, title, content);
}

/// An explanation and the keys that answer it.
fn draw_question(
    frame: &mut Frame,
    area: Rect,
    texts: &Texts,
    theme: Theme,
    title: &str,
    [explanation, keys]: &[&str; 2],
) {
    let width = popup_width(area);
    let mut content = lines(&texts.get(explanation), width, Style::new());
    content.push(Line::default());
    content.extend(lines(&texts.get(keys), width, theme.quiet()));
    draw_popup(frame, area, theme, title, content);
}

fn draw_danger(
    frame: &mut Frame,
    area: Rect,
    texts: &Texts,
    theme: Theme,
    (what, asks_password, input): (Danger, bool, &Input),
) {
    let (title, explanation) = match what {
        Danger::DeleteAll => ("danger-all-title", "danger-all"),
        Danger::DeleteAccount => ("danger-account-title", "danger-account"),
    };
    let width = popup_width(area);
    let mut content = lines(&texts.get(explanation), width, theme.warning());
    content.push(Line::default());
    let columns = usize::from(width).saturating_sub(PROMPT.len() + 1);
    let (question, (typed, _)) = if asks_password {
        (texts.get("unlock-password"), input.visible_hidden(columns))
    } else {
        let word = texts.get("danger-word");
        let question = texts.with("danger-type-word", "word", &word);
        (question, input.visible(columns))
    };
    content.extend(lines(&question, width, BOLD));
    content.push(Line::from(format!("{PROMPT}{typed}▏")));
    content.push(Line::default());
    content.extend(lines(&texts.get("danger-keys"), width, theme.quiet()));
    draw_popup(frame, area, theme, &texts.get(title), content);
}

/// The columns for the text of a popup.
fn popup_width(area: Rect) -> u16 {
    area.width.min(FORM_WIDTH).saturating_sub(4)
}

fn draw_popup(frame: &mut Frame, area: Rect, theme: Theme, title: &str, content: Vec<Line>) {
    let width = popup_width(area) + 4;
    let height = (height(&content) + 2).min(area.height);
    let popup = Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    };
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(theme.accent())
        .title(Span::styled(format!(" {title} "), BOLD));
    let inner = pad(block.inner(popup));
    frame.render_widget(Clear, popup);
    frame.render_widget(block, popup);
    frame.render_widget(Paragraph::new(content), inner);
}
