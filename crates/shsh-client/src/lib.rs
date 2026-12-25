//! Terminal client for Shsh.

#![forbid(unsafe_code)]

pub mod app;
pub mod commands;
pub mod files;
mod input;
pub mod net;
pub mod terminal;
pub mod texts;
pub mod tor;
mod view;
pub mod wrap;

use std::{env, ffi::OsString, path::PathBuf, process::ExitCode, time::Duration};

use crossterm::event::{Event, EventStream, KeyEventKind};
use futures_util::StreamExt;
use ratatui::DefaultTerminal;
use tokio::time::interval;

use crate::{app::App, files::Files};

const USAGE: &str = "\
Usage: shsh [--data-dir <folder>]

  --data-dir <folder>  Use another folder for the data of this device
  --version            Show the version
  --help               Show this help";

enum Start {
    Open(Option<PathBuf>),
    Print(&'static str),
}

pub fn run() -> ExitCode {
    let start = match parse(env::args_os().skip(1)) {
        // The argument is not repeated, in case it was a password.
        Err(()) => {
            eprintln!("shsh: unknown argument\n\n{USAGE}");
            return ExitCode::FAILURE;
        }
        Ok(start) => start,
    };
    let folder = match start {
        Start::Print(text) => {
            println!("{text}");
            return ExitCode::SUCCESS;
        }
        Start::Open(folder) => folder,
    };
    match open(folder) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("shsh: {error}");
            ExitCode::FAILURE
        }
    }
}

fn parse(mut arguments: impl Iterator<Item = OsString>) -> Result<Start, ()> {
    let start = match arguments.next() {
        None => Start::Open(None),
        Some(argument) => match argument.to_str() {
            Some("--data-dir") => Start::Open(Some(arguments.next().ok_or(())?.into())),
            Some("--version") => Start::Print(concat!("shsh ", env!("CARGO_PKG_VERSION"))),
            Some("--help") => Start::Print(USAGE),
            _ => return Err(()),
        },
    };
    match arguments.next() {
        None => Ok(start),
        Some(_) => Err(()),
    }
}

fn open(folder: Option<PathBuf>) -> std::io::Result<()> {
    let files = Files::new(folder)?;
    let app = App::new(files, env::var_os("NO_COLOR").is_none_or(|v| v.is_empty()));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    terminal::with(|terminal| runtime.block_on(drive(app, terminal)))
}

/// Draws, waits for something to happen, and starts over.
async fn drive(mut app: App, terminal: &mut DefaultTerminal) -> std::io::Result<()> {
    let mut keys = EventStream::new();
    let mut tick = interval(Duration::from_secs(1));
    let mut stop = std::pin::pin!(terminal::stop_requested());
    tor::watch_for_the_end();
    while !app.should_quit() {
        terminal.draw(|frame| app.draw(frame))?;
        if app.has_work() {
            app.work();
            continue;
        }
        tokio::select! {
            event = keys.next() => match event {
                Some(Ok(Event::Key(key))) if key.kind != KeyEventKind::Release => app.key(key),
                Some(Ok(Event::Paste(text))) => app.paste(&text),
                Some(Ok(_)) => {}
                Some(Err(error)) => return Err(error),
                None => break,
            },
            event = app.next_link_event() => app.link_event(event),
            _ = tick.tick() => app.tick(),
            () = &mut stop => break,
            // Returning restores the terminal before Tor ends the program.
            () = tor::end_requested() => return Err(std::io::Error::other(app.old_tor())),
        }
    }
    Ok(())
}
