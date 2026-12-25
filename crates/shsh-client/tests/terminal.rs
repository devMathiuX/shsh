//! The real program in a real terminal, and how it leaves it.
#![cfg(unix)]

#[path = "common/window.rs"]
mod window;

use std::process::ExitCode;

use portable_pty::CommandBuilder;
use window::{Window, modes, shsh};

/// Makes a test run as the program that panics.
const PANIC: &str = "SHSH_TEST_PANIC";

#[test]
fn the_terminal_is_restored_after_quitting() {
    let folder = tempfile::tempdir().unwrap();
    let mut window = Window::open(shsh(folder.path()));
    window.wait_for("Choose a language");
    assert!(window.output.lock().unwrap().screen().alternate_screen());
    assert_eq!(modes(&*window.master), (false, false));
    window.type_keys("\x03");
    assert!(window.wait_for_the_end());
    window.assert_restored();
}

#[test]
fn the_terminal_is_restored_after_the_system_stops_it() {
    let folder = tempfile::tempdir().unwrap();
    let mut window = Window::open(shsh(folder.path()));
    window.wait_for("Choose a language");
    let id = window.child.process_id().unwrap().to_string();
    let kill = std::process::Command::new("kill").arg(id).status().unwrap();
    assert!(kill.success());
    window.wait_for_the_end();
    window.assert_restored();
}

#[test]
fn the_terminal_is_restored_after_a_panic() {
    let mut command = CommandBuilder::new(std::env::current_exe().unwrap());
    command.args(["--exact", "a_program_that_panics", "--nocapture"]);
    command.env(PANIC, "1");
    let mut window = Window::open(command);
    assert!(!window.wait_for_the_end());
    window.assert_restored();
    // The reason stays where it can be read.
    window.wait_for("something went wrong");
}

/// Does nothing on its own. The test above runs it inside a terminal.
#[test]
fn a_program_that_panics() -> ExitCode {
    if std::env::var_os(PANIC).is_some() {
        let _ = shsh_client::terminal::with(|terminal| -> std::io::Result<()> {
            terminal.draw(|frame| frame.render_widget("hola", frame.area()))?;
            panic!("something went wrong");
        });
    }
    ExitCode::SUCCESS
}

#[test]
fn unknown_arguments_are_not_repeated() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_shsh"))
        .arg("--password=secreto")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("secreto"));
}
