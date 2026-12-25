//! The real program in a real terminal, and how it leaves it.
#![cfg(unix)]

use std::{
    io::{Read, Write},
    process::ExitCode,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};

const PATIENCE: Duration = Duration::from_secs(20);
/// Makes a test run as the program that panics.
const PANIC: &str = "SHSH_TEST_PANIC";

struct Window {
    output: Arc<Mutex<vt100::Parser>>,
    keyboard: Box<dyn Write + Send>,
    child: Box<dyn Child + Send + Sync>,
    master: Box<dyn MasterPty + Send>,
    /// Whether the terminal echoed and waited for lines before the program started.
    modes: (bool, bool),
}

impl Window {
    fn open(command: CommandBuilder) -> Self {
        let size = PtySize {
            rows: 24,
            cols: 80,
            ..PtySize::default()
        };
        let pty = native_pty_system().openpty(size).unwrap();
        let modes = modes(&*pty.master);
        let child = pty.slave.spawn_command(command).unwrap();
        let output = Arc::new(Mutex::new(vt100::Parser::default()));
        let mut reader = pty.master.try_clone_reader().unwrap();
        let screen = Arc::clone(&output);
        thread::spawn(move || {
            let mut bytes = [0; 4096];
            while let Ok(count @ 1..) = reader.read(&mut bytes) {
                screen.lock().unwrap().process(&bytes[..count]);
            }
        });
        Self {
            output,
            keyboard: pty.master.take_writer().unwrap(),
            child,
            master: pty.master,
            modes,
        }
    }

    fn wait_for(&self, text: &str) {
        let start = Instant::now();
        while !self
            .output
            .lock()
            .unwrap()
            .screen()
            .contents()
            .contains(text)
        {
            let contents = self.output.lock().unwrap().screen().contents();
            assert!(start.elapsed() < PATIENCE, "no «{text}»:\n{contents}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn type_keys(&mut self, keys: &str) {
        self.keyboard.write_all(keys.as_bytes()).unwrap();
        self.keyboard.flush().unwrap();
    }

    fn wait_for_the_end(&mut self) -> bool {
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                // The last output may still be on its way.
                thread::sleep(Duration::from_millis(200));
                return status.success();
            }
            assert!(start.elapsed() < PATIENCE, "the program did not end");
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn assert_restored(&self) {
        let output = self.output.lock().unwrap();
        let screen = output.screen();
        assert!(!screen.alternate_screen());
        assert!(!screen.hide_cursor());
        assert!(!screen.bracketed_paste());
        assert_eq!(modes(&*self.master), self.modes);
        assert_eq!(self.modes, (true, true));
    }
}

fn modes(master: &(dyn MasterPty + Send)) -> (bool, bool) {
    let settings = format!("{:?}", master.get_termios().unwrap().local_flags);
    let has = |name| {
        settings
            .split(|c: char| !c.is_alphanumeric())
            .any(|flag| flag == name)
    };
    (has("ECHO"), has("ICANON"))
}

fn shsh(folder: &tempfile::TempDir) -> CommandBuilder {
    let mut command = CommandBuilder::new(env!("CARGO_BIN_EXE_shsh"));
    command.arg("--data-dir");
    command.arg(folder.path());
    command
}

#[test]
fn the_terminal_is_restored_after_quitting() {
    let folder = tempfile::tempdir().unwrap();
    let mut window = Window::open(shsh(&folder));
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
    let mut window = Window::open(shsh(&folder));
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
