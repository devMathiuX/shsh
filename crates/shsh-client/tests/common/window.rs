//! The real program in a real terminal.
#![allow(dead_code, reason = "each test file uses a different part")]

use std::{
    io::{Read, Write},
    path::Path,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};

const PATIENCE: Duration = Duration::from_secs(20);

pub struct Window {
    pub output: Arc<Mutex<vt100::Parser>>,
    keyboard: Box<dyn Write + Send>,
    pub child: Box<dyn Child + Send + Sync>,
    pub master: Box<dyn MasterPty + Send>,
    /// Whether the terminal echoed and waited for lines before the program started.
    modes: (bool, bool),
}

impl Window {
    pub fn open(command: CommandBuilder) -> Self {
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

    pub fn wait_for(&self, text: &str) {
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

    pub fn shows(&self, text: &str) -> bool {
        let output = self.output.lock().unwrap();
        output.screen().contents().contains(text)
    }

    /// Stops the program without giving it a chance to do anything else.
    pub fn kill(&mut self) {
        let id = self.child.process_id().unwrap().to_string();
        let kill = std::process::Command::new("kill")
            .args(["-9", &id])
            .status()
            .unwrap();
        assert!(kill.success());
        assert!(!self.wait_for_the_end());
    }

    pub fn type_keys(&mut self, keys: &str) {
        self.keyboard.write_all(keys.as_bytes()).unwrap();
        self.keyboard.flush().unwrap();
    }

    pub fn wait_for_the_end(&mut self) -> bool {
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

    pub fn assert_restored(&self) {
        let output = self.output.lock().unwrap();
        let screen = output.screen();
        assert!(!screen.alternate_screen());
        assert!(!screen.hide_cursor());
        assert!(!screen.bracketed_paste());
        assert_eq!(modes(&*self.master), self.modes);
        assert_eq!(self.modes, (true, true));
    }
}

pub fn modes(master: &(dyn MasterPty + Send)) -> (bool, bool) {
    let settings = format!("{:?}", master.get_termios().unwrap().local_flags);
    let has = |name| {
        settings
            .split(|c: char| !c.is_alphanumeric())
            .any(|flag| flag == name)
    };
    (has("ECHO"), has("ICANON"))
}

pub fn shsh(folder: &Path) -> CommandBuilder {
    let mut command = CommandBuilder::new(env!("CARGO_BIN_EXE_shsh"));
    command.arg("--data-dir");
    command.arg(folder);
    command
}
