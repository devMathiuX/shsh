//! Takes over the terminal and always gives it back as it was.

use std::{
    io::{self, stdout},
    panic,
    sync::Once,
};

use crossterm::{
    event::{DisableBracketedPaste, EnableBracketedPaste},
    execute,
};
use ratatui::DefaultTerminal;

/// Runs `work` on the full screen. The terminal is restored when it ends, fails or panics.
pub fn with<T>(work: impl FnOnce(&mut DefaultTerminal) -> io::Result<T>) -> io::Result<T> {
    /// Also runs while a panic unwinds.
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            restore();
        }
    }

    restore_before_panic_messages();
    let _restore = Restore;
    let mut terminal = ratatui::try_init()?;
    execute!(stdout(), EnableBracketedPaste)?;
    work(&mut terminal)
}

fn restore() {
    let _ = execute!(stdout(), DisableBracketedPaste);
    // It also shows the cursor again. If it fails, there is nothing else to try.
    let _ = execute!(stdout(), crossterm::cursor::Show);
    let _ = ratatui::try_restore();
}

/// Otherwise the message would be written on the alternate screen and lost with it.
/// This also covers panics in tasks that do not end the program.
fn restore_before_panic_messages() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let previous = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            restore();
            previous(info);
        }));
    });
}

/// Completes when the system asks the program to end, such as when its window closes.
pub async fn stop_requested() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let (Ok(mut terminate), Ok(mut hangup)) = (
            signal(SignalKind::terminate()),
            signal(SignalKind::hangup()),
        ) {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = hangup.recv() => {}
            }
            return;
        }
    }
    std::future::pending().await
}
