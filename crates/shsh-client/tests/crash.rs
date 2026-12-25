//! The real program, stopped with no warning.
#![cfg(unix)]

mod common;
#[path = "common/window.rs"]
mod window;

use std::{thread::sleep, time::Duration};

use common::{PASSWORD, Person, TestServer, ana_and_beto};
use crossterm::event::KeyCode;
use window::{Window, shsh};

const SIZE: (u16, u16) = (80, 40);
const ROUNDS: u64 = 10;

fn open(person: &Person) -> Window {
    let mut window = Window::open(shsh(person.folder.path()));
    window.wait_for("Contraseña");
    window.type_keys(&format!("{PASSWORD}\r"));
    window
}

#[tokio::test(flavor = "multi_thread")]
async fn stopping_the_program_does_not_lose_or_repeat_messages() {
    let server = TestServer::start().await;
    let (mut ana, mut beto) = ana_and_beto(&server, SIZE).await;
    beto.close();

    // While it receives, a little later each time.
    for round in 0..ROUNDS {
        ana.write(&format!("recibido_{round}_a"));
        ana.write(&format!("recibido_{round}_b"));
        ana.wait_a_moment().await;
        let mut window = open(&beto);
        sleep(Duration::from_millis(60 + round * 40));
        window.kill();
    }
    // Right after writing.
    for round in 0..3 {
        let text = format!("enviado_{round}_");
        let mut window = open(&beto);
        window.wait_for("CHATS");
        window.type_keys(&format!("\r{text}\r"));
        window.wait_for(&format!("vos  {text}"));
        window.kill();
    }

    beto.restart();
    beto.write(PASSWORD);
    beto.wait_for("● conectado").await;
    beto.press(KeyCode::Enter);
    beto.wait_for(&format!("recibido_{}_b", ROUNDS - 1)).await;
    beto.wait_a_moment().await;
    ana.wait_for("enviado_2_").await;
    ana.wait_a_moment().await;

    for (person, name) in [(&mut beto, "recibido_"), (&mut ana, "enviado_")] {
        let words = person.words();
        let shown: Vec<_> = words.split(' ').filter(|w| w.starts_with(name)).collect();
        let expected: Vec<_> = if name == "recibido_" {
            (0..ROUNDS)
                .flat_map(|round| ["a", "b"].map(|part| format!("recibido_{round}_{part}")))
                .collect()
        } else {
            (0..3).map(|round| format!("enviado_{round}_")).collect()
        };
        assert_eq!(shown, expected);
        assert!(!words.contains("ilegible"));
    }
    // The sessions still work in both directions.
    ana.write("sigue_todo_bien");
    ana.sent().await;
    beto.wait_for("ana sigue_todo_bien").await;
    beto.wait_a_moment().await;
    ana.wait_for("✓✓ vos sigue_todo_bien").await;
}
