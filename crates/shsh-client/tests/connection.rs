//! Losing the connection and locking, as a person sees them.

mod common;

use std::time::Duration;

use common::{PASSWORD, Person, TestServer, ana_and_beto};
use crossterm::event::KeyCode;

const SIZE: (u16, u16) = (80, 24);
const MINUTE: Duration = Duration::from_secs(60);

#[tokio::test]
async fn messages_show_how_far_they_went() {
    let mut server = TestServer::start().await;
    let (mut ana, mut beto) = ana_and_beto(&server, SIZE).await;
    beto.close();
    ana.write("hola");
    ana.wait_for("✓ vos hola").await;
    assert!(!ana.words().contains("✓✓"));

    beto.restart();
    beto.write(PASSWORD);
    beto.wait_for("ana 1").await;
    beto.wait_a_moment().await;
    ana.wait_for("✓✓ vos hola").await;
    print!("{}", ana.screen());

    server.stop();
    ana.wait_for("○ reconectando").await;
    ana.write("¿estás?");
    assert!(ana.words().contains("… vos ¿estás?"));
    print!("{}", ana.screen());
}

#[tokio::test]
async fn a_message_nobody_collected_in_a_week_is_marked() {
    let server = TestServer::start().await;
    let (mut ana, mut beto) = ana_and_beto(&server, SIZE).await;
    beto.close();
    ana.write("hola");
    ana.wait_for("✓ vos hola").await;
    ana.pass(7 * 24 * 60 * MINUTE);
    ana.write(PASSWORD);
    ana.wait_for("● conectado").await;
    ana.press(KeyCode::Enter);
    assert!(ana.words().contains("? vos hola"));
}

#[tokio::test]
async fn the_connection_comes_back_on_its_own() {
    let mut server = TestServer::start().await;
    let (mut ana, mut beto) = ana_and_beto(&server, SIZE).await;
    server.stop();
    ana.wait_for("Se cortó la conexión").await;
    beto.wait_for("○ reconectando").await;
    ana.write("escrito sin conexión");
    server.start_again().await;

    ana.wait_for("● conectado").await;
    assert!(!ana.words().contains("Se cortó la conexión"));
    beto.wait_for("● conectado").await;
    ana.wait_a_moment().await;
    beto.wait_for("ana escrito sin conexión").await;
    beto.wait_a_moment().await;
    ana.wait_for("✓✓ vos escrito sin conexión").await;
}

#[tokio::test]
async fn an_account_opened_somewhere_else_does_not_fight_for_the_connection() {
    let server = TestServer::start().await;
    let mut ana = Person::registered("ana", &server, SIZE).await;
    // A copy of the data, which only a person can make.
    let mut copy = Person::new(80, 24);
    ana.close();
    for file in ["profile.db", "settings.json"] {
        std::fs::copy(ana.folder.path().join(file), copy.folder.path().join(file)).unwrap();
    }
    ana.restart();
    ana.write(PASSWORD);
    ana.wait_for("● conectado").await;
    // Right after connecting, it could be an old connection of the same program.
    ana.pass(MINUTE);
    copy.restart();
    copy.write(PASSWORD);
    copy.wait_for("● conectado").await;
    ana.wait_for("Tu cuenta se abrió en otro lugar").await;
    ana.wait_a_moment().await;
    assert!(ana.words().contains("○ sin conexión"));
    copy.wait_a_moment().await;
    assert!(copy.words().contains("● conectado"));

    ana.write("/bloquear");
    ana.write(PASSWORD);
    ana.wait_for("● conectado").await;
}

#[tokio::test]
async fn the_automatic_lock_hides_the_chat_and_asks_for_the_password() {
    let server = TestServer::start().await;
    let (mut ana, mut beto) = ana_and_beto(&server, SIZE).await;
    ana.write("algo privado");
    ana.sent().await;
    beto.wait_for("ana algo privado").await;

    // Using the keyboard starts the count again.
    beto.pass(4 * MINUTE);
    beto.press(KeyCode::Char('x'));
    beto.pass(4 * MINUTE);
    assert!(beto.words().contains("algo privado"));
    beto.pass(MINUTE);
    let screen = beto.screen();
    assert!(screen.contains("Shsh está bloqueado"), "{screen}");
    for secret in ["algo privado", "ana", "CHATS"] {
        assert!(!screen.contains(secret), "{screen}");
    }
    print!("{screen}");

    // What arrives meanwhile is not acknowledged, so it waits in the server.
    ana.write("mientras no estabas");
    ana.wait_a_moment().await;
    assert!(ana.words().contains("✓ vos mientras no estabas"));
    beto.write("una clave equivocada");
    assert!(beto.words().contains("La contraseña no es correcta"));
    assert!(!beto.words().contains("privado"));

    beto.write(PASSWORD);
    beto.wait_for("ana 1").await;
    beto.press(KeyCode::Enter);
    let words = beto.words();
    assert!(words.contains("ana algo privado") && words.contains("ana mientras no estabas"));
}

#[tokio::test]
async fn a_key_pressed_after_the_computer_slept_only_locks() {
    let server = TestServer::start().await;
    let (mut ana, mut beto) = ana_and_beto(&server, SIZE).await;
    ana.type_text("una contraseña escrita sin mirar");
    // The clock moved, but the application did not have a chance to notice.
    ana.sleep(60 * MINUTE);
    ana.press(KeyCode::Enter);
    assert!(ana.words().contains("Shsh está bloqueado"));
    beto.wait_a_moment().await;
    assert!(!beto.words().contains("sin mirar"));
}

#[tokio::test]
async fn the_lock_command_and_its_time_can_be_used() {
    let server = TestServer::start().await;
    let mut ana = Person::registered("ana", &server, SIZE).await;
    ana.write("/autobloqueo 10");
    assert!(ana.words().contains("Minutos sin uso para bloquear: 10."));
    ana.pass(9 * MINUTE);
    assert!(ana.words().contains("CHATS"));
    ana.pass(MINUTE);
    assert!(ana.words().contains("Shsh está bloqueado"));

    // It is remembered, together with the language.
    ana.restart();
    ana.write(PASSWORD);
    ana.pass(9 * MINUTE);
    assert!(ana.words().contains("CHATS"));
    ana.write("/lock");
    assert!(ana.words().contains("Shsh está bloqueado"));

    // A value that the command would not accept has no effect.
    let settings = ana.folder.path().join("settings.json");
    std::fs::write(settings, r#"{"language":"es","auto_lock_minutes":9999}"#).unwrap();
    ana.restart();
    ana.write(PASSWORD);
    ana.pass(5 * MINUTE);
    assert!(ana.words().contains("Shsh está bloqueado"));
}
