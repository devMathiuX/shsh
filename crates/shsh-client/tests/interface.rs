//! Everyday situations beyond the acceptance criteria.

mod common;

use common::{PASSWORD, Person, TestServer, ana_and_beto};
use crossterm::event::KeyCode;

const SIZE: (u16, u16) = (80, 24);

#[tokio::test]
async fn the_first_start_explains_every_mistake() {
    let server = TestServer::start().await;
    let mut ana = Person::new(80, 24);
    assert!(ana.screen().contains("Choose a language"));
    ana.press(KeyCode::Down);
    ana.press(KeyCode::Enter);
    assert!(ana.screen().contains("Which server"));
    ana.press(KeyCode::Esc);
    ana.press(KeyCode::Up);
    ana.press(KeyCode::Enter);

    ana.write("no es un servidor");
    assert!(ana.screen().contains("no es válido"));
    ana.press(KeyCode::Esc);
    ana.press(KeyCode::Enter);
    // Nobody listens there.
    ana.write("127.0.0.1:1");
    ana.wait_for("No se pudo conectar").await;
    for _ in 0.."127.0.0.1:1".len() {
        ana.press(KeyCode::Backspace);
    }
    ana.write(&server.name);
    ana.wait_for("nombre de usuario").await;
    ana.write("Ana!");
    assert!(ana.screen().contains("Usá de 3 a 20"));
    ana.press(KeyCode::Esc);
    ana.press(KeyCode::Enter);
    ana.wait_for("nombre de usuario").await;
    ana.write("ana");

    ana.write("corta");
    assert!(ana.screen().contains("al menos 10 caracteres."));
    assert!(!ana.screen().contains("corta"));
    ana.press(KeyCode::Esc);
    ana.write("ana");
    ana.write(PASSWORD);
    ana.write("otra cosa distinta");
    assert!(ana.screen().contains("no coinciden"));
    assert!(!ana.folder.path().join("profile.db").exists());
    ana.write(PASSWORD);
    ana.write(PASSWORD);
    ana.wait_for("● conectado").await;
}

/// It never waits, so nothing gets to connect.
#[tokio::test]
async fn the_public_server_is_used_unless_another_is_typed() {
    let mut ana = Person::new(80, 24);
    ana.press(KeyCode::Enter);
    print!("{}", ana.screen());
    assert!(ana.words().contains("Enter para usar shsh-chat.fly.dev"));
    ana.press(KeyCode::Enter);
    assert!(ana.words().contains("Conectando con shsh-chat.fly.dev"));
    ana.press(KeyCode::Esc);

    for _ in 0.."shsh-chat.fly.dev".len() {
        ana.press(KeyCode::Backspace);
    }
    ana.write("chat.example.org");
    assert!(ana.words().contains("Conectando con chat.example.org"));
}

#[tokio::test]
async fn the_suggested_password_works() {
    let server = TestServer::start().await;
    let mut ana = Person::new(80, 24);
    ana.press(KeyCode::Enter);
    ana.write(&server.name);
    ana.wait_for("nombre de usuario").await;
    ana.write("ana");

    let suggestion = |ana: &mut Person| {
        let screen = ana.screen();
        let mut lines = screen
            .lines()
            .skip_while(|line| !line.contains("Sugerencia"));
        let line = lines.nth(1).unwrap().trim_matches(['│', ' ']);
        line.to_owned()
    };
    let first = suggestion(&mut ana);
    ana.control('n');
    let phrase = suggestion(&mut ana);
    assert_ne!(first, phrase);
    assert_eq!(phrase.split(' ').count(), 5);
    ana.press(KeyCode::Tab);
    ana.press(KeyCode::Enter);
    assert!(!ana.screen().contains(&phrase));
    ana.write(&phrase);
    ana.wait_for("● conectado").await;

    ana.restart();
    ana.write(&phrase);
    ana.wait_for("● conectado").await;
}

#[tokio::test]
async fn a_name_that_is_taken_leads_back_to_choosing_one() {
    let server = TestServer::start().await;
    let _ana = Person::registered("ana", &server, SIZE).await;
    let mut other = Person::new(80, 24);
    other.press(KeyCode::Enter);
    other.write(&server.name);
    other.wait_for("nombre de usuario").await;
    other.write("ana");
    other.write(PASSWORD);
    other.write(PASSWORD);
    other.wait_for("Ese nombre no está disponible").await;
    assert!(!other.folder.path().join("profile.db").exists());

    other.write("ana_2");
    other.write(PASSWORD);
    other.write(PASSWORD);
    other.wait_for("● conectado").await;
}

#[tokio::test]
async fn chats_are_there_after_signing_in_again() {
    let server = TestServer::start().await;
    let (mut ana, mut beto) = ana_and_beto(&server, SIZE).await;
    ana.write("hola");
    ana.sent().await;
    beto.wait_for("ana hola").await;
    beto.restart();
    beto.write("una clave equivocada");
    assert!(beto.screen().contains("La contraseña no es correcta"));

    // What arrives meanwhile waits in the server.
    ana.write("¿seguís ahí?");
    ana.wait_a_moment().await;
    beto.write(PASSWORD);
    beto.wait_for("ana 1").await;
    beto.press(KeyCode::Enter);
    let words = beto.words();
    assert!(words.contains("ana hola") && words.contains("ana ¿seguís ahí?"));
    beto.press(KeyCode::Esc);
    assert!(!beto.words().contains("ana 1"));
}

#[tokio::test]
async fn adding_explains_what_went_wrong() {
    let server = TestServer::start().await;
    let (mut ana, _beto) = ana_and_beto(&server, SIZE).await;
    ana.write("/add nadie");
    ana.wait_for("No existe una cuenta con el nombre nadie")
        .await;
    ana.write("/add ana");
    assert!(ana.screen().contains("Ese es tu propio nombre"));
    ana.write("/agregar beto");
    assert!(ana.screen().contains("beto ya es tu contacto"));
    ana.write("/nada");
    assert!(ana.screen().contains("No existe ese comando"));
}

#[tokio::test]
async fn requests_can_be_rejected_and_contacts_blocked() {
    let server = TestServer::start().await;
    let mut eva = Person::registered("eva", &server, SIZE).await;
    let (mut ana, mut beto) = ana_and_beto(&server, SIZE).await;
    eva.write("/agregar beto");
    eva.wait_a_moment().await;
    beto.wait_for("eva quiere hablar con vos").await;
    beto.press(KeyCode::Esc);
    beto.press(KeyCode::Down);
    beto.press(KeyCode::Enter);
    // Neither typing nor an extra Enter answers.
    beto.write("hola");
    assert!(beto.words().contains("Aceptar"));
    beto.press(KeyCode::Up);
    beto.press(KeyCode::Enter);
    assert!(!beto.words().contains("eva"));

    beto.press(KeyCode::Up);
    beto.press(KeyCode::Enter);
    beto.write("/bloquear-contacto");
    assert!(beto.words().contains("Bloqueaste a ana"));
    ana.write("¿me leés?");
    ana.wait_a_moment().await;
    beto.wait_a_moment().await;
    beto.write("/unblock");
    ana.write("¿y ahora?");
    ana.sent().await;
    beto.wait_for("ana ¿y ahora?").await;
    assert!(!beto.words().contains("¿me leés?"));
}

#[tokio::test]
async fn the_language_changes_and_is_remembered() {
    let server = TestServer::start().await;
    let mut ana = Person::registered("ana", &server, SIZE).await;
    ana.write("/idioma en");
    assert!(ana.screen().contains("● connected"));
    ana.restart();
    assert!(ana.screen().contains("Password"));
}

#[tokio::test]
async fn the_menu_completes_commands() {
    let server = TestServer::start().await;
    let mut ana = Person::registered("ana", &server, SIZE).await;
    ana.type_text("/ag");
    ana.press(KeyCode::Enter);
    assert!(ana.screen().contains("> /agregar "));
    ana.press(KeyCode::Esc);
    ana.type_text("/");
    ana.press(KeyCode::Up);
    ana.press(KeyCode::Enter);
    assert!(ana.app.should_quit());
}

#[tokio::test]
async fn long_chats_scroll_and_very_small_terminals_do_not_fail() {
    let server = TestServer::start().await;
    let (mut ana, mut beto) = ana_and_beto(&server, (40, 20)).await;
    for number in 0..30 {
        ana.write(&format!("mensaje_{number}_"));
    }
    ana.wait_a_moment().await;
    beto.wait_for("mensaje_29_").await;
    assert!(!beto.screen().contains("mensaje_0_"));
    for _ in 0..10 {
        beto.press(KeyCode::PageUp);
    }
    assert!(beto.screen().contains("mensaje_0_"));
    beto.press(KeyCode::PageDown);
    beto.press(KeyCode::PageDown);
    beto.press(KeyCode::PageDown);
    beto.press(KeyCode::PageDown);
    beto.press(KeyCode::PageDown);
    assert!(beto.screen().contains("mensaje_29_"));

    beto.type_text("/");
    for width in 1..70 {
        for height in 1..26 {
            beto.terminal.backend_mut().resize(width, height);
            beto.screen();
        }
    }
}

#[tokio::test]
async fn nothing_depends_on_color() {
    use ratatui::style::Color;
    use shsh_client::{app::App, files::Files};
    let server = TestServer::start().await;
    let mut ana = Person::registered("ana", &server, SIZE).await;
    let elsewhere = Person::new(80, 24);
    ana.app = elsewhere.app;
    let files = Files::new(Some(ana.folder.path().to_owned())).unwrap();
    ana.app = App::new(files, false);
    ana.write(PASSWORD);
    ana.wait_for("● conectado").await;
    let buffer = ana.terminal.backend().buffer();
    assert!(
        buffer
            .content()
            .iter()
            .all(|c| c.fg == Color::Reset && c.bg == Color::Reset)
    );
}
