//! Every command that deletes, with the other person connected and disconnected.

mod common;

use std::{fs, time::Duration};

use common::{PASSWORD, Person, TestServer, ana_and_beto};
use crossterm::event::KeyCode;

const SIZE: (u16, u16) = (80, 30);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// Two people who wrote "palabra_a", "palabra_b" and "palabra_c", with Beto connected or not.
async fn chat(server: &TestServer, connected: bool) -> (Person, Person) {
    let (mut ana, mut beto) = ana_and_beto(server, SIZE).await;
    ana.write("palabra_a");
    ana.sent().await;
    beto.wait_for("ana palabra_a").await;
    beto.wait_a_moment().await;
    beto.write("palabra_b");
    beto.sent().await;
    ana.wait_for("beto palabra_b").await;
    ana.wait_a_moment().await;
    ana.write("palabra_c");
    ana.sent().await;
    beto.wait_for("ana palabra_c").await;
    beto.wait_a_moment().await;
    ana.wait_for("✓✓ vos palabra_c").await;
    beto.wait_for("✓✓ vos palabra_b").await;
    if !connected {
        beto.close();
    }
    (ana, beto)
}

/// Opens Beto's application again if it was closed, with the chat on the screen.
async fn come_back(beto: &mut Person, connected: bool) {
    if !connected {
        beto.restart();
        beto.write(PASSWORD);
        beto.wait_for("● conectado").await;
        beto.press(KeyCode::Enter);
    }
    beto.wait_a_moment().await;
}

fn shows(person: &mut Person, text: &str) -> bool {
    person.words().contains(text)
}

#[tokio::test]
async fn a_message_is_deleted_for_both() {
    for connected in [true, false] {
        let server = TestServer::start().await;
        let (mut ana, mut beto) = chat(&server, connected).await;
        ana.write("/borrar 9");
        assert!(shows(&mut ana, "No hay un mensaje con ese número"));
        // One of each person.
        ana.write("/borrar 2");
        ana.write("/delete 1");
        assert!(shows(&mut ana, "borrado solicitado a beto"));
        assert!(shows(&mut ana, "sin confirmar: 2"));
        assert!(!shows(&mut ana, "vos palabra_a") && !shows(&mut ana, "beto palabra_b"));
        assert!(shows(&mut ana, "3") && shows(&mut ana, "vos palabra_c"));
        ana.wait_a_moment().await;

        come_back(&mut beto, connected).await;
        assert!(!shows(&mut beto, "ana palabra_a") && !shows(&mut beto, "vos palabra_b"));
        assert!(shows(&mut beto, "ana palabra_c"));
        ana.wait_a_moment().await;
        assert!(shows(&mut ana, "Borrado confirmado por el equipo de beto"));
        assert!(!shows(&mut ana, "sin confirmar"));
    }
}

#[tokio::test]
async fn a_chat_is_cleared_for_both() {
    for connected in [true, false] {
        let server = TestServer::start().await;
        let (mut ana, mut beto) = chat(&server, connected).await;
        ana.write("/vaciar");
        assert!(shows(&mut ana, "Vaciar el chat con beto"));
        ana.press(KeyCode::Esc);
        assert!(shows(&mut ana, "vos palabra_a"));
        ana.write("/vaciar");
        print!("{}", ana.screen());
        ana.press(KeyCode::Char('s'));
        assert!(!shows(&mut ana, "palabra_a") && !shows(&mut ana, "palabra_b"));
        ana.wait_a_moment().await;
        ana.write("de cero");
        ana.wait_a_moment().await;

        come_back(&mut beto, connected).await;
        assert!(!shows(&mut beto, "palabra_a") && !shows(&mut beto, "palabra_b"));
        assert!(shows(&mut beto, "ana de cero"));
        ana.wait_for("Borrado confirmado").await;
    }
}

#[tokio::test]
async fn new_messages_expire_for_both() {
    for connected in [true, false] {
        let server = TestServer::start().await;
        let (mut ana, mut beto) = chat(&server, connected).await;
        ana.write("/autoborrar 1m");
        assert!(shows(&mut ana, "se borran a los 1m"));
        ana.write("fugaz");
        ana.wait_a_moment().await;
        ana.wait_a_moment().await;
        come_back(&mut beto, connected).await;
        assert!(shows(&mut beto, "ana fugaz"));
        assert!(shows(&mut beto, "se borran a los 1m"));
        beto.write("efímero");
        beto.wait_a_moment().await;
        ana.wait_for("beto efímero").await;

        for person in [&mut ana, &mut beto] {
            person.pass(Duration::from_secs(61));
            assert!(!shows(person, "fugaz") && !shows(person, "efímero"));
            assert!(shows(person, "palabra_a"));
        }
        ana.write("/autoborrar no");
        assert!(shows(&mut ana, "ya no vencen"));
        assert!(!shows(&mut ana, "se borran a los"));
    }
}

#[tokio::test]
async fn what_expired_while_closed_is_never_shown() {
    let server = TestServer::start().await;
    let (mut ana, mut beto) = chat(&server, true).await;
    ana.write("/autoborrar 10m");
    ana.write("fugaz");
    ana.wait_a_moment().await;
    beto.wait_for("ana fugaz").await;
    beto.close();
    beto.sleep(Duration::from_secs(601));
    beto.restart();
    beto.write(PASSWORD);
    beto.press(KeyCode::Enter);
    assert!(shows(&mut beto, "ana palabra_a") && !shows(&mut beto, "fugaz"));
}

#[tokio::test]
async fn a_temporary_chat_is_not_saved_by_either() {
    for connected in [true, false] {
        let server = TestServer::start().await;
        let (mut ana, mut beto) = chat(&server, connected).await;
        ana.write("/temporal");
        assert!(shows(&mut ana, "se pierde al cerrar o bloquear"));
        ana.write("en el aire");
        ana.wait_a_moment().await;
        ana.wait_a_moment().await;
        come_back(&mut beto, connected).await;
        assert!(shows(&mut beto, "ana en el aire"));
        beto.write("también");
        beto.wait_a_moment().await;
        ana.wait_for("beto también").await;
        print!("{}", ana.screen());

        ana.write("/bloquear");
        ana.write(PASSWORD);
        ana.press(KeyCode::Enter);
        beto.restart();
        beto.write(PASSWORD);
        beto.press(KeyCode::Enter);
        for person in [&mut ana, &mut beto] {
            assert!(shows(person, "palabra_a") && shows(person, "Temporal:"));
            assert!(!shows(person, "en el aire") && !shows(person, "también"));
        }
    }
}

#[tokio::test]
async fn every_chat_is_cleared_with_the_password_and_the_word() {
    for connected in [true, false] {
        let server = TestServer::start().await;
        let (mut ana, mut beto) = chat(&server, connected).await;
        ana.write("/borrar-todo");
        assert!(shows(&mut ana, "Borrar todos los chats"));
        ana.write("una clave equivocada");
        assert!(!shows(&mut ana, "equivocada"));
        ana.write("ELIMINAR");
        assert!(shows(&mut ana, "La contraseña no es correcta"));
        ana.write("/borrar-todo");
        ana.write(PASSWORD);
        ana.write("eliminar");
        assert!(shows(&mut ana, "La palabra no coincide"));
        assert!(shows(&mut ana, "vos palabra_a"));

        ana.write("/borrar-todo");
        ana.write(PASSWORD);
        ana.write("ELIMINAR");
        assert!(shows(&mut ana, "Todos los chats se vaciaron acá"));
        assert!(!shows(&mut ana, "palabra_a"));
        ana.wait_a_moment().await;
        come_back(&mut beto, connected).await;
        assert!(!shows(&mut beto, "palabra_a") && !shows(&mut beto, "palabra_c"));
        ana.wait_for("Borrado confirmado").await;
    }
}

#[tokio::test]
async fn an_account_is_deleted_everywhere() {
    for connected in [true, false] {
        let server = TestServer::start().await;
        let (mut ana, mut beto) = chat(&server, connected).await;
        ana.write("/temporal");
        ana.wait_a_moment().await;
        ana.write("/eliminar-cuenta");
        ana.write(PASSWORD);
        print!("{}", ana.screen());
        ana.write("ELIMINAR");
        ana.wait_for("Tu cuenta y los datos de este equipo se eliminaron")
            .await;

        // Nothing is left on the device, not even the folder.
        assert!(!ana.folder.path().exists());
        let count = |query| server.count(query);
        assert_eq!(count("SELECT count(*) FROM accounts"), 1);
        assert_eq!(
            count("SELECT count(*) FROM accounts WHERE username = 'ana'"),
            0
        );
        assert_eq!(count("SELECT count(*) FROM deleted_usernames"), 1);
        // Only Beto's mailbox is left, with what it takes to tell him.
        assert_eq!(count("SELECT count(*) FROM mailboxes"), 1);
        if !connected {
            assert_eq!(count("SELECT count(*) FROM letters WHERE persistent"), 1);
        }

        come_back(&mut beto, connected).await;
        assert!(shows(&mut beto, "ana eliminó su cuenta"));
        assert!(!shows(&mut beto, "Temporal:"));
        assert!(!shows(&mut beto, "palabra_a") && !shows(&mut beto, "palabra_b"));
        assert_eq!(count("SELECT count(*) FROM letters"), 0);

        // Nobody else can take the name.
        ana.press(KeyCode::Enter);
        ana.write(&server.name);
        ana.wait_for("nombre de usuario").await;
        ana.write("ana");
        ana.write(PASSWORD);
        ana.write(PASSWORD);
        ana.wait_for("Ese nombre no está disponible").await;
    }
}

#[tokio::test]
async fn an_account_is_not_deleted_without_a_connection_unless_it_is_accepted() {
    let mut server = TestServer::start().await;
    let (mut ana, _beto) = chat(&server, true).await;
    server.stop();
    ana.wait_for("○ reconectando").await;
    let ask = |ana: &mut Person| {
        ana.write("/eliminar-cuenta");
        ana.write(PASSWORD);
        ana.write("ELIMINAR");
        assert!(ana.words().contains("No hay conexión"));
    };
    ask(&mut ana);
    ana.press(KeyCode::Esc);
    assert!(shows(&mut ana, "vos palabra_a"));
    assert!(ana.folder.path().join("profile.db").exists());

    ask(&mut ana);
    print!("{}", ana.screen());
    ana.press(KeyCode::Char('s'));
    assert!(shows(&mut ana, "La cuenta sigue en el servidor"));
    assert!(!ana.folder.path().exists());
}

#[tokio::test]
async fn deleting_an_account_goes_on_after_closing() {
    let server = TestServer::start().await;
    let (mut ana, mut beto) = chat(&server, true).await;
    ana.write("/eliminar-cuenta");
    ana.write(PASSWORD);
    ana.write("ELIMINAR");
    // Nothing that the server answers is processed before closing.
    ana.restart();
    ana.write(PASSWORD);
    assert!(shows(&mut ana, "Eliminar la cuenta"));
    ana.wait_for("Tu cuenta y los datos de este equipo se eliminaron")
        .await;
    beto.wait_for("ana eliminó su cuenta").await;
}

#[tokio::test]
async fn an_order_arrives_after_more_than_a_week() {
    let mut server = TestServer::start_with_manual_clock().await;
    let (mut ana, mut beto) = chat(&server, false).await;
    ana.write("se vence");
    ana.wait_a_moment().await;
    ana.write("/borrar 1");
    ana.wait_a_moment().await;
    server.pass(30 * DAY);
    // Starting again also deletes what expired.
    server.stop();
    server.start_again().await;

    come_back(&mut beto, false).await;
    assert!(!shows(&mut beto, "se vence"));
    assert!(!shows(&mut beto, "ana palabra_a"));
    assert!(shows(&mut beto, "vos palabra_b") && shows(&mut beto, "ana palabra_c"));
    ana.wait_for("Borrado confirmado").await;
}

#[tokio::test]
async fn files_that_are_not_from_the_application_stay() {
    let server = TestServer::start().await;
    let mut ana = Person::registered("ana", &server, SIZE).await;
    let other = ana.folder.path().join("notas.txt");
    fs::write(&other, "mías").unwrap();
    ana.write("/delete-account");
    ana.write(PASSWORD);
    ana.write("ELIMINAR");
    ana.wait_for("se eliminaron").await;
    let left: Vec<_> = fs::read_dir(ana.folder.path()).unwrap().collect();
    assert_eq!(left.len(), 1);
    assert!(other.exists());
}
