//! The acceptance criteria of phase 3 that need a server or a screen.

mod common;

use common::{Person, TestServer, ana_and, ana_and_beto};
use crossterm::event::KeyCode;

const NORMAL: (u16, u16) = (80, 24);
const SMALL: (u16, u16) = (40, 20);

#[tokio::test]
async fn two_people_register_add_each_other_and_chat_live() {
    let server = TestServer::start().await;
    let (mut ana, mut beto) = ana_and_beto(&server, NORMAL).await;

    ana.write("todo bien?");
    ana.sent().await;
    beto.wait_for("ana todo bien?").await;
    // His application answers that it arrived before anything else goes out.
    beto.wait_a_moment().await;
    beto.write("todo bien, ¿y vos?");
    beto.sent().await;
    ana.wait_for("beto todo bien, ¿y vos?").await;
    ana.wait_a_moment().await;
    ana.write("de diez 👍");
    ana.sent().await;
    beto.wait_for("ana de diez").await;

    assert!(ana.words().contains("vos todo bien?"));
    print!("{}{}", ana.screen(), beto.screen());
}

#[tokio::test]
async fn a_message_with_escape_sequences_is_shown_as_harmless_text() {
    use shsh_core::profile::Profile;
    let server = TestServer::start().await;
    let (mut ana, mut beto) = ana_and_beto(&server, NORMAL).await;

    // The application cleans what is typed, so a modified client writes this one.
    let path = ana.folder.path().join("profile.db");
    let elsewhere = Person::new(80, 24);
    ana.app = elsewhere.app;
    let mut profile = Profile::open(&path, &common::PASSWORD.into()).unwrap();
    let hostile = "\x1b[2J\x1b[31mhola\x1b]0;otro título\x07\u{202e} mundo\u{9b}5n\r\nfin";
    let beto_name = "beto".parse().unwrap();
    profile.send_text(&beto_name, hostile.into(), 0).unwrap();
    drop(profile);
    // On its next start, Ana's application delivers what was pending.
    ana.restart();
    ana.write(common::PASSWORD);
    ana.wait_for("● conectado").await;
    ana.wait_a_moment().await;

    beto.wait_for("ana hola mundo").await;
    let screen = beto.screen();
    assert!(screen.contains("fin"));
    assert!(!screen.contains("título"));
    assert!(!screen.chars().any(|c| c != '\n' && c.is_control()));
    assert!(!screen.contains('\u{202e}'));
}

#[tokio::test]
async fn the_interface_can_be_used_in_both_sizes() {
    for size in [NORMAL, SMALL] {
        let server = TestServer::start().await;
        let (mut ana, mut beto) = ana_and_beto(&server, size).await;
        ana.write("un mensaje bastante largo, que en una terminal angosta ocupa varias líneas");
        ana.sent().await;
        beto.wait_for("angosta ocupa varias líneas").await;

        ana.type_text("/");
        let menu = ana.screen();
        assert!(menu.contains("/agregar"), "{menu}");
        print!("{menu}");
        // The last one, even if the list does not fit.
        ana.press(KeyCode::Up);
        let menu = ana.screen();
        assert!(menu.contains("> /salir"), "{menu}");
        ana.press(KeyCode::Esc);

        ana.write("/ayuda");
        let help = ana.words();
        assert!(help.contains("Ctrl+C: salir"), "{help}");
        for _ in 0..3 {
            ana.press(KeyCode::PageDown);
        }
        let help = ana.words();
        assert!(help.contains("Cierra la aplicación"), "{help}");
        print!("{}", ana.screen());
        ana.press(KeyCode::Esc);

        ana.write("/verificar");
        let verify = ana.screen();
        let digits = verify.chars().filter(char::is_ascii_digit).count();
        assert!(
            digits >= 60 && verify.contains("C: los comparamos"),
            "{verify}"
        );
        print!("{verify}");
        ana.press(KeyCode::Char('c'));
        assert!(ana.screen().contains("✓ verificado"));

        // Back in the list, and to the chat again.
        ana.press(KeyCode::Esc);
        assert!(ana.screen().contains("CHATS"));
        print!("{}", ana.screen());
        ana.press(KeyCode::Enter);
        assert!(ana.words().contains("un mensaje bastante largo"));
        print!("{}", ana.screen());
    }
}

#[tokio::test]
async fn a_line_of_a_message_cannot_pass_for_another_message() {
    let server = TestServer::start().await;
    let (mut ana, mut beatriz) = ana_and("beatriz_1", &server, SMALL).await;
    beatriz.write("hola");
    beatriz.sent().await;
    ana.wait_for("hola").await;
    // With a long name, the text goes below the name.
    let screen = ana.screen();
    assert!(screen.contains("│ │ hola"), "{screen}");
}

/// The acceptance criterion of the mailboxes: whoever gets a copy of the database learns
/// which accounts exist, but not who talks to whom.
#[tokio::test]
async fn the_server_does_not_store_who_talks_to_whom() {
    let server = TestServer::start().await;
    let (mut ana, mut beto) = ana_and_beto(&server, NORMAL).await;
    beto.write("hola ana");
    beto.sent().await;
    ana.wait_for("beto hola ana").await;
    ana.wait_a_moment().await;
    // With something waiting on both sides, and a request that nobody read.
    let mut eva = Person::registered("evangelina", &server, NORMAL).await;
    eva.wait_a_moment().await;
    beto.wait_a_moment().await;
    beto.close();
    ana.write("para después");
    ana.wait_for("✓ vos para después").await;
    ana.write("/agregar evangelina");
    ana.wait_for("Solicitud enviada a evangelina").await;
    ana.wait_a_moment().await;

    assert_eq!(server.count("SELECT count(*) FROM letters"), 1);
    assert_eq!(server.count("SELECT count(*) FROM requests"), 1);
    assert_eq!(server.count("SELECT count(*) FROM mailboxes"), 3);
    let has = |table: &str, needle: &[u8]| {
        let bytes = server.dump(table);
        bytes.windows(needle.len()).any(|window| window == needle)
    };
    assert!(has("accounts", b"evangelina"));
    let mut own = vec![b"ana".to_vec(), b"beto".to_vec(), b"evangelina".to_vec()];
    let accounts = server.blobs("accounts");
    assert!(accounts.iter().any(|bytes| bytes.len() == 32));
    own.extend(accounts);
    for table in ["mailboxes", "letters", "requests"] {
        for needle in &own {
            assert!(!has(table, needle), "{table} has something of an account");
        }
    }
    // A letter only says which mailbox it is for, and a request, which account.
    for mailbox in server.blobs("mailboxes") {
        assert!(!has("accounts", &mailbox) && !has("requests", &mailbox));
    }
}
