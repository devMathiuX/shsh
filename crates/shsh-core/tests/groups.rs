//! Groups in the local database, and databases that were made before groups existed.

mod common;

use common::{Person, ana_and_beto, password};
use rusqlite::Connection;
use shsh_core::{Error, group::Outcome, profile::Profile};
use shsh_proto::group::{Action, GroupName, Role};

fn name(value: &str) -> GroupName {
    value.to_owned().try_into().unwrap()
}

#[test]
fn a_group_survives_closing_and_reopening() {
    let mut ana = Person::new("ana");
    let group = ana.profile().create_group(name("viaje")).unwrap();
    let first = ana
        .profile()
        .change_group(&group, Action::Rename(name("sur")))
        .unwrap();
    ana.reopen();

    let groups = ana.profile().groups().unwrap();
    assert_eq!(groups.len(), 1);
    let state = groups[0].state();
    assert_eq!((state.name.as_str(), groups[0].revision()), ("sur", 1));
    assert_eq!(state.members[0].role, Role::Owner);
    let again = ana.profile().receive_group_changes(&group, &[first]);
    assert_eq!(again.unwrap(), Outcome::Known);
    let unknown = ana.profile().change_group(&[0; 16], Action::Dissolve);
    assert!(matches!(unknown, Err(Error::UnknownGroup)));
}

#[test]
fn the_name_of_a_group_does_not_appear_in_the_data_files() {
    let mut ana = Person::new("ana");
    let secret = "despedida de caro";
    ana.profile().create_group(name(secret)).unwrap();
    ana.close();
    for file in std::fs::read_dir(ana.folder.path()).unwrap() {
        let bytes = std::fs::read(file.unwrap().path()).unwrap();
        assert!(!bytes.windows(secret.len()).any(|w| w == secret.as_bytes()));
    }
}

#[test]
fn a_database_of_the_first_version_is_updated_and_keeps_everything() {
    let (mut ana, mut beto) = ana_and_beto();
    let message = ana.send(&beto, "antes de actualizar");
    beto.receive(&ana, &message);
    beto.close();
    // Version 4 has everything that this version has, except for the groups.
    let old = Connection::open(beto.path()).unwrap();
    old.execute_batch("DROP TABLE groups; PRAGMA user_version = 4;")
        .unwrap();
    drop(old);

    // A wrong password changes nothing.
    assert!(matches!(
        Profile::open(&beto.path(), &"otra clave de prueba".into()),
        Err(Error::WrongPassword)
    ));
    for _ in 0..2 {
        beto.reopen();
        let messages = beto.profile().messages(&ana.name).unwrap();
        assert_eq!(messages[0].text.as_str(), "antes de actualizar");
    }
    let reply = beto.send(&ana, "después");
    ana.receive(&beto, &reply);
    beto.profile().create_group(name("viaje")).unwrap();
    assert_eq!(beto.profile().groups().unwrap().len(), 1);
}

#[test]
fn a_database_of_a_later_version_is_not_touched() {
    let mut ana = Person::new("ana");
    ana.close();
    let later = Connection::open(ana.path()).unwrap();
    later.execute_batch("PRAGMA user_version = 99;").unwrap();
    drop(later);
    assert!(matches!(
        Profile::open(&ana.path(), &password()),
        Err(Error::UnsupportedDatabase)
    ));
}
