#![allow(dead_code, reason = "each test file uses a different part")]

pub mod group;

use std::path::PathBuf;

use secrecy::SecretString;
use shsh_core::{
    contacts::Introduction,
    identity::{VerifiedIdentity, VerifiedKey},
    profile::{Incoming, Outgoing, Profile},
    receiving::Received,
};
use shsh_proto::{
    SignedKey,
    content::Body,
    names::{ServerName, Username},
};
use tempfile::TempDir;

pub const NOW: u64 = 1_700_000_000_000;
pub const PASSWORD: &str = "una clave de prueba";

pub struct Person {
    pub profile: Option<Profile>,
    pub name: Username,
    pub folder: TempDir,
}

pub fn server() -> ServerName {
    "chat.example.org".parse().unwrap()
}

pub fn password() -> SecretString {
    PASSWORD.into()
}

impl Person {
    pub fn new(name: &str) -> Self {
        let folder = tempfile::tempdir().unwrap();
        let name: Username = name.parse().unwrap();
        let path = folder.path().join("shsh.db");
        let profile = Profile::create(&path, &password(), server(), name.clone()).unwrap();
        Self {
            profile: Some(profile),
            name,
            folder,
        }
    }

    pub fn path(&self) -> PathBuf {
        self.folder.path().join("shsh.db")
    }

    pub fn profile(&mut self) -> &mut Profile {
        self.profile.as_mut().unwrap()
    }

    pub fn close(&mut self) {
        self.profile = None;
    }

    pub fn reopen(&mut self) {
        self.close();
        self.profile = Some(Profile::open(&self.path(), &password()).unwrap());
    }

    pub fn identity(&mut self) -> VerifiedIdentity {
        let signed = self.profile().signed_identity().unwrap();
        VerifiedIdentity::check(&signed, &server()).unwrap()
    }

    pub fn verify(&mut self, key: &SignedKey) -> VerifiedKey {
        self.identity().verify_key(key).unwrap()
    }

    pub fn one_time_key(&mut self) -> VerifiedKey {
        let keys = self.profile().generate_one_time_keys(1).unwrap();
        self.verify(&keys[0])
    }

    pub fn send(&mut self, to: &Person, text: &str) -> Outgoing {
        self.profile()
            .send_text(&to.name, text.into(), NOW)
            .unwrap()
    }

    pub fn receive(&mut self, from: &Person, message: &Outgoing) -> Received {
        self.profile()
            .receive(&deliver(from, message), NOW)
            .unwrap()
    }

    pub fn texts(&mut self, contact: &Person) -> Vec<String> {
        let messages = self.profile().messages(&contact.name).unwrap();
        messages
            .iter()
            .map(|message| message.text.as_str().to_owned())
            .collect()
    }
}

/// What the server would hand to the recipient.
pub fn deliver(from: &Person, message: &Outgoing) -> Incoming {
    Incoming {
        delivery_id: message.delivery_id,
        sender: from.name.clone(),
        olm_type: message.olm_type,
        ciphertext: message.ciphertext.clone(),
    }
}

pub fn text_of(received: &Received) -> &str {
    match received {
        Received::New(envelope) => match &envelope.body {
            Body::Text { text, .. } => text.as_str(),
            body => panic!("not a text: {body:?}"),
        },
        other => panic!("not a new message: {other:?}"),
    }
}

/// Two people who pinned each other. Ana has a session ready to write to Beto.
pub fn ana_and_beto() -> (Person, Person) {
    let (mut ana, mut beto) = (Person::new("ana"), Person::new("beto"));
    ana.profile()
        .pin_contact(&beto.identity(), Introduction::Accepted)
        .unwrap();
    beto.profile()
        .pin_contact(&ana.identity(), Introduction::Accepted)
        .unwrap();
    let key = beto.one_time_key();
    ana.profile().start_session(&beto.name, &key).unwrap();
    (ana, beto)
}
