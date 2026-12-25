//! What a modified client or server can try. Each case comes from `docs/SECURITY_REVIEW.md`.

mod common;

use common::{NOW, Person, server};
use shsh_core::{
    contacts::Introduction,
    engine::{Action, Engine, Event, Fault, LinkId, Notice},
    identity::VerifiedIdentity,
    profile::Incoming,
    receiving::Received,
    seal::{Destination, seal},
};
use shsh_proto::{
    IdentityKeys, KeyKind, Signature, SignedIdentity, SignedKey, SignedSealingKey,
    content::{Body, Envelope},
    mailbox::Letter,
    signing,
    transport::{ClientFrame, ClientMessage, MAX_ACKS, ServerFrame, ServerMessage},
};
use vodozemac::{
    Curve25519PublicKey,
    olm::{Account, SessionConfig},
};

/// Somebody who can sign anything, because they do not use this program.
struct Mallory(Account);

impl Mallory {
    fn sign(&self, domain: &str, fields: &[&[u8]]) -> Signature {
        let bytes = signing::encode(domain, fields).unwrap();
        Signature(self.0.sign(bytes).to_bytes())
    }

    fn identity(&self) -> SignedIdentity {
        let keys = IdentityKeys {
            ed25519: *self.0.ed25519_key().as_bytes(),
            curve25519: self.0.curve25519_key().to_bytes(),
        };
        let server = server();
        let fields: [&[u8]; 4] = [
            server.as_str().as_bytes(),
            b"mallory",
            &keys.ed25519,
            &keys.curve25519,
        ];
        SignedIdentity {
            username: "mallory".parse().unwrap(),
            keys,
            signature: self.sign(signing::IDENTITY, &fields),
        }
    }

    fn signed_key(&self, key: [u8; 32]) -> SignedKey {
        SignedKey {
            kind: KeyKind::OneTime,
            key,
            signature: self.sign_key(signing::ONE_TIME_KEY, &key),
        }
    }

    fn sealing_key(&self, key: [u8; 32]) -> SignedSealingKey {
        SignedSealingKey {
            key,
            signature: self.sign_key(signing::SEALING_KEY, &key),
        }
    }

    fn sign_key(&self, domain: &str, key: &[u8; 32]) -> Signature {
        self.sign(domain, &[server().as_str().as_bytes(), b"mallory", key])
    }
}

/// Answers what any account needs, and returns what is left to answer.
fn go_on(engine: &mut Engine) -> Vec<(LinkId, ClientFrame)> {
    let mut left = Vec::new();
    while let Some(action) = engine.next_action() {
        let (link, frame) = match action {
            Action::Open(link) => {
                engine.opened(link, NOW).unwrap();
                continue;
            }
            Action::Send(link, frame) => (link, ClientFrame::decode(&frame).unwrap()),
            Action::Close(_) => continue,
        };
        let answer = match frame.message {
            ClientMessage::ClientHello { .. } => ServerMessage::ServerHello {
                version: 2,
                challenge: [7; 32],
            },
            ClientMessage::Register { .. } | ClientMessage::Login { .. } => {
                ServerMessage::Authenticated {
                    server_time_ms: NOW,
                    one_time_keys: 100,
                }
            }
            ClientMessage::PublishKeys { .. } => {
                ServerMessage::KeysPublished { one_time_keys: 100 }
            }
            ClientMessage::CreateMailbox { .. } => ServerMessage::MailboxOpened,
            _ => {
                left.push((link, frame));
                continue;
            }
        };
        answer_with(engine, link, frame.request_id, answer).unwrap();
    }
    left
}

fn go_online(engine: &mut Engine) -> Vec<(LinkId, ClientFrame)> {
    engine.tick(NOW).unwrap();
    let left = go_on(engine);
    assert!(engine.is_online());
    left
}

fn answer_with(
    engine: &mut Engine,
    link: LinkId,
    id: u32,
    message: ServerMessage,
) -> Result<(), Fault> {
    let request_id = Some(id);
    let frame = ServerFrame {
        request_id,
        message,
    };
    engine.receive(link, &frame.encode().unwrap(), NOW)
}

fn warns_about(engine: &mut Engine, warning: &Notice) -> bool {
    let mut events = std::iter::from_fn(|| engine.next_event());
    events.any(|event| event == Event::Notice(warning.clone()))
}

#[test]
fn someone_with_useless_keys_does_not_cause_a_failure() {
    let mallory = Mallory(Account::new());
    let name = mallory.identity().username;
    let usable = Mallory(Account::new()).0.curve25519_key().to_bytes();
    // Well signed, but they cannot be used to agree on a secret.
    for (key, sealing) in [([0; 32], usable), (usable, [0; 32])] {
        let mut ana = Person::new("ana");
        let mut engine = Engine::new(ana.profile.take().unwrap());
        go_online(&mut engine);
        engine.add_contact(&name, NOW).unwrap();
        let (link, claim) = go_on(&mut engine).remove(0);
        assert!(matches!(claim.message, ClientMessage::ClaimKey { .. }));
        let answer = ServerMessage::ClaimedKey {
            identity: mallory.identity(),
            key: mallory.signed_key(key),
            sealing: mallory.sealing_key(sealing),
        };
        answer_with(&mut engine, link, claim.request_id, answer).unwrap();
        assert!(go_on(&mut engine).is_empty());

        assert!(engine.is_online());
        let warning = match key {
            [0, ..] => Notice::InvalidIdentity(name.clone()),
            _ => Notice::NotDelivered(name.clone()),
        };
        assert!(warns_about(&mut engine, &warning));
        assert!(engine.profile().pending().unwrap().is_empty());
    }
}

/// The server could replace the key that the requests are sealed with by its own.
#[test]
fn a_request_is_never_sealed_with_a_key_that_its_owner_did_not_sign() {
    let mut mallory = Mallory(Account::new());
    let key = mallory.0.generate_one_time_keys(1).created[0].to_bytes();
    let mut ana = Person::new("ana");
    let mut engine = Engine::new(ana.profile.take().unwrap());
    go_online(&mut engine);
    let name = mallory.identity().username;
    engine.add_contact(&name, NOW).unwrap();
    let (link, claim) = go_on(&mut engine).remove(0);
    let mut sealing = mallory.sealing_key(key);
    sealing.key[0] ^= 1;
    let answer = ServerMessage::ClaimedKey {
        identity: mallory.identity(),
        key: mallory.signed_key(key),
        sealing,
    };
    answer_with(&mut engine, link, claim.request_id, answer).unwrap();
    assert!(go_on(&mut engine).is_empty());
    assert_eq!(engine.profile().pending().unwrap().len(), 1);
}

#[test]
fn deliveries_that_wait_for_an_identity_do_not_use_up_the_memory() {
    let mut ana = Person::new("ana");
    let name = ana.name.clone();
    let mut engine = Engine::new(ana.profile.take().unwrap());
    engine.tick(NOW).unwrap();
    let Some(Action::Open(account)) = engine.next_action() else {
        panic!("the account did not connect");
    };
    engine.opened(account, NOW).unwrap();
    go_online(&mut engine);
    let key = engine.profile().sealing_key().unwrap().key;
    // A server that never answers who the senders are.
    let mut deliver = |number: usize| {
        let mut delivery_id = [0; 16];
        delivery_id[..8].copy_from_slice(&number.to_be_bytes());
        let letter = Letter {
            sender: Some(format!("eva_{}", number % 3).parse().unwrap()),
            olm_type: 0,
            ciphertext: vec![0; 1000],
        };
        let here = Destination::Requests(&name);
        let frame = ServerFrame {
            request_id: None,
            message: ServerMessage::Deliver {
                queue_id: 1,
                delivery_id,
                sealed: seal(&server(), here, &delivery_id, &key, &letter).unwrap(),
            },
        };
        engine.receive(account, &frame.encode().unwrap(), NOW)
    };
    for number in 0..MAX_ACKS {
        deliver(number).unwrap();
    }
    assert!(matches!(deliver(MAX_ACKS), Err(Fault::Protocol)));
}

#[test]
fn a_contact_cannot_reuse_the_id_of_a_message_they_received() {
    let mut ana = Person::new("ana");
    let mut mallory = Mallory(Account::new());
    let identity = VerifiedIdentity::check(&mallory.identity(), &server()).unwrap();
    let name = identity.username().clone();
    let profile = ana.profile();
    profile
        .pin_contact(&identity, Introduction::Accepted)
        .unwrap();
    let key = mallory.0.generate_one_time_keys(1).created[0].to_bytes();
    let key = identity.verify_key(&mallory.signed_key(key)).unwrap();
    profile.start_session(&name, &key).unwrap();
    profile.send_text(&name, "mío".into(), NOW).unwrap();
    let id = profile.messages(&name).unwrap()[0].id;

    let victim = profile.signed_identity().unwrap().keys;
    let key = profile.generate_one_time_keys(1).unwrap()[0].key;
    let mut session = mallory
        .0
        .create_outbound_session(
            SessionConfig::version_1(),
            Curve25519PublicKey::from_bytes(victim.curve25519),
            Curve25519PublicKey::from_bytes(key),
        )
        .unwrap();
    for (delivery, temporary) in [(1, false), (2, true)] {
        let envelope = Envelope {
            sender: name.clone(),
            recipient: ana.name.clone(),
            sender_ed25519: identity.keys().ed25519,
            recipient_ed25519: victim.ed25519,
            message_id: id,
            seq: 1,
            sent_at_ms: NOW,
            body: Body::Text {
                text: "ajeno".into(),
                expires_after_secs: None,
                temporary,
            },
        };
        let message = session.encrypt(envelope.encode().unwrap()).unwrap();
        let (olm_type, ciphertext) = message.to_parts();
        let incoming = Incoming {
            delivery_id: [delivery; 16],
            sender: name.clone(),
            olm_type: u8::try_from(olm_type).unwrap(),
            ciphertext,
        };
        // It is not a local failure, so it is acknowledged and the connection goes on.
        let received = ana.profile().receive(&incoming, NOW).unwrap();
        assert_eq!(received, Received::Duplicate);
    }
    let messages = ana.profile().messages(&name).unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].text.as_str(), "mío");
}
