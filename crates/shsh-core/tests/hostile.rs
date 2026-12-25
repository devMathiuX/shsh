//! What a modified client or server can try. Each case comes from `docs/SECURITY_REVIEW.md`.

mod common;

use common::{NOW, Person, server};
use shsh_core::{
    contacts::Introduction,
    engine::{Engine, Event, Fault, Notice},
    identity::VerifiedIdentity,
};
use shsh_proto::{
    IdentityKeys, KeyKind, Signature, SignedIdentity, SignedKey, signing,
    transport::{ClientFrame, ClientMessage, MAX_ACKS, ServerFrame, ServerMessage},
};
use vodozemac::olm::Account;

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

    /// Well signed, but it cannot be used to agree on a secret.
    fn useless_key(&self) -> SignedKey {
        let key = [0; 32];
        let server = server();
        let fields: [&[u8]; 3] = [server.as_str().as_bytes(), b"mallory", &key];
        SignedKey {
            kind: KeyKind::OneTime,
            key,
            signature: self.sign(signing::ONE_TIME_KEY, &fields),
        }
    }
}

/// Answers everything until the account is online, and returns what is left to answer.
fn go_online(engine: &mut Engine) -> Vec<ClientFrame> {
    engine.connected();
    let mut left = Vec::new();
    while let Some(frame) = engine.next_frame() {
        let frame = ClientFrame::decode(&frame).unwrap();
        let answer = match frame.message {
            ClientMessage::ClientHello { .. } => ServerMessage::ServerHello {
                version: 1,
                challenge: [7; 32],
            },
            ClientMessage::Register { .. } | ClientMessage::Login { .. } => {
                ServerMessage::Authenticated {
                    server_time_ms: NOW,
                    one_time_keys: 100,
                }
            }
            _ => {
                left.push(frame);
                continue;
            }
        };
        answer_with(engine, frame.request_id, answer).unwrap();
    }
    left
}

fn answer_with(engine: &mut Engine, id: u32, message: ServerMessage) -> Result<(), Fault> {
    let request_id = Some(id);
    let frame = ServerFrame {
        request_id,
        message,
    };
    engine.receive(&frame.encode().unwrap(), NOW)
}

#[test]
fn a_contact_with_a_useless_key_does_not_end_the_connection() {
    let mut ana = Person::new("ana");
    let mallory = Mallory(Account::new());
    let identity = VerifiedIdentity::check(&mallory.identity(), &server()).unwrap();
    ana.profile()
        .pin_contact(&identity, Introduction::Accepted)
        .unwrap();

    let mut engine = Engine::new(ana.profile.take().unwrap());
    let requests = go_online(&mut engine);
    let claim = requests
        .iter()
        .find(|frame| matches!(frame.message, ClientMessage::ClaimKey { .. }))
        .unwrap();
    let answer = ServerMessage::ClaimedKey {
        identity: mallory.identity(),
        key: mallory.useless_key(),
    };
    answer_with(&mut engine, claim.request_id, answer).unwrap();

    assert!(engine.is_online());
    let warning = Notice::InvalidIdentity(identity.username().clone());
    let mut events = std::iter::from_fn(|| engine.next_event());
    assert!(events.any(|event| event == Event::Notice(warning.clone())));
}

#[test]
fn deliveries_that_wait_for_an_identity_do_not_use_up_the_memory() {
    let mut ana = Person::new("ana");
    let mut engine = Engine::new(ana.profile.take().unwrap());
    go_online(&mut engine);
    // A server that never answers who the senders are.
    let mut deliver = |number: usize| {
        let mut delivery_id = [0; 16];
        delivery_id[..8].copy_from_slice(&number.to_be_bytes());
        let frame = ServerFrame {
            request_id: None,
            message: ServerMessage::Deliver {
                queue_id: 1,
                delivery_id,
                sender: format!("eva_{}", number % 3).parse().unwrap(),
                olm_type: 0,
                ciphertext: vec![0; 1000],
            },
        };
        engine.receive(&frame.encode().unwrap(), NOW)
    };
    for number in 0..MAX_ACKS {
        deliver(number).unwrap();
    }
    assert!(matches!(deliver(MAX_ACKS), Err(Fault::Protocol)));
}
