//! A server that answers anything, together with an account that is on its side.
//!
//! It cannot cause a local failure, make a contact out of a stranger, or replace the
//! pinned identity of a contact without a warning.
#![no_main]

use std::cell::RefCell;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use shsh_core::{
    contacts::Status,
    engine::{Engine, Fault},
};
use shsh_fuzz::{Hostile, NOW, Victim, envelope};
use shsh_proto::{
    content::Body,
    transport::{ClientFrame, ClientMessage, ErrorCode, ServerFrame, ServerMessage},
};

const ROUNDS: u32 = 15;

#[derive(Arbitrary, Debug)]
enum Step {
    /// Answers the oldest request.
    Answer(Answer),
    /// Says something that nobody asked for.
    Deliver {
        queue_id: u64,
        delivery_id: u8,
        from: Who,
        what: Delivered,
    },
    KeysLow(u32),
    Bytes(Vec<u8>),
    Reconnect,
    Wait(u32),
    AddStranger,
    Write,
}

#[derive(Arbitrary, Debug)]
enum Answer {
    Expected {
        keys: u32,
        key: Key,
        who: Who,
    },
    Error {
        code: u8,
        retry_after_secs: Option<u32>,
    },
    /// A message of any type, for this request.
    Bytes(Vec<u8>),
}

#[derive(Arbitrary, Clone, Copy, Debug)]
enum Key {
    Real,
    /// Well signed, but it may not be a point that can be used.
    Signed([u8; 32]),
    Zero,
}

#[derive(Arbitrary, Clone, Copy, Debug)]
enum Who {
    Contact,
    /// Another identity with the name of the contact.
    Impostor,
    Stranger,
}

#[derive(Arbitrary, Debug)]
enum Delivered {
    Request,
    Text,
    Bytes { olm_type: u8, bytes: Vec<u8> },
}

thread_local! {
    static VICTIM: RefCell<Option<Victim>> = const { RefCell::new(None) };
}

fuzz_target!(|steps: Vec<Step>| {
    VICTIM.with_borrow_mut(|slot| {
        if slot.as_ref().is_none_or(|victim| victim.rounds >= ROUNDS) {
            *slot = None;
        }
        run(slot.get_or_insert_with(Victim::new), &steps);
    });
});

struct World {
    contact: Hostile,
    impostor: Hostile,
    stranger: Hostile,
}

impl World {
    fn get(&mut self, who: Who) -> &mut Hostile {
        match who {
            Who::Contact => &mut self.contact,
            Who::Impostor => &mut self.impostor,
            Who::Stranger => &mut self.stranger,
        }
    }
}

fn run(victim: &mut Victim, steps: &[Step]) {
    victim.rounds += 1;
    let round = victim.rounds;
    let contact = victim.accept(&format!("beto_{round}"));
    let mut profile = victim.profile.take().unwrap();
    let mut world = World {
        impostor: Hostile::new(contact.name.as_str()),
        stranger: Hostile::new(&format!("eva_{round}")),
        contact,
    };
    world.impostor.meet(&mut profile);
    world.stranger.meet(&mut profile);

    let mut engine = Engine::new(profile);
    let mut requests: Vec<ClientFrame> = Vec::new();
    let mut now = NOW;
    let mut added = false;
    engine.connected();
    for step in steps.iter().take(60) {
        while let Some(frame) = engine.next_frame() {
            requests.push(ClientFrame::decode(&frame).unwrap());
        }
        while engine.next_event().is_some() {}
        let frame = match step {
            Step::Answer(answer) => {
                if requests.is_empty() {
                    continue;
                }
                let request = requests.remove(0);
                let Some(message) = answer_to(&request.message, answer, &mut world) else {
                    continue;
                };
                encode(Some(request.request_id), message)
            }
            Step::Deliver {
                queue_id,
                delivery_id,
                from,
                what,
            } => {
                let sender = world.get(*from);
                let (olm_type, ciphertext) = match what {
                    Delivered::Bytes { olm_type, bytes } => (*olm_type, bytes.clone()),
                    Delivered::Request => write(sender, &mut engine, Body::ContactRequest),
                    Delivered::Text => {
                        let body = Body::Text {
                            text: "hola".into(),
                            expires_after_secs: None,
                            temporary: false,
                        };
                        write(sender, &mut engine, body)
                    }
                };
                let message = ServerMessage::Deliver {
                    queue_id: *queue_id,
                    delivery_id: [*delivery_id; 16],
                    sender: sender.name.clone(),
                    olm_type,
                    ciphertext,
                };
                encode(None, message)
            }
            Step::KeysLow(one_time_keys) => encode(
                None,
                ServerMessage::KeysLow {
                    one_time_keys: *one_time_keys,
                },
            ),
            Step::Bytes(bytes) => Some(bytes.clone()),
            Step::Reconnect => {
                requests.clear();
                engine.connected();
                continue;
            }
            Step::Wait(ms) => {
                now += u64::from(*ms);
                engine.tick(now).unwrap();
                continue;
            }
            Step::AddStranger => {
                let name = world.stranger.name.clone();
                if engine.add_contact(&name, now).is_ok() {
                    added = true;
                }
                continue;
            }
            Step::Write => {
                let _ = engine.send_text(&world.contact.name, "hola".into(), now);
                continue;
            }
        };
        let Some(frame) = frame else {
            continue;
        };
        match engine.receive(&frame, now) {
            Ok(()) => {}
            Err(Fault::Protocol) => {
                requests.clear();
                engine.connected();
            }
            Err(Fault::Local(error)) => panic!("the server caused {error:?}"),
        }
    }

    engine.disconnected();
    let mut profile = engine.into_profile();
    let contact = profile.contact(&world.contact.name).unwrap();
    assert!(matches!(
        contact.status,
        Status::Accepted | Status::KeyChanged
    ));
    assert!(!contact.verified);
    if !added && let Ok(stranger) = profile.contact(&world.stranger.name) {
        assert_eq!(stranger.status, Status::RequestReceived);
        assert!(profile.messages(&world.stranger.name).unwrap().is_empty());
    }
    for message in profile.pending().unwrap() {
        profile.mark_accepted(&message.delivery_id, now).unwrap();
    }
    victim.profile = Some(profile);
}

fn encode(request_id: Option<u32>, message: ServerMessage) -> Option<Vec<u8>> {
    let frame = ServerFrame {
        request_id,
        message,
    };
    frame.encode().ok()
}

fn write(sender: &mut Hostile, engine: &mut Engine, body: Body) -> (u8, Vec<u8>) {
    let mut envelope = envelope(sender, engine.profile(), body);
    let id = sender.account.generate_one_time_keys(1).created[0].to_bytes();
    envelope.message_id.copy_from_slice(&id[..16]);
    let message = sender.encrypt(&envelope.encode().unwrap(), [0; 16]);
    (message.olm_type, message.ciphertext)
}

fn answer_to(request: &ClientMessage, answer: &Answer, world: &mut World) -> Option<ServerMessage> {
    let (keys, key, who) = match answer {
        Answer::Expected { keys, key, who } => (*keys, *key, *who),
        Answer::Error {
            code,
            retry_after_secs,
        } => {
            return Some(ServerMessage::Error {
                code: CODES[usize::from(*code) % CODES.len()],
                retry_after_secs: *retry_after_secs,
            });
        }
        Answer::Bytes(bytes) => {
            // The version and no request, and then the message.
            let frame = [&[1, 0], bytes.as_slice()].concat();
            return ServerFrame::decode(&frame).ok().map(|frame| frame.message);
        }
    };
    let someone = world.get(who);
    Some(match request {
        ClientMessage::ClientHello { .. } => ServerMessage::ServerHello {
            version: 1,
            challenge: [7; 32],
        },
        ClientMessage::Register { .. } | ClientMessage::Login { .. } => {
            ServerMessage::Authenticated {
                server_time_ms: NOW,
                one_time_keys: keys,
            }
        }
        ClientMessage::PublishKeys { .. } => ServerMessage::KeysPublished {
            one_time_keys: keys,
        },
        ClientMessage::GetIdentity { .. } => ServerMessage::Identity(someone.identity()),
        ClientMessage::ClaimKey { .. } => ServerMessage::ClaimedKey {
            identity: someone.identity(),
            key: match key {
                Key::Real => someone.one_time_key(),
                Key::Signed(key) => someone.signed_key(key),
                Key::Zero => someone.signed_key([0; 32]),
            },
        },
        ClientMessage::Send { .. } => ServerMessage::Accepted,
        ClientMessage::Ack { .. } => ServerMessage::Acked,
        ClientMessage::RequestChallenge => ServerMessage::Challenge { challenge: [7; 32] },
        ClientMessage::DeleteAccount { .. } => ServerMessage::AccountRemoved,
    })
}

const CODES: [ErrorCode; 12] = [
    ErrorCode::Malformed,
    ErrorCode::UnsupportedVersion,
    ErrorCode::AuthFailed,
    ErrorCode::ChallengeExpired,
    ErrorCode::UsernameUnavailable,
    ErrorCode::InvalidKey,
    ErrorCode::UnknownUser,
    ErrorCode::RateLimited,
    ErrorCode::QueueFull,
    ErrorCode::PersistentQuota,
    ErrorCode::SessionReplaced,
    ErrorCode::Internal,
];
