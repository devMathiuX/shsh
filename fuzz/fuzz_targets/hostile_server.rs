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
    engine::{Action, Engine, Fault, LinkId, Schedule},
    profile::Incoming,
};
use shsh_fuzz::{Hostile, NOW, Victim, envelope, mailbox, seal_for};
use shsh_proto::{
    content::Body,
    transport::{
        ClientFrame, ClientMessage, ErrorCode, PROTOCOL_VERSION, ServerFrame, ServerMessage,
    },
};

const ROUNDS: u32 = 15;

#[derive(Arbitrary, Debug)]
enum Step {
    /// Answers the oldest request.
    Answer(Answer),
    /// Says something that nobody asked for, on any connection.
    Deliver {
        link: u8,
        queue_id: u64,
        delivery_id: u8,
        from: Who,
        what: Delivered,
        /// Whether it is sealed as a request instead of for the mailbox of the contact.
        as_request: bool,
    },
    KeysLow(u8, u32),
    Bytes(u8, Vec<u8>),
    Cut(u8),
    Wait(u32),
    AddStranger,
    Write,
    Clear,
    Leave,
    LeaveNow,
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
    Bytes {
        olm_type: u8,
        bytes: Vec<u8>,
    },
    /// Not even sealed.
    Raw(Vec<u8>),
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

    if !profile.is_registered().unwrap() {
        profile.mark_registered().unwrap();
    }
    let mut engine = Engine::with_schedule(profile, Schedule::AT_ONCE);
    let mut links: Vec<LinkId> = Vec::new();
    let mut requests: Vec<(LinkId, ClientFrame)> = Vec::new();
    let mut left = false;
    let mut now = NOW;
    let mut added = false;
    engine.tick(now).unwrap();
    for step in steps.iter().take(60) {
        while let Some(action) = engine.next_action() {
            match action {
                Action::Open(link) => {
                    links.push(link);
                    engine.opened(link, now).unwrap();
                }
                Action::Send(link, frame) => {
                    requests.push((link, ClientFrame::decode(&frame).unwrap()));
                }
                Action::Close(link) => {
                    links.retain(|open| *open != link);
                    requests.retain(|(from, _)| *from != link);
                }
            }
        }
        while engine.next_event().is_some() {}
        let choose = |position: u8| {
            links
                .get(usize::from(position) % links.len().max(1))
                .copied()
        };
        let (link, frame) = match step {
            Step::Answer(answer) => {
                if requests.is_empty() {
                    continue;
                }
                let (link, request) = requests.remove(0);
                let Some(message) = answer_to(&request.message, answer, &mut world) else {
                    continue;
                };
                (Some(link), encode(Some(request.request_id), message))
            }
            Step::Deliver {
                link,
                queue_id,
                delivery_id,
                from,
                what,
                as_request,
            } => {
                let sender = world.get(*from);
                let (olm_type, ciphertext) = match what {
                    Delivered::Raw(_) => (0, Vec::new()),
                    Delivered::Bytes { olm_type, bytes } => (*olm_type, bytes.clone()),
                    Delivered::Request => {
                        let mailbox = mailbox(*delivery_id);
                        write(sender, &mut engine, Body::ContactRequest { mailbox })
                    }
                    Delivered::Text => {
                        let body = Body::Text {
                            text: "hola".into(),
                            expires_after_secs: None,
                            temporary: false,
                        };
                        write(sender, &mut engine, body)
                    }
                };
                let delivery_id = [*delivery_id; 16];
                let incoming = Incoming {
                    delivery_id,
                    sender: sender.name.clone(),
                    olm_type,
                    ciphertext,
                };
                let address = world.contact.address.as_ref().filter(|_| !as_request);
                let message = ServerMessage::Deliver {
                    queue_id: *queue_id,
                    delivery_id,
                    sealed: match what {
                        Delivered::Raw(bytes) => bytes.clone(),
                        _ => seal_for(engine.profile(), address, &incoming),
                    },
                };
                (choose(*link), encode(None, message))
            }
            Step::KeysLow(link, one_time_keys) => {
                let one_time_keys = *one_time_keys;
                let message = ServerMessage::KeysLow { one_time_keys };
                (choose(*link), encode(None, message))
            }
            Step::Bytes(link, bytes) => (choose(*link), Some(bytes.clone())),
            Step::Cut(link) => {
                if let Some(link) = choose(*link) {
                    links.retain(|open| *open != link);
                    requests.retain(|(from, _)| *from != link);
                    engine.closed(link, now).unwrap();
                }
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
            Step::Clear => {
                engine.clear_chat(&world.contact.name, now).unwrap();
                continue;
            }
            Step::Leave => {
                left = true;
                engine.leave(now).unwrap();
                continue;
            }
            Step::LeaveNow => {
                if left {
                    engine.leave_now(now).unwrap();
                }
                continue;
            }
        };
        let (Some(link), Some(frame)) = (link, frame) else {
            continue;
        };
        match engine.receive(link, &frame, now) {
            Ok(()) | Err(Fault::Protocol) => {}
            Err(Fault::Local(error)) => panic!("the server caused {error:?}"),
        }
    }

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
    if left {
        // Whatever comes next needs an account that is not leaving.
        victim.rounds = ROUNDS;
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
            let frame = [&[PROTOCOL_VERSION, 0], bytes.as_slice()].concat();
            return ServerFrame::decode(&frame).ok().map(|frame| frame.message);
        }
    };
    let someone = world.get(who);
    let sealing = match key {
        Key::Real => someone.keys().curve25519,
        Key::Signed(key) => key,
        Key::Zero => [0; 32],
    };
    Some(match request {
        ClientMessage::ClientHello { .. } => ServerMessage::ServerHello {
            version: PROTOCOL_VERSION,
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
        ClientMessage::GetIdentity { .. } => ServerMessage::Identity {
            identity: someone.identity(),
            sealing: someone.sealing_key(sealing),
        },
        ClientMessage::ClaimKey { .. } => ServerMessage::ClaimedKey {
            identity: someone.identity(),
            key: match key {
                Key::Real => someone.one_time_key(),
                Key::Signed(key) => someone.signed_key(key),
                Key::Zero => someone.signed_key([0; 32]),
            },
            sealing: someone.sealing_key(sealing),
        },
        ClientMessage::SendRequest { .. } | ClientMessage::Write { .. } => ServerMessage::Accepted,
        ClientMessage::CreateMailbox { .. } | ClientMessage::OpenMailbox { .. } => {
            ServerMessage::MailboxOpened
        }
        ClientMessage::DeleteMailbox { .. } => ServerMessage::MailboxRemoved,
        ClientMessage::Ack { .. } => ServerMessage::Acked,
        ClientMessage::RequestChallenge => ServerMessage::Challenge { challenge: [7; 32] },
        ClientMessage::DeleteAccount { .. } => ServerMessage::AccountRemoved,
        ClientMessage::OpenGroup { .. } => ServerMessage::GroupOpened { missed: false },
        ClientMessage::CreateGroup { .. }
        | ClientMessage::AddReader { .. }
        | ClientMessage::UpdateGroup { .. } => ServerMessage::GroupChanged,
        ClientMessage::LeaveGroup { .. } | ClientMessage::DeleteGroup { .. } => {
            ServerMessage::GroupRemoved
        }
        ClientMessage::WriteGroup { .. } => ServerMessage::Accepted,
    })
}

const CODES: [ErrorCode; 13] = [
    ErrorCode::Malformed,
    ErrorCode::UnsupportedVersion,
    ErrorCode::AuthFailed,
    ErrorCode::ChallengeExpired,
    ErrorCode::UsernameUnavailable,
    ErrorCode::InvalidKey,
    ErrorCode::UnknownUser,
    ErrorCode::UnknownMailbox,
    ErrorCode::RateLimited,
    ErrorCode::QueueFull,
    ErrorCode::PersistentQuota,
    ErrorCode::SessionReplaced,
    ErrorCode::Internal,
];
