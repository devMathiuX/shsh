//! An accepted contact with a modified client, that encrypts whatever it wants.
//!
//! It can only affect its own chat, and nothing it sends is a local failure.
#![no_main]

use std::cell::RefCell;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use shsh_core::{
    Error, Result,
    profile::{Incoming, Profile},
};
use shsh_fuzz::{NOW, Victim, envelope, mailbox};
use shsh_proto::{
    content::{Body, MAX_IDS, MessageId, Text},
    names::Username,
};

const ROUNDS: u32 = 15;
const SECRET: &str = "de otra persona";

#[derive(Arbitrary, Debug)]
enum Step {
    /// Something that follows the format.
    Say {
        body: Said,
        id: Id,
        seq: u64,
        sent_at_ms: u64,
    },
    /// Any bytes, well encrypted.
    Bytes(Vec<u8>),
    /// Any bytes in place of the encrypted ones.
    Ciphertext {
        olm_type: u8,
        bytes: Vec<u8>,
    },
    Repeat,
    Victim(Action),
    Wait(u32),
}

#[derive(Arbitrary, Debug)]
enum Said {
    Request(u8),
    Accept(u8),
    Text {
        text: String,
        expires_after_secs: Option<u32>,
        temporary: bool,
    },
    Receipt(Vec<Id>),
    Expiry(Option<u32>, u32),
    Temporary(bool, u32),
    Delete(Id),
    Clear(u64, u64),
    Leave(u64, u64),
    Applied(Vec<Id>),
    Reset,
}

/// The ID of a message that exists, or any other.
#[derive(Arbitrary, Debug)]
enum Id {
    Known(u8),
    Any(u8),
}

#[derive(Arbitrary, Debug)]
enum Action {
    Write,
    Delete(u8),
    Clear,
    Expiry(Option<u32>),
    Temporary(bool),
    Block(bool),
    Receipts,
    MarkRead,
}

thread_local! {
    static VICTIM: RefCell<Option<Victim>> = const { RefCell::new(None) };
}

fuzz_target!(|steps: Vec<Step>| {
    VICTIM.with_borrow_mut(|slot| {
        if slot.as_ref().is_none_or(|victim| victim.rounds >= ROUNDS) {
            *slot = None;
        }
        run(slot.get_or_insert_with(prepare), &steps);
    });
});

fn bystander() -> Username {
    "eva".parse().unwrap()
}

/// A person with another chat, that must stay as it is.
fn prepare() -> Victim {
    let mut victim = Victim::new();
    let mut eva = victim.accept("eva");
    let profile = victim.profile.as_mut().unwrap();
    let body = Body::Text {
        text: SECRET.into(),
        expires_after_secs: None,
        temporary: false,
    };
    let message = envelope(&eva, profile, body).encode().unwrap();
    profile
        .receive(&eva.encrypt(&message, [1; 16]), NOW)
        .unwrap();
    victim
}

fn run(victim: &mut Victim, steps: &[Step]) {
    victim.rounds += 1;
    let mut mallory = victim.accept(&format!("mallory_{}", victim.rounds));
    let profile = victim.profile.as_mut().unwrap();
    let name = mallory.name.clone();
    let mut now = NOW;
    let mut last: Option<Incoming> = None;

    for (count, step) in (0_u128..).zip(steps.iter().take(40)) {
        let delivery_id = count.to_be_bytes();
        let incoming = match step {
            Step::Say {
                body,
                id,
                seq,
                sent_at_ms,
            } => {
                let body = translate(profile, &name, body);
                let mut envelope = envelope(&mallory, profile, body);
                envelope.message_id = choose(profile, &name, id);
                envelope.seq = *seq;
                envelope.sent_at_ms = *sent_at_ms;
                let Ok(padded) = envelope.encode() else {
                    continue;
                };
                mallory.encrypt(&padded, delivery_id)
            }
            Step::Bytes(bytes) => mallory.encrypt(bytes, delivery_id),
            Step::Ciphertext { olm_type, bytes } => Incoming {
                delivery_id,
                sender: name.clone(),
                olm_type: *olm_type,
                ciphertext: bytes.clone(),
            },
            Step::Repeat => match &last {
                Some(message) => message.clone(),
                None => continue,
            },
            Step::Victim(action) => {
                check(act(profile, &name, action, now));
                continue;
            }
            Step::Wait(ms) => {
                now += u64::from(*ms);
                profile.delete_expired(now).unwrap();
                continue;
            }
        };
        // Whatever it is, it is not a failure of this device.
        profile.receive(&incoming, now).unwrap();
        last = Some(incoming);
        assert!(!profile.contact(&name).unwrap().verified);
    }

    profile.write_receipts(now).unwrap();
    profile.messages(&name).unwrap();
    let kept = profile.messages(&bystander()).unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].text.as_str(), SECRET);
    for message in profile.pending().unwrap() {
        profile.mark_accepted(&message.delivery_id, now).unwrap();
    }
}

fn choose(profile: &mut Profile, contact: &Username, id: &Id) -> MessageId {
    match id {
        Id::Known(position) => {
            let messages = profile.messages(contact).unwrap();
            messages
                .get(usize::from(*position) % messages.len().max(1))
                .map_or([*position; 16], |message| message.id)
        }
        Id::Any(byte) => [*byte; 16],
    }
}

fn translate(profile: &mut Profile, contact: &Username, said: &Said) -> Body {
    let mut choose_all = |ids: &[Id]| {
        let ids = ids.iter().take(MAX_IDS);
        ids.map(|id| choose(profile, contact, id)).collect()
    };
    match said {
        Said::Request(id) => Body::ContactRequest {
            mailbox: mailbox(*id),
        },
        Said::Accept(id) => Body::ContactAccept {
            mailbox: mailbox(*id),
        },
        Said::Text {
            text,
            expires_after_secs,
            temporary,
        } => Body::Text {
            text: Text::from(text.as_str()),
            expires_after_secs: *expires_after_secs,
            temporary: *temporary,
        },
        Said::Receipt(ids) => Body::Receipt {
            message_ids: choose_all(ids),
        },
        Said::Expiry(secs, revision) => Body::SetExpiry {
            secs: *secs,
            revision: *revision,
        },
        Said::Temporary(enabled, revision) => Body::SetTemporary {
            enabled: *enabled,
            revision: *revision,
        },
        Said::Delete(id) => Body::DeleteMessage {
            message_id: choose(profile, contact, id),
        },
        Said::Clear(mine, theirs) => Body::ClearChat {
            up_to_sender_seq: *mine,
            up_to_recipient_seq: *theirs,
        },
        Said::Leave(mine, theirs) => Body::AccountDeleted {
            up_to_sender_seq: *mine,
            up_to_recipient_seq: *theirs,
        },
        Said::Applied(ids) => Body::DeletionApplied {
            order_ids: choose_all(ids),
        },
        Said::Reset => Body::SessionReset,
    }
}

fn act(profile: &mut Profile, contact: &Username, action: &Action, now: u64) -> Result<()> {
    match action {
        Action::Write => profile.send_text(contact, "hola".into(), now).map(drop),
        Action::Delete(position) => {
            let id = choose(profile, contact, &Id::Known(*position));
            profile.delete_message(contact, &id, now).map(drop)
        }
        Action::Clear => profile.clear_chat(contact, now).map(drop),
        Action::Expiry(secs) => profile.set_expiry(contact, *secs, now),
        Action::Temporary(enabled) => profile.set_temporary(contact, *enabled, now),
        Action::Block(blocked) => profile.set_blocked(contact, *blocked),
        Action::Receipts => profile.write_receipts(now),
        Action::MarkRead => profile.mark_read(contact),
    }
}

/// These are answers to the person, not failures.
fn check(result: Result<()>) {
    match result {
        Ok(()) | Err(Error::NotAllowed | Error::SendWindowFull | Error::TooManyDeletions) => {}
        Err(error) => panic!("{error:?}"),
    }
}
