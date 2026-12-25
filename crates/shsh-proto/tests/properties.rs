//! Rules of the formats that hold for any value.

use proptest::{collection::vec, prelude::*};
use shsh_proto::{
    content::{Body, Envelope, MAX_IDS, MAX_TEXT_LEN, PADDED_SIZES},
    mailbox::{LETTER_SIZES, Letter, MailboxAddress, SEAL_OVERHEAD, Secret},
    names::Username,
    signing,
    transport::{ClientFrame, ClientMessage, MAX_FRAME_LEN},
};

fn username() -> impl Strategy<Value = Username> {
    "[a-z0-9_]{3,20}".prop_map(|name| name.parse().unwrap())
}

fn text(content: &str) -> Body {
    Body::Text {
        text: content.into(),
        expires_after_secs: None,
        temporary: false,
    }
}

fn mailbox() -> impl Strategy<Value = MailboxAddress> {
    any::<([u8; 16], [u8; 32], [u8; 32])>().prop_map(|(id, permit, sealing_key)| MailboxAddress {
        id,
        permit: Secret(permit),
        sealing_key,
    })
}

fn body() -> impl Strategy<Value = Body> {
    let ids = || vec(any::<[u8; 16]>(), 0..=MAX_IDS);
    prop_oneof![
        mailbox().prop_map(|mailbox| Body::ContactRequest { mailbox }),
        mailbox().prop_map(|mailbox| Body::ContactAccept { mailbox }),
        Just(Body::SessionReset),
        "\\PC{0,600}".prop_map(|content| text(&content)),
        ids().prop_map(|message_ids| Body::Receipt { message_ids }),
        ids().prop_map(|order_ids| Body::DeletionApplied { order_ids }),
        any::<(Option<u32>, u32)>().prop_map(|(secs, revision)| Body::SetExpiry { secs, revision }),
        any::<(bool, u32)>()
            .prop_map(|(enabled, revision)| Body::SetTemporary { enabled, revision }),
        any::<[u8; 16]>().prop_map(|message_id| Body::DeleteMessage { message_id }),
        any::<(u64, u64)>().prop_map(|(up_to_sender_seq, up_to_recipient_seq)| {
            Body::ClearChat {
                up_to_sender_seq,
                up_to_recipient_seq,
            }
        }),
    ]
}

prop_compose! {
    fn envelope()(
        (sender, recipient) in (username(), username()),
        keys in any::<[[u8; 32]; 2]>(),
        message_id in any::<[u8; 16]>(),
        (seq, sent_at_ms) in any::<(u64, u64)>(),
        body in body(),
    ) -> Envelope {
        Envelope {
            sender,
            recipient,
            sender_ed25519: keys[0],
            recipient_ed25519: keys[1],
            message_id,
            seq,
            sent_at_ms,
            body,
        }
    }
}

proptest! {
    #[test]
    fn an_envelope_is_read_as_it_was_written(envelope in envelope()) {
        let padded = envelope.encode().unwrap();
        prop_assert!(PADDED_SIZES.contains(&padded.len()));
        prop_assert_eq!(Envelope::decode(&padded), Ok(envelope));
    }

    /// The longest text allowed always fits, with any names and numbers.
    #[test]
    fn every_text_that_can_be_written_fits(mut envelope in envelope(), len in 0..=MAX_TEXT_LEN) {
        envelope.body = text(&"a".repeat(len));
        let padded = envelope.encode().unwrap();
        prop_assert!(PADDED_SIZES.contains(&padded.len()));
    }

    /// Otherwise a signature for some fields would be valid for others.
    #[test]
    fn different_fields_are_never_signed_as_the_same_bytes(
        a in vec(vec(0..3_u8, 0..4), 0..4),
        b in vec(vec(0..3_u8, 0..4), 0..4),
    ) {
        let encode = |fields: &[Vec<u8>]| {
            let fields: Vec<_> = fields.iter().map(Vec::as_slice).collect();
            signing::encode(signing::LOGIN, &fields).unwrap()
        };
        prop_assert_eq!(encode(&a) == encode(&b), a == b);
    }

    #[test]
    fn a_frame_is_read_as_it_was_written(
        (request_id, delivery_id) in any::<(u32, [u8; 16])>(),
        (mailbox, permit) in any::<([u8; 16], [u8; 32])>(),
        persistent in any::<bool>(),
        size in 0..LETTER_SIZES.len(),
        byte in any::<u8>(),
    ) {
        let message = ClientMessage::Write {
            mailbox,
            permit: Secret(permit),
            delivery_id,
            persistent,
            sealed: vec![byte; LETTER_SIZES[size] + SEAL_OVERHEAD],
        };
        let frame = ClientFrame { request_id, message };
        let bytes = frame.encode().unwrap();
        prop_assert!(bytes.len() <= MAX_FRAME_LEN);
        prop_assert!(ClientFrame::decode(&bytes[..bytes.len() - 1]).is_err());
        prop_assert_eq!(ClientFrame::decode(&bytes), Ok(frame));
    }

    #[test]
    fn a_letter_is_read_as_it_was_written(
        sender in proptest::option::of(username()),
        olm_type in 0..=1_u8,
        ciphertext in vec(any::<u8>(), 0..8400),
    ) {
        let letter = Letter { sender, olm_type, ciphertext };
        let padded = letter.encode().unwrap();
        prop_assert!(LETTER_SIZES.contains(&padded.len()));
        prop_assert_eq!(Letter::decode(&padded), Ok(letter));
    }
}
