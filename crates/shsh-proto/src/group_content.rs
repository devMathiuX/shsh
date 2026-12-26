//! What the members of a group exchange in the mailbox that they share.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    SignedKey,
    content::{ContentError, MAX_IDS, MAX_TEXT_LEN, MessageId, PADDED_SIZES, Text},
    group::{GroupId, Hash, MAX_MEMBERS, SignedChange},
    mailbox::{InvalidLetter, LETTER_SIZES, Secret},
    names::Username,
    padding::{pad, unpad},
};

pub const GROUP_CONTENT_VERSION: u8 = 1;
/// How many changes fit in one message. The rest go in the next ones.
pub const MAX_CHANGES_PER_MESSAGE: usize = 16;
/// How many one-time keys fit in one message. The rest go in the next ones.
pub const MAX_NEWCOMER_KEYS: usize = 50;
/// The size of an exported Megolm key.
pub const MEGOLM_KEY_LEN: usize = 1 + 4 + 128 + 32 + 64;

/// Bytes that carry keys, such as the one that someone writes to a group with. Wiped on
/// drop and never printed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SharedKey(pub Vec<u8>);

impl std::fmt::Debug for SharedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedKey([REDACTED])")
    }
}

/// `postcard` identifies variants by position: only append, never reorder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupBody {
    Text {
        text: Text,
        expires_after_secs: Option<u32>,
        temporary: bool,
    },
    /// Consecutive changes of the group.
    Changes(Vec<SignedChange>),
    /// How to reach someone who was just added.
    Newcomer {
        username: Username,
        reader: [u8; 32],
        /// A one-time key for each of these members to start their session with.
        keys: Vec<(Username, SignedKey)>,
    },
    // From here on, for one person only.
    /// What is needed to read what the sender writes from now on.
    Key(SharedKey),
    /// The sender cannot read what the recipient wrote.
    NeedKey,
    /// The sender does not know the changes after this one.
    NeedChanges { after: Hash },
    /// Replaces how to use the mailbox, after someone left.
    Access {
        permit: Secret,
        /// The private X25519 key that every letter for the group is sealed for.
        sealing_key: Secret,
        /// Only for the owner and the admins.
        manage_key: Option<Secret>,
    },
    // These two are orders for everyone.
    /// Asks to delete a message, of the sender or of someone else.
    Delete { message_id: MessageId },
    /// Asks to delete what each of these wrote, up to a sequence number.
    Clear { up_to: Vec<(Username, u64)> },
    // And these are for one person only.
    /// Messages of the recipient that arrived.
    Receipt { message_ids: Vec<MessageId> },
    /// Orders of the recipient that were carried out.
    DeletionApplied { order_ids: Vec<MessageId> },
}

impl GroupBody {
    /// Whether it may only travel through the Olm session with its recipient.
    pub fn is_direct(&self) -> bool {
        !matches!(
            self,
            Self::Text { .. }
                | Self::Changes(_)
                | Self::Newcomer { .. }
                | Self::Delete { .. }
                | Self::Clear { .. }
        )
    }

    /// Whether the server keeps it until everyone collects it, however long it takes.
    pub fn is_persistent(&self) -> bool {
        !matches!(
            self,
            Self::Text { .. } | Self::Receipt { .. } | Self::DeletionApplied { .. }
        )
    }
}

/// Everything that travels encrypted inside a group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupEnvelope {
    pub group: GroupId,
    pub sender: Username,
    pub sender_ed25519: [u8; 32],
    /// The Ed25519 key of the only person it is for, or `None` if it is for everyone.
    pub recipient_ed25519: Option<[u8; 32]>,
    pub message_id: MessageId,
    pub seq: u64,
    pub sent_at_ms: u64,
    /// The last change of the group that the sender knows.
    pub known: Hash,
    pub body: GroupBody,
}

impl GroupEnvelope {
    /// Serializes and pads the envelope to one of [`PADDED_SIZES`].
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, ContentError> {
        if !self.is_valid() {
            return Err(ContentError::TooLarge);
        }
        let content = postcard::to_allocvec(&(GROUP_CONTENT_VERSION, self))
            .map(Zeroizing::new)
            .map_err(|_| ContentError::TooLarge)?;
        pad(&content, &PADDED_SIZES).ok_or(ContentError::TooLarge)
    }

    pub fn decode(padded: &[u8]) -> Result<Self, ContentError> {
        let content = unpad(padded, &PADDED_SIZES).ok_or(ContentError::InvalidPadding)?;
        let content = match content.split_first() {
            Some((&GROUP_CONTENT_VERSION, content)) => content,
            _ => return Err(ContentError::Unsupported),
        };
        match postcard::take_from_bytes::<Self>(content) {
            Ok((envelope, [])) if envelope.is_valid() => Ok(envelope),
            _ => Err(ContentError::Unsupported),
        }
    }

    fn is_valid(&self) -> bool {
        // A secret must never be sent to everyone by mistake.
        let right_place = self.body.is_direct() <= self.recipient_ed25519.is_some();
        let within_limits = match &self.body {
            GroupBody::Text { text, .. } => text.as_str().len() <= MAX_TEXT_LEN,
            GroupBody::Changes(changes) => changes.len() <= MAX_CHANGES_PER_MESSAGE,
            GroupBody::Newcomer { keys, .. } => keys.len() <= MAX_NEWCOMER_KEYS,
            GroupBody::Clear { up_to } => up_to.len() <= MAX_MEMBERS,
            GroupBody::Receipt { message_ids: ids }
            | GroupBody::DeletionApplied { order_ids: ids } => ids.len() <= MAX_IDS,
            GroupBody::Key(key) => key.0.len() == MEGOLM_KEY_LEN,
            _ => true,
        };
        right_place && within_limits
    }
}

/// How the content of a letter for a group is encrypted.
///
/// `postcard` identifies variants by position: only append, never reorder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Encryption {
    /// With the key of the author, for everyone.
    Megolm,
    /// With the session between two members. These are the two types of Olm messages.
    OlmFirst,
    OlmNormal,
}

/// What goes inside the seal of a letter for a group. The server does not see the author.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupLetter {
    pub author: Username,
    pub encryption: Encryption,
    pub ciphertext: Vec<u8>,
}

impl GroupLetter {
    /// Serializes and pads the letter to one of [`LETTER_SIZES`].
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, InvalidLetter> {
        let content = postcard::to_allocvec(self)
            .map(Zeroizing::new)
            .map_err(|_| InvalidLetter)?;
        pad(&content, &LETTER_SIZES).ok_or(InvalidLetter)
    }

    pub fn decode(padded: &[u8]) -> Result<Self, InvalidLetter> {
        let content = unpad(padded, &LETTER_SIZES).ok_or(InvalidLetter)?;
        match postcard::take_from_bytes::<Self>(content) {
            Ok((letter, [])) => Ok(letter),
            _ => Err(InvalidLetter),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Signature,
        group::{Action, Change},
    };

    fn envelope(body: GroupBody) -> GroupEnvelope {
        GroupEnvelope {
            group: [1; 16],
            sender: "ana".parse().unwrap(),
            sender_ed25519: [2; 32],
            recipient_ed25519: body.is_direct().then_some([3; 32]),
            message_id: [4; 16],
            seq: 1,
            sent_at_ms: 1_700_000_000_000,
            known: [5; 32],
            body,
        }
    }

    fn text(value: &str) -> GroupBody {
        GroupBody::Text {
            text: value.into(),
            expires_after_secs: Some(60),
            temporary: false,
        }
    }

    fn change(action: Action) -> SignedChange {
        SignedChange {
            change: Change {
                group: [1; 16],
                revision: u64::MAX,
                previous: [6; 32],
                author: "a".repeat(20).parse().unwrap(),
                action,
                state: [7; 32],
            },
            signature: Signature([8; 64]),
        }
    }

    fn newcomer(keys: usize) -> GroupBody {
        let name: Username = "a".repeat(20).parse().unwrap();
        let key = SignedKey {
            kind: crate::KeyKind::OneTime,
            key: [255; 32],
            signature: Signature([255; 64]),
        };
        GroupBody::Newcomer {
            username: name.clone(),
            reader: [255; 32],
            keys: vec![(name, key); keys],
        }
    }

    fn clear(authors: usize) -> GroupBody {
        GroupBody::Clear {
            up_to: vec![("a".repeat(20).parse().unwrap(), u64::MAX); authors],
        }
    }

    fn bodies() -> [GroupBody; 11] {
        [
            text("hola"),
            GroupBody::Changes(vec![change(Action::Dissolve)]),
            newcomer(1),
            GroupBody::Key(SharedKey(vec![211; MEGOLM_KEY_LEN])),
            GroupBody::NeedKey,
            GroupBody::NeedChanges { after: [9; 32] },
            GroupBody::Access {
                permit: Secret([211; 32]),
                sealing_key: Secret([211; 32]),
                manage_key: Some(Secret([211; 32])),
            },
            GroupBody::Delete {
                message_id: [1; 16],
            },
            clear(MAX_MEMBERS),
            GroupBody::Receipt {
                message_ids: vec![[1; 16]; MAX_IDS],
            },
            GroupBody::DeletionApplied {
                order_ids: vec![[1; 16]; MAX_IDS],
            },
        ]
    }

    #[test]
    fn round_trips_every_body() {
        for (position, body) in bodies().into_iter().enumerate() {
            // The position is part of the wire format.
            assert_eq!(
                usize::from(postcard::to_allocvec(&body).unwrap()[0]),
                position
            );
            let envelope = envelope(body);
            assert_eq!(
                GroupEnvelope::decode(&envelope.encode().unwrap()),
                Ok(envelope)
            );
        }
    }

    #[test]
    fn a_secret_cannot_be_written_for_everyone() {
        for body in bodies() {
            let is_direct = body.is_direct();
            let mut envelope = envelope(body);
            envelope.recipient_ed25519 = None;
            assert_eq!(envelope.encode().is_err(), is_direct);
            let bytes = postcard::to_allocvec(&(GROUP_CONTENT_VERSION, &envelope)).unwrap();
            let padded = pad(&bytes, &PADDED_SIZES).unwrap();
            assert_eq!(GroupEnvelope::decode(&padded).is_err(), is_direct);
        }
    }

    #[test]
    fn the_largest_contents_fit() {
        let longest = envelope(text(&"a".repeat(MAX_TEXT_LEN))).encode().unwrap();
        assert_eq!(longest.len(), 8192);
        assert!(
            envelope(text(&"a".repeat(MAX_TEXT_LEN + 1)))
                .encode()
                .is_err()
        );

        let keys = |count| envelope(newcomer(count)).encode();
        assert!(keys(MAX_NEWCOMER_KEYS).is_ok());
        assert!(keys(MAX_NEWCOMER_KEYS + 1).is_err());

        let largest = change(Action::Add {
            username: "b".repeat(20).parse().unwrap(),
            keys: crate::IdentityKeys {
                ed25519: [255; 32],
                curve25519: [255; 32],
            },
        });
        let name = change(Action::Rename("ñ".repeat(40).try_into().unwrap()));
        for change in [largest, name] {
            let full = vec![change; MAX_CHANGES_PER_MESSAGE];
            assert!(envelope(GroupBody::Changes(full.clone())).encode().is_ok());
            let extra = [full, vec![self::change(Action::Dissolve)]].concat();
            assert!(envelope(GroupBody::Changes(extra)).encode().is_err());
        }
    }

    #[test]
    fn letters_hide_their_length_and_kind() {
        let letter = |encryption, len| GroupLetter {
            author: "ana".parse().unwrap(),
            encryption,
            ciphertext: vec![7; len],
        };
        for encryption in [
            Encryption::Megolm,
            Encryption::OlmFirst,
            Encryption::OlmNormal,
        ] {
            let letter = letter(encryption, 100);
            let padded = letter.encode().unwrap();
            assert_eq!(padded.len(), LETTER_SIZES[0]);
            assert_eq!(GroupLetter::decode(&padded), Ok(letter));
        }
        assert!(letter(Encryption::Megolm, 8448).encode().is_err());

        let mut unknown = letter(Encryption::Megolm, 100).encode().unwrap();
        // After the length and the name with its own length.
        unknown[2 + 4] = 3;
        assert_eq!(GroupLetter::decode(&unknown), Err(InvalidLetter));
    }

    #[test]
    fn debug_output_hides_what_is_private() {
        for body in bodies() {
            let printed = format!("{:?}", envelope(body));
            assert!(!printed.contains("hola") && !printed.contains("211"));
        }
    }
}
