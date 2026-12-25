//! The content layer: what two clients exchange inside Olm.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{IdentityKeys, mailbox::MailboxAddress, names::Username};

pub const CONTENT_VERSION: u8 = 1;
pub const MAX_TEXT_LEN: usize = 4096;
pub const MAX_IDS: usize = 32;

/// Total sizes that a padded message can have.
pub const PADDED_SIZES: [usize; 4] = [256, 1024, 4096, 8192];

const LENGTH_PREFIX: usize = 2;

pub type MessageId = [u8; 16];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum ContentError {
    #[error("the content is too large")]
    TooLarge,
    #[error("the padding is not valid")]
    InvalidPadding,
    #[error("the content is malformed or from a newer version")]
    Unsupported,
}

/// Message text. It is wiped on drop and never printed by `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct Text(String);

impl Text {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for Text {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Debug for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Text([REDACTED])")
    }
}

/// `postcard` identifies variants by position: only append, never reorder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Body {
    /// With the mailbox to answer to.
    ContactRequest {
        mailbox: MailboxAddress,
    },
    ContactAccept {
        mailbox: MailboxAddress,
    },
    Text {
        text: Text,
        expires_after_secs: Option<u32>,
        temporary: bool,
    },
    Receipt {
        message_ids: Vec<MessageId>,
    },
    SetExpiry {
        secs: Option<u32>,
        revision: u32,
    },
    SetTemporary {
        enabled: bool,
        revision: u32,
    },
    DeleteMessage {
        message_id: MessageId,
    },
    ClearChat {
        up_to_sender_seq: u64,
        up_to_recipient_seq: u64,
    },
    AccountDeleted {
        up_to_sender_seq: u64,
        up_to_recipient_seq: u64,
    },
    DeletionApplied {
        order_ids: Vec<MessageId>,
    },
    SessionReset,
}

impl Body {
    /// Whether the server keeps it until the recipient collects it, however long it takes.
    ///
    /// Besides the orders, that is needed for an acceptance: without the mailbox that it
    /// carries, the messages that come after could not be answered.
    pub fn is_persistent(&self) -> bool {
        self.is_order() || matches!(self, Self::ContactAccept { .. })
    }

    /// Whether it asks to delete something.
    pub fn is_order(&self) -> bool {
        matches!(
            self,
            Self::DeleteMessage { .. } | Self::ClearChat { .. } | Self::AccountDeleted { .. }
        )
    }
}

/// Everything that travels encrypted, tied to the identities of both sides.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub sender: Username,
    pub recipient: Username,
    pub sender_ed25519: [u8; 32],
    pub recipient_ed25519: [u8; 32],
    pub message_id: MessageId,
    pub seq: u64,
    pub sent_at_ms: u64,
    pub body: Body,
}

impl Envelope {
    /// Whether the envelope was written by `sender` for `recipient`.
    pub fn is_between(
        &self,
        sender: (&Username, &IdentityKeys),
        recipient: (&Username, &IdentityKeys),
    ) -> bool {
        self.sender == *sender.0
            && self.sender_ed25519 == sender.1.ed25519
            && self.recipient == *recipient.0
            && self.recipient_ed25519 == recipient.1.ed25519
    }

    /// Serializes and pads the envelope to one of [`PADDED_SIZES`].
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, ContentError> {
        self.check_limits()?;

        let content = Zeroizing::new(
            postcard::to_allocvec(&(CONTENT_VERSION, self)).map_err(|_| ContentError::TooLarge)?,
        );
        let needed = LENGTH_PREFIX + content.len();
        let size = PADDED_SIZES
            .into_iter()
            .find(|size| *size >= needed)
            .ok_or(ContentError::TooLarge)?;
        let len = u16::try_from(content.len()).map_err(|_| ContentError::TooLarge)?;

        let mut padded = Zeroizing::new(Vec::with_capacity(size));
        padded.extend_from_slice(&len.to_be_bytes());
        padded.extend_from_slice(&content);
        padded.resize(size, 0);
        Ok(padded)
    }

    pub fn decode(padded: &[u8]) -> Result<Self, ContentError> {
        if !PADDED_SIZES.contains(&padded.len()) {
            return Err(ContentError::InvalidPadding);
        }
        let (len, rest) = padded
            .split_first_chunk::<LENGTH_PREFIX>()
            .ok_or(ContentError::InvalidPadding)?;
        let (content, padding) = rest
            .split_at_checked(usize::from(u16::from_be_bytes(*len)))
            .ok_or(ContentError::InvalidPadding)?;
        if padding.iter().any(|byte| *byte != 0) {
            return Err(ContentError::InvalidPadding);
        }

        let (version, content) = content.split_first().ok_or(ContentError::Unsupported)?;
        if *version != CONTENT_VERSION {
            return Err(ContentError::Unsupported);
        }
        let (envelope, unread) =
            postcard::take_from_bytes::<Self>(content).map_err(|_| ContentError::Unsupported)?;
        if !unread.is_empty() {
            return Err(ContentError::Unsupported);
        }

        envelope.check_limits()?;
        Ok(envelope)
    }

    fn check_limits(&self) -> Result<(), ContentError> {
        let within_limits = match &self.body {
            Body::Text { text, .. } => text.as_str().len() <= MAX_TEXT_LEN,
            Body::Receipt { message_ids: ids } | Body::DeletionApplied { order_ids: ids } => {
                ids.len() <= MAX_IDS
            }
            _ => true,
        };

        if within_limits {
            Ok(())
        } else {
            Err(ContentError::TooLarge)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mailbox::Secret;

    fn envelope(body: Body) -> Envelope {
        Envelope {
            sender: "ana".parse().unwrap(),
            recipient: "beto".parse().unwrap(),
            sender_ed25519: [1; 32],
            recipient_ed25519: [2; 32],
            message_id: [3; 16],
            seq: 1,
            sent_at_ms: 1_700_000_000_000,
            body,
        }
    }

    fn mailbox() -> MailboxAddress {
        MailboxAddress {
            id: [6; 16],
            permit: Secret([7; 32]),
            sealing_key: [8; 32],
        }
    }

    fn text(value: &str) -> Body {
        Body::Text {
            text: value.into(),
            expires_after_secs: None,
            temporary: false,
        }
    }

    #[test]
    fn round_trips_every_body() {
        let bodies = [
            Body::ContactRequest { mailbox: mailbox() },
            Body::ContactAccept { mailbox: mailbox() },
            text("hola"),
            Body::Receipt {
                message_ids: vec![[9; 16]; MAX_IDS],
            },
            Body::SetExpiry {
                secs: Some(60),
                revision: 1,
            },
            Body::SetTemporary {
                enabled: true,
                revision: 2,
            },
            Body::DeleteMessage {
                message_id: [4; 16],
            },
            Body::ClearChat {
                up_to_sender_seq: 5,
                up_to_recipient_seq: 6,
            },
            Body::AccountDeleted {
                up_to_sender_seq: 7,
                up_to_recipient_seq: 8,
            },
            Body::DeletionApplied {
                order_ids: vec![[5; 16]],
            },
            Body::SessionReset,
        ];

        for (position, body) in bodies.into_iter().enumerate() {
            // The position is part of the wire format.
            assert_eq!(
                usize::from(postcard::to_allocvec(&body).unwrap()[0]),
                position
            );
            let envelope = envelope(body);
            assert_eq!(Envelope::decode(&envelope.encode().unwrap()), Ok(envelope));
        }
    }

    #[test]
    fn padding_hides_the_exact_length() {
        let short = envelope(text("a")).encode().unwrap();
        let longer = envelope(text(&"a".repeat(80))).encode().unwrap();
        assert_eq!((short.len(), longer.len()), (256, 256));

        let longest = envelope(text(&"a".repeat(MAX_TEXT_LEN))).encode().unwrap();
        assert_eq!(longest.len(), 8192);
    }

    #[test]
    fn enforces_limits_when_encoding() {
        let too_long = envelope(text(&"a".repeat(MAX_TEXT_LEN + 1)));
        assert_eq!(too_long.encode().unwrap_err(), ContentError::TooLarge);

        let too_many = envelope(Body::Receipt {
            message_ids: vec![[0; 16]; MAX_IDS + 1],
        });
        assert_eq!(too_many.encode().unwrap_err(), ContentError::TooLarge);
    }

    #[test]
    fn rejects_malformed_input() {
        let valid = envelope(Body::SessionReset).encode().unwrap();
        let len = usize::from(u16::from_be_bytes([valid[0], valid[1]]));

        assert_eq!(Envelope::decode(&[]), Err(ContentError::InvalidPadding));
        assert_eq!(
            Envelope::decode(&valid[..255]),
            Err(ContentError::InvalidPadding)
        );

        let mut dirty_padding = valid.to_vec();
        dirty_padding[255] = 1;
        assert_eq!(
            Envelope::decode(&dirty_padding),
            Err(ContentError::InvalidPadding)
        );

        let mut impossible_len = valid.to_vec();
        impossible_len[..2].copy_from_slice(&255u16.to_be_bytes());
        assert_eq!(
            Envelope::decode(&impossible_len),
            Err(ContentError::InvalidPadding)
        );

        let mut trailing_byte = valid.to_vec();
        trailing_byte[..2].copy_from_slice(&u16::try_from(len + 1).unwrap().to_be_bytes());
        assert_eq!(
            Envelope::decode(&trailing_byte),
            Err(ContentError::Unsupported)
        );

        let mut unknown_version = valid.to_vec();
        unknown_version[2] = 2;
        assert_eq!(
            Envelope::decode(&unknown_version),
            Err(ContentError::Unsupported)
        );

        let mut unknown_body = valid.to_vec();
        unknown_body[2 + len - 1] = 11;
        assert_eq!(
            Envelope::decode(&unknown_body),
            Err(ContentError::Unsupported)
        );
    }

    #[test]
    fn debug_output_hides_the_text() {
        let printed = format!("{:?}", envelope(text("frase privada")));
        assert!(!printed.contains("frase privada"));
    }
}
