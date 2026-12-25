//! The transport layer: what a client and the server say to each other.

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use thiserror::Error;

use crate::{
    Signature, SignedIdentity, SignedKey, SignedSealingKey,
    mailbox::{MailboxId, Secret, is_sealed_size},
    names::Username,
};

pub const PROTOCOL_VERSION: u8 = 2;
pub const MAX_FRAME_LEN: usize = 16 * 1024;
pub const MAX_PUBLISHED_KEYS: usize = 50;
pub const MAX_ACKS: usize = 32;
/// The server warns a client when it has fewer one-time keys than this.
pub const LOW_KEYS: u32 = 25;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("the frame is malformed or too large")]
pub struct Malformed;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientFrame {
    pub request_id: u32,
    pub message: ClientMessage,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerFrame {
    /// The request this answers, or nothing if the server speaks first.
    pub request_id: Option<u32>,
    pub message: ServerMessage,
}

/// What a client asks for.
///
/// Each connection is for one thing: an account, reading one mailbox, writing to one
/// mailbox, or asking about one account without saying who asks. The first message after
/// the greeting decides it, and the server ends a connection that is used for another.
///
/// `postcard` identifies variants by position: only append, never reorder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientMessage {
    ClientHello {
        min_version: u8,
        max_version: u8,
    },
    Register {
        identity: SignedIdentity,
        challenge_signature: Signature,
    },
    Login {
        username: Username,
        challenge_signature: Signature,
    },
    PublishKeys {
        one_time: Vec<SignedKey>,
        fallback: Option<SignedKey>,
        sealing: Option<SignedSealingKey>,
    },
    GetIdentity {
        username: Username,
    },
    ClaimKey {
        username: Username,
    },
    /// Leaves a contact request. Nothing outside the seal says who sends it.
    SendRequest {
        username: Username,
        delivery_id: [u8; 16],
        sealed: Vec<u8>,
    },
    /// Creates a mailbox and opens it.
    CreateMailbox {
        mailbox: MailboxId,
        read_key: [u8; 32],
        /// The SHA-256 of the permit that is needed to write.
        permit_hash: [u8; 32],
        challenge_signature: Signature,
    },
    OpenMailbox {
        mailbox: MailboxId,
        challenge_signature: Signature,
    },
    DeleteMailbox {
        mailbox: MailboxId,
        challenge_signature: Signature,
    },
    Write {
        mailbox: MailboxId,
        permit: Secret,
        delivery_id: [u8; 16],
        persistent: bool,
        sealed: Vec<u8>,
    },
    /// For the requests of the account or the letters of the mailbox that is open.
    Ack {
        queue_ids: Vec<u64>,
    },
    RequestChallenge,
    DeleteAccount {
        challenge_signature: Signature,
    },
}

/// `postcard` identifies variants by position: only append, never reorder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerMessage {
    ServerHello {
        version: u8,
        challenge: [u8; 32],
    },
    Authenticated {
        server_time_ms: u64,
        one_time_keys: u32,
    },
    KeysPublished {
        one_time_keys: u32,
    },
    Identity {
        identity: SignedIdentity,
        sealing: SignedSealingKey,
    },
    ClaimedKey {
        identity: SignedIdentity,
        key: SignedKey,
        sealing: SignedSealingKey,
    },
    Accepted,
    Acked,
    Challenge {
        challenge: [u8; 32],
    },
    AccountRemoved,
    MailboxOpened,
    MailboxRemoved,
    Deliver {
        queue_id: u64,
        delivery_id: [u8; 16],
        sealed: Vec<u8>,
    },
    KeysLow {
        one_time_keys: u32,
    },
    Error {
        code: ErrorCode,
        retry_after_secs: Option<u32>,
    },
}

/// `postcard` identifies variants by position: only append, never reorder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    Malformed,
    UnsupportedVersion,
    AuthFailed,
    ChallengeExpired,
    UsernameUnavailable,
    InvalidKey,
    UnknownUser,
    UnknownMailbox,
    RateLimited,
    QueueFull,
    PersistentQuota,
    SessionReplaced,
    Internal,
}

impl ClientFrame {
    pub fn encode(&self) -> Result<Vec<u8>, Malformed> {
        encode(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        let frame: Self = decode(bytes)?;
        let within_limits = match &frame.message {
            ClientMessage::PublishKeys { one_time, .. } => one_time.len() <= MAX_PUBLISHED_KEYS,
            ClientMessage::Ack { queue_ids } => queue_ids.len() <= MAX_ACKS,
            ClientMessage::SendRequest { sealed, .. } | ClientMessage::Write { sealed, .. } => {
                is_sealed_size(sealed.len())
            }
            _ => true,
        };
        if within_limits {
            Ok(frame)
        } else {
            Err(Malformed)
        }
    }
}

impl ServerFrame {
    pub fn encode(&self) -> Result<Vec<u8>, Malformed> {
        encode(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        decode(bytes)
    }
}

fn encode(frame: &impl Serialize) -> Result<Vec<u8>, Malformed> {
    let bytes = postcard::to_extend(frame, vec![PROTOCOL_VERSION]).map_err(|_| Malformed)?;
    if bytes.len() <= MAX_FRAME_LEN {
        Ok(bytes)
    } else {
        Err(Malformed)
    }
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Malformed> {
    if bytes.len() > MAX_FRAME_LEN {
        return Err(Malformed);
    }
    let Some((&PROTOCOL_VERSION, content)) = bytes.split_first() else {
        return Err(Malformed);
    };
    match postcard::take_from_bytes(content) {
        Ok((frame, [])) => Ok(frame),
        _ => Err(Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IdentityKeys, KeyKind};

    fn key() -> SignedKey {
        SignedKey {
            kind: KeyKind::OneTime,
            key: [1; 32],
            signature: Signature([2; 64]),
        }
    }

    fn sealing() -> SignedSealingKey {
        SignedSealingKey {
            key: [5; 32],
            signature: Signature([6; 64]),
        }
    }

    fn publish(count: usize) -> ClientFrame {
        ClientFrame {
            request_id: 7,
            message: ClientMessage::PublishKeys {
                one_time: vec![key(); count],
                fallback: Some(key()),
                sealing: Some(sealing()),
            },
        }
    }

    #[test]
    fn round_trips_frames() {
        let frame = publish(MAX_PUBLISHED_KEYS);
        assert_eq!(ClientFrame::decode(&frame.encode().unwrap()), Ok(frame));

        let mut signature = [0; 64];
        for (position, byte) in (0..).zip(&mut signature) {
            *byte = position;
        }
        let frame = ServerFrame {
            request_id: None,
            message: ServerMessage::Identity {
                identity: SignedIdentity {
                    username: "ana".parse().unwrap(),
                    keys: IdentityKeys {
                        ed25519: [3; 32],
                        curve25519: [4; 32],
                    },
                    signature: Signature(signature),
                },
                sealing: sealing(),
            },
        };
        assert_eq!(ServerFrame::decode(&frame.encode().unwrap()), Ok(frame));
    }

    #[test]
    fn rejects_malformed_frames() {
        let valid = ClientFrame {
            request_id: 1,
            message: ClientMessage::RequestChallenge,
        }
        .encode()
        .unwrap();

        let mut trailing = valid.clone();
        trailing.push(0);
        let mut version = valid.clone();
        version[0] = 1;
        let mut variant = valid.clone();
        *variant.last_mut().unwrap() = 200;
        for bytes in [&[][..], &valid[..2], &trailing, &version, &variant] {
            assert_eq!(ClientFrame::decode(bytes), Err(Malformed));
        }
        assert!(ClientFrame::decode(&valid).is_ok());
        assert_eq!(
            ClientFrame::decode(&vec![2; MAX_FRAME_LEN + 1]),
            Err(Malformed)
        );
    }

    #[test]
    fn rejects_lists_over_the_limit() {
        let bytes = publish(MAX_PUBLISHED_KEYS + 1).encode().unwrap();
        assert_eq!(ClientFrame::decode(&bytes), Err(Malformed));
    }

    /// Its size would tell something about what a client sent.
    #[test]
    fn rejects_sealed_bytes_without_the_usual_sizes() {
        let write = |len| {
            let frame = ClientFrame {
                request_id: 1,
                message: ClientMessage::Write {
                    mailbox: [1; 16],
                    permit: Secret([2; 32]),
                    delivery_id: [3; 16],
                    persistent: false,
                    sealed: vec![4; len],
                },
            };
            ClientFrame::decode(&frame.encode().unwrap())
        };
        assert!(write(560).is_ok() && write(8496).is_ok());
        for len in [0, 559, 561, 8497] {
            assert_eq!(write(len), Err(Malformed));
        }
    }
}
