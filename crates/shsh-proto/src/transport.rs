//! The transport layer: what a client and the server say to each other.

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use thiserror::Error;

use crate::{Signature, SignedIdentity, SignedKey, names::Username};

pub const PROTOCOL_VERSION: u8 = 1;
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
    },
    GetIdentity {
        username: Username,
    },
    ClaimKey {
        username: Username,
    },
    Send {
        delivery_id: [u8; 16],
        recipient: Username,
        persistent: bool,
        olm_type: u8,
        ciphertext: Vec<u8>,
    },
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
    Identity(SignedIdentity),
    ClaimedKey {
        identity: SignedIdentity,
        key: SignedKey,
    },
    Accepted,
    Acked,
    Challenge {
        challenge: [u8; 32],
    },
    AccountRemoved,
    Deliver {
        queue_id: u64,
        delivery_id: [u8; 16],
        sender: Username,
        olm_type: u8,
        ciphertext: Vec<u8>,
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
            ClientMessage::Send { olm_type, .. } => *olm_type <= 1,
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

    fn publish(count: usize) -> ClientFrame {
        ClientFrame {
            request_id: 7,
            message: ClientMessage::PublishKeys {
                one_time: vec![key(); count],
                fallback: Some(key()),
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
            message: ServerMessage::Identity(SignedIdentity {
                username: "ana".parse().unwrap(),
                keys: IdentityKeys {
                    ed25519: [3; 32],
                    curve25519: [4; 32],
                },
                signature: Signature(signature),
            }),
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
        version[0] = 2;
        let mut variant = valid.clone();
        *variant.last_mut().unwrap() = 200;
        for bytes in [&[][..], &valid[..2], &trailing, &version, &variant] {
            assert_eq!(ClientFrame::decode(bytes), Err(Malformed));
        }
        assert!(ClientFrame::decode(&valid).is_ok());
        assert_eq!(
            ClientFrame::decode(&vec![1; MAX_FRAME_LEN + 1]),
            Err(Malformed)
        );
    }

    #[test]
    fn rejects_lists_over_the_limit() {
        let bytes = publish(MAX_PUBLISHED_KEYS + 1).encode().unwrap();
        assert_eq!(ClientFrame::decode(&bytes), Err(Malformed));
    }
}
