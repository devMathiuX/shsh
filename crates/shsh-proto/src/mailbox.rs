//! Anonymous mailboxes, and the sealed letters that go into them.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::names::Username;

pub type MailboxId = [u8; 16];

/// Total sizes that a padded letter can have. Each one fits an Olm message whose content
/// has the size in the same place of [`crate::content::PADDED_SIZES`], whatever its type.
pub const LETTER_SIZES: [usize; 4] = [512, 1280, 4352, 8448];

/// What sealing adds: an ephemeral X25519 key and a Poly1305 tag.
pub const SEAL_OVERHEAD: usize = 32 + 16;

const LENGTH_PREFIX: usize = 2;

/// Whether some sealed bytes have one of the sizes that every client sends.
pub fn is_sealed_size(len: usize) -> bool {
    LETTER_SIZES
        .iter()
        .any(|size| size + SEAL_OVERHEAD == len)
}

/// 32 bytes that must not be known by others. Wiped on drop and never printed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct Secret(pub [u8; 32]);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

/// What someone needs to write to a mailbox.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxAddress {
    pub id: MailboxId,
    /// The server only knows its hash, until someone uses it.
    pub permit: Secret,
    /// The X25519 key to seal letters with.
    pub sealing_key: [u8; 32],
}

/// An Olm message as it goes inside the seal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Letter {
    /// Who says to have written it. Only for contact requests: in a mailbox it can only
    /// be the contact that the mailbox was made for.
    pub sender: Option<Username>,
    pub olm_type: u8,
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("the letter is malformed or too large")]
pub struct InvalidLetter;

impl Letter {
    /// Serializes and pads the letter to one of [`LETTER_SIZES`].
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, InvalidLetter> {
        let content = Zeroizing::new(postcard::to_allocvec(self).map_err(|_| InvalidLetter)?);
        let needed = LENGTH_PREFIX + content.len();
        let size = LETTER_SIZES
            .into_iter()
            .find(|size| *size >= needed)
            .ok_or(InvalidLetter)?;
        let len = u16::try_from(content.len()).map_err(|_| InvalidLetter)?;

        let mut padded = Zeroizing::new(Vec::with_capacity(size));
        padded.extend_from_slice(&len.to_be_bytes());
        padded.extend_from_slice(&content);
        padded.resize(size, 0);
        Ok(padded)
    }

    pub fn decode(padded: &[u8]) -> Result<Self, InvalidLetter> {
        if !LETTER_SIZES.contains(&padded.len()) {
            return Err(InvalidLetter);
        }
        let (len, rest) = padded
            .split_first_chunk::<LENGTH_PREFIX>()
            .ok_or(InvalidLetter)?;
        let (content, padding) = rest
            .split_at_checked(usize::from(u16::from_be_bytes(*len)))
            .ok_or(InvalidLetter)?;
        if padding.iter().any(|byte| *byte != 0) {
            return Err(InvalidLetter);
        }
        match postcard::take_from_bytes::<Self>(content) {
            Ok((letter, [])) if letter.olm_type <= 1 => Ok(letter),
            _ => Err(InvalidLetter),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn letter(len: usize) -> Letter {
        Letter {
            sender: Some("a".repeat(20).parse().unwrap()),
            olm_type: 0,
            ciphertext: vec![7; len],
        }
    }

    #[test]
    fn padding_hides_the_exact_length_and_the_sender() {
        for (len, size) in [(0, 512), (480, 512), (500, 1280), (8400, 8448)] {
            let padded = letter(len).encode().unwrap();
            assert_eq!(padded.len(), size);
            assert!(is_sealed_size(padded.len() + SEAL_OVERHEAD));
            assert_eq!(Letter::decode(&padded), Ok(letter(len)));
        }
        assert_eq!(letter(8448).encode(), Err(InvalidLetter));
        assert!(!is_sealed_size(512));
    }

    #[test]
    fn rejects_malformed_input() {
        let valid = letter(100).encode().unwrap();
        for (position, value) in [(511, 1), (0, 2), (1, 1), (2, 9)] {
            let mut bad = valid.to_vec();
            bad[position] = value;
            assert_eq!(Letter::decode(&bad), Err(InvalidLetter), "{position}");
        }
        assert_eq!(Letter::decode(&valid[..511]), Err(InvalidLetter));
        assert_eq!(Letter::decode(&[]), Err(InvalidLetter));

        let mut unknown_type = letter(100);
        unknown_type.olm_type = 2;
        let padded = unknown_type.encode().unwrap();
        assert_eq!(Letter::decode(&padded), Err(InvalidLetter));
    }

    #[test]
    fn debug_output_hides_the_permit() {
        let address = MailboxAddress {
            id: [1; 16],
            permit: Secret([211; 32]),
            sealing_key: [3; 32],
        };
        assert!(!format!("{address:?}").contains("211"));
    }
}
