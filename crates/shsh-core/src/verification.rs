//! The code two people compare to rule out a server that hands out false keys.

use std::fmt;

use sha2::{Digest, Sha512};
use shsh_proto::{IdentityKeys, names::Username, signing};

use crate::Result;

const GROUPS: usize = 12;
const BYTES_PER_GROUP: usize = 5;

/// Sixty digits that are equal on both devices only if both see the same keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationCode([u32; GROUPS]);

impl VerificationCode {
    pub(crate) fn new(
        a: (&Username, &IdentityKeys),
        b: (&Username, &IdentityKeys),
    ) -> Result<Self> {
        let (first, second) = if a.0 <= b.0 { (a, b) } else { (b, a) };
        let input = signing::encode(
            signing::VERIFICATION_CODE,
            &[
                first.0.as_str().as_bytes(),
                &first.1.ed25519,
                &first.1.curve25519,
                second.0.as_str().as_bytes(),
                &second.1.ed25519,
                &second.1.curve25519,
            ],
        )?;
        let digest = Sha512::digest(input);

        let mut groups = [0; GROUPS];
        for (group, bytes) in groups
            .iter_mut()
            .zip(digest.as_chunks::<BYTES_PER_GROUP>().0)
        {
            // Reducing on every step gives the same result as reducing the whole number.
            *group = bytes
                .iter()
                .fold(0, |value, byte| (value * 256 + u32::from(*byte)) % 100_000);
        }
        Ok(Self(groups))
    }
}

impl fmt::Display for VerificationCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (position, group) in self.0.iter().enumerate() {
            if position > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{group:05}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(seed: u8) -> IdentityKeys {
        IdentityKeys {
            ed25519: [seed; 32],
            curve25519: [seed + 1; 32],
        }
    }

    #[test]
    fn both_sides_see_the_same_sixty_digits() {
        let (ana, beto) = ("ana".parse().unwrap(), "beto".parse().unwrap());
        let code = VerificationCode::new((&ana, &keys(1)), (&beto, &keys(3))).unwrap();
        assert_eq!(
            code,
            VerificationCode::new((&beto, &keys(3)), (&ana, &keys(1))).unwrap()
        );

        let shown = code.to_string();
        let groups: Vec<_> = shown.split(' ').collect();
        assert_eq!(groups.len(), 12);
        assert!(
            groups
                .iter()
                .all(|group| group.len() == 5 && group.bytes().all(|b| b.is_ascii_digit()))
        );
        // Computed independently with Python's hashlib from docs/PROTOCOL.md.
        assert_eq!(
            shown,
            "80026 83942 08916 45913 22526 72265 58015 55808 78318 29425 19478 86376"
        );
    }

    #[test]
    fn any_different_key_or_name_changes_the_code() {
        let (ana, beto) = ("ana".parse().unwrap(), "beto".parse().unwrap());
        let eva = "eva".parse().unwrap();
        let code = VerificationCode::new((&ana, &keys(1)), (&beto, &keys(3))).unwrap();
        for other in [
            VerificationCode::new((&ana, &keys(1)), (&beto, &keys(4))),
            VerificationCode::new((&ana, &keys(2)), (&beto, &keys(3))),
            VerificationCode::new((&ana, &keys(1)), (&eva, &keys(3))),
            VerificationCode::new((&ana, &keys(3)), (&beto, &keys(1))),
        ] {
            assert_ne!(other.unwrap(), code);
        }
    }
}
