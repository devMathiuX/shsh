//! Unambiguous byte strings for signatures, hashes and associated data.

use thiserror::Error;

pub const REGISTER: &str = "shsh/v1/register";
pub const LOGIN: &str = "shsh/v1/login";
pub const DELETE_ACCOUNT: &str = "shsh/v1/delete-account";
pub const IDENTITY: &str = "shsh/v1/identity";
pub const ONE_TIME_KEY: &str = "shsh/v1/one-time-key";
pub const FALLBACK_KEY: &str = "shsh/v1/fallback-key";
pub const SEALING_KEY: &str = "shsh/v2/sealing-key";
pub const CREATE_MAILBOX: &str = "shsh/v2/create-mailbox";
pub const OPEN_MAILBOX: &str = "shsh/v2/open-mailbox";
pub const DELETE_MAILBOX: &str = "shsh/v2/delete-mailbox";
pub const SEAL: &str = "shsh/v2/seal";
pub const VERIFICATION_CODE: &str = "shsh/v1/verification-code";
pub const DELETED_USERNAME: &str = "shsh/v1/deleted-username";
pub const CREATE_GROUP: &str = "shsh/v2/create-group";
pub const OPEN_GROUP: &str = "shsh/v2/open-group";
pub const LEAVE_GROUP: &str = "shsh/v2/leave-group";
pub const UPDATE_GROUP: &str = "shsh/v2/update-group";
pub const DELETE_GROUP: &str = "shsh/v2/delete-group";
pub const GROUP_CHANGE: &str = "shsh/v1/group-change";
pub const GROUP_STATE: &str = "shsh/v1/group-state";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("a field is longer than 65535 bytes")]
pub struct FieldTooLong;

/// Encodes `domain || 0x00 || (length || field)*` with 2-byte big-endian lengths.
///
/// The domain keeps a value made for one purpose from being valid for another, and
/// the lengths keep two different lists of fields from producing the same bytes.
pub fn encode(domain: &str, fields: &[&[u8]]) -> Result<Vec<u8>, FieldTooLong> {
    let mut bytes = Vec::from(domain.as_bytes());
    bytes.push(0);

    for field in fields {
        let len = u16::try_from(field.len()).map_err(|_| FieldTooLong)?;
        bytes.extend_from_slice(&len.to_be_bytes());
        bytes.extend_from_slice(field);
    }

    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_documented_layout() {
        assert_eq!(
            encode("d", &[b"ab", b""]).unwrap(),
            [b'd', 0, 0, 2, b'a', b'b', 0, 0]
        );
    }

    #[test]
    fn field_boundaries_change_the_result() {
        assert_ne!(encode("d", &[b"ab", b"c"]), encode("d", &[b"a", b"bc"]));
        assert_ne!(encode("d", &[b"a"]), encode("e", &[b"a"]));
    }

    #[test]
    fn rejects_a_field_that_does_not_fit() {
        assert_eq!(encode("d", &[&vec![0; 65536]]), Err(FieldTooLong));
    }
}
