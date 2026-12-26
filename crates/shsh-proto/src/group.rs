//! What the members of a group agree on: who they are, their roles and what each may do.
//!
//! The server never sees any of this. See `docs/GROUPS_DESIGN.md`.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{IdentityKeys, Signature, names::Username};

pub type GroupId = [u8; 16];
pub type Hash = [u8; 32];

pub const MAX_MEMBERS: usize = 150;
pub const MAX_GROUP_NAME_CHARS: usize = 40;

/// The error never contains the rejected text, because it may be hostile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("a group name needs 1 to 40 characters, without control characters")]
pub struct InvalidGroupName;

/// The name of a group. It still has to be cleaned before showing it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct GroupName(String);

impl GroupName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for GroupName {
    type Error = InvalidGroupName;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let valid = !value.trim().is_empty()
            && value.chars().count() <= MAX_GROUP_NAME_CHARS
            && !value.chars().any(char::is_control);
        if valid {
            Ok(Self(value))
        } else {
            Err(InvalidGroupName)
        }
    }
}

impl From<GroupName> for String {
    fn from(value: GroupName) -> Self {
        value.0
    }
}

impl fmt::Debug for GroupName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GroupName([REDACTED])")
    }
}

/// From the lowest rank to the highest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Role {
    Member,
    Admin,
    /// There is always exactly one.
    Owner,
}

/// Each field is the lowest role that may do it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Permissions {
    pub write: Role,
    pub invite: Role,
    pub rename: Role,
    pub delete_others: Role,
    pub clear: Role,
    /// Expiry and temporary mode.
    pub settings: Role,
}

impl Permissions {
    /// For a group where roles do not matter.
    pub const OPEN: Self = Self {
        write: Role::Member,
        invite: Role::Member,
        rename: Role::Member,
        delete_others: Role::Member,
        clear: Role::Member,
        settings: Role::Member,
    };
}

impl Default for Permissions {
    fn default() -> Self {
        Self {
            write: Role::Member,
            invite: Role::Admin,
            rename: Role::Admin,
            delete_others: Role::Admin,
            clear: Role::Owner,
            settings: Role::Admin,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub username: Username,
    pub keys: IdentityKeys,
    pub role: Role,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupState {
    pub name: GroupName,
    /// From the one who has been in the group the longest.
    pub members: Vec<Member>,
    pub permissions: Permissions,
    /// After how many seconds new messages expire.
    pub expiry: Option<u32>,
    /// Whether new messages stay only in memory.
    pub temporary: bool,
    pub dissolved: bool,
}

/// `postcard` identifies variants by position: only append, never reorder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Rename(GroupName),
    SetPermissions(Permissions),
    /// Making someone the owner turns the previous one into an admin.
    SetRole {
        username: Username,
        role: Role,
    },
    /// The new person starts as a member.
    Add {
        username: Username,
        keys: IdentityKeys,
    },
    /// Of oneself, it is leaving.
    Remove(Username),
    SetExpiry(Option<u32>),
    SetTemporary(bool),
    Dissolve,
}

/// One step from a state of the group to the next.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub group: GroupId,
    /// The one of the state it results in. The state a group is created with has 0.
    pub revision: u64,
    /// The hash of the change before, or of the first state.
    pub previous: Hash,
    pub author: Username,
    pub action: Action,
    /// The hash of the state it results in.
    pub state: Hash,
}

/// A change with the signature of the Ed25519 identity key of its author.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedChange {
    pub change: Change,
    pub signature: Signature,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(value: &str) -> Result<GroupName, InvalidGroupName> {
        value.to_owned().try_into()
    }

    #[test]
    fn checks_group_names() {
        assert_eq!(name("viaje al sur ñ").unwrap().as_str(), "viaje al sur ñ");
        assert!(name(&"ñ".repeat(MAX_GROUP_NAME_CHARS)).is_ok());
        for invalid in ["", "  ", "a\nb", "\u{1b}[31mred"] {
            assert_eq!(name(invalid), Err(InvalidGroupName));
        }
        assert!(name(&"a".repeat(MAX_GROUP_NAME_CHARS + 1)).is_err());
    }

    #[test]
    fn rejects_an_invalid_name_that_arrives() {
        let bytes = postcard::to_allocvec("a\nb").unwrap();
        assert!(postcard::from_bytes::<GroupName>(&bytes).is_err());
    }

    #[test]
    fn debug_output_hides_the_name() {
        assert!(!format!("{:?}", name("fiesta").unwrap()).contains("fiesta"));
    }

    #[test]
    fn the_position_of_each_action_does_not_change() {
        let ana: Username = "ana".parse().unwrap();
        let keys = IdentityKeys {
            ed25519: [1; 32],
            curve25519: [2; 32],
        };
        let actions = [
            Action::Rename(name("a").unwrap()),
            Action::SetPermissions(Permissions::OPEN),
            Action::SetRole {
                username: ana.clone(),
                role: Role::Admin,
            },
            Action::Add {
                username: ana.clone(),
                keys,
            },
            Action::Remove(ana),
            Action::SetExpiry(Some(1)),
            Action::SetTemporary(true),
            Action::Dissolve,
        ];
        for (position, action) in actions.iter().enumerate() {
            let bytes = postcard::to_allocvec(action).unwrap();
            assert_eq!(usize::from(bytes[0]), position);
            assert_eq!(postcard::from_bytes::<Action>(&bytes).as_ref(), Ok(action));
        }
    }
}
