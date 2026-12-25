//! Validated user and server names.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

const MIN_USERNAME_LEN: usize = 3;
const MAX_USERNAME_LEN: usize = 20;
const MAX_SERVER_NAME_LEN: usize = 255;
const DEFAULT_PORT: &str = ":443";

/// The error never contains the rejected text, because it may be hostile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum NameError {
    #[error("a username needs 3 to 20 characters from a-z, 0-9 and _")]
    InvalidUsername,
    #[error("the server name is not valid")]
    InvalidServerName,
}

/// A username that already passed validation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Username(String);

impl Username {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Username {
    type Error = NameError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let valid_len = (MIN_USERNAME_LEN..=MAX_USERNAME_LEN).contains(&value.len());
        let valid_chars = value
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'));

        if valid_len && valid_chars {
            Ok(Self(value))
        } else {
            Err(NameError::InvalidUsername)
        }
    }
}

impl FromStr for Username {
    type Err = NameError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value.to_owned().try_into()
    }
}

impl From<Username> for String {
    fn from(value: Username) -> Self {
        value.0
    }
}

impl fmt::Display for Username {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A lowercase host name, with the port only when it is not 443.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ServerName(String);

impl ServerName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ServerName {
    type Error = NameError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let mut name = value.to_ascii_lowercase();
        if let Some(host) = name.strip_suffix(DEFAULT_PORT) {
            name = host.to_owned();
        }

        let (host, port) = match name.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (name.as_str(), None),
        };
        let valid_host = !host.is_empty()
            && host.split('.').all(|label| {
                !label.is_empty()
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
            });
        // The comparison rejects signs and leading zeros, so a port has one spelling.
        let valid_port = port.is_none_or(|port| {
            port.parse::<u16>()
                .is_ok_and(|number| number != 0 && number.to_string() == port)
        });

        if valid_host && valid_port && name.len() <= MAX_SERVER_NAME_LEN {
            Ok(Self(name))
        } else {
            Err(NameError::InvalidServerName)
        }
    }
}

impl FromStr for ServerName {
    type Err = NameError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value.to_owned().try_into()
    }
}

impl From<ServerName> for String {
    fn from(value: ServerName) -> Self {
        value.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_the_documented_usernames() {
        for name in ["abc", "a_1", "abcdefghij0123456789"] {
            assert!(name.parse::<Username>().is_ok(), "{name}");
        }
        for name in [
            "",
            "ab",
            "abcdefghij0123456789a",
            "Felipe",
            "feli pe",
            "fel\u{1b}[31m",
            "felipé",
            "fe\u{202e}li",
        ] {
            assert_eq!(name.parse::<Username>(), Err(NameError::InvalidUsername));
        }
    }

    #[test]
    fn deserialization_validates_usernames() {
        let bytes = postcard::to_allocvec("NOT VALID").unwrap();
        assert!(postcard::from_bytes::<Username>(&bytes).is_err());
    }

    #[test]
    fn normalizes_server_names() {
        for (input, expected) in [
            ("Chat.Example.org", "chat.example.org"),
            ("chat.example.org:443", "chat.example.org"),
            ("localhost:8080", "localhost:8080"),
        ] {
            assert_eq!(input.parse::<ServerName>().unwrap().as_str(), expected);
        }
        for input in [
            "",
            ":443",
            "a..b",
            "-a.org",
            "a.org:",
            "a.org:0",
            "a.org:+80",
            "a.org:080",
            "a.org:99999",
            "a/b",
            "wss://a.org",
        ] {
            assert_eq!(
                input.parse::<ServerName>(),
                Err(NameError::InvalidServerName),
                "{input}"
            );
        }
    }
}
