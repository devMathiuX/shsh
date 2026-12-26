//! The key that each member of a group encrypts with.
//!
//! A message is encrypted once for everyone. Whoever has the key of the author can read
//! what comes after it, so it is given to each member separately and replaced often.

use serde::{Deserialize, Serialize};
use vodozemac::megolm::{
    DecryptionError, GroupSession, GroupSessionPickle, InboundGroupSession,
    InboundGroupSessionPickle, MegolmMessage, SessionConfig, SessionKey,
};
use zeroize::Zeroizing;

use crate::{Error, Result};

/// How many messages are encrypted with the same key. It has to be lower than the number of
/// bits in [`TheirKey::used`].
const MAX_MESSAGES: u32 = 100;
const MAX_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// The key that this account writes to a group with.
#[derive(Serialize, Deserialize)]
#[serde(from = "OwnRecord", into = "OwnRecord")]
pub(crate) struct OwnKey {
    session: GroupSession,
    created_at_ms: u64,
}

#[derive(Serialize, Deserialize)]
struct OwnRecord {
    pickle: GroupSessionPickle,
    created_at_ms: u64,
}

impl Clone for OwnKey {
    fn clone(&self) -> Self {
        OwnRecord::from(self).into()
    }
}

impl From<&OwnKey> for OwnRecord {
    fn from(key: &OwnKey) -> Self {
        Self {
            pickle: key.session.pickle(),
            created_at_ms: key.created_at_ms,
        }
    }
}

impl From<OwnKey> for OwnRecord {
    fn from(key: OwnKey) -> Self {
        Self::from(&key)
    }
}

impl From<OwnRecord> for OwnKey {
    fn from(record: OwnRecord) -> Self {
        Self {
            session: GroupSession::from_pickle(record.pickle),
            created_at_ms: record.created_at_ms,
        }
    }
}

impl OwnKey {
    pub fn new(now_ms: u64) -> Self {
        Self {
            session: GroupSession::new(SessionConfig::version_1()),
            created_at_ms: now_ms,
        }
    }

    /// Whether another one has to be used for the next message. A clock that went back
    /// also counts, because the age is unknown then.
    pub fn is_spent(&self, now_ms: u64) -> bool {
        self.session.message_index() >= MAX_MESSAGES
            || now_ms
                .checked_sub(self.created_at_ms)
                .is_none_or(|age| age >= MAX_AGE_MS)
    }

    /// What someone needs to read from the next message on.
    pub fn share(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.session.session_key().to_bytes())
    }

    /// Store the key again before sending the result.
    pub fn encrypt(&mut self, padded: &[u8]) -> Result<Vec<u8>> {
        if self.session.message_index() >= MAX_MESSAGES {
            return Err(Error::SendWindowFull);
        }
        Ok(self.session.encrypt(padded).to_bytes())
    }
}

/// The key of another member. Who it belongs to is known by who gave it, not by the key.
#[derive(Serialize, Deserialize)]
#[serde(from = "TheirRecord", into = "TheirRecord")]
pub(crate) struct TheirKey {
    session: InboundGroupSession,
    /// One bit for each message that was already read.
    used: u128,
}

#[derive(Serialize, Deserialize)]
struct TheirRecord {
    pickle: InboundGroupSessionPickle,
    used: u128,
}

impl Clone for TheirKey {
    fn clone(&self) -> Self {
        TheirRecord::from(self).into()
    }
}

impl From<&TheirKey> for TheirRecord {
    fn from(key: &TheirKey) -> Self {
        Self {
            pickle: key.session.pickle(),
            used: key.used,
        }
    }
}

impl From<TheirKey> for TheirRecord {
    fn from(key: TheirKey) -> Self {
        Self::from(&key)
    }
}

impl From<TheirRecord> for TheirKey {
    fn from(record: TheirRecord) -> Self {
        Self {
            session: InboundGroupSession::from_pickle(record.pickle),
            used: record.used,
        }
    }
}

impl TheirKey {
    /// `shared` has to come from its owner, through an Olm session.
    pub fn accept(shared: &[u8]) -> Result<Self> {
        let key = SessionKey::from_bytes(shared).map_err(|_| Error::InvalidKey)?;
        let session = InboundGroupSession::new(&key, SessionConfig::version_1());
        if session.first_known_index() >= MAX_MESSAGES {
            return Err(Error::InvalidKey);
        }
        Ok(Self { session, used: 0 })
    }

    /// Tells the keys of the same person apart.
    pub fn id(&self) -> String {
        self.session.session_id()
    }

    /// Store the key again together with what was read. It forgets what is needed to read
    /// the same again, unless an earlier message is still missing.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Decrypted {
        let Ok(message) = MegolmMessage::from_bytes(ciphertext) else {
            return Decrypted::Never;
        };
        let index = message.message_index();
        // Going forward to a later message is slow, and nobody writes one.
        if index >= MAX_MESSAGES {
            return Decrypted::Never;
        }
        let plaintext = match self.session.decrypt(&message) {
            Ok(read) => Zeroizing::new(read.plaintext),
            Err(DecryptionError::Signature(_)) => return Decrypted::OtherKey,
            Err(_) => return Decrypted::Never,
        };
        if self.used & (1 << index) != 0 {
            return Decrypted::Never;
        }
        self.used |= 1 << index;
        let first = self.session.first_known_index();
        let next = first + (self.used >> first).trailing_ones();
        if next > first {
            self.session.advance_to(next);
        }
        Decrypted::Yes(plaintext)
    }
}

pub(crate) enum Decrypted {
    Yes(Zeroizing<Vec<u8>>),
    /// It was read before, is older than the key or was altered.
    Never,
    OtherKey,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(key: &mut TheirKey, ciphertext: &[u8]) -> Option<Vec<u8>> {
        match key.decrypt(ciphertext) {
            Decrypted::Yes(plaintext) => Some(plaintext.to_vec()),
            Decrypted::Never | Decrypted::OtherKey => None,
        }
    }

    /// The same as storing it and opening the application again.
    fn reopen<T: Serialize + serde::de::DeserializeOwned>(key: &T) -> T {
        serde_json::from_slice(&serde_json::to_vec(key).unwrap()).unwrap()
    }

    #[test]
    fn each_message_is_read_once_in_any_order() {
        let mut mine = OwnKey::new(0);
        let mut theirs = TheirKey::accept(&mine.share()).unwrap();
        let [a, b, c] = ["a", "b", "c"].map(|text| mine.encrypt(text.as_bytes()).unwrap());

        assert_eq!(read(&mut theirs, &c).unwrap(), b"c");
        assert_eq!(read(&mut theirs, &a).unwrap(), b"a");
        let mut theirs = reopen(&theirs);
        assert_eq!(read(&mut theirs, &a), None);
        assert_eq!(read(&mut theirs, &c), None);
        assert_eq!(read(&mut theirs, &b).unwrap(), b"b");
        assert_eq!(read(&mut theirs, &b), None);

        let mut mine = reopen(&mine);
        let next = mine.encrypt(b"d").unwrap();
        assert_eq!(read(&mut theirs, &next).unwrap(), b"d");
    }

    #[test]
    fn what_was_read_cannot_be_read_with_the_stored_key() {
        let mut mine = OwnKey::new(0);
        let mut theirs = TheirKey::accept(&mine.share()).unwrap();
        let old = mine.encrypt(b"a").unwrap();
        read(&mut theirs, &old).unwrap();
        // As if someone copied the key and did not care about what is marked as read.
        theirs.used = 0;
        assert_eq!(read(&mut theirs, &old), None);
    }

    #[test]
    fn whoever_gets_the_key_later_does_not_read_what_came_before() {
        let mut mine = OwnKey::new(0);
        let before = mine.encrypt(b"a").unwrap();
        assert_eq!(
            mine.share().len(),
            shsh_proto::group_content::MEGOLM_KEY_LEN
        );
        let mut newcomer = TheirKey::accept(&mine.share()).unwrap();
        let after = mine.encrypt(b"b").unwrap();
        assert_eq!(read(&mut newcomer, &before), None);
        assert_eq!(read(&mut newcomer, &after).unwrap(), b"b");
    }

    #[test]
    fn a_key_does_not_read_what_another_wrote_or_what_was_altered() {
        let (mut mine, mut other) = (OwnKey::new(0), OwnKey::new(0));
        let mut theirs = TheirKey::accept(&mine.share()).unwrap();
        let result = theirs.decrypt(&other.encrypt(b"a").unwrap());
        assert!(matches!(result, Decrypted::OtherKey));

        let message = mine.encrypt(b"a").unwrap();
        for position in 0..message.len() {
            let mut altered = message.clone();
            altered[position] ^= 1;
            assert_eq!(read(&mut theirs, &altered), None, "{position}");
        }
        assert_eq!(read(&mut theirs, &message).unwrap(), b"a");
        assert!(TheirKey::accept(b"not a key").is_err());
    }

    #[test]
    fn a_key_is_replaced_after_100_messages_or_7_days() {
        let mut mine = OwnKey::new(1000);
        let mut theirs = TheirKey::accept(&mine.share()).unwrap();
        assert!(!mine.is_spent(1000 + MAX_AGE_MS - 1));
        assert!(mine.is_spent(1000 + MAX_AGE_MS));
        assert!(mine.is_spent(999));
        for _ in 0..MAX_MESSAGES {
            assert!(!mine.is_spent(1000));
            let message = mine.encrypt(b"a").unwrap();
            assert!(read(&mut theirs, &message).is_some());
        }
        assert!(mine.is_spent(1000));
        assert!(matches!(mine.encrypt(b"a"), Err(Error::SendWindowFull)));
        assert!(TheirKey::accept(&mine.share()).is_err());
    }
}
