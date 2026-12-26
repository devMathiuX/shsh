//! The outer envelope of every message: HPKE (RFC 9180) in base mode.
//!
//! It hides from the server who wrote a request and what kind of Olm message it carries.
//! It does not prove who wrote it. Olm does.

use hpke::{
    Deserializable, Kem as _, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305,
    kdf::HkdfSha256, kem::X25519HkdfSha256, single_shot_open, single_shot_seal,
};
use shsh_proto::{
    group_content::GroupLetter,
    mailbox::{InvalidLetter, Letter, MailboxId, SEAL_OVERHEAD, Secret, is_sealed_size},
    names::{ServerName, Username},
    signing,
};
use zeroize::Zeroizing;

use crate::{Error, Result};

type Kem = X25519HkdfSha256;

const KEY_LEN: usize = 32;

/// What can go inside a seal, padded so that its size says little.
pub trait Sealable: Sized {
    fn pad(&self) -> std::result::Result<Zeroizing<Vec<u8>>, InvalidLetter>;
    fn unpad(padded: &[u8]) -> std::result::Result<Self, InvalidLetter>;
}

impl Sealable for Letter {
    fn pad(&self) -> std::result::Result<Zeroizing<Vec<u8>>, InvalidLetter> {
        self.encode()
    }

    fn unpad(padded: &[u8]) -> std::result::Result<Self, InvalidLetter> {
        Self::decode(padded)
    }
}

impl Sealable for GroupLetter {
    fn pad(&self) -> std::result::Result<Zeroizing<Vec<u8>>, InvalidLetter> {
        self.encode()
    }

    fn unpad(padded: &[u8]) -> std::result::Result<Self, InvalidLetter> {
        Self::decode(padded)
    }
}

/// Where a letter goes. What is sealed for one place cannot be opened as if it came from
/// another.
#[derive(Clone, Copy, Debug)]
pub enum Destination<'a> {
    Mailbox(&'a MailboxId),
    /// The contact requests of an account.
    Requests(&'a Username),
    /// The mailbox that a group shares.
    Group(&'a MailboxId),
}

impl Destination<'_> {
    fn context(self, server: &ServerName) -> Result<Vec<u8>> {
        let (kind, name): (&str, &[u8]) = match self {
            Self::Mailbox(id) => ("mailbox", id),
            Self::Requests(username) => ("requests", username.as_str().as_bytes()),
            Self::Group(id) => ("group", id),
        };
        let fields = [server.as_str().as_bytes(), kind.as_bytes(), name];
        Ok(signing::encode(signing::SEAL, &fields)?)
    }
}

/// Creates a private key and its public key.
pub(crate) fn generate() -> (Secret, [u8; KEY_LEN]) {
    let (private, public) = Kem::gen_keypair();
    let private = Zeroizing::new(private.to_bytes());
    let mut secret = Secret([0; KEY_LEN]);
    secret.0.copy_from_slice(&private);
    (secret, public.to_bytes().into())
}

pub(crate) fn public_key(private: &Secret) -> Result<[u8; KEY_LEN]> {
    let private = private_key(private)?;
    Ok(Kem::sk_to_pk(&private).to_bytes().into())
}

fn private_key(private: &Secret) -> Result<<Kem as hpke::Kem>::PrivateKey> {
    <Kem as hpke::Kem>::PrivateKey::from_bytes(&private.0).map_err(|_| Error::InvalidKey)
}

/// Fails with [`Error::InvalidKey`] if nobody can have the private key of `key`.
pub fn seal(
    server: &ServerName,
    destination: Destination<'_>,
    delivery_id: &[u8; 16],
    key: &[u8; KEY_LEN],
    letter: &impl Sealable,
) -> Result<Vec<u8>> {
    let letter = letter.pad().map_err(|_| Error::MessageTooLarge)?;
    let key = <Kem as hpke::Kem>::PublicKey::from_bytes(key).map_err(|_| Error::InvalidKey)?;
    let (ephemeral, ciphertext) = single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeS::Base,
        &key,
        &destination.context(server)?,
        &letter,
        delivery_id,
    )
    .map_err(|_| Error::InvalidKey)?;
    debug_assert_eq!(letter.len() + SEAL_OVERHEAD, KEY_LEN + ciphertext.len());
    Ok([ephemeral.to_bytes().as_slice(), &ciphertext].concat())
}

/// Returns `None` if it was not sealed for this key and this place, or was altered.
pub(crate) fn open<T: Sealable>(
    server: &ServerName,
    destination: Destination<'_>,
    delivery_id: &[u8; 16],
    key: &Secret,
    sealed: &[u8],
) -> Option<T> {
    if !is_sealed_size(sealed.len()) {
        return None;
    }
    let (ephemeral, ciphertext) = sealed.split_at_checked(KEY_LEN)?;
    let ephemeral = <Kem as hpke::Kem>::EncappedKey::from_bytes(ephemeral).ok()?;
    let letter = single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeR::Base,
        &private_key(key).ok()?,
        &ephemeral,
        &destination.context(server).ok()?,
        ciphertext,
        delivery_id,
    )
    .ok()?;
    T::unpad(&Zeroizing::new(letter)).ok()
}

#[cfg(test)]
mod tests {
    use shsh_proto::content::PADDED_SIZES;
    use vodozemac::olm::{Account, OlmMessage, SessionConfig};

    use super::*;

    fn letter() -> Letter {
        Letter {
            sender: Some("ana".parse().unwrap()),
            olm_type: 1,
            ciphertext: vec![7; 300],
        }
    }

    #[test]
    fn a_letter_opens_only_with_its_key_place_and_identifier() {
        let server = "chat.example.org".parse().unwrap();
        let other_server = "evil.example.org".parse().unwrap();
        let (private, public) = generate();
        assert_eq!(public_key(&private).unwrap(), public);
        let mailbox = *b"sixteen_bytes_id";
        let same_name = "sixteen_bytes_id".parse().unwrap();
        let here = Destination::Mailbox(&mailbox);
        let sealed = seal(&server, here, &[1; 16], &public, &letter()).unwrap();
        assert_eq!(
            open(&server, here, &[1; 16], &private, &sealed),
            Some(letter())
        );

        let group = Destination::Group(&mailbox);
        assert!(open::<Letter>(&server, group, &[1; 16], &private, &sealed).is_none());
        let elsewhere = Destination::Requests(&same_name);
        assert!(open::<Letter>(&server, elsewhere, &[1; 16], &private, &sealed).is_none());
        assert!(open::<Letter>(&server, here, &[2; 16], &private, &sealed).is_none());
        assert!(open::<Letter>(&other_server, here, &[1; 16], &private, &sealed).is_none());
        assert!(open::<Letter>(&server, here, &[1; 16], &generate().0, &sealed).is_none());
        for position in [0, 40, sealed.len() - 1] {
            let mut altered = sealed.clone();
            altered[position] ^= 1;
            assert!(open::<Letter>(&server, here, &[1; 16], &private, &altered).is_none());
        }
    }

    #[test]
    fn sealing_twice_gives_unrelated_bytes() {
        let server = "chat.example.org".parse().unwrap();
        let (_, public) = generate();
        let place = Destination::Mailbox(&[1; 16]);
        let seal = || seal(&server, place, &[1; 16], &public, &letter()).unwrap();
        let (one, two) = (seal(), seal());
        assert!(one[..32] != two[..32] && one[32..64] != two[32..64]);
    }

    #[test]
    fn a_key_that_nobody_can_have_is_refused() {
        let server = "chat.example.org".parse().unwrap();
        let place = Destination::Mailbox(&[1; 16]);
        let result = seal(&server, place, &[1; 16], &[0; 32], &letter());
        assert!(matches!(result, Err(Error::InvalidKey)));
    }

    /// Otherwise the size would tell the first messages of a session from the rest.
    #[test]
    fn both_kinds_of_olm_messages_get_the_same_size() {
        let (ana, mut beto) = (Account::new(), Account::new());
        beto.generate_one_time_keys(1);
        let one_time = *beto.one_time_keys().values().next().unwrap();
        let mut session = ana
            .create_outbound_session(SessionConfig::version_1(), beto.curve25519_key(), one_time)
            .unwrap();
        let sizes = |session: &mut vodozemac::olm::Session, sender: Option<&str>| {
            PADDED_SIZES.map(|size| {
                let (olm_type, ciphertext) = session.encrypt(vec![0; size]).unwrap().to_parts();
                let letter = Letter {
                    sender: sender.map(|name| name.parse().unwrap()),
                    olm_type: olm_type.try_into().unwrap(),
                    ciphertext,
                };
                letter.encode().unwrap().len()
            })
        };
        let longest_name = "a".repeat(20);
        let first = sizes(&mut session, Some(&longest_name));
        assert_eq!(first, shsh_proto::mailbox::LETTER_SIZES);

        let OlmMessage::PreKey(message) = session.encrypt("hola").unwrap() else {
            panic!("the session was not answered yet");
        };
        let config = SessionConfig::version_1();
        let mut answer = beto
            .create_inbound_session(config, ana.curve25519_key(), &message)
            .unwrap()
            .session;
        session.decrypt(&answer.encrypt("hola").unwrap()).unwrap();
        // Long conversations make some of the numbers inside longer.
        for _ in 0..200 {
            session.encrypt("a").unwrap();
        }
        assert!(matches!(
            session.encrypt("a").unwrap(),
            OlmMessage::Normal(_)
        ));
        assert_eq!(sizes(&mut session, None), first);
    }

    /// Otherwise the size would tell keys and requests from what people write.
    #[test]
    fn everything_in_a_group_gets_the_same_size() {
        use shsh_proto::group_content::Encryption;
        use vodozemac::megolm::GroupSession;

        let mut group = GroupSession::new(vodozemac::megolm::SessionConfig::version_1());
        for _ in 0..99 {
            group.encrypt("a");
        }
        let sizes = PADDED_SIZES.map(|size| {
            let letter = GroupLetter {
                author: "a".repeat(20).parse().unwrap(),
                encryption: Encryption::Megolm,
                ciphertext: group.encrypt(vec![0; size]).to_bytes(),
            };
            letter.encode().unwrap().len()
        });
        assert_eq!(sizes, shsh_proto::mailbox::LETTER_SIZES);
    }
}
