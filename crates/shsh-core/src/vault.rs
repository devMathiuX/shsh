//! Password handling and authenticated encryption of local records.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox, SecretString};
use shsh_proto::signing;
use zeroize::Zeroizing;

use crate::{Error, Result};

pub const MIN_PASSWORD_CHARS: usize = 10;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const SALT_LEN: usize = 16;
const MASTER_KEY: &str = "shsh/v1/local/master-key";

// The parameters are read before they can be authenticated, so a damaged file must
// not be able to request an absurd amount of memory or time.
const MAX_MEMORY_KIB: u32 = 1024 * 1024;
const MAX_ITERATIONS: u32 = 16;
const MAX_PARALLELISM: u32 = 16;

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Random)?;
    Ok(bytes)
}

/// A 256-bit key for XChaCha20-Poly1305.
pub struct SealKey(SecretBox<[u8; KEY_LEN]>);

impl SealKey {
    pub fn generate() -> Result<Self> {
        let mut key = SecretBox::new(Box::new([0; KEY_LEN]));
        getrandom::fill(key.expose_secret_mut()).map_err(|_| Error::Random)?;
        Ok(Self(key))
    }

    /// Encrypts with a random nonce and returns `nonce || ciphertext`.
    pub fn seal(&self, associated_data: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce = random::<NONCE_LEN>()?;
        let payload = Payload {
            msg: plaintext,
            aad: associated_data,
        };
        let ciphertext = self
            .cipher()
            .encrypt(&XNonce::from(nonce), payload)
            .map_err(|_| Error::Encryption)?;
        Ok([nonce.as_slice(), &ciphertext].concat())
    }

    pub fn open(&self, associated_data: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (nonce, ciphertext) = sealed
            .split_first_chunk::<NONCE_LEN>()
            .ok_or(Error::CorruptDatabase)?;
        let payload = Payload {
            msg: ciphertext,
            aad: associated_data,
        };
        self.cipher()
            .decrypt(&XNonce::from(*nonce), payload)
            .map(Zeroizing::new)
            .map_err(|_| Error::CorruptDatabase)
    }

    /// Encrypts another key with this one.
    pub fn wrap(&self, associated_data: &[u8], key: &Self) -> Result<Vec<u8>> {
        self.seal(associated_data, key.0.expose_secret())
    }

    pub fn unwrap_key(&self, associated_data: &[u8], wrapped: &[u8]) -> Result<Self> {
        let bytes = self.open(associated_data, wrapped)?;
        if bytes.len() != KEY_LEN {
            return Err(Error::CorruptDatabase);
        }
        let mut key = SecretBox::new(Box::new([0; KEY_LEN]));
        key.expose_secret_mut().copy_from_slice(&bytes);
        Ok(Self(key))
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(self.0.expose_secret().into())
    }
}

/// The master key encrypted with the password, and what is needed to derive it again.
pub struct WrappedMasterKey {
    pub salt: [u8; SALT_LEN],
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub wrapped: Vec<u8>,
}

impl WrappedMasterKey {
    /// Creates a new master key protected by `password`.
    pub fn create(password: &SecretString) -> Result<(Self, SealKey)> {
        if password.expose_secret().chars().count() < MIN_PASSWORD_CHARS {
            return Err(Error::PasswordTooShort);
        }

        let master = SealKey::generate()?;
        let mut this = Self {
            salt: random()?,
            memory_kib: 64 * 1024,
            iterations: 3,
            parallelism: 4,
            wrapped: Vec::new(),
        };
        this.wrapped = this
            .derive(password)?
            .wrap(&this.associated_data()?, &master)?;
        Ok((this, master))
    }

    pub fn unlock(&self, password: &SecretString) -> Result<SealKey> {
        if self.memory_kib > MAX_MEMORY_KIB
            || self.iterations > MAX_ITERATIONS
            || self.parallelism > MAX_PARALLELISM
        {
            return Err(Error::CorruptDatabase);
        }
        self.derive(password)?
            .unwrap_key(&self.associated_data()?, &self.wrapped)
            .map_err(|_| Error::WrongPassword)
    }

    fn derive(&self, password: &SecretString) -> Result<SealKey> {
        let params = Params::new(
            self.memory_kib,
            self.iterations,
            self.parallelism,
            Some(KEY_LEN),
        )
        .map_err(|_| Error::KeyDerivation)?;
        let mut key = SecretBox::new(Box::new([0; KEY_LEN]));
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(
                password.expose_secret().as_bytes(),
                &self.salt,
                key.expose_secret_mut(),
            )
            .map_err(|_| Error::KeyDerivation)?;
        Ok(SealKey(key))
    }

    fn associated_data(&self) -> Result<Vec<u8>> {
        Ok(signing::encode(
            MASTER_KEY,
            &[
                &self.salt,
                &self.memory_kib.to_be_bytes(),
                &self.iterations.to_be_bytes(),
                &self.parallelism.to_be_bytes(),
            ],
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_opens_only_with_its_key_and_context() {
        let key = SealKey::generate().unwrap();
        let sealed = key.seal(b"message 1", b"hola").unwrap();
        assert_eq!(key.open(b"message 1", &sealed).unwrap().as_slice(), b"hola");

        assert!(key.open(b"message 2", &sealed).is_err());
        assert!(
            SealKey::generate()
                .unwrap()
                .open(b"message 1", &sealed)
                .is_err()
        );
        assert!(key.open(b"message 1", &sealed[..10]).is_err());

        let mut altered = sealed;
        altered[NONCE_LEN] ^= 1;
        assert!(key.open(b"message 1", &altered).is_err());
    }

    #[test]
    fn nonces_do_not_repeat() {
        let key = SealKey::generate().unwrap();
        assert_ne!(key.seal(b"", b"a").unwrap(), key.seal(b"", b"a").unwrap());
    }

    #[test]
    fn the_password_length_counts_characters() {
        let nine = SecretString::from("ñ".repeat(9));
        assert!(matches!(
            WrappedMasterKey::create(&nine),
            Err(Error::PasswordTooShort)
        ));
        assert!(WrappedMasterKey::create(&SecretString::from("ñ".repeat(10))).is_ok());
    }

    #[test]
    fn altered_parameters_do_not_unlock() {
        let password = SecretString::from("0123456789");
        let (mut wrapped, _) = WrappedMasterKey::create(&password).unwrap();
        wrapped.iterations = 2;
        assert!(matches!(
            wrapped.unlock(&password),
            Err(Error::WrongPassword)
        ));
        wrapped.memory_kib = u32::MAX;
        assert!(matches!(
            wrapped.unlock(&password),
            Err(Error::CorruptDatabase)
        ));
    }
}
