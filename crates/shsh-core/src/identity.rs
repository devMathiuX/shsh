//! Signed public keys.
//!
//! A session can only be created from the `Verified*` types, and the only way to get
//! one is to check its signature. The compiler enforces that no check is skipped.

use shsh_proto::{
    IdentityKeys,
    names::{ServerName, Username},
    signing,
};
use vodozemac::{Curve25519PublicKey, Ed25519PublicKey, Ed25519Signature, olm::Account};

use crate::{Error, Result};

/// An account's public identity as published on a server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedIdentity {
    pub username: Username,
    pub keys: IdentityKeys,
    pub signature: [u8; 64],
}

/// A one-time or fallback key as published on a server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedKey {
    pub kind: KeyKind,
    pub key: [u8; 32],
    pub signature: [u8; 64],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    OneTime,
    Fallback,
}

impl KeyKind {
    fn domain(self) -> &'static str {
        match self {
            Self::OneTime => signing::ONE_TIME_KEY,
            Self::Fallback => signing::FALLBACK_KEY,
        }
    }
}

/// An identity whose own signature is valid. It still has to be pinned or compared.
#[derive(Clone, Debug)]
pub struct VerifiedIdentity {
    server: ServerName,
    username: Username,
    keys: IdentityKeys,
}

/// A key signed by a [`VerifiedIdentity`].
#[derive(Clone, Debug)]
pub struct VerifiedKey {
    pub(crate) owner: IdentityKeys,
    pub(crate) key: Curve25519PublicKey,
}

impl SignedIdentity {
    pub(crate) fn sign(
        account: &Account,
        server: &ServerName,
        username: &Username,
    ) -> Result<Self> {
        let keys = identity_keys(account);
        let signature = account.sign(identity_bytes(server, username, &keys)?);
        Ok(Self {
            username: username.clone(),
            keys,
            signature: signature.to_bytes(),
        })
    }

    pub fn verify(&self, server: &ServerName) -> Result<VerifiedIdentity> {
        verify(
            &self.keys,
            &identity_bytes(server, &self.username, &self.keys)?,
            &self.signature,
        )?;
        Ok(VerifiedIdentity {
            server: server.clone(),
            username: self.username.clone(),
            keys: self.keys,
        })
    }
}

impl SignedKey {
    pub(crate) fn sign(
        account: &Account,
        server: &ServerName,
        username: &Username,
        kind: KeyKind,
        key: Curve25519PublicKey,
    ) -> Result<Self> {
        let key = key.to_bytes();
        let signature = account.sign(key_bytes(server, username, kind, &key)?);
        Ok(Self {
            kind,
            key,
            signature: signature.to_bytes(),
        })
    }
}

impl VerifiedIdentity {
    pub fn username(&self) -> &Username {
        &self.username
    }

    pub fn keys(&self) -> &IdentityKeys {
        &self.keys
    }

    pub fn verify_key(&self, signed: &SignedKey) -> Result<VerifiedKey> {
        let message = key_bytes(&self.server, &self.username, signed.kind, &signed.key)?;
        verify(&self.keys, &message, &signed.signature)?;
        Ok(VerifiedKey {
            owner: self.keys,
            key: Curve25519PublicKey::from_bytes(signed.key),
        })
    }
}

pub(crate) fn identity_keys(account: &Account) -> IdentityKeys {
    IdentityKeys {
        ed25519: *account.ed25519_key().as_bytes(),
        curve25519: account.curve25519_key().to_bytes(),
    }
}

fn identity_bytes(
    server: &ServerName,
    username: &Username,
    keys: &IdentityKeys,
) -> Result<Vec<u8>> {
    Ok(signing::encode(
        signing::IDENTITY,
        &[
            server.as_str().as_bytes(),
            username.as_str().as_bytes(),
            &keys.ed25519,
            &keys.curve25519,
        ],
    )?)
}

fn key_bytes(
    server: &ServerName,
    username: &Username,
    kind: KeyKind,
    key: &[u8; 32],
) -> Result<Vec<u8>> {
    Ok(signing::encode(
        kind.domain(),
        &[
            server.as_str().as_bytes(),
            username.as_str().as_bytes(),
            key,
        ],
    )?)
}

fn verify(signer: &IdentityKeys, message: &[u8], signature: &[u8; 64]) -> Result<()> {
    let key = Ed25519PublicKey::from_slice(&signer.ed25519).map_err(|_| Error::InvalidKey)?;
    let signature = Ed25519Signature::from_slice(signature).map_err(|_| Error::InvalidKey)?;
    key.verify(message, &signature)
        .map_err(|_| Error::InvalidKey)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> ServerName {
        "chat.example.org".parse().unwrap()
    }

    fn ana() -> (Account, SignedIdentity) {
        let account = Account::new();
        let identity = SignedIdentity::sign(&account, &server(), &"ana".parse().unwrap()).unwrap();
        (account, identity)
    }

    #[test]
    fn an_identity_is_valid_only_as_it_was_signed() {
        let (_, identity) = ana();
        assert!(identity.verify(&server()).is_ok());
        assert!(
            identity
                .verify(&"evil.example.org".parse().unwrap())
                .is_err()
        );

        let mut other_name = identity.clone();
        other_name.username = "eva".parse().unwrap();
        assert!(other_name.verify(&server()).is_err());

        let mut other_curve_key = identity.clone();
        other_curve_key.keys.curve25519 = [7; 32];
        assert!(other_curve_key.verify(&server()).is_err());

        let mut other_signer = identity;
        other_signer.keys.ed25519 = ana().1.keys.ed25519;
        assert!(other_signer.verify(&server()).is_err());
    }

    #[test]
    fn a_key_needs_the_signature_of_its_owner_and_kind() {
        let (account, identity) = ana();
        let owner = identity.verify(&server()).unwrap();
        let key = Curve25519PublicKey::from_bytes([9; 32]);
        let signed =
            SignedKey::sign(&account, &server(), owner.username(), KeyKind::OneTime, key).unwrap();
        assert!(owner.verify_key(&signed).is_ok());

        let mut other_kind = signed.clone();
        other_kind.kind = KeyKind::Fallback;
        assert!(owner.verify_key(&other_kind).is_err());

        let mut other_key = signed.clone();
        other_key.key = [8; 32];
        assert!(owner.verify_key(&other_key).is_err());

        let stranger = ana().1.verify(&server()).unwrap();
        assert!(stranger.verify_key(&signed).is_err());
    }
}
