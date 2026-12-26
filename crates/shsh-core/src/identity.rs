//! Signed public keys.
//!
//! A session can only be created from the `Verified*` types, and the only way to get
//! one is to check its signature. The compiler enforces that no check is skipped.

use shsh_proto::{
    IdentityKeys, KeyKind, Signature, SignedIdentity, SignedKey, SignedSealingKey,
    names::{ServerName, Username},
    signing,
};
use vodozemac::{Curve25519PublicKey, Ed25519PublicKey, Ed25519Signature, olm::Account};

use crate::{Error, Result};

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

/// What an account proves by signing a challenge from the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Register,
    Login,
    DeleteAccount,
}

pub(crate) fn sign_identity(
    account: &Account,
    server: &ServerName,
    username: &Username,
) -> Result<SignedIdentity> {
    let keys = identity_keys(account);
    let signature = account.sign(identity_bytes(server, username, &keys)?);
    Ok(SignedIdentity {
        username: username.clone(),
        keys,
        signature: Signature(signature.to_bytes()),
    })
}

pub(crate) fn sign_key(
    account: &Account,
    server: &ServerName,
    username: &Username,
    kind: KeyKind,
    key: Curve25519PublicKey,
) -> Result<SignedKey> {
    let key = key.to_bytes();
    let signature = account.sign(key_bytes(server, username, kind, &key)?);
    Ok(SignedKey {
        kind,
        key,
        signature: Signature(signature.to_bytes()),
    })
}

pub(crate) fn sign_sealing_key(
    account: &Account,
    server: &ServerName,
    username: &Username,
    key: [u8; 32],
) -> Result<SignedSealingKey> {
    let signature = account.sign(sealing_key_bytes(server, username, &key)?);
    Ok(SignedSealingKey {
        key,
        signature: Signature(signature.to_bytes()),
    })
}

pub(crate) fn sign_challenge(
    account: &Account,
    server: &ServerName,
    username: &Username,
    purpose: Purpose,
    challenge: &[u8; 32],
) -> Result<Signature> {
    let keys = identity_keys(account);
    let bytes = challenge_bytes(server, username, &keys, purpose, challenge)?;
    Ok(Signature(account.sign(bytes).to_bytes()))
}

impl VerifiedIdentity {
    pub fn check(signed: &SignedIdentity, server: &ServerName) -> Result<Self> {
        verify(
            &signed.keys,
            &identity_bytes(server, &signed.username, &signed.keys)?,
            &signed.signature,
        )?;
        Ok(Self {
            server: server.clone(),
            username: signed.username.clone(),
            keys: signed.keys,
        })
    }

    /// The identity of a member of a group, as the one who added them signed it.
    pub(crate) fn of_member(server: &ServerName, username: &Username, keys: &IdentityKeys) -> Self {
        Self {
            server: server.clone(),
            username: username.clone(),
            keys: *keys,
        }
    }

    /// Checks that whoever holds the private key signed this challenge for this purpose.
    pub fn check_challenge(
        &self,
        purpose: Purpose,
        challenge: &[u8; 32],
        signature: &Signature,
    ) -> Result<()> {
        let bytes = challenge_bytes(&self.server, &self.username, &self.keys, purpose, challenge)?;
        verify(&self.keys, &bytes, signature)
    }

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

    /// Returns the key that requests for this account are sealed with.
    pub fn verify_sealing_key(&self, signed: &SignedSealingKey) -> Result<[u8; 32]> {
        let message = sealing_key_bytes(&self.server, &self.username, &signed.key)?;
        verify(&self.keys, &message, &signed.signature)?;
        Ok(signed.key)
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

fn challenge_bytes(
    server: &ServerName,
    username: &Username,
    keys: &IdentityKeys,
    purpose: Purpose,
    challenge: &[u8; 32],
) -> Result<Vec<u8>> {
    let (server, username) = (server.as_str().as_bytes(), username.as_str().as_bytes());
    let bytes = match purpose {
        Purpose::Register => signing::encode(
            signing::REGISTER,
            &[server, username, challenge, &keys.ed25519, &keys.curve25519],
        ),
        Purpose::Login => signing::encode(signing::LOGIN, &[server, username, challenge]),
        Purpose::DeleteAccount => {
            signing::encode(signing::DELETE_ACCOUNT, &[server, username, challenge])
        }
    };
    Ok(bytes?)
}

fn key_bytes(
    server: &ServerName,
    username: &Username,
    kind: KeyKind,
    key: &[u8; 32],
) -> Result<Vec<u8>> {
    let domain = match kind {
        KeyKind::OneTime => signing::ONE_TIME_KEY,
        KeyKind::Fallback => signing::FALLBACK_KEY,
    };
    Ok(signing::encode(
        domain,
        &[
            server.as_str().as_bytes(),
            username.as_str().as_bytes(),
            key,
        ],
    )?)
}

fn sealing_key_bytes(server: &ServerName, username: &Username, key: &[u8; 32]) -> Result<Vec<u8>> {
    let (server, username) = (server.as_str().as_bytes(), username.as_str().as_bytes());
    Ok(signing::encode(
        signing::SEALING_KEY,
        &[server, username, key],
    )?)
}

fn verify(signer: &IdentityKeys, message: &[u8], signature: &Signature) -> Result<()> {
    let key = Ed25519PublicKey::from_slice(&signer.ed25519).map_err(|_| Error::InvalidKey)?;
    let signature = Ed25519Signature::from_slice(&signature.0).map_err(|_| Error::InvalidKey)?;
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
        let identity = sign_identity(&account, &server(), &"ana".parse().unwrap()).unwrap();
        (account, identity)
    }

    #[test]
    fn an_identity_is_valid_only_as_it_was_signed() {
        let (_, identity) = ana();
        assert!(VerifiedIdentity::check(&identity, &server()).is_ok());
        assert!(VerifiedIdentity::check(&identity, &"evil.example.org".parse().unwrap()).is_err());

        let mut other_name = identity.clone();
        other_name.username = "eva".parse().unwrap();
        assert!(VerifiedIdentity::check(&other_name, &server()).is_err());

        let mut other_curve_key = identity.clone();
        other_curve_key.keys.curve25519 = [7; 32];
        assert!(VerifiedIdentity::check(&other_curve_key, &server()).is_err());

        let mut other_signer = identity;
        other_signer.keys.ed25519 = ana().1.keys.ed25519;
        assert!(VerifiedIdentity::check(&other_signer, &server()).is_err());
    }

    #[test]
    fn a_challenge_is_valid_for_one_purpose_only() {
        let (account, identity) = ana();
        let owner = VerifiedIdentity::check(&identity, &server()).unwrap();
        for purpose in [Purpose::Register, Purpose::Login, Purpose::DeleteAccount] {
            let signature =
                sign_challenge(&account, &server(), owner.username(), purpose, &[5; 32]).unwrap();
            for other in [Purpose::Register, Purpose::Login, Purpose::DeleteAccount] {
                let result = owner.check_challenge(other, &[5; 32], &signature);
                assert_eq!(result.is_ok(), other == purpose);
            }
            assert!(
                owner
                    .check_challenge(purpose, &[6; 32], &signature)
                    .is_err()
            );
        }
    }

    #[test]
    fn a_key_needs_the_signature_of_its_owner_and_kind() {
        let (account, identity) = ana();
        let owner = VerifiedIdentity::check(&identity, &server()).unwrap();
        let key = Curve25519PublicKey::from_bytes([9; 32]);
        let signed =
            sign_key(&account, &server(), owner.username(), KeyKind::OneTime, key).unwrap();
        assert!(owner.verify_key(&signed).is_ok());

        let mut other_kind = signed.clone();
        other_kind.kind = KeyKind::Fallback;
        assert!(owner.verify_key(&other_kind).is_err());

        let mut other_key = signed.clone();
        other_key.key = [8; 32];
        assert!(owner.verify_key(&other_key).is_err());

        let stranger = VerifiedIdentity::check(&ana().1, &server()).unwrap();
        assert!(stranger.verify_key(&signed).is_err());
    }

    #[test]
    fn a_sealing_key_needs_the_signature_of_its_owner() {
        let (account, identity) = ana();
        let owner = VerifiedIdentity::check(&identity, &server()).unwrap();
        let signed = sign_sealing_key(&account, &server(), owner.username(), [9; 32]).unwrap();
        assert_eq!(owner.verify_sealing_key(&signed).unwrap(), [9; 32]);

        let mut other_key = signed.clone();
        other_key.key = [8; 32];
        assert!(owner.verify_sealing_key(&other_key).is_err());
        let stranger = VerifiedIdentity::check(&ana().1, &server()).unwrap();
        assert!(stranger.verify_sealing_key(&signed).is_err());
        // It is not valid as a key for a session either.
        let as_session_key = SignedKey {
            kind: KeyKind::Fallback,
            key: signed.key,
            signature: signed.signature,
        };
        assert!(owner.verify_key(&as_session_key).is_err());
    }
}
