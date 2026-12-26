//! What the server checks about the mailbox that the members of a group share.

use shsh_proto::{Signature, mailbox::MailboxId, names::ServerName, signing};
use vodozemac::{Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature};

use crate::{Error, Result};

/// What someone proves by signing a challenge from the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupPurpose<'a> {
    // With the manage key.
    Create {
        reader: &'a [u8; 32],
        permit_hash: &'a [u8; 32],
    },
    Update {
        readers: &'a [[u8; 32]],
        permit_hash: &'a [u8; 32],
        manage_key: &'a [u8; 32],
    },
    Delete,
    // With the key of a reader.
    Open,
    Leave,
}

pub fn sign_group_challenge(
    server: &ServerName,
    group: &MailboxId,
    key: &Ed25519SecretKey,
    purpose: GroupPurpose<'_>,
    challenge: &[u8; 32],
) -> Result<Signature> {
    let public = key.public_key();
    let bytes = challenge_bytes(server, group, public.as_bytes(), purpose, challenge)?;
    Ok(Signature(key.sign(&bytes).to_bytes()))
}

/// Checks that whoever holds the private part of `key` signed this challenge.
pub fn check_group_challenge(
    server: &ServerName,
    group: &MailboxId,
    key: &[u8; 32],
    purpose: GroupPurpose<'_>,
    challenge: &[u8; 32],
    signature: &Signature,
) -> Result<()> {
    let bytes = challenge_bytes(server, group, key, purpose, challenge)?;
    let key = Ed25519PublicKey::from_slice(key).map_err(|_| Error::InvalidKey)?;
    let signature = Ed25519Signature::from_slice(&signature.0).map_err(|_| Error::InvalidKey)?;
    key.verify(&bytes, &signature)
        .map_err(|_| Error::InvalidKey)
}

fn challenge_bytes(
    server: &ServerName,
    group: &MailboxId,
    key: &[u8; 32],
    purpose: GroupPurpose<'_>,
    challenge: &[u8; 32],
) -> Result<Vec<u8>> {
    let mut fields: Vec<&[u8]> = vec![server.as_str().as_bytes(), group, challenge, key];
    let domain = match purpose {
        GroupPurpose::Create {
            reader,
            permit_hash,
        } => {
            fields.extend([reader.as_slice(), permit_hash]);
            signing::CREATE_GROUP
        }
        GroupPurpose::Update {
            readers,
            permit_hash,
            manage_key,
        } => {
            fields.extend([readers.as_flattened(), permit_hash, manage_key]);
            signing::UPDATE_GROUP
        }
        GroupPurpose::Delete => signing::DELETE_GROUP,
        GroupPurpose::Open => signing::OPEN_GROUP,
        GroupPurpose::Leave => signing::LEAVE_GROUP,
    };
    Ok(signing::encode(domain, &fields)?)
}
