//! The mailboxes of a conversation: one that this account reads and one that it writes to.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shsh_proto::{
    Signature,
    mailbox::{Letter, MailboxAddress, MailboxId, Secret},
    names::{ServerName, Username},
    signing,
    transport::ClientMessage,
};
use vodozemac::{Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature};

use crate::{
    Error, Result,
    profile::Profile,
    seal::{self, Destination},
    store::ContactRecord,
    vault::random,
};

/// What the owner of a mailbox proves by signing a challenge from the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailboxPurpose<'a> {
    Create { permit_hash: &'a [u8; 32] },
    Open,
    Delete,
}

/// How far the server went with a mailbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MailboxState {
    /// The server did not confirm that it exists.
    New,
    Open,
    /// It is no longer needed, and the server did not confirm that it is gone.
    Closing,
}

/// A mailbox that only this account can read. Nothing in it is related to the account.
#[derive(Clone, Serialize, Deserialize)]
pub struct OwnMailbox {
    pub(crate) id: MailboxId,
    pub(crate) state: MailboxState,
    read_key: Secret,
    permit: Secret,
    sealing_key: Secret,
}

impl OwnMailbox {
    pub(crate) fn generate() -> Result<Self> {
        Ok(Self {
            id: random()?,
            state: MailboxState::New,
            read_key: Secret(random()?),
            permit: Secret(random()?),
            sealing_key: seal::generate().0,
        })
    }

    /// What the contact needs to write to it.
    pub(crate) fn address(&self) -> Result<MailboxAddress> {
        Ok(MailboxAddress {
            id: self.id,
            permit: self.permit.clone(),
            sealing_key: seal::public_key(&self.sealing_key)?,
        })
    }

    /// What to answer to the greeting of the server, for the state it is in.
    pub(crate) fn access(
        &self,
        server: &ServerName,
        challenge: &[u8; 32],
    ) -> Result<ClientMessage> {
        let key = Ed25519SecretKey::from_slice(&self.read_key.0);
        let read_key = *key.public_key().as_bytes();
        let sign = |purpose| -> Result<Signature> {
            let bytes = challenge_bytes(server, &self.id, &read_key, purpose, challenge)?;
            Ok(Signature(key.sign(&bytes).to_bytes()))
        };
        let mailbox = self.id;
        Ok(match self.state {
            MailboxState::New => {
                let permit_hash = hash_permit(&self.permit);
                ClientMessage::CreateMailbox {
                    mailbox,
                    read_key,
                    permit_hash,
                    challenge_signature: sign(MailboxPurpose::Create {
                        permit_hash: &permit_hash,
                    })?,
                }
            }
            MailboxState::Open => ClientMessage::OpenMailbox {
                mailbox,
                challenge_signature: sign(MailboxPurpose::Open)?,
            },
            MailboxState::Closing => ClientMessage::DeleteMailbox {
                mailbox,
                challenge_signature: sign(MailboxPurpose::Delete)?,
            },
        })
    }

    /// Returns `None` if whoever wrote it did not follow the protocol.
    pub(crate) fn open_letter(
        &self,
        server: &ServerName,
        delivery_id: &[u8; 16],
        sealed: &[u8],
    ) -> Option<Letter> {
        let here = Destination::Mailbox(&self.id);
        seal::open(server, here, delivery_id, &self.sealing_key, sealed)
    }
}

/// The server stores this instead of the permit.
pub fn hash_permit(permit: &Secret) -> [u8; 32] {
    Sha256::digest(permit.0).into()
}

/// Checks that whoever holds the private key of a mailbox signed this challenge.
pub fn check_mailbox_challenge(
    server: &ServerName,
    mailbox: &MailboxId,
    read_key: &[u8; 32],
    purpose: MailboxPurpose<'_>,
    challenge: &[u8; 32],
    signature: &Signature,
) -> Result<()> {
    let bytes = challenge_bytes(server, mailbox, read_key, purpose, challenge)?;
    let key = Ed25519PublicKey::from_slice(read_key).map_err(|_| Error::InvalidKey)?;
    let signature = Ed25519Signature::from_slice(&signature.0).map_err(|_| Error::InvalidKey)?;
    key.verify(&bytes, &signature)
        .map_err(|_| Error::InvalidKey)
}

fn challenge_bytes(
    server: &ServerName,
    mailbox: &MailboxId,
    read_key: &[u8; 32],
    purpose: MailboxPurpose<'_>,
    challenge: &[u8; 32],
) -> Result<Vec<u8>> {
    let server = server.as_str().as_bytes();
    let bytes = match purpose {
        MailboxPurpose::Create { permit_hash } => signing::encode(
            signing::CREATE_MAILBOX,
            &[server, mailbox, challenge, read_key, permit_hash],
        ),
        MailboxPurpose::Open => {
            signing::encode(signing::OPEN_MAILBOX, &[server, mailbox, challenge])
        }
        MailboxPurpose::Delete => {
            signing::encode(signing::DELETE_MAILBOX, &[server, mailbox, challenge])
        }
    };
    Ok(bytes?)
}

/// How to reach a contact.
#[derive(Clone, Debug)]
pub struct Route {
    /// Their mailbox, once they said which one it is.
    pub address: Option<MailboxAddress>,
    /// Whether they can answer. Until then nothing should be sent to them.
    pub ready: bool,
}

impl ContactRecord {
    /// The mailbox where this contact writes, which is created if there is none.
    pub(crate) fn own_mailbox(&mut self) -> Result<MailboxAddress> {
        let current = |mailbox: &&OwnMailbox| mailbox.state != MailboxState::Closing;
        if let Some(mailbox) = self.mailboxes.iter().find(current) {
            return mailbox.address();
        }
        let mailbox = OwnMailbox::generate()?;
        let address = mailbox.address();
        self.mailboxes.push(mailbox);
        address
    }

    /// Nothing else will be read from the mailboxes of this contact.
    pub(crate) fn close_mailboxes(&mut self) {
        // The server may have one that it never confirmed.
        for mailbox in &mut self.mailboxes {
            mailbox.state = MailboxState::Closing;
        }
    }
}

impl Profile {
    /// Every mailbox of this account, with the contact who writes to it.
    pub fn mailboxes(&mut self) -> Result<Vec<(Username, OwnMailbox)>> {
        let contacts = self.store.transaction(|records| records.contacts())?;
        Ok(contacts
            .into_iter()
            .flat_map(|(_, contact)| {
                let name = contact.username;
                contact
                    .mailboxes
                    .into_iter()
                    .map(move |mailbox| (name.clone(), mailbox))
            })
            .collect())
    }

    /// Notes what the server says about a mailbox. The ones that are closing stay so.
    pub fn mark_mailbox(&mut self, id: &MailboxId, state: MailboxState) -> Result<()> {
        self.change_mailboxes(|contact| {
            for mailbox in &mut contact.mailboxes {
                if mailbox.id == *id && mailbox.state != MailboxState::Closing {
                    mailbox.state = state;
                }
            }
        })
    }

    /// Call it when the server confirms that it no longer has a mailbox.
    pub fn forget_mailbox(&mut self, id: &MailboxId) -> Result<()> {
        self.change_mailboxes(|contact| contact.mailboxes.retain(|mailbox| mailbox.id != *id))
    }

    pub fn close_every_mailbox(&mut self) -> Result<()> {
        self.change_mailboxes(ContactRecord::close_mailboxes)
    }

    fn change_mailboxes(&mut self, mut change: impl FnMut(&mut ContactRecord)) -> Result<()> {
        self.store.transaction(|records| {
            for (id, mut contact) in records.contacts()? {
                if !contact.mailboxes.is_empty() {
                    change(&mut contact);
                    records.save_contact(id, &contact)?;
                }
            }
            Ok(())
        })
    }

    pub fn route(&mut self, contact: &Username) -> Result<Route> {
        let (_, contact) = self.store.transaction(|records| records.contact(contact))?;
        let is_new = |mailbox: &OwnMailbox| mailbox.state == MailboxState::New;
        Ok(Route {
            ready: !contact.mailboxes.iter().any(is_new),
            address: contact.address,
        })
    }

    /// Opens a contact request, if it was sealed for this account.
    pub fn open_request(
        &mut self,
        delivery_id: &[u8; 16],
        sealed: &[u8],
    ) -> Result<Option<Letter>> {
        let account = self.store.transaction(|records| records.account())?;
        let here = Destination::Requests(&account.username);
        let open = |key| seal::open(&account.server, here, delivery_id, key, sealed);
        Ok(account.sealing_keys.iter().find_map(open))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> ServerName {
        "chat.example.org".parse().unwrap()
    }

    /// Checks an access as the server does.
    fn check(message: &ClientMessage, server: &ServerName, challenge: &[u8; 32]) -> bool {
        match message {
            ClientMessage::CreateMailbox {
                mailbox,
                read_key,
                permit_hash,
                challenge_signature,
            } => {
                let purpose = MailboxPurpose::Create { permit_hash };
                let result = check_mailbox_challenge(
                    server,
                    mailbox,
                    read_key,
                    purpose,
                    challenge,
                    challenge_signature,
                );
                result.is_ok()
            }
            other => panic!("not a creation: {other:?}"),
        }
    }

    #[test]
    fn creating_a_mailbox_proves_every_part_of_it() {
        let mailbox = OwnMailbox::generate().unwrap();
        let create = mailbox.access(&server(), &[5; 32]).unwrap();
        assert!(check(&create, &server(), &[5; 32]));
        assert!(!check(&create, &server(), &[6; 32]));
        let other_server = "evil.example.org".parse().unwrap();
        assert!(!check(&create, &other_server, &[5; 32]));

        for part in 0..3 {
            let mut altered = create.clone();
            if let ClientMessage::CreateMailbox {
                mailbox,
                read_key,
                permit_hash,
                ..
            } = &mut altered
            {
                match part {
                    0 => mailbox[0] ^= 1,
                    1 => *read_key = *Ed25519SecretKey::new().public_key().as_bytes(),
                    _ => permit_hash[0] ^= 1,
                }
            }
            assert!(!check(&altered, &server(), &[5; 32]), "{part}");
        }
    }

    #[test]
    fn opening_and_deleting_need_different_signatures() {
        let mut mailbox = OwnMailbox::generate().unwrap();
        let read_key = *Ed25519SecretKey::from_slice(&mailbox.read_key.0)
            .public_key()
            .as_bytes();
        for state in [MailboxState::Open, MailboxState::Closing] {
            mailbox.state = state;
            let (ClientMessage::OpenMailbox {
                challenge_signature,
                ..
            }
            | ClientMessage::DeleteMailbox {
                challenge_signature,
                ..
            }) = mailbox.access(&server(), &[5; 32]).unwrap()
            else {
                panic!("not an access");
            };
            for purpose in [MailboxPurpose::Open, MailboxPurpose::Delete] {
                let result = check_mailbox_challenge(
                    &server(),
                    &mailbox.id,
                    &read_key,
                    purpose,
                    &[5; 32],
                    &challenge_signature,
                );
                let expected = match state {
                    MailboxState::Open => MailboxPurpose::Open,
                    _ => MailboxPurpose::Delete,
                };
                assert_eq!(result.is_ok(), purpose == expected);
            }
        }
    }
}
