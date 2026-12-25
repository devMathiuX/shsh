//! People for the targets that need somebody hostile with real keys.

use secrecy::SecretString;
use shsh_core::{
    identity::{VerifiedIdentity, VerifiedKey},
    profile::{Incoming, Outgoing, Profile},
    seal::{Destination, seal},
};
use shsh_proto::{
    IdentityKeys, KeyKind, Signature, SignedIdentity, SignedKey, SignedSealingKey,
    content::{Body, Envelope},
    mailbox::{Letter, MailboxAddress, Secret},
    names::{ServerName, Username},
    signing,
};
use tempfile::TempDir;
use vodozemac::{
    Curve25519PublicKey,
    olm::{Account, OlmMessage, Session, SessionConfig},
};

pub const NOW: u64 = 1_700_000_000_000;

fn server() -> ServerName {
    "chat.example.org".parse().unwrap()
}

/// Somebody who does not use this program, so they can sign and encrypt anything.
pub struct Hostile {
    pub name: Username,
    pub account: Account,
    pub session: Option<Session>,
    /// The mailbox of the victim where this person writes.
    pub address: Option<MailboxAddress>,
}

impl Hostile {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.parse().unwrap(),
            account: Account::new(),
            session: None,
            address: None,
        }
    }

    pub fn keys(&self) -> IdentityKeys {
        IdentityKeys {
            ed25519: *self.account.ed25519_key().as_bytes(),
            curve25519: self.account.curve25519_key().to_bytes(),
        }
    }

    pub fn identity(&self) -> SignedIdentity {
        let (server, keys) = (server(), self.keys());
        let fields: [&[u8]; 4] = [
            server.as_str().as_bytes(),
            self.name.as_str().as_bytes(),
            &keys.ed25519,
            &keys.curve25519,
        ];
        SignedIdentity {
            username: self.name.clone(),
            keys,
            signature: self.sign(signing::IDENTITY, &fields),
        }
    }

    /// Signs any bytes as if they were a key.
    pub fn signed_key(&self, key: [u8; 32]) -> SignedKey {
        let server = server();
        let fields: [&[u8]; 3] = [
            server.as_str().as_bytes(),
            self.name.as_str().as_bytes(),
            &key,
        ];
        SignedKey {
            kind: KeyKind::OneTime,
            key,
            signature: self.sign(signing::ONE_TIME_KEY, &fields),
        }
    }

    /// Signs any bytes as if they were a key to seal letters with.
    pub fn sealing_key(&self, key: [u8; 32]) -> SignedSealingKey {
        let server = server();
        let fields: [&[u8]; 3] = [
            server.as_str().as_bytes(),
            self.name.as_str().as_bytes(),
            &key,
        ];
        SignedSealingKey {
            key,
            signature: self.sign(signing::SEALING_KEY, &fields),
        }
    }

    pub fn one_time_key(&mut self) -> SignedKey {
        let keys = self.account.generate_one_time_keys(1);
        self.signed_key(keys.created[0].to_bytes())
    }

    fn sign(&self, domain: &str, fields: &[&[u8]]) -> Signature {
        let bytes = signing::encode(domain, fields).unwrap();
        Signature(self.account.sign(bytes).to_bytes())
    }

    pub fn verified(&self) -> VerifiedIdentity {
        VerifiedIdentity::check(&self.identity(), &server()).unwrap()
    }

    pub fn verified_key(&self, key: &SignedKey) -> VerifiedKey {
        self.verified().verify_key(key).unwrap()
    }

    /// Starts a session to write to `victim`.
    pub fn meet(&mut self, victim: &mut Profile) {
        let key = victim.generate_one_time_keys(1).unwrap()[0].key;
        let identity = victim.signed_identity().unwrap().keys.curve25519;
        let session = self.account.create_outbound_session(
            SessionConfig::version_1(),
            Curve25519PublicKey::from_bytes(identity),
            Curve25519PublicKey::from_bytes(key),
        );
        self.session = Some(session.unwrap());
    }

    /// Reads the first message of `victim`, which says where to write to them.
    fn read_request(&mut self, victim: &mut Profile, request: &Outgoing) {
        let sender = victim.signed_identity().unwrap().keys.curve25519;
        let message = OlmMessage::from_parts(request.olm_type.into(), &request.ciphertext);
        let OlmMessage::PreKey(message) = message.unwrap() else {
            panic!("the first message has to start a session");
        };
        let created = self
            .account
            .create_inbound_session(
                SessionConfig::version_1(),
                Curve25519PublicKey::from_bytes(sender),
                &message,
            )
            .unwrap();
        match Envelope::decode(&created.plaintext).unwrap().body {
            Body::ContactRequest { mailbox } => self.address = Some(mailbox),
            body => panic!("not a request: {body:?}"),
        }
        self.session = Some(created.session);
    }

    pub fn encrypt(&mut self, plaintext: &[u8], delivery_id: [u8; 16]) -> Incoming {
        let message: OlmMessage = self.session.as_mut().unwrap().encrypt(plaintext).unwrap();
        let (olm_type, ciphertext) = message.to_parts();
        Incoming {
            delivery_id,
            sender: self.name.clone(),
            olm_type: u8::try_from(olm_type).unwrap(),
            ciphertext,
        }
    }
}

/// A mailbox that belongs to nobody. Its key is any point that works.
pub fn mailbox(id: u8) -> MailboxAddress {
    MailboxAddress {
        id: [id; 16],
        permit: Secret([id; 32]),
        sealing_key: Account::new().curve25519_key().to_bytes(),
    }
}

/// Seals what a person encrypted, for the mailbox of the victim or for their requests.
pub fn seal_for(
    victim: &mut Profile,
    place: Option<&MailboxAddress>,
    message: &Incoming,
) -> Vec<u8> {
    let letter = Letter {
        sender: place.is_none().then(|| message.sender.clone()),
        olm_type: message.olm_type,
        ciphertext: message.ciphertext.clone(),
    };
    let requests = victim.sealing_key().unwrap().key;
    let name = victim.username().clone();
    let (place, key) = match place {
        Some(address) => (Destination::Mailbox(&address.id), address.sealing_key),
        None => (Destination::Requests(&name), requests),
    };
    // What is too long is not sealed, and the server can give any bytes in its place.
    seal(&server(), place, &message.delivery_id, &key, &letter).unwrap_or_default()
}

/// The person whose program is under attack.
pub struct Victim {
    pub profile: Option<Profile>,
    pub rounds: u32,
    _folder: TempDir,
}

impl Victim {
    pub fn new() -> Self {
        let folder = tempfile::tempdir().unwrap();
        let password = SecretString::from("una clave de prueba");
        let path = folder.path().join("profile.db");
        let name = "ana".parse().unwrap();
        let mut profile = Profile::create(&path, &password, server(), name).unwrap();
        // It also creates the key that others use to seal their requests.
        profile.rotate_fallback_key().unwrap();
        Self {
            profile: Some(profile),
            rounds: 0,
            _folder: folder,
        }
    }

    /// Accepts somebody. Both can write to each other.
    pub fn accept(&mut self, name: &str) -> Hostile {
        let profile = self.profile.as_mut().unwrap();
        let mut other = Hostile::new(name);
        let key = other.one_time_key();
        let request = profile
            .request_contact(&other.verified(), &other.verified_key(&key), NOW)
            .unwrap();
        other.read_request(profile, &request);
        let body = Body::ContactAccept {
            mailbox: mailbox(1),
        };
        let mut accept = envelope(&other, profile, body);
        // Each target uses its own, and the first ones are for them.
        accept.message_id = [0xFF; 16];
        let accept = accept.encode().unwrap();
        let delivery_id = other.account.ed25519_key().as_bytes()[..16].try_into();
        let accept = other.encrypt(&accept, delivery_id.unwrap());
        profile.receive(&accept, NOW).unwrap();
        profile.mark_accepted(&request.delivery_id, NOW).unwrap();
        other
    }
}

impl Default for Victim {
    fn default() -> Self {
        Self::new()
    }
}

/// An envelope from `sender` to the victim, whose own fields are honest.
pub fn envelope(sender: &Hostile, victim: &mut Profile, body: Body) -> Envelope {
    Envelope {
        sender: sender.name.clone(),
        recipient: victim.username().clone(),
        sender_ed25519: sender.keys().ed25519,
        recipient_ed25519: victim.signed_identity().unwrap().keys.ed25519,
        message_id: [0; 16],
        seq: 1,
        sent_at_ms: NOW,
        body,
    }
}
