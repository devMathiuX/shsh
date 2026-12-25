//! People for the targets that need somebody hostile with real keys.

use secrecy::SecretString;
use shsh_core::{
    contacts::Introduction,
    identity::{VerifiedIdentity, VerifiedKey},
    profile::{Incoming, Profile},
};
use shsh_proto::{
    IdentityKeys, KeyKind, Signature, SignedIdentity, SignedKey,
    content::{Body, Envelope},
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
}

impl Hostile {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.parse().unwrap(),
            account: Account::new(),
            session: None,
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
        Self {
            profile: Some(Profile::create(&path, &password, server(), name).unwrap()),
            rounds: 0,
            _folder: folder,
        }
    }

    /// Accepts somebody. Both can write to each other.
    pub fn accept(&mut self, name: &str) -> Hostile {
        let profile = self.profile.as_mut().unwrap();
        let mut other = Hostile::new(name);
        let key = other.one_time_key();
        profile
            .pin_contact(&other.verified(), Introduction::Accepted)
            .unwrap();
        profile
            .start_session(&other.name, &other.verified_key(&key))
            .unwrap();
        other.meet(profile);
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
