//! What a contact encrypts, once decrypted. Its padding and its content.
#![no_main]

use libfuzzer_sys::fuzz_target;
use shsh_proto::content::{Envelope, PADDED_SIZES};

fuzz_target!(|content: &[u8]| {
    check(content);
    // The same with valid padding, to get past the first checks.
    if let Some(size) = PADDED_SIZES.into_iter().find(|s| *s >= content.len() + 2) {
        let mut padded = Vec::with_capacity(size);
        padded.extend_from_slice(&(content.len() as u16).to_be_bytes());
        padded.extend_from_slice(content);
        padded.resize(size, 0);
        check(&padded);
    }
});

fn check(bytes: &[u8]) {
    if let Ok(envelope) = Envelope::decode(bytes) {
        let encoded = envelope.encode().expect("it fitted before");
        assert!(PADDED_SIZES.contains(&encoded.len()));
        assert_eq!(Envelope::decode(&encoded), Ok(envelope));
    }
}
