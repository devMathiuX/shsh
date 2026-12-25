//! What the client parses from a server that may be hostile.
#![no_main]

use libfuzzer_sys::fuzz_target;
use shsh_proto::transport::{MAX_FRAME_LEN, ServerFrame};

fuzz_target!(|bytes: &[u8]| {
    if let Ok(frame) = ServerFrame::decode(bytes) {
        let encoded = frame.encode().expect("it fitted before");
        assert!(encoded.len() <= MAX_FRAME_LEN);
        assert_eq!(ServerFrame::decode(&encoded), Ok(frame));
    }
});
