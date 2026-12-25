//! What the server parses before knowing who sent it.
#![no_main]

use libfuzzer_sys::fuzz_target;
use shsh_proto::transport::{ClientFrame, MAX_FRAME_LEN};

fuzz_target!(|bytes: &[u8]| {
    if let Ok(frame) = ClientFrame::decode(bytes) {
        let encoded = frame.encode().expect("it fitted before");
        assert!(encoded.len() <= MAX_FRAME_LEN);
        assert_eq!(ClientFrame::decode(&encoded), Ok(frame));
    }
});
