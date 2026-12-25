//! What makes received text safe to show, and what splits it into lines.
#![no_main]

use libfuzzer_sys::fuzz_target;
use shsh_client::wrap::wrap;
use shsh_core::display::sanitize;
use unicode_width::UnicodeWidthStr;

fuzz_target!(|input: (u8, &str)| {
    let (width, text) = input;
    let clean = sanitize(text);
    for c in clean.chars() {
        assert!(c == '\n' || !c.is_control());
        assert!(!matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'));
    }
    // A second pass finds nothing else, so no sequence appears by removing another.
    assert_eq!(sanitize(&clean), clean);

    let width = usize::from(width);
    let lines = wrap(&clean, width);
    assert!(lines.iter().all(|line| !line.contains('\n')));
    assert!(lines.iter().all(|line| line.width() <= width.max(2)));
});
