//! Makes received text safe to show. Everything that other people write is hostile.

use unicode_width::UnicodeWidthChar;

/// Marks that can pile up on one character. Real languages use fewer.
const MAX_MARKS: usize = 4;
const TAB: &str = "    ";

/// Removes what could control the terminal or make the text look like something else.
///
/// Escape sequences disappear whole, so their parameters are not left as noise. Line
/// breaks stay as `\n`.
pub fn sanitize(text: &str) -> String {
    let mut clean = String::with_capacity(text.len());
    let mut rest = text;
    let mut marks = 0;
    while let Some(c) = rest.chars().next() {
        let after = &rest[c.len_utf8()..];
        rest = match c {
            '\u{1b}' => skip_escape(after),
            '\u{9b}' => skip_csi(after),
            '\u{90}' | '\u{98}' | '\u{9d}' | '\u{9e}' | '\u{9f}' => skip_string(after),
            _ => after,
        };
        match c {
            '\n' | '\u{2028}' | '\u{2029}' => clean.push('\n'),
            '\t' => clean.push_str(TAB),
            _ if c.is_control() || is_deceptive(c) => continue,
            _ if c.width() == Some(0) => {
                marks += 1;
                if marks <= MAX_MARKS {
                    clean.push(c);
                }
                continue;
            }
            _ => clean.push(c),
        }
        marks = 0;
    }
    clean
}

/// Characters that change the order of the text or hide in it.
fn is_deceptive(c: char) -> bool {
    matches!(c,
        '\u{61c}' | '\u{200e}' | '\u{200f}' // direction marks
        | '\u{202a}'..='\u{202e}' // direction embeddings and overrides
        | '\u{2066}'..='\u{2069}' // direction isolates
        | '\u{206a}'..='\u{206f}' // deprecated format characters
        | '\u{ad}' | '\u{200b}' | '\u{2060}'..='\u{2064}' | '\u{feff}' // invisible
        | '\u{fff9}'..='\u{fffb}' // interlinear annotations
        | '\u{e0000}'..='\u{e007f}' // tags
    )
}

/// `rest` is what follows ESC.
fn skip_escape(rest: &str) -> &str {
    match rest.chars().next() {
        Some('[') => skip_csi(&rest[1..]),
        Some(']' | 'P' | 'X' | '^' | '_') => skip_string(&rest[1..]),
        _ => {
            let after = rest.trim_start_matches(|c| matches!(c, ' '..='/'));
            match after.chars().next() {
                Some('0'..='~') => &after[1..],
                _ => after,
            }
        }
    }
}

/// Skips parameters and the final byte.
fn skip_csi(rest: &str) -> &str {
    let after = rest.trim_start_matches(|c| matches!(c, ' '..='?'));
    match after.chars().next() {
        Some('@'..='~') => &after[1..],
        _ => after,
    }
}

/// Skips up to the terminator. Without one, only the start is dropped, because otherwise
/// a stray character could hide the rest of the message.
fn skip_string(rest: &str) -> &str {
    for (position, c) in rest.char_indices() {
        match c {
            '\u{7}' | '\u{9c}' => return &rest[position + c.len_utf8()..],
            '\u{1b}' if rest[position + 1..].starts_with('\\') => return &rest[position + 2..],
            '\u{1b}' => return &rest[position..],
            _ => {}
        }
    }
    rest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_sequences_disappear_whole() {
        for (text, expected) in [
            ("\x1b[31mrojo\x1b[0m", "rojo"),
            ("a\x1b[2J\x1b[Hb", "ab"),
            ("\x1b]0;título\x07hola", "hola"),
            ("\x1b]8;;http://x\x1b\\enlace\x1b]8;;\x1b\\", "enlace"),
            ("\x1b]52;c;aG9sYQ==\x1b\\x", "x"),
            ("\u{9b}31mrojo", "rojo"),
            ("\u{9d}0;t\u{9c}hola", "hola"),
            ("\x1bPq#0\x1b\\hola", "hola"),
            ("\x1b(0hola\x1bc!", "hola!"),
            ("\x1b", ""),
            ("\x1b[", ""),
            ("\x1b[31ñ", "ñ"),
            ("\x1b]sin final", "sin final"),
        ] {
            assert_eq!(sanitize(text), expected, "{text:?}");
        }
    }

    #[test]
    fn control_and_direction_characters_are_removed() {
        assert_eq!(sanitize("a\r\u{8}\0\u{7f}\u{85}b"), "ab");
        assert_eq!(sanitize("a\u{202e}b\u{2066}c\u{200f}d\u{200b}e"), "abcde");
        assert_eq!(sanitize("a\tb\nc\u{2028}d"), "a    b\nc\nd");
    }

    #[test]
    fn ordinary_text_stays_the_same() {
        for text in [
            "¿Todo bien, Ñandú?",
            "日本語",
            "👩‍👩‍👧 👍🏽 ❤️",
            "e\u{301}",
            "שלום",
        ] {
            assert_eq!(sanitize(text), text);
        }
    }

    #[test]
    fn marks_cannot_pile_up() {
        let text = format!("a{}b", "\u{301}".repeat(500));
        assert_eq!(
            sanitize(&text),
            format!("a{}b", "\u{301}".repeat(MAX_MARKS))
        );
    }

    /// Nothing that a terminal could interpret survives, whatever the input.
    #[test]
    fn no_combination_leaves_a_control_character() {
        let pieces = [
            "\x1b", "[", "]", "\\", "\x07", "\u{9b}", "\u{9d}", "\u{202e}", "m", "é",
        ];
        for a in pieces {
            for b in pieces {
                for c in pieces {
                    for d in pieces {
                        let clean = sanitize(&[a, b, c, d].concat());
                        assert!(!clean.chars().any(|c| c.is_control() || is_deceptive(c)));
                    }
                }
            }
        }
    }
}
