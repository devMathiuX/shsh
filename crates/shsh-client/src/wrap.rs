//! Splits text into lines that fit.

use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

/// Breaks between words when possible, and inside them when they are longer than a line.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(2);
    let mut lines = Vec::new();
    for paragraph in text.split('\n') {
        let mut line = String::new();
        let mut used = 0;
        for token in paragraph.split_inclusive(' ') {
            let word = token.trim_end_matches(' ');
            if used > 0 && used + word.width() > width {
                lines.push(std::mem::take(&mut line));
                used = 0;
            }
            for piece in word.graphemes(true).flat_map(|g| split(g, width)) {
                if used + piece.width() > width {
                    lines.push(std::mem::take(&mut line));
                    used = 0;
                }
                line.push_str(piece);
                used += piece.width();
            }
            // A space at the end of a full line is not needed.
            if token.len() > word.len() && used < width {
                line.push(' ');
                used += 1;
            }
        }
        lines.push(line);
    }
    lines
}

/// Some characters join the next one without a limit, so what counts as a single one can
/// be wider than the line. The end of it would not be seen.
fn split(grapheme: &str, width: usize) -> Vec<&str> {
    if grapheme.width() <= width {
        vec![grapheme]
    } else {
        grapheme.split_inclusive(|_| true).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_break_between_words() {
        assert_eq!(wrap("hola a todos", 7), ["hola a ", "todos"]);
        assert_eq!(wrap("a\n\nb", 7), ["a", "", "b"]);
        assert_eq!(wrap("", 7), [""]);
        assert_eq!(wrap("a  b", 7), ["a  b"]);
        // Punctuation stays with its word.
        assert_eq!(wrap("no se envió nada.", 16), ["no se envió ", "nada."]);
    }

    #[test]
    fn long_words_and_wide_characters_fit() {
        assert_eq!(wrap("abcdefgh", 3), ["abc", "def", "gh"]);
        assert_eq!(wrap("日本語", 4), ["日本", "語"]);
        for width in 0..12 {
            for line in wrap("una palabra larguísima 日本語 y más", width) {
                assert!(line.width() <= width.max(2));
            }
        }
    }
    #[test]
    fn characters_that_join_without_a_limit_are_not_hidden() {
        let joined = "\u{6dd}".repeat(5) + "a";
        let lines = wrap(&joined, 4);
        assert!(lines.iter().all(|line| line.width() <= 4));
        assert_eq!(lines.concat(), joined);
    }
}
