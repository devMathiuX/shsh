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
        for word in paragraph.split_word_bounds() {
            if used + word.width() <= width {
                line.push_str(word);
                used += word.width();
                continue;
            }
            if used > 0 {
                lines.push(std::mem::take(&mut line));
                used = 0;
            }
            // The space where a line was broken is not needed.
            if word.trim().is_empty() {
                continue;
            }
            for grapheme in word.graphemes(true) {
                if used + grapheme.width() > width {
                    lines.push(std::mem::take(&mut line));
                    used = 0;
                }
                line.push_str(grapheme);
                used += grapheme.width();
            }
        }
        lines.push(line);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_break_between_words() {
        assert_eq!(wrap("hola a todos", 7), ["hola a ", "todos"]);
        assert_eq!(wrap("a\n\nb", 7), ["a", "", "b"]);
        assert_eq!(wrap("", 7), [""]);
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
}
