//! A line of text that is being typed.

use shsh_core::display::sanitize;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;
use zeroize::Zeroizing;

/// The text is wiped when it is dropped or cleared.
pub struct Input {
    text: Zeroizing<String>,
    /// Position in bytes, always between two characters as a person sees them.
    cursor: usize,
    max_len: usize,
}

impl Input {
    pub fn new(max_len: usize) -> Self {
        Self {
            // It never has to grow, which would leave copies of a password in memory.
            text: Zeroizing::new(String::with_capacity(max_len)),
            cursor: 0,
            max_len,
        }
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    pub fn clear(&mut self) {
        *self = Self::new(self.max_len);
    }

    pub fn set(&mut self, text: &str) {
        self.clear();
        self.insert(text);
    }

    /// Inserts typed or pasted text, as a single line.
    pub fn insert(&mut self, text: &str) {
        let clean = Zeroizing::new(sanitize(text));
        for grapheme in clean.graphemes(true) {
            let grapheme = if grapheme.contains('\n') {
                " "
            } else {
                grapheme
            };
            if self.text.len() + grapheme.len() > self.max_len {
                return;
            }
            self.text.insert_str(self.cursor, grapheme);
            self.cursor += grapheme.len();
        }
        // What was inserted may have joined the characters around it.
        self.cursor = self
            .text
            .grapheme_indices(true)
            .map(|(start, grapheme)| start + grapheme.len())
            .find(|end| *end >= self.cursor)
            .unwrap_or(self.text.len());
    }

    pub fn backspace(&mut self) {
        let end = self.cursor;
        self.left();
        self.text.replace_range(self.cursor..end, "");
    }

    pub fn delete(&mut self) {
        let start = self.cursor;
        self.right();
        self.text.replace_range(start..self.cursor, "");
        self.cursor = start;
    }

    pub fn left(&mut self) {
        let before = self.text[..self.cursor].graphemes(true).next_back();
        self.cursor -= before.map_or(0, str::len);
    }

    pub fn right(&mut self) {
        let after = self.text[self.cursor..].graphemes(true).next();
        self.cursor += after.map_or(0, str::len);
    }

    pub fn home(&mut self) {
        self.cursor = 0;
    }

    pub fn end(&mut self) {
        self.cursor = self.text.len();
    }

    /// The part to show in `width` columns and the column of the cursor in it.
    pub fn visible(&self, width: usize) -> (String, usize) {
        let before = &self.text[..self.cursor];
        let mut start = self.cursor;
        let mut column = 0;
        for grapheme in before.graphemes(true).rev() {
            // One column is left for the cursor.
            if column + grapheme.width() >= width {
                break;
            }
            column += grapheme.width();
            start -= grapheme.len();
        }
        let mut shown = String::new();
        let mut used = 0;
        for grapheme in self.text[start..].graphemes(true) {
            used += grapheme.width();
            if used > width {
                break;
            }
            shown.push_str(grapheme);
        }
        (shown, column)
    }

    /// The same for a password: only how long it is.
    pub fn visible_hidden(&self, width: usize) -> (String, usize) {
        let shown = self
            .text
            .graphemes(true)
            .count()
            .min(width.saturating_sub(1));
        let before = self.text[..self.cursor].graphemes(true).count();
        ("•".repeat(shown), before.min(shown))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editing_respects_whole_characters() {
        let mut input = Input::new(100);
        input.insert("ñu👩‍👩‍👧e\u{301}");
        input.backspace();
        assert_eq!(input.as_str(), "ñu👩‍👩‍👧");
        input.left();
        input.insert("x");
        assert_eq!(input.as_str(), "ñux👩‍👩‍👧");
        input.delete();
        input.home();
        input.delete();
        assert_eq!(input.as_str(), "ux");
        input.end();
        input.insert("\u{301}");
        input.backspace();
        assert_eq!(input.as_str(), "u");
    }

    #[test]
    fn pasted_text_is_clean_and_has_one_line() {
        let mut input = Input::new(10);
        input.insert("a\r\nb\x1b[31mc\u{202e}");
        assert_eq!(input.as_str(), "a bc");
        input.insert(&"ñ".repeat(100));
        assert_eq!(input.as_str(), "a bcñññ");
    }

    #[test]
    fn the_cursor_is_always_visible() {
        let mut input = Input::new(100);
        input.insert("0123456789");
        assert_eq!(input.visible(5), ("6789".into(), 4));
        input.home();
        assert_eq!(input.visible(5), ("01234".into(), 0));
        assert_eq!(input.visible_hidden(5), ("••••".into(), 0));
    }
}
