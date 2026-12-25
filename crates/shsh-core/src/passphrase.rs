//! Suggests passwords that are strong and can be remembered.

use zeroize::Zeroizing;

use crate::{Result, vault::random};

/// The BIP-39 lists, without the words that have accents: the same letter can be typed
/// as different bytes, and then the password would not match.
const SPANISH: &str = include_str!("words/es.txt");
const ENGLISH: &str = include_str!("words/en.txt");

/// With 1700 words or more, five of them give over 53 bits of randomness.
const WORDS: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WordList {
    Spanish,
    English,
}

/// Picks five words at random, separated by spaces.
pub fn suggest(list: WordList) -> Result<Zeroizing<String>> {
    let words: Vec<&str> = match list {
        WordList::Spanish => SPANISH,
        WordList::English => ENGLISH,
    }
    .lines()
    .collect();

    let mut phrase = Zeroizing::new(String::with_capacity(128));
    for position in 0..WORDS {
        if position > 0 {
            phrase.push(' ');
        }
        phrase.push_str(words[pick(words.len())?]);
    }
    Ok(phrase)
}

/// A number below `count`, all with the same probability.
fn pick(count: usize) -> Result<usize> {
    // Keeping only the needed bits and drawing again avoids favoring the first words.
    let mask = count.next_power_of_two() - 1;
    loop {
        let index = usize::from(u16::from_le_bytes(random()?)) & mask;
        if index < count {
            return Ok(index);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn the_lists_have_enough_different_words() {
        for list in [SPANISH, ENGLISH] {
            let words: HashSet<_> = list.lines().collect();
            assert_eq!(words.len(), list.lines().count());
            assert!(words.len() >= 1700, "{}", words.len());
            assert!(words.iter().all(|word| {
                word.len() >= 3 && word.bytes().all(|letter| letter.is_ascii_lowercase())
            }));
        }
    }

    #[test]
    fn suggestions_have_five_words_and_do_not_repeat() {
        let phrases: HashSet<_> = (0..50)
            .map(|_| suggest(WordList::Spanish).unwrap().to_string())
            .collect();
        assert_eq!(phrases.len(), 50);
        assert!(phrases.iter().all(|phrase| phrase.split(' ').count() == 5));
    }
}
