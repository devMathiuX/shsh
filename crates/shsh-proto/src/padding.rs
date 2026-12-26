//! Hides the exact length of what is encrypted: `length || content || zeros`.

use zeroize::Zeroizing;

const LENGTH_PREFIX: usize = 2;

/// Pads to the first of `sizes` that fits, or returns `None` if there is none.
pub(crate) fn pad(content: &[u8], sizes: &[usize]) -> Option<Zeroizing<Vec<u8>>> {
    let needed = LENGTH_PREFIX + content.len();
    let size = *sizes.iter().find(|size| **size >= needed)?;
    let len = u16::try_from(content.len()).ok()?;

    let mut padded = Zeroizing::new(Vec::with_capacity(size));
    padded.extend_from_slice(&len.to_be_bytes());
    padded.extend_from_slice(content);
    padded.resize(size, 0);
    Some(padded)
}

/// Returns the content, or `None` if [`pad`] could not have made it.
pub(crate) fn unpad<'a>(padded: &'a [u8], sizes: &[usize]) -> Option<&'a [u8]> {
    if !sizes.contains(&padded.len()) {
        return None;
    }
    let (len, rest) = padded.split_first_chunk::<LENGTH_PREFIX>()?;
    let (content, padding) = rest.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
    padding.iter().all(|byte| *byte == 0).then_some(content)
}
