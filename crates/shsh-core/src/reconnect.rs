//! How long to wait before connecting again.

use std::time::Duration;

use crate::vault::random;

const FIRST_LIMIT_MS: u64 = 1000;
const MAX_LIMIT_MS: u64 = 60_000;

/// A random wait under a limit that doubles with each failure. If a server restarts,
/// its clients do not all come back at the same moment.
#[derive(Default)]
pub struct Backoff {
    failures: u32,
}

impl Backoff {
    /// Call it after the server accepts the account.
    pub fn reset(&mut self) {
        self.failures = 0;
    }

    pub fn next_wait(&mut self) -> Duration {
        let limit = self.limit_ms();
        self.failures = self.failures.saturating_add(1);
        // Without randomness, waiting the most is the safe choice.
        let wait = random().map_or(limit, |bytes| u64::from_be_bytes(bytes) % (limit + 1));
        Duration::from_millis(wait)
    }

    fn limit_ms(&self) -> u64 {
        2_u64
            .checked_pow(self.failures)
            .and_then(|times| times.checked_mul(FIRST_LIMIT_MS))
            .map_or(MAX_LIMIT_MS, |limit| limit.min(MAX_LIMIT_MS))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limit_doubles_up_to_a_minute_and_starts_over() {
        let mut backoff = Backoff::default();
        for limit in [1, 2, 4, 8, 16, 32, 60, 60] {
            assert_eq!(backoff.limit_ms(), limit * 1000);
            assert!(backoff.next_wait() <= Duration::from_secs(limit));
        }
        backoff.failures = u32::MAX;
        assert!(backoff.next_wait() <= Duration::from_secs(60));
        backoff.reset();
        assert!(backoff.next_wait() <= Duration::from_secs(1));
    }

    #[test]
    fn waits_vary() {
        let waits: Vec<_> = (0..20)
            .map(|_| Backoff { failures: 6 }.next_wait())
            .collect();
        assert!(waits.iter().any(|wait| *wait != waits[0]));
    }
}
