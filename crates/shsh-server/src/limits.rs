//! Token buckets, kept only in memory.

use std::{
    collections::HashMap,
    sync::{Mutex, PoisonError},
};

use shsh_proto::{mailbox::MailboxId, names::Username};

use crate::config::Rate;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Subject {
    NewConnections,
    NewAccounts,
    NewMailboxes,
    NewGroups,
    Lookups(Username),
    OneTimeKeys(Username),
    Requests(Username),
    Writes(MailboxId),
    GroupWrites(MailboxId),
}

/// How long to wait before trying again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryAfterSecs(pub u32);

pub struct Bucket {
    tokens: f64,
    updated_ms: u64,
    rate: Rate,
}

impl Bucket {
    pub fn new(rate: Rate, now_ms: u64) -> Self {
        Self {
            tokens: f64::from(rate.burst),
            updated_ms: now_ms,
            rate,
        }
    }

    pub fn take(&mut self, now_ms: u64) -> Result<(), RetryAfterSecs> {
        self.refill(now_ms);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            return Ok(());
        }
        let secs = ((1.0 - self.tokens) / self.tokens_per_sec()).ceil();
        // The value is positive and at most `period_secs`, so it fits.
        #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Err(RetryAfterSecs(secs as u32))
    }

    fn refill(&mut self, now_ms: u64) {
        #[expect(clippy::cast_precision_loss)]
        let elapsed_secs = now_ms.saturating_sub(self.updated_ms) as f64 / 1000.0;
        self.tokens =
            (self.tokens + elapsed_secs * self.tokens_per_sec()).min(f64::from(self.rate.burst));
        self.updated_ms = now_ms;
    }

    fn tokens_per_sec(&self) -> f64 {
        f64::from(self.rate.burst) / f64::from(self.rate.period_secs)
    }

    fn is_full(&mut self, now_ms: u64) -> bool {
        self.refill(now_ms);
        self.tokens >= f64::from(self.rate.burst)
    }
}

#[derive(Default)]
pub struct Limiter(Mutex<HashMap<Subject, Bucket>>);

impl Limiter {
    pub fn take(&self, subject: Subject, rate: Rate, now_ms: u64) -> Result<(), RetryAfterSecs> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(subject)
            .or_insert_with(|| Bucket::new(rate, now_ms))
            .take(now_ms)
    }

    /// Forgets every subject that is back to its full allowance.
    pub fn prune(&self, now_ms: u64) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, bucket| !bucket.is_full(now_ms));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RATE: Rate = Rate {
        burst: 2,
        period_secs: 10,
    };

    #[test]
    fn a_bucket_empties_and_refills() {
        let mut bucket = Bucket::new(RATE, 0);
        assert_eq!(bucket.take(0), Ok(()));
        assert_eq!(bucket.take(0), Ok(()));
        assert_eq!(bucket.take(0), Err(RetryAfterSecs(5)));
        assert_eq!(bucket.take(4_000), Err(RetryAfterSecs(1)));
        assert_eq!(bucket.take(5_000), Ok(()));
        assert!(bucket.take(5_000).is_err());
        // A long pause does not save more than the burst.
        assert_eq!(bucket.take(1_000_000), Ok(()));
        assert_eq!(bucket.take(1_000_000), Ok(()));
        assert!(bucket.take(1_000_000).is_err());
    }

    #[test]
    fn pruning_forgets_only_idle_subjects() {
        let limiter = Limiter::default();
        let subject = || Subject::Writes([1; 16]);
        limiter.take(subject(), RATE, 0).unwrap();
        limiter.prune(1_000);
        assert_eq!(limiter.0.lock().unwrap().len(), 1);
        limiter.prune(5_000);
        assert!(limiter.0.lock().unwrap().is_empty());
    }
}
