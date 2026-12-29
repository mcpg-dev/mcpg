//! When a file watcher tries a failed reload again.
//!
//! The wait doubles with each failed try of the same content, because a
//! wrong file rarely repairs itself. It still tries again, because the
//! reason can be outside the file: a registry or a secret store that did not
//! answer.

use std::time::Duration;

use tokio::time::Instant;

const MAX_WAIT: Duration = Duration::from_secs(300);

/// The failed tries of one watcher. `F` is a fingerprint of the content.
pub(super) struct RetryWait<F> {
    interval: Duration,
    failed: Option<Failed<F>>,
}

struct Failed<F> {
    content: F,
    tries: u32,
    wait: Duration,
    next: Instant,
}

impl<F: PartialEq> RetryWait<F> {
    pub(super) fn new(interval: Duration) -> Self {
        Self {
            interval,
            failed: None,
        }
    }

    /// The content of the last failed try.
    pub(super) fn failed_content(&self) -> Option<&F> {
        self.failed.as_ref().map(|failed| &failed.content)
    }

    /// Whether the poll at `now` tries `content`. New content never waits.
    pub(super) fn is_due(&self, content: &F, now: Instant) -> bool {
        self.failed
            .as_ref()
            .is_none_or(|failed| failed.content != *content || now >= failed.next)
    }

    /// The try of `content` at the poll `now` failed. Returns the number of
    /// failed tries of this content and the wait until the next one.
    pub(super) fn failed(&mut self, content: F, now: Instant) -> (u32, Duration) {
        let (tries, wait) = match self.failed.take() {
            Some(before) if before.content == content => (
                before.tries.saturating_add(1),
                (before.wait * 2).min(MAX_WAIT.max(self.interval)),
            ),
            _ => (1, self.interval),
        };
        self.failed = Some(Failed {
            content,
            tries,
            wait,
            next: now + wait,
        });
        (tries, wait)
    }

    pub(super) fn succeeded(&mut self) {
        self.failed = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The polls that try the content `at` gives for them, when each try
    /// fails.
    fn tries(polls: u64, interval: u64, at: impl Fn(u64) -> char) -> Vec<u64> {
        let start = Instant::now();
        let mut retry = RetryWait::new(Duration::from_secs(interval));
        (0..polls)
            .filter(|poll| {
                let now = start + Duration::from_secs(poll * interval);
                let due = retry.is_due(&at(*poll), now);
                if due {
                    retry.failed(at(*poll), now);
                }
                due
            })
            .collect()
    }

    #[test]
    fn the_wait_doubles_up_to_five_minutes() {
        assert_eq!(
            tries(300, 5, |_| 'a'),
            [0, 1, 3, 7, 15, 31, 63, 123, 183, 243]
        );
    }

    #[test]
    fn new_content_is_tried_at_the_next_poll_and_starts_the_waits_again() {
        assert_eq!(
            tries(20, 5, |poll| if poll < 9 { 'a' } else { 'b' }),
            [0, 1, 3, 7, 9, 10, 12, 16]
        );
    }

    #[test]
    fn an_interval_above_the_limit_stays_the_wait() {
        assert_eq!(tries(4, 600, |_| 'a'), [0, 1, 2, 3]);
    }

    #[test]
    fn a_success_ends_the_waits() {
        let now = Instant::now();
        let mut retry = RetryWait::new(Duration::from_secs(5));
        assert_eq!(retry.failed('a', now), (1, Duration::from_secs(5)));
        assert_eq!(retry.failed('a', now), (2, Duration::from_secs(10)));
        assert!(!retry.is_due(&'a', now));
        retry.succeeded();
        assert!(retry.is_due(&'a', now));
        assert_eq!(retry.failed('a', now), (1, Duration::from_secs(5)));
    }
}
