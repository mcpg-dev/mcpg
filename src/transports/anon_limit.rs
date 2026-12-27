//! Per-IP token-bucket rate limiters for unauthenticated surfaces:
//! **anonymous** `/mcp` traffic, the OAuth token endpoint and the pages of
//! interactive sign-in.
//!
//! An anonymous gateway (`cloud.allow_anonymous: true`, or any request that
//! resolves to `RequestIdentity::Anonymous`) has no per-tenant identity to
//! meter against, so without this limiter a single client could flood the
//! dispatch path unboundedly (the per-principal caps need a principal). The
//! check runs ONLY when the resolved identity is anonymous —
//! authenticated traffic never touches it, so the authed hot path pays
//! nothing. `POST /oauth/token` is reachable before any identity exists, so
//! it has a budget of its own, [`OAUTH_TOKEN`], and so do the sign-in pages
//! a browser visits, [`OAUTH_BROWSER`].
//!
//! Data-plane design (vs the control-plane `cp-core::ratelimit` Mutex map):
//! buckets live in a `DashMap` keyed by client IP — per-entry sharded locking,
//! no global mutex on the request path. Limits are NOT stored here; callers
//! pass the current config values on every check, so a config hot-reload
//! takes effect immediately without rebuilding the map. Each budget is a
//! process-wide static (matches the `feature_flags` / `span_sampling`
//! precedent for process-level gateway state) so it survives runtime swaps.

use std::net::IpAddr;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use dashmap::mapref::entry::Entry;

/// Stop tracking idle buckets once the map grows past this, to bound memory
/// under a spray of distinct source IPs. Evicts buckets idle longer than
/// [`IDLE_EVICT_SECS`]; active attackers stay tracked (that's the point).
const MAX_TRACKED_IPS: usize = 100_000;
const IDLE_EVICT_SECS: u64 = 600;

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// One per-IP budget: a token bucket for every client address.
#[derive(Default)]
pub struct IpRateLimiter {
    buckets: DashMap<IpAddr, Bucket>,
    /// `buckets.len()` for the size check: `DashMap::len` locks every shard.
    /// Concurrent inserts during a retain can skew it by a few; the next
    /// retain re-syncs it.
    tracked: AtomicUsize,
}

/// The anonymous `/mcp` budget. See module docs for why a static.
static BUCKETS: LazyLock<IpRateLimiter> = LazyLock::new(IpRateLimiter::default);

/// The `POST /oauth/token` budget
/// (`governance.access.authorization_server.rate_limit_per_min`).
pub static OAUTH_TOKEN: LazyLock<IpRateLimiter> = LazyLock::new(IpRateLimiter::default);

/// The budget the interactive sign-in pages (`/oauth/authorize`,
/// `/oauth/consent`, `/oauth/callback`, `/oauth/connect`) share
/// (`governance.access.authorization_server.interactive.rate_limit_per_min`).
pub static OAUTH_BROWSER: LazyLock<IpRateLimiter> = LazyLock::new(IpRateLimiter::default);

/// The client IP of a request, for limiting and for the tool gates: the
/// `X-Forwarded-For` entry `server.trusted_proxy_hops` selects when
/// `server.trust_proxy_ip` is set, else the transport peer. `None` when the
/// source is unattributable (no trusted entry and no `ConnectInfo` — an
/// in-process test, or a transport that didn't stamp the peer): the caller
/// SKIPS limiting then, because lumping every unattributable caller into one
/// shared bucket would collectively throttle them on each other's traffic —
/// worse than not limiting at all. Both real serve paths always stamp the
/// peer, so production traffic is always attributable.
pub fn client_ip(
    server: &crate::config::ServerConfig,
    headers: &axum::http::HeaderMap,
    peer: Option<IpAddr>,
) -> Option<IpAddr> {
    forwarded_entry(headers, "x-forwarded-for", server.trusted_hops())
        .and_then(parse_address)
        .or(peer)
        .map(|ip| ip.to_canonical())
}

/// The `trusted_hops`-th entry from the right of a comma-separated header
/// that proxies append to; its lines count as one list (RFC 9110 §5.3).
/// `None` when `trusted_hops` is 0, when the list has fewer entries, and
/// when the entry is empty or not UTF-8.
pub(crate) fn forwarded_entry<'a>(
    headers: &'a axum::http::HeaderMap,
    name: &str,
    trusted_hops: usize,
) -> Option<&'a str> {
    let from_the_right = trusted_hops.checked_sub(1)?;
    let entry = headers
        .get_all(name)
        .iter()
        .rev()
        .flat_map(|line| line.as_bytes().rsplit(|byte| *byte == b','))
        .nth(from_the_right)?;
    let entry = std::str::from_utf8(entry).ok()?.trim();
    (!entry.is_empty()).then_some(entry)
}

/// An address as proxies write it: bare, in brackets, or with a port.
fn parse_address(entry: &str) -> Option<IpAddr> {
    entry
        .parse()
        .ok()
        .or_else(|| {
            let addr = entry.parse::<std::net::SocketAddr>().ok()?;
            Some(addr.ip())
        })
        .or_else(|| {
            let inner = entry.strip_prefix('[')?.strip_suffix(']')?;
            inner.parse().ok().filter(IpAddr::is_ipv6)
        })
}

/// Take one token for `ip` from the anonymous `/mcp` budget, a bucket
/// refilled at `per_min`/60 tokens per second with `burst` capacity.
/// `true` = allowed. `per_min == 0` disables (always allowed).
pub fn check(ip: IpAddr, per_min: u32, burst: u32) -> bool {
    check_at(ip, per_min, burst, Instant::now())
}

/// [`check`] at an explicit instant — the seam unit tests use to exercise
/// refill deterministically without sleeping.
pub fn check_at(ip: IpAddr, per_min: u32, burst: u32, now: Instant) -> bool {
    BUCKETS.acquire_at(ip, per_min, burst, now).is_ok()
}

impl IpRateLimiter {
    /// Take one token for `ip` from a bucket refilled at `per_min`/60
    /// tokens per second with `burst` capacity. `Err` carries how long
    /// until the next token. `per_min == 0` disables (always allowed).
    pub fn acquire(&self, ip: IpAddr, per_min: u32, burst: u32) -> Result<(), Duration> {
        self.acquire_at(ip, per_min, burst, Instant::now())
    }

    /// [`Self::acquire`] at an explicit instant.
    pub fn acquire_at(
        &self,
        ip: IpAddr,
        per_min: u32,
        burst: u32,
        now: Instant,
    ) -> Result<(), Duration> {
        if per_min == 0 {
            return Ok(());
        }
        let capacity = burst.max(1) as f64;
        let refill_per_sec = per_min as f64 / 60.0;

        // Bound memory under an IP spray. Amortised: only when the map is
        // oversized, and DashMap::retain locks shard-by-shard (no global stall).
        if self.tracked.load(Ordering::Relaxed) > MAX_TRACKED_IPS {
            self.buckets
                .retain(|_, b| now.saturating_duration_since(b.last).as_secs() < IDLE_EVICT_SECS);
            self.tracked.store(self.buckets.len(), Ordering::Relaxed);
        }

        let mut entry = match self.buckets.entry(ip) {
            Entry::Occupied(occupied) => occupied.into_ref(),
            Entry::Vacant(vacant) => {
                self.tracked.fetch_add(1, Ordering::Relaxed);
                vacant.insert(Bucket {
                    tokens: capacity,
                    last: now,
                })
            }
        };
        let b = entry.value_mut();
        let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
        // Refill against the CURRENT config (limits can hot-reload between
        // checks); clamp to the current capacity so a lowered burst applies.
        b.tokens = (b.tokens + elapsed * refill_per_sec).min(capacity);
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            Ok(())
        } else {
            Err(Duration::from_secs_f64((1.0 - b.tokens) / refill_per_sec))
        }
    }

    /// Give back the token an [`Self::acquire`] for `ip` took, for a
    /// request that turned out not to count against the budget. Never
    /// fills the bucket past `burst`.
    pub fn refund(&self, ip: IpAddr, per_min: u32, burst: u32) {
        if per_min == 0 {
            return;
        }
        if let Some(mut bucket) = self.buckets.get_mut(&ip) {
            bucket.tokens = (bucket.tokens + 1.0).min(burst.max(1) as f64);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    // Distinct per-test IPs — the bucket map is a process-wide static shared
    // across tests in this binary.
    fn ip(a: u8, b: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 99, a, b))
    }

    #[test]
    fn allows_burst_then_denies() {
        let t = Instant::now();
        let i = ip(1, 1);
        assert!(check_at(i, 60, 3, t));
        assert!(check_at(i, 60, 3, t));
        assert!(check_at(i, 60, 3, t));
        assert!(
            !check_at(i, 60, 3, t),
            "burst exhausted at the same instant"
        );
    }

    #[test]
    fn refills_over_time() {
        let t = Instant::now();
        let i = ip(1, 2);
        assert!(check_at(i, 60, 2, t)); // 1 token/sec
        assert!(check_at(i, 60, 2, t));
        assert!(!check_at(i, 60, 2, t));
        assert!(check_at(i, 60, 2, t + Duration::from_secs(1)));
        assert!(!check_at(i, 60, 2, t + Duration::from_secs(1)));
    }

    #[test]
    fn buckets_are_per_ip() {
        let t = Instant::now();
        assert!(check_at(ip(1, 3), 60, 1, t));
        assert!(!check_at(ip(1, 3), 60, 1, t), "first ip exhausted");
        assert!(check_at(ip(1, 4), 60, 1, t), "second ip has its own bucket");
    }

    #[test]
    fn zero_per_min_disables() {
        let t = Instant::now();
        for _ in 0..1000 {
            assert!(check_at(ip(1, 5), 0, 0, t));
        }
    }

    #[test]
    fn lowered_burst_applies_on_reload() {
        let t = Instant::now();
        let i = ip(1, 6);
        // Bucket created at burst 10 (one token spent → 9 left); the config
        // then drops to burst 2 — the clamp caps the carried tokens at 2, so
        // exactly two more checks pass before deny.
        assert!(check_at(i, 60, 10, t));
        assert!(check_at(i, 60, 2, t));
        assert!(check_at(i, 60, 2, t));
        assert!(!check_at(i, 60, 2, t), "clamped to the lowered burst");
    }

    #[test]
    fn a_denial_says_when_the_next_token_arrives() {
        let limiter = IpRateLimiter::default();
        let t = Instant::now();
        let i = ip(2, 1);
        // 2 per minute: one token every 30 s.
        assert!(limiter.acquire_at(i, 2, 2, t).is_ok());
        assert!(limiter.acquire_at(i, 2, 2, t).is_ok());
        let wait = limiter.acquire_at(i, 2, 2, t).expect_err("budget spent");
        assert!((wait.as_secs_f64() - 30.0).abs() < 0.01, "{wait:?}");
        let wait = limiter
            .acquire_at(i, 2, 2, t + Duration::from_secs(20))
            .expect_err("a third of a token short");
        assert!((wait.as_secs_f64() - 10.0).abs() < 0.01, "{wait:?}");
        assert!(
            limiter
                .acquire_at(i, 2, 2, t + Duration::from_secs(31))
                .is_ok()
        );
    }

    #[test]
    fn a_refund_gives_the_token_back_up_to_the_burst() {
        let limiter = IpRateLimiter::default();
        let t = Instant::now();
        let i = ip(2, 3);
        for _ in 0..5 {
            assert!(limiter.acquire_at(i, 2, 2, t).is_ok());
            limiter.refund(i, 2, 2);
        }
        limiter.refund(i, 2, 2);
        assert!(limiter.acquire_at(i, 2, 2, t).is_ok());
        assert!(limiter.acquire_at(i, 2, 2, t).is_ok());
        assert!(
            limiter.acquire_at(i, 2, 2, t).is_err(),
            "a refund never lifts the bucket past its burst"
        );
    }

    #[test]
    fn an_oversized_map_evicts_idle_buckets_and_recounts() {
        let limiter = IpRateLimiter::default();
        let t = Instant::now();
        let spray = |n: usize| IpAddr::V4(Ipv4Addr::from(0x0a64_0000 + n as u32));
        for n in 0..=MAX_TRACKED_IPS {
            assert!(limiter.acquire_at(spray(n), 60, 1, t).is_ok());
        }
        assert!(limiter.acquire_at(spray(0), 60, 1, t).is_err());
        assert_eq!(limiter.tracked.load(Ordering::Relaxed), MAX_TRACKED_IPS + 1);
        assert_eq!(limiter.buckets.len(), MAX_TRACKED_IPS + 1);

        let later = t + Duration::from_secs(IDLE_EVICT_SECS + 1);
        assert!(limiter.acquire_at(ip(3, 1), 60, 1, later).is_ok());
        assert_eq!(limiter.buckets.len(), 1, "every sprayed bucket was idle");
        assert_eq!(limiter.tracked.load(Ordering::Relaxed), 1);
        assert!(
            limiter.acquire_at(ip(3, 1), 60, 1, later).is_err(),
            "the bucket inserted after the eviction keeps its state"
        );
        assert_eq!(limiter.tracked.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn budgets_are_independent() {
        let t = Instant::now();
        let i = ip(2, 2);
        let token_endpoint = IpRateLimiter::default();
        assert!(check_at(i, 60, 1, t));
        assert!(!check_at(i, 60, 1, t), "the anonymous budget is spent");
        assert!(
            token_endpoint.acquire_at(i, 60, 1, t).is_ok(),
            "another budget still has its token"
        );
    }

    #[test]
    fn the_client_ip_follows_the_proxy_settings() {
        let resolve = |trust: bool, hops: u32, lines: &[&'static str], peer| {
            let server = crate::config::ServerConfig {
                trust_proxy_ip: trust,
                trusted_proxy_hops: hops,
                ..Default::default()
            };
            let mut headers = axum::http::HeaderMap::new();
            for line in lines {
                headers.append(
                    "x-forwarded-for",
                    axum::http::HeaderValue::from_static(line),
                );
            }
            client_ip(&server, &headers, peer)
        };
        let addr = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        let peer = Some(ip(1, 7));

        assert_eq!(resolve(false, 1, &["203.0.113.7"], peer), peer, "untrusted");
        assert_eq!(
            resolve(true, 1, &["192.0.2.1, 203.0.113.7"], peer),
            addr("203.0.113.7")
        );
        assert_eq!(
            resolve(true, 1, &["192.0.2.1", "203.0.113.7"], peer),
            addr("203.0.113.7"),
            "header lines are one list"
        );
        assert_eq!(
            resolve(true, 2, &["192.0.2.1, 203.0.113.7, 10.0.0.1"], peer),
            addr("203.0.113.7")
        );
        for unreadable in ["203.0.113.7, ", "203.0.113.7, unknown"] {
            assert_eq!(resolve(true, 1, &[unreadable], peer), peer);
        }
        for (written, meant) in [
            ("203.0.113.7:4711", "203.0.113.7"),
            ("[2001:db8::7]:4711", "2001:db8::7"),
            ("[2001:db8::7]", "2001:db8::7"),
            ("::ffff:203.0.113.7", "203.0.113.7"),
        ] {
            assert_eq!(resolve(true, 1, &[written], peer), addr(meant), "{written}");
        }
        assert_eq!(resolve(true, 2, &["203.0.113.7"], peer), peer, "too short");
        assert_eq!(resolve(true, 1, &[], peer), peer, "no header");
        assert_eq!(
            resolve(true, 1, &[], None),
            None,
            "unattributable source → caller skips limiting"
        );
    }
}
