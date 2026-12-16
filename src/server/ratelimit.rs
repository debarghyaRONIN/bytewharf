//! Counting failed sign-in attempts, so passwords and one-time codes cannot be guessed at speed.
//!
//! Failures are counted per key (an account, an address) in a fixed window. Once a key reaches
//! its limit, further attempts are refused, right or wrong, until the window ends. Counts live
//! in memory: a restart clears them, which is acceptable for a throttle.

use std::collections::HashMap;
use std::sync::Mutex;

use axum::http::StatusCode;

use super::ApiError;
use crate::store::now_millis;

/// How long failures are remembered.
pub const WINDOW_MS: i64 = 15 * 60 * 1000;
/// Failed passwords allowed per account in a window.
pub const ACCOUNT_LIMIT: u32 = 10;
/// Failed passwords allowed per client address in a window.
pub const ADDRESS_LIMIT: u32 = 50;
/// Failed one-time codes allowed per account in a window.
pub const CODE_LIMIT: u32 = 10;

#[derive(Default)]
pub struct Limiter {
    failures: Mutex<HashMap<String, (u32, i64)>>,
}

impl Limiter {
    /// Whether `key` has used up its `limit` of failures in the current window.
    pub fn blocked(&self, key: &str, limit: u32) -> bool {
        let now = now_millis();
        let mut map = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        match map.get(key) {
            Some((_, start)) if now - start >= WINDOW_MS => {
                map.remove(key);
                false
            }
            Some((n, _)) => *n >= limit,
            None => false,
        }
    }

    /// Counts a failure against `key`.
    pub fn fail(&self, key: &str) {
        let now = now_millis();
        let mut map = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 100_000 {
            map.retain(|_, (_, start)| now - *start < WINDOW_MS);
        }
        let entry = map.entry(key.to_string()).or_insert((0, now));
        if now - entry.1 >= WINDOW_MS {
            *entry = (0, now);
        }
        entry.0 += 1;
    }

    /// Forgets the failures of `key`, after a success.
    pub fn clear(&self, key: &str) {
        self.failures
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
    }
}

pub fn too_many() -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "too many failed attempts; wait 15 minutes and try again",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_after_limit_and_clears() {
        let l = Limiter::default();
        for _ in 0..3 {
            assert!(!l.blocked("a", 3));
            l.fail("a");
        }
        assert!(l.blocked("a", 3));
        assert!(!l.blocked("b", 3));
        l.clear("a");
        assert!(!l.blocked("a", 3));
    }
}
