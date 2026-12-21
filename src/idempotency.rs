//! Replay protection for voucher creation.
//!
//! The clients this proxy exists for are reception iPads on flaky WiFi. A
//! client that times out and retries a `POST /vouchers` has no way to know
//! whether the first attempt landed — and without this, every such retry mints
//! a second batch of vouchers. A client that sends an `Idempotency-Key` header
//! gets the stored answer for a repeated request instead of a repeated side
//! effect.
//!
//! Only *successful* creations are stored: a failure leaves nothing behind, so
//! the retry genuinely retries. The cache lives in memory and inside the
//! reloadable state; a restart or SIGHUP empties it, which converts a replay
//! into an ordinary create — the safe direction to fail in.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::ProxyError;

/// How long a stored response keeps answering replays.
const TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Hard ceiling on stored entries. Keys are caller-chosen, so without a bound
/// an authenticated client could grow this map without limit.
const MAX_ENTRIES: usize = 4096;

/// Stored responses, keyed by (token name, idempotency key).
///
/// Scoped per token on purpose: one client's key must never replay another
/// client's response, and a client cannot probe what keys other clients used.
#[derive(Debug)]
pub struct IdempotencyCache {
    // Bounded lock stripes serialize a retry with its first create, including
    // the upstream await. Unrelated requests usually use different stripes.
    stripes: Box<[tokio::sync::Mutex<()>]>,
    routing: RandomState,
    entries: Mutex<HashMap<(String, String), Entry>>,
    ttl: Duration,
    max_entries: usize,
}

#[derive(Debug)]
struct Entry {
    /// SHA-256 of the canonical request body the key was first used with.
    body_hash: [u8; 32],
    response: Value,
    stored_at: Instant,
}

impl Default for IdempotencyCache {
    fn default() -> Self {
        Self::bounded(TTL, MAX_ENTRIES)
    }
}

impl IdempotencyCache {
    /// The knobs exist for tests; production uses [`Default`].
    fn bounded(ttl: Duration, max_entries: usize) -> Self {
        assert!(max_entries > 0);
        Self {
            stripes: (0..256).map(|_| tokio::sync::Mutex::new(())).collect(),
            routing: RandomState::new(),
            entries: Mutex::new(HashMap::new()),
            ttl,
            max_entries,
        }
    }

    /// Checks a client-supplied key before it becomes a map key.
    ///
    /// Bounded and printable: the key is caller-chosen data that ends up in
    /// memory and potentially in logs, so it gets the same suspicion as a path
    /// segment.
    pub fn validate_key(key: &str) -> Result<(), ProxyError> {
        if key.is_empty() || key.len() > 255 {
            return Err(ProxyError::BadRequest(
                "Idempotency-Key must be between 1 and 255 characters".into(),
            ));
        }
        if !key.chars().all(|c| c.is_ascii_graphic()) {
            return Err(ProxyError::BadRequest(
                "Idempotency-Key must be printable ASCII without spaces".into(),
            ));
        }
        Ok(())
    }

    /// Hold the guard from lookup through store. Cancellation releases it.
    pub async fn lock(&self, token: &str, key: &str) -> tokio::sync::MutexGuard<'_, ()> {
        let index = self.routing.hash_one((token, key)) as usize % self.stripes.len();
        self.stripes[index].lock().await
    }

    /// Include the destination in the fingerprint on both API surfaces.
    pub fn request_hash(site: &str, body: &Value) -> [u8; 32] {
        Sha256::new()
            .chain_update(site)
            .chain_update(Self::body_hash(body))
            .finalize()
            .into()
    }

    /// Canonical fingerprint of a request body.
    ///
    /// `serde_json`'s map keeps keys sorted, so two bodies that differ only in
    /// key order hash the same — a retry serialised by a different client
    /// library still counts as the same request.
    pub fn body_hash(body: &Value) -> [u8; 32] {
        Sha256::digest(body.to_string().as_bytes()).into()
    }

    /// What a key means for this request: `Some(response)` replays a stored
    /// success, `None` means proceed as a fresh create. The same key with a
    /// *different* body is refused — silently answering with the old response
    /// would hand the client vouchers it did not ask for.
    pub fn lookup(
        &self,
        token: &str,
        key: &str,
        body_hash: &[u8; 32],
    ) -> Result<Option<Value>, ProxyError> {
        let mut entries = self.entries.lock().expect("idempotency cache poisoned");
        let map_key = (token.to_string(), key.to_string());
        match entries.get(&map_key) {
            Some(entry) if entry.stored_at.elapsed() >= self.ttl => {
                // Lapsed: the key is free to be used again.
                entries.remove(&map_key);
                Ok(None)
            }
            Some(entry) if entry.body_hash != *body_hash => Err(ProxyError::IdempotencyMismatch),
            Some(entry) => Ok(Some(entry.response.clone())),
            None => Ok(None),
        }
    }

    /// Records a successful creation under its key.
    pub fn store(&self, token: &str, key: &str, body_hash: [u8; 32], response: &Value) {
        let mut entries = self.entries.lock().expect("idempotency cache poisoned");
        if entries.len() >= self.max_entries {
            // Drop lapsed entries first; if the map is still full, drop the
            // oldest. Losing an entry turns a replay into an ordinary create,
            // which is the acceptable direction to degrade in.
            let ttl = self.ttl;
            entries.retain(|_, e| e.stored_at.elapsed() < ttl);
            if entries.len() >= self.max_entries {
                let oldest = entries
                    .iter()
                    .min_by_key(|(_, e)| e.stored_at)
                    .expect("full cache with a positive capacity")
                    .0
                    .clone();
                entries.remove(&oldest);
            }
        }
        entries.insert(
            (token.to_string(), key.to_string()),
            Entry {
                body_hash,
                response: response.clone(),
                stored_at: Instant::now(),
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn hash(v: &Value) -> [u8; 32] {
        IdempotencyCache::body_hash(v)
    }

    #[test]
    fn a_repeat_of_the_same_request_replays_the_stored_response() {
        let cache = IdempotencyCache::default();
        let body = json!({"name": "Guest", "count": 2});
        let response = json!({"vouchers": [{"id": "v1"}]});

        assert_eq!(cache.lookup("ipad", "key-1", &hash(&body)).unwrap(), None);
        cache.store("ipad", "key-1", hash(&body), &response);
        assert_eq!(
            cache.lookup("ipad", "key-1", &hash(&body)).unwrap(),
            Some(response)
        );
    }

    #[test]
    fn the_same_key_with_a_different_body_is_refused() {
        let cache = IdempotencyCache::default();
        let body = json!({"name": "Guest", "count": 2});
        cache.store("ipad", "key-1", hash(&body), &json!({}));

        let other = json!({"name": "Guest", "count": 5});
        let err = cache
            .lookup("ipad", "key-1", &hash(&other))
            .expect_err("a reused key with a new body must not replay");
        assert_eq!(err.kind(), "idempotency_mismatch");
    }

    #[test]
    fn keys_are_scoped_per_token() {
        let cache = IdempotencyCache::default();
        let body = json!({"name": "Guest"});
        cache.store("ipad-a", "shared-key", hash(&body), &json!({"id": "a"}));
        // Another token using the same key sees nothing — neither the
        // response nor a mismatch it could probe with.
        assert_eq!(
            cache.lookup("ipad-b", "shared-key", &hash(&body)).unwrap(),
            None
        );
    }

    #[test]
    fn key_order_in_the_body_does_not_defeat_the_match() {
        let a = json!({"count": 2, "name": "Guest"});
        let b = json!({"name": "Guest", "count": 2});
        assert_eq!(hash(&a), hash(&b));
    }

    #[test]
    fn a_lapsed_entry_frees_its_key() {
        let cache = IdempotencyCache::bounded(Duration::ZERO, 16);
        let body = json!({"name": "Guest"});
        cache.store("ipad", "key-1", hash(&body), &json!({}));
        // TTL zero: expired on arrival, so the key reads as fresh — and with a
        // *different* body it is not a mismatch either.
        assert_eq!(cache.lookup("ipad", "key-1", &hash(&body)).unwrap(), None);
        cache.store("ipad", "key-1", hash(&body), &json!({}));
        let other = json!({"different": true});
        assert_eq!(cache.lookup("ipad", "key-1", &hash(&other)).unwrap(), None);
    }

    #[test]
    fn the_cache_is_bounded_and_evicts_the_oldest() {
        let cache = IdempotencyCache::bounded(Duration::from_secs(3600), 2);
        let body = json!({});
        cache.store("t", "k1", hash(&body), &json!({"n": 1}));
        std::thread::sleep(Duration::from_millis(5));
        cache.store("t", "k2", hash(&body), &json!({"n": 2}));
        std::thread::sleep(Duration::from_millis(5));
        cache.store("t", "k3", hash(&body), &json!({"n": 3}));

        assert_eq!(cache.entries.lock().unwrap().len(), 2);
        // k1 was the oldest and is gone; k3 replays.
        assert_eq!(cache.lookup("t", "k1", &hash(&body)).unwrap(), None);
        assert_eq!(
            cache.lookup("t", "k3", &hash(&body)).unwrap(),
            Some(json!({"n": 3}))
        );
    }

    #[test]
    fn a_full_cache_reclaims_expired_entries_before_evicting_live_responses() {
        let ttl = Duration::from_secs(60);
        let cache = IdempotencyCache::bounded(ttl, 2);
        let body = json!({});
        cache.store("t", "expired", hash(&body), &json!({"n": 1}));
        cache.store("t", "live", hash(&body), &json!({"n": 2}));
        cache
            .entries
            .lock()
            .unwrap()
            .get_mut(&("t".into(), "expired".into()))
            .unwrap()
            .stored_at = Instant::now() - ttl - Duration::from_secs(1);
        cache.store("t", "new", hash(&body), &json!({"n": 3}));
        assert_eq!(cache.lookup("t", "expired", &hash(&body)).unwrap(), None);
        assert_eq!(
            cache.lookup("t", "live", &hash(&body)).unwrap(),
            Some(json!({"n": 2}))
        );
        assert_eq!(
            cache.lookup("t", "new", &hash(&body)).unwrap(),
            Some(json!({"n": 3}))
        );
        assert_eq!(cache.entries.lock().unwrap().len(), 2);
    }

    #[test]
    fn keys_are_validated_like_any_other_client_input() {
        assert!(IdempotencyCache::validate_key("retry-2026-06-01-a7f3").is_ok());
        assert!(IdempotencyCache::validate_key("").is_err());
        assert!(IdempotencyCache::validate_key(&"x".repeat(256)).is_err());
        assert!(IdempotencyCache::validate_key("has space").is_err());
        assert!(IdempotencyCache::validate_key("umlaut-ö").is_err());
        assert!(IdempotencyCache::validate_key("ctrl\n").is_err());
    }
}
