//! Daily voucher budgets.
//!
//! The per-minute rate limit bounds *load* on the console; this bounds
//! *damage*: a compromised reception device that politely stays under its rate
//! limit can still mint vouchers from open to close, and the daily ceiling is
//! what stops that. Days are UTC calendar days, counted in memory — a restart
//! or config reload starts the day afresh, which errs on the side of not
//! locking legitimate clients out after an operational restart.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use time::OffsetDateTime;

use crate::config::{Config, TokenConfig};

/// Vouchers charged per token per UTC day.
#[derive(Debug, Default)]
pub struct VoucherQuota {
    /// Token name → effective daily ceiling. Unlimited tokens have no entry.
    ceilings: HashMap<String, u64>,
    /// Token name → (julian day the count belongs to, vouchers charged).
    used: Mutex<HashMap<String, (i32, u64)>>,
}

impl VoucherQuota {
    pub fn from_config(cfg: &Config) -> Self {
        let mut ceilings = HashMap::new();
        for t in &cfg.tokens {
            let daily = t.effective_max_vouchers_per_day(&cfg.limits);
            if daily > 0 {
                ceilings.insert(t.name.clone(), u64::from(daily));
            }
        }
        Self {
            ceilings,
            used: Mutex::new(HashMap::new()),
        }
    }

    /// Charges `count` vouchers against the day `now` falls on.
    ///
    /// Refused wholesale when it would cross the ceiling — granting part of a
    /// request would quietly change what the caller asked for, which is a bad
    /// habit for a security component. The error carries how long until the
    /// UTC day rolls over and the budget returns.
    ///
    /// `now` is a parameter rather than a clock read so the rollover can be
    /// tested at chosen instants instead of at midnight.
    pub fn try_charge(
        &self,
        token: &TokenConfig,
        count: u32,
        now: OffsetDateTime,
    ) -> Result<(), Duration> {
        let Some(&ceiling) = self.ceilings.get(&token.name) else {
            return Ok(());
        };
        let today = now.date().to_julian_day();
        let mut used = self.used.lock().expect("voucher quota poisoned");
        let entry = used.entry(token.name.clone()).or_insert((today, 0));
        if entry.0 != today {
            *entry = (today, 0);
        }
        if entry.1 + u64::from(count) > ceiling {
            return Err(until_next_utc_day(now));
        }
        entry.1 += u64::from(count);
        Ok(())
    }

    /// Returns vouchers to the budget they were charged from.
    ///
    /// Called when the upstream create they were charged for fails: nothing
    /// was issued, so a flaky console must not eat the day's quota. A refund
    /// for a day that has since rolled over is dropped — the new day's budget
    /// was never charged.
    pub fn refund(&self, token: &TokenConfig, count: u32, now: OffsetDateTime) {
        let today = now.date().to_julian_day();
        let mut used = self.used.lock().expect("voucher quota poisoned");
        if let Some(entry) = used.get_mut(&token.name) {
            if entry.0 == today {
                entry.1 = entry.1.saturating_sub(u64::from(count));
            }
        }
    }

    /// How many vouchers the token may still create today. `None` means the
    /// token has no daily ceiling.
    pub fn remaining_today(&self, token: &TokenConfig, now: OffsetDateTime) -> Option<u64> {
        let &ceiling = self.ceilings.get(&token.name)?;
        let today = now.date().to_julian_day();
        let used = self.used.lock().expect("voucher quota poisoned");
        let spent = match used.get(&token.name) {
            Some(&(day, spent)) if day == today => spent,
            _ => 0,
        };
        Some(ceiling.saturating_sub(spent))
    }
}

/// Seconds until the next UTC midnight, when a daily budget resets.
fn until_next_utc_day(now: OffsetDateTime) -> Duration {
    let t = now.time();
    let elapsed = u64::from(t.hour()) * 3600 + u64::from(t.minute()) * 60 + u64::from(t.second());
    Duration::from_secs(86_400 - elapsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Limits, Scope};
    use time::macros::datetime;

    fn token(name: &str, daily: Option<u32>) -> TokenConfig {
        TokenConfig {
            name: name.into(),
            hash: "$argon2id$v=19$m=1,t=1,p=1$c2FsdA$aGFzaA".into(),
            sites: vec!["*".into()],
            scopes: vec![Scope::VouchersCreate],
            max_vouchers_per_request: None,
            max_validity_minutes: None,
            rate_limit_per_minute: None,
            max_vouchers_per_day: daily,
            controller: None,
            revoke_own_only: false,
            expires_at: None,
        }
    }

    fn quota_for(tokens: Vec<TokenConfig>, global_daily: u32) -> VoucherQuota {
        // Only `tokens` and `limits` matter to the quota; build the rest small.
        VoucherQuota::from_config(&crate::config::Config {
            server: Default::default(),
            controller: None,
            controllers: Vec::new(),
            limits: Limits {
                max_vouchers_per_day: global_daily,
                ..Limits::default()
            },
            attribution: Default::default(),
            audit: Default::default(),
            tokens,
        })
    }

    const NOON: OffsetDateTime = datetime!(2026-06-01 12:00:00 UTC);

    #[test]
    fn charges_until_the_ceiling_and_then_refuses_wholesale() {
        let t = token("ipad", Some(5));
        let quota = quota_for(vec![t.clone()], 0);

        assert!(quota.try_charge(&t, 3, NOON).is_ok());
        assert_eq!(quota.remaining_today(&t, NOON), Some(2));

        // 3 + 3 would cross 5: refused entirely, not clamped to 2.
        assert!(quota.try_charge(&t, 3, NOON).is_err());
        assert_eq!(
            quota.remaining_today(&t, NOON),
            Some(2),
            "a refused request must not consume anything"
        );

        assert!(quota.try_charge(&t, 2, NOON).is_ok());
        assert_eq!(quota.remaining_today(&t, NOON), Some(0));
        assert!(quota.try_charge(&t, 1, NOON).is_err());
    }

    #[test]
    fn the_budget_returns_at_the_utc_day_boundary() {
        let t = token("ipad", Some(2));
        let quota = quota_for(vec![t.clone()], 0);

        assert!(quota.try_charge(&t, 2, NOON).is_ok());
        assert!(quota.try_charge(&t, 1, NOON).is_err());

        let tomorrow = datetime!(2026-06-02 00:00:01 UTC);
        assert!(quota.try_charge(&t, 2, tomorrow).is_ok());
        assert_eq!(quota.remaining_today(&t, tomorrow), Some(0));
    }

    #[test]
    fn the_refusal_says_how_long_until_midnight_utc() {
        let t = token("ipad", Some(1));
        let quota = quota_for(vec![t.clone()], 0);
        assert!(quota.try_charge(&t, 1, NOON).is_ok());

        let late = datetime!(2026-06-01 23:59:30 UTC);
        let wait = quota.try_charge(&t, 1, late).unwrap_err();
        assert_eq!(wait, Duration::from_secs(30));

        let wait = quota.try_charge(&t, 1, NOON).unwrap_err();
        assert_eq!(wait, Duration::from_secs(12 * 3600));
    }

    #[test]
    fn a_failed_create_is_refunded_but_only_on_the_day_it_was_charged() {
        let t = token("ipad", Some(3));
        let quota = quota_for(vec![t.clone()], 0);

        assert!(quota.try_charge(&t, 3, NOON).is_ok());
        quota.refund(&t, 3, NOON);
        assert_eq!(quota.remaining_today(&t, NOON), Some(3));

        // A refund that arrives after the day rolled over touches nothing:
        // the new day's budget was never charged.
        assert!(quota.try_charge(&t, 1, NOON).is_ok());
        let tomorrow = datetime!(2026-06-02 12:00:00 UTC);
        quota.refund(&t, 1, tomorrow);
        assert_eq!(quota.remaining_today(&t, tomorrow), Some(3));

        // Refunding a token that was never charged is a no-op, not a panic.
        let other = token("other", Some(3));
        quota.refund(&other, 1, NOON);
    }

    #[test]
    fn a_refund_cannot_push_the_count_below_zero() {
        let t = token("ipad", Some(3));
        let quota = quota_for(vec![t.clone()], 0);
        assert!(quota.try_charge(&t, 1, NOON).is_ok());
        quota.refund(&t, 100, NOON);
        assert_eq!(quota.remaining_today(&t, NOON), Some(3));
    }

    #[test]
    fn tokens_without_a_ceiling_are_unlimited_and_say_so() {
        let t = token("firehose", None);
        let quota = quota_for(vec![t.clone()], 0);
        for _ in 0..100 {
            assert!(quota.try_charge(&t, 1000, NOON).is_ok());
        }
        assert_eq!(quota.remaining_today(&t, NOON), None);
    }

    #[test]
    fn the_global_ceiling_applies_to_tokens_that_set_none() {
        let t = token("ipad", None);
        let quota = quota_for(vec![t.clone()], 4);
        assert!(quota.try_charge(&t, 4, NOON).is_ok());
        assert!(quota.try_charge(&t, 1, NOON).is_err());
    }

    #[test]
    fn each_token_spends_its_own_budget() {
        let a = token("a", Some(1));
        let b = token("b", Some(1));
        let quota = quota_for(vec![a.clone(), b.clone()], 0);
        assert!(quota.try_charge(&a, 1, NOON).is_ok());
        assert!(quota.try_charge(&a, 1, NOON).is_err());
        assert!(
            quota.try_charge(&b, 1, NOON).is_ok(),
            "one token's spending must not touch another's budget"
        );
    }
}
