//! GraphQL surface over the same operations the REST routes expose.
//!
//! This layer adds convenience, not reach. Every resolver goes through the same
//! [`Caller`] — scopes, site allowlist, quotas and request policy — and calls
//! the same [`Upstream`](crate::upstream::Upstream) methods. There is no
//! resolver that can touch anything the REST side cannot.
//!
//! GraphQL does bring two amplification risks that REST does not, both closed
//! here: a document can nest arbitrarily (bounded by depth and complexity
//! limits) and can ask for many things at once (each upstream call is charged
//! against the caller's quota individually, and request batching is not
//! accepted).

use async_graphql::{
    Context, EmptySubscription, ErrorExtensions, InputObject, Object, Schema, SimpleObject,
};
use serde_json::json;

use crate::config::Scope;
use crate::error::ProxyError;
use crate::idempotency::IdempotencyCache;
use crate::model::{Site, Voucher};
use crate::policy::CreateVoucherRequest;
use crate::state::{Caller, SharedState};
use crate::upstream::VoucherPage;

/// Query depth beyond this is refused. The schema is flat, so anything deep is
/// either a mistake or an attempt to make the server work for nothing.
const MAX_DEPTH: usize = 8;
/// Rough ceiling on total fields resolved in one document.
const MAX_COMPLEXITY: usize = 256;

pub type ProxySchema = Schema<Query, Mutation, EmptySubscription>;

pub fn schema() -> ProxySchema {
    Schema::build(Query, Mutation, EmptySubscription)
        .limit_depth(MAX_DEPTH)
        .limit_complexity(MAX_COMPLEXITY)
        .finish()
}

/// Maps a proxy error onto a GraphQL error, keeping the HTTP status and the
/// machine-readable kind in extensions so clients can branch on them.
pub(crate) fn to_gql(err: ProxyError) -> async_graphql::Error {
    let status = err.status().as_u16();
    let kind = err.kind().to_string();
    let retry_after = err.retry_after_seconds();
    let message = match &err {
        // Internal detail is logged, not returned — same rule as the REST side.
        ProxyError::Internal(e) => {
            tracing::error!(error = ?e, "internal error");
            "internal proxy error".to_string()
        }
        other => other.to_string(),
    };
    async_graphql::Error::new(message).extend_with(|_, e| {
        e.set("code", kind.clone());
        e.set("status", status as i32);
        // The GraphQL layer answers 200 even for these, so the wait rides in
        // the extensions instead of a Retry-After header.
        if let Some(secs) = retry_after {
            e.set("retryAfterSeconds", secs);
        }
    })
}

/// Pulls the request-scoped state out of the GraphQL context. Both values are
/// injected by the axum handler, so a missing one is a wiring bug, not input.
fn ctx_parts<'a>(ctx: &'a Context<'_>) -> async_graphql::Result<(&'a SharedState, &'a Caller)> {
    Ok((ctx.data::<SharedState>()?, ctx.data::<Caller>()?))
}

/// What the calling token is allowed to do.
#[derive(SimpleObject)]
pub struct TokenInfo {
    /// The token's label, as it appears in the audit log.
    pub name: String,
    /// Which controller this token's requests go to.
    pub controller: String,
    /// Site ids this token may use; `["*"]` means all of them.
    pub sites: Vec<String>,
    pub scopes: Vec<String>,
    pub max_vouchers_per_request: i32,
    pub max_validity_minutes: i64,
    /// Daily voucher ceiling; absent means unlimited.
    pub max_vouchers_per_day: Option<i64>,
    /// What is left of today's budget; absent when there is no ceiling.
    pub vouchers_remaining_today: Option<i64>,
}

/// Result of revoking a voucher.
#[derive(SimpleObject)]
pub struct RevokeResult {
    pub id: String,
    pub revoked: bool,
}

#[derive(Debug, InputObject)]
pub struct CreateVoucherInput {
    /// Label shown on the voucher.
    pub name: String,
    /// How many to create. Bounded by the token's ceiling.
    #[graphql(default = 1u32)]
    pub count: u32,
    /// Validity once redeemed. Bounded by the token's ceiling.
    pub time_limit_minutes: u64,
    /// Devices allowed per voucher.
    #[graphql(default = 1u32)]
    pub authorized_guest_limit: u32,
    pub data_usage_limit_m_bytes: Option<u64>,
    pub rx_rate_limit_kbps: Option<u64>,
    pub tx_rate_limit_kbps: Option<u64>,
}

impl From<CreateVoucherInput> for CreateVoucherRequest {
    fn from(i: CreateVoucherInput) -> Self {
        Self {
            name: i.name,
            count: i.count,
            time_limit_minutes: i.time_limit_minutes,
            authorized_guest_limit: i.authorized_guest_limit,
            data_usage_limit_m_bytes: i.data_usage_limit_m_bytes,
            rx_rate_limit_kbps: i.rx_rate_limit_kbps,
            tx_rate_limit_kbps: i.tx_rate_limit_kbps,
        }
    }
}

pub struct Query;

#[Object]
impl Query {
    /// What this token may do. Needs no scope — a client is always allowed to
    /// ask about itself, and it is how a UI knows which controls to show.
    async fn info(&self, ctx: &Context<'_>) -> async_graphql::Result<TokenInfo> {
        let (_, caller) = ctx_parts(ctx)?;
        let live = caller.live.as_ref();
        let daily = caller.token.effective_max_vouchers_per_day(&live.limits);
        let remaining = live
            .voucher_quota
            .remaining_today(&caller.token, time::OffsetDateTime::now_utc());
        Ok(TokenInfo {
            name: caller.token.name.clone(),
            controller: live.controller_name_for(&caller.token).to_string(),
            sites: caller.token.sites.clone(),
            scopes: caller
                .token
                .scopes
                .iter()
                .map(|s| s.as_str().to_string())
                .collect(),
            max_vouchers_per_request: caller.ceilings.max_vouchers as i32,
            max_validity_minutes: caller.ceilings.max_validity_minutes as i64,
            max_vouchers_per_day: (daily > 0).then_some(i64::from(daily)),
            vouchers_remaining_today: remaining.map(|r| r as i64),
        })
    }

    /// Sites this token may use. Sites outside its allowlist are not listed.
    async fn sites(&self, ctx: &Context<'_>) -> async_graphql::Result<Vec<Site>> {
        let (state, caller) = ctx_parts(ctx)?;
        let live = caller.live.as_ref();
        caller.require_scope(Scope::SitesRead).map_err(to_gql)?;
        caller.charge(live, "graphql:sites").map_err(to_gql)?;

        let up = std::time::Instant::now();
        let body = live
            .upstream_for(&caller.token)
            .map_err(to_gql)?
            .client_sites()
            .await
            .map_err(to_gql)?;
        state
            .metrics
            .record_upstream(up.elapsed().as_millis() as u64);
        Ok(Site::list(&body)
            .into_iter()
            .filter(|s| caller.token.allows_site(&s.id))
            .collect())
    }

    /// One page of vouchers. The offset starts at zero and the limit defaults to 1000.
    async fn vouchers(
        &self,
        ctx: &Context<'_>,
        site_id: String,
        limit: Option<i32>,
        offset: Option<i32>,
    ) -> async_graphql::Result<Vec<Voucher>> {
        let (state, caller) = ctx_parts(ctx)?;
        let live = caller.live.as_ref();
        caller.require_scope(Scope::VouchersRead).map_err(to_gql)?;
        caller.require_site(&site_id).map_err(to_gql)?;
        caller.charge(live, "graphql:vouchers").map_err(to_gql)?;

        let up = std::time::Instant::now();
        let body = live
            .upstream_for(&caller.token)
            .map_err(to_gql)?
            .list_voucher_page(&site_id, VoucherPage { limit, offset })
            .await
            .map_err(to_gql)?;
        state
            .metrics
            .record_upstream(up.elapsed().as_millis() as u64);
        Ok(Voucher::list(&body))
    }
}

pub struct Mutation;

#[Object]
impl Mutation {
    /// Creates vouchers and returns them.
    ///
    /// `idempotencyKey` makes retries safe: repeating the mutation with the
    /// same key and input replays the stored result instead of minting again.
    async fn create_vouchers(
        &self,
        ctx: &Context<'_>,
        site_id: String,
        input: CreateVoucherInput,
        idempotency_key: Option<String>,
    ) -> async_graphql::Result<Vec<Voucher>> {
        let (state, caller) = ctx_parts(ctx)?;
        let live = caller.live.as_ref();
        caller
            .require_scope(Scope::VouchersCreate)
            .map_err(to_gql)?;
        caller.require_site(&site_id).map_err(to_gql)?;
        // Same ordering as the REST route: the quota is spent before policy
        // looks at caller-supplied values, so a stream of rejects is not free.
        caller
            .charge(live, "graphql:createVouchers")
            .map_err(to_gql)?;
        if let Some(key) = &idempotency_key {
            IdempotencyCache::validate_key(key).map_err(to_gql)?;
        }

        let mut request: CreateVoucherRequest = input.into();
        request.enforce(caller.ceilings).map_err(to_gql)?;
        caller.enforce_client_policy(&request).map_err(to_gql)?;
        if live.attribution.stamp_token_name {
            request.stamp(caller.name());
        }
        let upstream_body = request.to_upstream_body().map_err(to_gql)?;
        let client = live.upstream_for(&caller.token).map_err(to_gql)?;

        // A replay answers from the store before the daily budget or the
        // console are touched. The fingerprint covers the *upstream* body, so
        // "same key, same input" replays and "same key, other input" refuses —
        // the same rule the REST route applies.
        let reservation = if let Some(key) = &idempotency_key {
            let guard = live.idempotency.lock(caller.name(), key).await;
            let body_hash = IdempotencyCache::request_hash(&site_id, &upstream_body);
            if let Some(stored) = live
                .idempotency
                .lookup(caller.name(), key, &body_hash)
                .map_err(to_gql)?
            {
                return Ok(Voucher::list(&stored));
            }
            Some((guard, key, body_hash))
        } else {
            None
        };

        // Same rule as the REST route: the daily budget is charged only for a
        // request everything else has accepted, and refunded when the console
        // then fails.
        let charged_at = caller
            .charge_vouchers(live, request.count, "graphql:createVouchers")
            .map_err(to_gql)?;

        let up = std::time::Instant::now();
        let body = match client.create_vouchers(&site_id, &upstream_body).await {
            Ok(body) => body,
            Err(e) => {
                live.voucher_quota
                    .refund(&caller.token, request.count, charged_at);
                return Err(to_gql(e));
            }
        };
        if let Some((_guard, key, body_hash)) = reservation {
            live.idempotency.store(caller.name(), key, body_hash, &body);
        }
        state
            .metrics
            .record_upstream(up.elapsed().as_millis() as u64);
        state
            .metrics
            .record_vouchers_created(caller.name(), request.count);
        Ok(Voucher::list(&body))
    }

    /// Revokes a voucher.
    async fn revoke_voucher(
        &self,
        ctx: &Context<'_>,
        site_id: String,
        voucher_id: String,
    ) -> async_graphql::Result<RevokeResult> {
        let (state, caller) = ctx_parts(ctx)?;
        let live = caller.live.as_ref();
        caller
            .require_scope(Scope::VouchersRevoke)
            .map_err(to_gql)?;
        caller.require_site(&site_id).map_err(to_gql)?;
        caller
            .charge(live, "graphql:revokeVoucher")
            .map_err(to_gql)?;

        let client = live.upstream_for(&caller.token).map_err(to_gql)?;
        let up = std::time::Instant::now();
        // Same ownership rule as the REST route; see `delete_voucher` there.
        if caller.token.revoke_own_only {
            let fetched = client
                .get_voucher(&site_id, &voucher_id)
                .await
                .map_err(to_gql)?;
            caller.require_voucher_ownership(&fetched).map_err(to_gql)?;
        }
        client
            .delete_voucher(&site_id, &voucher_id)
            .await
            .map_err(to_gql)?;
        state
            .metrics
            .record_upstream(up.elapsed().as_millis() as u64);
        Ok(RevokeResult {
            id: voucher_id,
            revoked: true,
        })
    }
}

/// The SDL, for clients that want the schema without running introspection.
pub fn sdl() -> String {
    schema().sdl()
}

/// Audit helper: describes a GraphQL document in one field for the log line,
/// without recording the document itself (variables can carry voucher names).
pub fn describe(query: &str) -> String {
    let kind = if query.trim_start().starts_with("mutation") {
        "mutation"
    } else {
        "query"
    };
    json!({ "kind": kind, "bytes": query.len() }).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code_of(err: &async_graphql::Error) -> String {
        err.extensions
            .as_ref()
            .and_then(|e| e.get("code"))
            .map(|v| format!("{v:?}"))
            .unwrap_or_default()
    }

    #[test]
    fn proxy_errors_carry_their_code_and_status_into_graphql_extensions() {
        let err = to_gql(ProxyError::Forbidden("no".into()));
        assert_eq!(err.message, "no");
        assert!(code_of(&err).contains("forbidden"));
    }

    #[test]
    fn internal_errors_stay_opaque_in_graphql_too() {
        let err = to_gql(ProxyError::Internal(anyhow::anyhow!("secret detail")));
        assert_eq!(err.message, "internal proxy error");
        assert!(!err.message.contains("secret detail"));
        assert!(code_of(&err).contains("internal"));
    }

    #[test]
    fn graphql_input_maps_onto_the_same_request_type_rest_uses() {
        let input = CreateVoucherInput {
            name: "Guest".into(),
            count: 3,
            time_limit_minutes: 480,
            authorized_guest_limit: 2,
            data_usage_limit_m_bytes: Some(1024),
            rx_rate_limit_kbps: Some(500),
            tx_rate_limit_kbps: Some(600),
        };
        let req: CreateVoucherRequest = input.into();
        assert_eq!(req.name, "Guest");
        assert_eq!(req.count, 3);
        assert_eq!(req.data_usage_limit_m_bytes, Some(1024));
        assert_eq!(req.tx_rate_limit_kbps, Some(600));
    }

    #[test]
    fn the_input_object_round_trips_through_graphql_values() {
        // `to_value` is part of the InputObject contract — it is what GraphQL
        // uses to echo an input back in errors and introspection defaults — so
        // it should survive a round trip rather than merely compile.
        use async_graphql::InputType;

        let input = CreateVoucherInput {
            name: "Guest".into(),
            count: 2,
            time_limit_minutes: 480,
            authorized_guest_limit: 3,
            data_usage_limit_m_bytes: Some(2048),
            rx_rate_limit_kbps: None,
            tx_rate_limit_kbps: None,
        };

        let back = CreateVoucherInput::parse(Some(input.to_value()))
            .expect("an input object must parse back from its own value");
        assert_eq!(back.name, "Guest");
        assert_eq!(back.count, 2);
        assert_eq!(back.time_limit_minutes, 480);
        assert_eq!(back.authorized_guest_limit, 3);
        assert_eq!(back.data_usage_limit_m_bytes, Some(2048));
        assert_eq!(back.rx_rate_limit_kbps, None);
        let raw = back
            .as_raw_value()
            .expect("an input object's raw value is itself");
        assert!(std::ptr::eq(raw, &back));

        // The input carries a guest-facing label, so make sure debug output
        // stays a plain struct dump and does not acquire any redaction the
        // caller might mistake for a secret being handled.
        assert!(format!("{back:?}").contains("Guest"));
    }

    #[test]
    fn omitted_input_fields_use_defaults_and_wrong_field_types_are_rejected() {
        use async_graphql::{InputType, Name, Value};
        let minimal = async_graphql::value!({"name": "Guest", "timeLimitMinutes": 60});
        let input = CreateVoucherInput::parse(Some(minimal)).unwrap();
        assert_eq!(input.count, 1);
        assert_eq!(input.authorized_guest_limit, 1);
        assert_eq!(input.data_usage_limit_m_bytes, None);
        for field in [
            "name",
            "count",
            "timeLimitMinutes",
            "authorizedGuestLimit",
            "dataUsageLimitMBytes",
            "rxRateLimitKbps",
            "txRateLimitKbps",
        ] {
            let mut values = async_graphql::indexmap::IndexMap::from([
                (Name::new("name"), Value::String("Guest".into())),
                (Name::new("timeLimitMinutes"), Value::Number(60.into())),
            ]);
            values.insert(Name::new(field), Value::Boolean(true));
            assert!(
                CreateVoucherInput::parse(Some(Value::Object(values))).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn the_input_object_refuses_non_objects_and_missing_required_fields() {
        use async_graphql::{InputType, Value};
        for value in [
            None,
            Some(Value::Null),
            Some(Value::String("wrong shape".into())),
            Some(Value::List(Vec::new())),
            Some(Value::Object(Default::default())),
        ] {
            assert!(CreateVoucherInput::parse(value).is_err());
        }
    }

    #[test]
    fn the_generated_input_field_set_matches_the_voucher_creation_contract() {
        use async_graphql::InputType;
        let fields =
            CreateVoucherInput::federation_fields().expect("input objects expose their field set");
        assert_eq!(fields, "{ name count timeLimitMinutes authorizedGuestLimit dataUsageLimitMBytes rxRateLimitKbps txRateLimitKbps }");
    }

    #[test]
    fn describes_documents_without_recording_them() {
        // Variables can carry guest names, so the audit line gets shape only.
        let q = describe("query { info { name } }");
        assert!(q.contains("query"));
        let m = describe("  mutation { createVouchers(input: {name: \"Alice Smith\"}) { id } }");
        assert!(m.contains("mutation"));
        assert!(!m.contains("Alice"));
    }

    #[test]
    fn the_sdl_is_generated_and_names_the_roots() {
        let text = sdl();
        assert!(text.contains("type Query"));
        assert!(text.contains("type Mutation"));
    }
}
