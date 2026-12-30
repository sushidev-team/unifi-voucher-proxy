use std::time::{Duration, Instant};

use async_graphql_axum::{GraphQLRequest, GraphQLResponse};
use axum::extract::{Path, Query, State};
use axum::response::{Html, IntoResponse};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use serde_json::{json, Value};
use tower_http::limit::RequestBodyLimitLayer;

use crate::audit::AuditRecord;
use crate::config::Scope;
use crate::error::{ProxyError, ProxyResult};
use crate::idempotency::IdempotencyCache;
use crate::policy::CreateVoucherRequest;
use crate::state::{Caller, SharedState};
use crate::upstream::VoucherPage;

/// The UniFi Integration API prefix. Serving the real paths means an existing
/// client only has to swap its host and key — no client changes, no bespoke
/// protocol to keep in sync.
const API: &str = "/proxy/network/integration/v1";

pub fn router(state: SharedState, max_body_bytes: usize) -> Router {
    let server = crate::config::ServerConfig {
        max_body_bytes,
        ..Default::default()
    };
    router_with(state, &server)
}

pub fn router_with(state: SharedState, server: &crate::config::ServerConfig) -> Router {
    let max_body_bytes = server.max_body_bytes;
    let playground = server.graphql_playground;
    let api = Router::new()
        .route(&format!("{API}/sites"), get(list_sites))
        .route(
            &format!("{API}/sites/{{site}}/hotspot/vouchers"),
            get(list_vouchers).post(create_vouchers),
        )
        .route(
            &format!("{API}/sites/{{site}}/hotspot/vouchers/{{voucher}}"),
            delete(delete_voucher),
        );

    // GET /graphql serves the explorer when enabled; POST is the endpoint
    // itself. Batched requests are not accepted — `GraphQLRequest` takes a
    // single document, so one HTTP request cannot fan out into an unbounded
    // number of them.
    let graphql = Router::new().route(
        "/graphql",
        post(graphql_handler).get(if playground {
            get(graphql_playground)
        } else {
            get(not_allowed)
        }),
    );

    let local = Router::new()
        .route("/proxy/info", get(info))
        .route("/proxy/config", get(client_config))
        .route(
            "/proxy/journal",
            get(crate::journal::read).post(crate::journal::append),
        )
        .route("/openapi.json", get(openapi))
        .route("/graphql/schema", get(graphql_sdl))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            audit_local,
        ));

    let router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .merge(local)
        .merge(graphql)
        .merge(api)
        // Anything not named above is refused rather than forwarded. This is
        // the whole premise of the proxy, so it is a route, not a comment.
        // Wrong-method requests on a known path are refused the same way, so a
        // probe gets one uniform answer and one audit line either way.
        .fallback(not_allowed)
        .method_not_allowed_fallback(not_allowed)
        .layer(RequestBodyLimitLayer::new(max_body_bytes))
        .with_state(state);

    // The CORS layer exists only when origins are configured; without them
    // the proxy sends no CORS headers at all and this stays a plain router.
    match crate::cors::CorsPolicy::from_origins(&server.cors_allowed_origins) {
        Some(policy) => router.layer(axum::middleware::from_fn_with_state(
            policy,
            crate::cors::middleware,
        )),
        None => router,
    }
}

/// Metadata and journal calls also belong in the operator history. Extract
/// the caller once and pass it to the handler without charging auth twice.
async fn audit_local(
    caller: Caller,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let start = Instant::now();
    let action = format!("{} {}", request.method(), request.uri().path());
    request.extensions_mut().insert(caller.clone());
    let response = next.run(request).await;
    let live = &caller.live;
    live.audit.emit(&AuditRecord {
        token: caller.name(),
        action: &action,
        controller: Some(live.controller_name_for(&caller.token)),
        site: None,
        target: None,
        count: None,
        status: response.status().as_u16(),
        outcome: if response.status().is_success() {
            "ok"
        } else {
            "rejected"
        },
        elapsed: start.elapsed(),
    });
    response
}

/// Only loopback diagnostics for a desktop worker serving TLS on its LAN address.
pub fn diagnostic_router(state: SharedState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(state)
}

/// The metrics listener: one route, served on its own socket.
///
/// Deliberately not merged into the main router. See
/// [`ServerConfig::metrics_bind`](crate::config::ServerConfig::metrics_bind)
/// for why the reachability of this is a bind address rather than a token.
pub fn metrics_router(state: SharedState) -> Router {
    Router::new()
        .route("/metrics", get(metrics))
        .fallback(not_found)
        .with_state(state)
}

async fn metrics(State(state): State<SharedState>) -> impl IntoResponse {
    let live = state.live();
    let mut body = state
        .metrics
        .render(env!("CARGO_PKG_VERSION"), live.token_count);
    body.push_str(&live.audit.security_metrics());
    let due = live.expiring_within_week();
    body.push_str(&format!(
        "# TYPE uvp_tokens_expiring_7d gauge\nuvp_tokens_expiring_7d {due}\n"
    ));
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
}

async fn not_found() -> ProxyError {
    ProxyError::NotAllowed
}

/// Unauthenticated liveness probe. Reveals nothing about the controller.
async fn healthz() -> Json<Value> {
    Json(json!({"status": "ok", "service": "unifi-voucher-proxy"}))
}

/// Unauthenticated readiness probe: is every controller reachable with a key
/// it accepts?
///
/// The result is cached (see [`crate::ready::Readiness`]), so this cannot be
/// used to multiply load onto the console. The *reason* for a failure goes to
/// the log only — an unauthenticated caller learns "not ready" and nothing
/// about why.
async fn readyz(State(state): State<SharedState>) -> impl IntoResponse {
    let live = state.live();
    match live.readiness.check(live.upstreams()).await {
        Ok(()) => (axum::http::StatusCode::OK, Json(json!({"status": "ready"}))),
        Err(_) => (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status": "not_ready"})),
        ),
    }
}

/// Tells an authenticated client what it is actually allowed to do, so a UI can
/// hide controls instead of letting the user hit a 403.
async fn info(
    State(state): State<SharedState>,
    Extension(caller): Extension<Caller>,
) -> Json<Value> {
    state.metrics.record_request(caller.name(), "info", "ok");
    let live = caller.live.as_ref();
    let daily = caller.token.effective_max_vouchers_per_day(&live.limits);
    let remaining = live
        .voucher_quota
        .remaining_today(&caller.token, time::OffsetDateTime::now_utc());
    Json(json!({
        "service": "unifi-voucher-proxy",
        "version": env!("CARGO_PKG_VERSION"),
        "token": caller.token.name,
        "controller": live.controller_name_for(&caller.token),
        "sites": caller.token.sites,
        "scopes": caller.token.scopes.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        "limits": {
            "maxVouchersPerRequest": caller.ceilings.max_vouchers,
            "maxValidityMinutes": caller.ceilings.max_validity_minutes,
            // null means "no daily ceiling", so a UI can hide the meter.
            "maxVouchersPerDay": (daily > 0).then_some(daily),
            "vouchersRemainingToday": remaining,
        },
    }))
}

/// Only this caller's effective configuration; no administration or file data.
async fn client_config(
    State(state): State<SharedState>,
    Extension(caller): Extension<Caller>,
) -> Result<impl IntoResponse, ProxyError> {
    state
        .metrics
        .record_request(caller.name(), "client_config", "ok");
    let mut value = caller.client_configuration();
    crate::journal::enrich(&caller, &caller.live, &mut value)?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(value),
    ))
}

/// The GraphQL endpoint.
///
/// `Caller` is extracted before the document is even parsed, so an unauthenticated
/// request never reaches the schema. Both it and the shared state are handed to
/// the resolvers through the request context.
async fn graphql_handler(
    State(state): State<SharedState>,
    caller: Caller,
    req: GraphQLRequest,
) -> GraphQLResponse {
    let started = Instant::now();
    let inner = req.into_inner();
    let shape = crate::graphql::describe(&inner.query);

    let response = state
        .schema
        .execute(inner.data(state.clone()).data(caller.clone()))
        .await;

    let outcome = if response.is_ok() {
        "ok"
    } else {
        "graphql_errors"
    };
    state
        .metrics
        .record_request(caller.name(), "graphql", outcome);

    // The document itself is not logged: variables can carry guest names.
    let live = caller.live.as_ref();
    live.audit.emit(&AuditRecord {
        token: caller.name(),
        action: "graphql",
        controller: Some(live.controller_name_for(&caller.token)),
        site: None,
        target: Some(&shape),
        count: None,
        status: if response.is_ok() { 200 } else { 400 },
        outcome,
        elapsed: started.elapsed(),
    });

    response.into()
}

/// The REST surface as OpenAPI 3.1 — the same courtesy `/graphql/schema` pays
/// GraphQL clients. Authenticated like it, too: the document is not secret,
/// but a security component does not describe itself to strangers.
async fn openapi(
    State(state): State<SharedState>,
    Extension(caller): Extension<Caller>,
) -> Json<Value> {
    state.metrics.record_request(caller.name(), "openapi", "ok");
    Json(crate::openapi::spec())
}

/// The schema as SDL, so a client can generate types without introspection.
async fn graphql_sdl(
    State(state): State<SharedState>,
    Extension(caller): Extension<Caller>,
) -> impl IntoResponse {
    state
        .metrics
        .record_request(caller.name(), "graphql:schema", "ok");
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; charset=utf-8",
        )],
        crate::graphql::sdl(),
    )
}

async fn graphql_playground() -> Html<String> {
    Html(async_graphql::http::graphiql_source("/graphql", None))
}

async fn not_allowed(
    State(state): State<SharedState>,
    method: axum::http::Method,
    uri: axum::http::Uri,
) -> ProxyError {
    state
        .live()
        .audit
        .rejected(uri.path(), &format!("blocked_{}", method.as_str()), 403);
    ProxyError::NotAllowed
}

async fn list_sites(State(state): State<SharedState>, caller: Caller) -> ProxyResult<Json<Value>> {
    let started = Instant::now();
    let live = caller.live.as_ref();
    let mut upstream = Duration::ZERO;

    // Every exit runs through `finish`, including the refusals. A `?` here
    // would return before the record is written, and a proxy that logs only
    // what it allowed answers half the question it exists to answer.
    let result = async {
        caller.require_scope(Scope::SitesRead)?;
        caller.charge(live, "sites:list")?;
        let up = Instant::now();
        let body = live.upstream_for(&caller.token)?.client_sites().await;
        upstream = up.elapsed();
        body.map(|b| filter_sites(b, &caller))
    }
    .await;

    finish(
        &state,
        &caller,
        "sites:list",
        None,
        None,
        None,
        started,
        upstream,
        result,
    )
}

/// A token scoped to specific sites must not learn that other sites exist.
fn filter_sites(body: Value, caller: &Caller) -> Value {
    if caller.token.sites.iter().any(|s| s == "*") {
        return body;
    }
    let Some(list) = crate::model::list_items(&body) else {
        return body;
    };
    let kept: Vec<Value> = list
        .iter()
        .filter(|site| {
            crate::model::Site::id_from_json(site).is_some_and(|id| caller.token.allows_site(&id))
        })
        .cloned()
        .collect();
    Value::Object([("data".into(), Value::Array(kept))].into_iter().collect())
}

async fn list_vouchers(
    State(state): State<SharedState>,
    caller: Caller,
    Path(site): Path<String>,
    uri: axum::http::Uri,
) -> ProxyResult<Json<Value>> {
    let started = Instant::now();
    let live = caller.live.as_ref();
    let mut upstream = Duration::ZERO;

    let result = async {
        caller.require_scope(Scope::VouchersRead)?;
        caller.require_site(&site)?;
        caller.charge(live, "vouchers:list")?;
        // Keep malformed requests in the normal authorization and audit flow.
        let Query(page) = Query::<VoucherPage>::try_from_uri(&uri).map_err(|_| {
            ProxyError::BadRequest("limit and offset must each be a single integer".into())
        })?;
        let up = Instant::now();
        let body = live
            .upstream_for(&caller.token)?
            .list_voucher_page(&site, page)
            .await;
        upstream = up.elapsed();
        body
    }
    .await;

    finish(
        &state,
        &caller,
        "vouchers:list",
        Some(&site),
        None,
        None,
        started,
        upstream,
        result,
    )
}

async fn create_vouchers(
    State(state): State<SharedState>,
    caller: Caller,
    Path(site): Path<String>,
    headers: axum::http::HeaderMap,
    Json(body): Json<Value>,
) -> ProxyResult<axum::response::Response> {
    let started = Instant::now();
    let live = caller.live.as_ref();
    let mut upstream = Duration::ZERO;
    let mut count = None;
    let mut replayed = false;

    let result = async {
        caller.require_scope(Scope::VouchersCreate)?;
        caller.require_site(&site)?;
        // Charged before the body is looked at, not after. Scope and site are
        // fixed lookups a caller cannot make expensive; parsing and policy work
        // on data the caller controls, so a client that only ever sends rejects
        // would otherwise get that work for free.
        caller.charge(live, "vouchers:create")?;

        let idem_key = match headers.get("idempotency-key") {
            Some(value) => {
                // A value that is not even ASCII reads as empty and is refused
                // by the same validation as any other malformed key.
                let key = value.to_str().unwrap_or("");
                IdempotencyCache::validate_key(key)?;
                Some(key.to_string())
            }
            None => None,
        };

        let mut request = CreateVoucherRequest::parse(&body)?;
        request.enforce(caller.ceilings)?;
        caller.enforce_client_policy(&request)?;
        count = Some(request.count);
        if live.attribution.stamp_token_name {
            request.stamp(caller.name());
        }
        let upstream_body = request.to_upstream_body()?;
        let client = live.upstream_for(&caller.token)?;

        // A replay answers from the store before the daily budget or the
        // console are touched: the vouchers already exist, so nothing new may
        // be charged or created.
        let reservation = if let Some(key) = &idem_key {
            let guard = live.idempotency.lock(caller.name(), key).await;
            let body_hash = IdempotencyCache::request_hash(&site, &upstream_body);
            if let Some(stored) = live.idempotency.lookup(caller.name(), key, &body_hash)? {
                replayed = true;
                count = None; // A replay did not issue any new vouchers.
                return Ok(stored);
            }
            Some((guard, key, body_hash))
        } else {
            None
        };

        // The daily budget is charged only for a request everything else has
        // already accepted, and refunded when the console then fails — nothing
        // was issued, so a flaky upstream must not eat the day's quota.
        let charged_at = caller.charge_vouchers(live, request.count, "vouchers:create")?;

        let up = Instant::now();
        let created = client.create_vouchers(&site, &upstream_body).await;
        upstream = up.elapsed();
        match &created {
            Ok(response) => {
                if let Some((_guard, key, body_hash)) = reservation {
                    live.idempotency
                        .store(caller.name(), key, body_hash, response);
                }
            }
            Err(_) => {
                live.voucher_quota
                    .refund(&caller.token, request.count, charged_at);
            }
        }
        created
    }
    .await;

    let json = finish(
        &state,
        &caller,
        "vouchers:create",
        Some(&site),
        None,
        count,
        started,
        upstream,
        result,
    )?;
    let mut response = json.into_response();
    if replayed {
        // Tells the client its retry was recognised rather than re-executed —
        // useful when someone wonders why no new vouchers appeared.
        response.headers_mut().insert(
            axum::http::HeaderName::from_static("idempotent-replay"),
            axum::http::HeaderValue::from_static("true"),
        );
    }
    Ok(response)
}

async fn delete_voucher(
    State(state): State<SharedState>,
    caller: Caller,
    Path((site, voucher)): Path<(String, String)>,
) -> ProxyResult<Json<Value>> {
    let started = Instant::now();
    let live = caller.live.as_ref();
    let mut upstream = Duration::ZERO;

    let result = async {
        caller.require_scope(Scope::VouchersRevoke)?;
        caller.require_site(&site)?;
        caller.charge(live, "vouchers:revoke")?;
        let client = live.upstream_for(&caller.token)?;
        let up = Instant::now();
        let deleted = async {
            // The ownership check costs one extra upstream read. It is not
            // charged separately: the factor is a fixed two, not something the
            // caller can widen.
            if caller.token.revoke_own_only {
                let fetched = client.get_voucher(&site, &voucher).await?;
                caller.require_voucher_ownership(&fetched)?;
            }
            client.delete_voucher(&site, &voucher).await
        }
        .await;
        upstream = up.elapsed();
        deleted
    }
    .await;

    finish(
        &state,
        &caller,
        "vouchers:revoke",
        Some(&site),
        Some(&voucher),
        None,
        started,
        upstream,
        result,
    )
}

/// Emits the audit record for a completed operation and shapes the response.
#[allow(clippy::too_many_arguments)]
fn finish(
    state: &SharedState,
    caller: &Caller,
    action: &str,
    site: Option<&str>,
    target: Option<&str>,
    count: Option<u32>,
    started: Instant,
    upstream: Duration,
    result: ProxyResult<Value>,
) -> ProxyResult<Json<Value>> {
    let (status, outcome) = match &result {
        Ok(_) => (200, "ok".to_string()),
        Err(e) => (e.status().as_u16(), e.kind().to_string()),
    };
    // Both surfaces are fed from one place, so an outcome cannot appear in the
    // audit log and be missing from the counters.
    state
        .metrics
        .record_request(caller.name(), action, &outcome);
    state.metrics.record_upstream(upstream.as_millis() as u64);
    if result.is_ok() {
        if let Some(n) = count {
            state.metrics.record_vouchers_created(caller.name(), n);
        }
    }
    let live = caller.live.as_ref();
    live.audit.emit(&AuditRecord {
        token: caller.name(),
        action,
        controller: Some(live.controller_name_for(&caller.token)),
        site,
        target,
        count,
        status,
        outcome: &outcome,
        elapsed: started.elapsed(),
    });
    result.map(Json)
}
