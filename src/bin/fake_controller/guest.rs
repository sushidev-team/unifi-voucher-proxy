//! Opt-in, loopback-only simulation of a single guest. The shipping proxy
//! deliberately has no guest authorization endpoint.
use super::{get, json, Json, Query, Reply, Router, Shared, State, StatusCode, Value};
use axum::{
    http::HeaderMap,
    response::{Html, Redirect},
    routing::post,
};
use std::collections::HashMap;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const MAC: &str = "02:00:00:00:00:01";
const AP: &str = "02:00:00:00:00:02";
const CLIENT: &str = "00000000-0000-4000-8000-000000000001";
const SITE: &str = "/proxy/network/integration/v1/sites/default";
const SSID: &str = "Seehaus Guest";
const LOCAL_PAGE: &str = "/guest/s/default/";

#[derive(Default)]
pub(super) struct Access {
    until: Option<OffsetDateTime>,
    grant: Value,
}
impl Access {
    fn detail(&self, now: OffsetDateTime) -> Value {
        let mut access = json!({"type":"GUEST","authorized":false});
        if self.until.is_some_and(|end| end > now) {
            access["authorized"] = json!(true);
            access["authorization"] = self.grant.clone();
        }
        json!({"id":CLIENT,"macAddress":MAC,"access":access})
    }
    fn apply(&mut self, body: Value, now: OffsetDateTime) -> Result<(), StatusCode> {
        match body["action"].as_str() {
            Some("UNAUTHORIZE_GUEST_ACCESS") => *self = Self::default(),
            Some("AUTHORIZE_GUEST_ACCESS") => {
                let mut grant = json!({});
                let mut minutes = 120;
                for (field, lo, hi) in [
                    ("timeLimitMinutes", 1, 1_000_000),
                    ("dataUsageLimitMBytes", 1, 1_048_576),
                    ("rxRateLimitKbps", 2, 100_000),
                    ("txRateLimitKbps", 2, 100_000),
                ] {
                    if let Some(value) = body.get(field) {
                        let n = value
                            .as_i64()
                            .filter(|v| (lo..=hi).contains(v))
                            .ok_or(StatusCode::BAD_REQUEST)?;
                        if field == "timeLimitMinutes" {
                            minutes = n;
                        } else {
                            grant[field] = json!(n);
                        }
                    }
                }
                let until = now + time::Duration::minutes(minutes);
                grant["authorizedAt"] = json!(now.format(&Rfc3339).unwrap());
                grant["expiresAt"] = json!(until.format(&Rfc3339).unwrap());
                self.until = Some(until);
                self.grant = grant;
            }
            _ => return Err(StatusCode::BAD_REQUEST),
        }
        Ok(())
    }
}
async fn clients(
    State(s): State<Shared>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Reply {
    s.check(&headers)?;
    s.pause().await;
    let matched = query
        .get("filter")
        .is_none_or(|filter| filter == &format!("macAddress.eq('{MAC}')"));
    let data = if matched {
        vec![s.access.read().unwrap().detail(OffsetDateTime::now_utc())]
    } else {
        vec![]
    };
    Ok(Json(
        json!({"offset":0,"limit":100,"count":data.len(),"totalCount":data.len(),"data":data}),
    ))
}
async fn detail(State(s): State<Shared>, headers: HeaderMap) -> Reply {
    s.check(&headers)?;
    s.pause().await;
    Ok(Json(
        s.access.read().unwrap().detail(OffsetDateTime::now_utc()),
    ))
}
async fn action(State(s): State<Shared>, headers: HeaderMap, Json(body): Json<Value>) -> Reply {
    s.check(&headers)?;
    s.pause().await;
    s.access
        .write()
        .unwrap()
        .apply(body, OffsetDateTime::now_utc())
        .map_err(|status| {
            (
                status,
                Json(json!({"message":"Invalid guest action or limit"})),
            )
        })?;
    Ok(Json(json!({})))
}
pub(super) fn api(router: Router<Shared>) -> Router<Shared> {
    router
        .route(&format!("{SITE}/clients"), get(clients))
        .route(&format!("{SITE}/clients/{CLIENT}"), get(detail))
        .route(&format!("{SITE}/clients/{CLIENT}/actions"), post(action))
}

#[derive(Clone)]
struct TestBench {
    client: reqwest::Client,
    base: String,
    redirect: String,
}
impl TestBench {
    // All requests use this process's very own pinned fake HTTPS listener.
    async fn run(&self, body: Option<Value>) -> anyhow::Result<Value> {
        let url = format!("{}/clients", self.base);
        let mut lookup = reqwest::Url::parse(&url)?;
        lookup
            .query_pairs_mut()
            .append_pair("filter", &format!("macAddress.eq('{MAC}')"));
        let list = self
            .client
            .get(lookup)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        anyhow::ensure!(list["data"][0]["id"] == CLIENT);
        let device = format!("{url}/{CLIENT}");
        if let Some(payload) = body {
            self.client
                .post(format!("{device}/actions"))
                .json(&payload)
                .send()
                .await?
                .error_for_status()?;
        }
        Ok(self
            .client
            .get(device)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?)
    }
}

fn redirect_url(portal: Option<&str>, port: u16) -> anyhow::Result<String> {
    let mut url = match portal {
        Some(value) => reqwest::Url::parse(value)?,
        None => reqwest::Url::parse(&format!("http://127.0.0.1:{port}{LOCAL_PAGE}"))?,
    };
    anyhow::ensure!(matches!(url.scheme(),"http"|"https") && url.host_str()==Some("127.0.0.1") && url.username().is_empty() && url.password().is_none() && url.query().is_none() && url.fragment().is_none(),"test portals must use an absolute loopback URL on 127.0.0.1 without credentials, query or fragment");
    url.query_pairs_mut().extend_pairs([
        ("id", MAC),
        ("ap", AP),
        ("ssid", SSID),
        ("url", "http://example.org/"),
    ]);
    Ok(url.into())
}
async fn change(
    State(b): State<TestBench>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    if headers.get("x-demo-action").is_none_or(|v| v != "guest") {
        return Err(StatusCode::FORBIDDEN);
    }
    let command = match body.as_str() {
        Some("allow") => {
            json!({"action":"AUTHORIZE_GUEST_ACCESS","timeLimitMinutes":120,"dataUsageLimitMBytes":500})
        }
        Some("stop") => json!({"action":"UNAUTHORIZE_GUEST_ACCESS"}),
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    b.run(Some(command))
        .await
        .map(Json)
        .map_err(|_| StatusCode::BAD_GATEWAY)
}

// This action never accepts a URL or credentials from the browser.
async fn sample_voucher(
    State(b): State<TestBench>,
    headers: HeaderMap,
) -> Result<Json<String>, StatusCode> {
    if headers.get("x-demo-action").is_none_or(|v| v != "voucher") {
        return Err(StatusCode::FORBIDDEN);
    }
    let response = b
        .client
        .post(format!("{}/hotspot/vouchers", b.base))
        .json(
            &json!({"count":1,"authorizedGuestLimit":1,"timeLimitMinutes":120,"name":"Setup demo"}),
        )
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|_| StatusCode::BAD_GATEWAY)?
        .json::<Value>()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    response["vouchers"][0]["code"]
        .as_str()
        .map(|code| Json(code.to_owned()))
        .ok_or(StatusCode::BAD_GATEWAY)
}

pub(super) async fn serve(s: Shared, fingerprint: String, port: u16) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    let tls = unifi_voucher_proxy::tls::client_config(&unifi_voucher_proxy::config::TlsConfig {
        fingerprint_sha256: Some(vec![fingerprint]),
        ..Default::default()
    })?;
    let mut headers = HeaderMap::new();
    let mut key = axum::http::HeaderValue::from_str(&s.cfg.api_key)?;
    key.set_sensitive(true);
    headers.insert("x-api-key", key);
    let b = TestBench {
        base: format!("https://{}{SITE}", s.cfg.bind),
        client: reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .default_headers(headers)
            .timeout(std::time::Duration::from_secs(8))
            .tls_backend_preconfigured(tls)
            .build()?,
        redirect: redirect_url(s.cfg.portal_url.as_deref(), port)?,
    };
    let page = || async { Html(include_str!("guest.html")) };
    let app=Router::new().route("/",get(page)).route(LOCAL_PAGE,get(page))
        .route("/setup",get(||async {Html(include_str!("setup.html"))}))
        .route("/setup/voucher",post(sample_voucher))
        .route("/join",get(|State(b):State<TestBench>|async move{Redirect::temporary(&b.redirect)}))
        .route("/device",get(|State(b):State<TestBench>|async move{b.run(None).await.map(Json).map_err(|_|StatusCode::BAD_GATEWAY)}))
        .route("/device",post(change))
        .layer(axum::extract::DefaultBodyLimit::max(128))
        .layer(axum::middleware::from_fn(move |request:axum::extract::Request,next:axum::middleware::Next|async move{
            if request.headers().get("host").and_then(|v|v.to_str().ok())!=Some(format!("127.0.0.1:{port}").as_str()){return Err(StatusCode::FORBIDDEN);}
            let mut response=next.run(request).await;
            response.headers_mut().insert("cache-control","no-store".parse().unwrap());
            response.headers_mut().insert("content-security-policy","default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'".parse().unwrap());
            Ok(response)
        }))
        .with_state(b);
    println!("Portal simulation: http://127.0.0.1:{port}/");
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_authorization_expires_and_revokes() {
        let mut a = Access::default();
        let now = OffsetDateTime::now_utc();
        assert!(a
            .apply(
                json!({"action":"AUTHORIZE_GUEST_ACCESS","timeLimitMinutes":0}),
                now
            )
            .is_err());
        a.apply(json!({"action":"AUTHORIZE_GUEST_ACCESS","timeLimitMinutes":2,"dataUsageLimitMBytes":500}),now).unwrap();
        assert_eq!(
            a.detail(now)["access"]["authorization"]["dataUsageLimitMBytes"],
            500
        );
        assert_eq!(
            a.detail(now + time::Duration::minutes(2))["access"]["authorized"],
            false
        );
        a.apply(json!({"action":"UNAUTHORIZE_GUEST_ACCESS"}), now)
            .unwrap();
        assert_eq!(a.detail(now)["access"]["authorized"], false);
    }
    #[test]
    fn redirects_only_to_local_test_pages() {
        assert!(redirect_url(Some("https://example.org/"), 1234).is_err());
        let target =
            reqwest::Url::parse(&redirect_url(Some("http://127.0.0.1:8000/wifi"), 1234).unwrap())
                .unwrap();
        let params = target.query_pairs().collect::<HashMap<_, _>>();
        assert_eq!(params["id"], MAC);
        assert_eq!(params["ssid"], SSID);
    }
}
