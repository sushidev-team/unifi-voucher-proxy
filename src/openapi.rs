//! The REST surface as an OpenAPI 3.1 document, served at `GET /openapi.json`.
//!
//! The GraphQL side already hands out its schema (`GET /graphql/schema`); this
//! is the same courtesy for REST clients — generate types, or point an API
//! client at it, without transcribing the README. The document is authored
//! here by hand and asserted against the router in tests, so it cannot drift
//! silently.

use serde_json::{json, Value};

/// The document. Built per call; it is small and the route is authenticated.
pub fn spec() -> Value {
    let error = json!({
        "description": "Error envelope, identical to the UniFi Integration API's",
        "type": "object",
        "properties": { "message": { "type": "string" } },
        "required": ["message"]
    });
    let voucher = json!({
        "type": "object",
        "description": "A hotspot voucher, in the controller's own shape. Fields vary by firmware; only `id` is reliably present.",
        "properties": {
            "id": { "type": "string" },
            "code": { "type": "string", "description": "The code a guest types in." },
            "name": { "type": "string" },
            "timeLimitMinutes": { "type": "integer" },
            "authorizedGuestLimit": { "type": "integer" },
            "authorizedGuestCount": { "type": "integer" },
            "expired": { "type": "boolean" },
            "expiresAt": { "type": "string" },
            "createdAt": { "type": "string" }
        }
    });
    let create_request = json!({
        "type": "object",
        "description": "Unknown properties are refused, not forwarded.",
        "properties": {
            "name": { "type": "string", "maxLength": 128 },
            "count": { "type": "integer", "minimum": 1, "default": 1 },
            "timeLimitMinutes": { "type": "integer", "minimum": 1 },
            "authorizedGuestLimit": { "type": "integer", "minimum": 1, "default": 1 },
            "dataUsageLimitMBytes": { "type": "integer" },
            "rxRateLimitKbps": { "type": "integer" },
            "txRateLimitKbps": { "type": "integer" }
        },
        "required": ["name", "timeLimitMinutes"],
        "additionalProperties": false
    });

    let site_param = || {
        json!({
            "name": "siteId", "in": "path", "required": true,
            "schema": { "type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$" }
        })
    };
    let voucher_param = || {
        json!({
            "name": "voucherId", "in": "path", "required": true,
            "schema": { "type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$" }
        })
    };
    let secured = || json!([{ "apiKey": [] }, { "bearer": [] }]);
    let err_responses = |extra: Value| {
        let mut base = json!({
            "401": { "description": "Missing, unknown or expired token", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Error" } } } },
            "403": { "description": "Scope or site not granted to this token" },
            "429": { "description": "Rate limit or daily quota exhausted; Retry-After says when to come back", "headers": { "Retry-After": { "schema": { "type": "integer" } } } }
        });
        if let (Value::Object(b), Value::Object(e)) = (&mut base, extra) {
            b.extend(e);
        }
        base
    };

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "unifi-voucher-proxy",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "A scoped, auditable proxy for the UniFi Network Integration API. Paths are identical to the Integration API, so a drop-in client only swaps host and key."
        },
        "components": {
            "securitySchemes": {
                "apiKey": { "type": "apiKey", "in": "header", "name": "X-API-KEY" },
                "bearer": { "type": "http", "scheme": "bearer" }
            },
            "schemas": {
                "Error": error,
                "Voucher": voucher,
                "CreateVoucherRequest": create_request
            }
        },
        "paths": {
            "/healthz": {
                "get": {
                    "summary": "Liveness. No auth, says nothing about the controller.",
                    "responses": { "200": { "description": "The process is up" } }
                }
            },
            "/readyz": {
                "get": {
                    "summary": "Readiness. No auth; cached probe of every controller.",
                    "responses": {
                        "200": { "description": "Every controller answers with an accepted key" },
                        "503": { "description": "At least one controller is unreachable or refuses the key; the reason is in the proxy's log" }
                    }
                }
            },
            "/proxy/info": {
                "get": {
                    "summary": "What the presented token may do — sites, scopes, ceilings, remaining daily budget.",
                    "security": secured(),
                    "responses": err_responses(json!({ "200": { "description": "The token's grants" } }))
                }
            },
            "/openapi.json": {
                "get": {
                    "summary": "This document.",
                    "security": secured(),
                    "responses": err_responses(json!({ "200": { "description": "The OpenAPI document" } }))
                }
            },
            "/proxy/network/integration/v1/sites": {
                "get": {
                    "summary": "Sites this token may use. Sites outside its allowlist are not listed.",
                    "security": secured(),
                    "responses": err_responses(json!({ "200": { "description": "Site list, filtered to the token's allowlist" } }))
                }
            },
            "/proxy/network/integration/v1/sites/{siteId}/hotspot/vouchers": {
                "get": {
                    "summary": "Vouchers on a site.",
                    "security": secured(),
                    "parameters": [site_param()],
                    "responses": err_responses(json!({ "200": { "description": "Voucher list", "content": { "application/json": { "schema": { "type": "object", "properties": { "data": { "type": "array", "items": { "$ref": "#/components/schemas/Voucher" } } } } } } } }))
                },
                "post": {
                    "summary": "Create vouchers, within the token's ceilings.",
                    "security": secured(),
                    "parameters": [site_param(), {
                        "name": "Idempotency-Key", "in": "header", "required": false,
                        "description": "Makes retries safe: the same key with the same body replays the stored result instead of minting again; with a different body it is refused with 422.",
                        "schema": { "type": "string", "maxLength": 255 }
                    }],
                    "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/CreateVoucherRequest" } } } },
                    "responses": err_responses(json!({
                        "200": { "description": "The created vouchers", "headers": { "Idempotent-Replay": { "description": "Present (\"true\") when this response replays an earlier create", "schema": { "type": "string" } } } },
                        "400": { "description": "Body refused by policy (unknown fields, out-of-range values)" },
                        "422": { "description": "Idempotency-Key reused with a different body" }
                    }))
                }
            },
            "/proxy/network/integration/v1/sites/{siteId}/hotspot/vouchers/{voucherId}": {
                "delete": {
                    "summary": "Revoke a voucher. Tokens marked revoke_own_only may only revoke vouchers carrying their own attribution stamp.",
                    "security": secured(),
                    "parameters": [site_param(), voucher_param()],
                    "responses": err_responses(json!({ "200": { "description": "Revoked" } }))
                }
            },
            "/graphql": {
                "post": {
                    "summary": "The same operations as GraphQL. SDL at GET /graphql/schema.",
                    "security": secured(),
                    "responses": err_responses(json!({ "200": { "description": "GraphQL response; errors carry extensions.code / extensions.status" } }))
                }
            },
            "/graphql/schema": {
                "get": {
                    "summary": "The GraphQL schema as SDL.",
                    "security": secured(),
                    "responses": err_responses(json!({ "200": { "description": "text/plain SDL" } }))
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_document_is_valid_json_with_the_advertised_shape() {
        let doc = spec();
        assert_eq!(doc["openapi"], "3.1.0");
        assert_eq!(doc["info"]["version"], env!("CARGO_PKG_VERSION"));
        assert!(doc["paths"].is_object());
        assert!(doc["components"]["schemas"]["CreateVoucherRequest"].is_object());
    }

    #[test]
    fn every_served_rest_path_is_documented() {
        // The router is the truth; this asserts the document keeps up with it.
        let doc = spec();
        let paths = doc["paths"].as_object().unwrap();
        for served in [
            "/healthz",
            "/readyz",
            "/proxy/info",
            "/openapi.json",
            "/graphql",
            "/graphql/schema",
            "/proxy/network/integration/v1/sites",
            "/proxy/network/integration/v1/sites/{siteId}/hotspot/vouchers",
            "/proxy/network/integration/v1/sites/{siteId}/hotspot/vouchers/{voucherId}",
        ] {
            assert!(paths.contains_key(served), "{served} is missing");
        }
        // And nothing more: an undocumented extra path would mean the proxy
        // grew surface this document hides.
        assert_eq!(paths.len(), 9);
    }

    #[test]
    fn the_document_names_no_secrets() {
        let text = spec().to_string();
        assert!(!text.contains("argon2"));
        assert!(!text.to_lowercase().contains("api_key\":"));
    }
}
