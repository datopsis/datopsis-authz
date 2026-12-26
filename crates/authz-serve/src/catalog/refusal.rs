//! Fixed diagnostics only. Neither error text, JWT bytes nor upstream bodies
//! can become an audit code. Changes here must not change refusal decisions.
use anyhow::{Context, Result};
use axum::http::HeaderMap;
use jsonwebtoken::errors::{Error, ErrorKind};

macro_rules! codes {
    ($($variant:ident => $text:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(super) enum Code { $($variant),+ }
        impl Code {
            pub(super) fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }
        }
        impl std::fmt::Display for Code {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
        impl std::error::Error for Code {}
        #[cfg(test)]
        const ALL: &[Code] = &[$(Code::$variant),+];
    }
}
codes! {
    Saturated => "catalog_saturated",
    PathInvalid => "path_invalid",
    PathSegment => "path_segment_invalid",
    PathEncoding => "path_encoding_ambiguous",
    Noncatalog => "noncatalog_api",
    WarehouseUuid => "warehouse_uuid_required",
    RouteDisallowed => "method_route_disallowed",
    QueryDisallowed => "query_disallowed",
    AuthorizationMissing => "authorization_missing",
    AuthorizationAmbiguous => "authorization_ambiguous",
    AuthorizationEncoding => "authorization_encoding",
    AuthorizationScheme => "authorization_scheme",
    TokenOversized => "token_oversized",
    IdentityOverride => "identity_override",
    TokenMalformed => "token_malformed",
    TokenAlgorithm => "token_algorithm",
    KidMissing => "kid_missing",
    KidUnknown => "kid_unknown",
    SigningKeyInvalid => "signing_key_invalid",
    TokenSignature => "token_signature",
    TokenIssuer => "token_issuer",
    TokenAudience => "token_audience",
    TokenExpired => "token_expired",
    TokenNotYetValid => "token_not_yet_valid",
    TokenClaimMissing => "token_claim_missing",
    TokenInvalid => "token_invalid",
    TokenThrottled => "token_refresh_throttled",
    JwksUnavailable => "jwks_unavailable",
    JwksRedirect => "jwks_redirect",
    JwksOversized => "jwks_oversized",
    JwksRefused => "jwks_refused",
    JwksMalformed => "jwks_malformed",
    ClientConflicting => "client_binding_conflicting",
    ClientMissing => "client_binding_missing",
    ClientUnrecognized => "client_binding_unrecognized",
    RequestTimeout => "request_timeout",
    BodyTooLarge => "body_too_large",
    BodyRead => "body_read_failed",
    BodyJson => "body_json_invalid",
    RequestFailed => "request_failed",
}

pub(super) fn from_error(error: &anyhow::Error) -> Code {
    error
        .downcast_ref::<Code>()
        .copied()
        .unwrap_or(Code::RequestFailed)
}
pub(super) fn jwks_error(error: anyhow::Error) -> anyhow::Error {
    let code = if error.downcast_ref::<serde_json::Error>().is_some() {
        Code::JwksMalformed
    } else {
        match error.to_string().as_str() {
            "upstream redirect refused" => Code::JwksRedirect,
            "oversized upstream response" => Code::JwksOversized,
            "upstream refused" => Code::JwksRefused,
            _ => Code::JwksUnavailable,
        }
    };
    error.context(code)
}
pub(super) fn body_error(error: axum::Error) -> anyhow::Error {
    let error = anyhow::Error::new(error);
    let code = if error
        .chain()
        .any(|cause| cause.to_string() == "length limit exceeded")
    {
        Code::BodyTooLarge
    } else {
        Code::BodyRead
    };
    error.context(code)
}
pub(super) fn route_error(error: anyhow::Error) -> anyhow::Error {
    let code = match error.to_string().as_str() {
        "invalid path" => Code::PathInvalid,
        "invalid path segment" => Code::PathSegment,
        "ambiguous encoding" => Code::PathEncoding,
        "noncatalog API" => Code::Noncatalog,
        "warehouse UUID required" => Code::WarehouseUuid,
        "unknown catalog method/route" => Code::RouteDisallowed,
        _ => Code::RequestFailed,
    };
    error.context(code)
}
pub(super) fn jwt_code(error: &Error) -> Code {
    match error.kind() {
        ErrorKind::InvalidSignature => Code::TokenSignature,
        ErrorKind::InvalidIssuer => Code::TokenIssuer,
        ErrorKind::InvalidAudience => Code::TokenAudience,
        ErrorKind::ExpiredSignature => Code::TokenExpired,
        ErrorKind::ImmatureSignature => Code::TokenNotYetValid,
        ErrorKind::MissingRequiredClaim(_) => Code::TokenClaimMissing,
        ErrorKind::InvalidAlgorithm => Code::TokenAlgorithm,
        // InvalidToken, JSON/base64/UTF8 and claim-shape failures.
        _ => Code::TokenInvalid,
    }
}
pub(super) fn bearer(headers: &HeaderMap) -> Result<&str> {
    let value = headers
        .get("authorization")
        .context(Code::AuthorizationMissing)?;
    let value = value.to_str().context(Code::AuthorizationEncoding)?;
    let token = value
        .strip_prefix("Bearer ")
        .context(Code::AuthorizationScheme)?;
    anyhow::ensure!(token.len() <= 16384, Code::TokenOversized);
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn gateway(jwks: &str) -> super::super::Gateway {
        use super::super::*;
        Gateway {
            cfg: serde_json::from_value(serde_json::json!({
                "upstream":"http://unused", "public_base":"http://unused", "authz":"http://unused",
                "jwks":jwks,"issuer":"issuer","audiences":["catalog"],
                "storage_endpoint":"https://storage.test","storage_region":"local","storage_path_style_access":true,
                "warehouses":{},"clients":[{"subject":"alice","client":"client","team":"team","group":null}]
            })).unwrap(),
            http: reqwest::Client::new(), upstream_http: reqwest::Client::new(),
            db: crate::database::Database(sqlx_postgres::PgPoolOptions::new().connect_lazy("postgres://unused/unused").unwrap()),
            decision_key: String::new(), clock_path: String::new(),
            clock_key: jsonwebtoken::DecodingKey::from_secret(b"unused"),
            limit: tokio::sync::Semaphore::new(1),
        }
    }
    fn headers(token: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("authorization", format!("Bearer {token}").parse().unwrap());
        h
    }
    #[tokio::test]
    async fn header_and_route_checks_report_each_actual_refusal() {
        use super::super::{Admission, routes};
        let g = gateway("http://unused");
        let mut cases = vec![
            (HeaderMap::new(), Code::AuthorizationMissing),
            (headers("private"), Code::TokenMalformed),
        ];
        let mut h = headers("private");
        h.append("authorization", "Bearer other".parse().unwrap());
        cases.push((h, Code::AuthorizationAmbiguous));
        let mut h = headers("private");
        h.insert("x-team", "private".parse().unwrap());
        cases.push((h, Code::IdentityOverride));
        let mut h = HeaderMap::new();
        h.insert(
            "authorization",
            axum::http::HeaderValue::from_bytes(b"Bearer \xff").unwrap(),
        );
        cases.push((h, Code::AuthorizationEncoding));
        let mut h = headers("private");
        h.insert("authorization", "Basic private".parse().unwrap());
        cases.push((h, Code::AuthorizationScheme));
        cases.push((headers(&"x".repeat(16385)), Code::TokenOversized));
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
        for (header, expected) in [
            (serde_json::json!({"alg":"HS256"}), Code::TokenAlgorithm),
            (serde_json::json!({"alg":"RS256"}), Code::KidMissing),
        ] {
            cases.push((
                headers(&format!("{}.e30.AA", B64.encode(header.to_string()))),
                expected,
            ));
        }
        for (h, code) in cases {
            assert_eq!(from_error(&g.identity(&h).await.err().unwrap()), code);
        }
        let w = "00000000-0000-0000-0000-000000000001";
        for (method, path, code) in [
            ("GET", "/catalog/v1/x?", Code::PathInvalid),
            ("GET", "/catalog/v1//x", Code::PathSegment),
            ("GET", "/catalog/v1/%61/x", Code::PathEncoding),
            ("GET", "/other/v1/config", Code::Noncatalog),
            ("GET", "/catalog/v1/wrong/namespaces", Code::WarehouseUuid),
            (
                "PATCH",
                &format!("/catalog/v1/{w}/namespaces"),
                Code::RouteDisallowed,
            ),
        ] {
            assert_eq!(
                from_error(&route_error(routes::classify(method, path).unwrap_err())),
                code
            );
        }
        let slot = std::sync::Mutex::new(Admission::default());
        let request = axum::http::Request::builder()
            .uri(format!("/catalog/v1/{w}/namespaces?q=x"))
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(
            from_error(&g.execute(request, &slot).await.err().unwrap()),
            Code::QueryDisallowed
        );
        let _permit = g.limit.acquire().await.unwrap();
        let request = axum::http::Request::builder()
            .uri("/catalog/v1/config")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(
            from_error(&g.execute(request, &slot).await.err().unwrap()),
            Code::Saturated
        );
        assert!(super::super::admitted(&slot).principal.is_none());
    }
    #[tokio::test]
    async fn body_limit_and_stream_failure_have_distinct_codes() {
        let error = axum::body::to_bytes(axum::body::Body::from("private"), 1)
            .await
            .unwrap_err();
        assert_eq!(from_error(&body_error(error)), Code::BodyTooLarge);
        assert_eq!(
            from_error(&body_error(axum::Error::new(std::io::Error::other(
                "private"
            )))),
            Code::BodyRead
        );
        assert_eq!(
            from_error(
                &super::super::json::parse(b"{private")
                    .unwrap_err()
                    .context(Code::BodyJson)
            ),
            Code::BodyJson
        );
    }
    #[tokio::test]
    async fn jwt_jwks_binding_and_cached_refusals_are_specific() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
        use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
        use serde_json::json;
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        // Ephemeral unit-test key; no stored private key or external service.
        let key = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .unwrap();
        assert!(key.status.success());
        let mut modulus = Command::new("openssl")
            .args(["rsa", "-modulus", "-noout"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        modulus
            .stdin
            .take()
            .unwrap()
            .write_all(&key.stdout)
            .unwrap();
        let output = modulus.wait_with_output().unwrap();
        assert!(output.status.success());
        let hex = String::from_utf8(output.stdout).unwrap();
        let hex = hex.trim().strip_prefix("Modulus=").unwrap();
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let jwks = json!({"keys":[{"kty":"RSA","kid":"key","n":B64.encode(bytes),"e":"AQAB"}]});
        let key = EncodingKey::from_rsa_pem(&key.stdout).unwrap();
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("key".into());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let valid =
            json!({"iss":"issuer","aud":"catalog","sub":"alice","azp":"client","exp":now+3600});
        let state = std::sync::Arc::new(std::sync::Mutex::new((
            axum::http::StatusCode::OK,
            jwks.to_string(),
        )));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/jwks", listener.local_addr().unwrap());
        let response = state.clone();
        let router = axum::Router::new().route(
            "/jwks",
            axum::routing::get(move || {
                let response = response.lock().unwrap().clone();
                async move { response }
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let g = gateway(&url);
        // Distinct endpoint strings isolate the existing global precheck cache;
        // no test resets or widens its throttle.
        for (index, (field, value, code)) in [
            ("iss", json!("wrong"), Code::TokenIssuer),
            ("aud", json!("wrong"), Code::TokenAudience),
            ("exp", json!(now - 10), Code::TokenExpired),
            ("nbf", json!(now + 600), Code::TokenNotYetValid),
            ("aud", json!(null), Code::TokenClaimMissing),
            ("sub", json!(123), Code::TokenInvalid),
            ("client_id", json!("other"), Code::ClientConflicting),
            ("azp", json!(null), Code::ClientMissing),
            ("azp", json!("wrong"), Code::ClientUnrecognized),
        ]
        .into_iter()
        .enumerate()
        {
            let g = gateway(&format!("{url}?case={index}"));
            let mut claims = valid.clone();
            claims[field] = value;
            let token = encode(&header, &claims, &key).unwrap();
            assert_eq!(
                from_error(&g.identity(&headers(&token)).await.err().unwrap()),
                code
            );
            // Same claim/binding failure with a cached key (where reachable).
            if code != Code::ClientConflicting && code != Code::ClientMissing {
                crate::gateway::remember_jwks(
                    &g.cfg.jwks,
                    &serde_json::from_value(jwks.clone()).unwrap(),
                    std::time::Instant::now(),
                );
                let expected = if code == Code::ClientMissing {
                    Code::ClientUnrecognized
                } else {
                    code
                };
                assert_eq!(
                    from_error(&g.identity(&headers(&token)).await.err().unwrap()),
                    expected
                );
            }
        }
        let token = encode(&header, &valid, &key).unwrap();
        assert!(g.identity(&headers(&token)).await.is_ok());
        let mut unknown = header.clone();
        unknown.kid = Some("unknown".into());
        let unknown = encode(&unknown, &valid, &key).unwrap();
        let g2 = gateway(&format!("{url}?unknown"));
        assert_eq!(
            from_error(&g2.identity(&headers(&unknown)).await.err().unwrap()),
            Code::KidUnknown
        );
        assert_eq!(
            from_error(&g2.identity(&headers(&unknown)).await.err().unwrap()),
            Code::TokenThrottled
        );
        let parts: Vec<_> = token.split('.').collect();
        let signature = format!("{}.{}.{}", parts[0], parts[1], B64.encode(vec![0u8; 256]));
        assert_eq!(
            from_error(
                &gateway(&format!("{url}?signature"))
                    .identity(&headers(&signature))
                    .await
                    .err()
                    .unwrap()
            ),
            Code::TokenSignature
        );
        for (index, body, code) in [
            (0, "{}", Code::JwksMalformed),
            (
                1,
                r#"{"keys":[{"kty":"RSA","kid":"key","n":"!","e":"!"}]}"#,
                Code::SigningKeyInvalid,
            ),
        ] {
            *state.lock().unwrap() = (axum::http::StatusCode::OK, body.into());
            assert_eq!(
                from_error(
                    &gateway(&format!("{url}?body={index}"))
                        .identity(&headers(&token))
                        .await
                        .err()
                        .unwrap()
                ),
                code
            );
        }
        *state.lock().unwrap() = (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "private upstream".into(),
        );
        assert_eq!(
            from_error(
                &gateway(&format!("{url}?unavailable"))
                    .identity(&headers(&token))
                    .await
                    .err()
                    .unwrap()
            ),
            Code::JwksRefused
        );
        for (index, status, body, code) in [
            (
                0,
                axum::http::StatusCode::FOUND,
                String::new(),
                Code::JwksRedirect,
            ),
            (
                1,
                axum::http::StatusCode::OK,
                "private invalid JSON".into(),
                Code::JwksMalformed,
            ),
            (
                2,
                axum::http::StatusCode::OK,
                "x".repeat(super::super::LIMIT + 1),
                Code::JwksOversized,
            ),
        ] {
            *state.lock().unwrap() = (status, body);
            assert_eq!(
                from_error(
                    &gateway(&format!("{url}?transport={index}"))
                        .identity(&headers(&token))
                        .await
                        .err()
                        .unwrap()
                ),
                code
            );
        }
        server.abort();
        let _ = server.await;
        assert_eq!(
            from_error(
                &gateway(&format!("{url}?closed"))
                    .identity(&headers(&token))
                    .await
                    .err()
                    .unwrap()
            ),
            Code::JwksUnavailable
        );
    }
    #[test]
    fn every_code_is_fixed_and_survives_context_without_copying_error_data() {
        let mut unique = std::collections::BTreeSet::new();
        for &code in ALL {
            assert!(unique.insert(code.as_str()));
            let error = anyhow::anyhow!("private JWT / upstream body")
                .context(code)
                .context("outer");
            assert_eq!(from_error(&error), code);
            let data = serde_json::json!({"refusal_code":from_error(&error).as_str()}).to_string();
            assert!(!data.contains("private"));
        }
        assert_eq!(
            from_error(&anyhow::anyhow!("token_expired")),
            Code::RequestFailed
        );
    }
    #[test]
    fn jwt_failure_kinds_are_specific() {
        for (kind, code) in [
            (ErrorKind::InvalidSignature, Code::TokenSignature),
            (ErrorKind::InvalidIssuer, Code::TokenIssuer),
            (ErrorKind::InvalidAudience, Code::TokenAudience),
            (ErrorKind::ExpiredSignature, Code::TokenExpired),
            (ErrorKind::ImmatureSignature, Code::TokenNotYetValid),
            (
                ErrorKind::MissingRequiredClaim("sub".into()),
                Code::TokenClaimMissing,
            ),
            (ErrorKind::InvalidAlgorithm, Code::TokenAlgorithm),
            (ErrorKind::InvalidToken, Code::TokenInvalid),
        ] {
            assert_eq!(jwt_code(&kind.into()), code);
        }
    }
    #[test]
    fn bearer_acceptance_is_identical_to_original_predicate() {
        for value in [
            "Bearer abc",
            "Bearer ",
            "bearer abc",
            "Basic abc",
            "Bearer a,b",
            &format!("Bearer {}", "x".repeat(16385)),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("authorization", value.parse().unwrap());
            let original = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .filter(|v| v.len() <= 16384);
            assert_eq!(bearer(&headers).ok(), original);
        }
    }
}
