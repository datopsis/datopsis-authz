//! Catalog credential choke point. A denial never contains upstream bytes.
mod clock;
pub(crate) mod json;
mod provider;
mod refusal;
mod routes;
use crate::database::Database;
use anyhow::{Context, Result, ensure};
use authz_core::{Check, Resource, Store, Verdict, catalog::Classification};
use axum::{
    Router,
    body::to_bytes,
    extract::{Request as HttpRequest, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use provider::{CredentialProvider, LakekeeperVended, Scope};
use routes::Route;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx_core::query::query;
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
const LIMIT: usize = 8 * 1024 * 1024;
// Never copy arbitrary errors (which may carry upstream data) into diagnostics.
fn issuance_refusal_code(error: &anyhow::Error) -> &'static str {
    const CODES: &[(&str, &str)] = &[
        ("clock evidence validation failed", "clock_evidence"),
        ("live membership lookup failed", "live_membership"),
        ("credential acquisition failed", "credential_provider"),
        ("unclassified table", "unclassified_table"),
        ("location not owned by table UUID", "unowned_location"),
        ("protected direct table", "protected_direct_table"),
        ("data permission denied", "data_permission"),
        ("wrong or revoked team", "team_membership"),
        ("unsafe storage profile", "storage_profile"),
        ("unqualified storage endpoint", "profile_endpoint"),
        ("credential endpoint mismatch", "credential_endpoint"),
        ("credential region mismatch", "credential_region"),
        ("credential path style mismatch", "credential_path_style"),
        (
            "unknown credential config field",
            "unknown_credential_config",
        ),
        (
            "unknown credential response field",
            "unknown_credential_response",
        ),
        ("unknown credential entry field", "unknown_credential_entry"),
        ("missing storage credentials", "missing_credentials"),
        ("credential prefix mismatch", "credential_prefix"),
        ("invalid credential lifetime", "credential_lifetime"),
        ("expiration disagreement", "credential_expiration"),
        ("session policy scope mismatch", "credential_policy"),
        ("credential forms disagree", "credential_forms"),
        ("invalid storage config", "credential_config"),
        ("external metadata location", "metadata_location"),
        ("external or unknown file location", "metadata_location"),
        ("unknown file location format", "metadata_location"),
        ("stale live authorization", "stale_authorization"),
        ("policy changed during acquisition", "policy_changed"),
        ("issuance delivery deadline", "delivery_deadline"),
        // Every reachable step after preflight has its own fixed code (review G3).
        ("catalog identity changed", "catalog_identity_changed"),
        ("catalog re-read timed out", "catalog_reread_timeout"),
        ("catalog re-read unavailable", "catalog_reread_unavailable"),
        ("live membership recheck failed", "live_membership_recheck"),
        (
            "final clock evidence validation failed",
            "final_clock_evidence",
        ),
        ("scope changed", "scope_changed"),
        ("expired identity or credential", "expired_before_release"),
        ("inconsistent classification state", "classification_state"),
        ("warehouse not owned", "unowned_warehouse"),
        ("invalid table UUID", "table_uuid"),
        ("missing canonical table UUID", "table_uuid"),
        ("missing table root", "table_root"),
        ("missing binding", "unclassified_table"),
        ("authorization state unavailable", "authorization_state"),
        (
            "authorization evaluation failed",
            "authorization_evaluation",
        ),
        ("issuance ledger write failed", "issuance_ledger"),
        (
            "new table remains keyless until server binding",
            "create_keyless",
        ),
        ("system clock unavailable", "system_clock"),
    ];
    // Transport/clock causes shared by several steps: used only when no step
    // context identifies where they happened.
    const GENERIC: &[(&str, &str)] = &[
        ("upstream refused", "upstream_refused"),
        ("oversized upstream response", "upstream_oversized"),
        ("upstream redirect refused", "upstream_redirect"),
        ("unhealthy clock", "clock_unhealthy"),
        ("clock validity", "clock_validity"),
        ("clock observations missing", "clock_observations"),
        ("missing clock node", "clock_observations"),
        ("clock binding", "clock_binding"),
        ("clock evidence ID", "clock_evidence_id"),
        ("oversized clock evidence", "clock_oversized"),
    ];
    let innermost = |table: &[(&'static str, &'static str)]| {
        error
            .chain()
            .filter_map(|cause| {
                let message = cause.to_string();
                table
                    .iter()
                    .find(|(text, _)| *text == message)
                    .map(|(_, code)| *code)
            })
            .last()
    };
    innermost(CODES)
        .or_else(|| innermost(GENERIC))
        .unwrap_or("issuance_failed")
}
fn timed_out(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<reqwest::Error>()
            .is_some_and(reqwest::Error::is_timeout)
    })
}
/// Per-request admission state shared with the handler so a refusal of a
/// verified caller is always audited under that principal (review G2).
#[derive(Default)]
struct Admission {
    principal: Option<String>,
    audited: bool,
}
fn admitted(slot: &std::sync::Mutex<Admission>) -> std::sync::MutexGuard<'_, Admission> {
    slot.lock().unwrap_or_else(|e| e.into_inner())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    upstream: String,
    public_base: String,
    authz: String,
    jwks: String,
    issuer: String,
    audiences: Vec<String>,
    storage_endpoint: String,
    storage_region: String,
    storage_path_style_access: bool,
    warehouses: BTreeMap<String, Warehouse>,
    clients: Vec<Client>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Warehouse {
    project: String,
    name: String,
    uuid: String,
    root: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Client {
    subject: String,
    client: String,
    team: String,
    group: Option<String>,
    #[serde(default)]
    enforcing: bool,
}
#[derive(Deserialize)]
struct Claims {
    sub: String,
    exp: u64,
    azp: Option<String>,
    client_id: Option<String>,
}
// No Debug/Serialize: token must never reach logs or audit.
struct Identity {
    principal: String,
    client: String,
    team: String,
    enforcing: bool,
    token: String,
    exp: u64,
    group: Option<String>,
}
struct Gateway {
    cfg: Config,
    http: reqwest::Client,
    upstream_http: reqwest::Client,
    db: Database,
    decision_key: String,
    clock_path: String,
    clock_key: DecodingKey,
    limit: tokio::sync::Semaphore,
}
fn fingerprint(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"datopsis:catalog-issuance:access-key-id:v1\0");
    hash.update(bytes);
    format!("{:x}", hash.finalize())
}
fn token_payload(token: &str) -> Result<Value> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let parts: Vec<_> = token.split('.').collect();
    ensure!(
        parts.len() == 3 && !parts[0].is_empty() && !parts[2].is_empty(),
        "invalid STS token"
    );
    json::parse(&URL_SAFE_NO_PAD.decode(parts[1])?)
}
fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
fn https(url: &str) -> Result<()> {
    let u = reqwest::Url::parse(url)?;
    ensure!(
        u.scheme() == "https"
            && u.host_str().is_some()
            && u.username().is_empty()
            && u.password().is_none()
            && u.query().is_none()
            && u.fragment().is_none(),
        "HTTPS endpoint required"
    );
    Ok(())
}
fn config_path(warehouse: &str, record: &Warehouse) -> Result<String> {
    ensure!(record.uuid == warehouse, "warehouse identity mismatch");
    let project = &record.project;
    let name = &record.name;
    ensure!(
        authz_core::catalog::uuid(project) && !name.is_empty() && !name.contains('/'),
        "invalid warehouse identity"
    );
    // Lakekeeper's config argument is project UUID/name, not warehouse UUID.
    // Only the reviewed static triple supplies it; no caller query is relayed.
    let mut url = reqwest::Url::parse("https://catalog.invalid/catalog/v1/config")?;
    url.query_pairs_mut()
        .append_pair("warehouse", &format!("{project}/{name}"));
    Ok(format!("{}?{}", url.path(), url.query().unwrap()))
}
impl Config {
    fn validate(&self) -> Result<()> {
        for url in [
            &self.upstream,
            &self.public_base,
            &self.authz,
            &self.jwks,
            &self.issuer,
            &self.storage_endpoint,
        ] {
            https(url)?;
        }
        ensure!(
            !self.audiences.is_empty()
                && self.audiences.iter().all(|s| !s.is_empty())
                && !self.clients.is_empty()
                && !self.warehouses.is_empty(),
            "missing catalog trust bindings"
        );
        ensure!(
            !self.storage_region.is_empty(),
            "missing reviewed storage region"
        );
        authz_core::validate_text(&self.storage_region, "storage region")?;
        let mut identities = std::collections::BTreeSet::new();
        for c in &self.clients {
            ensure!(
                crate::valid_subject(&c.subject)
                    && crate::valid_subject(&c.client)
                    && crate::valid_subject(&c.team)
                    && c.group.as_ref().is_none_or(|g| !g.is_empty())
                    && identities.insert((&c.subject, &c.client)),
                "invalid or duplicate client binding"
            );
            // Until D3 proves deployment isolation, protected vending stays off.
            if c.enforcing {
                ensure!(
                    self.clients.len() == 1 && c.client == "trino-catalog",
                    "enforcing listener is exclusive to the isolated connector"
                );
            }
        }
        for (w, r) in &self.warehouses {
            ensure!(
                authz_core::catalog::uuid(w) && authz_core::catalog::root(&r.root),
                "invalid owned warehouse"
            );
            config_path(w, r)?;
        }
        Ok(())
    }
}
impl Gateway {
    async fn bytes(&self, mut response: reqwest::Response) -> Result<(StatusCode, Value)> {
        let status = response.status();
        ensure!(!status.is_redirection(), "upstream redirect refused");
        ensure!(
            response.content_length().is_none_or(|n| n <= LIMIT as u64),
            "oversized upstream response"
        );
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                bytes.len() + chunk.len() <= LIMIT,
                "oversized upstream response"
            );
            bytes.extend_from_slice(&chunk);
        }
        // Error text/headers from Lakekeeper never reach public responses.
        ensure!(status.is_success(), "upstream refused");
        Ok((
            status,
            if bytes.is_empty() {
                Value::Null
            } else {
                json::parse(&bytes)?
            },
        ))
    }
    async fn get(&self, url: &str, token: Option<&str>) -> Result<Value> {
        let mut req = self.http.get(url);
        if let Some(t) = token {
            req = req.bearer_auth(t)
        }
        Ok(self.bytes(req.send().await?).await?.1)
    }
    async fn upstream(
        &self,
        method: &str,
        path: &str,
        token: &str,
        body: Option<&Value>,
        delegation: &str,
    ) -> Result<(StatusCode, Value)> {
        let mut req = self
            .upstream_http
            .request(
                method.parse()?,
                format!("{}{path}", self.cfg.upstream.trim_end_matches('/')),
            )
            .bearer_auth(token)
            .header("X-Iceberg-Access-Delegation", delegation);
        if let Some(b) = body {
            req = req.json(b)
        }
        let response = req.send().await?;
        if response.status() == StatusCode::NOT_FOUND {
            // Preserve only the status; never parse/forward an upstream error body.
            return Ok((StatusCode::NOT_FOUND, Value::Null));
        }
        self.bytes(response).await
    }
    async fn identity(&self, headers: &axum::http::HeaderMap) -> Result<Identity> {
        ensure!(
            headers.get_all("authorization").iter().count() <= 1,
            refusal::Code::AuthorizationAmbiguous
        );
        ensure!(
            headers.contains_key("authorization"),
            refusal::Code::AuthorizationMissing
        );
        for name in [
            "x-forwarded-user",
            "x-auth-request-user",
            "x-client",
            "x-principal",
            "x-team",
            "x-lakekeeper-actor",
        ] {
            ensure!(!headers.contains_key(name), refusal::Code::IdentityOverride);
        }
        let token = refusal::bearer(headers)?;
        let header = decode_header(token).context(refusal::Code::TokenMalformed)?;
        ensure!(
            header.alg == Algorithm::RS256,
            refusal::Code::TokenAlgorithm
        );
        let mut v = Validation::new(Algorithm::RS256);
        v.leeway = 0;
        v.validate_nbf = true;
        v.set_issuer(&[&self.cfg.issuer]);
        v.set_audience(&self.cfg.audiences);
        v.set_required_spec_claims(&["sub", "iss", "aud", "exp"]);
        let kid = header.kid.as_deref().context(refusal::Code::KidMissing)?;
        let cached_code = std::cell::Cell::new(refusal::Code::TokenInvalid);
        let verify = |set: &JwkSet| -> Option<bool> {
            let key = DecodingKey::from_jwk(set.find(kid)?).ok()?;
            match decode::<Claims>(token, &key, &v) {
                Ok(c) => {
                    cached_code.set(refusal::Code::ClientUnrecognized);
                    Some(self.cfg.clients.iter().any(|b| {
                        b.subject == c.claims.sub
                            && c.claims.azp.as_ref().or(c.claims.client_id.as_ref())
                                == Some(&b.client)
                    }))
                }
                Err(e) if matches!(e.kind(), jsonwebtoken::errors::ErrorKind::InvalidSignature) => {
                    None
                }
                Err(e) => {
                    cached_code.set(refusal::jwt_code(&e));
                    Some(false)
                }
            }
        };
        use crate::gateway::{Precheck, precheck, refresh_allowed, remember_jwks};
        let timestamp = Instant::now();
        match precheck(&self.cfg.jwks, kid, timestamp, verify) {
            Precheck::Verified => (),
            Precheck::Unknown if refresh_allowed(&self.cfg.jwks, timestamp) => (),
            Precheck::Invalid => anyhow::bail!(cached_code.get()),
            Precheck::Unknown => anyhow::bail!(refusal::Code::TokenThrottled),
        }
        // Every admitted request still fetches an authoritative current key set.
        let jwks: JwkSet = serde_json::from_value(
            self.get(&self.cfg.jwks, None)
                .await
                .map_err(refusal::jwks_error)?,
        )
        .context(refusal::Code::JwksMalformed)?;
        remember_jwks(&self.cfg.jwks, &jwks, Instant::now());
        let key = DecodingKey::from_jwk(jwks.find(kid).context(refusal::Code::KidUnknown)?)
            .context(refusal::Code::SigningKeyInvalid)?;
        let c = decode::<Claims>(token, &key, &v)
            .map_err(|e| {
                let code = refusal::jwt_code(&e);
                anyhow::Error::new(e).context(code)
            })?
            .claims;
        ensure!(
            c.azp.is_none() || c.client_id.is_none() || c.azp == c.client_id,
            refusal::Code::ClientConflicting
        );
        let client = c
            .azp
            .or(c.client_id)
            .context(refusal::Code::ClientMissing)?;
        let binding = self
            .cfg
            .clients
            .iter()
            .find(|b| b.subject == c.sub && b.client == client)
            .context(refusal::Code::ClientUnrecognized)?;
        Ok(Identity {
            principal: format!("oidc~{}", c.sub),
            client,
            team: binding.team.clone(),
            group: binding.group.clone(),
            enforcing: binding.enforcing,
            token: token.into(),
            exp: c.exp,
        })
    }
    async fn groups(&self, id: &Identity) -> Result<Vec<String>> {
        let response = self
            .http
            .post(format!(
                "{}/sail/groups",
                self.cfg.authz.trim_end_matches('/')
            ))
            .bearer_auth(&self.decision_key)
            .json(&id.principal)
            .send()
            .await?;
        let g: Vec<String> = serde_json::from_value(self.bytes(response).await?.1)?;
        ensure!(
            id.group.as_ref().is_none_or(|team| g.contains(team)),
            "wrong or revoked team"
        );
        Ok(g)
    }
    fn eligible(
        &self,
        store: &Store,
        table: &str,
        warehouse: &str,
        location: &str,
        id: &Identity,
        groups: &[String],
    ) -> Result<Scope> {
        let binding = store.catalog.get(table).context("unclassified table")?;
        let owned = self
            .cfg
            .warehouses
            .get(warehouse)
            .map(|w| &w.root)
            .context("warehouse not owned")?;
        ensure!(
            binding.warehouse == warehouse
                && binding.root == location
                && location == format!("{owned}/{table}"),
            "location not owned by table UUID"
        );
        ensure!(
            binding.classification != Classification::DirectAllowed || binding.may_vend_direct(),
            "inconsistent classification state"
        );
        ensure!(
            !store.restricted(table) && binding.may_vend_direct() || id.enforcing,
            "protected direct table"
        );
        let allow = |action: &str| -> Result<bool> {
            Ok(store
                .decide(&Check {
                    principal: id.principal.clone(),
                    groups: groups.to_vec(),
                    deny: false,
                    action: action.into(),
                    resource: Resource::new("Table", table),
                })
                .context("authorization evaluation failed")?
                .allowed)
        };
        ensure!(allow("read_data")?, "data permission denied");
        Ok(if allow("write_data")? {
            Scope::ReadWriteDelete
        } else {
            Scope::Read
        })
    }
    async fn refusal(&self, route: &str, principal: Option<&str>) -> Result<()> {
        self.refusal_with_code(route, principal, None).await
    }
    async fn refusal_with_code(
        &self,
        route: &str,
        principal: Option<&str>,
        code: Option<refusal::Code>,
    ) -> Result<()> {
        // An append-only audit row needs no policy serialization lock.
        let mut tx = self.db.append().await?;
        Database::audit_result(
            &mut tx,
            &Check {
                principal: principal.unwrap_or("unauthenticated").to_owned(),
                groups: vec![],
                deny: true,
                action: "catalog:issuance".into(),
                resource: Resource::new("Server", "catalog"),
            },
            &Verdict {
                allowed: false,
                policies: vec![],
            },
            route,
            code.map(|code| json!({"refusal_code":code.as_str()}))
                .as_ref(),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    async fn refuse_table(
        &self,
        id: &Identity,
        metadata: &Value,
        code: &'static str,
    ) -> Result<()> {
        let table = metadata["metadata"]["table-uuid"]
            .as_str()
            .context("unknown table")?;
        let (store, revision) = self.db.snapshot_with_revision().await?;
        let mut tx = self.db.append().await?;
        let result = json!({"policy_revision":revision,"table":store.catalog.get(table),"classification_known":store.catalog.contains_key(table),"refusal_code":code});
        Database::audit_result(
            &mut tx,
            &Check {
                principal: id.principal.clone(),
                groups: vec![],
                deny: true,
                action: "catalog:issuance".into(),
                resource: Resource::new("Table", table),
            },
            &Verdict {
                allowed: false,
                policies: vec![],
            },
            "catalog_issuance_refused",
            Some(&result),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    async fn execute(
        &self,
        request: HttpRequest,
        slot: &std::sync::Mutex<Admission>,
    ) -> Result<Response> {
        let _permit = self.limit.try_acquire().context(refusal::Code::Saturated)?;
        let method = request.method().to_string();
        let path = routes::canonicalize(request.uri().path()).map_err(refusal::route_error)?;
        let (route, warehouse) = routes::classify(&method, &path).map_err(refusal::route_error)?;
        // Qualification exposes no arbitrary query forwarding, redirect or SSRF.
        routes::validate_query(route, request.uri().query())
            .context(refusal::Code::QueryDisallowed)?;
        let id = self.identity(request.headers()).await?;
        admitted(slot).principal = Some(id.principal.clone());
        if route == Route::Register {
            self.refusal("catalog_direct_register_refused", Some(&id.principal))
                .await?;
            admitted(slot).audited = true;
            anyhow::bail!("direct register refused");
        }
        let request_body = to_bytes(request.into_body(), LIMIT)
            .await
            .map_err(refusal::body_error)?;
        let body = if request_body.is_empty() {
            None
        } else {
            Some(json::parse(&request_body).context(refusal::Code::BodyJson)?)
        };
        if let Some(body) = &body {
            reject_relocation(body)?;
        }
        if route == Route::Create {
            ensure!(
                body.as_ref()
                    .is_some_and(|b| b.get("location").is_none_or(Value::is_null)),
                "caller location refused"
            );
        }
        let mut upstream_path = path.clone();
        // Config selects only a server-approved warehouse; don't relay caller URLs.
        let mut config_warehouse = None;
        if route == Route::Config {
            let (w, record) = self
                .cfg
                .warehouses
                .iter()
                .next()
                .context("missing warehouse")?;
            upstream_path = config_path(w, record)?;
            config_warehouse = Some(w);
        }
        // Lakekeeper ignores client-managed on /credentials. Never call that
        // endpoint before eligibility, clock and lifetime-profile validation.
        let preflight_path = if route == Route::Credentials {
            path.strip_suffix("/credentials")
                .context("invalid credentials path")?
        } else {
            &upstream_path
        };
        let upstream = self
            .upstream(
                &method,
                preflight_path,
                &id.token,
                if route == Route::Credentials {
                    None
                } else {
                    body.as_ref()
                },
                "client-managed",
            )
            .await;
        let config_failed = route == Route::Config
            && match &upstream {
                Err(_) => true,
                Ok((status, _)) => *status == StatusCode::NOT_FOUND,
            };
        if config_failed {
            self.refusal("catalog_config_upstream_refused", Some(&id.principal))
                .await?;
            admitted(slot).audited = true;
            eprintln!("catalog request refused: config_upstream_refused");
            anyhow::bail!("config upstream refused");
        }
        let (status, data) = upstream?;
        if status == StatusCode::NOT_FOUND {
            self.refusal("catalog_not_found", Some(&id.principal))
                .await?;
            let kind = if route == Route::View {
                "NoSuchViewException"
            } else if path.contains("/tables/") || path.ends_with("/tables") {
                "NoSuchTableException"
            } else {
                "NoSuchNamespaceException"
            };
            return Ok((
                StatusCode::NOT_FOUND,
                [("cache-control", "no-store")],
                axum::Json(
                    json!({"error":{"code":404,"type":kind,"message":"Catalog object not found"}}),
                ),
            )
                .into_response());
        }
        if let Some(warehouse) = config_warehouse {
            let prefix = data
                .get("overrides")
                .and_then(|v| v.get("prefix"))
                .or_else(|| data.get("defaults").and_then(|v| v.get("prefix")))
                .and_then(Value::as_str);
            if prefix != Some(warehouse.as_str()) {
                self.refusal("catalog_config_prefix_mismatch", Some(&id.principal))
                    .await?;
                admitted(slot).audited = true;
                eprintln!("catalog request refused: config_prefix_mismatch");
                anyhow::bail!("config prefix mismatch");
            }
        }
        let mut public = public_response(route, &data)?;
        if route.issuance() {
            let outcome = self
                .issue(
                    &id,
                    warehouse.as_deref().context("missing warehouse")?,
                    &path,
                    route,
                    &data,
                )
                .await;
            match outcome {
                Ok(envelope) => {
                    if route != Route::Credentials {
                        public["config"] = envelope.config;
                    }
                    public["storage-credentials"] = envelope.storage;
                }
                Err(error) => {
                    let code = issuance_refusal_code(&error);
                    self.refuse_table(&id, &data, code).await?;
                    eprintln!("catalog issuance refused: {code}");
                    if route == Route::Credentials {
                        admitted(slot).audited = true;
                        anyhow::bail!("issuance refused")
                    }
                }
            }
        }
        Ok((status, [("cache-control", "no-store")], axum::Json(public)).into_response())
    }
    async fn issue(
        &self,
        id: &Identity,
        warehouse: &str,
        path: &str,
        route: Route,
        metadata: &Value,
    ) -> Result<provider::Envelope> {
        let clock = clock::read(&self.clock_path, &self.clock_key)
            .context("clock evidence validation failed")?;
        let table = metadata["metadata"]["table-uuid"]
            .as_str()
            .context("missing canonical table UUID")?;
        let root = metadata["metadata"]["location"]
            .as_str()
            .context("missing table root")?;
        ensure!(authz_core::catalog::uuid(table), "invalid table UUID");
        validate_locations(metadata, root)?;
        let groups = self
            .groups(id)
            .await
            .context("live membership lookup failed")?;
        // Store and revision come from one statement: an unchanged revision under
        // the final lock proves this exact store is still current.
        let (snapshot, revision) = self
            .db
            .snapshot_with_revision()
            .await
            .context("authorization state unavailable")?;
        let scope = self.eligible(&snapshot, table, warehouse, root, id, &groups)?;
        let binding = snapshot.catalog.get(table).context("missing binding")?;
        let acquisition_path = if route == Route::Create {
            // Read credentials only after the newly created table is explicitly classified.
            anyhow::bail!("new table remains keyless until server binding")
        } else {
            path.to_owned()
        };
        static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let correlation = format!(
            "{}-{}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .context("system clock unavailable")?
                .as_nanos(),
            std::process::id(),
            SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let mut envelope = LakekeeperVended(self)
            .acquire(provider::Request {
                identity: id,
                table: binding,
                table_uuid: table,
                scope,
                revision,
                correlation: &correlation,
                duration: 900,
                path: &acquisition_path,
            })
            .await
            .context("credential acquisition failed")?;
        // Re-resolve metadata and live membership after acquisition. No old token
        // groups, names or pre-acquisition grant decision authorizes release.
        // Every dependency call and all signature/Cedar work happen before the
        // serialization lock; the locked section below only compares the policy
        // revision and appends the ledger/audit rows (review: lock contention).
        let meta_path = path.strip_suffix("/credentials").unwrap_or(path);
        let final_meta = match self
            .upstream("GET", meta_path, &id.token, None, "client-managed")
            .await
        {
            Ok((_, value)) => value,
            Err(error) => {
                let step = if timed_out(&error) {
                    "catalog re-read timed out"
                } else {
                    "catalog re-read unavailable"
                };
                return Err(error.context(step));
            }
        };
        ensure!(
            final_meta["metadata"]["table-uuid"] == table
                && final_meta["metadata"]["location"] == root,
            "catalog identity changed"
        );
        validate_locations(&final_meta, root)?;
        let fresh = Instant::now();
        let groups = self
            .groups(id)
            .await
            .context("live membership recheck failed")?;
        // Same store as acquisition (proven by the revision check under the lock),
        // re-evaluated with the fresh live groups.
        ensure!(
            self.eligible(&snapshot, table, warehouse, root, id, &groups)? == scope,
            "scope changed"
        );
        let final_clock = clock::read(&self.clock_path, &self.clock_key)
            .context("final clock evidence validation failed")?;
        let (mut tx, final_revision) = self
            .db
            .serialize()
            .await
            .context("authorization state unavailable")?;
        ensure!(
            fresh.elapsed() < Duration::from_millis(500),
            "stale live authorization"
        );
        ensure!(
            final_revision == revision,
            "policy changed during acquisition"
        );
        let timestamp = now().context("system clock unavailable")?;
        final_clock
            .validate(timestamp)
            .context("final clock evidence validation failed")?;
        ensure!(
            timestamp < id.exp && timestamp < envelope.expires_at,
            "expired identity or credential"
        );
        async {
            query("INSERT INTO authz_credential_issuance(table_uuid,warehouse,root,scope,principal,client,team,identity_kind,policy_revision,correlation_id,route,provider,requested_duration,issued_at,expires_at,clock_evidence_id,session_fingerprint) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'lakekeeper',900,$12,$13,$14,$15)")
                .bind(table).bind(warehouse).bind(root).bind(scope.name()).bind(&id.principal).bind(&id.client).bind(&id.team).bind(if id.enforcing{"enforcing"}else{"direct"}).bind(revision).bind(&correlation).bind(route.name()).bind(i64::try_from(envelope.issued_at)?).bind(i64::try_from(envelope.expires_at)?).bind(&final_clock.jti).bind(&envelope.fingerprint).execute(&mut *tx).await?;
            Database::audit_result(&mut tx,&Check{principal:id.principal.clone(),groups,deny:false,action:"catalog:issuance".into(),resource:Resource::new("Table",table)},&Verdict{allowed:true,policies:vec![]},"catalog_credential_issued",Some(&json!({"correlation_id":correlation,"revision":revision,"expires_at":envelope.expires_at,"clock_evidence_id":final_clock.jti,"acquisition_clock_evidence_id":clock.jti,"requested_duration":900,"requested_duration_basis":"reviewed_profile_operator_check","live_profile_checked":false}))).await?;
            tx.commit().await?;
            anyhow::Ok(())
        }
        .await
        .context("issuance ledger write failed")?;
        ensure!(
            fresh.elapsed() < Duration::from_secs(1),
            "issuance delivery deadline"
        );
        let refresh = format!(
            "{}{meta_path}/credentials",
            self.cfg.public_base.trim_end_matches('/')
        );
        envelope.config["client.refresh-credentials-endpoint"] = refresh.clone().into();
        envelope.storage[0]["config"]["client.refresh-credentials-endpoint"] = refresh.into();
        Ok(envelope)
    }
}
fn reject_relocation(value: &Value) -> Result<()> {
    if let Some(object) = value.as_object() {
        ensure!(
            object.get("action").and_then(Value::as_str) != Some("set-location"),
            "location changes require a separate migration"
        );
        for item in object.values() {
            reject_relocation(item)?;
        }
    }
    if let Some(array) = value.as_array() {
        for item in array {
            reject_relocation(item)?;
        }
    }
    Ok(())
}
fn scrub_properties(value: &mut Value) {
    if let Some(object) = value.as_object_mut() {
        object.retain(|key, _| {
            let key = key.to_ascii_lowercase();
            ![
                "access-key",
                "secret-key",
                "secret-access",
                "session-token",
                "credential",
                "signer",
                "authorization",
            ]
            .iter()
            .any(|s| key.contains(s))
                && key != "config"
        });
        for item in object.values_mut() {
            scrub_properties(item);
        }
    }
    if let Some(array) = value.as_array_mut() {
        for item in array {
            scrub_properties(item);
        }
    }
}
/// Iceberg/Lakekeeper fields that name a file or directory location.
const LOCATION_KEYS: &[&str] = &[
    "location",
    "metadata-location",
    "metadata-file",
    "manifest-list",
    "manifest-path",
    "file-path",
    "file_path",
    "statistics-path",
    "partition-statistics-path",
    "write.data.path",
    "write.metadata.path",
    "write.object-storage.path",
    // Legacy data-location property, still honoured by Iceberg location providers.
    "write.folder-storage.path",
];
/// `scheme:/...` in any letter case, e.g. `s3://`, `S3://`, `s3a://`, `file:/`.
fn looks_like_location(value: &str) -> bool {
    value.split_once(':').is_some_and(|(scheme, rest)| {
        rest.starts_with('/')
            && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c))
    })
}
/// True only for the canonical root itself or a canonical path below it: exact
/// `s3://` scheme and root text, no empty, `.` or `..` segments, no encoded
/// dot/separator/percent and no backslash or control characters (review G1).
fn contained(path: &str, root: &str) -> bool {
    if path == root {
        return true;
    }
    let Some(rest) = path
        .strip_prefix(root)
        .and_then(|rest| rest.strip_prefix('/'))
    else {
        return false;
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let lower = rest.to_ascii_lowercase();
    !rest.is_empty()
        && !["%2e", "%2f", "%5c", "%25"]
            .iter()
            .any(|e| lower.contains(e))
        && rest.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && !segment.chars().any(|c| c == '\\' || c.is_control())
        })
}
fn validate_locations(value: &Value, root: &str) -> Result<()> {
    ensure!(
        authz_core::catalog::root(root),
        "external metadata location"
    );
    if let Some(s) = value.as_str()
        && looks_like_location(s)
    {
        ensure!(contained(s, root), "external metadata location");
    }
    if let Some(m) = value.as_object() {
        for (k, v) in m {
            if k != "config" && k != "storage-credentials" {
                if LOCATION_KEYS.contains(&k.as_str()) {
                    let path = v.as_str().context("unknown file location format")?;
                    ensure!(contained(path, root), "external or unknown file location");
                }
                if k == "manifests" {
                    // Format v1 snapshot manifest list: absolute paths only.
                    for item in v.as_array().context("unknown file location format")? {
                        let path = item.as_str().context("unknown file location format")?;
                        ensure!(contained(path, root), "external or unknown file location");
                    }
                }
                validate_locations(v, root)?
            }
        }
    }
    if let Some(a) = value.as_array() {
        for v in a {
            validate_locations(v, root)?
        }
    }
    Ok(())
}
fn public_response(route: Route, value: &Value) -> Result<Value> {
    if value.is_null() {
        return Ok(Value::Null);
    }
    let fields: &[&str] = match route {
        Route::Config => &[],
        Route::Load | Route::Create | Route::Register => &["metadata-location", "metadata"],
        Route::Credentials => &[],
        Route::View => &["metadata-location", "metadata"],
        Route::Keyless => &[
            "namespaces",
            "identifiers",
            "next-page-token",
            "namespace",
            "properties",
            "metadata-location",
            "metadata",
        ],
    };
    ensure!(value.is_object(), "unexpected response schema");
    let mut out = serde_json::Map::new();
    for field in fields {
        if let Some(v) = value.get(*field) {
            out.insert((*field).into(), v.clone());
        }
    }
    if route == Route::Config {
        out.insert("defaults".into(), json!({}));
        let prefix = value
            .get("overrides")
            .and_then(|v| v.get("prefix"))
            .or_else(|| value.get("defaults").and_then(|v| v.get("prefix")))
            .and_then(Value::as_str)
            .context("missing catalog prefix")?;
        ensure!(authz_core::catalog::uuid(prefix), "invalid config prefix");
        out.insert("overrides".into(), json!({"prefix": prefix}));
    }
    let mut out = Value::Object(out);
    scrub_properties(&mut out);
    Ok(out)
}
async fn handle(State(g): State<Arc<Gateway>>, request: HttpRequest) -> Response {
    let missing_identity = !request.headers().contains_key("authorization");
    let slot = std::sync::Mutex::new(Admission::default());
    match tokio::time::timeout(Duration::from_secs(3), g.execute(request, &slot)).await {
        Ok(Ok(response)) => response,
        outcome => {
            let code = match &outcome {
                Ok(Err(error)) => refusal::from_error(error),
                Err(_) => refusal::Code::RequestTimeout,
                Ok(Ok(_)) => unreachable!(),
            };
            let (principal, audited) = {
                let state = admitted(&slot);
                (state.principal.clone(), state.audited)
            };
            match principal {
                // A verified caller's refusal is always audited under its principal,
                // never from the invalid-token budget (review G2).
                Some(_) if audited => (),
                Some(principal) => {
                    let audit = tokio::time::timeout(
                        Duration::from_secs(1),
                        g.refusal_with_code(
                            "catalog_request_refused",
                            Some(&principal),
                            Some(code),
                        ),
                    )
                    .await;
                    if !matches!(audit, Ok(Ok(()))) {
                        eprintln!("catalog_refusal_audit_failed");
                    }
                }
                None => match crate::gateway::take_unauthenticated_audit(Instant::now()) {
                    Ok(()) => {
                        let _ = tokio::time::timeout(
                            Duration::from_millis(500),
                            g.refusal_with_code("catalog_request_refused", None, Some(code)),
                        )
                        .await;
                    }
                    Err(suppressed) => eprintln!("catalog_audit_suppressed total={suppressed}"),
                },
            }
            (
                if missing_identity {
                    StatusCode::UNAUTHORIZED
                } else {
                    StatusCode::FORBIDDEN
                },
                [("cache-control", "no-store")],
                "catalog request refused",
            )
                .into_response()
        }
    }
}
pub async fn reconcile(db: &Database) -> Result<()> {
    let key = DecodingKey::from_rsa_pem(&std::fs::read(std::env::var(
        "CATALOG_CLOCK_PUBLIC_KEY_FILE",
    )?)?)?;
    let evidence = clock::read(&std::env::var("CATALOG_CLOCK_FILE")?, &key)?;
    let (mut tx, mut store) = db.locked().await?;
    let timestamp = now()?;
    for (table, state) in &mut store.catalog {
        use authz_core::catalog::RuleState;
        let next = match state.rule_state {
            RuleState::Pending => Some((RuleState::Draining, "catalog_rule_draining")),
            RuleState::Draining if timestamp >= state.drain_until => {
                Some((RuleState::Effective, "catalog_rule_effective"))
            }
            _ => None,
        };
        if let Some((phase, reason)) = next {
            state.rule_state = phase;
            Database::audit_result(
                &mut tx,
                &Check {
                    principal: "catalog-policy".into(),
                    groups: vec![],
                    deny: false,
                    action: "catalog:restriction".into(),
                    resource: Resource::new("Table", table),
                },
                &Verdict {
                    allowed: true,
                    policies: vec![],
                },
                reason,
                Some(&json!({"table":state,"clock_evidence_id":evidence.jti})),
            )
            .await?;
        }
    }
    evidence.validate(now()?)?;
    Database::save(&mut tx, &store).await?;
    tx.commit().await?;
    Ok(())
}
pub async fn run() -> Result<()> {
    ensure!(
        std::env::var_os("CATALOG_MANAGEMENT_TOKEN_FILE").is_none(),
        "catalog management credential configuration is forbidden"
    );
    let cfg: Config =
        serde_json::from_slice(&std::fs::read(std::env::var("CATALOG_CONFIG_FILE")?)?)?;
    cfg.validate()?;
    let cert = reqwest::Certificate::from_pem(&std::fs::read(std::env::var("AUTHZ_CA_FILE")?)?)?;
    let upstream_identity = reqwest::Identity::from_pem(&std::fs::read(std::env::var(
        "CATALOG_UPSTREAM_IDENTITY_FILE",
    )?)?)?;
    let upstream_http = reqwest::Client::builder()
        .https_only(true)
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(cert.clone())
        .identity(upstream_identity)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(1))
        .build()?;
    let http = reqwest::Client::builder()
        .https_only(true)
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(cert)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(1))
        .build()?;
    let decision_key = std::fs::read_to_string(std::env::var("AUTHZ_KEY_FILE")?)?
        .trim()
        .to_owned();
    ensure!(decision_key.len() >= 32, "short decision key");
    let enforcing = cfg.clients.iter().any(|c| c.enforcing);
    let app = Arc::new(Gateway {
        cfg,
        http,
        upstream_http,
        db: Database::from_env().await?,
        decision_key,
        clock_path: std::env::var("CATALOG_CLOCK_FILE")?,
        clock_key: DecodingKey::from_rsa_pem(&std::fs::read(std::env::var(
            "CATALOG_CLOCK_PUBLIC_KEY_FILE",
        )?)?)?,
        limit: tokio::sync::Semaphore::new(32),
    });
    let mut tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(
        std::env::var("AUTHZ_TLS_CERT")?,
        std::env::var("AUTHZ_TLS_KEY")?,
    )
    .await?;
    if enforcing {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(std::env::var("CATALOG_TRINO_CLIENT_CA_FILE")?)? {
            roots.add(cert?)?;
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots)).build()?;
        let config = tls.get_inner();
        let mut server = rustls::ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(config.cert_resolver.clone());
        server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        tls = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(server));
    }
    axum_server::bind_rustls(
        std::env::var("AUTHZ_LISTEN")
            .unwrap_or("0.0.0.0:8443".into())
            .parse::<std::net::SocketAddr>()?,
        tls,
    )
    .serve(
        Router::new()
            .fallback(handle)
            .with_state(app)
            .into_make_service(),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod adversarial;
#[cfg(test)]
mod boundary_tests {
    use super::*;
    #[test]
    fn d04_config_uses_trusted_warehouse_name_and_exact_uuid_binding() {
        let warehouse = "00000000-0000-0000-0000-000000000001";
        let project = "00000000-0000-0000-0000-000000000002";
        let mut record = Warehouse {
            uuid: warehouse.into(),
            project: project.into(),
            name: "phase d?&warehouse=other".into(),
            root: "s3://lake/phase-d".into(),
        };
        let path = config_path(warehouse, &record).unwrap();
        let url = reqwest::Url::parse(&format!("https://catalog.invalid{path}")).unwrap();
        assert_eq!(url.path(), "/catalog/v1/config");
        assert_eq!(
            url.query_pairs().collect::<Vec<_>>(),
            vec![(
                "warehouse".into(),
                format!("{project}/phase d?&warehouse=other").into()
            )]
        );
        record.uuid = project.into();
        assert!(config_path(warehouse, &record).is_err());
        record.uuid = warehouse.into();
        record.project = "unknown".into();
        assert!(config_path(warehouse, &record).is_err());
        record.project = project.into();
        for name in ["", "other/name"] {
            record.name = name.into();
            assert!(config_path(warehouse, &record).is_err());
        }
    }
    #[test]
    fn d06_refusal_diagnostics_never_copy_arbitrary_error_data() {
        let error = anyhow::anyhow!("secret credential or upstream response")
            .context("credential acquisition failed");
        assert_eq!(issuance_refusal_code(&error), "credential_provider");
        assert_eq!(
            issuance_refusal_code(&anyhow::anyhow!("secret token")),
            "issuance_failed"
        );
        let error =
            anyhow::anyhow!("expiration disagreement").context("credential acquisition failed");
        assert_eq!(issuance_refusal_code(&error), "credential_expiration");
    }
    #[test]
    fn d06_step_context_codes_win_over_shared_transport_and_clock_causes() {
        let step = |inner: &str, outer: &'static str| {
            issuance_refusal_code(&anyhow::anyhow!(inner.to_owned()).context(outer))
        };
        assert_eq!(
            step("upstream refused", "catalog re-read unavailable"),
            "catalog_reread_unavailable"
        );
        assert_eq!(
            step("operation timed out", "catalog re-read timed out"),
            "catalog_reread_timeout"
        );
        assert_eq!(
            step("upstream refused", "live membership recheck failed"),
            "live_membership_recheck"
        );
        assert_eq!(
            step("unhealthy clock", "final clock evidence validation failed"),
            "final_clock_evidence"
        );
        assert_eq!(
            step("unhealthy clock", "clock evidence validation failed"),
            "clock_evidence"
        );
        assert_eq!(
            step("expiration disagreement", "credential acquisition failed"),
            "credential_expiration"
        );
        assert_eq!(
            step("upstream refused", "credential acquisition failed"),
            "credential_provider"
        );
        assert_eq!(
            issuance_refusal_code(&anyhow::anyhow!("upstream refused")),
            "upstream_refused"
        );
    }
    #[test]
    fn d04_canonical_contained_layouts_including_encoded_partition_values_still_vend() {
        let root = "s3://lake/phase-d/00000000-0000-0000-0000-000000000002";
        for path in [
            root.to_owned(),
            format!("{root}/data/region=us%20east/f.parquet"),
            format!("{root}/data/"),
            format!("{root}/metadata/00001-x.metadata.json"),
        ] {
            assert!(
                validate_locations(
                    &json!({"metadata":{"location":root,"properties":{"write.data.path":path}}}),
                    root
                )
                .is_ok(),
                "{path}"
            );
        }
        for path in [
            format!("{root}/data/%2e%2e/x"),
            format!("{root}/data/%2F/x"),
            format!("{root}/data/%252e/x"),
            format!("{root}//data"),
            format!("{root}/./data"),
            format!("{root}/data\\..\\x"),
            format!("file:{root}"),
            "s3n://lake/phase-d/x".into(),
        ] {
            assert!(
                validate_locations(
                    &json!({"metadata":{"location":root,"properties":{"write.data.path":path}}}),
                    root
                )
                .is_err(),
                "{path}"
            );
        }
        // Any location-shaped value counts, whatever its key; v1 manifests must be strings.
        assert!(
            validate_locations(
                &json!({"metadata":{"summary":{"x":"gs://lake/other"}}}),
                root
            )
            .is_err()
        );
        assert!(
            validate_locations(&json!({"metadata":{"snapshots":[{"manifests":[1]}]}}), root)
                .is_err()
        );
        assert!(
            validate_locations(
                &json!({"metadata":{"snapshots":[{"manifests":[format!("{root}/m.avro")]}]}}),
                root
            )
            .is_ok()
        );
    }
    #[test]
    fn d04_external_or_unknown_metadata_file_locations_cannot_vend() {
        let root = "s3://lake/table";
        assert!(validate_locations(&json!({"metadata-location":"s3://lake/table/metadata/a.json","metadata":{"location":root,"snapshots":[{"manifest-list":"s3://lake/table/metadata/list.avro"}]}}),root).is_ok());
        for path in [
            "https://external/metadata.json",
            "file:///tmp/metadata.json",
            "s3a://lake/other/data.parquet",
            "s3://lake/table-sibling/file",
        ] {
            for field in [
                "metadata-location",
                "manifest-list",
                "file_path",
                "statistics-path",
            ] {
                let mut object = serde_json::Map::new();
                object.insert(field.into(), path.into());
                assert!(
                    validate_locations(&Value::Object(object), root).is_err(),
                    "{field}"
                );
            }
        }
    }
}
