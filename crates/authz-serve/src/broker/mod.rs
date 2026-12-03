//! One fixed team identity. Rauthy issues tokens; this role only publishes them.
mod files;
use crate::{catalog::json, database::Database};
use anyhow::{Result, ensure};
use authz_core::{Check, Resource, Verdict};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const LIMIT: usize = 65536;
#[derive(Debug)]
struct Refusal(&'static str);
impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Refusal {}
fn stage<T>(result: Result<T>, code: &'static str) -> Result<T> {
    result.map_err(|_| anyhow::Error::new(Refusal(code)))
}

#[derive(Debug)]
struct Transient;
impl std::fmt::Display for Transient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("broker_transient_dependency")
    }
}
impl std::error::Error for Transient {}
fn transport(error: reqwest::Error) -> anyhow::Error {
    if error.is_connect() || error.is_timeout() {
        Transient.into()
    } else {
        anyhow::anyhow!("broker_transport_refused")
    }
}
fn retry_delay(failures: u32, transient: bool) -> u64 {
    if !transient {
        return 30;
    }
    match failures {
        1 => 1,
        2 => 2,
        3 => 4,
        _ => 30,
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    issuer: String,
    token_endpoint: String,
    jwks_endpoint: String,
    audience: String,
    client_id: String,
    subject: String,
    team: String,
    team_group: String,
    team_groups: Vec<String>,
    renewal_principal: String,
    scope: String,
    output_directory: PathBuf,
    client_secret_file: String,
    decision_secret_file: String,
    serve_endpoint: String,
    ca_file: String,
    clock_file: String,
    clock_public_key_file: String,
}
fn https(value: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(value)?;
    ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "unsafe endpoint"
    );
    Ok(url)
}
impl Config {
    fn validate(&self) -> Result<()> {
        for id in [
            &self.audience,
            &self.client_id,
            &self.subject,
            &self.team,
            &self.team_group,
        ] {
            ensure!(crate::valid_subject(id), "invalid binding");
        }
        ensure!(
            self.renewal_principal
                .strip_prefix("oidc~")
                .is_some_and(crate::valid_subject),
            "invalid renewal principal"
        );
        ensure!(
            self.renewal_principal != format!("oidc~{}", self.subject),
            "renewal principal must be a real user"
        );
        ensure!(
            self.team_groups.iter().all(|g| crate::valid_subject(g))
                && self
                    .team_groups
                    .iter()
                    .filter(|g| *g == &self.team_group)
                    .count()
                    == 1,
            "invalid team groups"
        );
        let unique: std::collections::BTreeSet<_> = self.team_groups.iter().collect();
        ensure!(unique.len() == self.team_groups.len(), "duplicate groups");
        let issuer = https(&self.issuer)?;
        for endpoint in [&self.token_endpoint, &self.jwks_endpoint] {
            ensure!(
                https(endpoint)?.origin() == issuer.origin(),
                "IdP origin mismatch"
            );
        }
        https(&self.serve_endpoint)?;
        ensure!(self.scope == "openid", "unreviewed scope");
        Ok(())
    }
}
#[derive(Deserialize)]
struct Claims {
    sub: String,
    iss: String,
    aud: Value,
    iat: u64,
    nbf: Option<u64>,
    exp: u64,
    azp: Option<String>,
    client_id: Option<String>,
}
impl Claims {
    fn validate(&self, c: &Config, now: u64) -> Result<()> {
        ensure!(
            self.sub == c.subject && self.iss == c.issuer,
            "identity binding"
        );
        ensure!(
            self.aud == json!(c.audience) || self.aud == json!([c.audience]),
            "audience binding"
        );
        ensure!(
            self.azp.is_some() || self.client_id.is_some(),
            "client claim absent"
        );
        for client in [&self.azp, &self.client_id].into_iter().flatten() {
            ensure!(client == &c.client_id, "client binding");
        }
        ensure!(
            self.iat <= now
                && self.nbf.is_none_or(|n| n <= now)
                && now < self.exp
                && self.exp > self.iat
                && self.exp - self.iat <= 900,
            "token lifetime"
        );
        Ok(())
    }
}
fn strict_jwt(token: &str) -> Result<()> {
    ensure!(token.len() <= LIMIT, "token size");
    let parts: Vec<_> = token.split('.').collect();
    ensure!(parts.len() == 3, "token format");
    for part in &parts[..2] {
        json::parse(&URL_SAFE_NO_PAD.decode(part)?)?;
    }
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    measured_at: u64,
    offset_us: i64,
    uncertainty_us: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Clock {
    iss: String,
    aud: String,
    iat: u64,
    exp: u64,
    jti: String,
    nodes: BTreeMap<String, Observation>,
}
impl Clock {
    fn validate(&self, now: u64) -> Result<()> {
        ensure!(
            self.iss == "datopsis-clock-collector"
                && self.aud == "token-broker"
                && self.iat <= now
                && now < self.exp
                && self.exp <= self.iat.saturating_add(3)
                && crate::valid_subject(&self.jti)
                && self.nodes.len() == 3,
            "clock binding"
        );
        for node in ["broker", "rauthy", "catalog"] {
            let n = self
                .nodes
                .get(node)
                .ok_or_else(|| anyhow::anyhow!("missing clock observation"))?;
            ensure!(
                n.measured_at <= now
                    && now - n.measured_at <= 2
                    && n.offset_us.unsigned_abs().saturating_add(n.uncertainty_us) <= 2_500_000,
                "clock unhealthy"
            );
        }
        Ok(())
    }
}
fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
fn schedule(iat: u64, exp: u64) -> u64 {
    iat + (exp - iat) * 2 / 3
}
fn publishable(iat: u64, exp: u64, time: u64) -> Result<()> {
    ensure!(
        exp > time.saturating_add(30) && schedule(iat, exp) > time,
        "stale renewal"
    );
    Ok(())
}
struct Candidate {
    correlation: String,
    token: String,
    iat: u64,
    exp: u64,
}
struct Broker {
    config: Config,
    http: reqwest::Client,
    db: Database,
    output: files::Output,
    client_secret: String,
    decision_secret: String,
    clock_key: DecodingKey,
    epoch: u64,
    started: Instant,
}
impl Broker {
    fn time(&self) -> Result<u64> {
        let time = now()?;
        let expected = self.epoch.saturating_add(self.started.elapsed().as_secs());
        ensure!(time.abs_diff(expected) <= 1, "clock discontinuity");
        Ok(time)
    }
    fn clock(&self) -> Result<Clock> {
        let data = std::fs::read(&self.config.clock_file)?;
        ensure!(data.len() <= 8192, "clock size");
        let token = std::str::from_utf8(&data)?.trim();
        strict_jwt(token)?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.leeway = 0;
        validation.set_issuer(&["datopsis-clock-collector"]);
        validation.set_audience(&["token-broker"]);
        let c = decode::<Clock>(token, &self.clock_key, &validation)?.claims;
        c.validate(self.time()?)?;
        Ok(c)
    }
    async fn body(&self, mut response: reqwest::Response) -> Result<Vec<u8>> {
        if response.status().as_u16() == 429 || response.status().is_server_error() {
            return Err(Transient.into());
        }
        ensure!(response.status().is_success(), "upstream refused");
        ensure!(
            response.content_length().is_none_or(|n| n <= LIMIT as u64),
            "response size"
        );
        let mut bytes = vec![];
        while let Some(chunk) = response.chunk().await.map_err(transport)? {
            ensure!(bytes.len() + chunk.len() <= LIMIT, "response size");
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }
    // Ok(false) means an explicit membership refusal; errors are outages.
    async fn membership(&self) -> Result<bool> {
        let response = self
            .http
            .post(format!(
                "{}/sail/groups",
                self.config.serve_endpoint.trim_end_matches('/')
            ))
            .bearer_auth(&self.decision_secret)
            .json(&self.config.renewal_principal)
            .send()
            .await
            .map_err(transport)?;
        if matches!(response.status().as_u16(), 401 | 403) {
            return Ok(false);
        }
        let value = json::parse(&self.body(response).await?)?;
        let groups: Vec<String> = serde_json::from_value(value)?;
        let teams: Vec<_> = groups
            .iter()
            .filter(|g| self.config.team_groups.contains(g))
            .collect();
        Ok(teams.len() == 1 && teams[0] == &self.config.team_group)
    }
    async fn audit(
        &self,
        event: &'static str,
        candidate: Option<&Candidate>,
        permitted: bool,
    ) -> Result<()> {
        let mut tx = self.db.append().await?;
        let check = Check {
            principal: self.config.renewal_principal.clone(),
            groups: vec![],
            deny: !permitted,
            action: "token-broker:publish".into(),
            resource: Resource::new("Team", &self.config.team),
        };
        Database::audit_result(
            &mut tx,
            &check,
            &Verdict {
                allowed: permitted,
                policies: vec![],
            },
            event,
            Some(
                &json!({"team": self.config.team, "client": self.config.client_id,
                "renewal_principal": self.config.renewal_principal,
                "machine_subject": candidate.map(|_| &self.config.subject),
                "iat": candidate.map(|c| c.iat), "exp": candidate.map(|c| c.exp),
                "correlation": candidate.map(|c| c.correlation.clone()).unwrap_or_else(|| format!("{}-{}", self.epoch, self.started.elapsed().as_nanos()))}),
            ),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    async fn acquire(&self) -> Result<Candidate> {
        self.clock()?;
        ensure!(self.membership().await?, "renewal membership refused");
        let start = self.time()?;
        let response = self
            .http
            .post(&self.config.token_endpoint)
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", &self.config.client_id),
                ("client_secret", &self.client_secret),
                ("scope", &self.config.scope),
            ])
            .send()
            .await
            .map_err(transport)?;
        let value = json::parse(&self.body(response).await?)?;
        let token = value
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("missing token"))?;
        ensure!(
            value
                .get("token_type")
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case("bearer")),
            "token type"
        );
        ensure!(
            value.get("refresh_token").is_none_or(Value::is_null)
                && value.get("id_token").is_none_or(Value::is_null),
            "unexpected grant"
        );
        strict_jwt(token)?;
        let header = decode_header(token)?;
        ensure!(header.alg == Algorithm::RS256, "token algorithm");
        let kid = header
            .kid
            .ok_or_else(|| anyhow::anyhow!("missing key ID"))?;
        let response = self
            .http
            .get(&self.config.jwks_endpoint)
            .send()
            .await
            .map_err(transport)?;
        let keys: JwkSet = serde_json::from_value(json::parse(&self.body(response).await?)?)?;
        ensure!(
            keys.keys
                .iter()
                .filter(|k| k.common.key_id.as_ref() == Some(&kid))
                .count()
                == 1,
            "ambiguous key"
        );
        let key = DecodingKey::from_jwk(
            keys.find(&kid)
                .ok_or_else(|| anyhow::anyhow!("unknown key"))?,
        )?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.leeway = 0;
        validation.set_issuer(&[&self.config.issuer]);
        validation.set_audience(&[&self.config.audience]);
        validation.set_required_spec_claims(&["sub", "iss", "aud", "iat", "exp"]);
        validation.validate_nbf = true;
        let claims = decode::<Claims>(token, &key, &validation)?.claims;
        let time = self.time()?;
        claims.validate(&self.config, time)?;
        let remaining = value
            .get("expires_in")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow::anyhow!("missing lifetime"))?;
        ensure!(
            claims.exp >= start
                && claims.exp - start >= remaining
                && claims.exp.saturating_sub(time) <= remaining,
            "response lifetime mismatch"
        );
        publishable(claims.iat, claims.exp, time)?;
        Ok(Candidate {
            correlation: format!("{}-{}", self.epoch, self.started.elapsed().as_nanos()),
            token: token.to_owned(),
            iat: claims.iat,
            exp: claims.exp,
        })
    }
    async fn replace(&self, c: &Candidate) -> Result<bool> {
        let pending = self.output.prepare(&c.token)?;
        let start = Instant::now();
        if !self.membership().await? {
            self.output.remove()?;
            self.audit("broker_membership_refused", None, false).await?;
            return Ok(false);
        }
        let clock = self.clock()?;
        self.audit("broker_publication_intent", Some(c), true)
            .await?;
        let time = self.time()?;
        clock.validate(time)?;
        ensure!(
            start.elapsed() < Duration::from_millis(250),
            "publication deadline"
        );
        publishable(c.iat, c.exp, time)?;
        self.output.publish(pending)?;
        self.audit("broker_replaced", Some(c), true).await?;
        Ok(true)
    }
}
async fn bounded<T>(f: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(Duration::from_secs(5), f)
        .await
        .map_err(|_| anyhow::Error::new(Transient))?
}
pub async fn run() -> Result<()> {
    // Never return inner errors through main's anyhow formatter: they can carry
    // SQL connection strings, URLs or malicious upstream response text.
    if let Err(error) = inner().await {
        if let Some(code) = error.downcast_ref::<Refusal>() {
            eprintln!("{}", code.0);
        }
        anyhow::bail!("broker_failed");
    }
    Ok(())
}
async fn inner() -> Result<()> {
    files::harden()?;
    let path = std::env::var("TOKEN_BROKER_CONFIG_FILE")?;
    let bytes = std::fs::read(path)?;
    ensure!(bytes.len() <= LIMIT, "configuration size");
    let config: Config = serde_json::from_value(json::parse(&bytes)?)?;
    stage(config.validate(), "broker_configuration_refused")?;
    let output = stage(
        files::Output::open(&config.output_directory),
        "broker_output_refused",
    )?;
    let client_secret = stage(
        files::secret(&config.client_secret_file),
        "broker_client_secret_refused",
    )?;
    let decision_secret = stage(
        files::secret(&config.decision_secret_file),
        "broker_decision_secret_refused",
    )?;
    ensure!(
        client_secret.len() >= 32
            && decision_secret.len() >= 32
            && client_secret != decision_secret,
        "secret binding"
    );
    // The existing database module reads this same validated private file.
    files::secret(&std::env::var("AUTHZ_DATABASE_URL_FILE")?)?;
    let clock_key = DecodingKey::from_rsa_pem(&std::fs::read(&config.clock_public_key_file)?)?;
    let ca = reqwest::Certificate::from_pem(&std::fs::read(&config.ca_file)?)?;
    let http = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .tls_built_in_root_certs(false)
        .add_root_certificate(ca)
        .build()?;
    let db = stage(
        Database::from_audit_env().await,
        "broker_audit_login_refused",
    )?;
    let b = Broker {
        config,
        http,
        db,
        output,
        client_secret,
        decision_secret,
        clock_key,
        epoch: now()?,
        started: Instant::now(),
    };
    bounded(b.audit("broker_started", None, false)).await?;
    let mut shutdown = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut current: Option<Candidate> = None;
    let mut next = Instant::now();
    let mut failures = 0u32;
    loop {
        tokio::select! {
            _ = shutdown.recv() => break,
            result = tokio::signal::ctrl_c() => { result?; break; },
            _ = tokio::time::sleep(Duration::from_millis(100)) => (),
        }
        let time = match b.time() {
            Ok(t) => t,
            Err(_) => {
                b.output.remove()?;
                eprintln!("broker_clock_discontinuity");
                continue;
            }
        };
        if current.as_ref().is_some_and(|c| time >= c.exp) {
            b.output.remove()?;
            bounded(b.audit("broker_expired", current.as_ref(), false)).await?;
            current = None;
        }
        if Instant::now() < next {
            continue;
        }
        let result = bounded(async {
            if !b.membership().await? {
                b.output.remove()?;
                current = None;
                anyhow::bail!("membership refused");
            }
            let candidate = b.acquire().await?;
            b.audit("broker_acquired", Some(&candidate), true).await?;
            Ok(candidate)
        })
        .await;
        match result {
            Ok(candidate) => {
                if !bounded(b.replace(&candidate)).await? {
                    current = None;
                    next = Instant::now() + Duration::from_secs(30);
                    continue;
                }
                next = Instant::now()
                    + Duration::from_secs(
                        schedule(candidate.iat, candidate.exp).saturating_sub(b.time()?),
                    );
                current = Some(candidate);
                failures = 0;
            }
            Err(error) => {
                eprintln!("broker_renewal_refused");
                // A failed post-rename audit is potentially delivered; stop
                // renewal rather than continuing with ambiguous delivery state.
                bounded(b.audit("broker_renewal_refused", None, false)).await?;
                failures = failures.saturating_add(1);
                next = Instant::now()
                    + Duration::from_secs(retry_delay(failures, error.is::<Transient>()));
            }
        }
    }
    b.output.remove()?;
    bounded(b.audit("broker_shutdown", current.as_ref(), false)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn config() -> Config {
        serde_json::from_value(json!({
            "issuer":"https://idp.test/auth/v1", "token_endpoint":"https://idp.test/auth/v1/oidc/token",
            "jwks_endpoint":"https://idp.test/auth/v1/oidc/certs", "audience":"team-a", "client_id":"team-a",
            "subject":"team-a", "team":"a", "team_group":"a", "team_groups":["a","b"],
            "renewal_principal":"oidc~renew-a", "scope":"openid", "output_directory":"/run/team-a",
            "client_secret_file":"/run/secrets/client", "decision_secret_file":"/run/secrets/decision",
            "serve_endpoint":"https://serve.test", "ca_file":"/etc/ca.pem", "clock_file":"/run/clock.jwt",
            "clock_public_key_file":"/etc/clock.pem"
        })).unwrap()
    }
    fn claims() -> Claims {
        serde_json::from_value(
            json!({"sub":"team-a", "iss":"https://idp.test/auth/v1", "aud":"team-a",
            "iat":100, "exp":1000, "client_id":"team-a"}),
        )
        .unwrap()
    }
    #[test]
    fn d09_binding_expiry_and_missing_client_never_inferred() {
        assert!(config().validate().is_ok());
        assert!(claims().validate(&config(), 100).is_ok());
        assert!(claims().validate(&config(), 999).is_ok());
        assert!(claims().validate(&config(), 1000).is_err());
        assert!(claims().validate(&config(), 99).is_err());
        let mut c = claims();
        c.client_id = None;
        assert!(c.validate(&config(), 100).is_err());
        c.azp = Some("team-a".into());
        assert!(c.validate(&config(), 100).is_ok());
        c.client_id = Some("team-b".into());
        assert!(c.validate(&config(), 100).is_err());
        for (field, value) in [
            ("sub", json!("team-b")),
            ("iss", json!("https://evil.test")),
            ("aud", json!(["team-a", "team-b"])),
            ("exp", json!(1001)),
            ("nbf", json!(101)),
        ] {
            let mut value0 = json!({"sub":"team-a","iss":"https://idp.test/auth/v1","aud":"team-a",
                "iat":100,"exp":1000,"client_id":"team-a"});
            value0[field] = value;
            assert!(
                serde_json::from_value::<Claims>(value0)
                    .unwrap()
                    .validate(&config(), 100)
                    .is_err()
            );
        }
    }
    #[test]
    fn d09_refresh_uses_original_lifetime_not_remaining_or_extension() {
        assert_eq!(schedule(100, 1000), 700);
        assert_eq!(
            (1..=4).map(|n| retry_delay(n, true)).collect::<Vec<_>>(),
            vec![1, 2, 4, 30]
        );
        assert_eq!(retry_delay(1, false), 30);
        assert_eq!(schedule(100, 148), 132);
        assert!(publishable(100, 1000, 100).is_ok());
        assert!(publishable(100, 1000, 700).is_err());
        assert!(publishable(100, 1000, 701).is_err());
        assert!(https("http://idp.test").is_err());
        assert!(https("https://secret@idp.test").is_err());
        let mut c = config();
        c.renewal_principal = "oidc~team-a".into();
        assert!(c.validate().is_err());
        let mut c = config();
        c.team_groups.push("a".into());
        assert!(c.validate().is_err());
    }
    #[test]
    fn d09_duplicate_keys_and_clock_fail_closed() {
        let jwt = |claims: &str| {
            format!(
                "{}.{}.sig",
                URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#),
                URL_SAFE_NO_PAD.encode(claims)
            )
        };
        assert!(strict_jwt(&jwt(r#"{"exp":1,"exp":2}"#)).is_err());
        let value = json!({"iss":"datopsis-clock-collector","aud":"token-broker","iat":100,"exp":103,"jti":"measurement",
            "nodes": {"broker":{"measured_at":100,"offset_us":0,"uncertainty_us":1},
                "rauthy":{"measured_at":100,"offset_us":0,"uncertainty_us":1},
                "catalog":{"measured_at":100,"offset_us":0,"uncertainty_us":1}}});
        let c: Clock = serde_json::from_value(value.clone()).unwrap();
        assert!(c.validate(101).is_ok());
        assert!(c.validate(103).is_err());
        let mut bad = value;
        bad["nodes"]["broker"]["offset_us"] = json!(2_500_001);
        assert!(
            serde_json::from_value::<Clock>(bad)
                .unwrap()
                .validate(101)
                .is_err()
        );
    }
}
