//! A private collector signs measured chrony bounds, never a client assertion.
use anyhow::{Result, ensure};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub measured_at: u64,
    pub offset_us: i64,
    pub uncertainty_us: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub iss: String,
    pub aud: String,
    pub iat: u64,
    pub exp: u64,
    pub jti: String,
    pub nodes: BTreeMap<String, Observation>,
}
impl Evidence {
    pub fn validate(&self, now: u64) -> Result<()> {
        ensure!(
            self.iss == "datopsis-clock-collector" && self.aud == "catalog-gateway",
            "clock binding"
        );
        ensure!(
            self.iat <= now && now < self.exp && self.exp <= self.iat.saturating_add(3),
            "clock validity"
        );
        ensure!(
            !self.jti.is_empty()
                && self.jti.len() <= 128
                && self
                    .jti
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
            "clock evidence ID"
        );
        ensure!(self.nodes.len() == 4, "clock observations missing");
        for node in ["gateway", "lakekeeper", "sts", "storage"] {
            let n = self
                .nodes
                .get(node)
                .ok_or_else(|| anyhow::anyhow!("missing clock node"))?;
            // Each host is within 2.5 s of the same UTC reference; pairwise <=5 s.
            ensure!(
                n.measured_at <= now
                    && now.saturating_sub(n.measured_at) <= 2
                    && n.offset_us.unsigned_abs().saturating_add(n.uncertainty_us) <= 2_500_000,
                "unhealthy clock"
            );
        }
        Ok(())
    }
}
pub fn read(path: &str, key: &DecodingKey) -> Result<Evidence> {
    let bytes = std::fs::read(path)?;
    ensure!(bytes.len() <= 8192, "oversized clock evidence");
    let mut validation = Validation::new(Algorithm::RS256);
    validation.leeway = 0;
    validation.set_issuer(&["datopsis-clock-collector"]);
    validation.set_audience(&["catalog-gateway"]);
    validation.set_required_spec_claims(&["iss", "aud", "iat", "exp", "jti"]);
    let token = std::str::from_utf8(&bytes)?.trim();
    strict(token)?;
    let e = decode::<Evidence>(token, key, &validation)?.claims;
    e.validate(super::now()?)?;
    Ok(e)
}
/// Header and claims must be unambiguous JSON: a duplicate key at any level
/// (claims, `nodes`, an observation) refuses instead of last-value-wins (review G4).
fn strict(token: &str) -> Result<()> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let parts: Vec<_> = token.split('.').collect();
    ensure!(parts.len() == 3, "malformed clock evidence");
    for part in &parts[..2] {
        super::json::parse(&URL_SAFE_NO_PAD.decode(part)?)?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    fn token(header: &str, claims: &str) -> String {
        format!(
            "{}.{}.signature",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims)
        )
    }
    #[test]
    fn d06_clock_evidence_refuses_duplicate_keys_at_every_level() {
        let header = r#"{"alg":"RS256","typ":"JWT"}"#;
        let node = r#"{"measured_at":100,"offset_us":0,"uncertainty_us":1000}"#;
        let nodes =
            format!(r#"{{"gateway":{node},"lakekeeper":{node},"sts":{node},"storage":{node}}}"#);
        let claims = |prefix: &str, nodes: &str| {
            format!(
                r#"{{{prefix}"iss":"datopsis-clock-collector","aud":"catalog-gateway","iat":100,"exp":103,"jti":"x","nodes":{nodes}}}"#
            )
        };
        assert!(strict(&token(header, &claims("", &nodes))).is_ok());
        for bad in [
            token(r#"{"alg":"RS256","alg":"none"}"#, &claims("", &nodes)),
            token(header, &claims(r#""exp":999999,"#, &nodes)),
            token(
                header,
                &claims(
                    "",
                    &nodes.replacen("{", &format!("{{\"gateway\":{node},"), 1),
                ),
            ),
            token(
                header,
                &claims(
                    "",
                    &nodes.replacen(
                        "\"offset_us\":0",
                        "\"offset_us\":0,\"offset_us\":4000000",
                        1,
                    ),
                ),
            ),
            "only.two".into(),
        ] {
            assert!(strict(&bad).is_err(), "{bad}");
        }
    }
    fn control() -> Evidence {
        serde_json::from_value(serde_json::json!({"iss":"datopsis-clock-collector","aud":"catalog-gateway","iat":100,"exp":103,"jti":"observation-100","nodes": {
            "gateway":{"measured_at":100,"offset_us":0,"uncertainty_us":1000},
            "lakekeeper":{"measured_at":100,"offset_us":0,"uncertainty_us":1000},
            "sts":{"measured_at":100,"offset_us":0,"uncertainty_us":1000},
            "storage":{"measured_at":100,"offset_us":0,"uncertainty_us":1000}
        }})).unwrap()
    }
    #[test]
    fn d06_clock_missing_stale_out_of_bound_denies_with_valid_control() {
        assert!(control().validate(101).is_ok());
        assert!(control().validate(103).is_err());
        let mut e = control();
        e.nodes.remove("sts");
        assert!(e.validate(101).is_err());
        let mut e = control();
        e.nodes.get_mut("storage").unwrap().offset_us = 2_500_001;
        assert!(e.validate(101).is_err());
        let mut e = control();
        e.nodes.get_mut("gateway").unwrap().measured_at = 98;
        assert!(e.validate(101).is_err());
        let mut e = control();
        e.nodes.get_mut("storage").unwrap().uncertainty_us = u64::MAX;
        assert!(e.validate(101).is_err());
        let mut e = control();
        e.exp = 104;
        assert!(e.validate(101).is_err());
    }
}
