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
    let e = decode::<Evidence>(std::str::from_utf8(&bytes)?.trim(), key, &validation)?.claims;
    e.validate(super::now()?)?;
    Ok(e)
}
#[cfg(test)]
mod tests {
    use super::*;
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
