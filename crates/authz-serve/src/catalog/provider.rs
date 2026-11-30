//! Provider A only. Future B replaces acquisition, not the gateway policy/audit.
use super::{Gateway, Identity, now};
use anyhow::{Result, ensure};
use authz_core::catalog::CatalogTable;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Read,
    ReadWriteDelete,
}
impl Scope {
    pub fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::ReadWriteDelete => "read_write_delete",
        }
    }
}
/// Intentionally no Debug or Serialize: contains secret material.
pub struct Envelope {
    pub config: Value,
    pub storage: Value,
    pub issued_at: u64,
    pub expires_at: u64,
    pub fingerprint: String,
}
pub struct Request<'a> {
    pub identity: &'a Identity,
    pub table: &'a CatalogTable,
    pub table_uuid: &'a str,
    pub scope: Scope,
    pub revision: i64,
    pub correlation: &'a str,
    pub duration: u64,
    pub path: &'a str,
}
pub trait CredentialProvider {
    async fn acquire(&self, request: Request<'_>) -> Result<Envelope>;
}
pub struct LakekeeperVended<'a>(pub &'a Gateway);
impl CredentialProvider for LakekeeperVended<'_> {
    async fn acquire(&self, r: Request<'_>) -> Result<Envelope> {
        ensure!(
            r.duration == 900
                && r.revision >= 0
                && !r.correlation.is_empty()
                && authz_core::catalog::uuid(r.table_uuid),
            "invalid credential request"
        );
        ensure!(
            self.0
                .cfg
                .warehouses
                .get(&r.table.warehouse)
                .is_some_and(|w| w.uuid == r.table.warehouse),
            "warehouse identity mismatch"
        );
        let body = self
            .0
            .upstream("GET", r.path, &r.identity.token, None, "vended-credentials")
            .await?
            .1;
        let envelope = validate(&body, r.table, r.scope, now()?)?;
        validate_storage(
            &envelope.config,
            &self.0.cfg.storage_endpoint,
            &self.0.cfg.storage_region,
            self.0.cfg.storage_path_style_access,
        )?;
        Ok(envelope)
    }
}
fn validate_storage(config: &Value, endpoint: &str, region: &str, path_style: bool) -> Result<()> {
    ensure!(
        config["s3.endpoint"] == endpoint,
        "credential endpoint mismatch"
    );
    ensure!(config["s3.region"] == region, "credential region mismatch");
    ensure!(
        config["s3.path-style-access"] == if path_style { "true" } else { "false" },
        "credential path style mismatch"
    );
    if let Some(client_region) = config.get("client.region") {
        ensure!(client_region == region, "credential region mismatch");
    }
    Ok(())
}
const FIELDS: &[&str] = &[
    "s3.access-key-id",
    "s3.secret-access-key",
    "s3.session-token",
    "s3.session-token-expires-at-ms",
    "expiration-time",
    "s3.endpoint",
    "s3.region",
    "s3.path-style-access",
    "client.region",
    "client.refresh-credentials-endpoint",
];
fn known_config(config: &Value) -> Result<()> {
    let config = config
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("invalid storage config"))?;
    ensure!(
        config.keys().all(|key| FIELDS.contains(&key.as_str())),
        "unknown credential config field"
    );
    Ok(())
}
fn string<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("missing credential field"))
}
fn integer(value: &Value, key: &str) -> Result<u64> {
    let n = value
        .get(key)
        .ok_or_else(|| anyhow::anyhow!("missing expiration"))?;
    n.as_u64()
        .or_else(|| n.as_str()?.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("invalid expiration"))
}
pub fn expected_policy(root: &str, scope: Scope) -> Result<Value> {
    ensure!(authz_core::catalog::root(root), "invalid policy root");
    let (bucket, key) = root.strip_prefix("s3://").unwrap().split_once('/').unwrap();
    let arn = format!("arn:aws:s3:::{bucket}");
    let mut actions = vec!["s3:GetObject", "s3:GetObjectVersion"];
    if scope == Scope::ReadWriteDelete {
        actions.extend([
            "s3:PutObject",
            "s3:DeleteObject",
            "s3:AbortMultipartUpload",
            "s3:ListMultipartUploadParts",
        ])
    }
    // SeaweedFS's bound `spol` serializes Action/Resource as arrays, including
    // singleton values (D1 native run 46323576530). Compare that exact form;
    // do not broaden actions, roots, conditions or accepted policy fields.
    Ok(json!({"Version":"2012-10-17","Statement":[
        {"Sid":"TableAccess","Effect":"Allow","Action":actions,"Resource":[format!("{arn}/{key}/*")]},
        {"Sid":"ListBucketForFolder","Effect":"Allow","Action":["s3:ListBucket"],"Resource":[arn],"Condition":{"StringLike":{"s3:prefix":format!("{key}/*")}}},
        {"Sid":"GetBucketLocation","Effect":"Allow","Action":["s3:GetBucketLocation"],"Resource":[arn]}
    ]}))
}
pub fn validate(body: &Value, table: &CatalogTable, scope: Scope, now: u64) -> Result<Envelope> {
    ensure!(
        body.as_object()
            .is_some_and(|object| object.keys().all(|k| [
                "metadata",
                "metadata-location",
                "config",
                "storage-credentials"
            ]
            .contains(&k.as_str()))),
        "unknown credential response field"
    );
    let entries = body
        .get("storage-credentials")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("missing storage credentials"))?;
    ensure!(entries.len() == 1, "multiple credential scopes");
    let entry = &entries[0];
    ensure!(
        entry.as_object().is_some_and(|object| object.len() == 2
            && object.contains_key("prefix")
            && object.contains_key("config")),
        "unknown credential entry field"
    );
    ensure!(
        string(entry, "prefix")?.trim_end_matches('/') == table.root,
        "credential prefix mismatch"
    );
    let config = entry
        .get("config")
        .ok_or_else(|| anyhow::anyhow!("missing config"))?;
    known_config(config)?;
    let access = string(config, "s3.access-key-id")?;
    let secret = string(config, "s3.secret-access-key")?;
    let token = string(config, "s3.session-token")?;
    ensure!(
        access.len() <= 256 && secret.len() <= 1024 && token.len() <= 16384,
        "oversized credential"
    );
    let claims = super::token_payload(token)?;
    let issued = integer(&claims, "iat")?;
    let expiry = integer(&claims, "exp")?;
    ensure!(
        issued <= now && now < expiry && expiry > issued && expiry - issued <= 900,
        "invalid credential lifetime"
    );
    ensure!(
        integer(config, "s3.session-token-expires-at-ms")?
            == expiry
                .checked_mul(1000)
                .ok_or_else(|| anyhow::anyhow!("expiration overflow"))?,
        "expiration disagreement"
    );
    if let Some(exp) = config.get("expiration-time") {
        ensure!(
            exp.as_str()
                .and_then(|s| s.parse::<u64>().ok())
                .or_else(|| exp.as_u64())
                == Some(expiry * 1000),
            "expiration disagreement"
        );
    }
    let policy = claims
        .get("spol")
        .ok_or_else(|| anyhow::anyhow!("missing bound session policy"))?;
    let policy = if let Some(text) = policy.as_str() {
        super::json::parse(text.as_bytes())?
    } else {
        policy.clone()
    };
    ensure!(
        policy == expected_policy(&table.root, scope)?,
        "session policy scope mismatch"
    );
    if let Some(top) = body.get("config") {
        // Pinned Lakekeeper s3.rs also emits the legacy region alias in the
        // table config (not the credential entry). It must agree exactly.
        ensure!(
            top.as_object().is_some_and(|object| object
                .keys()
                .all(|key| FIELDS.contains(&key.as_str()) || key == "region")),
            "unknown credential config field"
        );
        if let Some(region) = top.get("region") {
            ensure!(
                Some(region) == config.get("s3.region"),
                "credential region mismatch"
            );
        }
        for key in [
            "s3.access-key-id",
            "s3.secret-access-key",
            "s3.session-token",
        ] {
            ensure!(top.get(key) == config.get(key), "credential forms disagree");
        }
        for key in FIELDS {
            if let Some(value) = top.get(key) {
                ensure!(Some(value) == config.get(key), "credential forms disagree");
            }
        }
    }
    // Unknown/signing/static-alternative fields are refused, never just dropped.
    let mut out = json!({"s3.access-key-id":access,"s3.secret-access-key":secret,"s3.session-token":token,"s3.session-token-expires-at-ms":(expiry*1000).to_string(),"expiration-time":(expiry*1000).to_string()});
    for key in ["s3.endpoint", "s3.region", "s3.path-style-access"] {
        string(config, key)?;
        if let Some(v) = config.get(key) {
            ensure!(v.is_string(), "invalid storage config");
            out[key] = v.clone();
        }
    }
    for key in ["client.region", "client.refresh-credentials-endpoint"] {
        if let Some(value) = config.get(key) {
            ensure!(value.is_string(), "invalid storage config");
            if key == "client.region" {
                out[key] = value.clone();
            }
        }
    }
    let storage = json!([{"prefix":table.root,"config":out.clone()}]);
    Ok(Envelope {
        config: out,
        storage,
        issued_at: issued,
        expires_at: expiry,
        fingerprint: super::fingerprint(access.as_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    fn fixture(scope: Scope, iat: u64, exp: u64) -> (Value, CatalogTable) {
        let table = CatalogTable {
            policy_revision: 0,
            warehouse: "00000000-0000-0000-0000-000000000001".into(),
            root: "s3://lake/phase-d/00000000-0000-0000-0000-000000000002".into(),
            classification: authz_core::catalog::Classification::DirectAllowed,
            rule_state: authz_core::catalog::RuleState::Effective,
            drain_until: 0,
            latest_direct_expiry: 0,
        };
        let payload =
            json!({"iat":iat,"exp":exp,"spol":expected_policy(&table.root,scope).unwrap()});
        let token = format!(
            "e30.{}.trusted-origin-signature",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
        );
        let config = json!({"s3.access-key-id":"temporary-access","s3.secret-access-key":"secret","s3.session-token":token,"s3.session-token-expires-at-ms":(exp*1000).to_string(),"expiration-time":(exp*1000).to_string(),"s3.endpoint":"https://s3.test","s3.region":"local","s3.path-style-access":"true"});
        (
            json!({"config":config,"storage-credentials":[{"prefix":table.root,"config":config}]}),
            table,
        )
    }
    #[test]
    fn d05_pinned_table_region_alias_agrees_and_unknown_credential_fields_deny() {
        let (mut body, table) = fixture(Scope::Read, 100, 1000);
        body["config"]["region"] = json!("local");
        assert!(validate(&body, &table, Scope::Read, 101).is_ok());
        for region in [json!("other"), json!(true), Value::Null] {
            body["config"]["region"] = region;
            assert!(validate(&body, &table, Scope::Read, 101).is_err());
        }
        body["config"]["region"] = json!("local");
        body["storage-credentials"][0]["config"]["region"] = json!("local");
        assert!(validate(&body, &table, Scope::Read, 101).is_err());
        body["storage-credentials"][0]["config"]
            .as_object_mut()
            .unwrap()
            .remove("region");
        body["config"]["unknown"] = json!("local");
        assert!(validate(&body, &table, Scope::Read, 101).is_err());
    }
    #[test]
    fn d05_expired_or_long_total_lifetime_denies_valid_and_cached_controls_succeed() {
        let (b, t) = fixture(Scope::Read, 100, 1000);
        assert!(validate(&b, &t, Scope::Read, 101).is_ok());
        assert!(validate(&b, &t, Scope::Read, 550).is_ok());
        assert!(validate(&b, &t, Scope::Read, 1000).is_err());
        let (b, t) = fixture(Scope::Read, 100, 3700);
        assert!(validate(&b, &t, Scope::Read, 3000).is_err());
    }
    #[test]
    fn d05_pinned_bound_policy_control_and_extra_permissions_or_resources_deny() {
        // Sanitized policy from D1 run 46323576530, changing only bucket/UUID.
        let policy: Value = serde_json::from_str(include_str!("testdata/spol-read.json")).unwrap();
        let (body, table) = fixture(Scope::Read, 100, 1000);
        assert_eq!(expected_policy(&table.root, Scope::Read).unwrap(), policy);
        let check = |policy: Value| {
            let mut body = body.clone();
            let token = format!(
                "e30.{}.trusted-origin-signature",
                URL_SAFE_NO_PAD.encode(
                    serde_json::to_vec(&json!({"iat":100,"exp":1000,"spol":policy})).unwrap()
                )
            );
            body["config"]["s3.session-token"] = token.clone().into();
            body["storage-credentials"][0]["config"]["s3.session-token"] = token.into();
            validate(&body, &table, Scope::Read, 101).is_ok()
        };
        assert!(check(policy.clone()));
        let mut changed = policy.clone();
        changed["Statement"][0]["Action"]
            .as_array_mut()
            .unwrap()
            .push("s3:PutObject".into());
        assert!(!check(changed));
        let mut changed = policy.clone();
        changed["Statement"][0]["Resource"]
            .as_array_mut()
            .unwrap()
            .push("arn:aws:s3:::lake/other/*".into());
        assert!(!check(changed));
        let mut changed = policy.clone();
        changed["Statement"][1]
            .as_object_mut()
            .unwrap()
            .remove("Condition");
        assert!(!check(changed));
        let mut changed = policy;
        changed["Statement"][0]["Resource"] = "arn:aws:s3:::lake/*".into();
        assert!(!check(changed));
    }
    #[test]
    fn d05_tampered_policy_wrong_prefix_or_inconsistent_expiry_denies() {
        let (mut b, t) = fixture(Scope::ReadWriteDelete, 100, 1000);
        assert!(validate(&b, &t, Scope::Read, 101).is_err());
        b["storage-credentials"][0]["prefix"] = "s3://lake/other".into();
        assert!(validate(&b, &t, Scope::ReadWriteDelete, 101).is_err());
        let (mut b, t) = fixture(Scope::Read, 100, 1000);
        b["storage-credentials"][0]["config"]["expiration-time"] = "1001".into();
        assert!(validate(&b, &t, Scope::Read, 101).is_err());
    }
    #[test]
    fn d04_static_missing_or_multiple_credentials_never_pass() {
        let (mut b, t) = fixture(Scope::Read, 100, 1000);
        b["storage-credentials"][0]["config"]
            .as_object_mut()
            .unwrap()
            .remove("s3.session-token");
        assert!(validate(&b, &t, Scope::Read, 101).is_err());
        let (mut b, t) = fixture(Scope::Read, 100, 1000);
        let second = b["storage-credentials"][0].clone();
        b["storage-credentials"]
            .as_array_mut()
            .unwrap()
            .push(second);
        assert!(validate(&b, &t, Scope::Read, 101).is_err());
    }
    #[test]
    fn d04_unknown_signing_or_static_alternatives_never_pass() {
        for key in [
            "signer.uri",
            "s3.signer.uri",
            "s3.remote-signing-enabled",
            "alternative.static-key",
            "unknown",
        ] {
            for top in [false, true] {
                let (mut body, table) = fixture(Scope::Read, 100, 1000);
                if top {
                    body["config"][key] = "unqualified".into();
                } else {
                    body["storage-credentials"][0]["config"][key] = "unqualified".into();
                }
                assert!(validate(&body, &table, Scope::Read, 101).is_err());
            }
        }
        let (body, table) = fixture(Scope::Read, 100, 1000);
        let e = validate(&body, &table, Scope::Read, 101).unwrap();
        assert!(validate_storage(&e.config, "https://s3.test", "local", true).is_ok());
        for (endpoint, region, style) in [
            ("https://other.test", "local", true),
            ("https://s3.test", "other", true),
            ("https://s3.test", "local", false),
        ] {
            assert!(validate_storage(&e.config, endpoint, region, style).is_err());
        }
        assert_eq!(e.fingerprint.len(), 64);
        use sha2::{Digest, Sha256};
        assert_ne!(
            e.fingerprint,
            format!("{:x}", Sha256::digest(b"temporary-access"))
        );
    }
}
