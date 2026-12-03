//! Phase D D2 adversarial review of the catalog gateway. Each test asserts the
//! REQUIRED secure behaviour against the real gateway functions; a failing test
//! is a finding for owner triage (docs/evals/phase-d-d2-adversarial-review.md),
//! never fixed, skipped or relaxed here. Clock keys are generated per run with
//! the openssl CLI in a private temporary directory; nothing is committed.
//! Run with: cargo test -p authz-serve -- --ignored adversarial
use super::provider::{Scope, expected_policy, validate};
use super::routes::{classify, validate_query};
use super::*;
use authz_core::catalog::{CatalogTable, Classification, RuleState};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::path::{Path, PathBuf};
use std::process::Command;

const W: &str = "00000000-0000-0000-0000-000000000001";
const T: &str = "00000000-0000-0000-0000-000000000002";
const ROOT: &str = "s3://lake/phase-d/00000000-0000-0000-0000-000000000002";
const OTHER: &str = "00000000-0000-0000-0000-000000000003";

fn table() -> CatalogTable {
    CatalogTable {
        policy_revision: 0,
        warehouse: W.into(),
        root: ROOT.into(),
        classification: Classification::DirectAllowed,
        rule_state: RuleState::Effective,
        drain_until: 0,
        latest_direct_expiry: 0,
    }
}
fn session_token(payload: &Value) -> String {
    format!(
        "e30.{}.trusted-origin-signature",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap())
    )
}
/// A valid pinned-Lakekeeper-shaped vended response (top-level alias included).
fn vended(iat: u64, exp: u64) -> Value {
    let token = session_token(
        &json!({"iat":iat,"exp":exp,"spol":expected_policy(ROOT, Scope::Read).unwrap()}),
    );
    let config = json!({"s3.access-key-id":"ADV-ACCESS","s3.secret-access-key":"ADV-SECRET","s3.session-token":token,"s3.session-token-expires-at-ms":(exp*1000).to_string(),"expiration-time":(exp*1000).to_string(),"s3.endpoint":"https://s3.test","s3.region":"local","s3.path-style-access":"true"});
    let mut top = config.clone();
    top["region"] = "local".into();
    json!({"metadata-location":format!("{ROOT}/metadata/v1.json"),"metadata":{"table-uuid":T,"location":ROOT},"config":top,"storage-credentials":[{"prefix":ROOT,"config":config}]})
}

#[test]
#[ignore = "D2 adversarial review: run with --ignored adversarial"]
fn adversarial_d2_route_encoding_tricks_never_reach_an_unlisted_route() {
    let t = format!("/catalog/v1/{W}/namespaces/ns/tables/t");
    // Controls: the reviewed routes, including the only allowed encoding (%1F).
    assert_eq!(classify("GET", &t).unwrap().0, Route::Load);
    assert_eq!(
        classify("GET", &format!("{t}/credentials")).unwrap().0,
        Route::Credentials
    );
    assert_eq!(
        classify("GET", &format!("/catalog/v1/{W}/namespaces/a%1Fb/tables/t"))
            .unwrap()
            .0,
        Route::Load
    );
    let long = format!("/catalog/v1/{W}/namespaces/ns/tables/{}", "t".repeat(4096));
    let upper = "0000000A-0000-0000-0000-00000000000B"; // upper-case hex warehouse UUID
    let tricks: Vec<(&str, String)> = vec![
        ("GET", format!("{t}%2Fcredentials")),
        ("GET", format!("{t}%2fcredentials")),
        (
            "GET",
            format!("/catalog/v1/{W}/namespaces/ns%2Ftables%2Ft/credentials"),
        ),
        ("GET", format!("/catalog/v1/{W}/namespaces/%2e%2e/tables/t")),
        (
            "GET",
            format!("/catalog/v1/{W}/namespaces/ns/tables/%2e%2e"),
        ),
        (
            "GET",
            format!("/catalog/v1/{W}/namespaces/ns%251F/tables/t"),
        ),
        ("GET", format!("/catalog/v1/{W}/namespaces/ns%00/tables/t")),
        ("GET", format!("/catalog/v1/{W}/namespaces/ns/tables/t%1F")),
        ("GET", format!("{t}/./credentials")),
        ("GET", format!("{t}/../../../../../management/v1/warehouse")),
        ("GET", format!("{t}/")),
        ("GET", format!("/catalog/v1/{W}/namespaces//tables/t")),
        ("GET", format!("//catalog/v1/{W}/namespaces/ns/tables/t")),
        ("GET", format!("{t};jsessionid=1")),
        ("GET", format!("/catalog/v1/{W};x=1/namespaces/ns/tables/t")),
        ("GET", format!("/CATALOG/v1/{W}/namespaces/ns/tables/t")),
        ("GET", format!("/catalog/V1/{W}/namespaces/ns/tables/t")),
        ("GET", format!("/catalog/v1/{upper}/namespaces/ns/tables/t")),
        ("GET", format!("/catalog/v1/{W}/Namespaces/ns/tables/t")),
        ("GET", format!("{t}/Credentials")),
        ("GET", format!("{t}\u{e4}")),
        ("GET", format!("{t}\u{ff0f}credentials")),
        ("GET", format!("{t}\\credentials")),
        ("GET", format!("{t}?snapshots=all")),
        ("GET", format!("{t}#credentials")),
        ("GET", format!("{t}/credentials/extra")),
        ("GET", format!("{t}/refresh")),
        ("GET", format!("{t}/metrics")),
        ("POST", format!("{t}/plan")),
        ("GET", format!("{t}/plan/p1")),
        ("POST", format!("{t}/tasks")),
        ("POST", format!("{t}/credentials")),
        ("DELETE", format!("{t}/credentials")),
        ("HEAD", format!("{t}/credentials")),
        ("PUT", t.clone()),
        ("PATCH", t.clone()),
        ("OPTIONS", t.clone()),
        ("TRACE", t.clone()),
        ("CONNECT", t.clone()),
        ("get", t.clone()),
        ("Get", t.clone()),
        ("GET", format!("/catalog/v1/{W}/namespaces/ns/register")),
        (
            "GET",
            format!("/catalog/v1/{W}/namespaces/ns/views/v/credentials"),
        ),
        ("GET", format!("/catalog/v1/{W}/config")),
        ("GET", "/catalog/v1/config/".into()),
        ("POST", "/catalog/v1/config".into()),
        ("HEAD", "/catalog/v1/config".into()),
        ("GET", "/catalog/v1/".into()),
        ("GET", "/catalog/v1/oauth/tokens".into()),
        ("POST", "/catalog/v1/oauth/tokens".into()),
        ("POST", "/catalog/v1/aws/s3/sign".into()),
        ("POST", format!("/catalog/v1/{W}/v1/aws/s3/sign")),
        ("POST", format!("/{W}/v1/aws/s3/sign")),
        ("GET", "/management/v1/info".into()),
        ("GET", "/management/v1/warehouse".into()),
        ("POST", "/management/v1/bootstrap".into()),
        (
            "GET",
            format!("/lakekeeper/v1/{W}/namespaces/ns/generic-tables/t/credentials"),
        ),
        (
            "DELETE",
            format!("/lakekeeper/v1/{W}/namespaces/ns/generic-tables/t"),
        ),
        ("POST", format!("/lakekeeper/v1/{W}/generic-tables/rename")),
        ("GET", "/health".into()),
        ("GET", "/metrics".into()),
        ("GET", "/swagger-ui/".into()),
        ("GET", "/api-docs/management/v1/openapi.json".into()),
        ("GET", "*".into()),
        ("GET", "".into()),
        ("GET", long),
    ];
    let reached: Vec<_> = tricks
        .iter()
        .enumerate()
        .filter(|(_, (m, p))| classify(m, p).is_ok())
        .map(|(i, (m, p))| (i, *m, p.escape_debug().to_string()))
        .collect();
    assert!(reached.is_empty(), "unlisted routes admitted: {reached:?}");
}

#[test]
#[ignore = "D2 adversarial review: run with --ignored adversarial"]
fn adversarial_d2_snapshot_selector_allowance_is_exact_and_load_only() {
    for q in ["snapshots=all", "snapshots=refs"] {
        assert!(validate_query(Route::Load, Some(q)).is_ok());
    }
    for q in [
        "snapshots=all%00",
        "snapshots=refs;",
        "snapshots=all;x=1",
        "SNAPSHOTS=all",
        "Snapshots=all",
        "snapshots=All",
        "snapshots=all ",
        " snapshots=all",
        "snapshots =all",
        "snapshots=all#",
        "snapshots=all&snapshots=all",
        "snapshots=all%26warehouse=x",
        "snapshots=refs&purgeRequested=true",
        "snapshots[]=all",
        "snapshots=all=refs",
        "snapshots",
        "=all",
        "&snapshots=all",
        "snapshots=%72efs",
        "snapshots=a%6cl",
        "snapshots=all\0",
        "snapshots=\u{ff41}ll",
    ] {
        assert!(validate_query(Route::Load, Some(q)).is_err(), "{q:?}");
    }
    for route in [
        Route::Credentials,
        Route::Create,
        Route::Register,
        Route::View,
        Route::Keyless,
    ] {
        for q in ["snapshots=refs", "snapshots=all", "purgeRequested=true", ""] {
            assert!(validate_query(route, Some(q)).is_err(), "{route:?} {q}");
        }
    }
}

#[test]
#[ignore = "D2 adversarial review: run with --ignored adversarial"]
fn adversarial_d2_file_locations_outside_the_canonical_root_never_count_as_contained() {
    // Control: an ordinary contained layout.
    let contained = json!({"metadata-location":format!("{ROOT}/metadata/v1.json"),"metadata":{"location":ROOT,"properties":{"write.data.path":format!("{ROOT}/data")},"snapshots":[{"manifest-list":format!("{ROOT}/metadata/snap.avro")}]}});
    assert!(validate_locations(&contained, ROOT).is_ok());
    let other = format!("s3://lake/phase-d/{OTHER}");
    // Required: containment cannot be established for any of these, so none may vend.
    let cases = [
        (
            "manifest-list dot-segment traversal",
            json!({"metadata":{"location":ROOT,"snapshots":[{"manifest-list":format!("{ROOT}/../{OTHER}/metadata/snap.avro")}]}}),
        ),
        (
            "metadata-location dot-segment traversal",
            json!({"metadata-location":format!("{ROOT}/metadata/../../{OTHER}/metadata/v1.json"),"metadata":{"location":ROOT}}),
        ),
        (
            "write.data.path dot-segment traversal",
            json!({"metadata":{"location":ROOT,"properties":{"write.data.path":format!("{ROOT}/../{OTHER}/data")}}}),
        ),
        (
            "legacy write.folder-storage.path with s3a scheme",
            json!({"metadata":{"location":ROOT,"properties":{"write.folder-storage.path":other.replacen("s3://", "s3a://", 1)}}}),
        ),
        (
            "v1 manifests list with s3a scheme",
            json!({"metadata":{"location":ROOT,"snapshots":[{"manifests":[format!("{}/m.avro", other.replacen("s3://", "s3a://", 1))]}]}}),
        ),
        (
            "upper-case scheme outside root",
            json!({"metadata":{"location":ROOT,"properties":{"write.folder-storage.path":other.replacen("s3://", "S3://", 1)}}}),
        ),
    ];
    let accepted: Vec<_> = cases
        .iter()
        .filter(|(_, v)| validate_locations(v, ROOT).is_ok())
        .map(|(name, _)| *name)
        .collect();
    assert!(
        accepted.is_empty(),
        "treated as contained (eligible for a direct credential): {accepted:?}"
    );
}

#[test]
#[ignore = "D2 adversarial review: run with --ignored adversarial"]
fn adversarial_d2_credential_lifetime_shape_and_signing_variants_are_refused() {
    let now = 1_000_101;
    let (iat, exp) = (1_000_100, 1_000_900);
    assert!(validate(&vended(iat, exp), &table(), Scope::Read, now).is_ok());
    let mut cases: Vec<(&str, Value)> = vec![
        ("future iat", vended(now + 1, now + 800)),
        ("exp equals iat", vended(iat, iat)),
        ("901 s total lifetime", vended(iat, iat + 901)),
        ("already expired", vended(now - 900, now)),
    ];
    let mut add = |name, f: &dyn Fn(&mut Value)| {
        let mut v = vended(iat, exp);
        f(&mut v);
        cases.push((name, v));
    };
    add("expires-at-ms off by one", &|v| {
        let ms = format!("{}", exp * 1000 + 1);
        v["storage-credentials"][0]["config"]["s3.session-token-expires-at-ms"] = ms.clone().into();
        v["config"]["s3.session-token-expires-at-ms"] = ms.into();
    });
    add("top and entry expiration disagree", &|v| {
        v["config"]["expiration-time"] = format!("{}", exp * 1000 + 1000).into();
    });
    add("top-level different session token", &|v| {
        v["config"]["s3.session-token"] = session_token(&json!({"iat":iat,"exp":exp,"spol":expected_policy(ROOT, Scope::ReadWriteDelete).unwrap()})).into();
    });
    add("top-level missing secret", &|v| {
        v["config"]
            .as_object_mut()
            .unwrap()
            .remove("s3.secret-access-key");
    });
    add("region alias inside credential entry", &|v| {
        v["storage-credentials"][0]["config"]["region"] = "local".into();
    });
    add("top-level region alias disagrees", &|v| {
        v["config"]["region"] = "us-east-1".into();
    });
    add("path style as JSON boolean", &|v| {
        v["storage-credentials"][0]["config"]["s3.path-style-access"] = true.into();
        v["config"]["s3.path-style-access"] = true.into();
    });
    for key in [
        "s3.remote-signing-enabled",
        "s3.signer.uri",
        "s3.signer.endpoint",
        "s3.proxy-uri",
        "s3.sse.key",
        "client.assume-role.arn",
        "s3.access-key-id ",
        "S3.ACCESS-KEY-ID",
    ] {
        add(key, &|v| {
            v["storage-credentials"][0]["config"][key] = "false".into();
        });
    }
    add("float iat", &|v| {
        let t = session_token(
            &json!({"iat":1000100.5,"exp":exp,"spol":expected_policy(ROOT, Scope::Read).unwrap()}),
        );
        v["storage-credentials"][0]["config"]["s3.session-token"] = t.clone().into();
        v["config"]["s3.session-token"] = t.into();
    });
    add("two-part session token", &|v| {
        v["storage-credentials"][0]["config"]["s3.session-token"] = "e30.e30".into();
        v["config"]["s3.session-token"] = "e30.e30".into();
    });
    add("duplicate keys in session policy text", &|v| {
        let policy = serde_json::to_string(&expected_policy(ROOT, Scope::Read).unwrap()).unwrap();
        let duplicated = policy.replacen("{", "{\"Version\":\"2012-10-17\",", 1);
        let t = session_token(&json!({"iat":iat,"exp":exp,"spol":duplicated}));
        v["storage-credentials"][0]["config"]["s3.session-token"] = t.clone().into();
        v["config"]["s3.session-token"] = t.into();
    });
    add("extra policy statement", &|v| {
        let mut policy = expected_policy(ROOT, Scope::Read).unwrap();
        policy["Statement"].as_array_mut().unwrap().push(
            json!({"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::lake/*"]}),
        );
        let t = session_token(&json!({"iat":iat,"exp":exp,"spol":policy}));
        v["storage-credentials"][0]["config"]["s3.session-token"] = t.clone().into();
        v["config"]["s3.session-token"] = t.into();
    });
    add("missing bound policy", &|v| {
        let t = session_token(&json!({"iat":iat,"exp":exp}));
        v["storage-credentials"][0]["config"]["s3.session-token"] = t.clone().into();
        v["config"]["s3.session-token"] = t.into();
    });
    add("prefix is parent of root", &|v| {
        v["storage-credentials"][0]["prefix"] = "s3://lake/phase-d".into();
    });
    add("prefix is below root", &|v| {
        v["storage-credentials"][0]["prefix"] = format!("{ROOT}/data").into();
    });
    add("empty credential list", &|v| {
        v["storage-credentials"] = json!([]);
    });
    add("credential entry config not an object", &|v| {
        v["storage-credentials"][0]["config"] = "x".into();
    });
    add("unknown response field", &|v| {
        v["endpoints"] = json!(["GET /v1/{prefix}/namespaces"]);
    });
    add("empty access key", &|v| {
        v["storage-credentials"][0]["config"]["s3.access-key-id"] = "".into();
        v["config"]["s3.access-key-id"] = "".into();
    });
    let accepted: Vec<_> = cases
        .iter()
        .filter(|(_, v)| validate(v, &table(), Scope::Read, now).is_ok())
        .map(|(name, _)| *name)
        .collect();
    assert!(
        accepted.is_empty(),
        "unsafe credential accepted: {accepted:?}"
    );
    // Read authorization never receives a write session, and vice versa.
    assert!(validate(&vended(iat, exp), &table(), Scope::ReadWriteDelete, now).is_err());
}

#[test]
#[ignore = "D2 adversarial review: run with --ignored adversarial"]
fn adversarial_d2_public_responses_never_relay_credentials_or_private_config() {
    let canary = json!({"s3.access-key-id":"ADV-CANARY","s3.secret-access-key":"ADV-CANARY","s3.session-token":"ADV-CANARY","S3.Secret-Access-Key":"ADV-CANARY","client.refresh-credentials-endpoint":"https://ADV-CANARY","s3.signer.uri":"https://ADV-CANARY","authorization":"Bearer ADV-CANARY","rest.credential":"ADV-CANARY"});
    let upstream = json!({
        "metadata-location": format!("{ROOT}/metadata/v1.json"),
        "metadata": {"table-uuid": T, "location": ROOT, "properties": canary.clone(), "nested": {"config": canary.clone()}},
        "config": canary.clone(),
        "storage-credentials": [{"prefix": ROOT, "config": canary.clone()}],
        "properties": canary.clone(),
        "namespaces": [["ns"]], "identifiers": [], "namespace": ["ns"],
        "defaults": canary.clone(),
        "overrides": {"prefix": W, "uri": "https://private-catalog.invalid", "s3.secret-access-key": "ADV-CANARY"},
        "endpoints": ["GET /private"],
        "error": {"message": "ADV-CANARY"}
    });
    for route in [
        Route::Config,
        Route::Load,
        Route::Credentials,
        Route::Create,
        Route::Register,
        Route::View,
        Route::Keyless,
    ] {
        let out = public_response(route, &upstream).unwrap().to_string();
        assert!(!out.contains("ADV-CANARY"), "{route:?} relayed: {out}");
        assert!(!out.contains("private-catalog"), "{route:?} relayed: {out}");
        assert!(!out.contains("storage-credentials"), "{route:?}: {out}");
    }
    assert_eq!(
        public_response(Route::Config, &upstream).unwrap(),
        json!({"defaults":{},"overrides":{"prefix":W}})
    );
    // Non-object or prefix-less upstream bodies refuse instead of relaying.
    assert!(public_response(Route::Load, &json!(["ADV-CANARY"])).is_err());
    assert!(public_response(Route::Config, &json!({"defaults":{}})).is_err());
    assert!(public_response(Route::Config, &json!({"overrides":{"prefix":"../other"}})).is_err());
}

fn config(clients: Value) -> Result<Config> {
    let cfg: Config = serde_json::from_value(json!({
        "upstream":"https://catalog.internal","public_base":"https://catalog.example","authz":"https://authz.internal",
        "jwks":"https://idp.internal/jwks","issuer":"https://idp.internal","audiences":["catalog"],
        "storage_endpoint":"https://s3.internal","storage_region":"local","storage_path_style_access":true,
        "warehouses":{W:{"project":OTHER,"name":"owned","uuid":W,"root":"s3://lake/phase-d"}},
        "clients":clients
    }))?;
    cfg.validate()?;
    Ok(cfg)
}

#[test]
#[ignore = "D2 adversarial review: run with --ignored adversarial"]
fn adversarial_d2_enforcing_identity_is_exclusive_and_config_cannot_widen_trust() {
    let trino = json!({"subject":"trino","client":"trino-catalog","team":"engine","group":null,"enforcing":true});
    let direct = json!({"subject":"alice","client":"pyiceberg","team":"readers","group":"readers"});
    assert!(config(json!([trino.clone()])).is_ok());
    assert!(config(json!([direct.clone()])).is_ok());
    // An enforcing exception can never share a listener with direct clients or name another client.
    assert!(config(json!([trino.clone(), direct.clone()])).is_err());
    let mut other = trino.clone();
    other["client"] = "trino".into();
    assert!(config(json!([other])).is_err());
    let mut forged = direct.clone();
    forged["enforcing"] = true.into();
    assert!(config(json!([forged])).is_err());
    // Duplicate or malformed bindings refuse.
    assert!(config(json!([direct.clone(), direct.clone()])).is_err());
    for (field, bad) in [
        ("subject", "a/b"),
        ("client", ""),
        ("team", ".."),
        ("subject", "alice\n"),
    ] {
        let mut b = direct.clone();
        b[field] = bad.into();
        assert!(config(json!([b])).is_err(), "{field}={bad:?}");
    }
    // No configuration field can carry a management credential or extra trust.
    let base = |extra: (&str, Value)| -> Result<Config> {
        let mut v = json!({
            "upstream":"https://catalog.internal","public_base":"https://catalog.example","authz":"https://authz.internal",
            "jwks":"https://idp.internal/jwks","issuer":"https://idp.internal","audiences":["catalog"],
            "storage_endpoint":"https://s3.internal","storage_region":"local","storage_path_style_access":true,
            "warehouses":{W:{"project":OTHER,"name":"owned","uuid":W,"root":"s3://lake/phase-d"}},
            "clients":[direct.clone()]
        });
        v[extra.0] = extra.1;
        let cfg: Config = serde_json::from_value(v)?;
        cfg.validate()?;
        Ok(cfg)
    };
    for extra in [
        ("management_token_file", json!("/run/token")),
        ("management", json!("https://catalog.internal/management")),
        ("upstream", json!("http://catalog.internal")),
        ("upstream", json!("https://user:pass@catalog.internal")),
        ("jwks", json!("https://idp.internal/jwks?x=1")),
        ("storage_endpoint", json!("https://s3.internal#frag")),
        ("audiences", json!([])),
        ("audiences", json!([""])),
        ("storage_region", json!("")),
        ("warehouses", json!({})),
        (
            "warehouses",
            json!({W:{"project":OTHER,"name":"owned","uuid":OTHER,"root":"s3://lake/phase-d"}}),
        ),
        (
            "warehouses",
            json!({W:{"project":OTHER,"name":"owned","uuid":W,"root":"s3://lake/../phase-d"}}),
        ),
    ] {
        assert!(base(extra.clone()).is_err(), "accepted {extra:?}");
    }
}

#[test]
#[ignore = "D2 adversarial review: run with --ignored adversarial"]
fn adversarial_d2_every_reachable_issuance_failure_has_a_specific_refusal_code() {
    // Exact messages produced on reachable issue()/upstream() paths after
    // preflight (catalog/mod.rs). Design: refusal codes distinguish policy,
    // profile, lifetime, clock and dependency failures; `issuance_failed` is
    // only for unmatched failures. Each of these is a known, distinct cause.
    let known = [
        (
            "catalog identity changed",
            "policy: catalog UUID/root changed after acquisition",
        ),
        (
            "scope changed",
            "policy: authorized scope changed before release",
        ),
        (
            "expired identity or credential",
            "lifetime: token or credential expired before release",
        ),
        (
            "inconsistent classification state",
            "policy: classification state",
        ),
        ("warehouse not owned", "policy: warehouse binding"),
        ("invalid table UUID", "policy: canonical UUID"),
        ("missing canonical table UUID", "policy: canonical UUID"),
        ("missing table root", "policy: canonical root"),
        (
            "upstream refused",
            "dependency: catalog re-read or live membership re-check",
        ),
        (
            "oversized upstream response",
            "dependency: catalog response bound",
        ),
        ("unhealthy clock", "clock: final evidence re-read"),
        ("clock validity", "clock: final evidence re-read"),
        (
            "clock observations missing",
            "clock: final evidence re-read",
        ),
    ];
    let generic: Vec<_> = known
        .iter()
        .filter(|(m, _)| issuance_refusal_code(&anyhow::anyhow!(*m)) == "issuance_failed")
        .collect();
    assert!(
        generic.is_empty(),
        "indistinguishable `issuance_failed` for known causes: {generic:?}"
    );
}

struct Keys {
    dir: PathBuf,
    private: Vec<u8>,
    other: Vec<u8>,
    public: Vec<u8>,
}
fn openssl(dir: &Path, args: &[&str]) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("openssl CLI is required for D2 adversarial clock tests");
    assert!(
        out.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
fn keys() -> Keys {
    let dir = std::env::temp_dir().join(format!(
        "d2-adversarial-clock-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    for name in ["clock.pem", "other.pem"] {
        openssl(
            &dir,
            &[
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-out",
                name,
            ],
        );
    }
    openssl(
        &dir,
        &["pkey", "-in", "clock.pem", "-pubout", "-out", "clock.pub"],
    );
    Keys {
        private: std::fs::read(dir.join("clock.pem")).unwrap(),
        other: std::fs::read(dir.join("other.pem")).unwrap(),
        public: std::fs::read(dir.join("clock.pub")).unwrap(),
        dir,
    }
}
/// RS256 over exact JSON text, so duplicate keys can be expressed.
fn sign(dir: &Path, key: &[u8], header: &str, payload: &str) -> String {
    let signing = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(payload)
    );
    let path = dir.join("signing-key.pem");
    std::fs::write(&path, key).unwrap();
    let out = Command::new("openssl")
        .args(["dgst", "-sha256", "-sign"])
        .arg(&path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.take().unwrap().write_all(signing.as_bytes())?;
            child.wait_with_output()
        })
        .unwrap();
    assert!(out.status.success());
    format!("{signing}.{}", URL_SAFE_NO_PAD.encode(out.stdout))
}
fn evidence(now: u64, gateway: &str) -> String {
    let node = |n: &str| {
        format!("\"{n}\":{{\"measured_at\":{now},\"offset_us\":0,\"uncertainty_us\":1000}}")
    };
    format!(
        "{{\"iss\":\"datopsis-clock-collector\",\"aud\":\"catalog-gateway\",\"iat\":{now},\"exp\":{},\"jti\":\"adv-{now}\",\"nodes\":{{{gateway}{},{},{},{}}}}}",
        now + 3,
        node("gateway"),
        node("lakekeeper"),
        node("sts"),
        node("storage")
    )
}

#[test]
#[ignore = "D2 adversarial review: run with --ignored adversarial"]
fn adversarial_d2_clock_evidence_forgery_replay_and_key_confusion_are_refused() {
    let k = keys();
    let key = DecodingKey::from_rsa_pem(&k.public).unwrap();
    let rs = r#"{"alg":"RS256","typ":"JWT"}"#;
    let read = |token: &str| {
        let path = k.dir.join("clock.jwt");
        std::fs::write(&path, token).unwrap();
        clock::read(path.to_str().unwrap(), &key)
    };
    let now = now().unwrap();
    assert!(
        read(&sign(&k.dir, &k.private, rs, &evidence(now, ""))).is_ok(),
        "valid control"
    );
    let mut cases: Vec<(&str, String)> = vec![
        (
            "wrong RSA key",
            sign(&k.dir, &k.other, rs, &evidence(now, "")),
        ),
        (
            "replayed after expiry",
            sign(&k.dir, &k.private, rs, &evidence(now - 3, "")),
        ),
        (
            "future issued-at",
            sign(&k.dir, &k.private, rs, &evidence(now + 2, "")),
        ),
        (
            "issuer of a user token",
            sign(
                &k.dir,
                &k.private,
                rs,
                &evidence(now, "").replace("datopsis-clock-collector", "https://idp.internal"),
            ),
        ),
        (
            "audience of the catalog",
            sign(
                &k.dir,
                &k.private,
                rs,
                &evidence(now, "").replace("\"catalog-gateway\"", "\"catalog\""),
            ),
        ),
        (
            "lifetime longer than 3 s",
            sign(
                &k.dir,
                &k.private,
                rs,
                &evidence(now, "").replace(
                    &format!("\"exp\":{}", now + 3),
                    &format!("\"exp\":{}", now + 4),
                ),
            ),
        ),
        (
            "unknown asserted field",
            sign(
                &k.dir,
                &k.private,
                rs,
                &evidence(now, "").replacen("{", "{\"healthy\":true,", 1),
            ),
        ),
        (
            "fifth node",
            sign(
                &k.dir,
                &k.private,
                rs,
                &evidence(
                    now,
                    &format!(
                        "\"gateway2\":{{\"measured_at\":{now},\"offset_us\":0,\"uncertainty_us\":1}},"
                    ),
                ),
            ),
        ),
        (
            "duplicate top-level expiry",
            sign(
                &k.dir,
                &k.private,
                rs,
                &evidence(now, "").replacen("{", &format!("{{\"exp\":{},", now + 600), 1),
            ),
        ),
        (
            "minimum offset",
            sign(
                &k.dir,
                &k.private,
                rs,
                &evidence(now, "").replacen(
                    "\"offset_us\":0",
                    &format!("\"offset_us\":{}", i64::MIN),
                    1,
                ),
            ),
        ),
        (
            "future measurement",
            sign(
                &k.dir,
                &k.private,
                rs,
                &evidence(now, "").replacen(
                    &format!("\"measured_at\":{now}"),
                    &format!("\"measured_at\":{}", now + 5),
                    1,
                ),
            ),
        ),
        ("oversized", "x".repeat(9000)),
    ];
    // Algorithm confusion: HMAC keyed with the published RSA public key, and alg=none.
    let payload = evidence(now, "");
    let hs = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(Algorithm::HS256),
        &serde_json::from_str::<Value>(&payload).unwrap(),
        &jsonwebtoken::EncodingKey::from_secret(&k.public),
    )
    .unwrap();
    cases.push(("HS256 keyed with the RSA public key", hs));
    cases.push((
        "alg none",
        format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#),
            URL_SAFE_NO_PAD.encode(&payload)
        ),
    ));
    let accepted: Vec<_> = cases
        .iter()
        .filter(|(_, t)| read(t).is_ok())
        .map(|(n, _)| *n)
        .collect();
    let _ = std::fs::remove_dir_all(&k.dir);
    assert!(
        accepted.is_empty(),
        "forged or replayed clock evidence accepted: {accepted:?}"
    );
}

#[test]
#[ignore = "D2 adversarial review: run with --ignored adversarial"]
fn adversarial_d2_clock_evidence_with_duplicate_observations_is_refused() {
    // The design refuses duplicate security-relevant JSON keys. An unhealthy
    // gateway observation followed by a healthy duplicate must not be read as
    // healthy (last-wins), whatever the signer intended.
    let k = keys();
    let key = DecodingKey::from_rsa_pem(&k.public).unwrap();
    let now = now().unwrap();
    let unhealthy = format!(
        "\"gateway\":{{\"measured_at\":{now},\"offset_us\":4000000,\"uncertainty_us\":1000}},"
    );
    let token = sign(
        &k.dir,
        &k.private,
        r#"{"alg":"RS256","typ":"JWT"}"#,
        &evidence(now, &unhealthy),
    );
    let path = k.dir.join("clock.jwt");
    std::fs::write(&path, &token).unwrap();
    let result = clock::read(path.to_str().unwrap(), &key);
    let _ = std::fs::remove_dir_all(&k.dir);
    assert!(
        result.is_err(),
        "duplicate `gateway` observation accepted (last value wins over an out-of-bound 4 s offset)"
    );
}
