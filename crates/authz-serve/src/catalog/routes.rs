//! Closed route manifest for pinned Lakekeeper a8e013b30e99.
use anyhow::{Result, bail, ensure};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Config,
    Load,
    Credentials,
    Create,
    Register,
    View,
    Keyless,
}
impl Route {
    pub fn issuance(self) -> bool {
        matches!(self, Self::Load | Self::Credentials | Self::Create)
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Load => "load",
            Self::Credentials => "credentials",
            Self::Create => "create",
            Self::Register => "register",
            Self::View => "view",
            Self::Keyless => "keyless",
        }
    }
}
/// Only pinned Iceberg's exact snapshot selectors are accepted on table loads.
/// They normalize to our full-metadata load; no caller query reaches upstream.
pub fn validate_query(route: Route, query: Option<&str>) -> Result<()> {
    ensure!(
        query.is_none()
            || route == Route::Config
            || (route == Route::Load && matches!(query, Some("snapshots=all" | "snapshots=refs"))),
        "unsupported catalog query"
    );
    Ok(())
}
/// No percent encodings, dot-segments, empty or ambiguous path components.
/// Namespace separators are Iceberg's %1F, accepted only in the namespace slot.
pub fn classify(method: &str, path: &str) -> Result<(Route, Option<String>)> {
    ensure!(
        path.len() <= 4096 && !path.contains(['\\', '?', '#']),
        "invalid path"
    );
    let p: Vec<_> = path.split('/').collect();
    ensure!(
        p.iter().skip(1).all(|s| !s.is_empty()
            && *s != "."
            && *s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.%".contains(&b))),
        "invalid path segment"
    );
    for (i, s) in p.iter().enumerate() {
        if s.contains('%') {
            ensure!(
                i == 5 && !s.replace("%1F", "").replace("%1f", "").contains('%'),
                "ambiguous encoding"
            );
        }
    }
    ensure!(
        p.get(1) == Some(&"catalog") && p.get(2) == Some(&"v1"),
        "noncatalog API"
    );
    if p.len() == 4 && p[3] == "config" && method == "GET" {
        return Ok((Route::Config, None));
    }
    let warehouse = p
        .get(3)
        .filter(|s| authz_core::catalog::uuid(s))
        .ok_or_else(|| anyhow::anyhow!("warehouse UUID required"))?
        .to_string();
    let r = match (method, p.get(4..).unwrap_or_default()) {
        ("GET" | "POST", ["namespaces"])
        | ("GET" | "POST" | "HEAD" | "DELETE", ["namespaces", _])
        | ("GET" | "POST", ["namespaces", _, "properties"]) => Route::Keyless,
        ("GET", ["namespaces", _, "tables" | "views"]) => Route::Keyless,
        ("POST", ["namespaces", _, "tables"]) => Route::Create,
        ("POST", ["namespaces", _, "register"]) => Route::Register,
        ("GET", ["namespaces", _, "tables", _]) => Route::Load,
        ("GET", ["namespaces", _, "tables", _, "credentials"]) => Route::Credentials,
        ("POST" | "HEAD" | "DELETE", ["namespaces", _, "tables", _])
        | ("POST", ["namespaces", _, "tables", _, "metrics"]) => Route::Keyless,
        ("GET" | "POST", ["namespaces", _, "views", _]) | ("POST", ["namespaces", _, "views"]) => {
            Route::View
        }
        ("HEAD" | "DELETE", ["namespaces", _, "views", _]) => Route::Keyless,
        ("POST", ["tables" | "views", "rename"]) | ("POST", ["transactions", "commit"]) => {
            Route::Keyless
        }
        _ => bail!("unknown catalog method/route"),
    };
    Ok((r, Some(warehouse)))
}
#[cfg(test)]
mod tests {
    use super::*;
    const W: &str = "00000000-0000-0000-0000-000000000001";
    #[test]
    fn d04_only_exact_load_snapshot_selectors_are_admitted() {
        for query in [None, Some("snapshots=all"), Some("snapshots=refs")] {
            assert!(validate_query(Route::Load, query).is_ok());
        }
        for query in [
            "",
            "snapshots=other",
            "snapshots=all&snapshots=refs",
            "snapshots=all&warehouse=x",
            "snapshots=%61ll",
            "snapshots=ALL",
            "warehouse=x",
            "snapshots=all&",
        ] {
            assert!(validate_query(Route::Load, Some(query)).is_err());
        }
        for route in [
            Route::Credentials,
            Route::Create,
            Route::Register,
            Route::View,
            Route::Keyless,
        ] {
            assert!(validate_query(route, None).is_ok());
            assert!(validate_query(route, Some("snapshots=all")).is_err());
        }
    }
    #[test]
    fn d04_every_issuance_route_is_enumerated_and_unknown_routes_deny() {
        for (method, suffix, expected) in [
            ("GET", "namespaces/n/tables/t", Route::Load),
            (
                "GET",
                "namespaces/n/tables/t/credentials",
                Route::Credentials,
            ),
            ("POST", "namespaces/n/tables", Route::Create),
            ("POST", "namespaces/n/register", Route::Register),
            ("GET", "namespaces/n/views/v", Route::View),
            ("POST", "namespaces/n/views", Route::View),
            ("POST", "namespaces/n/views/v", Route::View),
        ] {
            assert_eq!(
                classify(method, &format!("/catalog/v1/{W}/{suffix}"))
                    .unwrap()
                    .0,
                expected
            );
        }
        assert_eq!(
            classify("GET", "/catalog/v1/config").unwrap().0,
            Route::Config
        );
        for path in [
            format!("/lakekeeper/v1/{W}/namespaces/n/generic-tables/t/credentials"),
            format!("/catalog/v1/{W}/namespaces/n/tables/t/refresh"),
            format!("/catalog/v1/{W}/namespaces/n/tables/%74"),
            format!("/catalog/v1/{W}//namespaces/n/tables/t"),
            "/management/v1/warehouse".into(),
        ] {
            assert!(classify("GET", &path).is_err(), "{path}");
        }
    }
}
