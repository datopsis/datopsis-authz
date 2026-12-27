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
/// Decode RFC 3986 section 2.3 unreserved bytes once, within each segment.
/// Keep Iceberg's existing namespace separator opaque; classify validates its slot.
/// Never feed decoded bytes back into the decoder (in particular, reject %25).
pub fn canonicalize(path: &str) -> Result<String> {
    ensure!(
        path.len() <= 4096 && !path.contains(['\\', '?', '#']),
        "invalid path"
    );
    let mut canonical = String::with_capacity(path.len());
    for (segment_index, segment) in path.split('/').enumerate() {
        if segment_index != 0 {
            canonical.push('/');
        }
        let bytes = segment.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] != b'%' {
                // Raw non-ASCII and controls still fail the existing segment check.
                let ch = segment[i..].chars().next().unwrap();
                canonical.push(ch);
                i += ch.len_utf8();
                continue;
            }
            let hex = |b: u8| (b as char).to_digit(16).map(|v| v as u8);
            let value = bytes
                .get(i + 1)
                .copied()
                .and_then(hex)
                .zip(bytes.get(i + 2).copied().and_then(hex))
                .map(|(hi, lo)| hi * 16 + lo);
            match value {
                Some(b) if b.is_ascii_alphanumeric() || b"-._~".contains(&b) => {
                    canonical.push(b as char);
                }
                Some(0x1f) if segment_index == 5 => {
                    canonical.push_str(&segment[i..i + 3]);
                }
                _ => bail!("ambiguous encoding"),
            }
            i += 3;
        }
    }
    Ok(canonical)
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
    fn unreserved_path_normalization_is_single_pass_and_segment_local() {
        let sail =
            "/catalog/v1/073a69b0%2Def08%2D11f1%2D94fd%2Dc73bd8f0ee13/namespaces/d1/tables/a";
        let canonical = canonicalize(sail).unwrap();
        assert_eq!(canonical, sail.replace("%2D", "-"));
        assert_eq!(classify("GET", &canonical).unwrap().0, Route::Load);
        assert_eq!(
            canonicalize("/%41%5a%30%39%2d%2E%5f%7E").unwrap(),
            "/AZ09-._~"
        );
        let names = format!("/catalog/v1/{W}/namespaces/a%2db/tables/c%2Dd");
        let canonical = canonicalize(&names).unwrap();
        assert_eq!(
            canonical,
            format!("/catalog/v1/{W}/namespaces/a-b/tables/c-d")
        );
        assert_eq!(classify("GET", &canonical).unwrap().0, Route::Load);
        assert_eq!(canonicalize(&canonical).unwrap(), canonical);
        for escape in [
            "%2F", "%2f", "%5C", "%5c", "%25", "%3F", "%23", "%00", "%01", "%7F", "%80", "%FF",
            "%C3%A9", "%252D", "%", "%2", "%GG",
        ] {
            let error =
                canonicalize(&format!("/catalog/v1/{W}/namespaces/n/tables/{escape}")).unwrap_err();
            assert_eq!(error.to_string(), "ambiguous encoding", "{escape}");
        }
        for dot in ["%2E", "%2E%2E", ".%2E", "%2e%2E"] {
            let canonical =
                canonicalize(&format!("/catalog/v1/{W}/namespaces/{dot}/tables/t")).unwrap();
            assert_eq!(
                classify("GET", &canonical).unwrap_err().to_string(),
                "invalid path segment"
            );
        }
    }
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
