# D2 profile-preflight replacement mapping

This inventories the existing Provider A profile reads before replacing them.
The gateway still has `CATALOG_MANAGEMENT_TOKEN_FILE` for those reads; the
fixture's operator token is not a qualified least-privilege identity. Config
bootstrap now uses only its reviewed static triple and original caller JWT.

| Existing profile guard | Credential-response evidence | Limit / required change |
| --- | --- | --- |
| Configured warehouse UUID | Route UUID, canonical table metadata, server table binding; static config-prefix equality | Existing binding checks cover issuance; config is keyless |
| `type=s3`, `flavor=s3-compat` | S3 config keys and qualified temporary envelope | The actual stored type/flavor fields are absent from the response |
| `sts-enabled=true` | Nonempty temporary access/secret/session fields; token lifetime and exact bound policy | Shows a temporary envelope, not the stored boolean |
| `remote-signing-enabled=false` | Signing properties can be detected and rejected | Current provider drops unknown config properties; strict rejection must replace this before removing the guard; the stored boolean is absent |
| `sts-token-validity-seconds=900` | Token `iat`/`exp` prove total returned lifetime <=900 s | Response does not carry the requested STS duration or current profile setting; owner requirement covers requested AND returned lifetime |
| `sts-session-policy-principal` absent/false | Exact policy for the authorized table/scope | Covers delivered scope; stored session-policy mode is absent |
| HTTPS `sts-endpoint` | No STS endpoint in the client credential response | The S3 endpoint is a different field; this existing guard cannot be checked from the response |
| S3 endpoint equals reviewed endpoint | Credential config `s3.endpoint` | Already required to equal reviewed `storage_endpoint` |
| Profile unchanged before/after acquisition | No profile revision in the credential response | Final identity/policy/classification checks exist, but do not establish profile equality |
| Region and path style (new requested binding) | `s3.region`, `s3.path-style-access` | Currently optional strings; exact required reviewed values must be added |

No management-removal change or broader reader grant has been implemented on
the strength of this mapping. In particular, returned lifetime alone is not a
direct observation of the requested duration. A separate operator profile check
is outside the current request path and is not implemented here.

The dedicated-reader alternative also needs a decision: pinned Lakekeeper
`a8e013b` uses `CatalogWarehouseAction::GetMetadata` for both warehouse description
and warehouse statistics (`api/management/v1/warehouse/mod.rs`, get_warehouse and
get_warehouse_statistics). The adapter receives the same action and warehouse
resource; `RequestMetadata::matched_path` is crate-private upstream. A Cedar
grant for this action cannot honestly be described as profile-only. No such
broader grant has been added.
