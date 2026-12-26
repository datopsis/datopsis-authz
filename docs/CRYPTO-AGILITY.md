# Step 2: crypto-agility inventory and proposed design

Status: **design for coordinator review; no implementation authorized here**.
Inventory baseline: datopsis-authz PR [#22](https://github.com/datopsis/datopsis-authz/pull/22),
`room/lakekeeper-0153`, commit `f504c780fdb414801b1e9b02fbc10fe19859ad89`.
All local `file:line` references below refer to that commit, not this document's
future revisions. This document is the only file added on top of that head.

Requirements: lakehouse-integration
[PQ-PLAN, Step 2](https://github.com/datopsis/lakehouse-integration/blob/76d6a5494618438e72e81eabc061c0c8faba2ba2/docs/PQ-PLAN.md#step-2--complete-agility-refactors)
and [owner decisions](https://github.com/datopsis/lakehouse-integration/blob/76d6a5494618438e72e81eabc061c0c8faba2ba2/docs/DECISIONS.md)
(2026-12-14; Java-default correction 2026-12-20). Named profiles, startup
validation, observable selection, configuration-plus-restart switches, and actual
negotiated/used-algorithm tests are mandatory. TLS 1.3 is the internal default;
hybrid KEX now where supported; optional strict CNSA 2.0 later. Hybrid KEX does
not migrate certificate or JWT signatures.

## Evidence and classification

- **C: configurable today** means the named input exists. It does not mean
  algorithm agility or runtime qualification has been demonstrated.
- **H: hardcoded** means our code, manifests, or fixtures choose the value.
- **L: library-controlled (upstream gap)** means our current integration cannot
  impose and attest the complete profile. A missing local wiring point and an
  upstream missing API are distinguished below; neither is a completed control.
- Mixed decisions are marked separately, e.g. C trust paths / L TLS algorithms.

Method: repository-wide `rg` searches, manifests, Cargo.lock dependency edges,
and local grep of small pinned upstream text files read through the repository
API. No builds, downloads/unpacking of release artifacts, scanners, containers,
runtime probes, or architecture validation were run locally. The attempted
`cargo tree --locked --offline -e features -p authz-serve` could not run because
`cargo` is absent. No toolchain or dependencies were installed for this doc task.
Lock presence is **not** a feature-resolution or shipped-binary inventory.

Pinned external source references used below:

- `LK:` means Lakekeeper
  [`b347211addeb40ff50755776f79ab45e48bc8210`](https://github.com/lakekeeper/lakekeeper/tree/b347211addeb40ff50755776f79ab45e48bc8210).
- `SQLx:` means the unchanged fork
  [`ceb524ae286122155c3d58b33bfad6a58a3af267`](https://github.com/lakekeeper/sqlx/tree/ceb524ae286122155c3d58b33bfad6a58a3af267).
- `Limes:` means
  [`641c81961b423c5e72239655e8a0cff7a8bd5790`](https://github.com/vakamo-labs/limes-rs/tree/641c81961b423c5e72239655e8a0cff7a8bd5790).
- `Fixture:` means integration acceptance pin
  [`e8379a528bf413c05aad49e56bc8cd507b5e077a`](https://github.com/datopsis/lakehouse-integration/tree/e8379a528bf413c05aad49e56bc8cd507b5e077a).
  `Plan:` means integration `76d6a5494618438e72e81eabc061c0c8faba2ba2`;
  its D2/D3 sources are separate from the pinned acceptance fixture.

The inventory covers every local production constructor/crypto call and local
fixture choice found by these searches, and registers transitive consumer
families explicitly. Full transitive constructor/feature closure remains an
implementation prerequisite: no claim that opaque SDK defaults are completely
inventoried or controllable. Disabled paths need an explicit disabled record;
compiled cloud code must not disappear from the CBOM merely because S1 uses S3.

## Inventory: JWT/JWS and keys

1. **H accepted algorithm / C issuer, audience and JWKS URL:** Sail admission,
   `crates/authz-serve/src/gateway.rs:243,247,248,249,250`.
   Header guard and Validation constructor both select RS256. Claims require
   sub/iss/aud/exp; zero leeway and nbf validation must survive refactoring.
   `SAIL_ISSUER`, `SAIL_AUDIENCE`, `SAIL_JWKS_URL` bind this consumer at
   `gateway.rs:677,682,683`; no configured algorithm allowlist exists.
2. **H accepted algorithm / C issuer, audience and JWKS URL:** catalog admission,
   `crates/authz-serve/src/catalog/mod.rs:384,387,390,391,392`;
   config fields at `:149,150,151`. Header guard and validator separately select
   RS256. Preserve client/subject binding and refusal attribution.
3. **H RS256, RSA key loader, issuer and purpose / C public-key file:** catalog
   clock verification, `crates/authz-serve/src/catalog/clock.rs:63,65,66,67`,
   RSA loader at `catalog/mod.rs:1199`. Purpose is catalog-gateway, distinct
   from bearer admission; strict duplicate JSON checking at `clock.rs:80`.
4. **H RS256, RSA key loader, clock issuer/audience / C public-key file:** broker
   clock verification, `crates/authz-serve/src/broker/mod.rs:269,271,272,502`.
   This purpose is token-broker; do not share its audience with catalog clock.
5. **H accepted algorithm / C issuer, audience, endpoints:** broker token
   verification, `broker/mod.rs:386,409,411,412,413`; broker obtains, validates,
   and publishes Rauthy tokens; it does not sign new access tokens. Preserve
   token lifetime, client identity, strict JSON and no-refresh-token checks.
6. **H signing algorithm/hash / C signing key, audience, SSH trust and output:**
   private clock collector `scripts/catalog-clock-evidence.py:59,72,74,75`.
   OpenSSL signs RS256 (`dgst -sha256`); key algorithm/size is not independently
   policy-validated here. SSH host-key checking is explicit; SSH KEX, host-key
   algorithms and ciphers are OpenSSH-controlled (**L**, no profile mapping).
7. **L JWT implementation/provider:** authz uses jsonwebtoken 10.4.0 with
   `aws_lc_rs` (`crates/authz-serve/Cargo.toml:24`); the Lakekeeper/Limes path
   additionally locks jsonwebtoken 11.1.0 (`Cargo.lock:3668`). These are JWS
   implementations, independent of rustls's TLS provider. Their supported JOSE
   identifiers/key types must be capability-checked; PQ JWS support is unproven.

### JWKS acquisition, selection and rotation

- **C endpoints/roots, H refresh policy, L key decoding:** Sail shares its
  explicit h2/rustls client between JWKS and serve membership
  (`gateway.rs:200,243,253,273,277`). Endpoint-keyed precheck cache has 60 s TTL
  and 1 s unknown-key refresh limit (`:29,32,38,81,99,112`). It only pre-rejects;
  every admitted RPC fetches authoritative keys. `JwkSet::find(kid)` and
  `DecodingKey::from_jwk` delegate key handling. No explicit local uniqueness,
  `use`/`key_ops`/`alg` metadata or modulus/curve policy checks appear here.
- **C endpoints/roots, H same cache policy, L key decoding:** catalog reuses
  that cache (`catalog/mod.rs:395,415,424,430,431`), with strict JSON parsing and
  bounded HTTP response handling (`:303`). Fresh-key admission/revocation and
  denial-specific errors must remain; do not replace them with positive caching.
- **C endpoint/CA, H fresh fetch and unique-kid requirement, L decoding:** broker
  `broker/mod.rs:392,396,398,405`. It explicitly requires exactly one matching
  kid. Metadata/key-strength checks still need a shared policy before decoding.
- **L upstream OIDC/JWKS:** adapter binary calls
  `crates/lakekeeper-bin-datopsis/src/main.rs:75` default authenticator factory.
  `LK:crates/lakekeeper/src/service/authn.rs:617` constructs
  `JWKSWebAuthenticator` with one-hour TTL, then configures audience/additional
  issuers/claims, not an algorithm allowlist. `Limes:crates/limes/src/jwks.rs:300`
  uses `reqwest::get` for discovery, `:317` builds a JWKS WebSource, `:326` a
  JwksClient. `:422` derives Validation from JWK `alg`; `:433` uses token-header
  alg if metadata is absent. This does not implement a trusted configured
  per-purpose allowlist. Treat as a blocker, not as evidence of an exploitable
  verifier. Its cache/revocation behavior needs its own tests, independent of
  the fresh-fetch Sail/catalog semantics.
- **L optional Kubernetes authentication:** upstream factory uses Limes default
  Kubernetes clients (`LK:.../service/authn.rs:327,349`), introducing API TLS,
  service-account trust and token-review consumers. Disable explicitly when not
  selected; selecting it requires inventory/qualification of its own client.

All verifier policies must bind trusted issuer + purpose + audience + algorithm
+ key type/parameters + kid, including metadata consistency. A live token or
JWKS response may select a candidate within policy, never enlarge policy.

## Inventory: providers, transports and roles

### Process provider selection

- **H ring, ignored installation result:** `authz-serve/src/main.rs:415` installs
  ring before dispatching every role: `serve`, `migrate`, `policy`,
  `catalog-gateway`, `sail-gateway`, `sail-socket`, `token-broker` (`:419`).
  `gateway.rs:650` redundantly installs ring for Sail; both use `.ok()`.
  Policy and socket roles initialize a provider even though their own work has
  no TLS. `migrate` still uses the database TLS path.
- **H ring, ignored result:** separate Lakekeeper binary
  `crates/lakekeeper-bin-datopsis/src/main.rs:16`, for `serve`, `migrate`, even
  `version`. This is a separate process; authz provider setup cannot configure it.
- **H compile features / L feature unification:** authz explicitly enables
  rustls ring (`crates/authz-serve/Cargo.toml:15`), SQLx ring/webpki (`:19`),
  tokio-rustls defaults (`:25`); both binary manifests use axum-server
  `tls-rustls-no-provider` (`:14`). Workspace reqwest uses `rustls-tls`
  (`Cargo.toml:15`). Changing one global installer cannot control consumers
  that build their own provider, or different reqwest versions/features.
- **L locked availability, not selected behavior:** rustls 0.23.46
  (`Cargo.lock:5599`), ring 0.17.14 (`:5541`), aws-lc-rs 1.19.0 (`:607`),
  hyper-rustls 0.27.10 (`:3069`), reqwest 0.12.28 and 0.13.5
  (`:5454,5499`). Both providers in Cargo.lock proves neither runtime selection
  nor hybrid use. Reconcile native feature trees per binary before changing
  manifests; keep Rust 1.95.0/MSRV 1.95 and existing dependency/security gates.

### Locally constructed TLS and HTTP clients

Every TLS constructor below currently lacks explicit configured protocol bounds,
ordered KEX groups, cipher-suite list and handshake-signature policy (**L**
library defaults). There is no local TLS-1.3-only enforcement or hybrid profile.
Do not infer a negotiated group from the ring installer or a successful request.

- **Serve ingress:** `authz-serve/src/main.rs:453,517` PEM axum-server listener.
  **C** `AUTHZ_TLS_CERT`/`AUTHZ_TLS_KEY`; **L** key/signature acceptance and TLS
  defaults. No local client-certificate requirement on this listener.
- **Serve -> Rauthy live users:** `main.rs:465` reqwest builder; **C** URL and
  private CA; **H** HTTPS-only, rustls backend, built-in roots off, redirects
  off, 2 s timeout. Library-created hyper transport uses this client's TLS
  configuration, not an independent verified profile. Proxy policy is not
  explicitly disabled here, unlike catalog/broker.
- **Sail ingress:** `gateway.rs:653,657,668,697` PEM server and TlsAcceptor;
  **C** certificate/key/listen; **H** h2-only ALPN. No client cert on ingress.
- **Sail -> JWKS and serve membership:** `gateway.rs:200,667,669,672` explicit
  ClientConfig/TlsConnector, **C** `AUTHZ_CA_FILE`; **H** no client auth, h2-only
  ALPN, no redirects/proxy implementation. Enforce profile on this transport,
  not by adding unused reqwest settings.
- **Sail -> per-team socket -> engine:** `gateway.rs:580,585,741` Unix socket
  then plaintext loopback TCP to one engine. **H** local trust boundary and
  loopback restriction; no TLS negotiation exists on these two segments.
  Record `local plaintext exception`, not unknown/hybrid TLS. Preserve isolation.
- **Catalog ingress:** `catalog/mod.rs:1205,1216,1218,1224`; **C** server PEM and
  Trino client CA; **H** enforcing-mode mTLS branch plus h2/http1.1 ALPN.
  Both the default listener and rebuilt mTLS ServerConfig need profile mapping;
  rebuilding with a default builder must not discard selected algorithms.
- **Catalog -> Lakekeeper:** `catalog/mod.rs:1166,1169` dedicated reqwest mTLS
  identity, private CA, HTTPS-only, rustls, no ambient roots/proxy/redirects.
  **C** `CATALOG_UPSTREAM_IDENTITY_FILE`, `AUTHZ_CA_FILE` and endpoint;
  **H** mandatory upstream identity and 1 s timeout.
- **Catalog -> authz/JWKS:** `catalog/mod.rs:1179` separate reqwest client with
  same CA and transport restrictions but no client identity. Credential vending
  is delegated to Lakekeeper (`catalog/provider.rs:63`); local provider code
  validates/narrows returned credential shape, not a new S3 signing algorithm.
- **Broker -> Rauthy token/JWKS and serve live lookup:** `broker/mod.rs:504`;
  **C** config endpoints/CA; **H** HTTPS-only, no proxy/redirects/built-in roots,
  5 s timeout; backend currently selected by features (no explicit
  `.use_rustls_tls()` here). Broker has no inbound TLS listener.
- **Lakekeeper wrapper ingress:** `lakekeeper-bin-datopsis/src/tls.rs:16,31,33`;
  **C** PEM, listen and optional `CATALOG_GATEWAY_CLIENT_CA_FILE`; **H** private
  backend loopback requirement, optional mTLS rebuild and h2/http1.1 ALPN.
  TLS forwards to upstream plaintext loopback (`:64,77`); upstream metrics
  remain private. This early `TcpListener::bind` at `:42` must move behind full
  profile/dependency validation in implementation, before readiness or accepts.
- **Cedar adapter -> serve:** `lakekeeper-authz/src/lib.rs:851`; **C** endpoint,
  CA and bearer-key file; **H** rustls, built-in roots/redirects off, 5 s timeout.
  It has its own reqwest client inside the separate Lakekeeper process.

### PostgreSQL and library-created transports (upstream gaps)

- **Authz all DB users:** `authz-serve/src/database.rs:57,60,61,63`;
  **C** URL file/CA, **H** forced VerifyFull overriding URL sslmode, pool of 8.
  Used by serve, migrate, both gateways and broker audit. PostgreSQL URL
  certificate/key options can also affect client authentication; resolve and
  validate them against profile, preserving hostname validation.
- **L SQLx provider/protocol control:**
  `SQLx:sqlx-core/src/net/tls/tls_rustls.rs:94,104,107,108` explicitly constructs
  ring when ring features are selected, otherwise aws-lc when enabled; it uses
  safe default protocol versions. This bypasses the process provider. There
  is no application-supplied ClientConfig in our pool construction. Switching
  compiled features alone is not restart-time agility: a reviewed driver hook
  for provider/config and negotiated-session evidence is required. Root-store
  isolation fork fixes must be retained, not replaced by a dangerous verifier.
- **Lakekeeper DB:** `lakekeeper-bin-datopsis/src/main.rs:41` calls upstream
  pool builder; `LK:crates/lakekeeper-storage-postgres/src/lib.rs:359,361` exposes
  sslmode/root path through config but defaults to Prefer on its assembled
  options path; URL handling is separate. **C** PG SSL mode/root, **H** permissive
  default, **L** SQLx algorithms. Require VerifyFull for both URL and host forms,
  for migration/runtime pools. Our binary currently clones its writer pool for
  catalog/secrets; do not assume an independently qualified read pool.
- **L Limes discovery/JWKS:** client constructors above are hidden behind
  upstream authn. `Cargo.lock:3686` locks jwks_client_rs 0.6.14 -> reqwest 0.13.5
  and jsonwebtoken 11.1.0; local clients use reqwest 0.12.28. A configured local
  0.12 client does not configure the hidden 0.13 client. Root/proxy/redirect,
  issuer-discovery, provider/group/version and telemetry injection are gaps.
- **L S3, STS and credential chain:**
  `LK:crates/lakekeeper/src/service/storage/s3.rs:70` creates a static reqwest
  client used by remote signing, `:1160` constructs an STS SDK client, `:1287`
  obtains SDK config through S3Settings; `LK:crates/io/src/s3/s3_storage.rs:43`
  holds its AWS S3 client. Include storage validation, remote signing,
  AssumeRole and web-identity STS, system-identity refresh (metadata/container
  credential endpoints), multipart and background operations. Endpoint/region/
  credentials/KMS ARN are **C**; TLS provider/suites/groups, SigV4 hashing and
  client creation are **L**. `LK:Cargo.toml:49,54` chooses default-https-client
  for S3/STS; `Cargo.lock:853` locks aws-smithy-http-client 1.5.2. Its private
  hyper-rustls connector cannot be attested from global rustls initialization.
- **L Azure ADLS:** `LK:crates/lakekeeper/Cargo.toml` enables storage-adls;
  Azure dependencies select reqwest/rustls features in `LK:Cargo.toml:68` onward.
  `Cargo.lock:1144` pins azure_core to
  `bbdb4946ff486feec05506240358a8e4e9a074e8`. Include OAuth acquisition,
  refresh, SAS/shared-key signing, storage requests and retries. Our wrapper
  exposes no full TLS profile injection; selected algorithms remain unverified.
- **L GCS:** upstream storage-gcs and google-cloud-auth are enabled;
  `LK:Cargo.toml:102` selects default-rustls-provider.
  `LK:crates/lakekeeper/src/service/storage/gcs/sts.rs:24` uses IO's
  `TOKEN_HTTP_CLIENT` for downscoping. Include SDK storage/auth clients,
  service-account JWS, metadata credentials and refresh. google-cloud-auth
  1.19.0 (`Cargo.lock:2597`) is not proof of effective provider/control.
- **L other potential feature consumers:** upstream optional event sinks,
  OpenFGA and Vault clients must be classified from each binary's selected
  feature tree before implementation acceptance. This wrapper explicitly
  supplies Cedar and PostgreSQL secrets, not upstream's binary composition;
  do not treat every upstream workspace optional package as shipped/enabled.
  A future enabled sink/backend needs its own profile mapping and hop tests.

## Inventory: non-TLS primitives and fixtures

- **H SHA-256 application hashes:** domain-separated access-key fingerprint at
  `authz-serve/src/catalog/mod.rs:203`; grant policy IDs at
  `authz-core/src/lib.rs:421`. These are hashes, not JWT signing algorithms.
  Format/domain separation and persisted-ID compatibility need a versioned
  migration if changed; never silently substitute a profile hash in old IDs.
- **C secret material / H minimum length:** serve service/decision/Trino keys
  (`main.rs:437,448,490`), Sail decision key (`gateway.rs:676`), catalog key
  (`catalog/mod.rs:1193`), broker client/decision secrets (`broker/mod.rs:495`),
  adapter bearer-key file (`lakekeeper-authz/src/lib.rs:860`). Minimum 32
  characters is not proof of entropy. Preserve separate-purpose credentials.
- **L PG secret encryption / C key:** Lakekeeper uses pgcrypto AES-256 via
  `pgp_sym_encrypt/decrypt(...,'cipher-algo=aes256')`
  (`LK:crates/lakekeeper-storage-postgres/src/secrets.rs:68,130`). Passphrase
  derivation, packet hashes and database crypto boundary remain library/server
  decisions. Wrapper checks key length (`crates/lakekeeper-bin-datopsis/src/main.rs:31`),
  not cipher agility. Include rotation/backup/key recovery; TLS PQ does not
  qualify storage encryption or KMS wrapping.
- **L protocol-defined hashes:** PostgreSQL SCRAM-SHA-256, AWS SigV4/HMAC-SHA256,
  SAS/OAuth/service-account signatures and upstream object checksums need CBOM
  entries. Never invent SHA-384 variants of existing wire protocols for cnsa2.
- **H OS randomness:** broker atomic filenames use `/dev/urandom` 16 bytes
  (`broker/files.rs:176,253`); Python fixtures use `os.urandom(32)` secrets
  (`scripts/adversarial-serve.py:66`, `tls-smoke.py:39`, D09 `:97,98`). Keep OS
  CSPRNG selection explicit in CBOM; it is not a TLS-provider switch.
- **H integrity SHA-256:** artifact/lock/toolchain/fixture verifiers in
  `scripts/locked_download.py:25`, `native-toolchain.py:25`,
  `check-fixture-inputs.py:19`, `image-inputs.py:26`, `check-sail-lock.py:20,22`,
  `shipped-rustsec.py:85,87`, `rustsec-tracking.py:115,226`,
  `image-hardening.py:14,71`, `ubi_vulnerability_gate.py:240`,
  `evaluation/s1/fixture_inputs.py:14` and Containerfile SHA256SUMS checks.
  These authenticate reviewed input digests; preserve them. Publisher signatures,
  FIDO metadata JWS, SSH trust, image provenance and external trust roots remain
  separate supply-chain consumers, not proof of PQ application authentication.

### Local PKI/keytool and crypto-test fixtures

All listed algorithm/key-size/hash choices are **H**; certificate signature hash
is **L OpenSSL default** where no explicit digest is passed. Certificates retain
SAN, EKU, CA/key-usage, expiry, wrong-CA and hostname rejection coverage.

- `scripts/tls-smoke.py:32,35,83`: RSA-2048 CA/server/rogue material;
  signing `:37` does not select digest. Python TLS server/client defaults at
  `:71,90`; PostgreSQL fixture `:42` has no group/version profile.
- `scripts/adversarial-serve.py:58,60,62,395`: RSA-2048 CA/leaf/rogue,
  OpenSSL-default certificate digest. Python TLS contexts `:145,169`, PG
  `:68,71` SCRAM-SHA-256 and server-default TLS policy. Same leaf private key
  is reused by native D2/D09 for mock identity and clock signatures: split TLS,
  access-token and clock key purposes in the future fixture design.
- `crates/authz-serve/src/adversarial/gateway.rs:50,67,84`: RSA-2048
  CA/leaf/JWT keys; `:71` certificate signing defaults; rustls server/client
  builders `:155,244`, ring installer `:230`, JWKS `:118`, token signer `:133`.
  Algorithm-confusion fixtures intentionally include HS256, RS384, RS512,
  PS256 and oct JWKs (`:418,426,427,428,479`). Keep their negative semantics.
- `crates/authz-serve/src/catalog/adversarial.rs:579,606`: RSA-2048 keys and
  RS256 OpenSSL SHA-256 signing; `catalog/refusal.rs:273,301` similarly uses
  RSA-2048 / jsonwebtoken RS256. Clock parser fixtures in `clock.rs:98,109`
  are deliberately not valid signatures; do not count them as signing evidence.
- `evaluation/d2/contracts.py:32,33,35,36,37`: RSA/RS256 mock IdP/JWKS/clock
  using shared RSA-2048 leaf above. `evaluation/d2/adversarial.py:47,120,123`
  signs exact JSON and HMAC confusion inputs. Python TLS defaults `contracts.py:88,103`.
- `evaluation/d09/contracts.py:49,50,52,53,92,113,179`: same RSA-2048 mock
  signer/JWKS, clock public key and independent OpenSSL SHA-256 verification;
  Python TLS defaults. `evaluation/s3/run.py:172` rejects non-RS256 Rauthy
  tokens in acceptance; it must follow purpose policy without weakening tests.
- Test-only default clients/pools also exist at `authz-serve/src/main.rs:548,556`,
  `adversarial/mod.rs:77,98`, `catalog/refusal.rs:144`,
  `lakekeeper-authz/src/lib.rs:1167`. Some are unreachable/dummy HTTP or lazy
  pools, not production TLS; preserve isolation and do not count as hop evidence.
- Local keytool invocations are **imports**, not RSA generation:
  `evaluation/s1/engine_clients.py:49` imports CA to PKCS12;
  `evaluation/s2/trino.py:16` imports CA to PKCS12. Imported key/CA strength
  comes from fixture PKI. No local `keytool -keyalg RSA` occurrence exists.
- **H external fixture:** `Fixture:integration/pki.py:55,57,82,84,105` chooses
  RSA-3072 / SHA-256 CA and leaves. `Fixture:evaluation/authz/engines.py:65`
  imports CA with keytool into JKS. Imported truststores and leaf issuance
  need the same named PKI input, including password/store-format policy.
- **H integration D2/D3 debt:** `Plan:integration/phase_d2.py:79,177,193,269,328`
  chooses RSA-2048 (including clock key); `:52` signs SHA-256.
  `Plan:integration/phase_d3.py:422,439,520` chooses RSA-2048. These are owning
  integration follow-ups; neither the current acceptance pin nor this docs PR
  changes them. Parameterize RSA-3072 and P-384/SHA-384 variants there.
- **H external Trino generators / L keytool defaults:** inspected text at
  [trino-ubi `d1be427a4fa76cdb38ac5ccbea82ed9ea71b10e5`](https://github.com/datopsis/trino-ubi/tree/d1be427a4fa76cdb38ac5ccbea82ed9ea71b10e5):
  `tests/mtls_runtime.py:55` generates expired/future/wrong-store fixtures with
  `keytool -genkeypair -keyalg RSA`, without explicit keysize/signature algorithm;
  actual values are JDK defaults, not a measured RSA-2048 claim. `:27,29,35`
  generates RSA-2048 CA/server/client with OpenSSL; `:40,48` exports PKCS12
  with default protection algorithms; `:61` imports a trust CA.
  `tests/jwt_runtime.py:35,37,47` generates RSA-2048 CA/TLS/JWS keys. Parameterize
  all of these with explicit key/hash and store protection inputs in trino-ubi;
  preserve date/store/password and mTLS rejection tests. No artifacts were built
  or fetched for this source inspection.

## Proposed configuration contract (not current configuration)

One versioned JSON input, e.g. `AUTHZ_CRYPTO_CONFIG_FILE`, shared by both binaries
and the clock collector. Reuse existing serde/JSON and report infrastructure;
no new dependency is proposed by this document. The schema rejects unknown and
duplicate fields and has `schema_version`, `selected_profile`, `profiles`,
`hop_bindings`, `issuer_purposes`, `signers`, `pki` and explicit local exceptions.
Paths refer to protected material, never inline private keys/secrets.

Profiles are named, versioned, validated data definitions, not arbitrary
OpenSSL/rustls strings scattered through roles. Resolve names through a reviewed
capability registry for the exact binary/provider. Configuration can select only
compiled, supported, qualified algorithms; adding implementations needs normal
review. Proposed initial definitions, subject to coordinator qualification:

- `hybrid-pq` (default): aws-lc-rs-capable TLS implementation, TLS 1.3 only;
  ordered groups X25519MLKEM768, X25519, secp256r1; approved TLS 1.3 suites
  AES-256-GCM/SHA-384, AES-128-GCM/SHA-256, CHACHA20-POLY1305/SHA-256.
  Each fallback-only peer is named with evidence/reason/owner; hybrid-capable
  pairs must actually choose hybrid. No implicit fallback on configuration or
  provider error. Classical certificate/JWS authentication remains explicit.
- `classical-compat`: explicitly selected, TLS 1.3 only, reviewed classical
  groups X25519, secp256r1, secp384r1, with the same approved TLS 1.3
  suite set as hybrid-pq; may select ring or aws-lc-rs when qualified. This is also the
  migration/rollback profile for known classical consumers. It does not enable
  TLS 1.2. Qualification must prove a real change from hybrid-pq, not just names.
- `cnsa2`: reserved and always rejected until end-to-end supported and separately
  qualified: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512 with applicable protocol
  mappings, no classical fallback. X25519MLKEM768 is not CNSA 2.0. No FIPS/NSS
  certification claim follows from a profile name or library feature.

An outside-legacy-client TLS 1.2 exception, if ever needed, is separate, off by
default, restricted to a named external listener/client with owner justification
and its own tests. Internal hop bindings cannot reference it. Both supported
profiles retain internal TLS 1.3. Exact ordering/suite availability must be tested
with the pinned provider, never assumed from symbolic names.

Each TLS definition also lists allowed authentication signature schemes (e.g.
RSA-PSS/SHA-256 or SHA-384, ECDSA P-256/SHA-256 or P-384/SHA-384 after
qualification); certificate-chain signatures have a separate hash/key policy.
JOSE RS256 is not a TLS handshake scheme. The `pki` block chooses CA and leaf
key algorithm/parameters, signature hash, SAN/EKU templates and store protection.
Baseline candidate is RSA-3072/SHA-256; a named P-384/SHA-384 PKI variant must
switch through config as well, without changing TLS KEX or issuer policy by
accident. Each `hop_bindings` entry identifies its direction, TLS definition,
required-hybrid or explicit fallback expectation, roots and identity references.
Every `issuer_purposes` record is bound explicitly; no wildcard accept-all default.

### Issuer/purpose policies and signing

Use an explicit `(trusted_issuer_id, purpose)` key, not one global JWT list.
Purposes include Sail access, catalog direct access, enforcing connector access,
broker-issued machine-token verification, catalog clock and broker clock.
Each record contains exact issuer, audiences, trusted JWKS/key source, allowed
algorithms, compatible key types/curves/minimum modulus, required claims,
metadata rules, rotation overlap/deadline and profile binding. Preserve current
purpose-specific claims/lifetime and revocation semantics.

Signers separately select purpose, algorithm and key reference; the collector
must consume this policy too. For example RS256/RSA-3072 and ES384/P-384 are
candidate classical variants, only where issuer and all consumers implement and
qualify them. Do not auto-enable RS384/PS256 merely because the library supports
it; existing negative tests remain negative unless their explicit test policy
changes. Validate JWK `alg`/`use`/`key_ops` when present; require exactly one
compatible key for kid; permit missing optional metadata only under an explicit
policy that still enforces key/algorithm binding. Reject remote `jku`/`x5u` trust
expansion, none/HMAC confusion, duplicate JSON/kids and incompatible key types.

Keep cached keys scoped by issuer, purpose, policy digest and endpoint; retain
Sail/catalog authoritative fresh admission fetches and refresh throttling.
Key rotation distributes verification keys before signer switch, permits only a
bounded configured overlap, then removes old keys on schedule. Algorithm changes
restart processes and pools; never derive policy from incoming headers.

### One provider selection point and explicit transport construction

One shared resolver per executable startup selects provider once, checks
installation errors and returns explicit ClientConfig/ServerConfig factories.
All roles consume the resolved object; remove redundant role installers. Separate
TLS, JOSE, OpenSSL, SDK and database capability records prevent a TLS-provider
selection from masquerading as a universal crypto-provider switch.

Explicit builders apply versions, ordered groups, suites, signature verification
policy, identity and per-hop root set. Reuse them in axum-server, tokio-rustls,
reqwest and adapter clients. Retain ALPN, mTLS, no-proxy/redirect rules and trust
isolation. A single process-global provider is insufficient for SQLx and hidden
SDK clients: inject supported native configs or track a concrete upstream hook
request/design. Do not patch upstream or substitute proxies without review.
Until these hooks exist, refuse any selected profile requiring unavailable
control; do not advertise the whole binary as agile because ingress works.

### Startup validation and observability

Before binding a public listener, reporting ready, issuing/publishing a token,
or accepting work, complete these stages for every enabled consumer:

1. Strict schema/profile/hop resolution: reject unknown/empty/duplicate settings,
   missing purposes/hops, contradictory bounds, weak algorithms, unlisted
   fallback and cnsa2. Produce a stable digest of non-secret resolved policy.
2. Check exact binary/provider capabilities and configuration injection for
   every client, including lazy clients/refresh paths. Reject ring for a
   required-hybrid hop; detect conflicting prior provider installation.
3. Validate key/certificate match, modulus/curve, chain signature/hash, validity,
   SAN/EKU/key usage, client CA isolation and root policy. Validate configured
   issuers/endpoints and fetch bounded discovery/JWKS for initial key-policy
   validation. Offline parsing alone cannot attest a remote negotiated group.
4. Establish/validate required startup dependencies using resolved policy, then
   open readiness. Separate schema migration privileges remain unchanged.
   Missing hooks are capability errors, never a warning followed by readiness.
   Runtime handshakes and rotation still enforce the same policy after startup.

Emit one structured startup record per consumer: selected profile/version/digest,
role/hop, backend/library versions, configured algorithms, public certificate
metadata and capability status. Add bounded `crypto_profile_info` metric and/or
a protected local status endpoint, with the same digest. A CLI status record
covers listener-free broker/migrate roles. Negotiation counters record actual
protocol/group/suite/signature and explicit fallback outcome; JWS events record
purpose/issuer ID/algorithm/key public ID and outcome. Never expose bearer
credentials, private keys, session keys or claim payloads. Metrics are evidence;
readiness and runtime policy enforcement must not depend on scraping them.

## Test and CBOM acceptance plan

Extend existing CI jobs/harness reports; do not create a second expensive suite.
For each profile run identical native amd64 and arm64 contracts with exact
source/image/lock/profile digests. Existing lint/test names, vulnerability gates,
34 native regression cases, C1-C8, identity/row/mask/canary and negative TLS
assertions stay intact. No local runtime/image/scanner/architecture testing.

Required operation/hop records (map to integration H01-H16 without renumbering):

- Real callers -> serve/OPA, Sail gRPC and both catalog listener modes.
- Sail -> JWKS and membership; catalog -> JWKS, serve and Lakekeeper mTLS;
  broker -> token endpoint, JWKS and live lookup; adapter -> serve.
- Every role's actual authz PG pool including migrate and broker audit;
  adapter writer/catalog/secrets pool and migration connection.
- Adapter's own OIDC discovery/JWKS; S3 metadata validation/remote signing,
  actual STS issue/refresh and storage operation; Azure/GCS/Kubernetes/sinks
  when enabled, otherwise explicit disabled records.
- Socket/engine and Lakekeeper private loopback plaintext exceptions separately
  attest isolation/no bypass; do not manufacture a negotiated TLS value.

For each actual fresh operation retain client implementation, server endpoint,
architecture, full handshake versus resumption, TLS version, selected KEX group,
suite, leaf/chain public-key and signature/hash metadata, handshake signature
scheme, profile digest and correlated operation/run ID. Offered groups, pg_stat_ssl
protocol/cipher alone, or a successful SQL query are insufficient KEX evidence.
Instrument real rustls sessions; hidden sessions require upstream hooks or an
isolated, bounded fresh ServerHello key_share capture correlated to the real
operation. Certificate messages are encrypted in TLS 1.3: use endpoint inspection
for their signature evidence; never retain TLS secret/key logs. OpenSSL probes
are supplemental capability tests, not substitutes for SQLx/SDK evidence.

Positive qualification must show config-plus-restart switches between two
supported profiles: recreate pools/sessions, hybrid-capable peers select hybrid,
and the explicitly classical profile selects approved classical groups. Verify
both RSA-3072 and P-384/SHA-384 PKI/signing variants where supported, real issuer
publication and every consumer's signature outcome, key rotation and revocation.
A classical-fallback pass is compatibility evidence, not a hybrid pass. Repeat
key operations after restart/recovery and detect old resumed sessions/profile drift.

Reject before readiness: unknown profile/key/provider, unsupported cnsa2,
empty/duplicate allowlists, incompatible signing keys/JWKS metadata, RSA-2048
under an RSA-3072 floor, weak hashes/curves, missing client hooks, wrong SAN/EKU,
expired/mismatched key/chain and internal TLS 1.2. Exercise no-listener/no-ready
and no-token-publication outcomes, not just a log warning. Runtime tests retain
none, RSA/HMAC and cross-key-type confusion, forbidden but supported JWS algs,
wrong issuer/audience/purpose, duplicate headers/claims/kids, missing/rotated keys,
malformed/oversized JWKS, wrong CA/hostname, missing mTLS cert, IdP outage and
refresh/revocation tests. Denial fixtures must explicitly identify the policy
being tested so allowing ES384 for one purpose never enables it globally.

Generate CBOM JSON through existing sanitized report/upload infrastructure using
Cargo.lock, per-binary `cargo tree --locked -e features`, cargo-auditable and
runtime evidence, with no new scanner/dependency. Each record has component,
revision/image digest, arch, library/provider version/features, operation/purpose,
algorithm/parameters, certificate public metadata, hop/direction/trust boundary,
profile digest, source anchor, owner and evidence/run ID. Keep intended,
supported and observed values separate; include unknown/disabled/classical
residuals, storage encryption/KMS/backups, hashes, credential protocols,
collector SSH and supply-chain JWS/signatures. Fail missing/violating live-hop
records; diff CBOM on pin/profile changes. Redact all secrets.

## Implementation slices and upstream gaps

Estimates are engineer-days after coordinator review, excluding external release
waiting, security review latency and CI queue/build time. No estimate authorizes
implementation or dependency changes.

1. **Capability closure and schema, 2-3 days:** obtain selected per-binary feature
   trees in existing CI; enumerate hidden constructors and enabled optional
   paths; approve exact profiles and policy schema. Close unknowns before claims.
2. **JWT/clock policy, 3-5 days:** shared per-issuer/purpose validation, metadata
   and key checks, collector signing mapping, bounded rotation, retain refusal
   contracts and all confusion tests. External Rauthy/signature qualification
   depends on identity-owner support.
3. **TLS factories and roles, 3-5 days:** centralized checked provider selection,
   both binaries/all listeners/explicit clients, startup order, roots/mTLS and
   local exception mapping; observable profile digest. No blind ring -> aws-lc
   substitution. Build cost/MSRV/native qualification requires normal review.
4. **DB/hidden clients, 4-8 days of integration work after APIs exist:** SQLx
   configurable provider/ClientConfig plus telemetry; Limes/JWKS, SDK injection
   and disabled-feature accounting. Upstream implementation time is additional.
5. **PKI/fixtures, 2-4 days:** local and integration RSA-3072/P-384/SHA-384
   generators/signers, split-purpose keys and Trino keytool owner follow-up.
6. **Evidence/CBOM and two-profile qualification, 3-5 days:** extend current
   reports on both native CPUs, restart/rotation negatives and real-hop
   negotiation evidence; review compatibility, message size/CPU and residuals.

Total local/integration estimate: **17-30 engineer-days**, plus upstream work and
review. Provider/hook and PKI work can overlap after schema approval. Do not
label completion while a required client remains uncontrolled.

Concrete gap register and exit evidence:

- **SQLx fork/core:** compile-time provider construction and default protocols;
  need reviewed runtime config injection and negotiated-group/signature access,
  preserving cancelled-BEGIN and root isolation fixes. A feature-only switch
  fails the configuration-plus-restart requirement.
- **Lakekeeper/Limes/jwks_client_rs:** trusted per-purpose allowlists, bounded
  rotation and transport injection (including reqwest 0.13 discovery/JWKS);
  prove no header-derived expansion. Current wrapper's factory exposes neither
  full JWT policy nor complete TLS policy.
- **AWS Smithy/S3/STS/credential chain:** enumerate per-client connectors, map
  provider/groups/versions/root policy and observe actual issue/refresh/storage
  connections. SDK-supported injection must be demonstrated through Lakekeeper;
  global rustls setup is insufficient. SigV4 is a protocol constraint.
- **Azure and Google SDKs / Kubernetes clients:** constructor/feature closure,
  auth and refresh transports, signing and TLS hooks/evidence remain unqualified.
  Disabled paths must be explicit; enabling one blocks startup without mapping.
- **Lakekeeper storage secrets:** fixed pgcrypto AES-256 and implicit derivation/
  hash settings require owner-supported policy/rotation and CBOM evidence;
  volume/backup/KMS protection is separately unverified.
- **Reqwest/hyper/rustls integration:** existing explicit clients can be wired
  locally; confirm preconfigured configs for each locked reqwest version,
  feature-unified provider compatibility, signature-policy filtering and access
  to negotiated sessions. This is partly local work, not all upstream absence.
- **PKI/identity/Trino owners:** parameterized integration D2/D3 and keytool
  generators, RSA-3072/P-384 interoperability, issuer/JWKS algorithms and
  clock-collector SSH policy need coordinated PRs. Java 25 stays default;
  do not claim Java outbound PQ from authz's provider change.
- **Future cnsa2:** JOSE, X.509, TLS signature schemes, all drivers/SDKs,
  artifact/trust roots and applicable protocol/compliance requirements must be
  supported and qualified. Refuse until then; no experimental-provider shortcut.

Architecture: no topology or diagram changes in this documentation PR. The
implementation must update lakehouse-integration/docs/diagrams/ in its owning PR
for resolved crypto profiles/hops and classical/unknown residuals, alongside
local diagrams if changed. Existing separate catalog binary, per-team Sail
identity, and C3 direct-claim adaptation remain the design constraints.

## Review and verification boundary

Local verification for this document: LF, whitespace, source-reference inventory
and YAML safe_load only. No Cargo/test/code/config/lock changes. No new checks,
security exemptions, dependency changes, human sign-offs or upstream posting.
Existing PR Actions own image, scanner, runtime and native evidence. Existing
`scripts/locked_download.py:38,44,50,63` already implements three transient-only
attempts with backoff and per-attempt size/SHA-256 validation; mocked coverage is
in `tests/test_locked_download.py`. The standing retry rule needs no code change
in this docs-only task. Base #22
runtime results are not proof of these proposed profiles; Step 2 needs new
measured evidence after implementation. This document does not qualify either
profile, hybrid negotiation, signature migration, FIPS or CNSA compliance.

## Appendix: every baseline RS256 reference in this repository

The following list includes production guards/constructors, test signers,
negative fixtures, comments, Python helpers and existing documentation. It was
generated from tracked files at the baseline, excluding this new inventory.
There are eight production Rust references (five validation constructors and
three header guards), not six string occurrences. No occurrence is permission
to broaden an allowlist. During implementation repeat the search after changes.

- **H policy/signing/fixture**: `crates/authz-serve/src/adversarial/gateway.rs:3,118,133,434,437,442,492,499`.
- **H policy/signing/fixture**: `crates/authz-serve/src/broker/mod.rs:269,386,409,674`.
- **H policy/signing/fixture**: `crates/authz-serve/src/catalog/adversarial.rs:596,639,797`.
- **H policy/signing/fixture**: `crates/authz-serve/src/catalog/clock.rs:63,98,109`.
- **H policy/signing/fixture**: `crates/authz-serve/src/catalog/mod.rs:384,387`.
- **H policy/signing/fixture**: `crates/authz-serve/src/catalog/refusal.rs:188,301`.
- **H policy/signing/fixture**: `crates/authz-serve/src/gateway.rs:243,247`.
- **H documented baseline**: `docs/CATALOG-GATEWAY.md:310`.
- **H documented baseline**: `docs/SAIL.md:10`.
- **H documented baseline**: `docs/evals/slice-4c-adversarial-review.md:45`.
- **H policy/signing/fixture**: `evaluation/d09/contracts.py:49,53`.
- **H policy/signing/fixture**: `evaluation/d2/adversarial.py:45,120`.
- **H policy/signing/fixture**: `evaluation/d2/contracts.py:32,37`.
- **H policy/signing/fixture**: `evaluation/s3/run.py:172`.
- **H policy/signing/fixture**: `scripts/catalog-clock-evidence.py:74`.

Reproduce against the inventory baseline:

```sh
git grep -n RS256 f504c780fdb414801b1e9b02fbc10fe19859ad89 -- .
```
