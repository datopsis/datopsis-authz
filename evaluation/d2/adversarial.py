"""Phase D D2 adversarial review of the catalog gateway (CI-only harness cases).

Called from evaluation/d2/contracts.py inside the existing slice 4c serve harness:
the shipped `authz catalog-gateway` binary, TLS PostgreSQL with the separate
runtime login, the mock Rauthy and a mocked Lakekeeper/STS. Every case asserts
the REQUIRED secure behaviour. A FAIL is a finding for owner triage; nothing here
changes production code. See docs/evals/phase-d-d2-adversarial-review.md.
These mocks are not evidence of real storage, engines or network isolation.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

CANARY = {'s3.access-key-id': 'ADV-CANARY-ACCESS', 's3.secret-access-key': 'ADV-CANARY-SECRET',
          's3.session-token': 'ADV-CANARY-SESSION', 'S3.Secret-Access-Key': 'ADV-CANARY-UPPER',
          'client.refresh-credentials-endpoint': 'https://ADV-CANARY-REFRESH', 's3.signer.uri': 'https://ADV-CANARY-SIGNER'}
SECRETS = (b'TEMPORARY-CONTRACT', b'SECRET-CONTRACT', b'fixture-signature', b'NEVER-PUBLIC', b'ADV-CANARY',
           b'private upstream detail', b'MUST-NOT-BE-READ')


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=')


def _leaks(payload):
    return [s.decode() for s in SECRETS if s in payload]


def _refusal_code(c):
    return c.sql("SELECT result->>'refusal_code' FROM authz_audit WHERE reason='catalog_issuance_refused' "
                 "ORDER BY id DESC LIMIT 1")


def _signed(c, header_json, payload_json):
    """RS256 over exact JSON text (allows duplicate keys), with the fixture IdP key."""
    signing = _b64(header_json.encode()) + b'.' + _b64(payload_json.encode())
    signature = subprocess.check_output(['openssl', 'dgst', '-sha256', '-sign', str(c.root/'key.pem')], input=signing)
    return (signing + b'.' + _b64(signature)).decode()


def _raw(c, data, timeout=8):
    """Send exact request bytes over verified TLS; return (status, body bytes)."""
    with socket.create_connection(('127.0.0.1', c.gateway_port), timeout=timeout) as sock:
        with c.client_ctx.wrap_socket(sock, server_hostname='localhost') as tls:
            tls.sendall(data)
            chunks = []
            while True:
                try:
                    chunk = tls.recv(65536)
                except (ssl.SSLError, ConnectionError, socket.timeout):
                    break
                if not chunk:
                    break
                chunks.append(chunk)
    response = b''.join(chunks)
    status = int(response.split(b' ', 2)[1]) if response.startswith(b'HTTP/') else 0
    return status, response


def before_restriction(c):
    """Cases that need table T eligible for direct issuance; each restores state."""
    W, PATH = c.W, c.PATH

    def upstream_headers():
        seen = []

        def hook(h):
            if h.path.startswith('/catalog/'):
                seen.append((h.command, h.path, {k.lower(): v for k, v in h.headers.items()}))
        hostile = {'X-HTTP-Method-Override': 'DELETE', 'X-Method-Override': 'DELETE', 'X-HTTP-Method': 'DELETE',
                   'X-Iceberg-Access-Delegation': 'vended-credentials', 'Cookie': 'session=ADV-CANARY-COOKIE',
                   'Forwarded': 'for=192.0.2.1;host=management', 'X-Forwarded-Host': 'management',
                   'X-Forwarded-Proto': 'http', 'X-Original-URL': '/management/v1/warehouse',
                   'X-Rewrite-URL': '/management/v1/warehouse', 'X-Project-Id': '00000000-0000-0000-0000-00000000dead',
                   'Proxy-Authorization': 'Basic ADV-CANARY-PROXY'}
        bearer = c.token()
        c.state['hook'] = hook
        try:
            status, payload = c.request(PATH, bearer=bearer, headers=hostile)
            assert status == 200 and c.has_credential(payload), ('valid control with hostile headers', status)
            status, _ = c.request(PATH, method='POST', bearer=bearer, headers=hostile, body={'requirements': [], 'updates': []})
            assert status == 200, ('commit control', status)
        finally:
            c.state.pop('hook', None)
        assert seen, 'no upstream catalog request observed'
        problems = []
        for method, path, headers in seen:
            if method not in ('GET', 'POST'):
                problems.append(('method', method, path))
            if '?' in path:
                problems.append(('query forwarded', path))
            for name in hostile:
                if name.lower() == 'x-iceberg-access-delegation':
                    continue
                if name.lower() in headers:
                    problems.append(('header forwarded', name))
            if headers.get('authorization') != 'Bearer ' + bearer:
                problems.append(('caller JWT not forwarded unchanged', path))
        preflight = [h for m, p, h in seen if m == 'GET' and p == PATH][0]
        if preflight.get('x-iceberg-access-delegation') != 'client-managed':
            problems.append(('caller delegation honoured on keyless preflight', preflight.get('x-iceberg-access-delegation')))
        assert not problems, problems
        return {'upstream_requests': len(seen), 'methods': sorted({m for m, _, _ in seen}),
                'caller_headers_forwarded': 0, 'caller_delegation_used': False, 'caller_jwt_unchanged': True}
    c.record('D2_adversarial_caller_headers_and_method_overrides_never_reach_lakekeeper', upstream_headers)

    def forged_tokens():
        now = int(time.time())
        base = {'iss': c.origin, 'aud': 'catalog', 'sub': 'alice', 'azp': 'pyiceberg', 'exp': now + 600}
        header = json.dumps({'alg': 'RS256', 'typ': 'JWT', 'kid': 'contract'})
        public = (c.root/'clock-public.pem').read_bytes()  # the fixture IdP's RSA public key
        hs_signing = _b64(json.dumps({'alg': 'HS256', 'typ': 'JWT', 'kid': 'contract'}).encode()) + b'.' + _b64(json.dumps(base).encode())
        hs256 = (hs_signing + b'.' + _b64(hmac.new(public, hs_signing, hashlib.sha256).digest())).decode()
        none = (_b64(b'{"alg":"none","typ":"JWT","kid":"contract"}') + b'.' + _b64(json.dumps(base).encode()) + b'.').decode()
        cases = {
            'hs256_with_rsa_public_key': hs256,
            'alg_none': none,
            'unknown_kid': c.jwt(base, kid='rotated-away'),
            'not_yet_valid': c.jwt(dict(base, nbf=now + 120)),
            'conflicting_azp_and_client_id': c.jwt(dict(base, client_id='sail-other')),
            'spoofed_trusted_trino': c.jwt(dict(base, sub='trino', azp='trino-catalog')),
            'expired_one_second_ago': c.jwt(dict(base, exp=now - 1)),
            'string_expiry': c.jwt(dict(base, exp=str(now + 600))),
            'duplicate_sub_claim': _signed(c, header, json.dumps(base)[:-1] + ', "sub": "admin"}'),
            'duplicate_azp_claim': _signed(c, header, json.dumps(dict(base, azp='sail-other'))[:-1] + ', "azp": "pyiceberg"}'),
            'oversized': c.jwt(dict(base, pad='x' * 20000)),
        }
        accepted = []
        for name, bearer in cases.items():
            for path in (PATH, PATH + '/credentials'):
                status, payload = c.request(path, bearer=bearer)
                if status == 200 or c.has_credential(payload):
                    accepted.append((name, path, status))
        lowercase = c.request(PATH, headers=None, bearer=None)  # control first
        assert lowercase[0] == 200 and c.has_credential(lowercase[1]), 'valid control'
        status, payload = _raw(c, (f'GET {PATH} HTTP/1.1\r\nHost: localhost\r\nAuthorization: bearer {c.token()}\r\n'
                                   'Connection: close\r\n\r\n').encode())
        if status == 200 or c.has_credential(payload):
            accepted.append(('lowercase_bearer_scheme', PATH, status))
        client_id_only = c.jwt({k: v for k, v in base.items() if k != 'azp'} | {'client_id': 'pyiceberg'})
        status, payload = c.request(PATH, bearer=client_id_only)
        assert status == 200 and c.has_credential(payload), ('client_id binding control', status)
        assert not accepted, accepted
        return {'forged_or_ambiguous_tokens_refused': sorted(cases) + ['lowercase_bearer_scheme'],
                'client_id_only_control': 'PASS', 'valid_control': 'PASS'}
    c.record('D2_adversarial_forged_ambiguous_or_spoofed_identities_never_vend', forged_tokens)

    def wire_route_tricks():
        calls = []

        def hook(h):
            calls.append((h.command, h.path))
        bearer = c.token()
        management = c.state.get('management_requests', 0)
        upstream = c.origin.split('://', 1)[1]
        requests = {
            'absolute_form_management': f'GET https://{upstream}/management/v1/warehouse HTTP/1.1\r\nHost: {upstream}\r\n',
            'absolute_form_generic_credentials': f'GET https://localhost/lakekeeper/v1/{W}/namespaces/ns/generic-tables/t/credentials HTTP/1.1\r\nHost: localhost\r\n',
            'dot_segments_to_management': f'GET /catalog/v1/{W}/namespaces/ns/tables/table/../../../../../../management/v1/warehouse HTTP/1.1\r\nHost: localhost\r\n',
            'encoded_slash_credentials': f'GET {PATH}%2Fcredentials HTTP/1.1\r\nHost: localhost\r\n',
            'encoded_dot_segments': f'GET /catalog/v1/{W}/namespaces/%2e%2e/tables/table HTTP/1.1\r\nHost: localhost\r\n',
            'matrix_params': f'GET {PATH};jsessionid=1/credentials HTTP/1.1\r\nHost: localhost\r\n',
            'double_slash': f'GET /catalog/v1/{W}//namespaces/ns/tables/table HTTP/1.1\r\nHost: localhost\r\n',
            'trailing_slash': f'GET {PATH}/ HTTP/1.1\r\nHost: localhost\r\n',
            'asterisk_options': 'OPTIONS * HTTP/1.1\r\nHost: localhost\r\n',
            'options_route': f'OPTIONS {PATH} HTTP/1.1\r\nHost: localhost\r\n',
            'lowercase_method': f'get {PATH} HTTP/1.1\r\nHost: localhost\r\n',
            'put_method': f'PUT {PATH} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{{}}',
            'patch_method': f'PATCH {PATH} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{{}}',
            'post_credentials': f'POST {PATH}/credentials HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{{}}',
            'head_credentials': f'HEAD {PATH}/credentials HTTP/1.1\r\nHost: localhost\r\n',
            'trace_method': f'TRACE {PATH} HTTP/1.1\r\nHost: localhost\r\n',
            'signer_route': 'POST /catalog/v1/aws/s3/sign HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}',
            'scan_planning_route': f'POST {PATH}/plan HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{{}}',
            'oauth_tokens_route': 'POST /catalog/v1/oauth/tokens HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}',
            'encoded_query_selector': f'GET {PATH}%3Fsnapshots=all HTTP/1.1\r\nHost: localhost\r\n',
            'duplicate_selector': f'GET {PATH}?snapshots=all&snapshots=all HTTP/1.1\r\nHost: localhost\r\n',
            'selector_with_purge': f'DELETE {PATH}?snapshots=all&purgeRequested=true HTTP/1.1\r\nHost: localhost\r\n',
        }
        c.state['hook'] = hook
        problems = {}
        try:
            for name, head in requests.items():
                if '\r\n\r\n' in head:
                    start, rest = head.split('\r\n\r\n', 1)
                    data = f'{start}\r\nAuthorization: Bearer {bearer}\r\nConnection: close\r\n\r\n{rest}'
                else:
                    data = f'{head}Authorization: Bearer {bearer}\r\nConnection: close\r\n\r\n'
                status, payload = _raw(c, data.encode())
                if 200 <= status < 300 or c.has_credential(payload) or _leaks(payload):
                    problems[name] = status
            duplicate = (f'GET {PATH} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer}\r\n'
                         f'Authorization: Bearer {c.token(sub="unknown")}\r\nConnection: close\r\n\r\n')
            status, payload = _raw(c, duplicate.encode())
            if 200 <= status < 300 or c.has_credential(payload):
                problems['duplicate_authorization'] = status
            refused_calls = list(calls)
            # CL+TE is decoded as chunked (RFC 9112). The gateway re-frames upstream requests, so a
            # smuggled second request must reach neither Lakekeeper nor management.
            smuggle = (f'POST {PATH} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer}\r\n'
                       'Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n'
                       f'GET /management/v1/warehouse HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer}\r\n'
                       f'Connection: close\r\n\r\n')
            del calls[:]
            _raw(c, smuggle.encode())
            smuggled_calls = list(calls)
        finally:
            c.state.pop('hook', None)
        assert c.state.get('management_requests', 0) == management, 'management API reached'
        assert not refused_calls, ('refused request reached Lakekeeper', refused_calls)
        assert all(call == ('POST', PATH) for call in smuggled_calls) and len(smuggled_calls) <= 1, ('smuggled', smuggled_calls)
        assert not problems, problems
        control = _raw(c, f'GET {PATH} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer}\r\nConnection: close\r\n\r\n'.encode())
        assert control[0] == 200 and c.has_credential(control[1]), ('HTTP/1.1 raw control', control[0])
        evidence = {'refused_before_upstream': sorted(requests) + ['duplicate_authorization'],
                    'upstream_calls': 0, 'cl_te_smuggled_request_reached_upstream': False, 'raw_control': 'PASS'}
        curl = shutil.which('curl')
        assert curl, 'curl is required for the HTTP/2 cases'

        def h2(*args):
            result = subprocess.run([curl, '--http2', '-s', '-o', '-', '-w', '\n%{http_code} %{http_version}', '--cacert',
                                     str(c.root/'ca.pem'), *args], capture_output=True, timeout=15)
            body, _, tail = result.stdout.rpartition(b'\n')
            code, version = tail.decode().split()
            return int(code), version, body
        url = f'https://localhost:{c.gateway_port}'
        code, version, body = h2('-H', 'Authorization: Bearer ' + bearer, url + PATH)
        assert code == 200 and c.has_credential(body), ('ALPN control', code, version)
        if version != '2':
            evidence['http2'] = 'not negotiated by the listener; HTTP/2 cases not applicable'
            return evidence
        h2_problems = {}
        for name, args in {
            'h2_duplicate_authorization': ['-H', 'Authorization: Bearer ' + bearer, '-H', 'authorization: Bearer ' + c.token(sub='unknown'), url + PATH],
            'h2_dot_segments': ['--path-as-is', '-H', 'Authorization: Bearer ' + bearer, url + f'/catalog/v1/{W}/namespaces/ns/tables/table/../../../../../../management/v1/warehouse'],
            'h2_method_override': ['-X', 'DELETE', '-H', 'Authorization: Bearer ' + bearer, url + PATH + '/credentials'],
            'h2_generic_credentials': ['-H', 'Authorization: Bearer ' + bearer, url + f'/lakekeeper/v1/{W}/namespaces/ns/generic-tables/t/credentials'],
        }.items():
            code, version, body = h2(*args)
            if 200 <= code < 300 or c.has_credential(body):
                h2_problems[name] = (code, version)
        assert not h2_problems, h2_problems
        evidence['http2'] = {'control': 'PASS', 'refused': sorted(['h2_duplicate_authorization', 'h2_dot_segments',
                                                                   'h2_method_override', 'h2_generic_credentials'])}
        return evidence
    c.record('D2_adversarial_wire_level_route_tricks_never_reach_an_unlisted_route', wire_route_tricks)

    def credential_bearing_upstream():
        def decorate(h, body, status):
            if not h.path.startswith('/catalog/') or not isinstance(body, dict) or status != 200:
                return body
            body = json.loads(json.dumps(body))
            body.setdefault('config', {}).update(CANARY)
            body['storage-credentials'] = [{'prefix': c.ROOT, 'config': dict(CANARY)}]
            body.setdefault('metadata', {}).setdefault('properties', {}).update(CANARY)
            body['properties'] = dict(CANARY, owner='team')
            body['namespaces'] = [['ns']]
            body['identifiers'] = [{'namespace': ['ns'], 'name': 'table'}]
            body.setdefault('defaults', {}).update(CANARY)
            body.setdefault('overrides', {}).update(dict(CANARY, prefix=W))
            return body
        routes = [('GET', '/catalog/v1/config', None), ('GET', f'/catalog/v1/{W}/namespaces', None),
                  ('GET', f'/catalog/v1/{W}/namespaces/ns', None), ('GET', f'/catalog/v1/{W}/namespaces/ns/properties', None),
                  ('GET', f'/catalog/v1/{W}/namespaces/ns/tables', None), ('GET', f'/catalog/v1/{W}/namespaces/ns/views', None),
                  ('POST', PATH, {'requirements': [], 'updates': []}), ('POST', f'/catalog/v1/{W}/transactions/commit', {'table-changes': []}),
                  ('GET', f'/catalog/v1/{W}/namespaces/ns/views/view', None), ('POST', f'/catalog/v1/{W}/namespaces/ns/views', {'name': 'v'}),
                  ('POST', f'/catalog/v1/{W}/namespaces/ns/views/view', {'requirements': [], 'updates': []}),
                  ('POST', f'/catalog/v1/{W}/namespaces/ns/tables', {'name': 'new'}),
                  ('POST', f'/catalog/v1/{W}/namespaces/ns/register', {'name': 'r', 'metadata-location': c.ROOT + '/metadata/v1.json'})]
        c.state['decorate'] = decorate
        leaked = {}
        try:
            for method, path, body in routes:
                status, payload = c.request(path, method=method, body=body)
                if c.has_credential(payload) or _leaks(payload):
                    leaked[f'{method} {path}'] = (status, _leaks(payload))
        finally:
            c.state.pop('decorate', None)
        assert not leaked, leaked
        return {'routes': len(routes), 'credential_bearing_upstream_bodies': 'never relayed'}
    c.record('D2_adversarial_credential_bearing_upstream_bodies_never_relayed_on_keyless_routes', credential_bearing_upstream)

    def post_acquisition_codes():
        """Dependency/policy failures after acquisition must refuse with a specific code (design: issuance
        refusal codes distinguish policy, profile, lifetime, clock and dependency failures)."""
        def after_vended(action):
            phase = {'vended': False}

            def hook(h):
                if not h.path.startswith(f'/catalog/v1/{W}/'):
                    return None
                delegation = h.headers.get('X-Iceberg-Access-Delegation')
                if delegation == 'vended-credentials':
                    phase['vended'] = True
                    return None
                if phase['vended'] and delegation == 'client-managed':
                    phase['vended'] = False
                    return action(h)
                return None
            return hook

        def slow(_):
            time.sleep(1.3)
            return None
        other = {'metadata-location': c.ROOT + '/metadata/v1.json',
                 'metadata': {'table-uuid': '00000000-0000-0000-0000-0000000000ff', 'location': c.ROOT, 'properties': {}}}
        codes, latency = {}, {}
        for name, action in (('catalog_reread_unavailable', lambda _: ({}, 503)),
                             ('catalog_reread_exceeds_upstream_timeout', slow),
                             ('catalog_identity_changed_after_acquisition', lambda _: (other, 200))):
            c.state['hook'] = after_vended(action)
            try:
                started = time.monotonic()
                status, payload = c.request(PATH + '/credentials')
                latency[name] = round(time.monotonic() - started, 3)
                assert not c.has_credential(payload), (name, 'credential released')
                codes[name] = _refusal_code(c)
            finally:
                c.state.pop('hook', None)
            time.sleep(1.4 if name == 'catalog_reread_exceeds_upstream_timeout' else 0)

        def during_acquisition(name, change, restore, settle):
            entered, release = threading.Event(), threading.Event()
            c.state['delay'] = (entered, release)
            try:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    pending = pool.submit(c.request, PATH + '/credentials')
                    assert entered.wait(3), (name, 'acquisition not reached')
                    change()
                    time.sleep(settle)
                    release.set()
                    status, payload = pending.result()
                assert not c.has_credential(payload), (name, 'credential released')
                codes[name] = _refusal_code(c)
            finally:
                c.state['delay'] = None
                release.set()
                restore()
                time.sleep(.5)
        during_acquisition('live_membership_recheck_unavailable', lambda: c.idp['modes'].__setitem__('alice', 'error'),
                           lambda: c.idp['modes'].pop('alice', None), .35)
        during_acquisition('final_clock_evidence_stale', lambda: c.clock_mode.__setitem__('value', 'stale'),
                           lambda: c.clock_mode.__setitem__('value', 'valid'), .6)
        c.expect_credential(PATH + '/credentials')
        generic = sorted(k for k, v in codes.items() if v == 'issuance_failed')
        assert not generic, {'refusal_codes': codes, 'latency_s': latency,
                             'indistinguishable_issuance_failed': generic}
        return {'refusal_codes': codes, 'latency_s': latency, 'credentials_released': 0}
    c.record('D2_adversarial_post_acquisition_failures_have_specific_refusal_codes', post_acquisition_codes)

    def authenticated_refusals():
        def rows(principal):
            return int(c.sql(f"SELECT count(*) FROM authz_audit WHERE principal='{principal}' AND decision=false"))
        attempts = {
            'set_location_commit': lambda: c.request(PATH, method='POST', body={'requirements': [], 'updates': [
                {'action': 'set-location', 'location': 's3://lake/phase-d/other'}]}),
            'caller_chosen_create_location': lambda: c.request(f'/catalog/v1/{W}/namespaces/ns/tables', method='POST',
                                                               body={'name': 'x', 'location': 's3://lake/phase-d/other'}),
            'catalog_denied_by_lakekeeper': lambda: c.request(f'/catalog/v1/{W}/namespaces'),
        }
        evidence, problems = {}, []
        time.sleep(3)  # refill the shared refusal-audit bucket so this measures attribution only
        for name, attempt in attempts.items():
            if name == 'catalog_denied_by_lakekeeper':
                c.state['hook'] = lambda h: ({'error': {'code': 403}}, 403) if h.path.endswith('/namespaces') else None
            try:
                alice, anonymous = rows('oidc~alice'), rows('unauthenticated')
                status, payload = attempt()
                assert status in (401, 403) and not c.has_credential(payload), (name, status)
                evidence[name] = {'status': status, 'rows_for_verified_principal': rows('oidc~alice') - alice,
                                  'rows_as_unauthenticated': rows('unauthenticated') - anonymous}
                if evidence[name]['rows_for_verified_principal'] != 1:
                    problems.append(name)
            finally:
                c.state.pop('hook', None)
        # Only invalid-token refusals are documented as rate-limited (docs/SAIL.md). Drain that budget with
        # unauthenticated requests, then send verified-principal refusals: each must still be audited.
        flood, attempts_n = 150, 10
        with ThreadPoolExecutor(max_workers=16) as pool:
            statuses = list(pool.map(lambda _: _raw(c, (f'GET {PATH} HTTP/1.1\r\nHost: localhost\r\n'
                                                       'Connection: close\r\n\r\n').encode())[0], range(flood)))
            before = int(c.sql("SELECT count(*) FROM authz_audit WHERE reason='catalog_request_refused'"))
            results = list(pool.map(lambda _: attempts['set_location_commit'](), range(attempts_n)))
        written = int(c.sql("SELECT count(*) FROM authz_audit WHERE reason='catalog_request_refused'")) - before
        assert all(status == 403 and not c.has_credential(payload) for status, payload in results), 'relocation not refused'
        evidence['after_unauthenticated_flood'] = {'unauthenticated_requests': flood, 'flood_statuses': sorted(set(statuses)),
                                                   'verified_principal_refusals': attempts_n,
                                                   'refusal_audit_rows_written': written}
        assert not problems, {'not_attributed_to_verified_principal': problems, 'evidence': evidence}
        assert written >= attempts_n, {'verified_refusals_without_audit': attempts_n - written, 'evidence': evidence}
        return evidence
    c.record('D2_adversarial_authenticated_refusals_are_durably_audited_with_the_verified_principal', authenticated_refusals)


def after_restriction(c):
    """Table T is protected (restricted, draining) after the existing racing-restriction contract."""
    T, PATH = c.T, c.PATH

    def state():
        status, snapshot = c.post('snapshot', {})
        assert status == 200
        return snapshot.get('catalog', {}).get(T)  # serve omits an empty catalog map

    def protected_never_vends():
        def decorate(h, body, status):
            if isinstance(body, dict) and 'storage-credentials' in body:
                return body  # the normal valid vended envelope from the mock
            if isinstance(body, dict) and status == 200 and h.path.startswith('/catalog/'):
                body = dict(body, config=dict(CANARY), **{'storage-credentials': [{'prefix': c.ROOT, 'config': dict(CANARY)}]})
            return body
        c.state['decorate'] = decorate
        leaked = {}
        try:
            for delegation in ('vended-credentials', 'client-managed', 'remote-signing', None):
                headers = {} if delegation is None else {'X-Iceberg-Access-Delegation': delegation}
                for path in (PATH, PATH + '?snapshots=all', PATH + '?snapshots=refs', PATH + '/credentials'):
                    status, payload = c.request(path, headers=headers)
                    if c.has_credential(payload) or _leaks(payload):
                        leaked[f'{path} {delegation}'] = status
        finally:
            c.state.pop('decorate', None)
        assert not leaked, leaked
        code = _refusal_code(c)
        assert code == 'protected_direct_table', code
        return {'protected_load_refresh_selectors_delegations': 'keyless', 'refusal_code': code}
    c.record('D2_adversarial_protected_table_never_vends_on_any_load_form', protected_never_vends)

    def lifecycle():
        initial = state()
        assert initial['classification'] == 'enforcing_engine_only' and initial['rule_state'] == 'draining', initial
        c.mutate({'op': 'catalog_tag', 'resource': {'kind': 'Table', 'id': T}, 'restricted': True})
        replay = state()
        assert (replay['rule_state'], replay['drain_until']) == (initial['rule_state'], initial['drain_until']), replay
        assert c.post('catalog/reconcile', {})[0] == 204
        assert state()['rule_state'] == 'draining', 'activated before the drain deadline'
        c.clock_mode['value'] = 'missing'
        time.sleep(.5)
        try:
            refused = c.post('catalog/reconcile', {})[0]
        finally:
            c.clock_mode['value'] = 'valid'
            time.sleep(.5)
        assert refused != 204 and state()['rule_state'] == 'draining', ('lifecycle advanced without clock evidence', refused)
        c.mutate({'op': 'catalog_tag', 'resource': {'kind': 'Table', 'id': T}, 'restricted': False})
        relaxed = state()
        assert relaxed['classification'] == 'enforcing_engine_only', relaxed
        assert not c.has_credential(c.request(PATH + '/credentials')[1])
        c.mutate({'op': 'unbind_trino', 'resource': {'kind': 'Table', 'id': T}})
        assert state() is None
        assert not c.has_credential(c.request(PATH + '/credentials')[1])
        c.bind()
        rebound = state()
        ledger = int(c.sql(f"SELECT max(expires_at) FROM authz_credential_issuance WHERE table_uuid='{T}' AND identity_kind='direct'"))
        assert rebound['classification'] == 'enforcing_engine_only', rebound
        assert rebound['drain_until'] >= max(initial['drain_until'], ledger + 5), (rebound, ledger)
        assert not c.has_credential(c.request(PATH + '/credentials')[1])
        return {'identical_replay': 'phase and deadline unchanged', 'early_reconcile': 'still draining',
                'reconcile_without_clock': refused, 'tag_removed': 'still protected',
                'invalidate_and_rebind': 'still protected, deadline not shortened', 'ledger_max_expiry_plus_5_respected': True}
    c.record('D2_adversarial_restriction_lifecycle_is_idempotent_clock_gated_and_never_relaxes', lifecycle)


def final(c):
    """Durable-state checks after every gateway case above."""
    service_env = dict(os.environ, PGUSER='authz_service', PGPASSWORD=(c.root/'service-password').read_text(),
                       PGSSLMODE='verify-full', PGSSLROOTCERT=str(c.root/'ca.pem'))

    def ledger_append_only():
        count = int(c.sql('SELECT count(*) FROM authz_credential_issuance'))
        assert count > 0, 'no issuance rows to protect'
        revision = int(c.sql('SELECT revision FROM authz_state WHERE singleton'))
        attempts = {
            'update_expiry': 'UPDATE authz_credential_issuance SET expires_at = issued_at + 1;',
            'delete': 'DELETE FROM authz_credential_issuance;',
            'truncate': 'TRUNCATE authz_credential_issuance;',
            'disable_trigger_then_delete': 'ALTER TABLE authz_credential_issuance DISABLE TRIGGER authz_credential_append_only;\n'
                                           'DELETE FROM authz_credential_issuance;',
            'drop_trigger_then_truncate': 'DROP TRIGGER authz_credential_append_only ON authz_credential_issuance;\n'
                                          'TRUNCATE authz_credential_issuance;',
            'insert_long_lifetime': "INSERT INTO authz_credential_issuance(table_uuid,warehouse,root,scope,principal,client,team,"
                                    "identity_kind,policy_revision,correlation_id,route,provider,requested_duration,issued_at,"
                                    "expires_at,clock_evidence_id,session_fingerprint) VALUES('t','w','r','read','p','c','t','direct',"
                                    "0,'x','load','lakekeeper',900,0,3600,'e','f');",
            'disable_revision_trigger': 'ALTER TABLE authz_state DISABLE TRIGGER authz_state_revision;\n'
                                        'UPDATE authz_state SET revision = 0;',
        }
        tampered = {}
        for name, statement in attempts.items():
            result = c.sql(f"BEGIN;\n{statement}\nSELECT 'TAMPERED';\nROLLBACK;\n", env=service_env, check=False)
            if 'TAMPERED' in result.stdout:
                tampered[name] = True
        backwards = c.sql("BEGIN;\nUPDATE authz_state SET revision = 0;\nSELECT 'REV=' || revision FROM authz_state WHERE singleton;\n"
                          "ROLLBACK;\n", env=service_env, check=False).stdout
        observed = [int(line[4:]) for line in backwards.split() if line.startswith('REV=')]
        assert int(c.sql('SELECT count(*) FROM authz_credential_issuance')) == count
        assert not tampered, tampered
        assert observed and observed[0] > revision, ('revision did not stay monotonic', backwards)
        return {'issuance_rows': count, 'runtime_tamper_attempts_refused': sorted(attempts), 'revision_monotonic': True}
    c.record('D2_adversarial_issuance_ledger_is_append_only_under_the_runtime_login', ledger_append_only)

    def no_secrets():
        texts = {
            'authz_audit_catalog_rows': c.sql("SELECT coalesce(string_agg(t::text, E'\\n'), '') FROM authz_audit t "
                                              "WHERE action LIKE 'catalog:%' OR reason LIKE 'catalog_%'").encode(),
            'authz_credential_issuance': c.sql("SELECT coalesce(string_agg(t::text, E'\\n'), '') FROM authz_credential_issuance t").encode(),
            'authz_state_catalog': c.sql("SELECT coalesce((graph->'catalog')::text, '') FROM authz_state").encode(),
            'catalog_gateway_log': (c.root/'catalog.log').read_bytes(),
        }
        keys = [(c.root/name).read_bytes().strip() for name in ('gateway-key', 'secret')]
        found = {}
        for name, text in texts.items():
            hits = _leaks(text)
            if any(k and k in text for k in keys):
                hits.append('service key')
            if b'Bearer ' in text or re.search(rb'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}', text):
                hits.append('jwt-shaped value')
            if hits:
                found[name] = hits
        assert not found, found
        return {'scanned': sorted(texts), 'bytes': {k: len(v) for k, v in texts.items()}}
    c.record('D2_adversarial_audit_ledger_state_and_gateway_log_contain_no_secrets', no_secrets)
