"""Additional CI-only refusal diagnostic contracts; legacy adversarial cases stay unchanged."""
import http.client
import json
import time


def run(c):
    def check():
        cases = [
            ('authorization_scheme', dict(headers={'Authorization': 'Basic private'})),
            ('token_malformed', dict(bearer='private')),
            ('identity_override', dict(headers={'X-Principal': 'private'})),
            ('kid_missing', dict(bearer=c.jwt({'sub':'alice'}, kid=None))),
            ('token_issuer', dict(bearer=c.token(iss='wrong'))),
            ('token_audience', dict(bearer=c.token(aud='wrong'))),
            ('token_expired', dict(bearer=c.token(exp=int(time.time())-10))),
            ('token_not_yet_valid', dict(bearer=c.token(nbf=int(time.time())+600))),
            ('client_binding_conflicting', dict(bearer=c.token(client_id='wrong'))),
            ('client_binding_unrecognized', dict(bearer=c.token(azp='wrong'))),
            ('query_disallowed', dict(path=c.PATH+'?unknown=true')),
            ('method_route_disallowed', dict(method='PATCH')),
            ('noncatalog_api', dict(path='/other/v1/config')),
            ('warehouse_uuid_required', dict(path='/catalog/v1/wrong/namespaces')),
            ('path_segment_invalid', dict(path='/catalog/v1//namespaces')),
            ('path_encoding_ambiguous', dict(path=c.PATH+'%2F')),
        ]
        evidence = {}
        for code, args in cases:
            time.sleep(1.05)  # Existing global JWKS refresh and audit budgets remain unchanged.
            before = int(c.sql("SELECT coalesce(max(id),0) FROM authz_audit"))
            status, body = c.request(**args)
            # Frozen pre-change refusal response: status + exact bytes, no diagnostic in response.
            assert (status, body) == (403, b'catalog request refused'), (code, status)
            rows = json.loads(c.sql("SELECT coalesce(json_agg(json_build_object('principal',principal,'decision',decision,'reason',reason,'result',result)), '[]') FROM authz_audit WHERE id>"+str(before)))
            assert len(rows) == 1, (code, rows)
            row = rows[0]
            assert row == {'principal':'unauthenticated','decision':False,'reason':'catalog_request_refused','result':{'refusal_code':code}}, (code,row)
            evidence[code] = 'unchanged refusal; specific unauthenticated audit'
        for code, values, expected_status in [
            ('authorization_missing', [], 401),
            ('authorization_ambiguous', ['Bearer private', 'Bearer other'], 403),
            ('authorization_encoding', [b'Bearer \xff'], 403),
        ]:
            time.sleep(1.05)
            before = int(c.sql("SELECT coalesce(max(id),0) FROM authz_audit"))
            conn = http.client.HTTPSConnection('localhost', c.gateway_port, context=c.client_ctx, timeout=8)
            try:
                conn.putrequest('GET', c.PATH)
                for value in values:
                    conn.putheader('Authorization', value)
                conn.endheaders()
                response = conn.getresponse()
                assert (response.status, response.read()) == (expected_status, b'catalog request refused'), code
                assert response.getheader('cache-control') == 'no-store', code
            finally:
                conn.close()
            row = json.loads(c.sql("SELECT json_build_object('principal',principal,'decision',decision,'reason',reason,'result',result) FROM authz_audit WHERE id>"+str(before)+" ORDER BY id DESC LIMIT 1"))
            assert row == {'principal':'unauthenticated','decision':False,'reason':'catalog_request_refused','result':{'refusal_code':code}}, (code,row)
            evidence[code] = 'unchanged status/body/cache-control and audit attribution'
        c.expect_credential()
        return evidence
    c.record('D2_pre_admission_refusal_codes_preserve_decisions_and_response_bytes', check)
