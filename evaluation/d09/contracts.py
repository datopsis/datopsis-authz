"""D09 native shipped-binary contracts. Mock identity endpoints, real TLS/audit DB.

Only called inside the existing CI-only adversarial serve fixture. No containers,
network harness or artifact acquisition is run locally.
"""
import base64
import json
import os
from pathlib import Path
import signal
import ssl
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs


def run(root, command, sql, post, env, binary, idp, record):
    report = Path('reports/d09/contracts.json')
    report.parent.mkdir(parents=True, exist_ok=True)
    results = {'source': os.environ['SOURCE_REVISION'], 'architecture': os.environ['INTEGRATION_ARCH'],
               'fixture': 'mock Rauthy/clock; shipped binary; real TLS PostgreSQL/serve', 'cases': {}}
    def case(name, fn):
        first = len(processes)
        def checked():
            value = fn()
            results['cases'][name] = {'status': 'PASS', 'evidence': value}
            return value
        record(name, checked)
        if name not in results['cases']:
            results['cases'][name] = {'status': 'FAIL', 'reason': 'native assertion failed; see serve harness'}
        diagnostics = []
        allowed = {'Error: broker_failed', 'broker_output_refused', 'broker_configuration_refused',
                   'broker_client_secret_refused', 'broker_decision_secret_refused', 'broker_audit_login_refused',
                   'broker_renewal_refused', 'broker_cleanup_failed', 'broker_clock_discontinuity'}
        for index in range(first, len(processes)):
            proc, _ = processes[index]
            stop(proc)
            # Never retain arbitrary process output, even on a failed canary
            # test. Only literal service codes may enter the public artifact.
            codes = sorted(set(logs[index].read_text(errors='replace').splitlines()) & allowed)
            diagnostics.append({'exit_code': proc.returncode, 'codes': codes})
        results['cases'][name]['diagnostics'] = diagnostics
        report.write_text(json.dumps(results, indent=2)+'\n')
    encode = lambda data: base64.urlsafe_b64encode(data).rstrip(b'=')
    def jwt(claims):
        data = encode(b'{"alg":"RS256","kid":"d09","typ":"JWT"}')+b'.'+encode(json.dumps(claims).encode())
        sig = subprocess.check_output(['openssl', 'dgst', '-sha256', '-sign', str(root/'key.pem')], input=data)
        return (data+b'.'+encode(sig)).decode()
    modulus = command('openssl', 'rsa', '-in', str(root/'key.pem'), '-modulus', '-noout').stdout.strip().split('=')[1]
    jwks = {'keys': [{'kty': 'RSA', 'use': 'sig', 'alg': 'RS256', 'kid': 'd09',
                      'n': encode(bytes.fromhex(modulus)).decode(), 'e': 'AQAB'}]}
    state = {'status': 200, 'jwks_status': 200, 'delay': 0, 'override': {}, 'issued': [], 'bodies': [], 'tokens': []}
    entered = threading.Event()
    class Idp(BaseHTTPRequestHandler):
        def log_message(self, *_): pass
        def reply(self, body, status=200):
            data = json.dumps(body).encode()
            self.send_response(status); self.send_header('Content-Length', str(len(data))); self.end_headers()
            try: self.wfile.write(data)
            except (BrokenPipeError, ssl.SSLError): pass
        def do_GET(self):
            if self.path == '/redirected':
                state['redirect_followed'] = True
                return self.reply({})
            if self.path == '/jwks': return self.reply(jwks, state['jwks_status'])
            return self.reply({}, 404)
        def do_POST(self):
            body = parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
            state['bodies'].append(body)
            if body != {'grant_type': ['client_credentials'], 'client_id': ['sail-team-a'],
                        'client_secret': [client_secret], 'scope': ['openid']}:
                return self.reply({'error_description': client_secret}, 401)
            entered.set()
            time.sleep(state['delay'])
            if state.get('redirect'):
                self.send_response(302); self.send_header('Location', origin+'/redirected'); self.send_header('Content-Length', '0'); self.end_headers(); return
            if state['status'] != 200: return self.reply({'error_description': client_secret}, state['status'])
            now = int(time.time())
            claims = {'iss': origin, 'sub': 'sail-team-a', 'aud': 'sail-team-a', 'client_id': 'sail-team-a',
                      'iat': now, 'exp': now+48, 'jti': os.urandom(8).hex(), **state['override']}
            for k in state.get('missing', []): claims.pop(k, None)
            token = jwt(claims)
            state['issued'].append(claims); state['tokens'].append(token)
            if state.get('tampered'):
                parts = token.split('.'); parts[2] = ('A' if parts[2][0] != 'A' else 'B')+parts[2][1:]; token = '.'.join(parts)
            return self.reply({'access_token': token, 'token_type': 'Bearer', 'expires_in': claims['exp']-now,
                               **state.get('response_override', {})})
    server = ThreadingHTTPServer(('127.0.0.1', 0), Idp)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(root/'cert.pem', root/'key.pem')
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    origin = f'https://localhost:{server.server_port}'
    serve = 'https://localhost:'+env['AUTHZ_LISTEN'].rsplit(':', 1)[1]
    client_secret = os.urandom(32).hex()
    audit_password = os.urandom(32).hex()
    sql("CREATE ROLE authz_broker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '"+audit_password+"'")
    sql('GRANT USAGE ON SCHEMA public TO authz_broker; GRANT SELECT, INSERT ON authz_audit TO authz_broker')
    from urllib.parse import urlsplit, urlunsplit
    database_url = urlsplit((root/'db-url').read_text())
    audit_url = urlunsplit(database_url._replace(netloc='authz_broker:'+audit_password+'@'+database_url.netloc.rsplit('@',1)[1]))
    processes = []
    logs = []
    stop_clock = threading.Event()
    with tempfile.TemporaryDirectory(prefix='d09-', dir='/dev/shm') as directory:
        work = Path(directory)
        secrets = work/'secrets'; secrets.mkdir(mode=0o700)
        for name, value in [('client', client_secret), ('decision', (root/'gateway-key').read_text()),
                            ('database', audit_url)]:
            (secrets/name).write_text(value); (secrets/name).chmod(0o400)
        command('openssl', 'pkey', '-in', str(root/'key.pem'), '-pubout', '-out', str(work/'clock-public.pem'))
        clock_mode = {'healthy': True}
        def clock():
            while not stop_clock.is_set():
                now = int(time.time())
                nodes = {n: {'measured_at': now, 'offset_us': 0, 'uncertainty_us': 1000} for n in ('broker','rauthy','catalog')}
                if not clock_mode['healthy']: nodes['broker']['offset_us'] = 3_000_000
                data = jwt({'iss': 'datopsis-clock-collector', 'aud': 'token-broker', 'iat': now,
                            'exp': now+3, 'jti': 'mock-'+str(now), 'nodes': nodes})
                partial = work/'clock.partial'; partial.write_text(data); partial.replace(work/'clock.jwt')
                stop_clock.wait(.4)
        clock_thread = threading.Thread(target=clock, daemon=True); clock_thread.start()
        idp['users']['d09-renew-a'] = ['readers']
        base = {'issuer': origin, 'token_endpoint': origin+'/token', 'jwks_endpoint': origin+'/jwks',
                'audience': 'sail-team-a', 'client_id': 'sail-team-a', 'subject': 'sail-team-a',
                'team': 'a', 'team_group': 'readers', 'team_groups': ['readers', 'other-team'],
                'renewal_principal': 'oidc~d09-renew-a', 'scope': 'openid',
                'client_secret_file': str(secrets/'client'), 'decision_secret_file': str(secrets/'decision'),
                'serve_endpoint': serve, 'ca_file': str(root/'ca.pem'), 'clock_file': str(work/'clock.jwt'),
                'clock_public_key_file': str(work/'clock-public.pem')}
        def wait(fn, seconds=8):
            deadline = time.monotonic()+seconds
            while time.monotonic() < deadline:
                if fn(): return
                time.sleep(.05)
            raise AssertionError('D09 bounded observation timed out')
        wait(lambda: (work/'clock.jwt').exists())
        def launch(changes=None, output=None):
            index = len(processes)
            output = output or work/f'output-{index}'
            output.mkdir(mode=0o700, exist_ok=True)
            config = {**base, 'output_directory': str(output), **(changes or {})}
            path = work/f'config-{index}.json'; path.write_text(json.dumps(config))
            logpath = work/f'log-{index}'; log = logpath.open('w')
            proc = subprocess.Popen([str(binary), 'token-broker'], env={**env, 'TOKEN_BROKER_CONFIG_FILE': str(path),
                                    'AUTHZ_DATABASE_URL_FILE': str(secrets/'database')}, stdout=log, stderr=log)
            processes.append((proc, log)); logs.append(logpath)
            return proc, output
        def stop(proc):
            if proc.poll() is None: proc.send_signal(signal.SIGTERM); proc.wait(timeout=8)
        def negative(changes=None):
            index = len(logs)
            proc, output = launch(changes)
            try:
                # Absence before startup completes is not a refusal oracle.
                wait(lambda: proc.poll() is not None or 'broker_renewal_refused' in logs[index].read_text())
                assert proc.poll() is None or proc.returncode != 0, 'broker silently exited successfully'
                assert not (output/'catalog.jwt').exists(), 'invalid configuration/token was published'
            finally: stop(proc)
        def decode(token):
            return json.loads(base64.urlsafe_b64decode(token.split('.')[1]+'=='))
        try:
            def replacement_expiry_outage():
                proc, output = launch()
                path = output/'catalog.jwt'
                wait(lambda: path.exists() or proc.poll() is not None)
                assert proc.poll() is None and path.exists(), 'valid broker control did not publish'
                old = path.read_text(); first = decode(old)
                metadata = path.stat()
                assert metadata.st_mode & 0o7777 == 0o400 and metadata.st_uid == os.getuid()
                assert output.stat().st_mode & 0o7777 == 0o700
                # Independent cryptographic receiver: signature and expiry, with
                # explicit clock checking (not mere file deletion as expiry proof).
                def receiver(token):
                    signing, sig = token.rsplit('.',1)
                    sigfile = work/'signature'; sigfile.write_bytes(base64.urlsafe_b64decode(sig+'=='))
                    verified = subprocess.run(['openssl','dgst','-sha256','-verify',str(work/'clock-public.pem'),
                                               '-signature',str(sigfile)],input=signing.encode(),capture_output=True)
                    return verified.returncode == 0 and int(time.time()) < decode(token)['exp']
                assert receiver(old)
                partial_reads = []
                done = threading.Event()
                def readers():
                    while not done.is_set():
                        try:
                            data = path.read_text(); value = decode(data)
                            if value.get('client_id') != 'sail-team-a': partial_reads.append('invalid')
                        except Exception: partial_reads.append('partial')
                        done.wait(.01)
                reader = threading.Thread(target=readers); reader.start()
                try:
                    wait(lambda: path.read_text() != old, seconds=40)
                finally: done.set(); reader.join(timeout=2)
                new = path.read_text(); second = decode(new)
                assert int(time.time()) < first['exp'] and not partial_reads
                assert second['exp'] > first['exp'] and receiver(new)
                assert not list(output.glob('.token-*'))
                # Process metadata contains only paths/nonsecret settings. Dump
                # denial after PR_SET_DUMPABLE is also verified containment.
                for name in ('cmdline', 'environ'):
                    try: data = Path(f'/proc/{proc.pid}/{name}').read_bytes()
                    except PermissionError: continue
                    for secret in [client_secret, old, new]: assert secret.encode() not in data
                state['status'] = 503
                wait(lambda: int(time.time()) >= first['exp'], seconds=20)
                assert not receiver(old) and receiver(new)
                wait(lambda: not path.exists(), seconds=40)
                assert not receiver(new) and proc.poll() is None
                state['status'] = 200
                wait(lambda: path.exists(), seconds=35)
                assert receiver(path.read_text())
                stop(proc)
                assert not path.exists() and proc.returncode == 0
                return {'first_ttl_s': first['exp']-first['iat'], 'replaced_before_expiry': True,
                        'old_and_current_expired_at_receiver': True, 'outage_no_extension': True,
                        'recovery': True, 'atomic_readers': True, 'uid': metadata.st_uid}
            case('D09_replacement_expiry_outage', replacement_expiry_outage)
            state['status'] = 200
            def wrong_team():
                negative({'team_group': 'other-team'})
                negative({'client_id': 'sail-team-b', 'subject': 'sail-team-b', 'audience': 'sail-team-b'})
                for field, value in [('client_id','sail-team-b'), ('azp','sail-team-b'), ('sub','sail-team-b'),
                                     ('aud','sail-team-b'), ('iss','https://wrong.test')]:
                    state['override'] = {field: value}; negative()
                state['override'] = {}; state['missing'] = ['client_id']; negative(); state['missing'] = []
                # A client cannot select a different output path via an API;
                # that path is immutable trusted configuration. The user-facing
                # catalog cross-team behavior remains the unchanged S3 controls.
                return {'swapped_claims_refused': 5, 'missing_client_binding_refused': True, 'wrong_membership': True,
                        'cross_team_catalog': 'existing native S3 team_a/team_b cases'}
            case('D09_wrong_team', wrong_team)
            state['override'] = {}; state['missing'] = []
            def revoked():
                entered.clear(); state['delay'] = .8
                before = int(sql("SELECT count(*) FROM authz_audit WHERE reason='broker_membership_refused' AND principal='oidc~d09-renew-a'"))
                proc, output = launch()
                assert entered.wait(5), 'no grant request to race'
                idp['users']['d09-renew-a'] = []
                acknowledged = time.monotonic()
                wait(lambda: int(sql("SELECT count(*) FROM authz_audit WHERE reason='broker_membership_refused' AND principal='oidc~d09-renew-a'")) > before, seconds=4)
                assert not (output/'catalog.jwt').exists(), 'in-flight grant bypassed live revocation'
                assert time.monotonic()-acknowledged < 5
                stop(proc)
                state['delay'] = 0
                negative()
                idp['users']['d09-renew-a'] = ['readers']
                return {'in_flight_publication_refused': True, 'bound_s': 5,
                        'human_revocation': 'unchanged native S3 revoked case'}
            case('D09_revoked_membership', revoked)
            idp['users']['d09-renew-a'] = ['readers']; state['delay'] = 0
            def failures():
                clock_mode['healthy'] = False
                wait(lambda: decode((work/'clock.jwt').read_text())['nodes']['broker']['offset_us'] == 3_000_000)
                negative()
                clock_mode['healthy'] = True
                wait(lambda: decode((work/'clock.jwt').read_text())['nodes']['broker']['offset_us'] == 0)
                state['jwks_status'] = 503; negative(); state['jwks_status'] = 200
                for override in [{'exp': int(time.time())-1}, {'exp': int(time.time())+1800}]:
                    state['override'] = override; negative()
                state['override'] = {}
                state['override'] = {'iat': int(time.time())-600, 'exp': int(time.time())+300}
                negative()  # A cached old token is not a successful renewal.
                state['override'] = {}
                state['tampered'] = True; negative(); state['tampered'] = False
                for override in [{'token_type': 'MAC'}, {'expires_in': 900}, {'refresh_token': client_secret},
                                 {'access_token': 'x'*65537}, {'access_token': None}]:
                    state['response_override'] = override; negative()
                state['response_override'] = {}
                state['redirect'] = True; negative(); state['redirect'] = False
                assert not state.get('redirect_followed'), 'broker followed an OAuth redirect'
                state['status'] = 429; negative(); state['status'] = 200
                state['delay'] = 6
                before = len(processes)
                p, out = launch()
                wait(lambda: 'broker_renewal_refused' in logs[before].read_text(), seconds=7)
                assert not (out/'catalog.jwt').exists()
                stop(p); state['delay'] = 0
                idp['modes']['d09-renew-a'] = 'error'; negative(); idp['modes'].pop('d09-renew-a')
                # Fail while acquiring a candidate, after startup validated the
                # writable directory, without filling a shared filesystem.
                entered.clear(); state['delay'] = .8
                p, out = launch(); assert entered.wait(5)
                out.chmod(0o500)
                p.wait(timeout=8); assert p.returncode != 0 and not (out/'catalog.jwt').exists()
                out.chmod(0o700); state['delay'] = 0
                # A target substitution between acquisition and publication must
                # refuse without exposing the anonymous candidate or touching a decoy.
                entered.clear(); state['delay'] = .8
                p, out = launch(); assert entered.wait(5)
                decoy = work/'race-decoy'; decoy.write_text('fixture-decoy'); decoy.chmod(0o400)
                (out/'catalog.jwt').symlink_to(decoy)
                p.wait(timeout=8)
                assert p.returncode != 0 and decoy.read_text() == 'fixture-decoy'
                assert not list(out.glob('.token-*'))
                state['delay'] = 0
                # Certificate and redirect refusal must not become a successful
                # token response via any fallback.
                negative({'ca_file': str(work/'clock-public.pem')})
                proc, output = launch(); wait(lambda: (output/'catalog.jwt').exists())
                duplicate, _ = launch(output=output); duplicate.wait(timeout=5)
                assert duplicate.returncode != 0 and (output/'catalog.jwt').exists()
                stop(proc)
                for kind in ('symlink','hardlink','fifo','mode'):
                    out = work/f'bad-{kind}'; out.mkdir(mode=0o700)
                    target = out/'catalog.jwt'; decoy = work/f'decoy-{kind}'; decoy.write_text('fixture-decoy'); decoy.chmod(0o400)
                    if kind == 'symlink': target.symlink_to(decoy)
                    elif kind == 'hardlink': os.link(decoy, target)
                    elif kind == 'fifo': os.mkfifo(target, 0o400)
                    else: target.write_text('fixture-decoy'); target.chmod(0o644)
                    p, _ = launch(output=out); p.wait(timeout=5); assert p.returncode != 0
                    assert decoy.read_text() == 'fixture-decoy'
                # Audit-only login cannot inherit or obtain graph writes. All
                # roles below live only in this throwaway mocked fixture.
                for name, grants in [('d09_column', 'GRANT UPDATE(graph) ON authz_state TO d09_column'),
                                     ('d09_inherit', 'GRANT authz_service TO d09_inherit'),
                                     ('d09_server_file', 'GRANT pg_write_server_files TO d09_server_file'),
                                     ('d09_replication', 'ALTER ROLE d09_replication WITH REPLICATION')]:
                    sql("CREATE ROLE "+name+" LOGIN PASSWORD '"+audit_password+"'")
                    sql('GRANT USAGE ON SCHEMA public TO '+name+'; GRANT SELECT, INSERT ON authz_audit TO '+name)
                    sql(grants)
                    bad = secrets/name
                    bad.write_text(audit_url.replace('authz_broker:', name+':')); bad.chmod(0o400)
                    p, out = launch(); stop(p)
                    cfgpath = work/f'config-{len(processes)-1}.json'
                    logpath = work/(name+'-log'); log = logpath.open('w'); logs.append(logpath)
                    p = subprocess.Popen([str(binary),'token-broker'], env={**env,'TOKEN_BROKER_CONFIG_FILE':str(cfgpath),
                                         'AUTHZ_DATABASE_URL_FILE':str(bad)},stdout=log,stderr=log)
                    processes.append((p,log)); p.wait(timeout=8)
                    assert p.returncode != 0 and not (out/'catalog.jwt').exists()
                # Audit DB unavailability: a nonexistent database is used, never
                # a destructive mutation to a live service or shared fixture.
                bad = secrets/'unavailable-database'
                bad.write_text((secrets/'database').read_text().replace('/authz?', '/d09_missing?')); bad.chmod(0o400)
                p, out = launch(); stop(p)
                cfgpath = work/f'config-{len(processes)-1}.json'
                log = (work/'unavailable-log').open('w'); logs.append(work/'unavailable-log')
                p = subprocess.Popen([str(binary),'token-broker'], env={**env,'TOKEN_BROKER_CONFIG_FILE':str(cfgpath),
                                     'AUTHZ_DATABASE_URL_FILE':str(bad)},stdout=log,stderr=log)
                processes.append((p,log)); p.wait(timeout=8); assert p.returncode != 0 and not (out/'catalog.jwt').exists()
                return {'clock_jwks_token_tls_paths_writer_audit_refused': True}
            case('D09_dependency_and_path_failures', failures)
            def no_secrets():
                audit = sql("SELECT row_to_json(a)::text FROM authz_audit a WHERE action='token-broker:publish'")
                data = audit+'\n'+'\n'.join(p.read_text() for p in logs)
                for value in [client_secret, (secrets/'decision').read_text(), (secrets/'database').read_text(), *state['tokens']]:
                    assert value not in data, 'secret canary entered broker evidence'
                assert 'broker_publication_intent' in audit and 'broker_replaced' in audit
                assert 'broker_shutdown' in audit and 'broker_expired' in audit
                assert all(body.get('grant_type') == ['client_credentials'] for body in state['bodies'])
                return {'token_and_secret_canaries_absent': True, 'append_only_intent_completion_expiry_shutdown': True}
            case('D09_no_secret_disclosure', no_secrets)
        finally:
            for proc, log in processes:
                stop(proc); log.close()
            idp['users'].pop('d09-renew-a', None)
            stop_clock.set(); clock_thread.join(timeout=3)
            server.shutdown(); server.server_close(); thread.join(timeout=3)
    return {'cases': len(results['cases']), 'report': str(report)}
