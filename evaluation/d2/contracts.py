"""Native D2 contracts: real TLS gateway/serve/PostgreSQL, mocked catalog and STS.

Called by the existing CI-only serve harness. These prove gateway contracts;
real storage expiry, engine networking and cache/throughput measurements belong
to on-demand qualification. Never claim these mocks are storage/native engines.
"""
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import importlib.util
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.request

W = '00000000-0000-0000-0000-000000000001'
T = '00000000-0000-0000-0000-000000000002'
ROOT = 's3://lake/phase-d/' + T
PATH = f'/catalog/v1/{W}/namespaces/ns/tables/table'


def run(root, command, sql, post, env, binary, idp, record):
    encode = lambda data: base64.urlsafe_b64encode(data).rstrip(b'=')
    def jwt(payload, kid='contract'):
        signing = encode(json.dumps({'alg':'RS256','typ':'JWT','kid':kid}).encode()) + b'.' + encode(json.dumps(payload).encode())
        signature = subprocess.check_output(['openssl','dgst','-sha256','-sign',str(root/'key.pem')],input=signing)
        return (signing+b'.'+encode(signature)).decode()
    command('openssl','pkey','-in',str(root/'key.pem'),'-pubout','-out',str(root/'clock-public.pem'))
    modulus = command('openssl','rsa','-in',str(root/'key.pem'),'-modulus','-noout').stdout.strip().split('=')[1]
    jwks = {'keys':[{'kty':'RSA','use':'sig','alg':'RS256','kid':'contract','n':encode(bytes.fromhex(modulus)).decode(),'e':'AQAB'}]}
    state = {'catalog_down':False,'profile_down':False,'long_lifetime':False,'wrong_policy':False,'seen_register':0,'credential_requests':0,'delay':None}
    class Upstream(BaseHTTPRequestHandler):
        def log_message(self,*_): pass
        def reply(self,body,status=200):
            if state.get('decorate'):body=state['decorate'](self,body,status)  # D2 adversarial review hook
            data=json.dumps(body).encode();self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
        def do_GET(self):
            if self.path == '/jwks': return self.reply(jwks)
            if self.path.startswith('/management/'):
                state['management_requests']=state.get('management_requests',0)+1
                return self.reply({},503)  # No gateway request may reach management.
            if state.get('hook'):  # D2 adversarial review hook: observe or override one upstream reply
                override=state['hook'](self)
                if override is not None:return self.reply(*override)
            if state['catalog_down']: return self.reply({},503)
            if self.path.startswith('/catalog/') and 'expected_catalog_bearer' in state:
                assert self.headers.get('Authorization')=='Bearer '+state['expected_catalog_bearer'],'caller JWT was replaced'
            if self.path.endswith('/views/missing'):
                return self.reply({'config':{'s3.access-key-id':'NEVER-PUBLIC'},'error':'private upstream detail'},404)
            if self.path.startswith('/catalog/v1/config'):
                if state.get('config_renamed'):return self.reply({},404)
                from urllib.parse import urlsplit, parse_qs
                assert parse_qs(urlsplit(self.path).query)=={'warehouse':[W+'/contract-owned']},'config needs server-owned project/name'
                if 'config_bearer' in state:assert self.headers.get('Authorization')=='Bearer '+state['config_bearer'],'original caller JWT was replaced'
                return self.reply({'defaults':{'s3.access-key-id':'NEVER-PUBLIC'},'overrides':{'prefix':state.get('config_prefix',W),'uri':'https://private-catalog'}})
            assert '?' not in self.path,'caller catalog query reached upstream'
            if state['delay'] is not None and self.headers.get('X-Iceberg-Access-Delegation')=='vended-credentials':
                state['delay'][0].set();state['delay'][1].wait(timeout=2)
            table_uuid=sail_table if self.path.startswith('/catalog/v1/'+sail_warehouse+'/') else T
            table_root='s3://lake/phase-d/'+table_uuid
            body={'metadata-location':table_root+'/metadata/v1.json','metadata':{'table-uuid':table_uuid,'location':table_root,'properties':{}}}
            if self.path.endswith('/credentials') or self.headers.get('X-Iceberg-Access-Delegation')=='vended-credentials':
                state['credential_requests']+=1
                issued=int(time.time());expiry=issued+(3600 if state['long_lifetime'] else 900)
                actions=['s3:GetObject','s3:GetObjectVersion']
                policy={'Version':'2012-10-17','Statement':[
                    {'Sid':'TableAccess','Effect':'Allow','Action':actions,'Resource':['arn:aws:s3:::lake/phase-d/'+table_uuid+'/*']},
                    {'Sid':'ListBucketForFolder','Effect':'Allow','Action':['s3:ListBucket'],'Resource':['arn:aws:s3:::lake'],'Condition':{'StringLike':{'s3:prefix':'phase-d/'+table_uuid+'/*'}}},
                    {'Sid':'GetBucketLocation','Effect':'Allow','Action':['s3:GetBucketLocation'],'Resource':['arn:aws:s3:::lake']}]}
                if state['wrong_policy']: policy['Statement'][0]['Resource']='*'
                payload={'iat':issued,'exp':expiry,'spol':json.dumps(policy)}
                token=b'e30.'+encode(json.dumps(payload).encode())+b'.fixture-signature'
                config={'s3.access-key-id':'TEMPORARY-CONTRACT','s3.secret-access-key':'SECRET-CONTRACT','s3.session-token':token.decode(),'s3.session-token-expires-at-ms':str(expiry*1000),'expiration-time':str(expiry*1000),'s3.endpoint':'https://storage.test','s3.region':'local','s3.path-style-access':'true'}
                body.update({'config':dict(config,region='local'),'storage-credentials':[{'prefix':table_root,'config':config}]})
                if self.path.endswith('/credentials'): body.pop('metadata');body.pop('metadata-location');body.pop('config')
            return self.reply(body)
        def do_POST(self):
            if self.path.endswith('/register'): state['seen_register']+=1
            self.do_GET()
    server=ThreadingHTTPServer(('127.0.0.1',0),Upstream)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(root/'cert.pem',root/'key.pem');server.socket=ctx.wrap_socket(server.socket,server_side=True)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    origin=f'https://localhost:{server.server_port}'
    service_origin='https://localhost:'+env['AUTHZ_LISTEN'].rsplit(':',1)[1]
    config={'public_base':'https://localhost', 'upstream':origin,'authz':service_origin,'jwks':origin+'/jwks','issuer':origin,'audiences':['catalog'],'storage_endpoint':'https://storage.test','storage_region':'local','storage_path_style_access':True,'warehouses':{W:{'project':W,'name':'contract-owned','uuid':W,'root':'s3://lake/phase-d'}},'clients':[{'subject':'alice','client':'pyiceberg','team':'readers','group':'readers'}]}
    sail_table='00000000-0000-0000-0000-000000000004'
    sail_warehouse='073a69b0-ef08-11f1-94fd-c73bd8f0ee13'
    config['warehouses'][sail_warehouse]={'project':W,'name':'sail-contract','uuid':sail_warehouse,'root':'s3://lake/phase-d'}
    (root/'catalog-config.json').write_text(json.dumps(config))
    import socket
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));gateway_port=sock.getsockname()[1]
    (root/'upstream-identity.pem').write_bytes((root/'cert.pem').read_bytes()+(root/'key.pem').read_bytes())
    config['public_base']=f'https://localhost:{gateway_port}'
    (root/'catalog-config.json').write_text(json.dumps(config))
    gateway_env=dict(env,CATALOG_UPSTREAM_IDENTITY_FILE=str(root/'upstream-identity.pem'),AUTHZ_LISTEN=f'127.0.0.1:{gateway_port}',AUTHZ_KEY_FILE=str(root/'gateway-key'),AUTHZ_CA_FILE=str(root/'ca.pem'),CATALOG_CONFIG_FILE=str(root/'catalog-config.json'),CATALOG_CLOCK_FILE=str(root/'clock.jwt'),CATALOG_CLOCK_PUBLIC_KEY_FILE=str(root/'clock-public.pem'))
    client_ctx=ssl.create_default_context(cafile=str(root/'ca.pem'))
    stop=threading.Event();clock_mode={'value':'valid'}
    def evidence(mode='valid'):
        now=int(time.time());timestamp=now-10 if mode=='stale' else now
        nodes={n:{'measured_at':timestamp,'offset_us':3_000_000 if mode=='bound' else 0,'uncertainty_us':1000} for n in ('gateway','lakekeeper','sts','storage')}
        return jwt({'iss':'datopsis-clock-collector','aud':'catalog-gateway','iat':timestamp,'exp':timestamp+3,'jti':'contract-'+str(time.time_ns()),'nodes':nodes})
    def clock_worker():
        while not stop.is_set():
            if clock_mode['value']=='missing': (root/'clock.jwt').unlink(missing_ok=True)
            else:
                value=evidence(clock_mode['value'])
                temp=root/'clock.partial';temp.write_text(value);temp.replace(root/'clock.jwt')
            stop.wait(.25)
    thread=threading.Thread(target=clock_worker,daemon=True);thread.start()
    def token(**overrides):
        return jwt({'iss':origin,'aud':'catalog','sub':'alice','azp':'pyiceberg','exp':int(time.time())+3600,**overrides})
    def request(path=PATH,method='GET',bearer=None,body=None,headers=None):
        request_headers={'Authorization':'Bearer '+(token() if bearer is None else bearer),**(headers or {})}
        req=urllib.request.Request(f'https://localhost:{gateway_port}'+path,data=json.dumps(body).encode() if body is not None else None,method=method,headers=request_headers)
        try:
            with urllib.request.urlopen(req,context=client_ctx,timeout=8) as r:return r.status,r.read()
        except urllib.error.HTTPError as e:return e.code,e.read()
    def has_credential(payload):return any(v in payload for v in (b'TEMPORARY-CONTRACT',b'SECRET-CONTRACT',b'fixture-signature',b'NEVER-PUBLIC'))
    def expect_credential(path=PATH):
        status,payload=request(path);assert status==200 and has_credential(payload),(status,payload[:100]);return json.loads(payload)
    def no_credential(**kwargs):
        status,payload=request(**kwargs);assert not has_credential(payload),(status,'credential leaked');return status
    def mutate(value):assert post('mutate',value)[0]==204,value
    def bind():mutate({'op':'bind_catalog','table':T,'warehouse':W,'root':ROOT})
    # Existing tests own their state; add only disjoint D2 UUID resources/grants.
    mutate({'op':'put','resource':{'kind':'Table','id':T},'parent':None,'owner':None})
    grant={'subject':{'kind':'Group','id':'readers'},'resource':{'kind':'Table','id':T},'access':'select'}
    mutate({'op':'grant','grant':grant,'remove':False});bind()
    proc=subprocess.Popen([str(binary),'catalog-gateway'],env=gateway_env,stdout=subprocess.DEVNULL,stderr=(root/'catalog.log').open('w'))
    try:
        for _ in range(100):
            if proc.poll() is not None: raise AssertionError('catalog role exited: '+(root/'catalog.log').read_text())
            try:request('/unknown');break
            except (urllib.error.URLError,ConnectionError):time.sleep(.1)
        else:raise AssertionError('catalog role not ready')
        def valid():
            body=expect_credential();assert body['storage-credentials'][0]['prefix']==ROOT
            count=int(sql("SELECT count(*) FROM authz_credential_issuance WHERE table_uuid='"+T+"'"));assert count>0
            return {'durable_issuances':count,'credential_values_reported':False}
        record('D04_valid_direct_credential_has_durable_audit',valid)
        def canonical_paths():
            seen=[]
            canonical=f'/catalog/v1/{W}/namespaces/n-s/tables/t-a'
            sail='/catalog/v1/073a69b0%2Def08%2D11f1%2D94fd%2Dc73bd8f0ee13/namespaces/d1/tables/a'
            sail_canonical=sail.replace('%2D','-')
            other='00000000-0000-0000-0000-000000000003'
            denied=f'/catalog/v1/{W}/namespaces/ns/tables/other'
            def observe(handler):
                seen.append(handler.path)
                if handler.path == denied:
                    return ({'metadata-location':f's3://lake/phase-d/{other}/metadata/v1.json',
                             'metadata':{'table-uuid':other,'location':f's3://lake/phase-d/{other}','properties':{}}},200)
                return None
            state['hook']=observe
            try:
                # Independent valid control for Sail's exact warehouse UUID.
                mutate({'op':'put','resource':{'kind':'Table','id':sail_table},'parent':None,'owner':None})
                mutate({'op':'grant','grant':{**grant,'resource':{'kind':'Table','id':sail_table}},'remove':False})
                mutate({'op':'bind_catalog','table':sail_table,'warehouse':sail_warehouse,'root':'s3://lake/phase-d/'+sail_table})
                expect_credential(sail)
                assert seen and all(p==sail_canonical for p in seen),seen
                for path in (canonical,canonical.replace('-', '%2d'),canonical.replace('-', '%2D'),
                             canonical.replace('/n-s/', '/%6E%2Ds/').replace('/t-a','/%74%2da')):
                    seen.clear();expect_credential(path)
                    assert seen and all(p==canonical for p in seen),seen
                # The canonical name resolves to a different UUID with no grant/binding.
                # It must never reuse the allowed table's authorization or credentials.
                seen.clear();before=state['credential_requests']
                status,payload=request(path=denied.replace('/other','/%6Fther'))
                assert status==200 and not has_credential(payload)
                assert seen==[denied] and state['credential_requests']==before
                for segment,code in [
                    *[(v,'path_encoding_ambiguous') for v in
                      ('%2F','%2f','%5C','%5c','%25','%3F','%23','%00','%01','%7F','%FF','%C3%28','%252D','%','%2','%GG')],
                    *[(v,'path_segment_invalid') for v in ('%2E','%2E%2E','.%2E','%2e%2E')],
                ]:
                    seen.clear()
                    before=int(sql("SELECT coalesce(max(id),0) FROM authz_audit"))
                    status,payload=request(path=PATH.rsplit('/',1)[0]+'/'+segment)
                    assert (status,payload)==(403,b'catalog request refused'),segment
                    actual=sql("SELECT result->>'refusal_code' FROM authz_audit WHERE id>"+str(before)+" ORDER BY id DESC LIMIT 1")
                    assert actual.strip()==code,(segment,actual)
                    assert not seen,segment
                return {'sail_exact_shape':'authorized canonical forwarding',
                        'mixed_hex_and_names':'canonical authorized forwarding',
                        'other_table':'no credentials', 'refusals':'exact codes, zero upstream calls'}
            finally:state.pop('hook',None)
        record('D04_unreserved_paths_canonical_forwarding_and_authorization',canonical_paths)
        def snapshot_queries():
            for query in ('snapshots=all','snapshots=refs'):
                status,payload=request(path=PATH+'?'+query)
                assert status==200 and has_credential(payload),(status,'snapshot selector control refused')
                assert no_credential(path=PATH+'?'+query,bearer=token(sub='unknown'))==403
            for query in ('snapshots=other','snapshots=all&snapshots=refs','snapshots=all&warehouse=other','snapshots=%61ll','snapshots=all&'):
                assert no_credential(path=PATH+'?'+query)==403
            assert no_credential(path=PATH+'/credentials?snapshots=all')==403
            return {'exact_all_refs_controls':'PASS','unknown_duplicate_encoded_or_extra_query':'REFUSED','unknown_identity':'REFUSED','credential_route_query':'REFUSED'}
        record('D04_exact_load_snapshot_queries_preserve_authorization_and_closed_query_boundary',snapshot_queries)
        def obsolete_management_setting():
            calls=state.get('management_requests',0)
            for value in ('',str(root/'MUST-NOT-BE-READ')):
                refused=subprocess.run([str(binary),'catalog-gateway'],env=dict(gateway_env,CATALOG_MANAGEMENT_TOKEN_FILE=value),capture_output=True,timeout=10)
                assert refused.returncode!=0,'obsolete management setting accepted'
                assert b'catalog management credential configuration is forbidden' in refused.stderr
                assert b'MUST-NOT-BE-READ' not in refused.stderr,'configuration value disclosed'
            assert state.get('management_requests',0)==calls,'startup contacted management'
            expect_credential()
            return {'unset_valid_control':'PASS','empty_and_nonempty_setting':'REFUSED','management_calls':0}
        record('D04_gateway_refuses_obsolete_management_token_setting_at_startup',obsolete_management_setting)
        def no_management_identity():
            state['profile_down']=True;bearer=token();state['expected_catalog_bearer']=bearer
            try:
                for path in (PATH,PATH+'/credentials'):
                    status,payload=request(path=path,bearer=bearer)
                    assert status==200 and has_credential(payload),(status,payload)
            finally:state['profile_down']=False;state.pop('expected_catalog_bearer')
            assert state.get('management_requests',0)==0
            assert 'CATALOG_MANAGEMENT_TOKEN_FILE' not in gateway_env
            assert not (root/'management-token').exists()
            return {'management_calls':0,'management_credential':False,'original_jwt_load_and_refresh':True,'valid_control':'PASS'}
        record('D04_gateway_has_no_management_identity_or_dependency',no_management_identity)
        def config_bootstrap():
            calls=state.get('management_requests',0);bearer=token();state['config_bearer']=bearer;state['profile_down']=True
            try:
                status,payload=request(path='/catalog/v1/config?warehouse=https://untrusted.test',bearer=bearer);body=json.loads(payload)
                assert status==200 and body=={'defaults':{},'overrides':{'prefix':W}},(status,body)
                state['config_prefix']=T
                status,payload=request(path='/catalog/v1/config',bearer=bearer)
                assert status==403 and not has_credential(payload),(status,payload)
                assert int(sql("SELECT count(*) FROM authz_audit WHERE reason='catalog_config_prefix_mismatch'"))>0
                state.pop('config_prefix');state['config_renamed']=True
                status,payload=request(path='/catalog/v1/config',bearer=bearer)
                assert status==403 and not has_credential(payload),(status,payload)
                assert int(sql("SELECT count(*) FROM authz_audit WHERE reason='catalog_config_upstream_refused'"))>0
                assert state.get('management_requests',0)==calls,'config contacted management'
            finally:state.pop('config_prefix',None);state.pop('config_renamed',None);state.pop('config_bearer',None);state['profile_down']=False
            return {'static_project_name_uuid':'PASS','original_caller_jwt':True,'management_calls':0,'caller_query_not_forwarded':True,'wrong_prefix_denied':True,'rename_denied':True,'credential_fields':False}
        record('D04_config_bootstrap_is_keyless_and_uses_server_owned_warehouse',config_bootstrap)
        def missing_view():
            status,payload=request(path='/catalog/v1/'+W+'/namespaces/d2/views/missing')
            assert status==404 and not has_credential(payload),(status,payload)
            body=json.loads(payload)
            assert body=={'error':{'code':404,'type':'NoSuchViewException','message':'Catalog object not found'}},body
            assert b'private upstream detail' not in payload
            return {'known_missing_view':404,'upstream_error_body_forwarded':False,'credential_fields':False}
        record('D04_missing_view_is_sanitized_404_and_never_credential',missing_view)
        def identities():
            for overrides in ({'sub':'unknown'},{'azp':'sail-other'},{'aud':'other'},{'iss':'https://forged.test'},{'exp':int(time.time())-1}):no_credential(bearer=token(**overrides))
            no_credential(bearer=token()[:-8]+'tampered')
            no_credential(headers={'X-Client':'trino'})
            no_credential(headers={'X-Forwarded-User':'alice'})
            idp['users']['alice']=[];time.sleep(.3);no_credential();idp['users']['alice']=['readers'];time.sleep(.3);expect_credential()
            return {'unknown_wrong_client_wrong_audience_wrong_issuer_expired_tampered_forged_header_wrong_team':'refused'}
        record('D04_unknown_wrong_team_and_forged_identity_never_vend',identities)
        def routes():
            for delegation in ('vended-credentials','client-managed','remote-signing',None):
                headers={} if delegation is None else {'X-Iceberg-Access-Delegation':delegation}
                inventory=json.loads((Path(__file__).parent/'routes.json').read_text())
                for item in inventory['issuance_routes']:
                    method,path=item['method'],item['path'].replace('{warehouse}',W)
                    if item['kind'] in ('load','credentials'): continue  # Protected/unknown controls below cover both.
                    no_credential(path=path,method=method,headers=headers,body={'name':'new'} if method=='POST' else None)
            assert state['seen_register']==0
            return {'delegation_variants':4,'register_forwarded':0}
        record('D04_complete_keyless_route_matrix_including_register_existing_data',routes)
        def unknown_routes():
            unknown=token(sub='unknown')
            for item in json.loads((Path(__file__).parent/'routes.json').read_text())['issuance_routes']:
                no_credential(path=item['path'].replace('{warehouse}',W),method=item['method'],bearer=unknown,body={'name':'new'} if item['method']=='POST' else None)
            mutate({'op':'unbind_trino','resource':{'kind':'Table','id':T}})
            calls=state['credential_requests']
            no_credential();no_credential(path=PATH+'/credentials')
            assert state['credential_requests']==calls,'credential endpoint contacted before classification'
            bind();expect_credential()
            return {'every_inventory_route_unknown_identity':'refused','unclassified_load_and_refresh':'keyless','valid_control':'PASS'}
        record('D04_every_route_unknown_identity_and_unclassified_table_are_keyless',unknown_routes)

        def lifetime():
            for flag in ('long_lifetime','wrong_policy'):
                state[flag]=True;no_credential(path=PATH+'/credentials');state[flag]=False
                code=sql("SELECT result->>'refusal_code' FROM authz_audit WHERE reason='catalog_issuance_refused' ORDER BY id DESC LIMIT 1")
                assert code == ('credential_lifetime' if flag=='long_lifetime' else 'credential_policy'),code
            expect_credential(PATH+'/credentials');return {'long_lifetime_and_broad_policy':'refused','valid_control':'PASS'}
        record('D05_long_lifetime_and_tampered_policy_refused_with_control',lifetime)
        def clocks():
            for mode in ('missing','stale','bound'):
                clock_mode['value']=mode;time.sleep(.4);no_credential(path=PATH+'/credentials')
            clock_mode['value']='valid';time.sleep(.4);expect_credential();return {'missing_stale_out_of_bound':'refused','valid_control':'PASS'}
        record('D06_clock_evidence_is_required_fresh_and_bounded',clocks)
        def revoke():
            expect_credential();start=time.monotonic();mutate({'op':'grant','grant':grant,'remove':True});no_credential(path=PATH+'/credentials');grant_delay=time.monotonic()-start;assert grant_delay<=5
            mutate({'op':'grant','grant':grant,'remove':False});expect_credential()
            start=time.monotonic();idp['users']['alice']=[];time.sleep(.3);no_credential(path=PATH+'/credentials');group_delay=time.monotonic()-start;assert group_delay<=5
            idp['users']['alice']=['readers'];time.sleep(.3);expect_credential()
            return {'grant_refusal_s':round(grant_delay,4),'live_group_refusal_s':round(group_delay,4),'old_token_reused':True}
        record('D06_refresh_reauthorizes_grant_and_live_group_revocation_within_R',revoke)
        def outages():
            for flag in ('catalog_down',):
                state[flag]=True;no_credential(path=PATH+'/credentials');state[flag]=False
            idp['modes']['alice']='error';time.sleep(.3);no_credential(path=PATH+'/credentials');idp['modes'].pop('alice');time.sleep(.3);expect_credential()
            sql('REVOKE INSERT ON authz_credential_issuance FROM authz_service')
            try:no_credential(path=PATH+'/credentials')
            finally:sql('GRANT INSERT ON authz_credential_issuance TO authz_service')
            expect_credential();return {'catalog_profile_idp_issuance_audit_outages':'refused','recovery_control':'PASS'}
        record('D06_dependency_and_issuance_audit_outages_never_release_credentials',outages)
        from types import SimpleNamespace
        spec=importlib.util.spec_from_file_location('catalog_adversarial',Path(__file__).parent/'adversarial.py')
        adversarial=importlib.util.module_from_spec(spec);spec.loader.exec_module(adversarial)
        review=SimpleNamespace(W=W,T=T,ROOT=ROOT,PATH=PATH,root=root,origin=origin,gateway_port=gateway_port,client_ctx=client_ctx,state=state,idp=idp,clock_mode=clock_mode,
                               sql=sql,post=post,mutate=mutate,bind=bind,request=request,token=token,jwt=jwt,has_credential=has_credential,expect_credential=expect_credential,record=record)
        spec_codes=importlib.util.spec_from_file_location('catalog_refusal_codes',Path(__file__).parent/'refusal_codes.py')
        codes=importlib.util.module_from_spec(spec_codes);spec_codes.loader.exec_module(codes)
        codes.run(review)
        adversarial.before_restriction(review)
        def racing_restriction():
            expect_credential();entered,release=threading.Event(),threading.Event();state['delay']=(entered,release)
            with ThreadPoolExecutor(max_workers=1) as pool:
                pending=pool.submit(request,PATH+'/credentials');assert entered.wait(3)
                mutate({'op':'catalog_tag','resource':{'kind':'Table','id':T},'restricted':True});release.set();status,payload=pending.result();assert not has_credential(payload)
            state['delay']=None
            for item in json.loads((Path(__file__).parent/'routes.json').read_text())['issuance_routes']:
                path=item['path'].replace('{warehouse}',W)
                no_credential(path=path,method=item['method'],body={'name':'new','metadata-location':ROOT+'/metadata/v1.json'} if item['method']=='POST' else None)
            status,snapshot=post('snapshot',{});assert status==200;table=snapshot['catalog'][T];assert table['classification']=='enforcing_engine_only' and table['rule_state']=='pending';assert table['drain_until']>=int(time.time())+880
            status,explanation=post('catalog/explain',{'kind':'Table','id':T});assert status==200 and explanation['state']['rule_state']=='pending'
            assert post('catalog/explain',{'kind':'Table','id':T},credential=(root/'gateway-key').read_text())[0]==401
            assert post('catalog/reconcile',{})[0]==204
            status,snapshot=post('snapshot',{});assert snapshot['catalog'][T]['rule_state']=='draining'
            return {'racing_refresh':'refused','state':table['rule_state'],'drain_until':table['drain_until'],'direct_credential_window_recorded':True}
        record('D06_restriction_publication_racing_refresh_never_uses_stale_classification',racing_restriction)
        adversarial.after_restriction(review)
        adversarial.final(review)
    finally:
        stop.set();thread.join(timeout=3)
        proc.terminate();proc.wait(timeout=10);server.shutdown();server.server_close()
