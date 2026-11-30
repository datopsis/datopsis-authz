#!/usr/bin/env python3
"""Operator-only live profile check. Its credential never belongs in the gateway."""
import argparse
import json
from pathlib import Path
import ssl
import urllib.error
import urllib.parse
import urllib.request
import uuid

LIMIT = 8 * 1024 * 1024
ERROR_CODES = {'invalid_endpoint', 'invalid_config', 'invalid_management_origin',
               'missing_warehouses', 'invalid_binding', 'invalid_identity',
               'unsafe_reviewed_profile', 'invalid_storage_binding', 'redirect_refused',
               'profile_unavailable', 'oversized_profile', 'invalid_operator_token',
               'warehouse_identity_drift', 'storage_profile_drift', 'ambiguous_json'}


class ProfileError(Exception):
    pass


def require(condition, code):
    if not condition:
        raise ProfileError(code)


def canonical_uuid(value):
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value
    except (ValueError, AttributeError):
        return False


def parse_json(text):
    def object_pairs(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, 'ambiguous_json')
            result[key] = value
        return result
    def nonfinite(_):
        raise ProfileError('ambiguous_json')
    return json.loads(text, object_pairs_hook=object_pairs, parse_constant=nonfinite)


def https(value):
    url = urllib.parse.urlsplit(value)
    require(url.scheme == 'https' and url.hostname and not url.username
            and not url.password and not url.query and not url.fragment, 'invalid_endpoint')
    return url


def validate(config):
    require(set(config) == {'management', 'warehouses'}, 'invalid_config')
    origin = https(config['management'])
    require(origin.path in ('', '/'), 'invalid_management_origin')
    require(isinstance(config['warehouses'], dict) and config['warehouses'], 'missing_warehouses')
    for warehouse, binding in config['warehouses'].items():
        require(canonical_uuid(warehouse) and isinstance(binding, dict)
                and set(binding) == {'uuid', 'project', 'name', 'profile'}, 'invalid_binding')
        require(binding['uuid'] == warehouse and canonical_uuid(binding['project'])
                and isinstance(binding['name'], str) and binding['name']
                and '/' not in binding['name'], 'invalid_identity')
        p = binding['profile']
        require(isinstance(p, dict) and p.get('type') == 's3'
                and p.get('flavor') == 's3-compat' and p.get('sts-enabled') is True
                and p.get('remote-signing-enabled') is False
                and type(p.get('sts-token-validity-seconds')) is int
                and p['sts-token-validity-seconds'] == 900
                and (p.get('sts-session-policy-principal') is None
                     or p.get('sts-session-policy-principal') is False), 'unsafe_reviewed_profile')
        https(p['endpoint'])
        https(p['sts-endpoint'])
        require(isinstance(p.get('region'), str) and p['region']
                and type(p.get('path-style-access')) is bool, 'invalid_storage_binding')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ProfileError('redirect_refused')


def fetch(url, token, context):
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirect(),
        urllib.request.HTTPSHandler(context=context))
    request = urllib.request.Request(url, headers={'Authorization': 'Bearer ' + token})
    with opener.open(request, timeout=5) as response:
        require(response.status == 200, 'profile_unavailable')
        data = response.read(LIMIT + 1)
        require(len(data) <= LIMIT, 'oversized_profile')
    return parse_json(data)


def check(config, token, context):
    validate(config)
    require(isinstance(token, str) and 0 < len(token) <= 16384
            and '\r' not in token and '\n' not in token, 'invalid_operator_token')
    for warehouse, binding in config['warehouses'].items():
        live = fetch(config['management'].rstrip('/') + '/management/v1/warehouse/' + warehouse,
                     token, context)
        require(live.get('warehouse-id') == warehouse
                and live.get('project-id') == binding['project']
                and live.get('name') == binding['name'], 'warehouse_identity_drift')
        require(json.dumps(live.get('storage-profile'), sort_keys=True, allow_nan=False)
                == json.dumps(binding['profile'], sort_keys=True, allow_nan=False), 'storage_profile_drift')
    return len(config['warehouses'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--token-file', type=Path, required=True)
    parser.add_argument('--ca-file', type=Path, required=True)
    parser.add_argument('--identity-file', type=Path)
    args = parser.parse_args()
    try:
        config = parse_json(args.config.read_text())
        token = args.token_file.read_text().strip()
        context = ssl.create_default_context(cafile=str(args.ca_file))
        if args.identity_file:
            context.load_cert_chain(str(args.identity_file))
        count = check(config, token, context)
    except ProfileError as exc:
        code = (exc.args[0] if exc.args and isinstance(exc.args[0], str)
                and exc.args[0] in ERROR_CODES else 'unavailable')
        print(f'check-profile: FAIL ({code})')
        return 1
    except Exception:
        # Never print exceptions, profiles, responses or bearer material.
        print('check-profile: FAIL (unavailable)')
        return 1
    print(f'check-profile: PASS ({count} warehouses)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
