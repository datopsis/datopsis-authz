#!/usr/bin/env python3
"""Private clock collector: SSH host-key verified chrony -> short signed evidence.

Run once a second from the trusted supervisor's service timer. Never exposed to
clients. Requires existing ssh/chronyc/openssl tools, not Python dependencies.
"""
import argparse
import base64
import json
from pathlib import Path
import subprocess
import time
import uuid


def bounds(text):
    # chronyc -c tracking emits BOTH reference ID and source address: 14 fields.
    # See chrony's client.c process_cmd_tracking()/print_report(). Reject local
    # mode, unsynchronised sources and unknown layouts rather than guessing.
    fields = text.strip().split(',')
    if len(fields) != 14 or fields[13] != 'Normal' or fields[0] in ('00000000','7F7F0101') or not 1 <= int(fields[2]) <= 15:
        raise ValueError('chrony is not synchronized')
    from decimal import Decimal, ROUND_CEILING
    offset = Decimal(fields[4])
    uncertainty = abs(Decimal(fields[10])) / 2 + abs(Decimal(fields[11]))
    if not offset.is_finite() or not uncertainty.is_finite():
        raise ValueError('non-finite clock measurement')
    # Round outwards, never understate the error bound.
    micros = lambda n: int((abs(n) * 1_000_000).to_integral_value(rounding=ROUND_CEILING))
    observed = {'measured_at': int(time.time()), 'offset_us': micros(offset), 'uncertainty_us': micros(uncertainty)}
    if observed['offset_us'] + observed['uncertainty_us'] > 2_500_000:
        raise ValueError('clock outside permitted bound')
    # An old chrony reference cannot be republished as a fresh measurement.
    reference = Decimal(fields[3])
    if not reference.is_finite() or abs(Decimal(str(time.time())) - reference) > 2:
        raise ValueError('chrony reference is stale')
    return observed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--audience', choices=('catalog-gateway', 'token-broker'), default='catalog-gateway')
    parser.add_argument('--hosts', required=True, help='JSON: gateway/lakekeeper/sts/storage -> SSH host alias')
    parser.add_argument('--known-hosts', required=True)
    parser.add_argument('--ssh-key', required=True)
    parser.add_argument('--signing-key', required=True)
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    hosts = json.loads(Path(args.hosts).read_text())
    required = {'broker','rauthy','catalog'} if args.audience == 'token-broker' else {'gateway','lakekeeper','sts','storage'}
    if set(hosts) != required:
        raise ValueError('explicit clock host bindings required')
    def observe(item):
        name, host = item
        # Host aliases come from the owner-controlled config, never a client.
        if not isinstance(host,str) or not host or host.startswith('-') or any(c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._@-' for c in host):
            raise ValueError('invalid SSH host alias')
        started = time.monotonic()
        result = subprocess.check_output(['ssh','-F','/dev/null','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+args.known_hosts,'-o','ConnectTimeout=1','-i',args.ssh_key,host,'chronyc -c tracking'],text=True,timeout=1)
        observed = bounds(result)
        # Account conservatively for transport/scheduling uncertainty.
        observed['uncertainty_us'] += int((time.monotonic() - started) * 1_000_000) + 1
        if observed['offset_us'] + observed['uncertainty_us'] > 2_500_000:
            raise ValueError('clock plus transport bound too large')
        return name, observed
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=4) as pool:
        nodes = dict(pool.map(observe, hosts.items()))
    now = int(time.time())
    if any(now - n['measured_at'] > 2 for n in nodes.values()):
        raise ValueError('observations expired during collection')
    payload = {'iss':'datopsis-clock-collector','aud':args.audience,'iat':now,'exp':now+3,'jti':str(uuid.uuid4()),'nodes':nodes}
    encode = lambda value: base64.urlsafe_b64encode(value).rstrip(b'=')
    signing_input = encode(b'{"alg":"RS256","typ":"JWT"}') + b'.' + encode(json.dumps(payload,separators=(',',':')).encode())
    signature = subprocess.check_output(['openssl','dgst','-sha256','-sign',args.signing_key],input=signing_input)
    output = Path(args.output)
    temporary = output.with_name(output.name+'.partial')
    temporary.write_bytes(signing_input+b'.'+encode(signature)+b'\n')
    temporary.chmod(0o440)
    temporary.replace(output)


if __name__ == '__main__':
    main()
