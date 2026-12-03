"""CI-only reuse of exact owner-locked FIDO bytes; owner authentication still runs."""
import hashlib
import json
from pathlib import Path
import shutil
import time
import urllib.error
import urllib.request
from email.utils import parsedate_to_datetime


def verified_bytes(path, item):
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() != item['sha256']:
        raise ValueError('FIDO bytes do not match the immutable owner lock')
    return data


def download_locked(item, cache, *, open_url=urllib.request.urlopen, sleep=time.sleep):
    import importlib.util
    spec = importlib.util.spec_from_file_location('authz_locked_download', Path(__file__).resolve().parents[2]/'scripts/locked_download.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.download(item, cache, open_url=open_url, sleep=sleep)


def seed_rauthy_feed(source, cache, arch):
    source = Path(source)
    lock = json.loads((source/f'artifacts/locks/{arch}.json').read_text())
    item = lock['downloads']['fido-mds']
    if Path(item['filename']).name != item['filename']:
        raise ValueError('Invalid owner feed filename')
    verified_bytes(cache, item)
    destination = source/'.artifact-bundle'/item['filename']
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(cache, destination)
    # scripts/build.sh still hashes this file, fetches fresh CRLs and verifies
    # the feed's signature/path/serial/dates before consuming the bundle.
