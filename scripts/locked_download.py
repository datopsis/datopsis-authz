"""Verified HTTPS inputs; three attempts, only transient transport failures retry."""
import hashlib
from pathlib import Path
import time
from urllib.error import HTTPError, URLError
from http.client import IncompleteRead
from urllib.request import HTTPRedirectHandler, build_opener


class HTTPSRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith('https://'):
            raise ValueError('HTTPS redirect required')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def open_https(url, timeout):
    return build_opener(HTTPSRedirects()).open(url, timeout=timeout)


def verified(data, item, length=None):
    expected = item.get('size', length)
    if expected is None or len(data) != int(expected):
        raise ValueError('locked download size missing or mismatched')
    if hashlib.sha256(data).hexdigest() != item['sha256']:
        raise ValueError('locked download SHA-256 mismatch')
    return data


def download(item, path, *, open_url=open_https, sleep=time.sleep):
    path = Path(path)
    if path.exists():
        data = path.read_bytes()
        verified(data, item, len(data))  # Exact locked digest also fixes byte length.
        return path
    if not item['url'].startswith('https://'):
        raise ValueError('HTTPS required')
    for attempt in range(3):
        try:
            with open_url(item['url'], timeout=30) as response:
                if hasattr(response, 'url') and not response.url.startswith('https://'):
                    raise ValueError('HTTPS redirect required')
                length = response.headers.get('Content-Length') if hasattr(response, 'headers') else None
                data = response.read()
                verified(data, item, length)
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary = path.with_name(path.name + '.partial')
            temporary.write_bytes(data)
            temporary.replace(path)
            return path
        except HTTPError as error:
            if error.code != 429 and not 500 <= error.code <= 599:
                raise
            if attempt == 2:
                raise
            delay = 2 ** attempt
            if error.code == 429 and error.headers.get('Retry-After'):
                from email.utils import parsedate_to_datetime
                retry = error.headers['Retry-After']
                try:
                    delay = max(delay, float(retry))
                except ValueError:
                    delay = max(delay, parsedate_to_datetime(retry).timestamp() - time.time())
                if delay > 120:
                    raise
        except (URLError, ConnectionError, TimeoutError, IncompleteRead):
            if attempt == 2:
                raise
            delay = 2 ** attempt
        sleep(delay)
    raise AssertionError('unreachable')
