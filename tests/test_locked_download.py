"""Mocked-network tests; no input acquisition or unpacking."""
import hashlib
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock
from urllib.error import HTTPError, URLError
spec = importlib.util.spec_from_file_location('locked_download', 'scripts/locked_download.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class DownloadSecureBehaviour(unittest.TestCase):
    def test_transient_errors_retry_with_backoff_then_verify_size_and_digest(self):
        for failure in [__import__('http.client', fromlist=['IncompleteRead']).IncompleteRead(b'partial',3), URLError('connection'), TimeoutError(), ConnectionResetError(), HTTPError('https://x',429,'busy',{},None), HTTPError('https://x',500,'failed',{},None), HTTPError('https://x',503,'failed',{},None)]:
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as root:
                item={'url':'https://x','size':3,'sha256':hashlib.sha256(b'abc').hexdigest()}
                open_url=Mock(side_effect=[failure,io.BytesIO(b'abc')]);sleep=Mock()
                path=m.download(item,Path(root)/'input',open_url=open_url,sleep=sleep)
                self.assertEqual(path.read_bytes(),b'abc');self.assertEqual(open_url.call_count,2);sleep.assert_called_once_with(1)

    def test_three_attempts_maximum_other_4xx_never_retry(self):
        for code in [400,401,403,404,408,429,500,599]:
            with self.subTest(code=code), tempfile.TemporaryDirectory() as root:
                request=Mock(side_effect=HTTPError('https://x',code,'failure',{},None));sleep=Mock()
                with self.assertRaises(HTTPError):m.download({'url':'https://x'},Path(root)/'input',open_url=request,sleep=sleep)
                self.assertEqual(request.call_count,3 if code==429 or code>=500 else 1)
                self.assertFalse((Path(root)/'input').exists())

    def test_size_and_hash_checked_after_each_retry_before_publish(self):
        for size,data in [(3,b'wrong'),(5,b'wrong')]:
            with self.subTest(size=size), tempfile.TemporaryDirectory() as root:
                item={'url':'https://x','size':size,'sha256':hashlib.sha256(b'abc').hexdigest()}
                request=Mock(side_effect=[TimeoutError(),io.BytesIO(data)]);sleep=Mock()
                with self.assertRaises(ValueError):m.download(item,Path(root)/'input',open_url=request,sleep=sleep)
                self.assertEqual(request.call_count,2);self.assertFalse((Path(root)/'input').exists())


class ClockCollector(unittest.TestCase):
    def test_clock_collector_refuses_unsynchronized_stale_and_out_of_bound(self):
        from unittest.mock import patch
        spec=importlib.util.spec_from_file_location('clock_collector','scripts/catalog-clock-evidence.py')
        clock=importlib.util.module_from_spec(spec);spec.loader.exec_module(clock)
        fields=['C0000201','192.0.2.1','2','100','0.001','0','0','0','0','0','0.002','0.003','1','Normal']
        with patch.object(clock.time,'time',return_value=101):
            valid=clock.bounds(','.join(fields));self.assertEqual(valid['offset_us'],1000)
            for slot,value in [(13,'Not synchronised'),(3,'90'),(4,'3'),(10,'NaN'),(2,'0'),(3,'NaN'),(0,'7F7F0101')]:
                bad=fields.copy();bad[slot]=value
                with self.subTest(slot=slot),self.assertRaises(ValueError):clock.bounds(','.join(bad))


class HTTPSOnlyInputs(unittest.TestCase):
    def test_https_redirect_cannot_downgrade_before_request_is_sent(self):
        from urllib.request import Request
        handler=m.HTTPSRedirects()
        request=Request('https://publisher.test/input')
        with self.assertRaises(ValueError):
            handler.redirect_request(request,None,302,'redirect',{},'http://publisher.test/input')
        redirected=handler.redirect_request(request,None,302,'redirect',{},'https://publisher.test/new')
        self.assertEqual(redirected.full_url,'https://publisher.test/new')
