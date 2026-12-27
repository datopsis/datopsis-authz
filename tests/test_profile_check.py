"""Operator profile drift detection is separate from credential response checks."""
import copy
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('profile_check', Path(__file__).resolve().parents[1] / 'scripts/check-profile.py')
profile_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(profile_check)
W = '00000000-0000-0000-0000-000000000001'
P = '00000000-0000-0000-0000-000000000002'


def fixture():
    profile = {'type': 's3', 'flavor': 's3-compat', 'sts-enabled': True,
               'remote-signing-enabled': False, 'sts-token-validity-seconds': 900,
               'endpoint': 'https://s3.test', 'sts-endpoint': 'https://sts.test',
               'region': 'local', 'path-style-access': True}
    config = {'management': 'https://catalog.test', 'warehouses': {
        W: {'uuid': W, 'project': P, 'name': 'reviewed', 'profile': profile}}}
    live = {'warehouse-id': W, 'project-id': P, 'name': 'reviewed', 'storage-profile': copy.deepcopy(profile)}
    return config, live


class ProfileCheck(unittest.TestCase):
    def test_valid_control_only_reads_the_configured_warehouse(self):
        config, live = fixture()
        with patch.object(profile_check, 'fetch', return_value=live) as fetch:
            self.assertEqual(profile_check.check(config, 'operator-token', None), 1)
            fetch.assert_called_once_with('https://catalog.test/management/v1/warehouse/' + W, 'operator-token', None)

    def test_live_drift_outage_and_identity_changes_deny(self):
        config, live = fixture()
        for field, value in [('sts-token-validity-seconds', 3600), ('sts-endpoint', 'https://other.test'),
                             ('remote-signing-enabled', True), ('region', 'other')]:
            changed = copy.deepcopy(live)
            changed['storage-profile'][field] = value
            with patch.object(profile_check, 'fetch', return_value=changed):
                with self.assertRaises(profile_check.ProfileError):
                    profile_check.check(config, 'operator-token', None)
        live['warehouse-id'] = P
        with patch.object(profile_check, 'fetch', return_value=live):
            with self.assertRaises(profile_check.ProfileError):
                profile_check.check(config, 'operator-token', None)
        with patch.object(profile_check, 'fetch', side_effect=OSError('private response')):
            with self.assertRaises(OSError):
                profile_check.check(config, 'operator-token', None)

    def test_invalid_ids_unsafe_reviewed_profile_and_header_injection_make_no_request(self):
        for case in ('empty', 'missing', 'unsafe', 'token'):
            config, _ = fixture()
            token = 'operator-token'
            if case == 'empty':
                config['warehouses'] = {}
            elif case == 'missing':
                config['warehouses'][''] = config['warehouses'].pop(W)
            elif case == 'unsafe':
                config['warehouses'][W]['profile']['sts-token-validity-seconds'] = 3600
            else:
                token += '\nprivate-header'
            with patch.object(profile_check, 'fetch') as fetch:
                with self.assertRaises(profile_check.ProfileError):
                    profile_check.check(config, token, None)
                fetch.assert_not_called()

    def test_redirect_never_follows_the_target(self):
        with self.assertRaises(profile_check.ProfileError):
            profile_check.NoRedirect().redirect_request(None, None, 302, 'redirect', {}, 'https://other.test')

    def test_duplicate_nonfinite_or_wrong_typed_evidence_denies(self):
        for text in ['{"x":1,"x":2}', '{"x":NaN}']:
            with self.assertRaises(profile_check.ProfileError):
                profile_check.parse_json(text)
        config, live = fixture()
        live['storage-profile']['sts-enabled'] = 1
        with patch.object(profile_check, 'fetch', return_value=live):
            with self.assertRaises(profile_check.ProfileError):
                profile_check.check(config, 'operator-token', None)

    def test_command_does_not_print_exception_or_token_material(self):
        config, _ = fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'config').write_text(json.dumps(config))
            (root / 'token').write_text('PRIVATE-OPERATOR-TOKEN')
            for error in [ValueError('PRIVATE-RESPONSE'), profile_check.ProfileError('PRIVATE-RESPONSE')]:
                output = io.StringIO()
                with patch.object(sys, 'argv', ['check-profile', '--config', str(root / 'config'),
                                               '--token-file', str(root / 'token'), '--ca-file', str(root / 'ca')]), \
                     patch.object(profile_check.ssl, 'create_default_context', return_value=None), \
                     patch.object(profile_check, 'check', side_effect=error), \
                     contextlib.redirect_stdout(output):
                    self.assertEqual(profile_check.main(), 1)
                self.assertEqual(output.getvalue(), 'check-profile: FAIL (unavailable)\n')
