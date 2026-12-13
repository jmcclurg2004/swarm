import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock
from adapter import make_handler, scope_networks
from netexec_tool import enumerate_smb, validate_request, load_profile
import test_adapter as base_tests


class NetExecTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.creds = self.root / 'credentials.json'
        self.mode = self.root / 'share-mode'
        self.mode.write_text('skip-write')
        self.creds.write_text(json.dumps({'labuser': {'username': 'tester', 'password': 'Some$Secret42',
                                                   'domain': 'LAB', 'local_auth': False}}))

    def tearDown(self):
        self.tmp.cleanup()

    def test_scope_and_operation_limits(self):
        nets = scope_networks('192.168.50.0/24')
        self.assertEqual(validate_request({'operation': 'smb_host_info', 'target': '192.168.50.10'}, nets)[1], '192.168.50.10')
        for body in [
            {'operation': 'smb_shares', 'target': '192.168.50.10', 'credential_profile': '../token'},
            {'operation': 'smb_host_info', 'target': '8.8.8.8'},
            {'operation': 'smb_host_info', 'target': '192.168.50.10/24'},
            {'operation': 'smb_host_info', 'target': '192.168.50.10', 'args': '-x whoami'},
            {'operation': 'smb_shares', 'target': '192.168.50.10', 'credential_profile': 'labuser', 'password': 'x'}]:
            with self.subTest(body=body), self.assertRaises(ValueError):
                validate_request(body, nets)

    def test_share_arguments_credentials_and_redaction(self):
        observed_home = []
        def runner(args, **kw):
            self.assertEqual(args[:2], ['nxc', '--no-progress'])
            self.assertIn('--shares', args)
            self.assertIn('--no-write-check', args)
            for forbidden in ('-x', '-X', '-M', '--sam', '--lsa', '--ntds', '--file-write-check'):
                self.assertNotIn(forbidden, args)
            self.assertNotIn('Some$Secret42', args)
            self.assertEqual(Path(args[args.index('-p') + 1]).read_text(), 'Some$Secret42\n')
            observed_home.append(kw['env']['HOME'])
            kw['stdout'].write(b'SMB [+] LAB\\tester:Some$Secret42\nSMB Share READ\nraw secret Some$Secret42\n')
            return SimpleNamespace(returncode=0)
        r = enumerate_smb('smb_shares', '192.168.50.10', 'labuser', self.root / 'evidence', self.creds, runner, self.mode)
        self.assertNotIn('Some$Secret42', json.dumps(r))
        evidence = (self.root / 'evidence' / (r['evidence_id'] + '.json')).read_text()
        self.assertNotIn('Some$Secret42', evidence)
        self.assertIn('Share READ', r['output'])
        self.assertFalse(Path(observed_home[0]).exists())

    def test_host_info_does_not_load_credentials(self):
        def runner(args, **kw):
            self.assertNotIn('-u', args)
            self.assertNotIn('--shares', args)
            kw['stdout'].write(b'SMB host signing:True\n')
            return SimpleNamespace(returncode=0)
        result = enumerate_smb('smb_host_info', '192.168.50.10', None, self.root, '/missing', runner)
        self.assertEqual(result['status'], 'completed')

    def test_missing_profile_never_launches_tool(self):
        runner = Mock()
        with self.assertRaises(ValueError):
            enumerate_smb('smb_shares', '192.168.50.10', 'missing', self.root, self.creds, runner, self.mode)
        runner.assert_not_called()

    def test_unknown_share_mode_never_launches(self):
        self.mode.write_text('unknown')
        runner = Mock()
        with self.assertRaises(RuntimeError):
            enumerate_smb('smb_shares', '192.168.50.10', 'labuser', self.root,
                          self.creds, runner, self.mode)
        runner.assert_not_called()

    def test_newline_credential_rejected(self):
        self.creds.write_text(json.dumps({'x': {'username': 'one\ntwo', 'password': 'pw', 'domain': 'LAB', 'local_auth': False}}))
        with self.assertRaises(ValueError):
            load_profile('x', self.creds)

    def test_timeout_partial_and_cleanup(self):
        homes = []
        def runner(args, **kw):
            homes.append(kw['env']['HOME'])
            kw['stdout'].write(b'partial host output')
            raise subprocess.TimeoutExpired(args, 55)
        r = enumerate_smb('smb_host_info', '192.168.50.10', None, self.root, runner=runner)
        self.assertEqual(r['status'], 'partial')
        self.assertIsNone(r['exit_code'])
        self.assertFalse(Path(homes[0]).exists())

    def test_nonzero_and_output_bound(self):
        def runner(args, **kw):
            kw['stdout'].write(b'x' * 150000)
            return SimpleNamespace(returncode=1)
        r = enumerate_smb('smb_host_info', '192.168.50.10', None, self.root, runner=runner)
        self.assertEqual(r['status'], 'partial')
        self.assertTrue(r['truncated'])
        self.assertLessEqual(len(r['output']), 131072)


class NetExecHTTPTests(unittest.TestCase):
    setUp = base_tests.HTTPTests.setUp
    tearDown = base_tests.HTTPTests.tearDown
    call = base_tests.HTTPTests.call

    def test_netexec_dispatch(self):
        smb = Mock(return_value={'status': 'completed', 'operation': 'smb_host_info'})
        self.server.RequestHandlerClass = make_handler('x' * 40, scope_networks('192.168.50.0/24'),
                                                       Path(self.tmp.name), True, self.scanner, smb)
        code, _ = self.call({'operation': 'smb_host_info', 'target': '192.168.50.10'})
        self.assertEqual(code, 200)
        smb.assert_called_once()
        self.scanner.assert_not_called()


if __name__ == '__main__':
    unittest.main()
