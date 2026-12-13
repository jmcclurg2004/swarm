import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock
import test_adapter as base_tests
from adapter import make_handler, scope_networks
from advanced_tools import DESCRIPTIONS, artifact_path, offline_summary, run_advanced, validate_advanced


class AdvancedTests(unittest.TestCase):
    def test_reject_out_of_scope_and_unsafe_input(self):
        nets = scope_networks('192.168.50.0/24')
        for op in ['impacket_rpc_endpoints', 'winrm_probe', 'metasploit_smb_version']:
            for target in ['8.8.8.8', '192.168.50.1;run', '192.168.50.0/24']:
                with self.assertRaises(ValueError):
                    validate_advanced({'operation': op, 'target': target}, nets)
        with self.assertRaises(ValueError):
            validate_advanced({'operation': 'hashcat_identify', 'artifact': '../secret'}, nets)
        with self.assertRaises(ValueError):
            validate_advanced({'operation': 'metasploit_smb_version', 'target': '192.168.50.1', 'module': 'exploit/x'}, nets)

    def test_artifact_reject_symlink_and_read_graph(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            graph = root / 'graph.json'
            graph.write_text(json.dumps({'data': [{'Properties': {'highvalue': True}}, {'Properties': {}}], 'meta': {'type': 'users'}}))
            result = offline_summary('bloodhound_summary', artifact_path('graph.json', root))
            self.assertEqual(result['records'], 2)
            self.assertEqual(result['high_value_records'], 1)
            (root / 'alias').symlink_to(graph)
            with self.assertRaises(ValueError):
                artifact_path('alias', root)

    def test_responder_summary_never_returns_log_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'responder.log'
            p.write_text('SMB secret-user:secret-password LLMNR\n')
            result = offline_summary('responder_summary', p)
            self.assertNotIn('secret-password', json.dumps(result))
            self.assertEqual(result['protocol_mentions']['SMB'], 1)

    def test_fixed_network_commands(self):
        calls = []
        def runner(args, **kw):
            calls.append(args)
            self.assertNotIn('shell', kw)
            kw['stdout'].write(b'observation')
            return SimpleNamespace(returncode=0)
        with tempfile.TemporaryDirectory() as tmp:
            for op in ('impacket_rpc_endpoints', 'winrm_probe', 'metasploit_smb_version'):
                run_advanced({'operation': op, 'target': '192.168.50.10'}, Path(tmp), runner)
        self.assertEqual(calls[0][0], 'impacket-rpcdump')
        self.assertIn('auxiliary/scanner/smb/smb_version', calls[2][-1])
        self.assertNotIn('exploit/', calls[2][-1])

    def test_certipy_uses_stdin_dc_only_and_redacts_password(self):
        def runner(args, **kw):
            self.assertNotIn('Secret42', args)
            self.assertEqual(kw['input'], b'Secret42\n')
            self.assertIn('-dc-only', args)
            self.assertNotIn('req', args)
            kw['stdout'].write(b'data Secret42')
            return SimpleNamespace(returncode=0)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            creds = root / 'creds'
            creds.write_text(json.dumps({'lab': {'username': 'user', 'password': 'Secret42', 'domain': 'lab.test', 'local_auth': False}}))
            result = run_advanced({'operation': 'certipy_discovery', 'target': '192.168.50.10', 'credential_profile': 'lab'}, root, runner, credentials=creds)
            self.assertNotIn('Secret42', json.dumps(result))

    def test_hashcat_identify_only(self):
        def runner(args, **kw):
            self.assertEqual(args[:2], ['hashcat', '--identify'])
            self.assertNotIn('-a', args)
            kw['stdout'].write(b'candidate format')
            return SimpleNamespace(returncode=0)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'hash.txt').write_text('test-input')
            result = run_advanced({'operation': 'hashcat_identify', 'artifact': 'hash.txt'}, root, runner, artifacts=root)
            self.assertEqual(result['status'], 'completed')

    def test_timeout_is_partial(self):
        def runner(args, **kw):
            raise subprocess.TimeoutExpired(args, 120)
        with tempfile.TemporaryDirectory() as tmp:
            result = run_advanced({'operation': 'impacket_rpc_endpoints', 'target': '192.168.50.10'}, Path(tmp), runner)
            self.assertEqual(result['status'], 'partial')


class AdvancedHTTPTests(unittest.TestCase):
    setUp = base_tests.HTTPTests.setUp
    tearDown = base_tests.HTTPTests.tearDown
    call = base_tests.HTTPTests.call

    def test_dispatch(self):
        advanced = Mock(return_value={'status': 'completed'})
        self.server.RequestHandlerClass = make_handler('x' * 40, scope_networks('192.168.50.0/24'),
                                                       Path(self.tmp.name), True, self.scanner,
                                                       advanced_scanner=advanced)
        self.assertEqual(self.call({'operation': 'tool_capabilities'})[0], 200)
        advanced.assert_called_once()
        self.scanner.assert_not_called()


if __name__ == '__main__':
    unittest.main()
