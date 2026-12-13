import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock
import test_adapter as base_tests
from adapter import make_handler, scope_networks
from network_tools import command_for, OPERATIONS, run_operation, validate_operation


class NetworkToolTests(unittest.TestCase):
    def request(self, operation):
        r = {'operation': operation, 'target': '192.168.50.10'}
        if operation in ('http_headers', 'tls_certificate'):
            r['port'] = 443
        if operation == 'http_headers':
            r['scheme'] = 'https'
        return r

    def test_operation_commands(self):
        expected = {'smbclient_shares': 'smbclient', 'rpc_host_info': 'rpcclient',
                    'ldap_rootdse': 'ldapsearch', 'tls_certificate': 'openssl', 'http_headers': 'curl'}
        for operation, binary in expected.items():
            request = validate_operation(self.request(operation), scope_networks('192.168.50.0/24'))
            args = command_for(request)
            self.assertEqual(args[0], binary)
            if binary == 'curl':
                self.assertIn('--head', args)
                self.assertNotIn('-L', args)
                self.assertNotIn('--insecure', args)
            if binary == 'ldapsearch':
                self.assertIn('base', args)
                self.assertNotIn('-C', args)
            if binary == 'rpcclient':
                self.assertEqual(args[args.index('-c') + 1], 'srvinfo')

    def test_reject_scope_injection_and_extra_fields(self):
        nets = scope_networks('192.168.50.0/24')
        for operation in OPERATIONS:
            for target in ['8.8.8.8', 'localhost', '192.168.50.1;id', '192.168.50.0/24']:
                r = dict(self.request(operation), target=target)
                with self.subTest(operation=operation, target=target), self.assertRaises(ValueError):
                    validate_operation(r, nets)
            with self.assertRaises(ValueError):
                validate_operation(dict(self.request(operation), command='id'), nets)
        for port in [True, '443', 0, 65536, None]:
            with self.assertRaises((ValueError, TypeError)):
                validate_operation(dict(self.request('http_headers'), port=port), nets)
        with self.assertRaises(ValueError):
            validate_operation(dict(self.request('http_headers'), scheme='file'), nets)

    def test_output_evidence_and_cleanup(self):
        homes = []
        def runner(args, **kw):
            self.assertNotIn('shell', kw)
            homes.append(kw['env']['HOME'])
            self.assertFalse(any(k.lower().endswith('_proxy') for k in kw['env']))
            kw['stdout'].write(b'HTTP/1.1 200 OK\r\nServer: lab\r\n')
            return SimpleNamespace(returncode=0)
        with tempfile.TemporaryDirectory() as tmp:
            r = run_operation(self.request('http_headers'), Path(tmp), runner)
            self.assertEqual(r['status'], 'completed')
            self.assertTrue((Path(tmp) / (r['evidence_id'] + '.json')).exists())
        self.assertFalse(Path(homes[0]).exists())

    def test_timeout_and_nonzero(self):
        def timeout(args, **kw):
            raise subprocess.TimeoutExpired(args, 30)
        def failed(args, **kw):
            return SimpleNamespace(returncode=1)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(run_operation(self.request('rpc_host_info'), Path(tmp), timeout)['status'], 'partial')
            self.assertEqual(run_operation(self.request('rpc_host_info'), Path(tmp), failed)['status'], 'failed')


class NetworkHTTPTests(unittest.TestCase):
    setUp = base_tests.HTTPTests.setUp
    tearDown = base_tests.HTTPTests.tearDown
    call = base_tests.HTTPTests.call

    def test_all_network_operations_dispatch(self):
        network = Mock(return_value={'status': 'completed'})
        self.server.RequestHandlerClass = make_handler('x' * 40, scope_networks('192.168.50.0/24'),
                                                       Path(self.tmp.name), True, self.scanner,
                                                       network_scanner=network)
        for operation in OPERATIONS:
            request = NetworkToolTests().request(operation)
            self.assertEqual(self.call(request)[0], 200)
        self.assertEqual(network.call_count, 5)
        self.scanner.assert_not_called()


if __name__ == '__main__':
    unittest.main()
