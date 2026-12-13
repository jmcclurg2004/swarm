import http.client
import json
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import Mock
from adapter import discover, make_handler, scope_networks, validate


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.nets = scope_networks('192.168.50.0/24')

    def test_scope_denies_unset_and_nonlab(self):
        for scope in ['', '8.8.8.0/24', '0.0.0.0/0', '::/0']:
            with self.subTest(scope=scope):
                try:
                    nets = scope_networks(scope)
                    with self.assertRaises(ValueError):
                        validate({'operation': 'service_discovery', 'target': '192.168.50.10', 'ports': [443]}, nets)
                except ValueError:
                    pass

    def test_target_and_argument_injection(self):
        for target in ['192.168.51.1', '192.168.50.1/24', 'localhost', '192.168.50.1;id', '-iL /etc/passwd']:
            with self.subTest(target=target), self.assertRaises(ValueError):
                validate({'operation': 'service_discovery', 'target': target, 'ports': [443]}, self.nets)
        for ports in [[], [True], ['443'], [0], [65536], list(range(1, 34))]:
            with self.subTest(ports=ports), self.assertRaises(ValueError):
                validate({'operation': 'service_discovery', 'target': '192.168.50.1', 'ports': ports}, self.nets)
        with self.assertRaises(ValueError):
            validate({'operation': 'service_discovery', 'target': '192.168.50.1', 'ports': [443], 'command': 'id'}, self.nets)

    def test_scan_arguments_and_evidence(self):
        def runner(args, **kwargs):
            self.assertNotIn('shell', kwargs)
            self.assertEqual(args[-1], '192.168.50.10')
            self.assertIn('-sT', args)
            self.assertNotIn('--script', args)
            Path(args[args.index('-oX') + 1]).write_text('<nmaprun><host><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host></nmaprun>')
            return SimpleNamespace(returncode=0)
        with tempfile.TemporaryDirectory() as tmp:
            result = discover('192.168.50.10', [443], Path(tmp), runner)
            self.assertEqual(result['services'][0]['service'], 'https')
            self.assertTrue((Path(tmp) / (result['evidence_id'] + '.xml')).exists())


class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.scanner = Mock(return_value={'status': 'completed', 'services': []})
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), make_handler(
            'x' * 40, scope_networks('192.168.50.0/24'), Path(self.tmp.name), True, self.scanner))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.tmp.cleanup()

    def call(self, body=None, token='x' * 40):
        conn = http.client.HTTPConnection(*self.server.server_address, timeout=3)
        payload = json.dumps(body or {'operation': 'service_discovery', 'target': '192.168.50.10', 'ports': [443]})
        conn.request('POST', '/run', payload, {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
        resp = conn.getresponse()
        result = resp.status, json.loads(resp.read())
        conn.close()
        return result

    def test_authentication_blocks_execution(self):
        self.assertEqual(self.call(token='wrong')[0], 401)
        self.scanner.assert_not_called()

    def test_out_of_scope_blocks_execution(self):
        self.assertEqual(self.call({'operation': 'service_discovery', 'target': '192.168.51.1', 'ports': [443]})[0], 400)
        self.scanner.assert_not_called()

    def test_valid_job(self):
        self.assertEqual(self.call()[0], 200)
        self.scanner.assert_called_once()

    def test_timeout_releases_slot(self):
        self.scanner.side_effect = subprocess.TimeoutExpired('nmap', 55)
        self.assertEqual(self.call()[0], 504)
        self.scanner.side_effect = None
        self.assertEqual(self.call()[0], 200)

    def test_concurrency_limit(self):
        entered, release = threading.Event(), threading.Event()
        def blocked(*args):
            entered.set()
            release.wait(2)
            return {'status': 'completed'}
        self.scanner.side_effect = blocked
        results = []
        worker = threading.Thread(target=lambda: results.append(self.call()))
        worker.start()
        self.assertTrue(entered.wait(1))
        try:
            self.assertEqual(self.call()[0], 429)
        finally:
            release.set()
            worker.join()
        self.assertEqual(results[0][0], 200)

    def test_disabled_handler(self):
        self.server.RequestHandlerClass = make_handler('x' * 40, (), Path(self.tmp.name), False, self.scanner)
        self.assertEqual(self.call()[0], 403)
        self.scanner.assert_not_called()


if __name__ == '__main__':
    unittest.main()
