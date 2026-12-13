"""Fixed, bounded operations for several independently installed Kali tools."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import tempfile
import uuid

OPERATIONS = {
    'smbclient_shares': 'List SMB shares anonymously using SMBClient; servers may deny anonymous access.',
    'rpc_host_info': 'Query Windows/Samba server information anonymously using RPCClient.',
    'ldap_rootdse': 'Read anonymous LDAP RootDSE metadata, not directory users or secrets.',
    'tls_certificate': 'Inspect the certificate and TLS handshake offered to an IP connection; this does not establish trust or hostname validity.',
    'http_headers': 'Request only root-path HTTP response headers, without following redirects.'}


def validate_operation(body, nets):
    if not isinstance(body, dict) or body.get('operation') not in OPERATIONS:
        raise ValueError('unsupported operation')
    operation = body['operation']
    fields = {'operation', 'target'}
    if operation in ('http_headers', 'tls_certificate'):
        fields.add('port')
    if operation == 'http_headers':
        fields.add('scheme')
    if set(body) != fields:
        raise ValueError('invalid fields')
    target = ipaddress.ip_address(body['target'])
    if target.version != 4 or not any(target in network for network in nets):
        raise ValueError('target outside lab scope')
    if target.is_loopback or target.is_multicast or target.is_unspecified:
        raise ValueError('invalid target')
    port = body.get('port')
    if operation in ('http_headers', 'tls_certificate') and (type(port) is not int or not 1 <= port <= 65535):
        raise ValueError('invalid port')
    if operation == 'http_headers' and body['scheme'] not in ('http', 'https'):
        raise ValueError('invalid scheme')
    return dict(body, target=str(target))


def command_for(request):
    operation, target = request['operation'], request['target']
    if operation == 'smbclient_shares':
        return ['smbclient', '-L', target, '-N', '-g', '-t', '10',
                '--option=client min protocol=SMB2']
    if operation == 'rpc_host_info':
        return ['rpcclient', '-N', '-U', '', '-c', 'srvinfo', target]
    if operation == 'ldap_rootdse':
        return ['ldapsearch', '-x', '-LLL', '-H', 'ldap://' + target + ':389',
                '-o', 'nettimeout=10', '-l', '15', '-s', 'base', '-a', 'never', '-b', '', '(objectClass=*)',
                'namingContexts', 'defaultNamingContext', 'dnsHostName',
                'supportedLDAPVersion', 'supportedControl', 'currentTime']
    if operation == 'tls_certificate':
        return ['openssl', 's_client', '-connect', target + ':' + str(request['port']), '-showcerts']
    if operation == 'http_headers':
        url = request['scheme'] + '://' + target + ':' + str(request['port']) + '/'
        return ['curl', '--disable', '--head', '--silent', '--show-error',
                '--noproxy', '*', '--connect-timeout', '5', '--max-time', '20',
                '--proto', '=http,https', url]
    raise ValueError('unsupported operation')


def run_operation(request, evidence_dir, runner=subprocess.run):
    args = command_for(request)
    with tempfile.TemporaryDirectory(prefix='swarm-tools-') as directory:
        tmp = Path(directory)
        # Do not consume host-side client startup configuration or route through
        # inherited proxy variables. No request can select a command or extra flags.
        env = {k: v for k, v in os.environ.items() if not k.lower().endswith('_proxy')}
        env.update(HOME=str(tmp), XDG_CONFIG_HOME=str(tmp / 'config'),
                   XDG_CACHE_HOME=str(tmp / 'cache'), LC_ALL='C', NO_COLOR='1', LDAPNOINIT='1')
        output = tmp / 'output'
        timed_out = False
        with output.open('wb') as stream:
            try:
                result = runner(args, stdin=subprocess.DEVNULL, stdout=stream,
                                stderr=subprocess.STDOUT, env=env, timeout=30, check=False)
                code = result.returncode
            except subprocess.TimeoutExpired:
                code, timed_out = None, True
        with output.open('rb') as stream:
            raw = stream.read(131073)
        truncated = len(raw) > 131072
        text = raw[:131072].decode('utf-8', errors='replace')
        status = 'partial' if timed_out or truncated else ('completed' if code == 0 else 'failed')
        result = {'operation': request['operation'], 'target': request['target'],
                  'tool': args[0], 'status': status, 'exit_code': code,
                  'output': text, 'truncated': truncated,
                  'interpretation': OPERATIONS[request['operation']]}
        if 'port' in request:
            result['port'] = request['port']
        job_id = str(uuid.uuid4())
        data = json.dumps(result).encode()
        evidence_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        dest = evidence_dir / (job_id + '.json')
        with dest.open('xb') as stream:
            stream.write(data)
        dest.chmod(0o600)
        return dict(result, evidence_id=job_id, evidence_sha256=hashlib.sha256(data).hexdigest())
