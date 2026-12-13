"""Fixed NetExec SMB operations. Credentials are resolved locally, never from LLM input."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import uuid

PROFILE_RE = re.compile(r'[a-z][a-z0-9_-]{0,31}')


def validate_request(body, nets):
    if not isinstance(body, dict):
        raise ValueError('request must be an object')
    operation = body.get('operation')
    if operation not in ('smb_host_info', 'smb_shares'):
        raise ValueError('unsupported operation')
    fields = {'operation', 'target'} | ({'credential_profile'} if operation == 'smb_shares' else set())
    if set(body) != fields:
        raise ValueError('invalid request fields')
    target = ipaddress.ip_address(body['target'])
    if target.version != 4 or not any(target in net for net in nets):
        raise ValueError('target outside lab scope')
    if target.is_multicast or target.is_loopback or target.is_unspecified:
        raise ValueError('invalid target')
    if operation == 'smb_shares' and not PROFILE_RE.fullmatch(str(body['credential_profile'])):
        raise ValueError('invalid credential profile')
    return operation, str(target), body.get('credential_profile')


def load_profile(name, path):
    profiles = json.loads(Path(path).read_text())
    p = profiles.get(name)
    if not isinstance(p, dict) or set(p) != {'username', 'password', 'domain', 'local_auth'}:
        raise ValueError('credential profile missing or invalid')
    if type(p['local_auth']) is not bool:
        raise ValueError('invalid auth mode')
    for key in ('username', 'password', 'domain'):
        value = p[key]
        if not isinstance(value, str) or len(value) > 256 or any(c in value for c in '\r\n\x00'):
            raise ValueError('invalid credential field')
    if not p['username'] or not p['password']:
        raise ValueError('username and password required')
    if p['domain'] and not re.fullmatch(r'[A-Za-z0-9_.-]{1,253}', p['domain']):
        raise ValueError('invalid domain')
    if not p['local_auth'] and not p['domain']:
        raise ValueError('domain required for domain authentication')
    return p


def enumerate_smb(operation, target, profile_name, evidence_dir,
                  credentials_file='/run/secrets/netexec_credentials', runner=subprocess.run,
                  share_mode_file='/opt/adapter/share-check-mode'):
    if operation not in ('smb_host_info', 'smb_shares'):
        raise ValueError('unsupported operation')
    profile = load_profile(profile_name, credentials_file) if operation == 'smb_shares' else None
    with tempfile.TemporaryDirectory(prefix='swarm-nxc-') as directory:
        tmp = Path(directory)
        # NetExec stores credentials in its own database. Its entire HOME and
        # configuration/cache paths are private, ephemeral and deleted per job.
        env = dict(os.environ, HOME=str(tmp), XDG_CONFIG_HOME=str(tmp / 'config'),
                   XDG_CACHE_HOME=str(tmp / 'cache'), NO_COLOR='1', TERM='dumb')
        args = ['nxc', '--no-progress', '-t', '1', '--timeout', '10', 'smb', target]
        if profile:
            for field in ('username', 'password'):
                f = tmp / field
                f.write_text(profile[field] + '\n')
                f.chmod(0o600)
            args += ['-u', str(tmp / 'username'), '-p', str(tmp / 'password')]
            args += ['--local-auth'] if profile['local_auth'] else ['-d', profile['domain']]
            # The image records its supported non-writing share-check mode.
            # NetExec 1.5.1 needs --no-write-check; newer builds may use ACLs.
            mode = Path(share_mode_file).read_text().strip()
            if mode == 'skip-write':
                args += ['--no-write-check']
            elif mode != 'acl-default':
                raise RuntimeError('unsupported NetExec share-check mode')
            args += ['--shares']
        output = tmp / 'output.txt'
        timed_out = False
        with output.open('wb') as stream:
            try:
                result = runner(args, stdin=subprocess.DEVNULL, stdout=stream,
                                stderr=subprocess.STDOUT, env=env, timeout=55, check=False)
                code = result.returncode
            except subprocess.TimeoutExpired:
                timed_out, code = True, None
        with output.open('rb') as stream:
            raw = stream.read(131073)
        truncated = len(raw) > 131072
        text = raw[:131072].decode('utf-8', errors='replace')
        if truncated:
            text = text.rsplit('\n', 1)[0] if '\n' in text else ''
        text = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', text)
        if profile:
            # Remove the entire authentication result line, including partial
            # password echoes, before a model or evidence file can see it.
            lines = []
            for line in text.splitlines():
                if profile['username'].casefold() in line.casefold():
                    lines.append('[authentication detail redacted]')
                else:
                    lines.append(line.replace(profile['password'], '[REDACTED]'))
            text = '\n'.join(lines)
            # Also protect boundary-truncated password output.
            for length in range(len(profile['password']) - 1, 3, -1):
                if text.endswith(profile['password'][:length]):
                    text = text[:-length] + '[REDACTED]'
                    break
        job_id = str(uuid.uuid4())
        status = 'partial' if timed_out or truncated else ('completed' if code == 0 else 'failed')
        record = {'operation': operation, 'target': target, 'status': status,
                  'exit_code': code, 'output': text, 'truncated': truncated,
                  'interpretation': 'Tool observations only. Exit zero does not prove successful authentication or share access.'}
        evidence_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        data = json.dumps(record).encode()
        dest = evidence_dir / (job_id + '.json')
        with dest.open('xb') as stream:
            stream.write(data)
        dest.chmod(0o600)
        return dict(record, evidence_id=job_id, evidence_sha256=hashlib.sha256(data).hexdigest())
