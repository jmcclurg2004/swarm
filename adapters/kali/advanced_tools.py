"""Discovery and offline analysis for the extended Kali package set."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import uuid
from netexec_tool import PROFILE_RE, load_profile

ARTIFACTS = Path('/artifacts')
DESCRIPTIONS = {
 'tool_capabilities': 'Report installation and workflow readiness for the extended tools. Installed does not mean every feature is exposed.',
 'bloodhound_summary': 'Summarize one imported BloodHound collector JSON file. Counts and high-value flags only; not attack-path verification or a connection to a running BloodHound server.',
 'certipy_discovery': 'Use Certipy find in DC-only mode with one local domain credential profile. No certificate requests, account changes or CA-server probing.',
 'impacket_rpc_endpoints': 'Enumerate RPC endpoints on one scoped IPv4 host using Impacket RPCDump without supplied credentials.',
 'hashcat_identify': 'Use Hashcat to identify candidate hash formats in an imported text file. Does not crack passwords or require a GPU.',
 'winrm_probe': 'Inspect an unauthenticated WinRM HTTP endpoint with cURL. Evil-WinRM is installed but remote command sessions are not exposed.',
 'metasploit_smb_version': 'Use the fixed Metasploit auxiliary SMB version scanner on one scoped host. No exploit, payload, session or arbitrary module selection.',
 'responder_summary': 'Summarize an imported Responder text log, returning event counts without credentials. Does not start a listener or poison network responses.',
 'mimikatz_resources': 'Inventory packaged Mimikatz Windows executable resources with SHA256. Does not execute Windows binaries or dump credentials.'}
NETWORK = {'certipy_discovery', 'impacket_rpc_endpoints', 'winrm_probe', 'metasploit_smb_version'}
OFFLINE = {'bloodhound_summary', 'hashcat_identify', 'responder_summary'}


def validate_advanced(body, nets):
    if not isinstance(body, dict) or body.get('operation') not in DESCRIPTIONS:
        raise ValueError('unsupported operation')
    op = body['operation']
    keys = {'operation'}
    if op in NETWORK:
        keys.add('target')
    if op in OFFLINE:
        keys.add('artifact')
    if op == 'certipy_discovery':
        keys.add('credential_profile')
    if set(body) != keys:
        raise ValueError('invalid fields')
    result = dict(body)
    if op in NETWORK:
        target = ipaddress.ip_address(body['target'])
        if target.version != 4 or not any(target in n for n in nets):
            raise ValueError('target outside lab scope')
        result['target'] = str(target)
    if op in OFFLINE and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,95}', str(body['artifact'])):
        raise ValueError('invalid artifact name')
    if op == 'certipy_discovery' and not PROFILE_RE.fullmatch(str(body['credential_profile'])):
        raise ValueError('invalid credential profile')
    return result


def artifact_path(name, folder=ARTIFACTS):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,95}', str(name)):
        raise ValueError('invalid artifact name')
    root = Path(folder).resolve()
    path = root / name
    if path.is_symlink() or path.resolve().parent != root or not path.is_file():
        raise ValueError('artifact missing or unsafe')
    if path.stat().st_size > 8 * 1024 * 1024:
        raise ValueError('artifact exceeds 8 MiB')
    return path


def capabilities():
    packages = {'BloodHound CE': 'bloodhound', 'BloodHound collector': 'bloodhound-ce-python',
                'Certipy': 'certipy-ad', 'Responder': 'responder', 'Impacket': 'impacket-rpcdump',
                'Hashcat': 'hashcat', 'Evil-WinRM': 'evil-winrm', 'Metasploit': 'msfconsole'}
    return {'executables': {name: bool(shutil.which(binary)) for name, binary in packages.items()},
            'operations': list(DESCRIPTIONS),
            'limitations': ['BloodHound server/database startup and live API integration are separate.',
                           'Responder listener needs lab L2 visibility and privileges; not started by this adapter.',
                           'Mimikatz resources require Windows; no Windows execution connection is configured.',
                           'Hashcat cracking/GPU and Evil-WinRM sessions are outside discovery mode.']}


def offline_summary(op, path):
    raw = path.read_bytes()
    result = {'artifact': path.name, 'artifact_sha256': hashlib.sha256(raw).hexdigest()}
    if op == 'bloodhound_summary':
        content = json.loads(raw)
        if not isinstance(content, dict) or not isinstance(content.get('data'), list):
            raise ValueError('expected one BloodHound collector JSON file with a data array')
        data = content['data']
        result.update(records=len(data), high_value_records=sum(
            1 for row in data if isinstance(row, dict) and isinstance(row.get('Properties'), dict)
            and row['Properties'].get('highvalue') is True),
            dataset_type=str(content.get('meta', {}).get('type', 'unknown'))[:100]
            if isinstance(content.get('meta'), dict) else 'unknown')
    else:
        text = raw.decode('utf-8', errors='replace')
        result.update(lines=len(text.splitlines()),
                      protocol_mentions={name: len(re.findall(r'\b' + name + r'\b', text, re.I))
                                         for name in ('LLMNR', 'NBT-NS', 'MDNS', 'SMB', 'HTTP')},
                      credential_lines_omitted=True)
    return result


def run_advanced(request, evidence_dir, runner=subprocess.run, artifacts=ARTIFACTS,
                 credentials='/run/secrets/netexec_credentials'):
    op = request['operation']
    if op not in DESCRIPTIONS:
        raise ValueError('unsupported operation')
    profile = None
    if op == 'tool_capabilities':
        result = capabilities()
    elif op in ('bloodhound_summary', 'responder_summary'):
        result = offline_summary(op, artifact_path(request['artifact'], artifacts))
    elif op == 'mimikatz_resources':
        root = Path('/usr/share/windows-resources/mimikatz')
        files = []
        for arch in ('x64', 'Win32'):
            p = root / arch / 'mimikatz.exe'
            if p.is_file():
                files.append({'architecture': arch, 'sha256': hashlib.sha256(p.read_bytes()).hexdigest(), 'size': p.stat().st_size})
        result = {'resources': files, 'requires_windows': True, 'executed': False}
    else:
        with tempfile.TemporaryDirectory(prefix='swarm-analysis-') as tmp:
            folder = Path(tmp)
            env = {k: v for k, v in os.environ.items() if not k.lower().endswith('_proxy')}
            env.update(HOME=tmp, XDG_CONFIG_HOME=str(folder / 'config'),
                       XDG_CACHE_HOME=str(folder / 'cache'), NO_COLOR='1', TERM='dumb')
            payload = None
            if op == 'impacket_rpc_endpoints':
                args = ['impacket-rpcdump', '-port', '135', request['target']]
            elif op == 'hashcat_identify':
                # Copy only this approved input into the private working folder.
                p = artifact_path(request['artifact'], artifacts)
                local = folder / 'hashes.txt'
                local.write_bytes(p.read_bytes())
                args = ['hashcat', '--identify', str(local)]
            elif op == 'winrm_probe':
                args = ['curl', '--disable', '--head', '--silent', '--show-error', '--noproxy', '*',
                        '--connect-timeout', '5', '--max-time', '15', 'http://' + request['target'] + ':5985/wsman']
            elif op == 'metasploit_smb_version':
                # Every token except the prevalidated IPv4 is fixed.
                script = 'use auxiliary/scanner/smb/smb_version; set RHOSTS ' + request['target'] + '; set THREADS 1; run; exit -y'
                args = ['msfconsole', '-q', '-x', script]
            elif op == 'certipy_discovery':
                profile = load_profile(request['credential_profile'], credentials)
                if profile['local_auth'] or not profile['domain']:
                    raise ValueError('Certipy requires a domain account profile')
                args = ['certipy-ad', 'find', '-u', profile['username'] + '@' + profile['domain'],
                        '-dc-ip', request['target'], '-target-ip', request['target'],
                        '-dc-only', '-stdout', '-ldap-scheme', 'ldaps']
                # Certipy's no-password argument path uses getpass. Without a TTY,
                # getpass reads the private stdin pipe; no secret is placed in argv.
                payload = (profile['password'] + '\n').encode()
            output = folder / 'output'
            timed_out = False
            with output.open('wb') as stream:
                options = dict(stdout=stream, stderr=subprocess.STDOUT, env=env,
                               cwd=tmp, timeout=120, check=False)
                if payload is None:
                    options['stdin'] = subprocess.DEVNULL
                else:
                    options['input'] = payload
                try:
                    completed = runner(args, **options)
                    code = completed.returncode
                except subprocess.TimeoutExpired:
                    code, timed_out = None, True
            with output.open('rb') as stream:
                raw = stream.read(131073)
            truncated = len(raw) > 131072
            text = raw[:131072].decode('utf-8', errors='replace')
            if truncated:
                text = text.rsplit('\n', 1)[0] if '\n' in text else ''
            if profile:
                text = text.replace(profile['password'], '[REDACTED]')
            result = {'status': 'partial' if timed_out or truncated else ('completed' if code == 0 else 'failed'),
                      'exit_code': code, 'output': text, 'truncated': truncated}
    result.update(operation=op, interpretation=DESCRIPTIONS[op])
    result.setdefault('status', 'completed')
    job = str(uuid.uuid4())
    data = json.dumps(result).encode()
    evidence_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = evidence_dir / (job + '.json')
    with path.open('xb') as stream:
        stream.write(data)
    path.chmod(0o600)
    return dict(result, evidence_id=job, evidence_sha256=hashlib.sha256(data).hexdigest())
