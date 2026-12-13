"""Prepare credentials and a custom-tool definition without contacting SWARM."""
import json
import os
from pathlib import Path
import secrets

folder = Path(__file__).resolve().parent / ".local"
folder.mkdir(mode=0o700, exist_ok=True)
os.chmod(folder, 0o700)
token_file = folder / "token"
if not token_file.exists():
    fd = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(secrets.token_urlsafe(32))
# Compose file-based secrets retain host file permissions. Allow the container's
# unprivileged UID to read this file; the parent directory stays owner-only.
os.chmod(token_file, 0o644)
token = token_file.read_text().strip()
tool = {
    "key": "kali_service_discovery",
    "description": "Discover TCP services on one explicitly permitted RFC1918 lab IPv4 address. Max 32 ports. Results describe observations, not confirmed vulnerabilities.",
    "kind": "http", "agents": ["worker"], "enabled": True, "deferred": False,
    "schema": {"type": "object", "additionalProperties": False,
               "properties": {"target": {"type": "string", "description": "One lab IPv4 address, no hostname or CIDR"},
                              "ports": {"type": "array", "minItems": 1, "maxItems": 32,
                                        "items": {"type": "integer", "minimum": 1, "maximum": 65535}}},
               "required": ["target", "ports"]},
    "exec": {"method": "POST", "url": "http://kali-tools:8080/run",
             "headers": {"Content-Type": "application/json", "Authorization": "Bearer " + token},
             "body": '{"operation":"service_discovery","target":"{target}","ports":{ports}}',
             "timeout_ms": 65000, "use_recording_proxy": False}}
output = folder / "tool.json"
fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(tool, f, indent=2)
print("Prepared local token and tool.json. Execution stays disabled until configured.")

credentials = folder / 'credentials.json'
if not credentials.exists():
    fd = os.open(credentials, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write('{}')
os.chmod(credentials, 0o644)
for operation, key, description in [
    ('smb_host_info', 'kali_smb_host_info', 'Use NetExec to enumerate SMB host metadata on one permitted lab IPv4 address. No account credentials required. Record evidence ID and qualify uncertain results.'),
    ('smb_shares', 'kali_smb_shares', 'Use NetExec to enumerate SMB shares using ONE locally stored credential profile. Skip file write checks. Never request passwords in prompts. Authentication can trigger lockout; do not retry failed credentials automatically.')]:
    properties = {'target': {'type': 'string', 'description': 'One permitted lab IPv4 address'}}
    required = ['target']
    body = '{"operation":"' + operation + '","target":"{target}"'
    if operation == 'smb_shares':
        properties['credential_profile'] = {'type': 'string', 'pattern': '^[a-z][a-z0-9_-]{0,31}$',
                                            'description': 'Local profile alias configured by the operator, such as labuser. Never a password.'}
        required.append('credential_profile')
        body += ',"credential_profile":"{credential_profile}"'
    body += '}'
    definition = {'key': key, 'description': description, 'kind': 'http',
                  'agents': ['worker', 'auto', 'mainagent'], 'enabled': True, 'deferred': False,
                  'schema': {'type': 'object', 'additionalProperties': False, 'properties': properties, 'required': required},
                  'exec': {'method': 'POST', 'url': 'http://kali-tools:8080/run',
                           'headers': {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token},
                           'body': body, 'timeout_ms': 65000, 'use_recording_proxy': False}}
    fd = os.open(folder / ('tool-' + operation + '.json'), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(definition, f, indent=2)
print('Prepared NetExec host and share tools. Existing credential profiles are preserved.')

from network_tools import OPERATIONS
for operation, description in OPERATIONS.items():
    properties = {'target': {'type': 'string', 'description': 'One permitted lab IPv4 address'}}
    body = '{"operation":"' + operation + '","target":"{target}"'
    if operation in ('http_headers', 'tls_certificate'):
        properties['port'] = {'type': 'integer', 'minimum': 1, 'maximum': 65535}
        body += ',"port":{port}'
    if operation == 'http_headers':
        properties['scheme'] = {'type': 'string', 'enum': ['http', 'https']}
        body += ',"scheme":"{scheme}"'
    body += '}'
    definition = {'key': 'kali_' + operation, 'description': description,
                  'kind': 'http', 'agents': ['worker', 'auto', 'mainagent'],
                  'enabled': True, 'deferred': False,
                  'schema': {'type': 'object', 'additionalProperties': False,
                             'properties': properties, 'required': list(properties)},
                  'exec': {'method': 'POST', 'url': 'http://kali-tools:8080/run',
                           'headers': {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token},
                           'body': body, 'timeout_ms': 45000, 'use_recording_proxy': False}}
    fd = os.open(folder / ('tool-' + operation + '.json'), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(definition, f, indent=2)
print('Prepared SMBClient, RPCClient, LDAP, OpenSSL and cURL tools.')

from advanced_tools import DESCRIPTIONS, NETWORK, OFFLINE
artifacts = folder / 'artifacts'
artifacts.mkdir(mode=0o755, exist_ok=True)
for operation, description in DESCRIPTIONS.items():
    properties = {}
    body = '{"operation":"' + operation + '"'
    if operation in NETWORK:
        properties['target'] = {'type': 'string', 'description': 'One scoped lab IPv4 address'}
        body += ',"target":"{target}"'
    if operation in OFFLINE:
        properties['artifact'] = {'type': 'string', 'pattern': '^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$',
                                  'description': 'Basename of an operator-imported file in the read-only artifacts folder'}
        body += ',"artifact":"{artifact}"'
    if operation == 'certipy_discovery':
        properties['credential_profile'] = {'type': 'string', 'description': 'Local domain account profile alias; never a password'}
        body += ',"credential_profile":"{credential_profile}"'
    required = list(properties)
    if not properties:
        properties['view'] = {'type': 'string', 'enum': ['summary'], 'description': 'Optional summary view; no target contacted'}
    body += '}'
    definition = {'key': 'kali_' + operation, 'description': description,
                  'kind': 'http', 'agents': ['worker', 'auto', 'mainagent'],
                  'enabled': True, 'deferred': False,
                  'schema': {'type': 'object', 'additionalProperties': False,
                             'properties': properties, 'required': required},
                  'exec': {'method': 'POST', 'url': 'http://kali-tools:8080/run',
                           'headers': {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token},
                           'body': body, 'timeout_ms': 135000, 'use_recording_proxy': False}}
    fd = os.open(folder / ('tool-' + operation + '.json'), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(definition, f, indent=2)
print('Prepared extended discovery/analysis tools. Query kali_tool_capabilities for readiness limitations.')
