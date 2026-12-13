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
