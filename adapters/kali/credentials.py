"""Add a local NetExec credential profile without passing secrets through SWARM."""
import getpass
import json
import os
from pathlib import Path
import tempfile
from netexec_tool import PROFILE_RE, load_profile

folder = Path(__file__).resolve().parent / '.local'
if not folder.is_dir():
    raise SystemExit('Run configure.py first.')
name = input('Profile alias (for example labuser): ').strip()
if not PROFILE_RE.fullmatch(name):
    raise SystemExit('Use a lowercase alias: letters, numbers, hyphen or underscore.')
username = input('Lab account username: ').strip()
local_auth = input('Local machine account instead of domain account? [y/N]: ').strip().lower() == 'y'
domain = '' if local_auth else input('Lab domain: ').strip()
password = getpass.getpass('Lab account password (stored only in the local credentials file): ')
path = folder / 'credentials.json'
profiles = json.loads(path.read_text()) if path.exists() else {}
if name in profiles and input('Replace this existing profile? [y/N]: ').strip().lower() != 'y':
    raise SystemExit('No changes made.')
profiles[name] = dict(username=username, password=password, domain=domain, local_auth=local_auth)
fd, tmp = tempfile.mkstemp(dir=folder, prefix='credentials-')
try:
    with os.fdopen(fd, 'w') as stream:
        json.dump(profiles, stream)
    load_profile(name, tmp)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
except (ValueError, OSError) as exc:
    raise SystemExit('Cannot save valid credential profile. Check fields and local permissions.') from None
finally:
    if os.path.exists(tmp):
        os.unlink(tmp)
print('Profile saved. Recreate kali-tools to refresh its secret mount before use.')
