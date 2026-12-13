"""Register generated tools against local SWARM; preserve existing tool settings."""
import getpass
import json
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

opener = build_opener(ProxyHandler({}))
base = 'http://127.0.0.1:8787'
password = getpass.getpass('Local SWARM login password (not saved): ')
try:
    request = Request(base + '/api/auth/login', data=json.dumps({'username': 'ARTEX', 'password': password}).encode(),
                      headers={'Content-Type': 'application/json'})
    with opener.open(request, timeout=15) as response:
        token = json.load(response)['token']
    password = None
    files = sorted((Path(__file__).resolve().parent / '.local').glob('tool*.json'))
    if not files:
        raise SystemExit('No tool definitions found. Run configure.py first.')
    for path in files:
        tool = path.read_bytes()
        key = json.loads(tool)['key']
        request = Request(base + '/api/tools/custom', data=tool,
                          headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token})
        try:
            with opener.open(request, timeout=15) as response:
                json.load(response)
            print('Registered ' + key + '.')
        except HTTPError as exc:
            if exc.code == 409:
                print('Already registered (settings preserved): ' + key)
            else:
                raise
except HTTPError as exc:
    raise SystemExit('Registration failed with HTTP ' + str(exc.code) + '. Check local login and tool settings.')
except (URLError, KeyError, ValueError):
    raise SystemExit('Cannot authenticate or reach local SWARM. Check health and login password.')
