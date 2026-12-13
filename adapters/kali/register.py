"""Register the generated custom tool against a local SWARM server."""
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
    tool = (Path(__file__).resolve().parent / '.local' / 'tool.json').read_bytes()
    request = Request(base + '/api/tools/custom', data=tool,
                      headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token})
    with opener.open(request, timeout=15) as response:
        json.load(response)
    print('Registered kali_service_discovery for the worker agent.')
except HTTPError as exc:
    # Do not print request/response bodies, which can contain credentials.
    raise SystemExit('Registration failed with HTTP ' + str(exc.code) +
                     '. For 409, the tool already exists; inspect it under System > Tools.')
except (URLError, KeyError, ValueError):
    raise SystemExit('Cannot authenticate or reach local SWARM. Check its health and login password.')
