# Kali lab adapter (initial integration)

[한국어](README.ko.md) / [简体中文](README.zh-Hans.md) / [繁體中文](README.zh-Hant.md) / [日本語](README.ja.md) / [Español](README.es.md)

This opt-in prototype adds one operation: TCP service discovery for one explicitly allowed private IPv4 address and 1–32 ports. It runs Nmap connect scans with light service detection. It does not run arbitrary commands, credential attacks, exploits, NSE scripts, or subnet sweeps. Use only in an isolated local test lab, consistent with the repository's usage statement.

## Setup on your Ubuntu Docker host

Keep your existing `.env`, database and local Compose connection-string fix. Do not delete volumes. Install this branch's files in the same checkout as SWARM. Run commands from the repository root.

```bash
python3 adapters/kali/configure.py
# Choose your actual isolated lab CIDR. Empty scope or missing enable flag denies every scan.
export SWARM_KALI_SCOPE=192.168.50.0/24
export SWARM_KALI_ENABLED=true
sudo --preserve-env=SWARM_KALI_SCOPE,SWARM_KALI_ENABLED docker compose -f docker-compose.yml -f docker-compose.kali.yml --profile internal-lab up -d --build kali-tools scopeweaver
python3 adapters/kali/register.py
```

`register.py` asks for the SWARM login password interactively and calls the local login and custom-tool APIs. No password is saved. The existing login identifier is ARTEX. Registration creates `kali_service_discovery`, bound to workers. HTTP 409 means it already exists; inspect the existing tool instead of duplicating it. You can also use the generated `.local/tool.json` as the configuration reference under System > Tools. The HTTP tool timeout must remain above the adapter's 55-second bound (65 seconds in the generated definition).

The two export values must be supplied again when recreating the service. If omitted, it returns to disabled operation. To disable explicitly, export `SWARM_KALI_ENABLED=false` and repeat the Compose command without `--build`. Use the same two Compose files and profile for lifecycle commands. A missing scope is intentionally safe.

## Verify before an assessment

```bash
sudo docker compose -f docker-compose.yml -f docker-compose.kali.yml --profile internal-lab ps
sudo docker compose -f docker-compose.yml -f docker-compose.kali.yml --profile internal-lab exec kali-tools python3 -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/health').read().decode())"
```

Use SWARM's custom-tool test UI with a single known lab IP and a few selected ports. Parameters are `{"target":"192.168.50.10","ports":[80,443]}`. An authorized operation should return JSON with status, observed services and an evidence ID. Test wrong-token, outside-scope and disabled cases before giving an agent access. Those must fail without invoking Nmap. A reported service is an observation, not a verified vulnerability. Version-light probes send protocol traffic and can still affect fragile services.

The worker instructions for lab tasks should say: use `kali_service_discovery` for scoped TCP service discovery, request specific ports, keep evidence IDs in recorded facts, treat partial/errors as incomplete, and never infer a vulnerability solely from a service name.

## Security and operational limits

- No published adapter port, Docker socket, privileged mode, host network, or personal-directory mount. The service runs as UID 10001 with capabilities dropped, a read-only root and bounded temporary storage.
- The internal control network connects SWARM to the adapter. The separate egress network permits target access. This is NOT an egress firewall. Adapter scope is enforced in its request validation and does NOT constrain SWARM's built-in Bash/WebFetch or other tools. Enforce network boundaries separately.
- The token and custom-tool definition live in `.local`, excluded from Git and Docker build context. The parent is owner-only. The token file is readable by the container UID through a Compose secret mount. The generated tool JSON contains the token, and registration stores it in SWARM's database. Protect database backups. Never commit or paste these files.
- Only numeric RFC1918 IPv4 targets are accepted. No DNS, IPv6, ranges, or user-supplied flags. One job runs at a time. Slow clients have socket timeouts. Jobs have a hard 55-second process timeout and a 45-second Nmap host timeout.
- Evidence XML persists in the `kali_evidence` volume. It may contain sensitive banners. There is no automatic retention or quota: monitor and manage volume storage. A hard timeout does not publish a complete result. There is no automatic import of XML into SWARM's finding attachments in this version.
- The official Kali rolling base and apt packages are NOT pinned by default. Supply a reviewed image digest using build argument `KALI_IMAGE` and record tool versions before reproducible testing. Image and Nmap versions require your local build validation.
- No BloodHound, NetExec, Impacket or remote-session adapter is included yet. This first step verifies the integration boundary before expanding capabilities.

## Development verification

```bash
python3 -m unittest discover -s adapters/kali -p 'test_*.py' -v
```

Tests use a fake scanner and local HTTP server. They cover token checks, deny-by-default, scope and argument validation, concurrent job rejection, timeout recovery and evidence writing. They do not perform live scans. A Docker build and end-to-end SWARM registration must also be tested on the Ubuntu host.
