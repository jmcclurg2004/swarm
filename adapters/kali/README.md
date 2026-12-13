# Kali lab adapter (initial integration)

[한국어](README.ko.md) / [简体中文](README.zh-Hans.md) / [繁體中文](README.zh-Hant.md) / [日本語](README.ja.md) / [Español](README.es.md)

This opt-in prototype adds TCP service discovery, NetExec SMB host identification and authenticated SMB share enumeration for one explicitly allowed private IPv4 address. TCP discovery accepts 1–32 ports. It runs Nmap connect scans with light service detection. It does not run arbitrary commands, password guessing, credential dumping, remote execution, exploits, NSE scripts, or subnet sweeps. Use only in an isolated local test lab, consistent with the repository's usage statement.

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

`register.py` asks for the SWARM login password interactively and calls the local login and custom-tool APIs. No password is saved. The existing login identifier is ARTEX. Registration creates missing tools and skips HTTP 409 conflicts without overwriting existing assignments. `kali_service_discovery` binds to workers. New NetExec tools bind to worker, auto and mainagent so tasks and applicable chat roles can use them. Start a fresh conversation after registration. You can also use the generated `.local/tool.json` as the configuration reference under System > Tools. The HTTP tool timeout must remain above the adapter's 55-second bound (65 seconds in the generated definition).

The two export values must be supplied again when recreating the service. If omitted, it returns to disabled operation. To disable explicitly, export `SWARM_KALI_ENABLED=false` and repeat the Compose command without `--build`. Use the same two Compose files and profile for lifecycle commands. A missing scope is intentionally safe.

## Verify before an assessment

```bash
sudo docker compose -f docker-compose.yml -f docker-compose.kali.yml --profile internal-lab ps
sudo docker compose -f docker-compose.yml -f docker-compose.kali.yml --profile internal-lab exec kali-tools python3 -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/health').read().decode())"
```

Use SWARM's custom-tool test UI with a single known lab IP and a few selected ports. Parameters are `{"target":"192.168.50.10","ports":[80,443]}`. An authorized operation should return JSON with status, observed services and an evidence ID. Test wrong-token, outside-scope and disabled cases before giving an agent access. Those must fail without invoking Nmap. A reported service is an observation, not a verified vulnerability. Version-light probes send protocol traffic and can still affect fragile services.

The worker instructions for Nmap lab tasks should say: use `kali_service_discovery` for scoped TCP service discovery, request specific ports, keep evidence IDs in recorded facts, treat partial/errors as incomplete, and never infer a vulnerability solely from a service name.


## NetExec upgrade for an existing installation

After pulling or merging the updated adapter branch into your existing SWARM checkout:

```bash
python3 adapters/kali/configure.py
# Optional, required only for authenticated share enumeration:
python3 adapters/kali/credentials.py
export SWARM_KALI_SCOPE=192.168.50.0/24
export SWARM_KALI_ENABLED=true
sudo --preserve-env=SWARM_KALI_SCOPE,SWARM_KALI_ENABLED docker compose -f docker-compose.yml -f docker-compose.kali.yml --profile internal-lab up -d --build --force-recreate kali-tools
python3 adapters/kali/register.py
```

Use your actual isolated lab scope. This rebuilds the existing Kali service and preserves SWARM, PostgreSQL and the evidence volume. `configure.py` preserves the existing token and credentials, writes the new tool definitions and initializes an empty credentials file if needed. An empty credentials file permits host identification but denies authenticated share operations. `credentials.py` prompts locally for a profile alias, username, domain or local-auth mode, and password. It replaces the local JSON atomically. Recreate Kali after each credential edit to refresh the secret mount. The file is readable through the container secret mount and resides under an owner-only parent on the host. Keep it out of chat and Git.

| SWARM tool | Parameters | Capability |
| --- | --- | --- |
| `kali_smb_host_info` | `target` | NetExec SMB host metadata without supplied credentials |
| `kali_smb_shares` | `target`, `credential_profile` | Share enumeration with one locally stored account, skipping file write checks |

Examples for an individual lab machine: `{"target":"192.168.50.10"}` and `{"target":"192.168.50.10","credential_profile":"labuser"}`. Use those tools by name in a new task or a new conversation assigned to one of their bound agents. Do not put account passwords in SWARM tool arguments. Profile aliases are the only credential reference accepted by the adapter.

The image detects the installed share-check interface at build time: NetExec 1.5.1 uses `--no-write-check`, while newer packages may default to ACL checks and offer opt-in `--file-write-check`. The adapter never enables file write checks and fails closed for unknown interfaces. The image installs the official Kali `netexec` package. The package and dependencies are not independently audited or pinned by this change.

NetExec may print authentication details and write credentials to its local database. Each job gets a private temporary HOME/config/cache, credential files and captured output. The adapter redacts authentication lines/passwords before returning or persisting results and deletes that temporary directory. Passwords do not appear in process arguments, but privileged host/container users can still inspect process files or memory. Treat saved results as sensitive. No credential strings enter SWARM's model parameters.

A successful process exit does not establish successful authentication: inspect the returned observations. Wrong credentials can trigger account lockout. Submit a known lab account once and do not automatically retry failures. NetExec output is text, with evidence ID and checksum, rather than a stable parsed share schema. Output is capped at 128 KiB. Timeouts and truncation return partial status. There is no remote shell or credential dumping operation.

To check installation without contacting targets:

```bash
sudo docker compose -f docker-compose.yml -f docker-compose.kali.yml --profile internal-lab exec kali-tools nxc --version
```

These features still require a real container build and lab smoke test. Unit tests use a fake NetExec runner and do not prove end-to-end execution.


## Multiple-tool bundle

The image installs Nmap, NetExec, SMBClient/RPCClient, LDAP utilities, OpenSSL and cURL from Kali packages. Eight named operations are available after running `configure.py`, rebuilding Kali and rerunning `register.py`:

| Tool key | Executable | Operation |
| --- | --- | --- |
| `kali_service_discovery` | nmap | TCP service discovery |
| `kali_smb_host_info` | nxc | SMB host metadata |
| `kali_smb_shares` | nxc | Authenticated share enumeration with a local profile |
| `kali_smbclient_shares` | smbclient | Anonymous share listing, SMB2 or later |
| `kali_rpc_host_info` | rpcclient | Anonymous `srvinfo` query |
| `kali_ldap_rootdse` | ldapsearch | Anonymous base-scope RootDSE metadata on TCP 389 |
| `kali_tls_certificate` | openssl | Offered certificate and TLS handshake, without SNI |
| `kali_http_headers` | curl | Root-path HEAD request, without redirects |

New operations bind to worker, auto and mainagent. Registration skips existing definitions without modifying agent assignments. Start a new conversation after registration. SMBClient and RPCClient operations are anonymous; an access-denied result is expected on many hosts. Use the NetExec share operation for the locally configured authenticated account. No operation accepts free-form commands or client flags.

All requests require a single permitted IPv4 `target`. TLS additionally requires integer `port`; HTTP requires integer `port` and `scheme` (`http` or `https`). Other operations reject those extra fields. Examples: `{"target":"192.168.50.10"}`, `{"target":"192.168.50.10","port":443}`, `{"target":"192.168.50.10","port":80,"scheme":"http"}`.

The new tools have 30-second process limits and 128 KiB output limits, use temporary HOME/config/cache, and return text observations, exit code, status and evidence ID/checksum. Referrals and HTTP redirects are not followed. LDAP reads only selected RootDSE fields, not the directory tree or credentials. TLS inspection connects by IP and does not validate a requested hostname or establish certificate trust. cURL uses normal certificate verification: private/self-signed HTTPS may fail. These are lightweight checks, not full TLS auditing or directory assessment.

The adapter `/health` response lists supported operations. Image build checks that all seven executables exist. Verify on Ubuntu after rebuilding, since automated tests substitute tool processes and cannot prove installed binary compatibility:

```bash
sudo docker compose -f docker-compose.yml -f docker-compose.kali.yml --profile internal-lab exec kali-tools python3 -c "import shutil; print({name:shutil.which(name) for name in ['nmap','nxc','smbclient','rpcclient','ldapsearch','openssl','curl']})"
```

## Security and operational limits

- No published adapter port, Docker socket, privileged mode, host network, or personal-directory mount. The service runs as UID 10001 with capabilities dropped, a read-only root and bounded temporary storage.
- The internal control network connects SWARM to the adapter. The separate egress network permits target access. This is NOT an egress firewall. Adapter scope is enforced in its request validation and does NOT constrain SWARM's built-in Bash/WebFetch or other tools. Enforce network boundaries separately.
- The token and custom-tool definition live in `.local`, excluded from Git and Docker build context. The parent is owner-only. The token file is readable by the container UID through a Compose secret mount. The generated tool JSON contains the token, and registration stores it in SWARM's database. Protect database backups. Never commit or paste these files.
- Only numeric RFC1918 IPv4 targets are accepted. No DNS, IPv6, ranges, or user-supplied flags. One job runs at a time. Slow clients have socket timeouts. Jobs have a hard 55-second process timeout and a 45-second Nmap host timeout. NetExec also has a 55-second process timeout.
- Evidence XML persists in the `kali_evidence` volume. It may contain sensitive banners. There is no automatic retention or quota: monitor and manage volume storage. A hard timeout does not publish a complete result. There is no automatic import of XML into SWARM's finding attachments in this version.
- The official Kali rolling base and apt packages are NOT pinned by default. Supply a reviewed image digest using build argument `KALI_IMAGE` and record tool versions before reproducible testing. Image and Nmap versions require your local build validation.
- NetExec is installed with its packaged dependencies. Only the two fixed SMB operations are exposed. BloodHound analysis, LDAP workflows, remote execution and credential dumping are not exposed.

## Development verification

```bash
python3 -m unittest discover -s adapters/kali -p 'test_*.py' -v
```

Tests use a fake scanner and local HTTP server. They cover token checks, deny-by-default, scope and argument validation, concurrent job rejection, timeout recovery and evidence writing. They do not perform live scans. A Docker build and end-to-end SWARM registration must also be tested on the Ubuntu host.
