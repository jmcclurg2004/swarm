"""Single-host TCP service discovery for an explicitly scoped lab."""
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import uuid
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from netexec_tool import enumerate_smb, validate_request
from network_tools import OPERATIONS, run_operation, validate_operation
from advanced_tools import DESCRIPTIONS, run_advanced, validate_advanced

MAX_BODY = 4096
MAX_XML = 1024 * 1024
PRIVATE = tuple(ipaddress.ip_network(s) for s in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def scope_networks(raw):
    nets = tuple(ipaddress.ip_network(s.strip(), strict=True)
                 for s in raw.split(",") if s.strip())
    if any(n.version != 4 or not any(n.subnet_of(p) for p in PRIVATE) for n in nets):
        raise ValueError("scope must contain explicit RFC1918 IPv4 networks")
    return nets


def validate(body, nets):
    if not isinstance(body, dict) or set(body) - {"operation", "target", "ports"}:
        raise ValueError("invalid request fields")
    if body.get("operation") != "service_discovery":
        raise ValueError("unsupported operation")
    target = ipaddress.ip_address(body.get("target", ""))
    if target.version != 4 or not any(target in net for net in nets):
        raise ValueError("target outside configured lab scope")
    if target.is_multicast or target.is_unspecified or target.is_loopback:
        raise ValueError("invalid target")
    ports = body.get("ports")
    if (not isinstance(ports, list) or not 1 <= len(ports) <= 32 or
            any(type(p) is not int or not 1 <= p <= 65535 for p in ports)):
        raise ValueError("provide 1 to 32 TCP ports, each between 1 and 65535")
    return str(target), sorted(set(ports))


def discover(target, ports, evidence_dir, runner=subprocess.run):
    job_id = str(uuid.uuid4())
    with tempfile.TemporaryDirectory(prefix="swarm-scan-") as tmp:
        xml = Path(tmp) / "scan.xml"
        # No shell, user flags, NSE scripts, OS detection, or host-range expansion.
        args = ["nmap", "-sT", "-sV", "--version-light", "-n", "-Pn",
                "--max-retries", "1", "--host-timeout", "45s", "-p",
                ",".join(map(str, ports)), "-oX", str(xml), target]
        completed = runner(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=55, check=False)
        if completed.returncode != 0:
            raise RuntimeError("scanner returned an error")
        if not xml.exists() or xml.stat().st_size > MAX_XML:
            raise RuntimeError("scanner output missing or too large")
        raw = xml.read_bytes()
        # Nmap writes a benign external DOCTYPE. Reject entities; ElementTree does
        # not fetch the external DTD. Only local scanner-generated XML is parsed.
        if b"<!ENTITY" in raw:
            raise RuntimeError("unexpected scanner XML entities")
        root = ET.fromstring(raw)
        timed_out = root.find("runstats/finished")
        status = "completed"
        if any(h.get("timedout") == "true" for h in root.findall("host")):
            status = "partial"
        if timed_out is not None and timed_out.get("exit") == "error":
            status = "partial"
        services = []
        for port in root.findall("host/ports/port"):
            service = port.find("service")
            state = port.find("state")
            services.append({"port": int(port.get("portid")),
                             "protocol": port.get("protocol"),
                             "state": state.get("state") if state is not None else "unknown",
                             "service": service.get("name", "unknown") if service is not None else "unknown"})
        evidence_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        dest = evidence_dir / (job_id + ".xml")
        with dest.open("xb") as f:
            f.write(raw)
        os.chmod(dest, 0o600)
        return {"status": status, "target": target, "ports": ports,
                "services": services, "evidence_id": job_id,
                "evidence_sha256": hashlib.sha256(raw).hexdigest()}


def make_handler(token, nets, evidence_dir, enabled=False, scanner=discover, smb_scanner=enumerate_smb, network_scanner=run_operation, advanced_scanner=run_advanced):
    busy = threading.BoundedSemaphore(1)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass  # Never log authorization headers or request bodies.

        def setup(self):
            super().setup()
            self.connection.settimeout(10)

        def reply(self, code, payload):
            data = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path != "/health":
                return self.reply(404, {"error": "not found"})
            self.reply(200, {"status": "ok", "execution_enabled": enabled and bool(nets),
                              "operations": ["service_discovery", "smb_host_info", "smb_shares", *OPERATIONS, *DESCRIPTIONS]})

        def do_POST(self):
            if self.path != "/run":
                return self.reply(404, {"error": "not found"})
            supplied = self.headers.get("Authorization", "")
            if not hmac.compare_digest(supplied.encode(), ("Bearer " + token).encode()):
                return self.reply(401, {"error": "unauthorized"})
            if not enabled or not nets:
                return self.reply(403, {"error": "execution disabled; configure explicit lab scope"})
            if self.headers.get("Transfer-Encoding"):
                return self.reply(400, {"error": "chunked requests not supported"})
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= MAX_BODY:
                    return self.reply(413, {"error": "request too large or empty"})
                body = json.loads(self.rfile.read(size))
                if isinstance(body, dict) and body.get("operation") in ("smb_host_info", "smb_shares"):
                    operation, target, profile = validate_request(body, nets)
                    job = lambda: smb_scanner(operation, target, profile, evidence_dir)
                elif isinstance(body, dict) and body.get("operation") in OPERATIONS:
                    request = validate_operation(body, nets)
                    job = lambda: network_scanner(request, evidence_dir)
                elif isinstance(body, dict) and body.get("operation") in DESCRIPTIONS:
                    request = validate_advanced(body, nets)
                    job = lambda: advanced_scanner(request, evidence_dir)
                else:
                    target, ports = validate(body, nets)
                    job = lambda: scanner(target, ports, evidence_dir)
            except (ValueError, TypeError):
                return self.reply(400, {"error": "invalid operation, lab target or TCP ports"})
            if not busy.acquire(blocking=False):
                return self.reply(429, {"error": "one scan already running"})
            try:
                self.reply(200, job())
            except subprocess.TimeoutExpired:
                self.reply(504, {"error": "scanner timed out; results incomplete"})
            except (RuntimeError, ValueError, OSError, ET.ParseError):
                self.reply(502, {"error": "scanner failed; no complete result"})
            finally:
                busy.release()
    return Handler


if __name__ == "__main__":
    token = Path(os.environ.get("SWARM_KALI_TOKEN_FILE", "/run/secrets/adapter_token")).read_text().strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token):
        raise SystemExit("adapter token must be 32-128 URL-safe characters")
    nets = scope_networks(os.environ.get("SWARM_KALI_SCOPE", ""))
    handler = make_handler(token, nets, Path("/evidence"),
                           os.environ.get("SWARM_KALI_ENABLED") == "true")
    ThreadingHTTPServer(("0.0.0.0", 8080), handler).serve_forever()
