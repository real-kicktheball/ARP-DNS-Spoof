"""Supervise web and DNS services without taking ownership of existing listeners."""

from __future__ import annotations

from pathlib import Path
import os
import getpass
import http.client
import signal
import ssl
import subprocess
import time
from typing import Callable

import psutil


PORTS = {"http80": 80, "https443": 443, "seeker8080": 8080, "dns5353": 5353}


def certificate_command(domain: str, cert: Path, key: Path) -> list[str]:
    return ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
            "-out", str(cert), "-days", "1", "-subj", f"/CN={domain}",
            "-addext", f"subjectAltName=DNS:{domain}"]


def dnsmasq_command(domain: str, local_ipv4: str, gateway: str, log_path: Path,
                    interface: str, user: str, local_ipv6: str = "") -> list[str]:
    command = ["dnsmasq", "--no-daemon", "--no-resolv", "--no-hosts", "--bind-interfaces",
            f"--interface={interface}", f"--user={user}", f"--group={user}",
            "--port=5353", f"--address=/{domain}/{local_ipv4}",
            f"--server={gateway}", "--log-queries", f"--log-facility={log_path}",
            "--cache-size=1000"]
    if local_ipv6:
        command.append(f"--address=/{domain}/{local_ipv6}")
    return command


def nginx_config(state_dir: Path, cert: Path, key: Path, ipv6: bool = False) -> str:
    state_dir = Path(state_dir).resolve()
    ipv6_http = "listen [::]:80;" if ipv6 else ""
    ipv6_https = "listen [::]:443 ssl;" if ipv6 else ""
    return f'''worker_processes 1;
pid {state_dir / "nginx.pid"};
error_log {state_dir / "nginx-error.log"} warn;
events {{ worker_connections 128; }}
http {{
    log_format lab '$remote_addr $status "$request"';
    access_log {state_dir / "web_access.log"} lab;
    client_body_temp_path {state_dir / "client_body"};
    proxy_temp_path {state_dir / "proxy_temp"};
    fastcgi_temp_path {state_dir / "fastcgi_temp"};
    uwsgi_temp_path {state_dir / "uwsgi_temp"};
    scgi_temp_path {state_dir / "scgi_temp"};
    server {{ listen 80; {ipv6_http} server_name _; return 301 https://$host$request_uri; }}
    server {{
        listen 443 ssl;
        {ipv6_https}
        server_name _;
        ssl_certificate {cert};
        ssl_certificate_key {key};
        location / {{
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_pass http://127.0.0.1:8080;
        }}
    }}
}}
'''


def port_is_open(port: int) -> bool:
    return any(item.status == psutil.CONN_LISTEN and item.laddr.port == port
               for item in psutil.net_connections(kind="inet"))


def find_existing_services() -> dict[str, str]:
    result = {}
    listeners = [item for item in psutil.net_connections(kind="inet")
                 if item.status == psutil.CONN_LISTEN]
    for name, port in PORTS.items():
        if any(item.laddr.port == port for item in listeners):
            owners = [item.pid for item in listeners if item.laddr.port == port and item.pid]
            result[name] = f"external pid {owners[0]}" if owners else "external listener"
    return result


def probe_service(name: str, domain: str, local_ipv4: str) -> bool:
    try:
        if name == "dns5353":
            for transport in ([], ["+tcp"]):
                result = subprocess.run(["dig", f"@{local_ipv4}", "-p", "5353", domain,
                                         "A", "+short", "+time=1", "+tries=1", *transport],
                                        capture_output=True, text=True, timeout=3)
                if result.returncode or local_ipv4 not in result.stdout.splitlines():
                    return False
            return True
        if name == "https443":
            connection = http.client.HTTPSConnection(local_ipv4, 443, timeout=1,
                                                       context=ssl._create_unverified_context())
        else:
            host = "127.0.0.1" if name == "seeker8080" else local_ipv4
            connection = http.client.HTTPConnection(host, PORTS[name], timeout=1)
        try:
            connection.request("GET", "/")
            response = connection.getresponse()
            if name == "http80" and response.status == 301:
                return response.getheader("Location", "").startswith("https://")
            return response.status == 200 and b'id="client-ip"' in response.read(4096)
        finally:
            connection.close()
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return False


class ServiceManager:
    def __init__(self, state_dir: Path, port_probe: Callable[[int], bool] = port_is_open,
                 spawn: Callable = subprocess.Popen, runner: Callable = subprocess.run,
                 identity_probe: Callable[[str, str, str], bool] = probe_service):
        self.state_dir = Path(state_dir)
        self.port_probe = port_probe
        self.spawn = spawn
        self.runner = runner
        self.identity_probe = identity_probe
        self.processes: dict[str, object] = {}
        self.external: set[str] = set()
        self.logs: dict[str, object] = {}

    def _launch(self, name: str, argv: list[str], cwd: Path | None = None) -> None:
        if self.port_probe(PORTS[name]):
            self.external.add(name)
            return
        log = self.state_dir / f"{name}.log"
        stream = log.open("ab", buffering=0)
        self.logs[name] = stream
        self.processes[name] = self.spawn(argv, cwd=cwd, stdout=stream, stderr=subprocess.STDOUT,
                                          stdin=subprocess.DEVNULL, start_new_session=True)

    def _await_ready(self, name: str, domain: str, local_ipv4: str) -> None:
        if name in self.external:
            if not self.identity_probe(name, domain, local_ipv4):
                raise RuntimeError(f"{name} port is owned by a different service")
            return
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            process = self.processes.get(name)
            if process is not None and process.poll() is not None:
                raise RuntimeError(f"{name} exited before it was ready")
            if self.identity_probe(name, domain, local_ipv4):
                return
            time.sleep(0.1)
        raise RuntimeError(f"{name} did not become ready")

    def start(self, domain: str, template: Path, local_ipv4: str, gateway: str,
              interface: str, ngrok: bool = False, local_ipv6: str = "") -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        template = Path(template).resolve()
        if not (template / "index.html").is_file():
            raise FileNotFoundError(template / "index.html")
        if os.path.exists("/proc/sys/net/ipv4/ip_unprivileged_port_start"):
            threshold = int(Path("/proc/sys/net/ipv4/ip_unprivileged_port_start").read_text().strip())
            if threshold > 80 and (not self.port_probe(80) or not self.port_probe(443)):
                raise PermissionError("Ports 80/443 require privilege on this host")
        self._launch("seeker8080", ["php", "-S", "127.0.0.1:8080", "-t", str(template)])
        self._await_ready("seeker8080", domain, local_ipv4)
        web_ports = (self.port_probe(80), self.port_probe(443))
        if web_ports == (True, True):
            self.external.update(("http80", "https443"))
        elif any(web_ports):
            raise RuntimeError("ports 80 and 443 must both be free or both serve this site")
        else:
            cert = self.state_dir / "cert.pem"
            key = self.state_dir / "key.pem"
            self.runner(certificate_command(domain, cert, key), check=True, capture_output=True)
            for name in ("client_body", "proxy_temp", "fastcgi_temp", "uwsgi_temp", "scgi_temp"):
                (self.state_dir / name).mkdir(exist_ok=True)
            config = self.state_dir / "nginx.conf"
            config.write_text(nginx_config(self.state_dir, cert, key, ipv6=bool(local_ipv6)))
            self.runner(["nginx", "-t", "-c", str(config), "-p", str(self.state_dir)],
                        check=True, capture_output=True)
            self._launch("https443", ["nginx", "-c", str(config), "-p", str(self.state_dir),
                                        "-g", "daemon off;"])
            self.processes["http80"] = self.processes["https443"]
        self._await_ready("http80", domain, local_ipv4)
        self._await_ready("https443", domain, local_ipv4)
        self._launch("dns5353", dnsmasq_command(domain, local_ipv4, gateway, self.state_dir / "dnsmasq.log", interface, getpass.getuser(), local_ipv6))
        self._await_ready("dns5353", domain, local_ipv4)
        if ngrok:
            raise NotImplementedError("ngrok managed launch is not configured")

    def status(self) -> dict[str, str]:
        result = {name: "stopped" for name in PORTS}
        for name in self.external:
            result[name] = "external"
        for name, process in self.processes.items():
            result[name] = "managed" if process is None or process.poll() is None else "exited"
        return result

    def health(self, domain: str, local_ipv4: str) -> str | None:
        for name in PORTS:
            if name not in self.external and name not in self.processes:
                continue
            process = self.processes.get(name)
            if process is not None and process.poll() is not None:
                return name
            if not self.identity_probe(name, domain, local_ipv4):
                return name
        return None

    def stop(self) -> None:
        seen = set()
        for process in reversed(list(self.processes.values())):
            if id(process) in seen:
                continue
            seen.add(id(process))
            if process is not None and process.poll() is None:
                try:
                    if isinstance(process, subprocess.Popen):
                        os.killpg(process.pid, signal.SIGTERM)
                    else:
                        process.terminate()
                except ProcessLookupError:
                    continue
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:
                        if isinstance(process, subprocess.Popen):
                            os.killpg(process.pid, signal.SIGKILL)
                        else:
                            process.kill()
                    except ProcessLookupError:
                        continue
                    process.wait(timeout=3)
        self.processes.clear()
        self.external.clear()
        for stream in self.logs.values():
            stream.close()
        self.logs.clear()
