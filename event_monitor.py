"""Turn lab and Seeker files into concise operator events."""

from __future__ import annotations

from dataclasses import dataclass
import json
import math
from pathlib import Path
import re
from typing import Iterable
from urllib.parse import urlencode

from discovery import Device


@dataclass(frozen=True)
class Event:
    kind: str
    ipv4: str
    message: str
    payload: dict | None = None


def google_maps_url(latitude: object, longitude: object) -> str:
    try:
        lat = float(str(latitude).split()[0])
        lon = float(str(longitude).split()[0])
    except (ValueError, IndexError):
        return ""
    if not math.isfinite(lat) or not math.isfinite(lon) or not -90 <= lat <= 90 or not -180 <= lon <= 180:
        return ""
    return "https://www.google.com/maps/search/?" + urlencode({"api": "1", "query": f"{lat},{lon}"})


class SeekerEventReader:
    def __init__(self, logs_dir: Path):
        self.logs_dir = Path(logs_dir)
        self.path = self.logs_dir / "events.jsonl"
        self.position = self.path.stat().st_size if self.path.exists() else 0

    def poll(self) -> list[Event]:
        try:
            if self.path.stat().st_size < self.position:
                self.position = 0
            with self.path.open() as stream:
                stream.seek(self.position)
                lines = stream.readlines()
                self.position = stream.tell()
        except OSError:
            return []
        messages = []
        for line in lines:
            try:
                data = json.loads(line)
            except ValueError:
                continue
            source = data.get("ip") or "IP 확인 불가"
            if data.get("kind") == "info":
                fields = [("OS", "os"), ("플랫폼", "platform"), ("브라우저", "browser"),
                          ("CPU 코어", "cores"), ("RAM", "ram"), ("GPU", "render"),
                          ("해상도", "wd")]
                details = [f"{label}: {str(data[key])}" for label, key in fields if data.get(key)]
                if data.get("wd") and data.get("ht"):
                    details[-1] += f" × {data['ht']}"
                if details:
                    messages.append(Event("seeker_info", source, f"Seeker 기기 정보 수신: {source}\n" + "\n".join(details), data))
            elif data.get("status") == "success":
                fields = [("위도", "lat"), ("경도", "lon"), ("정확도", "acc"),
                          ("고도", "alt"), ("방향", "dir"), ("속도", "spd")]
                details = [f"{label}: {str(data[key])}" for label, key in fields if data.get(key)]
                url = google_maps_url(data.get("lat"), data.get("lon"))
                if url:
                    details.append("Google 지도: " + url)
                messages.append(Event("seeker_location", source, f"Seeker 위치 수신 성공: {source}\n" + "\n".join(details), data))
            elif data.get("kind") == "location":
                messages.append(Event("seeker_location_error", source,
                                      f"Seeker 위치 수신 실패: {source} — " + str(data.get("error", "알 수 없는 오류")), data))
        return messages


class EventMonitor:
    DNS_QUERY = re.compile(r"dnsmasq\[(\d+)\]: query\[(?:A|AAAA)\] ([^ ]+) from ([^ ]+)")
    DNS_ANSWER = re.compile(r"dnsmasq\[(\d+)\]: config ([^ ]+) is ([^ ]+)")
    PHP_WEB = re.compile(r"\] ([0-9A-Fa-f:.]+):\d+ \[200\]: GET /(?:\s|$)")
    NGINX_WEB = re.compile(r'^([0-9A-Fa-f:.]+) 200 "GET / HTTP/')
    SOCAT_ACCEPT = re.compile(r"socat\[(\d+)\].*accepting connection from AF=2 ([0-9.]+):")
    SOCAT_FORK = re.compile(r"socat\[(\d+)\].*forked off child process (\d+)")
    SOCAT_READY = re.compile(r"socat\[(\d+)\].*starting data transfer loop")

    def __init__(self, state_dir: Path, logs_dir: Path):
        self.state_dir = Path(state_dir)
        self.logs_dir = Path(logs_dir)
        watched = (self.state_dir / "dnsmasq.log", self.logs_dir / "dnsmasq5353.log",
                   self.state_dir / "http80.log", self.state_dir / "seeker8080.log",
                   self.logs_dir / "php80.log", self.state_dir / "https443.log",
                   self.state_dir / "web_access.log")
        self.positions: dict[Path, int] = {path: path.stat().st_size for path in watched if path.exists()}
        self.pending_dns: dict[str, str] = {}
        self.pending_socat: dict[str, str] = {}
        self.socat_children: dict[str, str] = {}
        self.reported_dns: set[str] = set()
        self.reported_web: set[str] = set()
        self.seeker = SeekerEventReader(logs_dir)

    def reset_session(self) -> None:
        self.reported_dns.clear()
        self.reported_web.clear()
        self.pending_dns.clear()

    def _lines(self, path: Path) -> Iterable[str]:
        try:
            size = path.stat().st_size
            if path not in self.positions:
                self.positions[path] = 0
            position = self.positions[path]
            if size < position:
                position = 0
            with path.open(errors="replace") as stream:
                stream.seek(position)
                content = stream.read()
                self.positions[path] = stream.tell()
            return content.splitlines()
        except OSError:
            return []

    def poll(self, devices: list[Device], domain: str, local_ipv4: str,
             local_ipv6: str = "", aliases: dict[str, str] | None = None) -> list[Event]:
        by_source = {address: device.key for device in devices if device.selectable
                     for address in (device.ipv4, device.ipv6) if address}
        by_source.update(aliases or {})
        events: list[Event] = []
        for path in (self.state_dir / "dnsmasq.log", self.logs_dir / "dnsmasq5353.log"):
            for line in self._lines(path):
                query = self.DNS_QUERY.search(line)
                if query:
                    pid, name, source = query.groups()
                    source = source.split("%", 1)[0]
                    self.pending_dns[pid] = by_source.get(source, "") if name.rstrip(".") == domain else ""
                    continue
                answer = self.DNS_ANSWER.search(line)
                if answer:
                    pid, name, address = answer.groups()
                    ipv4 = self.pending_dns.pop(pid, "")
                    if ipv4 and name.rstrip(".") == domain and address in (local_ipv4, local_ipv6) and ipv4 not in self.reported_dns:
                        self.reported_dns.add(ipv4)
                        events.append(Event("dns", ipv4, f"DNS 응답 성공: {ipv4} → {local_ipv4}"))
        for path in (self.state_dir / "http80.log", self.state_dir / "seeker8080.log",
                     self.logs_dir / "php80.log", self.state_dir / "https443.log",
                     self.state_dir / "web_access.log"):
            for line in self._lines(path):
                php = self.PHP_WEB.search(line)
                nginx = self.NGINX_WEB.search(line)
                if php or nginx:
                    source = (php or nginx).group(1)
                    ipv4 = by_source.get(source, "")
                    if ipv4 and ipv4 not in self.reported_web:
                        self.reported_web.add(ipv4)
                        events.append(Event("web", ipv4, f"웹 접속 성공: {ipv4}"))
                accept = self.SOCAT_ACCEPT.search(line)
                if accept:
                    self.pending_socat[accept.group(1)] = accept.group(2)
                fork = self.SOCAT_FORK.search(line)
                if fork:
                    self.socat_children[fork.group(2)] = self.pending_socat.pop(fork.group(1), "")
                ready = self.SOCAT_READY.search(line)
                if ready:
                    source = self.socat_children.pop(ready.group(1), "")
                    ipv4 = by_source.get(source, "")
                    if ipv4 and ipv4 not in self.reported_web:
                        self.reported_web.add(ipv4)
                        events.append(Event("web", ipv4, f"웹 접속 성공: {ipv4}"))
        events.extend(self.seeker.poll())
        return events
