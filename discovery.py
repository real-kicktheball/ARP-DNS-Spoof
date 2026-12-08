"""Discover a connected Wi-Fi subnet and its observable clients."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
import re
import subprocess
import time
import xml.etree.ElementTree as ET
from typing import Callable


class DiscoveryError(RuntimeError):
    pass


@dataclass(frozen=True)
class Topology:
    interface: str
    gateway: str
    local_ipv4: str
    network: str


@dataclass
class Device:
    ipv4: str
    mac: str = ""
    ipv6: str = ""
    vendor: str = ""
    last_seen: float = 0.0
    source: str = ""
    selectable: bool = True

    @property
    def key(self) -> str:
        return self.ipv4 or self.ipv6


Runner = Callable[..., subprocess.CompletedProcess]


def _run(runner: Runner, argv: list[str]) -> str:
    try:
        return runner(argv, capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise DiscoveryError(f"command failed: {' '.join(argv)}: {exc}") from exc


def discover_topology(runner: Runner = subprocess.run) -> Topology:
    states = _run(runner, ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device", "status"])
    wifi = {
        fields[0]
        for line in states.splitlines()
        if (fields := line.split(":", 2)) and len(fields) == 3 and fields[1] == "wifi" and fields[2] == "connected"
    }
    if not wifi:
        raise DiscoveryError("no connected Wi-Fi interface")

    routes = json.loads(_run(runner, ["ip", "-j", "-4", "route", "show", "default"]))
    matching = [route for route in routes if route.get("dev") in wifi and route.get("gateway")]
    if not matching:
        raise DiscoveryError("no IPv4 gateway on connected Wi-Fi")
    route = min(matching, key=lambda item: item.get("metric", 0))
    interface = route["dev"]

    addresses = json.loads(_run(runner, ["ip", "-j", "-4", "addr", "show", "dev", interface]))
    candidates = [
        info
        for device in addresses
        for info in device.get("addr_info", [])
        if info.get("family") == "inet" and "local" in info and "prefixlen" in info
    ]
    if not candidates:
        raise DiscoveryError(f"no IPv4 address on {interface}")
    address = candidates[0]
    network = ipaddress.IPv4Interface(f"{address['local']}/{address['prefixlen']}").network
    gateway = ipaddress.IPv4Address(route["gateway"])
    if gateway not in network:
        raise DiscoveryError("Wi-Fi gateway is outside the local subnet")
    return Topology(interface, str(gateway), address["local"], str(network))


def scan_devices(topology: Topology, runner: Runner = subprocess.run,
                 known_ipv6: tuple[str, ...] = ()) -> list[Device]:
    network = ipaddress.IPv4Network(topology.network)
    xml = _run(runner, ["nmap", "-sn", "-n", "-oX", "-", topology.network])
    try:
        multicast = _run(runner, ["ping", "-6", "-I", topology.interface, "-c", "2", "-W", "1", "ff02::1"])
    except DiscoveryError:
        multicast = ""
    responding_ipv6 = {
        match.group(1).lower()
        for match in re.finditer(r"\bfrom (fe80::[0-9a-f:]+)(?:%[^:\s]+)?:", multicast, re.I)
    }
    for address in known_ipv6[:20]:
        try:
            parsed = ipaddress.IPv6Address(address)
            if not parsed.is_link_local or str(parsed) in responding_ipv6:
                continue
            reply = _run(runner, ["ping", "-6", "-I", topology.interface, "-c", "1", "-W", "2",
                                  f"{parsed}%{topology.interface}"])
            if re.search(rf"\bfrom {re.escape(str(parsed))}%{re.escape(topology.interface)}:", reply, re.I):
                responding_ipv6.add(str(parsed))
        except (ValueError, DiscoveryError):
            continue
    neighbors = json.loads(_run(runner, ["ip", "-j", "neigh", "show", "dev", topology.interface]))
    devices: dict[str, Device] = {}
    seen_at = time.time()

    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise DiscoveryError(f"invalid nmap output: {exc}") from exc
    for host in root.findall("host"):
        if host.find("status") is None or host.find("status").get("state") != "up":
            continue
        addresses = {item.get("addrtype"): item for item in host.findall("address")}
        ipv4 = addresses.get("ipv4")
        if ipv4 is None or ipv4.get("addr") is None:
            continue
        ip = ipv4.get("addr")
        if ipaddress.IPv4Address(ip) not in network:
            continue
        mac = addresses.get("mac")
        devices[ip] = Device(
            ipv4=ip,
            mac=(mac.get("addr", "").lower() if mac is not None else ""),
            vendor=(mac.get("vendor", "") if mac is not None else ""),
            last_seen=seen_at,
            source="scan",
        )

    for ip in (topology.gateway, topology.local_ipv4):
        device = devices.setdefault(ip, Device(ipv4=ip, last_seen=seen_at, source="local"))
        device.selectable = False

    ipv6_by_mac: dict[str, str] = {}
    for neighbor in neighbors:
        dst = neighbor.get("dst", "")
        mac = neighbor.get("lladdr", "").lower()
        if not mac:
            continue
        try:
            parsed = ipaddress.ip_address(dst)
        except ValueError:
            continue
        if isinstance(parsed, ipaddress.IPv4Address) and parsed in network:
            if dst in devices:
                devices[dst].mac = mac
        elif isinstance(parsed, ipaddress.IPv6Address) and parsed.is_link_local:
            ipv6_by_mac[mac] = dst

    for device in devices.values():
        if device.mac in ipv6_by_mac:
            device.ipv6 = ipv6_by_mac[device.mac]

    known_macs = {device.mac for device in devices.values() if device.mac}
    for neighbor in neighbors:
        address = neighbor.get("dst", "").lower()
        mac = neighbor.get("lladdr", "").lower()
        try:
            linklocal = ipaddress.IPv6Address(address).is_link_local
        except ValueError:
            linklocal = False
        if (linklocal and mac and mac not in known_macs and address not in responding_ipv6
                and "PERMANENT" not in neighbor.get("state", [])):
            try:
                reply = _run(runner, ["ping", "-6", "-I", topology.interface, "-c", "1", "-W", "2",
                                      f"{address}%{topology.interface}"])
                if re.search(rf"\bfrom {re.escape(address)}%{re.escape(topology.interface)}:", reply, re.I):
                    responding_ipv6.add(address)
            except DiscoveryError:
                pass
        if address in responding_ipv6 and mac and mac not in known_macs:
            devices[f"v6:{address}"] = Device(ipv4="", mac=mac, ipv6=address,
                                                last_seen=seen_at, source="ipv6-multicast")
            known_macs.add(mac)

    return sorted(devices.values(), key=lambda device: (not bool(device.ipv4),
                          ipaddress.IPv4Address(device.ipv4) if device.ipv4 else ipaddress.IPv6Address(device.ipv6)))
