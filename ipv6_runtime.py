"""Temporary IPv6 enablement for Wi-Fi profiles that disable it."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import time
from typing import Callable


class Ipv6Lease:
    def __init__(self, runner: Callable = subprocess.run,
                 disabled_probe: Callable[[str], bool] | None = None):
        self.runner = runner
        self.disabled_probe = disabled_probe or (
            lambda iface: Path(f"/proc/sys/net/ipv6/conf/{iface}/disable_ipv6").read_text().strip() == "1"
        )
        self.interface = ""
        self.changed = False

    def ensure_enabled(self, interface: str) -> str:
        if self.changed and self.interface != interface:
            self.restore()
        if self.disabled_probe(interface):
            self.runner(["nmcli", "device", "modify", interface, "ipv6.method", "auto"],
                        check=True, capture_output=True, text=True)
            self.interface = interface
            self.changed = True
        deadline = time.monotonic() + 12
        while True:
            result = self.runner(["ip", "-j", "-6", "addr", "show", "dev", interface],
                                 check=True, capture_output=True, text=True)
            for device in json.loads(result.stdout):
                for address in device.get("addr_info", []):
                    if (address.get("family") == "inet6" and address.get("scope") == "global"
                            and not address.get("tentative")):
                        return address["local"]
            if time.monotonic() >= deadline:
                break
            time.sleep(0.2)
        return ""

    def restore(self) -> None:
        if self.changed:
            self.runner(["nmcli", "device", "modify", self.interface, "ipv6.method", "disabled"],
                        check=True, capture_output=True, text=True)
            self.changed = False
            self.interface = ""
