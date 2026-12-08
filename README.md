# Hotspot Lab GUI

One screen for an **opt-in hotspot demonstration**. It detects the connected Wi-Fi gateway, scans IPv4 and responsive IPv6 neighbors, and lets the operator select more than one participant device. Only explicitly selected devices are passed to the privileged network helper.

## Run

```sh
cd hotspot-lab-gui
./launcher.sh
```

The GUI requests administrator authentication once when it opens. Check the gateway and observed device list, tick consenting participants in the **선택 / 상태** column (or use **전체 선택**), then press **공격**. Each row shows **공격 중** or **평시**. To change targets while running, change the checkboxes and press **공격** again; the network helper replaces the target set while the web and DNS services stay up. **중지** removes the rules and processes started by this GUI and restores the forwarding values it changed. Checked boxes remain checked so you can start again after stopping. Closing the GUI also stops its own session. If manual `arpspoof` or Bettercap is already running, Attack stays disabled to avoid duplicate spoofing; stop those manual tools and their rules before starting a managed session.

The page lives in this project's `site/nearyou` directory. It displays the visitor's IP and one **위치 공유하기** button. On load it records browser/device information; on button press it requests browser location permission. Results are written to `logs/events.jsonl` and summarized in the GUI with the visitor IP. A successful location result includes a clickable Google Maps link. The device row's **정보 보기** button becomes available when its OS/browser information arrives, even before location sharing; after location sharing, it also shows a link to that device's latest shared position. The original Seeker directory and `seeker.py` are not needed. The `test.com` certificate is temporary and self-signed, so clients may need to accept a browser warning. The GUI never installs trust certificates. Sleeping devices, client isolation, and encrypted DNS can limit the observed device list or the demonstration.

## Presentation view on another network

On startup, the GUI starts a separate **read-only** dashboard and asks the locally installed, configured `ngrok` agent for an HTTPS URL. Copy the URL from the GUI's **발표용 화면** row to the presentation computer. The browser asks for HTTP Basic authentication: username `presenter`, password shown beside the URL in the Kali GUI in a readable `xxxx-xxxx-xxxx` format. The dashboard updates every two seconds and shows the device table, status, log, device information, and the last shared location's Google Maps link. After location sharing, a map link appears directly in the device row and an already open device information dialog updates automatically. It cannot select devices or start/stop spoofing. The assigned ngrok dev domain stays the same when the same account restarts the app, but the site is reachable only while the GUI is running. Closing the GUI stops the dashboard and ngrok process; the password changes on the next launch.

`ngrok` must be installed and signed in once on the Kali machine for external access. Its account token stays in ngrok's local configuration and is not included in this repository. If ngrok is unavailable, the local demonstration GUI still runs and shows the connection error in its log. Share the dashboard URL and password only with the presenter because it contains participant IP, device, and shared location data.

The presentation view shows locations shared during the current app session. After restarting the GUI, participants must share again; older log records are not assigned to newly discovered devices because hotspot IP addresses can be reused.

## Status meanings

- **DNS 관측**: a DNS answer for `test.com` to that device appeared in a dnsmasq log.
- **웹 접속**: a successful page request from that device appeared in the web access log.
- **위치 공유**: that device submitted coordinates through the web page.

An observed DNS reply alone does not prove the page opened.

The GUI uses per-device firewall rules. It saves forwarding settings before changing them, removes only its own rules, and stops its own processes on Stop or window close. Changes made outside the GUI before Attack are outside that snapshot.

IPv6-only devices appear as **IPv6 전용** when they answer multicast or a direct probe. If the Wi-Fi profile has IPv6 disabled, scanning enables it temporarily; Stop or window close restores the previous disabled state. Recently observed link-local IPv6 addresses are kept for one hour and actively rechecked, so disconnected devices are not shown as live. A sleeping phone may need its screen woken before it responds. For an IPv6-only participant, the tool serves an AAAA record and HTTPS over the Kali machine's global IPv6 address.

When Wi-Fi provides no usable IPv6 address to the Kali machine, selected devices that also have IPv4 use IPv4 only. IPv6-only participants need a network-provided IPv6 prefix; a link-local address alone cannot serve the demo page through a domain name.

## Dependencies

Python 3 with PyQt5, psutil, and Scapy, plus `nmcli`, `ip`, `nmap`, `pkexec`, `arpspoof`, `iptables`, `ip6tables`, `dnsmasq`, `php`, `nginx`, `openssl`, and `dig`. External presentation view additionally requires a configured `ngrok` CLI.
