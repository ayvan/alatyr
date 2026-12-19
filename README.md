<div align="center">

# Alatyr

**Smart routing on your own server: every connection goes through the VPN or directly, by your rules**

[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-555)](#autostart)
[![Protocols](https://img.shields.io/badge/protocols-AmneziaWG%20%7C%20WireGuard%20%7C%20OpenConnect-6f42c1)](#clients)

**English** · [Русский](README.ru.md)

</div>

---

Alatyr is smart routing on your own server, for example a home computer with a
public (white) IP address. Your devices connect to it over VPN, and for every
connection Alatyr decides where it goes: directly from the server's IP or
through an upstream VPN, based on domain and subnet lists. Devices don't need
to know anything about the rules: everything is decided in one place.

A single executable. It connects to your AmneziaWG server and accepts users
itself (AmneziaWG 1.0, 2.0, 3.1, plain WireGuard and OpenConnect).

```
                                           ┌─► AWG (vpn.conf) ──► your VPN server ──► internet   (sites from the lists)
phone/router ─AWG/WG/OpenConnect─► Alatyr  ┤
                                           └─► directly from this machine's IP ──► internet     (everything else)
```

- Changes nothing in the system (no TUN, routes or DNS), no administrator rights needed.
- Everything is configured in the web UI: users, `.conf` files, `vpn://` links, QR codes, routing.
- All data lives in one file, `alatyr-data.json`.

## Quick start

1. Put your VPN server config `vpn.conf` and `config.yaml` next to the binary.
2. Run:
   ```sh
   ./alatyr --config config.yaml          # macOS / Linux  (or ./run.sh)
   alatyr.exe --config config.yaml        # Windows        (or run.bat)
   ```
3. Open `http://<this-machine-IP>:8080/`, set the admin password, the public
   address and the protocol ports.
4. "New user" → name → protocol → "Create". A window opens with a QR code, a
   `vpn://` link and a "Download .conf" button.
5. Allow the chosen UDP ports in the firewall (and TCP `8080` if you open the
   web UI from another machine).

## Clients

| Protocol      | App                                                                 |
|---------------|---------------------------------------------------------------------|
| AmneziaWG 1.0 | any AmneziaWG / AmneziaVPN                                          |
| AmneziaWG 2.0 | AmneziaWG / AmneziaVPN with 2.0 support                             |
| AmneziaWG 3.1 | recent AmneziaWG / AmneziaVPN (3.x)                                 |
| WireGuard     | the official WireGuard app, routers (Keenetic, MikroTik, OpenWrt)   |
| OpenConnect   | OpenConnect / Cisco AnyConnect, routers with an OpenConnect client  |

Add the `.conf` file or the "config" QR to the app via "from file / QR". The
`vpn://` link goes into AmneziaVPN: "Add" → "Insert key" (there is no link for
WireGuard).

WireGuard is off by default: it has no obfuscation and is easy for DPI to
block. Turn it on with the checkbox in "Connection settings".

### OpenConnect

Also off by default. The Cisco AnyConnect protocol, as in `ocserv`: login and
control go over TLS on **TCP**, data goes over DTLS on **UDP** with the same
port number (forward and open both). Clients without DTLS, or where UDP does
not get through, work over TLS, but slower: everything shares one TCP
connection and latency grows under load. There is no config file: the
"Connection" window shows the server `https://<address>:<port>`, the login,
the password and the server certificate fingerprint `pin-sha256:…`.

The certificate is self-signed; Alatyr creates it itself. The client asks once
whether to trust it; compare the fingerprint. Command-line client:

```sh
openconnect --protocol=anyconnect --user=<login> --servercert=pin-sha256:… https://<address>:<port>
```

If a client (a router, for example) does not accept a self-signed
certificate, set your own certificate for a domain in `config.yaml`:
`openconnect_cert` and `openconnect_key` (PEM, e.g. from Let's Encrypt).

## Ports and router forwarding

```
client ──UDP──► <router public IP>:<external port> ──forward──► <this machine's LAN IP>:<internal port> ──► alatyr
```

- **Internal port**: the port Alatyr listens on. UDP; OpenConnect uses TCP and UDP with one number.
- **External port**: the port on the router; it goes into the configs' `Endpoint`. Empty = same as internal.
- **Public address**: the router's public IP or domain (DDNS). The "Detect my
  public IP" button fills it in. While the field is empty, configs get the
  address of the web page, and such a config will not work from the internet.

A ready table of router rules is in the "Port forwarding on the router" card.

**UPnP.** With the "Open the ports on the router automatically (UPnP)" checkbox,
Alatyr forwards the enabled protocols' ports on the router itself and closes
them when a protocol is turned off (UPnP must be on in the router). Even
without the checkbox, the card shows the router's WAN address and warns when
the router is behind the ISP's NAT (CGNAT), where forwarding cannot work.

The web UI is available in English and Russian (switch in the top right corner).

- Forward the protocols' UDP ports (TCP and UDP for OpenConnect); do not expose the web UI (TCP 8080) to the internet.
- Reserve the machine's LAN IP in the router (DHCP reservation).
- If the IP in the router's WAN settings differs from the public one, or is in
  10.x / 100.64–127.x / 172.16–31.x / 192.168.x, your ISP uses CGNAT and
  forwarding will not work: you need a public IP.
- After changing the public address or a port, users of that protocol need new configs.

## Routing

The "Routing" card in the web UI. Changes apply on the fly; open connections
are not dropped.

| Mode | What happens |
|---|---|
| Lists → VPN, everything else directly (default) | matches of the subscriptions and "My additions" go to the VPN, the rest goes directly |
| Everything via VPN, except exceptions | only "My exceptions" and subscriptions with the "direct" action go directly |
| Everything via VPN, no rules | rules are not applied; the fastest |

Priority: "My exceptions" and "My additions" → subscriptions ("via VPN" wins
over "direct") → the default mode.

**Subscriptions.** Presets are on: sites blocked in Russia (itdoginfo),
Telegram subnets, gfwlist. Optional: YouTube, antifilter (the whole registry,
~300 MB of memory). Any URL can be added: the format (domain lists, subnets,
hosts, ABP/gfwlist and others) is detected automatically. Updates run on a
button press or automatically every N hours.

Sites are recognised by DNS, SNI/Host and QUIC, so the rules work even when a
browser uses its own DoH. The "Check and connection log" card shows the
routing decision, sends an HTTP(S) GET along the chosen route and checks ICMP
through the VPN. A page request shows the HTTP status, the time and the route
of every connection, including redirects.

The "Upstream" card shows the handshake and internet access through the VPN.
After the handshake Alatyr sends DNS queries through the tunnel to `1.1.1.1`
and `8.8.8.8` and repeats the check every minute.

## config.yaml

```yaml
vpn: vpn.conf              # VPN server config (path relative to config.yaml or absolute)
http_port: 8080            # web UI port
# http_listen: 0.0.0.0     # 127.0.0.1 = web UI only locally
# public_host and ports are initial values only; later they are changed in the web UI.
public_host: ""            # public address for configs. Empty = the address the web UI was opened with
# ports:                   # UDP ports. Without the section: random free ports.
#   awg1: 51821            # With it: 0 or a missing line = protocol off
#   awg2: 51822
#   awg3: 51823
#   wg: 51820              # without a line WireGuard is off, but a port is picked in advance
#   openconnect: 4443      # TCP and UDP; without a line it is off, like WireGuard
# openconnect_cert: cert.pem   # your own OpenConnect certificate (self-signed by default)
# openconnect_key: key.pem
subnet: 10.66.66.0/24      # users' network; .1 is Alatyr itself
# dns: [1.1.1.1, 8.8.8.8]  # initial DNS through the tunnel (default: from vpn.conf)
# mtu: 1280                # default: MTU from vpn.conf
data_file: alatyr-data.json
log_level: info            # info | debug
# log_file: alatyr.log     # also write the log to a file (for running without a window)
```

## Autostart

**Windows**: files next to `alatyr.exe`:

| File                    | What it does                                        |
|-------------------------|-----------------------------------------------------|
| `run.bat`               | run in a console window                             |
| `run-hidden.vbs`        | run without a window                                |
| `stop.bat`              | stop the background process                         |
| `autostart-windows.vbs` | turn autostart at Windows sign-in on or off         |

When running without a window, enable `log_file` in `config.yaml`. To start
before anyone signs in, use Task Scheduler with the "At startup" trigger.

**macOS / Linux:**

```sh
./service.sh install        # macOS: at user sign-in
sudo ./service.sh install   # macOS: at boot; Linux: systemd service
./service.sh status | logs | uninstall      # (with sudo if installed with sudo)
```

If macOS complains about an unsigned file: `xattr -d com.apple.quarantine alatyr`.

## Security

- The web UI runs over HTTP: do not expose it to the internet. For remote
  access use `http_listen: 127.0.0.1` and `ssh -L 8080:127.0.0.1:8080 host`.
- `alatyr-data.json` contains users' keys and passwords: do not share it.
- Forgot the password: stop Alatyr, delete the `admin_password_hash` line from
  `alatyr-data.json`, and the web UI will ask for a new one.

## Connection check: awg-tester

Connects with a config and checks the handshake, DNS, HTTP, the exit IP, ping,
speed, and ping during a download (whether latency grows under load).

```sh
./awg-tester vasya.conf                 # a user's config
./awg-tester "vpn://AAAC3Xja..."        # an AmneziaVPN key
./awg-tester vpn.conf                   # the VPN server itself
./awg-tester tv-openconnect.txt         # OpenConnect: the .txt from the "Connection" window
```

Exit code `0` means everything works. Routing checks: `-expect-tunnel <url>` /
`-expect-direct <url>` (run on the Alatyr machine).

## Limitations

- IPv4 only: IPv6 is not let into the tunnel, apps fall back to IPv4 on their own.
- Outgoing ping always goes through the VPN.

Building, internals and tests are in [DEVELOPMENT.md](DEVELOPMENT.md) (in Russian).
