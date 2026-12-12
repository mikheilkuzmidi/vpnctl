# vpnctl

vpnctl is a terminal-first VPN client and network inspector for macOS and Linux.
Run `vpnctl` for the keyboard menu, or use the same controls directly.

```sh
vpnctl                   # arrow keys to move, Enter to choose
vpnctl on                # connect the selected provider
vpnctl off               # disconnect the vpnctl-managed session
vpnctl status --json     # read the current provider state
vpnctl mode              # show all seven WARP modes
vpnctl inspect           # read local connectivity settings
```

![WARP modes, Network Inspector, live monitor, disconnect and connect](docs/vpnctl.gif)

Recorded in a real terminal against vpnctl's local test fixture. No connection on the recording machine was changed.

The first row controls the displayed connection. **WARP mode**, **Providers**,
**Network Inspector**, and **Live monitor** use the same terminal interface.
The interface adapts to the terminal's foreground and background. Resize
the window to switch between a detail pane and a stacked layout.

| Key | Action |
| --- | --- |
| Up / Down, or `k` / `j` | Move the focus |
| Enter | Open or use the focused item |
| Right | Open a subpage or advance the inspector section |
| Esc or Left | Go back, or cancel a confirmation |
| Tab / Shift+Tab | Switch Network Inspector sections |
| Page Up / Page Down, Home / End | Scroll or jump within the current view |
| `[` / `]` | Scroll the wide detail pane when it is longer than the window |
| `r` | Refresh local readings |
| `?` / `q` | Open keyboard help / quit |

Start setup from **Providers** or `vpnctl setup`. Import a .conf there, enter
a WireGuard profile manually, or see the official client's requirements.
Legacy provider setup includes a separate confirmation before contacting the
provider. Opening vpnctl displays the existing connection and never starts
a connectivity test. **Live monitor** and `vpnctl tui` start paused. Confirm
**Start sampling** to measure ICMP latency and loss. Download measurement is
a separate, single 256 KiB test.

Install with Python 3.11 or later from a wheel or checkout.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
vpnctl
```

### Using the installed Cloudflare client

Install the official Cloudflare WARP client, complete its registration, and
make sure its `warp-cli` is available. vpnctl detects the modes advertised by
the current client. The installed client handles credentials and its
organization policies. A personal WARP connection already running outside
vpnctl shows **Disconnect WARP...** in the menu. Review the active mode and
confirm, or run `vpnctl off --external` in an interactive terminal. vpnctl
rechecks the status, mode, policy and available connection counters before
it sends the disconnect. Plain `vpnctl off` is for sessions started in vpnctl.
If the installed client reports a managed connection or its policy or
freshness cannot be checked, use the Cloudflare app. After disconnecting,
choose the mode and use **Connect** to start a vpnctl-managed session.

| Menu mode | CLI value | Scope |
| --- | --- | --- |
| DNS only (HTTPS) | `doh` | Cloudflare DNS over HTTPS |
| DNS only (TLS) | `dot` | Cloudflare DNS over TLS |
| Traffic and DNS (UDP) | `warp` | Eligible traffic and DNS proxying over UDP |
| Traffic and DNS (HTTPS) | `warp+doh` | Eligible traffic and DNS over HTTPS |
| Traffic and DNS (TLS) | `warp+dot` | Eligible traffic and DNS over TLS |
| Local proxy | `proxy` | Applications using the configured local SOCKS proxy |
| Traffic only | `tunnel_only` | Eligible traffic, with system DNS settings |

The operating mode and tunnel protocol are separate. The installed client
selects the tunnel protocol. Applications can have DNS and proxy settings of
their own. See [Cloudflare's WARP mode documentation](https://developers.cloudflare.com/warp-client/warp-modes/).

```sh
vpnctl mode warp+doh             # choose for the next connection
vpnctl on --provider warp
vpnctl mode dot --apply          # apply to a vpnctl-managed WARP session
vpnctl off
```

### Using your own WireGuard provider or server

Install `wg` and `wg-quick` from wireguard-tools. Import a single-peer `.conf`
with an interface address, private key, peer public key, endpoint and allowed
routes. Optional fields include IPv4/IPv6 DNS addresses, MTU, keepalive and a
preshared key. The import copies secret keys to private local files and rejects
hooks, custom routing directives, and multi-peer profiles. Disconnect before
replacing the saved custom profile. Route changes can prompt for administrator
authorization.

```sh
vpnctl import-wireguard /path/to/profile.conf
vpnctl select wireguard
vpnctl on
vpnctl off
```

Legacy provider IDs, the live terminal monitor, setup and existing provider
configuration continue to work. The older `warp-wireguard` provider uses a
separately registered cached device and the stock WireGuard tools. Choose it
in `vpnctl setup` to register. Legacy `warp-masque` commands that use the installed
client respect its current tunnel protocol. The original benchmarking and setup
tools are under **Providers** and **More commands**.

### Network Inspector

The default view reads local interfaces, link state, MTU, counters, IPv4/IPv6
routes, system resolvers and proxies. Open it from the main menu or run
`vpnctl inspect --interactive`. Tab switches sections. Enter opens the focused
reading's source, timestamp and limits. **Actions** contains the in-memory
comparison baseline, redacted JSON export and the local-address view. The local address view is explicit. On
macOS, radio metrics use the current CoreWLAN interface when macOS supplies
them. Linux uses the available `ip`, resolver and `iw` tools.

```sh
vpnctl inspect --json > before.json
vpnctl inspect --baseline before.json
vpnctl inspect --test
vpnctl inspect --test --throughput
vpnctl inspect --test --public-address
```

**Run connectivity tests** sends a few requests to Cloudflare. The report
can include system DNS timing, hostname and certificate chain validation,
the negotiated HTTPS TLS version, certificate issuer and expiration, TCP
latency and jitter, ICMP loss, and Cloudflare's WARP marker for a particular
request. Proxy mode uses the reported loopback SOCKS port and marks the test
inconclusive if the port is unavailable. Certificate details are validated
against the packaged public CA bundle. The download test is a separate
256 KiB sample. The public-address option can return an egress address, ASN
and network operator. Those readings stay outside redacted exports.

The report marks provider settings as configured, OS readings as observed,
and successful bounded tests as verified for the tested request. System
resolver configuration, aggregate WARP DNS proxy counters and DNS replies
cannot establish upstream DNS encryption. A WARP marker cannot describe another application or family.
The default export omits addresses, gateway IPs, network names, accounts
and keys. Public test endpoints receive ordinary connection metadata.

`watch` observes the current path and compares available saved measurements.
`watch --apply` authorizes active benchmark rounds and policy switches.
A deliberate `benchmark` refuses to interrupt an active official WARP
session and attempts to restore a previously active legacy provider.

### Optional macOS app

The app is a separate build with its own bundled runtime. It opens the same
controls in a native window and adds a text-only **vpnctl** item to the menu
bar. Click **Connect** or **Disconnect** in either place for a vpnctl session.
Choose System, Light or Dark under **Settings**. Custom WireGuard uses a
Terminal authorization prompt. The app still reads the installed provider
tools when started from Finder.

```sh
macos/build-app.sh                 # requires Xcode tools and uv
macos/build-app.sh build/macos --run
```

The build uses an installed relocatable Python 3.12. Set `VPNCTL_PYTHON`
to the Python executable if it is in a custom location. The Apple Silicon
local review bundle uses an ad hoc signature.

## When the network blocks VPNs

Plenty of networks do, and they rarely say so. What you see instead is a
tunnel that comes up and then carries nothing.

```bash
vpnctl diagnose
```

This changes no routing. It measures what the network actually allows and
says which of them applies. On the university network this was developed
against, it reports:

```
  dns                                     ok   resolves
  tls:ordinary:github.com:443             ok   TLS TLSv1.3
  tls:cloudflare:api.cloudflareclient.com ok   TLS TLSv1.3
  udp:stun.cloudflare.com:3478            ok   replied, 32 bytes
  tls:tunnel:Riseup's VPN API             no   ConnectionResetError
  tls:tunnel:a Riseup gateway             no   timed out
  tls:tunnel:the Tor Project              no   ConnectionResetError

This network filters VPN destinations. Ordinary HTTPS works, but none of the
3 tunnel endpoints tested would even complete a TLS handshake. Outbound UDP
itself is fine, so the block is about where the traffic is going, not what it
looks like.

Try warp-wireguard first. Cloudflare's network is reachable from here, and a
network that blocklists VPN providers usually cannot afford to blocklist
Cloudflare.
```

Two things worth taking from that. The network is filtering destinations
rather than recognising protocols, so disguising WireGuard's packets is not
the fix; sending them somewhere nobody has blacklisted is. And "this network
blocks VPNs" is too coarse a conclusion to act on: blocklisting one
provider's gateways is cheap, while blocklisting Cloudflare's anycast ranges
breaks too much ordinary traffic for most networks to attempt.

On the university network this was developed against, `warp-wireguard`
connects and carries traffic while Riseup and Tor are both dead. So reach for
the free hosted provider first, and for a transport only when that is
blocked too.

### The transport

A tunnel can be carried over something ordinary instead of dialled directly:

```
WireGuard  ->  127.0.0.1:51820  ->  wstunnel  ->  TLS 443  ->  your server
```

To the network this is an HTTPS connection to an ordinary host, because that
is what it is.

```bash
# one command: provision the server and point this machine at it
vpnctl bootstrap-wireguard-vps \
  --ssh-target ubuntu@YOUR_VPS_IP \
  --identity-file ./your-ssh-key.pem \
  --with-wstunnel

vpnctl transport show
vpnctl transport test      # prove it, in containers
vpnctl connect
```

It has to be your own server. The filtering is by destination, so a public
endpoint stays blocked however the traffic is shaped. That is also why the
transport is the second thing to try rather than the first: if WARP works,
nothing needs disguising.

One detail that breaks everything when missed: once the tunnel owns the
default route, the transport's own connection to the server would be routed
into the tunnel it is carrying. vpnctl resolves the server to a literal while
DNS still works and pins a host route for it before handing over the default
route.

## Testing without risking your connection

Two commands prove a tunnel works without touching this machine's routing.
Both run in containers with their own network namespace: no `--net=host`, no
`--privileged`.

```bash
vpnctl docker-smoke-test --provider warp-wireguard
```

```
✓ warp-wireguard works.
  egress without the tunnel  203.0.113.7
  egress through the tunnel  104.28.200.73
  Cloudflare reports WARP    on
  DNS inside the tunnel      resolves
```

It checks the things worth checking: that the egress address actually changed,
whether Cloudflare recognizes the test request as WARP traffic and whether
DNS resolves from the container.

```bash
vpnctl transport test
```

```
  direct path blocked   yes
  tunnel through 443    yes
  carried real traffic  yes
```

This one builds both ends and blocks the direct path itself: the server drops
inbound UDP on the WireGuard port so only TCP 443 is open. It shows a direct
tunnel getting no handshake, then the same tunnel succeeding through the
relay. The first half is what makes the second half mean anything, so if the
direct path turns out to be reachable the test reports an error rather than a
pass.

## Split tunnelling

Addresses that should bypass the tunnel and use the plain connection:

```bash
vpnctl split-tunnel list
vpnctl split-tunnel add 192.168.0.0/16
vpnctl split-tunnel remove 192.168.0.0/16
vpnctl split-tunnel enable
```

These become host routes via the gateway that was default before the tunnel
connected. A longer prefix wins over the tunnel's `0.0.0.0/0`, which is what
makes them take effect.

## Tailscale exit node

An alternative to the WireGuard providers: run your own exit node and route
through it.

```bash
vpnctl bootstrap-tailscale-exit-node \
  --ssh-target ubuntu@YOUR_VPS_IP \
  --identity-file ./your-ssh-key.pem \
  --hostname my-exit \
  --auth-key tskey-auth-XXXXXXXX
```

Generate an auth key at https://login.tailscale.com/admin/settings/keys,
type Reusable. The command installs Tailscale, enables IPv4 and IPv6
forwarding persistently, and advertises the node as an exit node.

Open **UDP 41641** on the VPS firewall. Without it Tailscale still works but
falls back to DERP relays, which roughly doubles the latency. On Lightsail
that is the Networking tab; TCP 22 needs to stay, and TCP 80 can go if
nothing else uses it.

Then approve the node in the admin console, and on the Mac:

```bash
tailscale set --exit-node=my-exit
tailscale set --exit-node=        # release it
```

Worth knowing: Tailscale falls back to relaying over TCP 443 when UDP is
blocked, which is why it often works on networks where a plain WireGuard
tunnel does not.

## Configuration

`~/.config/vpnctl/config.toml`, written by `vpnctl setup` and editable by
hand.

```toml
[providers.warp-wireguard]
enabled = true

[providers.riseup]
enabled = false
provider = "riseup"     # or "calyx"
location = ""           # "" for any; see vpnctl doctor for the list
protocol = "tcp"        # tcp is the one that gets through more networks
port = 1194             # 53 and 80 are also offered

[providers.wireguard-custom]
enabled = false
endpoint = "vpn.example.com:51820"
public_key = "..."
key_file = "~/.config/vpnctl/wg-custom.key"
address = "10.8.0.2/32"
dns = "1.1.1.1"

[transport]
kind = "direct"         # or "wstunnel"
server = ""             # wss://your-host:443
local_port = 51820
sni = ""                # the TLS name to present

[split_tunnel]
enabled = false
excludes = ["192.168.0.0/16"]

[policy]
probe_interval_minutes = 10
benchmark_interval_minutes = 30
```

Credentials live beside it, all at 0600: `warp-device.json`,
`riseup-bundle.json`, `wg-custom.key`. None of them is in this repository and
none should be.

## Architecture

```
cli.py           commands, and the arrow-key menu they share
menu.py          single-select menu on termios and rich, no extra dependency
setup_wizard.py  first run: one question, then a working provider
selector.py      builds the enabled providers, benchmarks, ranks, saves
probe.py         one ping run per host for RTT, jitter and loss, then throughput
providers/       base.py defines the contract; one module per provider
transports.py    direct, or wstunnel for a network that blocks tunnels
netcheck.py      what this network allows, measured, changing nothing
warp.py          anonymous WARP device registration
riseup.py        LEAP provider API and its cached bundle
docker_smoke.py  bring one provider up in a container and check it
bypass.py        block the direct path in a container, then defeat the block
tui.py           live monitor
watch.py         periodic probe and re-benchmark
```

A provider implements `prepare`, `connect`, `disconnect`, `status`, `probe`
and `doctor`. The benchmark engine, the selector and the watch loop only ever
call those, so adding a provider does not touch them.

`connect` waits for a handshake before reporting success. The interface
existing is not the same as the tunnel working, and by that point the default
route has already moved onto it: reporting success without a handshake hands
back a machine with no internet.

## Development

```bash
pip install -e '.[dev]'
pytest                 # 245 tests, no network access
```

Tests never reach the network and never change routing. The Riseup fixture is
a real API response, trimmed, because the shape of its transport list is the
part most likely to change.

## Licence

MIT. See LICENSE.
