# Snowflake, Tor circuits and Tor exits

This builds on the outbound proxy for peer connections described in
[CENSORSHIP-RESISTANT-TRANSPORT.md](CENSORSHIP-RESISTANT-TRANSPORT.md). It adds
four things:

1. **The router can run Tor itself**, with Snowflake, WebTunnel, obfs4 or meek
   bridges, and send every NTCP2 connection through it: `i2np.ntcp.proxy=snowflake`.
2. **Several proxies work together.** The setting takes a list. The fastest
   working proxy carries most connections, and a failing one is skipped while
   others work.
3. **Peers are spread over several Tor circuits**, so no single Tor exit sees,
   or can block, all of the router's peers.
4. **Clearnet traffic can leave through Tor exits.** I2P's HTTP and SOCKS
   proxies then reach ordinary websites and .onion services through Tor, with
   one circuit per site (`i2p.tor.outproxy=true`).

## Quick start

Install Tor, for example `apt install tor` on Debian or Ubuntu. If Tor Browser
is installed instead, its `tor` is found automatically.

For the Snowflake client, Snowveil carries its own: `snowflake/` is the Tor
Project's Snowflake with 13 security and reliability fixes (see
`snowflake/AUDIT.md`). Build it with Go and copy it into a folder named `pt`
in the Snowveil installation directory, the one that contains `lib/`:

```
installer/pt/build-snowflake-client.sh
mkdir -p ~/snowveil/pt && cp build/pt/snowflake-client ~/snowveil/pt/
```

The router prefers that client to any other. Without it, a system
`snowflake-client` (`apt install snowflake-client`) or Tor Browser's `lyrebird`
is used.

Then add to `router.config`, or on the console's advanced configuration page,
and restart:

```
i2np.ntcp.proxy=snowflake
```

To send clearnet traffic from the I2P HTTP proxy (port 4444) out through Tor
exits as well:

```
i2p.tor.outproxy=true
```

The Peers page of the console shows each proxy and its state, such as
"Tor with Snowflake, started by I2P: Tor connecting (45%)" or
"working, connects in about 2100 ms (37 connected)".

## How the pieces fit

```
 I2P router
   NTCP2 to a peer ──► 127.0.0.1:<random port> ──► Tor (started by I2P)
   reseed (HTTPS)  ──►        SOCKS 5              │  one of 8 circuits per peer group,
                                                   │  reseed and each website on their own
 I2P HTTP proxy :4444                              ▼
   clearnet or .onion host ──────────────────►  Snowflake client
   (i2p.tor.outproxy)                              │  WebRTC to a volunteer's browser
                                                   ▼
 What a censor sees: WebRTC to many         Snowflake bridge ─► Tor relays ─► exit
 short-lived volunteer addresses, and                                           │
 one domain-fronted HTTPS rendezvous                     I2P peer (NTCP2) ◄─────┤
                                                         website, onion  ◄──────┘
```

NTCP2 still encrypts and authenticates each hop inside Tor, and I2P tunnels
still provide anonymity inside I2P. The Tor exit sees only the I2P peer's
address and random-looking bytes.

## Settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `i2np.ntcp.proxy` | not set | Proxies for all peer connections, separated by commas or spaces. When set, the router never connects to peers directly. |
| `i2np.ntcp.proxy.circuits` | `8` | Tor circuits to spread peers over. `0` lets Tor put every peer on one circuit. At most 256. |
| `i2p.tor.outproxy` | not set | `true` sends clearnet traffic from I2P's client proxies through the Tor or SOCKS proxies in `i2np.ntcp.proxy`. A keyword or `tor://host:port` names a Tor for this alone, for a router that otherwise connects to peers directly. |
| `i2p.tor.path` | search | The `tor` executable. Default: `PATH`, common system locations, then Tor Browser. |
| `i2p.tor.pt.<keyword>` | search | The client for one transport, such as `i2p.tor.pt.snowflake=/usr/bin/snowflake-client`. Default: Snowveil's own `pt` folder in the installation directory, then next to `tor` (Tor Browser's `PluggableTransports`), then `PATH`. |
| `i2p.tor.socksPort` | free port | Loopback SOCKS port of the router's Tor. |

All take effect at restart.

Entries in `i2np.ntcp.proxy`:

| Entry | What it is |
| --- | --- |
| `snowflake`, `webtunnel`, `obfs4`, `meek` | Tor started by the router, reaching the Tor network only through these bridges. All keywords share one Tor. |
| `tor` | Tor started by the router, connecting to Tor relays directly. Only where Tor itself is not blocked. Ignored if a bridge keyword is also given. |
| `tor://127.0.0.1:9050` | A Tor you run yourself (`9150` for Tor Browser). Gets circuit spreading. |
| `socks5://[user:password@]host:port` | Any SOCKS 5 proxy: Xray, sing-box, Hysteria, Shadowsocks, `ssh -D`. |
| `http://[user:password@]host:port` | An HTTP proxy that allows CONNECT. |

### Bridge transports

| Keyword | Bridges | Client executable | Use it when |
| --- | --- | --- | --- |
| `snowflake` | Built in | `snowflake-client`, or `lyrebird` (as in current Tor Browser) | First choice under heavy censorship. Hard to block because the proxies are thousands of volunteers' browsers. Moderate speed. |
| `webtunnel` | Yours, in `tor/bridges.txt` | `lyrebird` or `webtunnel-client` | Looks like HTTPS to an ordinary website. Usually faster than Snowflake. Unlisted bridges are hard to find and block. |
| `obfs4` | Yours, in `tor/bridges.txt` | `lyrebird` or `obfs4proxy` | Random-looking bytes. Usually faster than Snowflake, but some countries block it by traffic analysis. |
| `meek` | Built in | `lyrebird` or `obfs4proxy` | Last resort: HTTPS through a content delivery network. Slow. |

Several keywords can be combined, for example `i2np.ntcp.proxy=snowflake, webtunnel`.
Tor then uses whichever bridge is reachable.

Get WebTunnel and obfs4 bridges from <https://bridges.torproject.org/>, by email
to `bridges@torproject.org`, or from the Tor Project's Telegram bot
(`@GetBridgesBot`). Copy the lines into `tor/bridges.txt` in the I2P
configuration directory, one per line, with or without the leading `Bridge`.
A Snowflake or meek line in that file replaces the built-in ones. The built-in
lines are the Tor Project's own, as published on 2026-11-29; if they stop
working, put current lines from Tor Browser in `bridges.txt`. Bridges for a
transport that is not in the setting are ignored, with a warning. Lines are
validated, so a line cannot add other Tor options.

### Files in the `tor` directory

| File | |
| --- | --- |
| `bridges.txt` | Your bridge lines. Kept private: the directory is readable by its owner only. |
| `torrc-custom` | Your own Tor options, appended to the generated configuration. |
| `torrc`, `torrc-defaults` | Written by the router at each Tor start. Do not edit. |
| `data/` | Tor's cache of the relay directory and its guards, kept between restarts. |

## Several proxies together

```
i2np.ntcp.proxy=snowflake, tor://127.0.0.1:9050, socks5://127.0.0.1:10808
```

Each new peer connection uses one of the proxies. The choice is random, weighted
by how quickly each proxy has recently connected to peers, so the fastest
carries most connections and the others keep being measured. A proxy that has
not been used yet is weighted like the best one, so it is tried.

A proxy that fails (unreachable, refusing authentication, broken) is skipped for
10 seconds, then 20, doubling up to 10 minutes, while another proxy works. A
proxy that answers but cannot reach a particular peer is not counted as failing.
If every proxy is failing, the one due soonest is tried, so connections never
stall and never go direct. The router's own Tor is used only once it has
finished connecting to the Tor network. Until then, if it is the only proxy, the
router does not try to reach peers at all, rather than letting each connection
time out.

Reseeding uses the first proxy in the list. List the one you trust most first.

## Spreading peers over Tor circuits

Tor keeps streams with different SOCKS user names and passwords on different
circuits (`IsolateSOCKSAuth`, on by default). For each Tor proxy, the router
gives each peer one of `i2np.ntcp.proxy.circuits` credentials, chosen by hashing
the peer's identity with a secret picked at startup. The defaults give:

- **8 circuits through different exits.** Each exit sees about an eighth of the
  router's peers. The full set of peers that a router talks to can identify an
  I2P user, and a single exit could otherwise also block them all at once.
- **Warm circuits.** A peer always maps to the same circuit for the life of the
  router, and other peers share it, so most new connections need no new
  circuit. One circuit per peer would make every first connection wait for a
  circuit build.
- **Reseeding on a circuit of its own**, and with the outproxy **one circuit
  per website** (by its last two DNS labels, so `www.example.com` and
  `cdn.example.com` share one). This applies even with `circuits=0`.

Tor starts a fresh circuit for new streams after its usual ten minutes. The
credentials never leave the computer. A Tor proxy with configured credentials
(`tor://user:password@...`) uses those as given, without spreading.

## Tor exits for clearnet traffic

With `i2p.tor.outproxy` set, the router registers itself as I2P's local
outproxy. The HTTP proxy, the CONNECT proxy and SOCKS client tunnels then send
non-I2P hosts through Tor instead of through an I2P outproxy, unless a tunnel
sets `i2ptunnel.useLocalOutproxy=false`. `.i2p` hosts still go through I2P.

- Host names are passed to Tor unresolved, so no DNS query leaves the computer.
- `.onion` addresses work.
- Each website gets its own circuit, as in Tor Browser.
- Tor exits can see and change unencrypted traffic. Use HTTPS.
- Some websites block or challenge Tor exits.

If another local outproxy, such as a plugin, is already registered, the Tor
outproxy stays off and says so in the log.

## What makes it harder to block and fingerprint

- **The censor sees neither Tor nor I2P traffic directly.** With Snowflake it
  sees WebRTC to many short-lived volunteer addresses and one domain-fronted
  HTTPS request. With WebTunnel it sees HTTPS to an ordinary website. Censors
  have fingerprinted these transports before (Russia blocked Snowflake by its
  DTLS handshake in late 2021, until the client was changed), so keep the client updated
  and combine transports.
- **No published address.** As in plain proxy mode, the router publishes no IP
  and accepts no connections, so there is nothing in the netDb to block.
- **Tor is configured like Tor Browser**: a client only, same bridges and
  transport plugins, SOCKS on loopback, isolation by credentials. An unusual
  Tor client configuration would be easier to tell apart.
- **No single exit sees all peers**, as above.
- **Bridges are private.** Lines in `bridges.txt` are never logged and their
  directory is readable by its owner only.

## What makes it faster

- **Tor keeps its directory cache and guards** in `tor/data` between restarts,
  so later starts skip the full directory download.
- **No wasted attempts while Tor connects.** Peer connections wait for Tor to
  finish bootstrapping instead of timing out one by one. Reseeding waits up to
  five minutes for it.
- **The fastest proxy does most of the work**, with automatic failover.
- **Warm circuits**, as above.

## Fail-closed behavior added

| Situation | Result |
| --- | --- |
| Bridges requested, but no client executable or no bridge lines for any of them | Tor is not started (no direct Tor connection either). Critical log message; no peer connections. |
| Only some requested transports usable | The usable ones are used; a warning names the others and what they need. |
| Tor not installed | Critical log message; no peer connections. |
| Tor still connecting | No peer connections through it; other listed proxies are used. |
| Tor exits or crashes | Restarted after 5 s, doubling to 5 minutes. A new SOCKS port is chosen if the old one was taken. |
| The router dies without stopping Tor | Tor notices and exits by itself, within about 15 seconds (`__OwningControllerProcess`). |

## Limits

- **A Tor exit still sees which I2P routers it connects to**, about one eighth
  of them by default. It cannot read the traffic.
- **Snowflake and meek are slower than a direct connection.** For speed, list a
  private proxy (`socks5://`) as well.
- **Any local program can use the router's Tor SOCKS port**, as with any Tor
  client listening on loopback.
- **The built-in bridge lines can go out of date.** Put current lines in
  `tor/bridges.txt`.
- **Transport client paths cannot contain spaces**, because Tor splits that
  option on spaces. Set `i2p.tor.pt.<keyword>` to a path without spaces.
- **The router does not relay for others in this mode**, as before.

## Code

- `router/java/src/net/i2p/router/transport/ntcp/ProxyPool.java`: parses the
  list, picks a proxy per connection, tracks speed and failures, and derives
  circuit isolation credentials.
- `snowflake/`: the hardened Snowflake fork, merged with its history so Tor
  Project releases can be merged into it. `installer/pt/build-snowflake-client.sh`
  builds its client.
- `transport/tor/ManagedTor.java`: finds `tor` and the transport clients, writes
  the torrc, starts and supervises Tor, and parses its bootstrap progress.
- `transport/tor/TorrcBuilder.java`, `BridgeLine.java`, `TorTransport.java`:
  torrc generation, bridge line validation, the transport keywords and built-in
  bridges.
- `transport/tor/TorManager.java`: the router's one Tor, started with the
  transports and stopped at shutdown.
- `transport/tor/TorOutproxy.java`: the local outproxy through Tor.
- `NTCPTransport`, `NTCPConnection`, `EventPumper`: a proxy per connection,
  speed and failure bookkeeping, no bid while no proxy is ready.
- `networkdb/reseed/Reseeder.java`: reseeds through the first proxy, on its own
  circuit, after waiting for the router's Tor.
- `apps/routerconsole/.../PeerHelper.java`: proxy status on the Peers page.
- `tests/live/run_live.py`: `--set KEY=VALUE` passes extra router settings,
  such as a transport client path.

## Verification

### Tests

With JDK 21: **all 349 router tests pass**, none failing or skipped: the 310
from before plus 39 new ones. The live-harness verdict's 29 Python tests also
pass.

| Test class | Tests | Covers |
| --- | ---: | --- |
| `ProxyPoolTest` | 13 | List parsing, keywords sharing one Tor, no use of Tor before bootstrap, weighting toward the faster proxy (91% of 10,000 picks at 100 ms vs 1,000 ms), trying unmeasured proxies, backoff doubling and capping, isolation: exactly 8 credentials for 400 peers, stable per peer, new each run, none for non-Tor or configured credentials, site and reseed isolation with `circuits=0`. |
| `ManagedTorTest` | 7 | A fake `tor` script: Snowflake torrc with built-in bridges, owner-only `tor` and `data` directories, `bridges.txt` replacing built-ins and ignoring unrequested transports, fail-closed with no usable transport (the fake `tor` is never run), plain Tor, restart after exit, a new port after a bind failure, bootstrap parsing, Tor's routine IP-address notice not treated as a warning. |
| `TorOutproxyTest` | 7 | A fake Tor SOCKS port: host names sent unresolved, one circuit per site, IPv6 and .onion targets, Tor not ready, HTTP proxies refused, an already registered outproxy left alone. |
| `BridgeLineTest` | 5 | Built-in lines valid; lines as given out by bridges.torproject.org; newline, NUL and non-ASCII injection refused without echoing the line. |
| `TorrcBuilderTest` | 5 | Generated options, quoting of paths, refusal of plugin paths with spaces or newlines. |
| `NTCPTransportProxyTest` | +1 | No bid while the router's Tor bootstraps. |
| `EventPumperProxyTest` | +1, extended | Connect time recorded for the proxy used, backoff after a proxy failure, none after a peer failure; no write on a key cancelled earlier in the same pass. |

```sh
env JAVA_HOME=/path/to/jdk-17 ./gradlew --offline --no-daemon :router:test
python3 -m unittest discover -s tests/live -p 'test_*.py'
```

### Live run on the public I2P network

One 25-minute run on 2026-11-29 (`router.jar` `b692c66e`) used
`i2np.ntcp.proxy=snowflake` with a fresh router and an empty netDb. The router
started Debian's Tor 0.4.9.14 with snowflake-client 2.15.4, built from the Tor
Project's source, and the built-in bridges. Tor started with an empty cache.
**It passed every check** of the earlier proxy runs: tunnel round trips,
two-hop tunnels both ways, no direct peer socket in any sample, every connection
proxied, no UDP, no published address, "Firewalled" from startup, clean
shutdown, and an independent `ss` watcher.

| | |
| --- | --- |
| Tor connected through Snowflake | 80 s after launch |
| Reseed | waited for Tor, then 122 router infos through it |
| First two-hop tunnels in both directions | 405 s |
| Samples with two-hop tunnels both ways | 74 of 101 |
| Tunnel round trips | 159, average 1.23 s |
| Peer connections | 69, all through Tor; 0 proxy failures; 1 peer reported unreachable by Tor |
| Known routers, most active peers at once | 324, 14 |
| External `ss` watcher | 4,456 samples: no direct TCP peer, no UDP on the I2P port; the router's only loopback peer was its Tor's SOCKS port |
| Tor and Snowflake client after shutdown | both gone |

`docs/validation/snowflake-tor-20261129-summary.json` has the machine-readable
summary.

The run's log showed two problems, fixed afterwards and covered by unit tests:

- **20 `CancelledKeyException` stack traces.** Through Tor, a peer or exit
  often closes a new connection at once. The read closed the connection, and a
  write selected in the same pass then hit the cancelled key. The pumper now
  skips the write. The same happens without a proxy, but rarely.
- **31 Tor warnings that the application "is giving Tor only an IP
  address".** NTCP2 peers are always IP addresses, so there is no DNS to leak.
  These are now logged at debug level and no longer shown as Tor's last
  warning.

Not covered by the run: WebTunnel, obfs4 and meek; several proxies at once; the
clearnet outproxy; a restart with a warm Tor cache; any real national
censorship system. Circuit spreading is checked by unit tests only: without
Tor's control port, a run cannot see which exit each peer used.

To repeat it, with a Snowflake client at `/usr/bin/snowflake-client`:

```sh
python3 tests/live/run_live.py --java-home /path/to/jdk-17 \
  --runtime /var/tmp/i2p-live/snowflake --duration 1500 \
  --mode ntcp2-proxy --proxy snowflake \
  --set i2p.tor.pt.snowflake=/usr/bin/snowflake-client
```
