# Censorship-resistant peer connections (`i2np.ntcp.proxy`)

This change lets a router reach the I2P network from places where I2P itself is
blocked. It does not need any other router to upgrade, and it stays compatible
with every NTCP2 router on the network. It also removes up to two seconds from
every outbound NTCP2 handshake.

## Why not a new "unblockable" protocol

No wire protocol is unblockable. A censor can block anything it can recognize,
and with enough effort it can recognize any fixed protocol: by its handshake,
its packet sizes, its timing, or simply by the published IP addresses of the
servers it talks to. I2P's NTCP2 already looks like uniformly random bytes and
resists active probing. National firewalls still block it in practice, because
I2P router addresses are public: the censor reads them from the netDb and
blocks them, without needing to recognize the traffic at all.

A brand-new I2P transport would have two further problems. It would only reach
the few routers that adopt it, and its fixed shape would be fingerprinted
again within months. The circumvention tools that do survive (Tor's
pluggable transports such as Snowflake, WebTunnel and obfs4, and tools such as
Xray REALITY or Hysteria) survive because they change quickly, independently
of the applications using them.

So the design is layered, and the outer layer is pluggable:

```
 What the censor must defeat                  Changes how often
 ───────────────────────────────────────────  ─────────────────────────────────
 Outer transport  (user's choice)             Weeks: whatever works locally
   Tor + Snowflake/WebTunnel/obfs4, Xray,       today, replaceable without
   Hysteria, Shadowsocks, SSH -D, HTTP proxy    touching I2P
        │  SOCKS 5 or HTTP CONNECT
        ▼
 NTCP2  (unchanged)                           Network-wide upgrades only
   Noise XK, ML-KEM hybrid, random-looking,
   probe-resistant, authenticated per hop
        │
        ▼
 I2P tunnels and garlic encryption            Unchanged
   Multi-hop anonymity end to end
```

The censor now has to block the outer tool, not I2P. Blocking Tor-with-Snowflake
or a REALITY server that imitates a major website has large collateral costs.
NTCP2 still encrypts and authenticates every hop inside, so an untrusted proxy
or Tor exit sees only random bytes and the peer's IP address. I2P tunnels still
provide anonymity end to end.

## Using it

Run any client that exposes a local SOCKS 5 port or an HTTP proxy, then set one
line in `router.config`, or on the console's advanced configuration page, and
restart:

```
i2np.ntcp.proxy=socks5://127.0.0.1:9050
```

| Situation | Outer transport | Setting |
| --- | --- | --- |
| I2P blocked, Tor reachable | Tor you run, with peers spread over circuits | `tor://127.0.0.1:9050` |
| Tor also blocked | Tor started by I2P with Snowflake, WebTunnel, obfs4 or meek bridges | `snowflake` (see [SNOWFLAKE-AND-TOR.md](SNOWFLAKE-AND-TOR.md)) |
| Own server abroad | Xray or sing-box (VLESS + REALITY), Hysteria2, Shadowsocks, with a local SOCKS inbound | `socks5://127.0.0.1:10808` |
| SSH to any server abroad | `ssh -N -D 1080 user@server` | `socks5://127.0.0.1:1080` |
| Workplace or school proxy | HTTP proxy that allows CONNECT | `http://user:password@proxy:3128` |

Several entries can be listed together, separated by commas, and the router
then uses the fastest working one. The router can also start Tor itself with
pluggable-transport bridges, spread peers over several Tor circuits, and send
clearnet traffic through Tor exits. See [SNOWFLAKE-AND-TOR.md](SNOWFLAKE-AND-TOR.md).

Credentials are optional (`socks5://user:password@host:port`, percent-encoded
if they contain `@` or `:`). `socks` and `socks5h` are accepted as aliases. A
host name is resolved once at startup; an IP literal or `localhost` avoids any
DNS lookup. Tor is the slowest choice. A private server abroad is much faster
and is shared with nobody.

## What proxy mode guarantees

When `i2np.ntcp.proxy` is set, the router fails closed: it never contacts a
peer directly, even if the setting is invalid or the proxy is down.

| Without a proxy | With `i2np.ntcp.proxy` set |
| --- | --- |
| NTCP2 connects directly to peers | Every outbound NTCP2 connection goes through the proxy, which receives only the peer's IP address and port. The NTCP2 handshake starts after the proxy confirms the connection. |
| SSU2 (UDP) to peers | Disabled. UDP cannot use the proxy and would reveal I2P use. |
| UPnP opens a port on the gateway | Disabled |
| Inbound NTCP2 listener, IP published in the netDb | No listener. The router publishes an outbound-only NTCP2 address with no IP or port, so the netDb never lists it. |
| Address learned from peers, UPnP or interfaces | Ignored |
| Reachability "Testing" for up to 10 minutes | "Firewalled" from startup, because no inbound test is possible. |
| Reseeding direct to HTTPS servers | Reseeding uses the same proxy, with remote DNS, unless a reseed proxy is configured. Without a usable proxy, reseeding stops instead of going direct. |
| Invalid setting | Critical log message; no peer connections and no reseeding until it is fixed. |
| 10 s to establish | 30 s, since the proxy must connect first (Tor builds a circuit). |

Proxy failures are classified. If the proxy reports that the peer is
unreachable, refused, timed out or forbidden by policy (SOCKS 5 codes 2–6;
HTTP 502–504), that peer is marked unreachable as for a direct failure. If the
proxy itself is down, misconfigured or rejects authentication, no peer is
blamed. The error is logged at most once every five minutes. Any byte the proxy
sends after its reply fails the connection, because an NTCP2 responder never
speaks first. This stops a misbehaving proxy from injecting data ahead of the
Noise handshake.

## What it does not do

- **It needs one working outer transport.** If every circumvention tool and the
  whole internet are shut down, nothing at the application layer helps.
- **The proxy operator, and a Tor exit, see which I2P routers you connect to.**
  They cannot read the traffic, and I2P tunnels still hide what you do and with
  whom. Use a proxy you trust, or Tor.
- **The router does not relay traffic for others** in this mode, because nobody
  can connect to it. This is safer under censorship. It only uses the network.
- **Peers reachable only over SSU2 or only over IPv6 are not used.** Most
  routers publish IPv4 NTCP2. Set `i2np.ntcp.ipv6=only` or `force` only if the
  proxy supports IPv6.
- **Time synchronization (NTP) is still direct.** NTP is ubiquitous and says
  nothing about I2P.
- **The router's own country check cannot see the proxy.** For maximum
  discretion also set `router.hiddenMode=true`; strict-country routers already
  default to hidden mode.

## Faster connection setup for every router

`EventPumper` queued a new outbound connection's registration, then
`prepareOutbound()` immediately queued NTCP2 message 1 and asked for a write.
The pumper handled pending writes before pending registrations, so when both
arrived in one pass the write request found no selection key yet and was
discarded. Message 1 then sat until the two-second failsafe sweep. This
existed upstream too, and is more likely the busier the router is.

Registrations are now processed first. As a second guard, `outboundConnected()`
requests the write whenever message 1 is already queued; proxied connections
need this as well. Both regressions reproduce the bug on the previous code: the
write interest is missing at `EventPumperProxyTest.java:170` and `:195`. The
live A/B below saw the stall on the public network.

## Code

- `router/java/src/net/i2p/router/transport/ntcp/OutboundProxy.java`: parses the setting.
  Error messages and descriptions never contain credentials.
- `ProxyPool.java`: the list of proxies, choice per connection, Tor circuit
  isolation. The router-managed Tor is in `transport/tor/`.
- `ProxyHandshake.java`: non-blocking SOCKS 5 (RFC 1928/1929) and HTTP CONNECT
  exchanges. The client offers only the authentication method that is
  configured, so a proxy cannot silently skip it. Requests carry no User-Agent
  or other identifying headers.
- `EventPumper.java`: connects to the proxy, runs the exchange in the selector
  thread, and holds back NTCP2 bytes until the proxy confirms. The failsafe
  sweep leaves connections in the proxy exchange alone.
- `NTCPConnection.java`, `NTCPTransport.java`: proxy state and target IP
  bookkeeping, fail-closed bidding, outbound-only address, status, timeout.
- `TransportManager.java`: `isUDPEnabled()` disables SSU2 and UPnP in proxy
  mode. `ConnectChecker` and `FloodfillMonitorJob` use it.
- `networkdb/reseed/Reseeder.java`: reseed through the NTCP proxy; fail closed.
- `tests/live/`: `ntcp2-proxy` mode with in-process and external socket checks,
  `--router-jar` for A/B runs, and `proxy_relay.py`. `LiveRouterSmoke` now writes
  `router.config` in I2P's own format, because `java.util.Properties` escapes
  the `:` in proxy URLs.

## Verification

### Tests

With JDK 17: **310 router tests and 295 core tests pass**, none failing. This
includes 51 new tests: proxy setting parsing (9), the SOCKS 5 / HTTP CONNECT
exchange including fragmented replies and replies that arrive with the close
(27), the real `EventPumper` thread with fake proxies over loopback (8), and
`NTCPTransport` proxy-mode policy (7). The live-harness verdict has 29 Python
tests, 6 of them for the proxy checks.

```sh
env JAVA_HOME=/path/to/jdk-17 ./gradlew --offline --no-daemon :router:test :core:test
python3 -m unittest discover -s tests/live -p 'test_*.py'
```

### Live runs on the public I2P network

These runs used a single proxy. They predate the proxy list, circuit spreading
and router-managed Tor described in
[SNOWFLAKE-AND-TOR.md](SNOWFLAKE-AND-TOR.md).

Each run started a fresh, disposable router with an empty netDb. It reseeded
through the proxy and was then sampled every 15 seconds. `UDP enable` and
automatic IP detection were left on, to show that the proxy setting alone turns
them off. A run passes only if every one of these holds:

- at least one tunnel round trip, two-hop exploratory tunnels in both directions,
  and a clean shutdown;
- in every sample: no NTCP socket with a non-loopback peer, every NTCP
  connection proxied and none inbound, no UDP transport, no published IP;
- every successful connect made through the proxy, and status "Firewalled"
  within 30 seconds;
- an independent `ss` watcher (every 250 ms) seeing no non-loopback TCP peer and
  no UDP socket on the I2P port.

Final code (`router.jar` `dab99a94` for the last Tor run, `693085e2` for the
others; the only change between them is how a close right after a successful
proxy reply is handled):

| Outer transport | Run | Known routers | First 2-hop tunnels both ways | Round trips | Connects via proxy / all | Peer unreachable (proxy said) | Other proxy failures | Direct peer sockets seen |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local SOCKS 5 relay | 422 s | 134 | 32 s | 36 | 28 / 28 | 4 (relay: 4) | 0 | 0 |
| Local HTTP CONNECT relay | 422 s | 138 | 17 s | 32 | 34 / 34 | 4 (relay: 4) | 0 | 0 |
| Tor | 602 s | 188 | 32 s | 54 | 36 / 36 | 0 | 1 | 0 |
| Tor, final code | 495 s | 173 | 300 s | 48 | 38 / 38 | 2 | 0 | 0 |

Status was "Firewalled" at the first sample after the transports started
(15–17 s), with no reachability testing. Both relays saw exactly two CONNECT requests by host name:
the reseed servers, resolved by the proxy rather than by local DNS.
The relays' median time to connect upstream was about 0.3 s. Tor's time to
the first two-hop tunnels varied from 31 to 300 s across its four runs, so these
runs show that the path works, not how fast Tor is.

Six earlier runs of intermediate builds also passed every check. Their counters
exposed two problems, both fixed before the final runs:

- **A proxy's failure reply and its close arriving together were reported as
  "proxy closed"**, so the peer was not marked unreachable: 3 of 6 replies
  through the SOCKS relay and 5 of 5 through the HTTP relay. The parser now reads
  the reply first. In the final runs the peer-unreachable count equals the
  relays' failed upstream connects exactly.
- **The failsafe sweep kept re-arming writes for connections still in the proxy
  exchange** (29–98 per run). It now skips them: 0 in every final run.

A separate run whose proxy setting was unparseable (a harness escaping bug)
showed the fail-closed path. There were no peer connections, no direct reseed
requests, nothing reached the relay, and 197 external socket samples saw no
direct peer.

### Message 1 race, live A/B

Two routers ran the same direct NTCP2-only configuration side by side for
422 s. One used the final build; the other used the same build with the
committed `EventPumper` and without the `outboundConnected()` write request.

| Build | Successful outbound connects | Failsafe rescues of queued writes |
| --- | ---: | ---: |
| Previous behavior | 23 | 2 |
| Fixed | 28 | 0 |

Each rescue is a write that waited for the 2-second sweep. These are single
small runs on a lightly loaded router, so they show that the race happens on a
real network, not its rate. A busy router, whose pumper processes many events
per pass, makes it more likely.

Machine-readable results for all 12 runs, and the time series of the final
runs, are in `docs/validation/censorship-transport-20261129-*`. The test relay
used here is `tests/live/proxy_relay.py`; it records counts, never addresses.

```sh
python3 tests/live/proxy_relay.py --port 18050 --mode socks5 --summary /tmp/relay.json &
python3 tests/live/run_live.py --java-home /path/to/jdk-17 --runtime /tmp/i2p-proxy/router \
  --duration 420 --mode ntcp2-proxy --proxy socks5://127.0.0.1:18050 --skip-build
```

**Not tested in these runs:** a pluggable transport (no Snowflake, WebTunnel or
obfs4 client was installed; plain Tor was used), and any real national
censorship system. A later run through Snowflake, with Tor started by the
router, is in [SNOWFLAKE-AND-TOR.md](SNOWFLAKE-AND-TOR.md#live-run-on-the-public-i2p-network).

## Possible next steps

These need either a network upgrade or larger changes, and are not part of
this change:

1. A console field on the network configuration page, instead of the advanced
   configuration page.
2. ~~Running pluggable transports for the user.~~ Done: the router starts Tor
   with Snowflake, WebTunnel, obfs4 or meek bridges (`i2np.ntcp.proxy=snowflake`).
   Still open: bundling `tor` and the transport clients with I2P.
3. Volunteer I2P bridges: unlisted routers reachable through a pluggable
   transport and handed out like Tor bridges. This avoids exits entirely, but
   needs bridge distribution infrastructure.
4. ~~Per-connection SOCKS credentials for Tor circuit isolation.~~ Done:
   `i2np.ntcp.proxy.circuits`, default 8.
