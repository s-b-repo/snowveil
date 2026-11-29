# NAT traversal and tunnel creation reliability

These changes address failures in SSU2 introduction and tunnel peer selection
when a router is firewalled, its UDP port is translated, or only some transports
are available.

## External address discovery and established SSU2 sessions

When a NAT changes a peer’s IP or port, the router can keep the established
session keys and connection IDs. The wire exchange uses the existing SSU2 Path
Challenge and Path Response blocks. Both the sender and the receive index use
the validated IP and port as one endpoint. A short encrypted keepalive from a
new endpoint can find its session by connection ID, including a minimum-size
40-byte packet. Earlier builds could validate an IP
change and then send to the old IP paired with the new port.

| Event | Router behavior |
| --- | --- |
| A peer reports our external address | The router checks up to four recent observations in that address family. Two reports must agree within ten minutes, from distinct router identities on distinct IPv4 /16 or IPv6 /32 prefixes. An unrelated report may arrive between them. IPv4 without UPnP requires agreement on both IP and port. IPv6 and UPnP retain the local port policy. |
| Authenticated session traffic arrives from a new endpoint | A fresh packet with the highest received number can start one challenge for a valid endpoint in the same address family. Application data continues to the established endpoint during validation. |
| The first challenge is lost | A second authenticated datagram from the candidate earns a retry. If it arrives early, one timer sends the challenge when the session’s retransmission timeout elapses (initially 1–5 seconds). A burst earns at most one pending retry. The delay doubles after each retry. Each attempt allows four sends and expires after 30 seconds. |
| A challenge arrives from a new endpoint | The router addresses the response to the source after checking the address, port and blocklists. Replies to unvalidated endpoints share a limit of one per second per session. |
| A response arrives | A timely match on both the challenge and candidate endpoint permits the move if the session still owns its original endpoint and connection ID, and the candidate endpoint is free. A packet from the established path cancels pending validation. |

Each reporter identity or network prefix has at most one pending observation.
A newer report from either replaces the earlier one. Confirmation clears all
pending observations in the family. A report matching the router's stored
mapping also clears outstanding alternatives. This keeps a NAT that assigns
different ports per destination from repeatedly switching the stored port as
reports alternate. A peer still reporting a stale stored mapping can therefore
delay confirmation of a replacement. Expired observations are ineligible at ten
minutes and periodic maintenance discards them even if traffic stops. The relay
proximity check retains the corroborated local network prefix. A single peer
can supply a provisional hint during startup, and it expires if no peer follows
up. These checks use reports peers already send during ordinary operation.
Routine decision and rebuild messages identify the address family and outcome.
The router's separate configuration and IP-change event history still record
accepted address changes.
Discovery can still take time on a router with very few peers. The report and
migration diagnostics omit the pair of endpoints. Routine bad data headers,
authentication failures and duplicates use debug-level messages that omit peer
addresses and connection IDs. The SSU2 frame-overrun error and data-packet
exception handler omit packet contents.

Only the start of a valid candidate check signals congestion. An early candidate
packet previously lost its chance to trigger a retry. With the timer, two packets
sent close together can recover a session even if the peer then falls silent.
The callback rechecks the endpoint policy, session lifetime and deadline under
the same lock as packet processing. Cancellation invalidates the callback even
if a new validation starts before it runs. A single packet still earns only
the initial challenge.

The packet regressions use two established sessions and deliver encrypted
datagrams in memory. They cover a lost challenge, IP and port changes, retry
limits, expiry, blocked addresses, and the destination of the next outgoing
packet. A separate comparison with the prior consolidated build showed that an
unchanged peer could decrypt that packet after migration.

If UDP is blocked entirely, I2P can still use its existing outbound NTCP2
transport when a TCP peer is reachable. If both paths are blocked, this change
cannot establish connectivity. It does not conceal I2P traffic from a network
observer. See the [SSU2 connection migration specification](https://i2p.net/en/docs/specs/ssu2/#connection-migration)
and the [existing TCP fallback validation](NAT-RESTRICTIVE-NETWORKS.md).

## Connection establishment

- Inspect every advertised introducer before deciding that none is valid. An
  expired first entry no longer hides a valid later entry.
- Keep introducer lookups, connections, and relay responses pending while they
  can still complete. Reuse an existing connection attempt to an introducer
  instead of marking it rejected.
- Poll asynchronous introduction work without increasing the relay retry
  backoff. Keep the existing 15-second introduction deadline and 25-second total
  establishment limit.
- Use the stored external UDP endpoint in signed relay requests and responses.
  The local socket port may differ after NAT, and IPv4 and IPv6 can use different
  ports. Prefer the stored endpoint because a firewalled router's published
  address may omit its port.
- Apply IPv4 symmetric-NAT restrictions to IPv4. They no longer disable IPv6
  introduction or optional IPv6 handshake tokens. Capacity checks still apply.
- Refresh the keepalive window when reusing a published introducer, verify its
  identity and connection family, and respect the requested introducer count.
- Retain the introduction nonce until a validated hole punch, handshake
  completion, or timeout. A hole punch can correct the reported UDP source port
  after a relay response, including while a SessionRequest is awaiting a reply.
  Preserve the Noise state and encrypted retransmission bytes, and freeze the
  endpoint after SessionCreated authentication.
- Reject malformed or unauthenticated introduction packets before consuming
  their nonce or changing the target's state. Conditional map updates prevent
  a corrected endpoint from replacing another connection attempt.
- Treat negotiated handshake versions 2, 3, and 4 as the SSU2 transport family
  during relaying and connection-ID registration, replacement, and cleanup.
  Signed relay bodies continue to use their specified version 2 format.
- Validate decoded introduction-key lengths and peer-test block lengths before
  constructing keys or extracting hashes and IP addresses.

SSU2's signed relay messages communicate the endpoints used for hole punching;
the protocol also describes the limitations of symmetric NAT and the use of
the hole punch's observed source port. See the
[SSU2 relay specification](https://www.i2p.net/en/docs/specs/ssu2/).

## Reconnecting after a mapping change

When the stored IPv4 or IPv6 endpoint changes, the router discards inbound
and outbound SSU2 tokens for that family. An unexpired token on the other
family can still start a direct Session Request, saving a Token Request and
Retry exchange. This also applies when the router keeps its address private.

The restart cache records each numeric external address together with its
observed port. A router reloads a family's unexpired tokens only when both
values match. An upgrade starts with an empty token cache once, because
older cache files could record the internal port for translated mappings.
The packet format and peer negotiation are unchanged. See the
[SSU2 token specification](https://i2p.net/en/docs/specs/ssu2/#tokens).

## Tunnel peer selection

- Distinguish the transports a peer can initiate from addresses that accept
  incoming connections. Outbound-only NTCP2/SSU2 addresses no longer count as
  dialable destinations. Introducer routes and established sessions remain
  usable.
- Include SSU2 when inferring IPv4 outbound support for a hidden router.
- Select an established adjacent peer when the local router has no advertised
  inbound route, including the period before it obtains introducers. Apply the
  existing bootstrap reply-path restrictions in this case too.
- Apply adjacent-hop compatibility filters before exploratory peer selection
  when NTCP or SSU is disabled, as already done for IPv6-only configurations.

## Verification

Run the regression tests and repository unit tests with a compatible JDK:

```sh
env JAVA_HOME=/path/to/jdk-17 ./gradlew --offline --no-daemon :router:test test
```

The router test task now includes tunnel-pool regressions. The old standalone
build-message experiment remains excluded, and its incorrect source exclusion
path is corrected.

Tests cover translated relay ports, signed relay processing, IPv4/IPv6
separation, introducer reuse, asynchronous establishment and its deadlines,
directional transport compatibility, and connected-peer selection behind a
firewall. These tests exercise local protocol and selection behavior. They do
not measure live tunnel build success rates or prove traversal across every
NAT implementation.

Validation on 2026-11-11 with OpenJDK 17.0.20.1: **518 JUnit tests and 46
Scala tests passed**, including 81 new router regression/control tests. ScalaTest
reports one existing pending test. The router suite contains 143 passing tests.
For the initial set of 45 regressions, an isolated comparison with the original
establishment manager, introduction manager, connectivity checker and peer
selectors reproduced 36 failures. The expanded suite passes with the updated
implementations. `git diff --check` passed.

The follow-up regression suite covers both relay/hole-punch arrival orders,
authenticated source-port corrections, duplicates, endpoint collisions, late
rejections, nonce cleanup, malformed peer-test packets, and SSU2 versions 2–4.
The finite live-network harness and reproduction commands are in
[tests/live/README.md](../tests/live/README.md).

The completed UDP-only live run established two introducer-dependent peer
connections and completed 74 tunnel round trips, including tunnel renewal with
two-hop pools in both directions. See the
[live validation report](LIVE-NAT-VALIDATION.md) for the artifact hashes,
measurements, unsuccessful attempts, and testing limits.
