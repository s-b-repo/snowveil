# Security, quality and performance audit of this fork

This document summarises the audit of the Snowflake pluggable transport
carried out on branch `audit/security-quality-perf`, what was fixed, and
what was deliberately left alone.

## Fixed

### Broker: handler hang when a proxy times out (security, DoS)

`Snowflake.offerChannel` was unbuffered, and `ClientOffers` sent on it with
no `select`. When the broker's per-poll timeout goroutine won the race and
stopped receiving, the send had no receiver, so the client's HTTP handler
blocked forever — one leaked goroutine (and one hung connection) per
occurrence, triggered by a client offer arriving around the moment a proxy
timed out.

* Buffer the channel by 1 and deliver the offer with a `select` on the
  client's context, so a cancelled or timed-out request can never block a
  handler.
* If delivery loses the race, the snowflake is dropped from the
  `idToSnowflake` bookkeeping and the client receives `timeout` instead of
  hanging.
* Regression test `broker/ipc_regression_test.go` reproduces the race.

### Server: broken HMAC in pconn selection (security)

`lookupPacketConn` used `hmac.New(sha256.New, key).Sum(clientID[:])`, which
appends the digest of the *empty* message to the ClientID instead of hashing
the ClientID under the key. The per-process `clientIDLookupKey` therefore had
no effect and a client could steer itself to a chosen turbotunnel instance
by choosing its ClientID.

* Write the ClientID into the MAC, then hash. Split out
  `lookupPacketConnIndex` so the mapping is testable.

### Proxy: `webRTCConn.Write` ignored errors and could panic (security, DoS)

`Write`:

* swallowed the error from `dc.Send`, reporting `len(b)` bytes sent even
  when nothing was written, so a dead data channel surfaced neither an error
  nor backpressure to the caller;
* blocked on `<-c.sendMoreCh` while holding `c.lock`, while the DataChannel
  `OnClose` callback did `close(conn.sendMoreCh)` and `OnBufferedAmountLow`
  kept sending on that channel — a `send on closed channel` panic.

Fixed by propagating `Send` errors, replacing the channel close with a
separate `done` channel that is closed idempotently from `Close` and from the
data-channel close callback, and returning `io.ErrClosedPipe` once the data
channel is gone. Covered by `proxy/lib/webrtcconn_test.go`.

### Broker: unbounded SQS handling and unvalidated queue names (security, DoS)

Every SQS message spawned a goroutine, each performing SQS API calls, so a
burst (or a malicious publisher) could fan out without bound. The client ID
was concatenated into `snowflake-client-<id>` without validation, meaning a
queue name was derived from unvalidated input. `SendMessage` and
`DeleteMessage` errors were discarded, and a failing poll spun in a tight
loop.

* Fixed worker pool (default 10) that drains what it already picked up before
  returning; graceful shutdown.
* Client IDs validated against the hex form clients actually send
  (`^[0-9a-fA-F]{8,64}$`) before use in a queue name.
* Exponential backoff (up to 1 minute) on poll errors.
* Errors from `SendMessage`/`DeleteMessage` are now logged.

### Broker/proxy/client: HTTP clients mutated or unbounded

* `broker/broker.go`, `server/server.go`, `server/lib/snowflake.go`,
  `probetest/probetest.go`: HTTP servers had no read/header/write/idle
  timeouts (slowloris-friendly). Added, sized so that the deliberately
  blocking `/client` and `/proxy` handlers (5s and 10s) still work.
* `proxy/lib/snowflake.go` `newSignalingServer` mutated
  `http.DefaultTransport`'s `ResponseHeaderTimeout` for the whole process.
  Now clones the transport.
* `server/server.go` `handleConn`: the ORPort dial had no timeout. Now
  bounded by 30s.

### Broker: SDP answer validation (quality)

`validateSDP` only checked that the raw request body contained the substring
`a=candidate` — it never looked at the SDP, so unparsable or data-channel-less
answers passed. Now the answer request is decoded, its session description
parsed, and an `application` (data channel) media section with at least one
ICE candidate is required. Tested in `broker/http_test.go`.

### Proxy: an empty relay hostname pattern allowed any relay (security)

`namematcher.NewNameMatcher("")` is a suffix matcher with an empty suffix,
i.e. `IsMember` matches *every* hostname. Library users that left
`RelayDomainNamePattern` blank were therefore accepting any relay URL the
broker sent. `Start()` now reverts the blank to
`DefaultRelayDomainNamePattern` (the same value as the
`--allowed-relay-hostname-pattern` flag default). The CLI behaviour is
unchanged because it always passes an explicit pattern.

### Code quality

* Removed deprecated `rand.Seed(time.Now().UnixNano())` calls (the global
  source has been randomly seeded since Go 1.20).
* Deduplicated `limitedRead` (copied verbatim in `proxy/lib` and
  `client/lib`) into `common/util.LimitedRead`, with a test.
* `server/server.go` dial timeout as above.

## Performance

### Client: DataChannel send backpressure

`WebRTCPeer.Write` handed each write straight to `DataChannel.Send`, which
only appends to SCTP's pending queue (pion's `Send` does not block unless
`SetSCTPBlockWrite` is enabled). A local reader faster than the network could
grow the send buffer without bound. Writes now stop once
`maxBufferedAmount` (512 KB) is queued and wait for
`BufferedAmountLow`/close — matching what the proxy already does.

Existing KCP/smux tuning (window size, `MaxStreamBuffer`) was reviewed and
left as is: it was deliberately tuned upstream for the redialing single
WebRTC path (pluggable-transports/snowflake#40026).

## Verified

* `go build ./...`, `go vet ./...` clean.
* `go test ./...` clean, and clean again with `-race`.

## Known limitations (deliberately not changed)

* `handler.pconns` index assignment is only as unpredictable as the
  16-byte `clientIDLookupKey`; an attacker observing the mapping can infer
  the key. Making it unguessable requires per-source keys.
* `proxyAnswers` answers a client's session ID without authenticating the
  *proxy*: anyone who learns a live Sid can inject an SDP answer for that
  client. Changing that would need a shared secret between broker and proxy
  (a signing key, or a broker-issued per-session token), which is a
  protocol change.
* The broker trusts the `Snowflake-NAT-Type` header on legacy `/client`
  requests, so a client can claim any NAT type to influence snowflake
  matching.
* `broker/bridge-list.go` and the rate limiting map were reviewed and found
  correct (heap/map consistency is enforced by the existing panics).
* The broker stores masked IPs with HMAC-SHA3 but rotates the key on restart;
  daily-stats continuity across restarts is lost by design (config note, not
  a bug).