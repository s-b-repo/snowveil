package net.i2p.router.transport.ntcp;

import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import java.util.Set;

import net.i2p.crypto.SHA256Generator;
import net.i2p.data.DataHelper;
import net.i2p.data.Hash;
import net.i2p.router.RouterContext;
import net.i2p.router.transport.tor.ManagedTor;
import net.i2p.router.transport.tor.TorManager;
import net.i2p.router.transport.tor.TorTransport;
import net.i2p.util.RandomSource;

/**
 *  The outbound proxies configured in {@link NTCPTransport#PROP_PROXY}, used
 *  together.
 *
 *  The setting is a list separated by commas or spaces. Each entry is one of:
 *  <pre>
 *    socks5://[user:password@]host:port   any SOCKS 5 proxy
 *    http://[user:password@]host:port     an HTTP proxy that allows CONNECT
 *    tor://host:port                      the SOCKS port of a Tor client you run,
 *                                         such as Tor (9050) or Tor Browser (9150)
 *    snowflake | webtunnel | obfs4 | meek a Tor started by the router, reaching
 *                                         the Tor network through these bridges
 *    tor                                  a Tor started by the router, without bridges
 *  </pre>
 *  All keywords share one router-managed Tor. If any bridge keyword is given,
 *  that Tor uses bridges only.
 *
 *  Each connection uses one proxy, chosen at random weighted by how fast each
 *  has recently connected to peers, so the fastest working path carries most
 *  connections while the others keep being measured. A proxy that fails is
 *  avoided with exponential backoff, from 10 seconds to 10 minutes, while
 *  another is working. When none is working, the one due soonest is tried, so
 *  the router never stalls and never connects directly. A router-managed Tor
 *  is used only once it has bootstrapped.
 *
 *  Through Tor, peers are spread over {@link #PROP_CIRCUITS} circuits with
 *  different exits by giving Tor different SOCKS credentials (Tor's default
 *  IsolateSOCKSAuth). No single exit then sees, or can block, the router's
 *  whole set of peers, and each peer keeps reusing a warm circuit. Credentials
 *  derive from a secret chosen at startup and are seen only by the local Tor.
 *
 *  @since 0.9.72
 */
public final class ProxyPool {

    /** number of Tor circuits to spread peer connections over; 0 disables isolation */
    public static final String PROP_CIRCUITS = "i2np.ntcp.proxy.circuits";
    public static final int DEFAULT_CIRCUITS = 8;
    static final int MAX_CIRCUITS = 256;
    static final long MIN_BACKOFF = 10*1000;
    static final long MAX_BACKOFF = 10*60*1000;
    /** latencies below this are noise for ranking */
    private static final double MIN_LATENCY = 50;
    private static final double EWMA_WEIGHT = 0.25;

    private final List<Endpoint> _endpoints;
    private final int _circuits;
    private final byte[] _secret;
    private final String[] _tokens;
    private final Random _random;

    private ProxyPool(List<Endpoint> endpoints, int circuits, Random random) {
        _endpoints = Collections.unmodifiableList(endpoints);
        _circuits = circuits;
        _random = random;
        _secret = new byte[32];
        random.nextBytes(_secret);
        _tokens = new String[circuits];
        for (int i = 0; i < circuits; i++)
            _tokens[i] = token("circuit:" + i);
    }

    /**
     *  The pool for i2np.ntcp.proxy, sharing the router-managed Tor if a keyword names it.
     *
     *  @param spec the proxy setting
     *  @throws IllegalArgumentException if invalid or a host cannot be resolved;
     *          the message never contains credentials
     */
    public static ProxyPool createFor(RouterContext ctx, String spec) throws IllegalArgumentException {
        Set<TorTransport> kw = keywords(spec);
        ManagedTor tor = kw.isEmpty() ? null : TorManager.get(ctx).getManagedTor();
        int circuits = ctx.getProperty(PROP_CIRCUITS, DEFAULT_CIRCUITS);
        try {
            return parse(spec, circuits, tor, RandomSource.getInstance());
        } catch (UnknownHostException uhe) {
            throw new IllegalArgumentException("cannot resolve a proxy host name");
        }
    }

    /**
     *  @param spec the proxy setting
     *  @param circuits clamped to 0..MAX_CIRCUITS
     *  @param managed the router-managed Tor, required if spec contains a keyword
     *  @throws IllegalArgumentException if invalid; the message never contains credentials
     *  @throws UnknownHostException if a proxy host name cannot be resolved
     */
    static ProxyPool parse(String spec, int circuits, ManagedTor managed, Random random)
                          throws IllegalArgumentException, UnknownHostException {
        List<String> entries = split(spec);
        if (entries.isEmpty())
            throw new IllegalArgumentException("no proxy specified");
        List<Endpoint> endpoints = new ArrayList<Endpoint>(entries.size());
        boolean haveManaged = false;
        for (String entry : entries) {
            if (TorTransport.forKeyword(entry) != null) {
                if (managed == null)
                    throw new IllegalArgumentException("no router-managed Tor for \"" + entry + '"');
                if (!haveManaged) {
                    endpoints.add(new Endpoint(managed));
                    haveManaged = true;
                }
                continue;
            }
            int sep = entry.indexOf("://");
            if (sep <= 0)
                throw new IllegalArgumentException("unknown proxy; use socks5://, http://, tor://host:port, " +
                                                   "or snowflake, webtunnel, obfs4, meek or tor");
            boolean tor = entry.substring(0, sep).equalsIgnoreCase("tor");
            OutboundProxy proxy = OutboundProxy.parse(tor ? "socks5" + entry.substring(sep) : entry);
            Endpoint e = new Endpoint(proxy, proxy.resolve(), tor);
            boolean dup = false;
            for (Endpoint old : endpoints) {
                if (old._address != null && old._address.equals(e._address) &&
                    old._proxy.getType() == proxy.getType()) {
                    dup = true;
                    break;
                }
            }
            if (!dup)
                endpoints.add(e);
        }
        circuits = Math.max(0, Math.min(MAX_CIRCUITS, circuits));
        return new ProxyPool(endpoints, circuits, random);
    }

    /**
     *  @return the Tor transport keywords in spec, ignoring other entries; empty if none or spec is null
     */
    public static Set<TorTransport> keywords(String spec) {
        Set<TorTransport> rv = EnumSet.noneOf(TorTransport.class);
        if (spec == null)
            return rv;
        for (String entry : split(spec)) {
            TorTransport t = TorTransport.forKeyword(entry);
            if (t != null)
                rv.add(t);
        }
        return rv;
    }

    private static List<String> split(String spec) {
        List<String> rv = new ArrayList<String>(4);
        if (spec == null)
            return rv;
        for (String s : DataHelper.split(spec.trim(), "[,\\s]+")) {
            if (s.length() > 0)
                rv.add(s);
        }
        return rv;
    }

    /** in configured order */
    public List<Endpoint> getEndpoints() { return _endpoints; }

    /** number of Tor circuits peers are spread over, 0 if isolation is disabled */
    public int getCircuits() { return _circuits; }

    /**
     *  @return true if some proxy can be tried now; false only while every
     *          proxy is a router-managed Tor that has not bootstrapped
     */
    public boolean isUsable() {
        for (Endpoint e : _endpoints) {
            if (e.isReady())
                return true;
        }
        return false;
    }

    /**
     *  Choose the proxy for one connection.
     *
     *  @return null if no proxy can be tried now
     */
    public Endpoint select() {
        return select(System.currentTimeMillis());
    }

    /** @param now System.currentTimeMillis() */
    Endpoint select(long now) {
        List<Endpoint> ready = new ArrayList<Endpoint>(_endpoints.size());
        for (Endpoint e : _endpoints) {
            if (e.isReady())
                ready.add(e);
        }
        if (ready.isEmpty())
            return null;
        List<Endpoint> healthy = new ArrayList<Endpoint>(ready.size());
        for (Endpoint e : ready) {
            if (e.isHealthy(now))
                healthy.add(e);
        }
        if (healthy.isEmpty()) {
            Endpoint soonest = null;
            for (Endpoint e : ready) {
                if (soonest == null || e.retryAfter() < soonest.retryAfter())
                    soonest = e;
            }
            return soonest;
        }
        if (healthy.size() == 1)
            return healthy.get(0);
        // An unmeasured proxy is weighted like the best measured one, so it gets tried
        double[] weights = new double[healthy.size()];
        double best = 0;
        for (int i = 0; i < weights.length; i++) {
            weights[i] = healthy.get(i).weight();
            best = Math.max(best, weights[i]);
        }
        if (best <= 0)
            best = 1;
        double total = 0;
        for (int i = 0; i < weights.length; i++) {
            if (weights[i] <= 0)
                weights[i] = best;
            total += weights[i];
        }
        double r = _random.nextDouble() * total;
        for (int i = 0; i < weights.length; i++) {
            r -= weights[i];
            if (r < 0)
                return healthy.get(i);
        }
        return healthy.get(weights.length - 1);
    }

    /**
     *  The proxy for reseeding and other one-off fetches: the first in the
     *  configured order, skipping a router-managed Tor that cannot start.
     *
     *  @return non-null
     */
    public Endpoint getPreferred() {
        for (Endpoint e : _endpoints) {
            if (!e.isManaged() || e._tor.getState() != ManagedTor.State.FAILED)
                return e;
        }
        return _endpoints.get(0);
    }

    /**
     *  SOCKS credentials that put this peer on one of the isolated Tor circuits.
     *  The same peer always gets the same circuit group while the router runs.
     *
     *  @return {user, password}, or null to use the proxy's configured credentials:
     *          for a proxy that is not Tor, has configured credentials, or when
     *          isolation is disabled
     */
    public String[] isolation(Endpoint e, Hash peer) {
        if (!usesIsolation(e) || _circuits <= 0)
            return null;
        byte[] in = new byte[_secret.length + Hash.HASH_LENGTH];
        System.arraycopy(_secret, 0, in, 0, _secret.length);
        System.arraycopy(peer.getData(), 0, in, _secret.length, Hash.HASH_LENGTH);
        byte[] h = SHA256Generator.getInstance().calculateHash(in).getData();
        long v = ((h[0] & 0xffL) << 24) | ((h[1] & 0xff) << 16) | ((h[2] & 0xff) << 8) | (h[3] & 0xff);
        String t = _tokens[(int) (v % _circuits)];
        return new String[] { t, t };
    }

    /**
     *  SOCKS credentials for a stream group other than peers, such as
     *  "reseed" or "site:example.com", each on its own Tor circuits.
     *  Applies even when peer isolation is disabled.
     *
     *  @return {user, password}, or null for a proxy that is not Tor or has
     *          configured credentials
     */
    public String[] isolation(Endpoint e, String group) {
        if (!usesIsolation(e))
            return null;
        String t = token("group:" + group);
        return new String[] { t, t };
    }

    private static boolean usesIsolation(Endpoint e) {
        return e.isTor() && e.getUser() == null;
    }

    /** 20 hex characters derived from the secret and a label */
    private String token(String label) {
        byte[] l = DataHelper.getUTF8(label);
        byte[] in = new byte[_secret.length + l.length];
        System.arraycopy(_secret, 0, in, 0, _secret.length);
        System.arraycopy(l, 0, in, _secret.length, l.length);
        byte[] h = SHA256Generator.getInstance().calculateHash(in).getData();
        StringBuilder buf = new StringBuilder(20);
        for (int i = 0; i < 10; i++) {
            buf.append(Character.forDigit((h[i] >> 4) & 0xf, 16));
            buf.append(Character.forDigit(h[i] & 0xf, 16));
        }
        return buf.toString();
    }

    @Override
    public String toString() {
        StringBuilder buf = new StringBuilder(64);
        for (Endpoint e : _endpoints) {
            if (buf.length() > 0)
                buf.append(", ");
            buf.append(e);
        }
        return buf.toString();
    }

    /**
     *  One proxy and its recent performance.
     */
    public static final class Endpoint {
        private final OutboundProxy _proxy;
        private final InetSocketAddress _address;
        private final ManagedTor _tor;
        private final boolean _isTor;
        // guarded by this
        private int _consecutiveFailures;
        private long _retryAfter;
        private double _latency = -1;
        private long _connects;
        private long _failures;

        /** an external proxy */
        Endpoint(OutboundProxy proxy, InetSocketAddress address, boolean isTor) {
            _proxy = proxy;
            _address = address;
            _tor = null;
            _isTor = isTor;
        }

        /** the router-managed Tor */
        Endpoint(ManagedTor tor) {
            _proxy = null;
            _address = null;
            _tor = tor;
            _isTor = true;
        }

        /** a Tor client, which supports circuit isolation */
        public boolean isTor() { return _isTor; }

        /** the Tor started by the router */
        public boolean isManaged() { return _tor != null; }

        /** @return null if external */
        public ManagedTor getManagedTor() { return _tor; }

        /** an HTTP CONNECT proxy rather than SOCKS 5 */
        public boolean isHTTP() { return _proxy != null && _proxy.getType() == OutboundProxy.Type.HTTP; }

        public String getHost() { return _tor != null ? "127.0.0.1" : _proxy.getHost(); }

        public int getPort() { return _tor != null ? _tor.getSocksPort() : _proxy.getPort(); }

        /** @return configured user name, or null */
        public String getUser() { return _proxy != null ? _proxy.getUser() : null; }

        /** @return configured password, or null */
        public String getPassword() { return _proxy != null ? _proxy.getPassword() : null; }

        /** @return the address to connect to, non-null */
        public InetSocketAddress getAddress() { return _tor != null ? _tor.getSocksAddress() : _address; }

        /** a router-managed Tor is ready once bootstrapped; an external proxy always is */
        public boolean isReady() { return _tor == null || _tor.isReady(); }

        synchronized boolean isHealthy(long now) { return now >= _retryAfter; }

        synchronized long retryAfter() { return _retryAfter; }

        /** 1/latency, or 0 if not yet measured */
        synchronized double weight() {
            return _latency > 0 ? 1 / Math.max(MIN_LATENCY, _latency) : 0;
        }

        /** @return recent time to connect to a peer in ms, or -1 if unknown */
        public synchronized long getLatency() { return (long) _latency; }

        /**
         *  The proxy connected to the peer.
         *  @param elapsed ms from starting the connection
         */
        public synchronized void connected(long elapsed) {
            _connects++;
            _consecutiveFailures = 0;
            _retryAfter = 0;
            double ms = Math.max(1, elapsed);
            _latency = _latency < 0 ? ms : (1 - EWMA_WEIGHT) * _latency + EWMA_WEIGHT * ms;
        }

        /** The proxy answered but could not reach this peer; the proxy itself works. */
        public synchronized void responded() {
            _consecutiveFailures = 0;
            _retryAfter = 0;
        }

        /** The proxy itself failed: unreachable, misconfigured or broken. */
        public void failed() {
            failed(System.currentTimeMillis());
        }

        /** @param now System.currentTimeMillis() */
        synchronized void failed(long now) {
            _failures++;
            _consecutiveFailures++;
            long backoff = Math.min(MAX_BACKOFF, MIN_BACKOFF << Math.min(_consecutiveFailures - 1, 8));
            _retryAfter = now + backoff;
        }

        /**
         *  @param ip peer IP, 4 or 16 bytes
         *  @param isolation from ProxyPool.isolation(), or null for the configured credentials
         */
        ProxyHandshake newHandshake(byte[] ip, int port, String[] isolation) {
            String user = isolation != null ? isolation[0] : getUser();
            String password = isolation != null ? isolation[1] : getPassword();
            if (_proxy != null)
                return _proxy.newHandshake(ip, port, user, password);
            return new ProxyHandshake.SOCKS5(ip, port, user, password);
        }

        /** never includes credentials */
        public String getDescription() {
            if (_tor != null)
                return _tor.getDescription();
            if (_isTor) {
                String host = _proxy.getHost();
                if (host.indexOf(':') >= 0)
                    host = '[' + host + ']';
                return "Tor at " + host + ':' + _proxy.getPort();
            }
            return _proxy.toString();
        }

        /** such as "working, connects in about 850 ms" */
        public synchronized String getStatus(long now) {
            if (_tor != null && !_tor.isReady())
                return "Tor " + _tor.getStatus();
            if (now < _retryAfter)
                return "failing, next try in " + DataHelper.formatDuration(_retryAfter - now) +
                       " (" + _failures + (_failures == 1 ? " failure, " : " failures, ") +
                       _connects + " connected)";
            if (_latency > 0)
                return "working, connects in about " + Math.round(_latency) + " ms (" + _connects + " connected)";
            return "not used yet";
        }

        @Override
        public String toString() { return getDescription(); }
    }
}
