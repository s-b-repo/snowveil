package net.i2p.router.transport.ntcp;

import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.ConcurrentHashMap;

import net.i2p.I2PAppContext;
import net.i2p.data.DataFormatException;
import net.i2p.data.Hash;
import net.i2p.data.i2np.DatabaseStoreMessage;
import net.i2p.data.router.RouterAddress;
import net.i2p.data.router.RouterInfo;
import net.i2p.router.OutNetMessage;
import net.i2p.router.Router;
import net.i2p.router.RouterContext;
import net.i2p.router.transport.TransportUtil;
import net.i2p.util.Addresses;
import net.i2p.util.Log;
import net.i2p.util.SecureFileOutputStream;
import net.i2p.util.SimpleTimer2;

/**
 *  Unlisted I2P bridges, so that a censor cannot block every way in by
 *  collecting router addresses from the public netDb.
 *
 *  Bridge (i2np.ntcp.bridge=true): accepts NTCP2 connections but publishes no
 *  IP address or port. It writes its bridge line to i2pbridge.txt, for the
 *  operator to share privately. When a client connects, the bridge sends its
 *  current RouterInfo and a starter set of fresh router infos, so the client
 *  never needs the public reseed servers.
 *
 *  Client (i2np.ntcp.bridges=one or more bridge lines): connects only to
 *  its bridges, through the NTCP proxy if one is configured. It runs hidden,
 *  keeps a session to its bridges, and its tunnels use a bridge as the hop
 *  next to it. No other router ever sees a connection from the client's IP.
 *
 *  I2P tunnels are one-way: in a client's inbound tunnel the hop before the
 *  bridge must deliver to the bridge, and only routers the bridge is already
 *  connected to can. So the RouterInfos a bridge sends its clients are those
 *  of its current outbound neighbors, refreshed every two minutes, and a
 *  client uses them as the hop before the bridge.
 *
 *  @since 0.9.72
 */
public class I2PBridges {
    /** Run as an unlisted bridge. Restart required. */
    public static final String PROP_BRIDGE = "i2np.ntcp.bridge";
    /** Bridge lines to use, separated by whitespace or commas. Restart required. */
    public static final String PROP_BRIDGES = "i2np.ntcp.bridges";
    /** Written to the router directory by a bridge */
    public static final String LINE_FILE = "i2pbridge.txt";

    private static final long CONNECT_INTERVAL = 30*1000;
    private static final int MAX_CONNECTED_BRIDGES = 3;
    private static final long LINE_INTERVAL = 30*60*1000;
    private static final long LINE_RETRY = 30*1000;
    /** a client gets a starter set at most this often */
    private static final long STARTER_INTERVAL = 30*60*1000;
    /** at most this many neighbors per advertisement */
    private static final int MAX_NEIGHBORS = 40;
    private static final long NEIGHBOR_INTERVAL = 2*60*1000;
    /** a client uses neighbors advertised this recently */
    public static final long NEIGHBOR_MAX_AGE = 4*60*1000;
    private static final int STARTER_BATCH = 10;
    private static final long STARTER_BATCH_DELAY = 500;
    /** only send router infos the client will accept as current */
    private static final long STARTER_MAX_AGE = 6*60*60*1000L;

    /** parsed bridge hashes by setting value, for the tunnel peer selectors */
    private static final Map<String, Set<Hash>> _hashCache = new ConcurrentHashMap<String, Set<Hash>>(2);
    /** client: per router context, bridge to (neighbor to time advertised) */
    private static final Map<RouterContext, Map<Hash, Map<Hash, Long>>> _neighbors =
        new WeakHashMap<RouterContext, Map<Hash, Map<Hash, Long>>>(1);

    private final RouterContext _context;
    private final Log _log;
    private final NTCPTransport _transport;
    private final boolean _server;
    private final boolean _client;
    /** client only: hash to bridge, in configured order */
    private final Map<Hash, I2PBridgeLine> _bridges;
    /** server only: client hash to last starter set time, bounded */
    private final Map<Hash, Long> _starterSent;
    private volatile boolean _running;
    private volatile String _line;
    private boolean _lineErrorLogged;

    I2PBridges(RouterContext ctx, NTCPTransport transport) {
        _context = ctx;
        _log = ctx.logManager().getLog(I2PBridges.class);
        _transport = transport;
        _server = isBridgeServer(ctx);
        _client = isBridgeClient(ctx);
        _bridges = new LinkedHashMap<Hash, I2PBridgeLine>(4);
        _starterSent = new LinkedHashMap<Hash, Long>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<Hash, Long> e) { return size() > 1000; }
        };
        if (_client) {
            List<String> errors = new ArrayList<String>(2);
            for (I2PBridgeLine b : I2PBridgeLine.parseAll(ctx.getProperty(PROP_BRIDGES),
                                                          ctx.router().getNetworkID(), errors)) {
                if (!b.getHash().equals(ctx.routerHash()))
                    _bridges.put(b.getHash(), b);
            }
            for (String e : errors)
                _log.logAlways(Log.WARN, "Ignoring invalid I2P bridge line: " + e);
            if (_bridges.isEmpty())
                _log.log(Log.CRIT, PROP_BRIDGES + " has no valid bridge line;" +
                                   " no peer connections will be made until it is corrected");
            else
                _log.logAlways(Log.WARN, "Connecting to the I2P network only through " + _bridges.size() +
                                         " I2P bridge(s); SSU2, UPnP, inbound connections and reseeding are disabled");
        }
        if (_server)
            _log.logAlways(Log.WARN, "Running as an unlisted I2P bridge; this router's IP address is not published");
    }

    /** @return true if this router is configured as an unlisted bridge */
    public static boolean isBridgeServer(I2PAppContext ctx) {
        return ctx.getBooleanProperty(PROP_BRIDGE);
    }

    /**
     *  @return true if bridge lines are configured, valid or not, so callers can fail closed
     */
    public static boolean isBridgeClient(I2PAppContext ctx) {
        String s = ctx.getProperty(PROP_BRIDGES);
        return s != null && s.trim().length() > 0;
    }

    /**
     *  The configured bridges' hashes. Parses and caches the setting;
     *  for callers outside the transport, such as tunnel peer selection.
     *
     *  @return non-null, empty if not a bridge client
     */
    public static Set<Hash> getBridgeHashes(RouterContext ctx) {
        String s = ctx.getProperty(PROP_BRIDGES);
        if (s == null || s.trim().length() == 0)
            return Collections.emptySet();
        Set<Hash> rv = _hashCache.get(s);
        if (rv == null) {
            Set<Hash> h = new HashSet<Hash>(4);
            for (I2PBridgeLine b : I2PBridgeLine.parseAll(s, ctx.router().getNetworkID(), null))
                h.add(b.getHash());
            rv = Collections.unmodifiableSet(h);
            if (_hashCache.size() > 4)
                _hashCache.clear();
            _hashCache.put(s, rv);
        }
        return rv;
    }

    boolean isServer() { return _server; }

    boolean isClient() { return _client; }

    /** client: is this one of our bridges? */
    boolean isBridge(Hash h) { return _bridges.containsKey(h); }

    /** client: the bridge's unpublished NTCP2 address, or null if not a bridge */
    RouterAddress getAddress(Hash h) {
        I2PBridgeLine b = _bridges.get(h);
        return b != null ? b.getAddress() : null;
    }

    /** client: configured bridges */
    Collection<I2PBridgeLine> getBridges() { return Collections.unmodifiableCollection(_bridges.values()); }

    /** server: the current line, or null before it is generated */
    String getLine() { return _line; }

    synchronized void start() {
        if (_running)
            return;
        _running = true;
        if (_client && !_bridges.isEmpty())
            new Connector().schedule(2*1000);
        if (_server) {
            new LineWriter().schedule(LINE_RETRY);
            new NeighborAdvertiser().schedule(NEIGHBOR_INTERVAL);
        }
    }

    synchronized void stop() {
        _running = false;
    }

    // ---- client ----

    /**
     *  Keep sessions to up to three bridges. The first message to a bridge uses
     *  the bridge line's RouterInfo as its target, because the bridge's
     *  published RouterInfo has no address and may not be in our netDb yet.
     */
    private class Connector extends SimpleTimer2.TimedEvent {
        Connector() { super(_context.simpleTimer2()); }

        public void timeReached() {
            if (!_running)
                return;
            try {
                connectBridges();
            } catch (RuntimeException re) {
                _log.error("I2P bridge connector error", re);
            }
            schedule(CONNECT_INTERVAL);
        }
    }

    private void connectBridges() {
        RouterInfo us = _context.router().getRouterInfo();
        if (us == null)
            return;
        List<I2PBridgeLine> bridges = new ArrayList<I2PBridgeLine>(_bridges.values());
        Collections.shuffle(bridges, _context.random());
        int connected = 0;
        for (I2PBridgeLine b : bridges) {
            Hash h = b.getHash();
            // A ban on a bridge only hurts us: it is our only way out
            if (_context.banlist().isBanlisted(h)) {
                _context.banlist().unbanlistRouter(h);
                if (_log.shouldWarn())
                    _log.warn("Lifted ban on " + b);
            }
            if (_transport.isEstablished(h)) {
                connected++;
                String why = unusableReason(h);
                if (why != null && _log.shouldWarn())
                    _log.warn(b + " is connected but cannot be used in tunnels: " + why);
            }
        }
        for (I2PBridgeLine b : bridges) {
            if (connected >= MAX_CONNECTED_BRIDGES)
                break;
            Hash h = b.getHash();
            if (_transport.isEstablished(h) || _transport.isConnecting(h))
                continue;
            DatabaseStoreMessage dsm = new DatabaseStoreMessage(_context);
            dsm.setEntry(us);
            dsm.setMessageExpiration(_context.clock().now() + 60*1000);
            OutNetMessage msg = new OutNetMessage(_context, dsm, _context.clock().now() + 60*1000,
                                                  OutNetMessage.PRIORITY_MY_NETDB_STORE, b.getRouterInfo());
            _transport.send(msg);
            connected++;
            if (_log.shouldInfo())
                _log.info("Connecting to " + b);
        }
    }

    /**
     *  @return why tunnel building cannot use this connected bridge, or null if it can
     */
    private String unusableReason(Hash h) {
        RouterInfo ri = _context.netDb().lookupRouterInfoLocally(h);
        if (ri == null)
            return "its RouterInfo is not in our netDb";
        if (!_context.profileOrganizer().isSelectable(h))
            return "not selectable (caps " + ri.getCapabilities() + ')';
        return null;
    }

    // ---- server ----

    /**
     *  A client connected. Send our current RouterInfo now: the client may
     *  only have the bridge line. Then our neighbors, which are also its first
     *  routers, so it never needs the public reseed servers. A client gets a
     *  full set at most once per half hour per connection burst; the periodic
     *  advertisement keeps it current.
     */
    void inboundEstablished(NTCPConnection con) {
        if (!_server || !_running)
            return;
        con.sendOurRouterInfo(false);
        Hash peer = con.getRemotePeer() != null ? con.getRemotePeer().calculateHash() : null;
        if (peer == null)
            return;
        long now = _context.clock().now();
        synchronized (_starterSent) {
            Long last = _starterSent.get(peer);
            if (last != null && now - last.longValue() < STARTER_INTERVAL)
                return;
            _starterSent.put(peer, Long.valueOf(now));
        }
        new NeighborSender(peer, selectNeighbors(peer)).schedule(1000);
    }

    /** Every two minutes, tell each connected client who we are connected to */
    private class NeighborAdvertiser extends SimpleTimer2.TimedEvent {
        NeighborAdvertiser() { super(_context.simpleTimer2()); }

        public void timeReached() {
            if (!_running)
                return;
            try {
                for (NTCPConnection con : _transport.getPeers()) {
                    if (!con.isInbound() || !con.isEstablished() || con.getRemotePeer() == null)
                        continue;
                    Hash client = con.getRemotePeer().calculateHash();
                    new NeighborSender(client, selectNeighbors(client)).schedule(_context.random().nextInt(5000));
                }
            } catch (RuntimeException re) {
                _log.error("I2P bridge neighbor error", re);
            }
            schedule(NEIGHBOR_INTERVAL);
        }
    }

    /** Sends router infos in small batches so the connection queue is not flooded */
    private class NeighborSender extends SimpleTimer2.TimedEvent {
        private final Hash _peer;
        private final List<RouterInfo> _toSend;

        NeighborSender(Hash peer, List<RouterInfo> toSend) {
            super(_context.simpleTimer2());
            _peer = peer;
            _toSend = toSend;
        }

        public void timeReached() {
            if (!_running || !_transport.isEstablished(_peer))
                return;
            RouterInfo target = _context.netDb().lookupRouterInfoLocally(_peer);
            if (target == null)
                return;
            int n = 0;
            while (!_toSend.isEmpty() && n++ < STARTER_BATCH) {
                RouterInfo ri = _toSend.remove(_toSend.size() - 1);
                DatabaseStoreMessage dsm = new DatabaseStoreMessage(_context);
                dsm.setEntry(ri);
                dsm.setMessageExpiration(_context.clock().now() + 60*1000);
                OutNetMessage msg = new OutNetMessage(_context, dsm, _context.clock().now() + 60*1000,
                                                      OutNetMessage.PRIORITY_HIS_NETDB_STORE, target);
                _transport.send(msg);
            }
            if (!_toSend.isEmpty())
                schedule(STARTER_BATCH_DELAY);
        }
    }

    /**
     *  Routers we have an established outbound session with: the only routers
     *  that can deliver to this unlisted bridge. Fresh and publicly reachable,
     *  so the client accepts them and can use them in tunnels.
     */
    List<RouterInfo> selectNeighbors(Hash client) {
        List<RouterInfo> rv = new ArrayList<RouterInfo>(MAX_NEIGHBORS);
        long cutoff = _context.clock().now() - STARTER_MAX_AGE;
        int netId = _context.router().getNetworkID();
        List<NTCPConnection> cons = new ArrayList<NTCPConnection>(_transport.getPeers());
        Collections.shuffle(cons, _context.random());
        for (NTCPConnection con : cons) {
            if (rv.size() >= MAX_NEIGHBORS)
                break;
            if (con.isInbound() || !con.isEstablished() || con.isClosed() || con.getRemotePeer() == null)
                continue;
            Hash h = con.getRemotePeer().calculateHash();
            if (h.equals(client) || _context.banlist().isBanlisted(h))
                continue;
            RouterInfo ri = _context.netDb().lookupRouterInfoLocally(h);
            if (ri == null || ri.getPublished() < cutoff || ri.getNetworkId() != netId)
                continue;
            if (ri.getCapabilities().indexOf(Router.CAPABILITY_UNREACHABLE) >= 0 || !hasPublicAddress(ri))
                continue;
            rv.add(ri);
        }
        return rv;
    }

    /**
     *  Bridge: is this connected peer one of our clients? Only clients can reach an
     *  unlisted bridge, and they publish no address. All of a client's tunnels pass
     *  through its bridge, so per-peer tunnel limits must not apply to it.
     */
    public static boolean isOwnClient(RouterContext ctx, Hash h) {
        if (h == null || !isBridgeServer(ctx) || !ctx.commSystem().isEstablished(h))
            return false;
        RouterInfo ri = ctx.netDb().lookupRouterInfoLocally(h);
        if (ri == null)
            return false;
        for (RouterAddress a : ri.getAddresses()) {
            if (a.getHost() != null)
                return false;
        }
        return true;
    }

    // ---- client: neighbors each bridge advertised ----

    /**
     *  A bridge sent us a router info: it is connected to that router.
     *  Called for every router info store received directly from a peer.
     */
    public static void noteNeighbor(RouterContext ctx, Hash from, Hash router) {
        if (from == null || router == null || from.equals(router))
            return;
        if (!getBridgeHashes(ctx).contains(from))
            return;
        long now = ctx.clock().now();
        synchronized (_neighbors) {
            Map<Hash, Map<Hash, Long>> byBridge = _neighbors.get(ctx);
            if (byBridge == null) {
                byBridge = new HashMap<Hash, Map<Hash, Long>>(4);
                _neighbors.put(ctx, byBridge);
            }
            Map<Hash, Long> n = byBridge.get(from);
            if (n == null) {
                n = new LinkedHashMap<Hash, Long>(64, 0.75f, true) {
                    @Override
                    protected boolean removeEldestEntry(Map.Entry<Hash, Long> e) { return size() > 4 * MAX_NEIGHBORS; }
                };
                byBridge.put(from, n);
            }
            n.put(router, Long.valueOf(now));
        }
    }

    /**
     *  @return routers the bridge advertised within maxAge, possibly empty
     */
    public static List<Hash> getNeighbors(RouterContext ctx, Hash bridge, long maxAge) {
        long cutoff = ctx.clock().now() - maxAge;
        List<Hash> rv = new ArrayList<Hash>();
        synchronized (_neighbors) {
            Map<Hash, Map<Hash, Long>> byBridge = _neighbors.get(ctx);
            Map<Hash, Long> n = byBridge != null ? byBridge.get(bridge) : null;
            if (n != null) {
                for (Map.Entry<Hash, Long> e : n.entrySet()) {
                    if (e.getValue().longValue() >= cutoff)
                        rv.add(e.getKey());
                }
            }
        }
        return rv;
    }

    private static boolean hasPublicAddress(RouterInfo ri) {
        for (RouterAddress a : ri.getAddresses()) {
            byte[] ip = a.getIP();
            if (ip != null && a.getPort() > 0 && TransportUtil.isPubliclyRoutable(ip, true))
                return true;
        }
        return false;
    }

    /** (Re)write the bridge line when it changes */
    private class LineWriter extends SimpleTimer2.TimedEvent {
        LineWriter() { super(_context.simpleTimer2()); }

        public void timeReached() {
            if (!_running)
                return;
            boolean ok = false;
            try {
                ok = writeLine();
            } catch (RuntimeException re) {
                _log.error("I2P bridge line error", re);
            }
            schedule(ok ? LINE_INTERVAL : LINE_RETRY);
        }
    }

    /**
     *  Sign a RouterInfo carrying our unpublished NTCP2 address and write the line.
     *  @return true if the line is current
     */
    boolean writeLine() {
        RouterInfo pub = _context.router().getRouterInfo();
        int port = _transport.getBridgeListenPort();
        if (pub == null || port <= 0)
            return false;
        String host = bridgeHost();
        if (host == null) {
            if (!_lineErrorLogged) {
                _lineErrorLogged = true;
                _log.error("Cannot write the I2P bridge line: no public IPv4 address found." +
                           " Set " + NTCPTransport.PROP_I2NP_NTCP_HOSTNAME + " to this bridge's public IP address");
            }
            return false;
        }
        String line;
        try {
            RouterInfo priv = new RouterInfo();
            priv.setIdentity(pub.getIdentity());
            priv.setPublished(_context.clock().now());
            priv.setOptions(pub.getOptions());
            priv.setAddresses(Collections.singletonList(_transport.createBridgeAddress(host, port)));
            priv.sign(_context.keyManager().getSigningPrivateKey());
            line = I2PBridgeLine.encode(priv);
        } catch (DataFormatException dfe) {
            _log.error("Cannot sign the I2P bridge line", dfe);
            return false;
        }
        // The signature and timestamp change each time; rewrite only for a new address or key
        String old = _line;
        if (old != null && sameEndpoint(old, line))
            return true;
        File f = new File(_context.getRouterDir(), LINE_FILE);
        try (OutputStream os = new SecureFileOutputStream(f);
             Writer w = new OutputStreamWriter(os, StandardCharsets.UTF_8)) {
            w.write("# I2P bridge line for this router. Give it only to people you trust, privately.\n" +
                    "# Anyone who has it can learn this router's IP address and connect to it.\n" +
                    "# Users add it to i2np.ntcp.bridges in router.config and restart.\n");
            w.write(line);
            w.write('\n');
        } catch (IOException ioe) {
            _log.error("Cannot write the I2P bridge line to " + f, ioe);
            return false;
        }
        _line = line;
        _log.logAlways(Log.WARN, "I2P bridge line written to " + f);
        return true;
    }

    private boolean sameEndpoint(String a, String b) {
        try {
            int netId = _context.router().getNetworkID();
            RouterAddress x = I2PBridgeLine.parse(a, netId).getAddress();
            RouterAddress y = I2PBridgeLine.parse(b, netId).getAddress();
            return x.getHost().equals(y.getHost()) && x.getPort() == y.getPort() &&
                   x.getOption("s").equals(y.getOption("s")) && x.getOption("i").equals(y.getOption("i"));
        } catch (IllegalArgumentException iae) {
            return false;
        }
    }

    /** configured host name or IP, else the first public IPv4 interface address */
    private String bridgeHost() {
        String host = _context.getProperty(NTCPTransport.PROP_I2NP_NTCP_HOSTNAME);
        if (host != null && host.trim().length() > 0) {
            byte[] ip = Addresses.getIP(host.trim());
            return ip != null ? Addresses.toString(ip) : null;
        }
        for (String a : Addresses.getAddresses(false, false)) {
            byte[] ip = Addresses.getIP(a);
            if (ip != null && ip.length == 4 && TransportUtil.isPubliclyRoutable(ip, false))
                return a;
        }
        return null;
    }
}
