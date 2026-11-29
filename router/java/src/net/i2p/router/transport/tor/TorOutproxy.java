package net.i2p.router.transport.tor;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.util.Locale;

import net.i2p.I2PAppContext;
import net.i2p.app.ClientApp;
import net.i2p.app.ClientAppManager;
import net.i2p.app.ClientAppState;
import static net.i2p.app.ClientAppState.*;
import net.i2p.app.Outproxy;
import net.i2p.router.RouterContext;
import net.i2p.router.transport.ntcp.NTCPTransport;
import net.i2p.router.transport.ntcp.ProxyPool;
import net.i2p.socks.SOCKS5Client;
import net.i2p.util.Addresses;
import net.i2p.util.Log;

/**
 *  Sends I2P's clearnet traffic out through Tor exit relays.
 *
 *  Registered as the router's local {@link Outproxy}, which I2P's HTTP proxy,
 *  CONNECT proxy and SOCKS client tunnels use for non-I2P hosts unless a
 *  tunnel sets i2ptunnel.useLocalOutproxy=false. Requests to .onion hosts
 *  then reach Tor onion services too.
 *
 *  Host names are sent to Tor unresolved, so no DNS query leaves this
 *  machine. Each site gets its own Tor circuit, as in Tor Browser, through
 *  SOCKS credentials derived from the site's name: an exit sees only the
 *  sites that share its circuit.
 *
 *  Configured with {@link #PROP_OUTPROXY}:
 *  <pre>
 *    i2p.tor.outproxy=true                    use the Tor or SOCKS proxies in i2np.ntcp.proxy
 *    i2p.tor.outproxy=snowflake               a router-managed Tor, such as with Snowflake
 *    i2p.tor.outproxy=tor://127.0.0.1:9050    an existing Tor client
 *  </pre>
 *  Restart required.
 *
 *  @since 0.9.72
 */
public class TorOutproxy implements ClientApp, Outproxy {

    public static final String PROP_OUTPROXY = "i2p.tor.outproxy";

    private static final int CONNECT_TIMEOUT = 10*1000;
    /** Tor may build a circuit and then connect to the site */
    private static final int SOCKS_TIMEOUT = 2*60*1000;

    private final I2PAppContext _context;
    private final ClientAppManager _mgr;
    private final Log _log;
    private final ProxyPool _pool;
    private volatile ClientAppState _state = INITIALIZED;

    /**
     *  @throws IllegalArgumentException if the setting is invalid or names no usable proxy
     */
    TorOutproxy(RouterContext ctx, TorManager tm) {
        this(ctx, ProxyPool.createFor(ctx, requireSpec(ctx)));
    }

    private static String requireSpec(I2PAppContext ctx) {
        String spec = getSpec(ctx);
        if (spec == null || spec.trim().length() == 0)
            throw new IllegalArgumentException(PROP_OUTPROXY + "=true uses the proxies in " +
                                               NTCPTransport.PROP_PROXY + ", which is not set; " +
                                               "name a Tor instead, such as snowflake or tor://127.0.0.1:9050");
        return spec;
    }

    /**
     *  For testing
     *  @param pool SOCKS endpoints only
     *  @throws IllegalArgumentException if the pool has an HTTP proxy
     */
    TorOutproxy(I2PAppContext ctx, ProxyPool pool) {
        _context = ctx;
        _mgr = ctx.clientAppManager();
        _log = ctx.logManager().getLog(TorOutproxy.class);
        if (pool == null)
            throw new IllegalArgumentException(PROP_OUTPROXY + " names no usable proxy");
        for (ProxyPool.Endpoint e : pool.getEndpoints()) {
            if (e.isHTTP())
                throw new IllegalArgumentException(PROP_OUTPROXY + " can use Tor and SOCKS 5 proxies only, not " + e);
        }
        _pool = pool;
    }

    /**
     *  @return true if PROP_OUTPROXY is set to anything but false
     */
    public static boolean isConfigured(I2PAppContext ctx) {
        String s = ctx.getProperty(PROP_OUTPROXY);
        if (s == null)
            return false;
        s = s.trim();
        return s.length() > 0 && !s.equalsIgnoreCase("false");
    }

    /**
     *  @return the proxy specification the outproxy uses, or null if not configured
     */
    public static String getSpec(I2PAppContext ctx) {
        if (!isConfigured(ctx))
            return null;
        String s = ctx.getProperty(PROP_OUTPROXY).trim();
        if (s.equalsIgnoreCase("true"))
            return ctx.getProperty(NTCPTransport.PROP_PROXY);
        return s;
    }

    /**
     *  Connect to a clearnet or onion host through Tor.
     *  Caller must close the socket.
     *
     *  @param host a host name, IPv4 literal or IPv6 literal with or without brackets
     */
    public Socket connect(String host, int port) throws IOException {
        if (_state != RUNNING)
            throw new IOException("Tor outproxy is not running");
        if (host == null || host.length() == 0 || port <= 0 || port > 65535)
            throw new IOException("bad outproxy target");
        if (host.startsWith("[") && host.endsWith("]"))
            host = host.substring(1, host.length() - 1);
        ProxyPool.Endpoint ep = _pool.select();
        if (ep == null)
            throw new IOException("Tor is not connected yet");
        InetSocketAddress addr = ep.getAddress();
        if (addr == null)
            throw new IOException("Tor is not connected yet");
        String[] creds = _pool.isolation(ep, "site:" + siteKey(host));
        String user = creds != null ? creds[0] : ep.getUser();
        String password = creds != null ? creds[1] : ep.getPassword();
        long start = System.currentTimeMillis();
        Socket s = new Socket();
        try {
            s.connect(addr, CONNECT_TIMEOUT);
        } catch (IOException ioe) {
            try { s.close(); } catch (IOException e) {}
            ep.failed();
            throw new IOException("cannot reach " + ep + ": " + ioe.getMessage());
        }
        try {
            s.setSoTimeout(SOCKS_TIMEOUT);
            // closes the socket on failure
            SOCKS5Client.connect(s, host, port, user, password);
            s.setSoTimeout(0);
        } catch (IOException ioe) {
            try { s.close(); } catch (IOException e) {}
            // The proxy answered, so it is working; the site may be down
            ep.responded();
            throw ioe;
        }
        ep.connected(System.currentTimeMillis() - start);
        if (_log.shouldDebug())
            _log.debug("Outproxy connected via " + ep);
        return s;
    }

    /**
     *  The isolation key for a host: its last two DNS labels, approximating
     *  the registrable domain, so a site's subdomains share a circuit.
     *  IP literals are used as they are.
     *  Package private for testing.
     */
    static String siteKey(String host) {
        String h = host.toLowerCase(Locale.US);
        while (h.endsWith("."))
            h = h.substring(0, h.length() - 1);
        if (Addresses.isIPAddress(h))
            return h;
        int last = h.lastIndexOf('.');
        if (last <= 0)
            return h;
        int prev = h.lastIndexOf('.', last - 1);
        return prev < 0 ? h : h.substring(prev + 1);
    }

    /////// ClientApp methods

    public synchronized void startup() {
        if (_state == RUNNING)
            return;
        if (_mgr == null || !_mgr.register(this)) {
            _state = START_FAILED;
            _log.logAlways(Log.WARN, "Tor outproxy not started: another local outproxy is already registered");
            return;
        }
        _state = RUNNING;
        _log.logAlways(Log.INFO, "Clearnet requests from I2P's HTTP and SOCKS proxies now go out through " +
                                 describe());
    }

    /** @param args ignored */
    public synchronized void shutdown(String[] args) {
        if (_state == RUNNING && _mgr != null)
            _mgr.unregister(this);
        _state = STOPPED;
    }

    public ClientAppState getState() { return _state; }

    public String getName() { return Outproxy.NAME; }

    public String getDisplayName() { return "Tor outproxy"; }

    private String describe() {
        StringBuilder buf = new StringBuilder(64);
        for (ProxyPool.Endpoint e : _pool.getEndpoints()) {
            if (buf.length() > 0)
                buf.append(" or ");
            buf.append(e);
        }
        return buf.toString();
    }
}
