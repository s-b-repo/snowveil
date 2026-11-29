package net.i2p.router.transport.tor;

import java.util.EnumSet;
import java.util.Set;

import net.i2p.I2PAppContext;
import net.i2p.app.ClientApp;
import net.i2p.app.ClientAppManager;
import net.i2p.app.ClientAppState;
import static net.i2p.app.ClientAppState.*;
import net.i2p.router.RouterContext;
import net.i2p.router.transport.ntcp.NTCPTransport;
import net.i2p.router.transport.ntcp.ProxyPool;
import net.i2p.util.Log;

/**
 *  The router's single Tor integration point. Owns the router-managed Tor,
 *  if i2np.ntcp.proxy or i2p.tor.outproxy name a Tor transport keyword
 *  such as "snowflake", and the optional Tor outproxy for I2P's HTTP and
 *  SOCKS client tunnels.
 *
 *  One Tor serves every use, so NTCP2, reseeding and the outproxy share its
 *  bootstrap and cached state; streams are kept apart by SOCKS isolation.
 *
 *  Registered with the ClientAppManager so that components find the same
 *  instance. Stopped by a router shutdown task.
 *
 *  @since 0.9.72
 */
public class TorManager implements ClientApp {

    public static final String APP_NAME = "i2p-managed-tor";
    private static final Object LOCK = new Object();

    private final RouterContext _context;
    private final Log _log;
    private final ManagedTor _tor;
    private TorOutproxy _outproxy;
    private volatile ClientAppState _state = INITIALIZED;

    private TorManager(RouterContext ctx) {
        _context = ctx;
        _log = ctx.logManager().getLog(TorManager.class);
        Set<TorTransport> transports = EnumSet.noneOf(TorTransport.class);
        transports.addAll(ProxyPool.keywords(ctx.getProperty(NTCPTransport.PROP_PROXY)));
        transports.addAll(ProxyPool.keywords(TorOutproxy.getSpec(ctx)));
        _tor = transports.isEmpty() ? null : new ManagedTor(ctx, transports);
    }

    /**
     *  The router's TorManager, created and registered on first use.
     *  Does not start anything.
     */
    public static TorManager get(RouterContext ctx) {
        synchronized (LOCK) {
            ClientAppManager mgr = ctx.clientAppManager();
            ClientApp app = mgr.getRegisteredApp(APP_NAME);
            if (app instanceof TorManager)
                return (TorManager) app;
            TorManager tm = new TorManager(ctx);
            mgr.register(tm);
            return tm;
        }
    }

    /**
     *  @return true if any Tor feature is configured
     */
    public static boolean isConfigured(I2PAppContext ctx) {
        return !ProxyPool.keywords(ctx.getProperty(NTCPTransport.PROP_PROXY)).isEmpty() ||
               TorOutproxy.isConfigured(ctx);
    }

    /**
     *  Start the managed Tor and the outproxy if configured. Idempotent.
     *  Called when the transports start.
     */
    public static void startIfConfigured(RouterContext ctx) {
        if (isConfigured(ctx))
            get(ctx).startup();
    }

    /** @return the router-managed Tor, or null if no Tor transport keyword is configured */
    public ManagedTor getManagedTor() { return _tor; }

    /////// ClientApp methods

    public synchronized void startup() {
        if (_state == RUNNING || _state == STARTING)
            return;
        if (_state == STOPPED || _state == STOPPING)
            return;
        _state = STARTING;
        if (_tor != null)
            _tor.start();
        if (TorOutproxy.isConfigured(_context)) {
            try {
                TorOutproxy op = new TorOutproxy(_context, this);
                op.startup();
                _outproxy = op;
            } catch (IllegalArgumentException iae) {
                _log.log(Log.CRIT, "Tor outproxy not started: " + iae.getMessage());
            }
        }
        _context.addShutdownTask(new Runnable() {
            public void run() {
                TorManager.this.shutdown(null);
            }
        });
        _state = RUNNING;
    }

    /** @param args ignored */
    public synchronized void shutdown(String[] args) {
        if (_state == STOPPED)
            return;
        _state = STOPPING;
        if (_outproxy != null) {
            _outproxy.shutdown(null);
            _outproxy = null;
        }
        if (_tor != null)
            _tor.stop();
        _context.clientAppManager().unregister(this);
        _state = STOPPED;
    }

    public ClientAppState getState() { return _state; }

    public String getName() { return APP_NAME; }

    public String getDisplayName() {
        return _tor != null ? _tor.getDescription() : "Tor";
    }
}
