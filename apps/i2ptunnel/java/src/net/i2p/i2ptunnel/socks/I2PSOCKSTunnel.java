/* I2PSOCKSTunnel is released under the terms of the GNU GPL,
 * with an additional exception.  For further details, see the
 * licensing terms in I2PTunnel.java.
 *
 * Copyright (c) 2004 by human
 */
package net.i2p.i2ptunnel.socks;

import java.io.IOException;
import java.net.Socket;
import java.net.SocketException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.StringTokenizer;

import net.i2p.client.naming.NamingService;
import net.i2p.client.I2PSessionException;
import net.i2p.client.streaming.I2PSocket;
import net.i2p.client.streaming.I2PSocketOptions;
import net.i2p.data.Destination;
import net.i2p.i2ptunnel.I2PTunnel;
import net.i2p.i2ptunnel.I2PTunnelClientBase;
import net.i2p.i2ptunnel.I2PTunnelRunner;
import net.i2p.i2ptunnel.Logging;
import net.i2p.i2ptunnel.TunnelController;
import net.i2p.socks.SOCKSException;
import net.i2p.util.EventDispatcher;
import net.i2p.util.Log;

public class I2PSOCKSTunnel extends I2PTunnelClientBase {

    /**
     *  This is a standard soTimeout, not a total timeout.
     *  We have no slowloris protection on the client side.
     *  See I2PTunnelHTTPServer or SAM's ReadLine if we need that.
     *  @since 0.9.33
     */
    protected static final int INITIAL_SO_TIMEOUT = 15*1000;

    private final HashMap<String, List<String>> proxies;  // port# + "" or "default" -> hostname list

    /** @since 0.9.57 for storing passwords */
    public static final String AUTH_REALM = "I2P SOCKS Proxy";
    /** @since 0.9.57 */
    public static final String PROP_OUTPROXY_TYPE = "outproxyType";
    /** Restrict this tunnel to TCP connections to I2P hostnames. */
    public static final String PROP_I2P_ONLY = "i2ptunnel.socks.i2pOnly";

    //public I2PSOCKSTunnel(int localPort, Logging l, boolean ownDest) {
    //	  I2PSOCKSTunnel(localPort, l, ownDest, (EventDispatcher)null);
    //}

    /**
     *  As of 0.9.20 this is fast, and does NOT connect the manager to the router,
     *  or open the local socket. You MUST call startRunning() for that.
     *
     *  @param pkf private key file name or null for transient key
     */
    public I2PSOCKSTunnel(int localPort, Logging l, boolean ownDest, EventDispatcher notifyThis, I2PTunnel tunnel, String pkf) {
        super(localPort, ownDest, l, notifyThis, "SOCKS Proxy on " + tunnel.listenHost + ':' + localPort, tunnel, pkf);
        // force connect delay and bulk profile
        Properties opts = tunnel.getClientOptions();
        opts.setProperty("i2p.streaming.connectDelay", "200");
        opts.remove("i2p.streaming.maxWindowSize");

        setName("SOCKS Proxy on " + tunnel.listenHost + ':' + localPort);
        proxies = new HashMap<String, List<String>>(1);
        parseOptions();
        if (isTorTransport(opts)) {
            // Loop: Tor needs this tunnel to reach its bridge, and this router would need that Tor
            String ntcpProxy = _context.getProperty("i2np.ntcp.proxy");
            if (ntcpProxy != null && ntcpProxy.trim().length() > 0)
                _log.logAlways(Log.WARN, "Tor transport tunnel: this router's peer connections also go through a proxy" +
                                         " (i2np.ntcp.proxy). If that proxy is the Tor that uses this tunnel," +
                                         " neither can start. Use a different Tor, or no NTCP proxy.");
        }
        notifyEvent("openSOCKSTunnelResult", "ok");
    }

    /**
     *  Tor pluggable transport mode: Tor connects with a bridge line such as
     *  "Bridge i2p 192.0.2.1:1 FINGERPRINT dests=xxx.b32.i2p,yyy.b32.i2p" and this
     *  tunnel connects to one of those volunteers. Ordinary SOCKS requests are refused.
     *  @since 0.9.72
     */
    public static final String PROP_TOR_PT = "i2ptunnel.socks.torPT";
    private volatile VolunteerBalancer _volunteers;

    static boolean isTorTransport(Properties options) {
        return Boolean.parseBoolean(options.getProperty(PROP_TOR_PT)) &&
               !Boolean.parseBoolean(options.getProperty(PROP_I2P_ONLY));
    }

    /** @since 0.9.72 */
    VolunteerBalancer getVolunteerBalancer() {
        VolunteerBalancer rv = _volunteers;
        if (rv == null) {
            synchronized (this) {
                if (_volunteers == null)
                    _volunteers = new VolunteerBalancer(_context.random());
                rv = _volunteers;
            }
        }
        return rv;
    }

    /**
     *  Resolve a volunteer: a .b32.i2p or other I2P host name, or a Base64 destination.
     *  @return null if not found
     *  @since 0.9.72
     */
    Destination lookupVolunteer(String name) {
        Destination d = _context.namingService().lookup(name);
        if (d != null)
            return d;
        try {
            verifySocketManager();
            return getSocketManager().getSession().lookupDest(name, 30*1000);
        } catch (I2PSessionException ise) {
            return null;
        } catch (RuntimeException re) {
            return null;
        }
    }

    protected void clientConnectionRun(Socket s) {
        I2PSocket destSock = null;
        SOCKSServer serv = null;
        try {
            try {
                s.setSoTimeout(INITIAL_SO_TIMEOUT);
            } catch (SocketException ioe) {}
            serv = SOCKSServerFactory.createSOCKSServer(_context, s, getTunnel().getClientOptions());
            Socket clientSock = serv.getClientSocket();
            try {
                s.setSoTimeout(0);
            } catch (SocketException ioe) {}
            destSock = serv.getDestinationI2PSocket(this);
            Thread t = new I2PTunnelRunner(clientSock, destSock, sockLock, null, null, mySockets,
                                           (I2PTunnelRunner.FailCallback) null);
            // we are called from an unlimited thread pool, so run inline
            //t.start();
            t.run();
        } catch (SOCKSException e) {
            if (_log.shouldLog(Log.WARN))
                _log.warn("Error from SOCKS connection", e);
        } finally {
            // only because we are running it inline
            closeSocket(s);
            if (destSock != null) try { destSock.close(); } catch (IOException ioe) {}
            if (serv instanceof SOCKS5Server)
                ((SOCKS5Server) serv).connectionClosed(this);
        }
    }

    /** add "default" or port number */
    public static final String PROP_PROXY_PREFIX = "i2ptunnel.socks.proxy.";
    public static final String DEFAULT = "default";
    public static final String PROP_PROXY_DEFAULT = PROP_PROXY_PREFIX + DEFAULT;

    /**
     *  Update the outproxy list then call super.
     *
     *  @since 0.9.57
     */
    @Override
    public void optionsUpdated(I2PTunnel tunnel) {
        if (getTunnel() != tunnel)
            return;
        proxies.clear();
        parseOptions();
        super.optionsUpdated(tunnel);
    }

    private void parseOptions() {
        Properties opts = getTunnel().getClientOptions();
        if (!opts.containsKey(PROP_PROXY_DEFAULT)) {
            String proxyList = opts.getProperty(TunnelController.PROP_PROXIES);
            if (proxyList != null)
                opts.setProperty(PROP_PROXY_DEFAULT, proxyList);
        }
        for (Map.Entry<Object, Object> e : opts.entrySet()) {
           String prop = (String)e.getKey();
           if ((!prop.startsWith(PROP_PROXY_PREFIX)) || prop.length() <= PROP_PROXY_PREFIX.length())
              continue;
           String port = prop.substring(PROP_PROXY_PREFIX.length());
           List<String> proxyList = new ArrayList<String>(1);
           StringTokenizer tok = new StringTokenizer((String)e.getValue(), ", \t");
           while (tok.hasMoreTokens()) {
               String proxy = tok.nextToken().trim();
               String host = proxy;
               int colon = proxy.indexOf(':');
               if (colon > 0)
                   host = host.substring(0, colon);
               if (NamingService.isI2PHost(host)) {
                   proxyList.add(proxy);
               } else {
                   String m = "Non-i2p SOCKS outproxy: " + proxy;
                   l.log(m);
                   _log.error(m);
               }
           }
           proxies.put(port, proxyList);
        }
    }

    public HashMap<String, List<String>> getProxyMap() {
        return proxies;
    }

    public List<String> getProxies(int port) {
        List<String> rv = proxies.get(Integer.toString(port));
        if (rv == null)
            rv = getDefaultProxies();
        return rv;
    }

    public List<String> getDefaultProxies() {
        return proxies.get(DEFAULT);
    }

    /** 
     * Because getDefaultOptions() in super() is protected
     * @since 0.8.2
     *
     * This will throw IAE on tunnel build failure
     */
    public I2PSocketOptions buildOptions(Properties overrides) {
        Properties defaultOpts = getTunnel().getClientOptions();
        defaultOpts.putAll(overrides);
        // delayed start
        verifySocketManager();
        I2PSocketOptions opts = sockMgr.buildOptions(defaultOpts);
        if (!defaultOpts.containsKey(I2PSocketOptions.PROP_CONNECT_TIMEOUT))
            opts.setConnectTimeout(60 * 1000);
        return opts;
    }

}
