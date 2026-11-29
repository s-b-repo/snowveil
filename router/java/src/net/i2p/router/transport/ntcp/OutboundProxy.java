package net.i2p.router.transport.ntcp;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.Locale;

import net.i2p.data.DataHelper;
import net.i2p.util.Addresses;

/**
 *  An outbound proxy for NTCP2 connections, configured with
 *  {@link NTCPTransport#PROP_PROXY}.
 *
 *  Each outbound NTCP2 connection is opened to the proxy, which is then asked
 *  to connect to the peer's published IP and port with a SOCKS 5 CONNECT
 *  (RFC 1928, optional RFC 1929 authentication) or an HTTP CONNECT request.
 *  The NTCP2 handshake and data phase then run unchanged inside that stream,
 *  so peers see an ordinary NTCP2 connection and no network-wide upgrade is
 *  needed.
 *
 *  This lets a router use whatever circumvention tool works on the local
 *  network as its first hop: a Tor client (including its pluggable-transport
 *  bridges), any tool exposing a local SOCKS 5 port, an SSH dynamic forward,
 *  or an HTTP proxy that permits CONNECT.
 *
 *  Accepted forms:
 *  <pre>
 *    socks5://127.0.0.1:9050
 *    socks5://user:password@127.0.0.1:1080
 *    http://127.0.0.1:8080
 *    http://user:password@[::1]:3128
 *  </pre>
 *  "socks" and "socks5h" are accepted as aliases of "socks5". The port is
 *  required. A host name is resolved once, when the transport starts; an IP
 *  literal or "localhost" avoids that DNS lookup.
 *
 *  Instances are immutable.
 *
 *  @since 0.9.72
 */
public final class OutboundProxy {

    public enum Type { SOCKS5, HTTP }

    /** RFC 1929 limits each of the user name and password to 1-255 bytes */
    static final int MAX_CREDENTIAL_LENGTH = 255;

    private final Type _type;
    private final String _host;
    private final int _port;
    private final String _user;
    private final String _password;

    private OutboundProxy(Type type, String host, int port, String user, String password) {
        _type = type;
        _host = host;
        _port = port;
        _user = user;
        _password = password;
    }

    /**
     *  Parse a proxy specification.
     *  Exception messages never contain the credentials.
     *
     *  @param spec non-null
     *  @throws IllegalArgumentException if the specification is invalid
     */
    public static OutboundProxy parse(String spec) throws IllegalArgumentException {
        if (spec == null)
            throw new IllegalArgumentException("no proxy specified");
        spec = spec.trim();
        if (spec.length() == 0)
            throw new IllegalArgumentException("no proxy specified");
        URI uri;
        try {
            uri = new URI(spec);
        } catch (URISyntaxException use) {
            throw new IllegalArgumentException("proxy must look like socks5://127.0.0.1:9050 or http://127.0.0.1:8080");
        }
        String scheme = uri.getScheme();
        if (scheme == null)
            throw new IllegalArgumentException("proxy must start with socks5:// or http://");
        scheme = scheme.toLowerCase(Locale.US);
        Type type;
        if (scheme.equals("socks5") || scheme.equals("socks") || scheme.equals("socks5h"))
            type = Type.SOCKS5;
        else if (scheme.equals("http"))
            type = Type.HTTP;
        else
            throw new IllegalArgumentException("unsupported proxy type \"" + scheme +
                                               "\", use socks5:// or http://");
        String path = uri.getRawPath();
        if ((path != null && path.length() > 0 && !path.equals("/")) ||
            uri.getRawQuery() != null || uri.getRawFragment() != null)
            throw new IllegalArgumentException("proxy must not contain a path, query or fragment");
        String host = uri.getHost();
        if (host == null || host.length() == 0)
            throw new IllegalArgumentException("proxy host is missing or invalid");
        if (host.startsWith("[") && host.endsWith("]"))
            host = host.substring(1, host.length() - 1);
        int port = uri.getPort();
        if (port <= 0 || port > 65535)
            throw new IllegalArgumentException("proxy port is missing or invalid");
        String user = null;
        String password = null;
        String userInfo = uri.getUserInfo();
        if (userInfo != null) {
            int colon = userInfo.indexOf(':');
            if (colon <= 0 || colon == userInfo.length() - 1)
                throw new IllegalArgumentException("proxy credentials must be user:password, both non-empty");
            user = userInfo.substring(0, colon);
            password = userInfo.substring(colon + 1);
            if (DataHelper.getUTF8(user).length > MAX_CREDENTIAL_LENGTH ||
                DataHelper.getUTF8(password).length > MAX_CREDENTIAL_LENGTH)
                throw new IllegalArgumentException("proxy user name and password are limited to 255 bytes each");
        }
        return new OutboundProxy(type, host, port, user, password);
    }

    /**
     *  Resolve the proxy address. Performs a DNS lookup only when the host is
     *  neither an IP literal nor "localhost"; call it once, not per connection.
     *
     *  @throws UnknownHostException if the host cannot be resolved
     */
    public InetSocketAddress resolve() throws UnknownHostException {
        InetAddress addr;
        if (_host.equalsIgnoreCase("localhost"))
            addr = InetAddress.getByAddress("localhost", new byte[] { 127, 0, 0, 1 });
        else if (Addresses.isIPAddress(_host))
            addr = InetAddress.getByAddress(Addresses.getIP(_host));
        else
            addr = InetAddress.getByName(_host);
        return new InetSocketAddress(addr, _port);
    }

    /**
     *  @param ip the peer's 4 or 16 byte IP address
     *  @param port the peer's port
     */
    ProxyHandshake newHandshake(byte[] ip, int port) {
        return newHandshake(ip, port, _user, _password);
    }

    /**
     *  @param ip the peer's 4 or 16 byte IP address
     *  @param port the peer's port
     *  @param user overrides the configured user name, such as for Tor circuit isolation; may be null
     *  @param password overrides the configured password; may be null
     *  @since 0.9.72
     */
    ProxyHandshake newHandshake(byte[] ip, int port, String user, String password) {
        if (_type == Type.SOCKS5)
            return new ProxyHandshake.SOCKS5(ip, port, user, password);
        return new ProxyHandshake.HTTPConnect(ip, port, user, password);
    }

    public Type getType() { return _type; }

    /** host name or IP literal, without IPv6 brackets */
    public String getHost() { return _host; }

    public int getPort() { return _port; }

    /** @return null if not configured */
    public String getUser() { return _user; }

    /** @return null if not configured */
    public String getPassword() { return _password; }

    /** Never includes the credentials */
    @Override
    public String toString() {
        String host = _host.indexOf(':') >= 0 ? '[' + _host + ']' : _host;
        return (_type == Type.SOCKS5 ? "SOCKS 5" : "HTTP") + " proxy " + host + ':' + _port +
               (_user != null ? " (with authentication)" : "");
    }
}
