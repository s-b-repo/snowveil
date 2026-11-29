package net.i2p.router.transport.ntcp;

import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.channels.ReadableByteChannel;
import java.nio.channels.WritableByteChannel;

import net.i2p.data.Base64;
import net.i2p.data.DataHelper;

/**
 *  The client side of the proxy exchange that precedes an NTCP2 handshake
 *  when outbound connections go through an {@link OutboundProxy}.
 *
 *  The parser is non-blocking and independent of any socket. The
 *  {@link #flush} and {@link #read} methods perform the channel I/O for the
 *  NTCP EventPumper thread. Instances are used by one thread at a time.
 *
 *  An NTCP2 responder never sends before it receives message 1, so any byte
 *  following the proxy's reply is a protocol violation. The attempt fails
 *  rather than passing that data to the Noise handshake.
 *
 *  @since 0.9.72
 */
abstract class ProxyHandshake {

    private final byte[] _in;
    private int _inLen;
    private ByteBuffer _out;
    private boolean _complete;

    protected ProxyHandshake(int maxReply) {
        _in = new byte[maxReply];
    }

    /**
     *  A failed proxy exchange.
     *  Messages never contain credentials or the peer's address.
     */
    static final class ProxyException extends IOException {
        private final boolean _targetUnreachable;

        ProxyException(String message, boolean targetUnreachable) {
            super(message);
            _targetUnreachable = targetUnreachable;
        }

        /**
         *  @return true if the proxy reported that the peer itself could not be
         *          reached; false for a proxy, configuration or protocol failure
         */
        boolean isTargetUnreachable() { return _targetUnreachable; }
    }

    /** Queue bytes to be written to the proxy */
    protected final void send(byte[] data) {
        if (_out == null || !_out.hasRemaining()) {
            _out = ByteBuffer.wrap(data);
        } else {
            ByteBuffer combined = ByteBuffer.allocate(_out.remaining() + data.length);
            combined.put(_out);
            combined.put(data);
            combined.flip();
            _out = combined;
        }
    }

    /** @return true if bytes are waiting to be written */
    final boolean hasOutput() {
        return _out != null && _out.hasRemaining();
    }

    /**
     *  Remove and return the bytes waiting to be written.
     *  For tests and for callers that write the bytes themselves.
     *
     *  @return non-null, possibly empty
     */
    final byte[] takeOutput() {
        if (!hasOutput())
            return new byte[0];
        byte[] rv = new byte[_out.remaining()];
        _out.get(rv);
        _out = null;
        return rv;
    }

    /**
     *  Write as much pending output as the channel accepts.
     *
     *  @return true if no output remains
     */
    final boolean flush(WritableByteChannel chan) throws IOException {
        while (hasOutput()) {
            if (chan.write(_out) <= 0)
                return false;
        }
        _out = null;
        return true;
    }

    /**
     *  Read whatever the channel has available and advance the exchange.
     *  The caller should flush() afterwards if this returns false.
     *
     *  @return true once the proxy has connected to the peer
     *  @throws ProxyException on a proxy failure or protocol violation, or if
     *          the proxy closes the connection
     */
    final boolean read(ReadableByteChannel chan) throws IOException {
        if (_complete)
            throw new IllegalStateException("proxy exchange already complete");
        boolean eof = false;
        while (_inLen < _in.length) {
            int n = chan.read(ByteBuffer.wrap(_in, _inLen, _in.length - _inLen));
            if (n < 0) {
                eof = true;
                break;
            }
            if (n == 0)
                break;
            _inLen += n;
        }
        // A proxy normally closes right after a failure reply, so both often arrive in
        // one read. Parse first, so the reply's reason (such as an unreachable peer) is
        // reported rather than the close.
        boolean done = process();
        // After a success reply, a close is the stream to the peer ending: typically the
        // peer refusing this exit, or a proxy that replies before connecting upstream.
        // Report success; the NTCP read path then sees the end of stream and closes the
        // connection exactly as for a direct connection the peer closed.
        if (eof && !done)
            throw new ProxyException("proxy closed the connection before completing the exchange", false);
        return done;
    }

    /**
     *  Supply bytes received from the proxy and advance the exchange.
     *
     *  @return true once the proxy has connected to the peer
     *  @throws ProxyException on a proxy failure or protocol violation
     */
    final boolean receive(byte[] data, int off, int len) throws ProxyException {
        if (_complete)
            throw new IllegalStateException("proxy exchange already complete");
        if (len > _in.length - _inLen)
            throw new ProxyException("proxy reply too long", false);
        System.arraycopy(data, off, _in, _inLen, len);
        _inLen += len;
        return process();
    }

    /** @return true once the proxy has connected to the peer */
    final boolean isComplete() { return _complete; }

    private boolean process() throws ProxyException {
        int consumed = 0;
        while (!_complete) {
            int n = parse(_in, consumed, _inLen - consumed);
            if (n <= 0)
                break;
            consumed += n;
        }
        if (consumed > 0) {
            System.arraycopy(_in, consumed, _in, 0, _inLen - consumed);
            _inLen -= consumed;
        }
        if (_complete) {
            if (_inLen > 0)
                throw new ProxyException("proxy sent unexpected data after its reply", false);
        } else if (_inLen == _in.length) {
            throw new ProxyException("proxy reply too long", false);
        }
        return _complete;
    }

    /** Called by parse() when the proxy reports success */
    protected final void complete() { _complete = true; }

    /**
     *  Parse one reply, queueing any request that follows it.
     *
     *  @param buf received bytes
     *  @param off start of the unconsumed bytes
     *  @param len number of unconsumed bytes, may be zero
     *  @return the length of the complete reply consumed, or 0 if more bytes are needed
     */
    protected abstract int parse(byte[] buf, int off, int len) throws ProxyException;

    private static void checkTarget(byte[] ip, int port) {
        if (ip == null || (ip.length != 4 && ip.length != 16))
            throw new IllegalArgumentException("peer address must be IPv4 or IPv6");
        if (port <= 0 || port > 65535)
            throw new IllegalArgumentException("invalid peer port");
    }

    /**
     *  SOCKS 5 CONNECT (RFC 1928) with optional user name and password
     *  authentication (RFC 1929). Only the method matching the configuration
     *  is offered, so a proxy cannot silently skip configured authentication.
     */
    static final class SOCKS5 extends ProxyHandshake {
        private static final int VERSION = 5;
        private static final int AUTH_VERSION = 1;
        private static final int METHOD_NONE = 0;
        private static final int METHOD_USER_PASSWORD = 2;
        private static final int METHOD_UNACCEPTABLE = 0xff;
        private static final int CMD_CONNECT = 1;
        private static final int ATYP_IPV4 = 1;
        private static final int ATYP_DOMAIN = 3;
        private static final int ATYP_IPV6 = 4;
        /** a reply with a 255 byte domain is 262 bytes */
        private static final int MAX_REPLY = 512;

        private enum Stage { METHOD, AUTH, CONNECT }

        private final byte[] _ip;
        private final int _port;
        private final byte[] _user;
        private final byte[] _password;
        private Stage _stage = Stage.METHOD;

        SOCKS5(byte[] ip, int port, String user, String password) {
            super(MAX_REPLY);
            checkTarget(ip, port);
            _ip = ip.clone();
            _port = port;
            if (user != null && password != null) {
                _user = DataHelper.getUTF8(user);
                _password = DataHelper.getUTF8(password);
                if (_user.length == 0 || _user.length > OutboundProxy.MAX_CREDENTIAL_LENGTH ||
                    _password.length == 0 || _password.length > OutboundProxy.MAX_CREDENTIAL_LENGTH)
                    throw new IllegalArgumentException("proxy user name and password must be 1-255 bytes");
                send(new byte[] { VERSION, 1, METHOD_USER_PASSWORD });
            } else {
                _user = null;
                _password = null;
                send(new byte[] { VERSION, 1, METHOD_NONE });
            }
        }

        protected int parse(byte[] b, int off, int len) throws ProxyException {
            switch (_stage) {
              case METHOD: {
                if (len < 2)
                    return 0;
                if (b[off] != VERSION)
                    throw new ProxyException("proxy is not a SOCKS 5 proxy", false);
                int method = b[off + 1] & 0xff;
                if (method == METHOD_NONE && _user == null) {
                    sendConnect();
                    _stage = Stage.CONNECT;
                } else if (method == METHOD_USER_PASSWORD && _user != null) {
                    sendAuthentication();
                    _stage = Stage.AUTH;
                } else if (method == METHOD_UNACCEPTABLE) {
                    throw new ProxyException(_user != null ? "proxy does not accept user name and password authentication"
                                                           : "proxy requires authentication", false);
                } else {
                    throw new ProxyException("proxy selected an authentication method that was not offered", false);
                }
                return 2;
              }

              case AUTH: {
                if (len < 2)
                    return 0;
                if (b[off] != AUTH_VERSION)
                    throw new ProxyException("bad SOCKS 5 authentication reply", false);
                if (b[off + 1] != 0)
                    throw new ProxyException("proxy authentication failed", false);
                sendConnect();
                _stage = Stage.CONNECT;
                return 2;
              }

              case CONNECT:
              default: {
                if (len < 2)
                    return 0;
                if (b[off] != VERSION)
                    throw new ProxyException("bad SOCKS 5 reply", false);
                int reply = b[off + 1] & 0xff;
                // Some proxies close right after a failure code, so don't wait for the rest
                if (reply != 0)
                    throw failure(reply);
                if (len < 5)
                    return 0;
                int total;
                switch (b[off + 3] & 0xff) {
                  case ATYP_IPV4:
                    total = 4 + 4 + 2;
                    break;
                  case ATYP_IPV6:
                    total = 4 + 16 + 2;
                    break;
                  case ATYP_DOMAIN:
                    total = 4 + 1 + (b[off + 4] & 0xff) + 2;
                    break;
                  default:
                    throw new ProxyException("bad address type in SOCKS 5 reply", false);
                }
                if (len < total)
                    return 0;
                complete();
                return total;
              }
            }
        }

        private void sendAuthentication() {
            byte[] req = new byte[3 + _user.length + _password.length];
            req[0] = AUTH_VERSION;
            req[1] = (byte) _user.length;
            System.arraycopy(_user, 0, req, 2, _user.length);
            req[2 + _user.length] = (byte) _password.length;
            System.arraycopy(_password, 0, req, 3 + _user.length, _password.length);
            send(req);
        }

        private void sendConnect() {
            byte[] req = new byte[6 + _ip.length];
            req[0] = VERSION;
            req[1] = CMD_CONNECT;
            req[2] = 0;
            req[3] = (byte) (_ip.length == 4 ? ATYP_IPV4 : ATYP_IPV6);
            System.arraycopy(_ip, 0, req, 4, _ip.length);
            req[4 + _ip.length] = (byte) (_port >> 8);
            req[5 + _ip.length] = (byte) _port;
            send(req);
        }

        /**
         *  Codes 2-6 describe this peer: a destination the proxy's policy
         *  refuses (such as a Tor exit policy), or one that is unreachable,
         *  refusing connections or timing out. Others describe the proxy.
         */
        private static ProxyException failure(int reply) {
            switch (reply) {
              case 1:
                return new ProxyException("SOCKS 5 general failure", false);
              case 2:
                return new ProxyException("SOCKS 5 proxy policy does not allow the connection", true);
              case 3:
                return new ProxyException("SOCKS 5 network unreachable", true);
              case 4:
                return new ProxyException("SOCKS 5 host unreachable", true);
              case 5:
                return new ProxyException("SOCKS 5 connection refused", true);
              case 6:
                return new ProxyException("SOCKS 5 connection timed out", true);
              case 7:
                return new ProxyException("SOCKS 5 proxy does not support CONNECT", false);
              case 8:
                return new ProxyException("SOCKS 5 proxy does not support the address type", false);
              default:
                return new ProxyException("SOCKS 5 failure code " + reply, false);
            }
        }
    }

    /**
     *  HTTP CONNECT (RFC 9110 section 9.3.6) with optional Basic proxy
     *  authentication. Sends no User-Agent or other identifying headers.
     */
    static final class HTTPConnect extends ProxyHandshake {
        private static final int MAX_REPLY = 8 * 1024;

        private final boolean _authenticate;

        HTTPConnect(byte[] ip, int port, String user, String password) {
            super(MAX_REPLY);
            checkTarget(ip, port);
            String host;
            try {
                host = InetAddress.getByAddress(ip).getHostAddress();
            } catch (UnknownHostException uhe) {
                throw new IllegalArgumentException("peer address must be IPv4 or IPv6");
            }
            if (ip.length == 16)
                host = '[' + host + ']';
            String authority = host + ':' + port;
            StringBuilder req = new StringBuilder(128);
            req.append("CONNECT ").append(authority).append(" HTTP/1.1\r\n")
               .append("Host: ").append(authority).append("\r\n");
            _authenticate = user != null && password != null;
            if (_authenticate) {
                byte[] credentials = DataHelper.getUTF8(user + ':' + password);
                req.append("Proxy-Authorization: Basic ")
                   .append(Base64.encode(credentials, true))
                   .append("\r\n");
            }
            req.append("\r\n");
            send(DataHelper.getASCII(req.toString()));
        }

        protected int parse(byte[] b, int off, int len) throws ProxyException {
            int end = -1;
            for (int i = off; i + 3 < off + len; i++) {
                if (b[i] == '\r' && b[i + 1] == '\n' && b[i + 2] == '\r' && b[i + 3] == '\n') {
                    end = i + 4;
                    break;
                }
            }
            if (end < 0)
                return 0;
            // "HTTP/1.x NNN reason"
            if (end - off < 16 ||
                b[off] != 'H' || b[off + 1] != 'T' || b[off + 2] != 'T' || b[off + 3] != 'P' ||
                b[off + 4] != '/' || b[off + 5] != '1' || b[off + 6] != '.' || b[off + 8] != ' ')
                throw new ProxyException("proxy did not send an HTTP/1.x response", false);
            int code = 0;
            for (int i = off + 9; i < off + 12; i++) {
                if (b[i] < '0' || b[i] > '9')
                    throw new ProxyException("proxy sent a malformed HTTP status", false);
                code = code * 10 + (b[i] - '0');
            }
            if (b[off + 12] != ' ' && b[off + 12] != '\r')
                throw new ProxyException("proxy sent a malformed HTTP status", false);
            if (code >= 200 && code < 300) {
                complete();
                return end - off;
            }
            if (code == 407)
                throw new ProxyException(_authenticate ? "proxy authentication failed (HTTP 407)"
                                                       : "proxy requires authentication (HTTP 407)", false);
            // 502/503/504: the proxy could not reach or connect to this peer
            boolean target = code == 502 || code == 503 || code == 504;
            throw new ProxyException("proxy refused CONNECT (HTTP " + code + ')', target);
        }
    }
}
