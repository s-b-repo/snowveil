package net.i2p.router.transport.tor;

import java.util.Locale;

import net.i2p.util.Addresses;

/**
 *  One Tor pluggable-transport bridge line, validated before it is written
 *  to a torrc.
 *
 *  Accepted form, as given out by bridges.torproject.org or Tor Browser:
 *  <pre>
 *    [Bridge ]transport address:port [FINGERPRINT] [key=value ...]
 *  </pre>
 *  The address is an IPv4 literal or a bracketed IPv6 literal. Lines without
 *  a transport (plain bridge relays) are rejected: they are trivially blocked
 *  and give no protection from traffic analysis.
 *
 *  Only printable ASCII is accepted, so a line can never add a second torrc
 *  option. Instances are immutable.
 *
 *  @since 0.9.72
 */
public final class BridgeLine {

    /** far longer than any real bridge line, including snowflake's */
    static final int MAX_LENGTH = 4096;

    private final String _transport;
    private final String _line;

    private BridgeLine(String transport, String line) {
        _transport = transport;
        _line = line;
    }

    /**
     *  @param line non-null, with or without a leading "Bridge "
     *  @throws IllegalArgumentException if the line is not a valid
     *          pluggable-transport bridge line; the message does not repeat it
     */
    public static BridgeLine parse(String line) throws IllegalArgumentException {
        if (line == null)
            throw new IllegalArgumentException("no bridge line");
        if (line.length() > MAX_LENGTH)
            throw new IllegalArgumentException("bridge line too long");
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if ((c < 0x20 && c != '\t') || c > 0x7e)
                throw new IllegalArgumentException("bridge line contains a control or non-ASCII character");
        }
        String[] tokens = line.trim().split("[ \t]+");
        int i = 0;
        if (tokens.length > 0 && tokens[0].equalsIgnoreCase("Bridge"))
            i++;
        if (tokens.length - i < 2 || tokens[i].length() == 0)
            throw new IllegalArgumentException("bridge line must be \"transport address:port ...\"");
        String transport = tokens[i++];
        if (!isTransportName(transport)) {
            if (transport.indexOf(':') >= 0)
                throw new IllegalArgumentException("plain bridges without a pluggable transport are not supported");
            throw new IllegalArgumentException("invalid transport name in bridge line");
        }
        transport = transport.toLowerCase(Locale.US);
        if (!isAddressAndPort(tokens[i++]))
            throw new IllegalArgumentException("bridge address must be an IP literal and port");
        if (i < tokens.length && tokens[i].indexOf('=') < 0) {
            if (!isFingerprint(tokens[i]))
                throw new IllegalArgumentException("invalid bridge fingerprint");
            i++;
        }
        for (; i < tokens.length; i++) {
            if (!isArgument(tokens[i]))
                throw new IllegalArgumentException("bridge arguments must be key=value");
        }
        StringBuilder buf = new StringBuilder(line.length());
        buf.append(transport);
        for (int j = tokens[0].equalsIgnoreCase("Bridge") ? 2 : 1; j < tokens.length; j++)
            buf.append(' ').append(tokens[j]);
        return new BridgeLine(transport, buf.toString());
    }

    /** Tor transport names are C identifiers */
    static boolean isTransportName(String s) {
        int len = s.length();
        if (len == 0 || len > 32)
            return false;
        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' ||
                         (i > 0 && c >= '0' && c <= '9');
            if (!ok)
                return false;
        }
        return true;
    }

    private static boolean isAddressAndPort(String s) {
        String host;
        String port;
        if (s.startsWith("[")) {
            int end = s.indexOf("]:");
            if (end < 0)
                return false;
            host = s.substring(1, end);
            port = s.substring(end + 2);
            if (host.indexOf(':') < 0)
                return false;
        } else {
            int colon = s.indexOf(':');
            if (colon <= 0 || s.indexOf(':', colon + 1) >= 0)
                return false;
            host = s.substring(0, colon);
            port = s.substring(colon + 1);
            if (host.indexOf('.') < 0)
                return false;
        }
        if (!Addresses.isIPAddress(host))
            return false;
        if (port.length() == 0 || port.length() > 5)
            return false;
        for (int i = 0; i < port.length(); i++) {
            if (port.charAt(i) < '0' || port.charAt(i) > '9')
                return false;
        }
        int p = Integer.parseInt(port);
        return p > 0 && p <= 65535;
    }

    private static boolean isFingerprint(String s) {
        if (s.length() != 40)
            return false;
        for (int i = 0; i < 40; i++) {
            char c = s.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
                return false;
        }
        return true;
    }

    private static boolean isArgument(String s) {
        int eq = s.indexOf('=');
        if (eq <= 0 || eq == s.length() - 1)
            return false;
        for (int i = 0; i < eq; i++) {
            char c = s.charAt(i);
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '_' || c == '-' || c == '.'))
                return false;
        }
        return true;
    }

    /** lower case, as Tor names the transport, such as "snowflake" or "meek_lite" */
    public String getTransport() { return _transport; }

    /** the value of a torrc Bridge option, without "Bridge " */
    public String getLine() { return _line; }

    /** Includes the bridge address. Do not log at levels a user would share. */
    @Override
    public String toString() { return _line; }

    @Override
    public boolean equals(Object o) {
        return o instanceof BridgeLine && ((BridgeLine) o)._line.equals(_line);
    }

    @Override
    public int hashCode() { return _line.hashCode(); }
}
