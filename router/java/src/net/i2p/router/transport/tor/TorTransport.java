package net.i2p.router.transport.tor;

import java.util.Collections;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 *  The ways a router-managed Tor can reach the Tor network, named by the
 *  keywords accepted in i2np.ntcp.proxy and i2p.tor.outproxy.
 *
 *  @since 0.9.72
 */
public enum TorTransport {

    /**
     *  WebRTC through volunteer browser proxies, with a domain-fronted
     *  rendezvous. Hardest to block; works with the built-in bridges.
     */
    SNOWFLAKE("snowflake", "snowflake", "Snowflake",
              new String[] { "snowflake-client", "lyrebird" },
              // From the Tor Project's built-in bridge list
              // (https://bridges.torproject.org/moat/circumvention/builtin, 2026-11-29),
              // as shipped with Tor Browser. Override with tor/bridges.txt.
              "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 " +
              "fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 " +
              "url=https://1098762253.rsc.cdn77.org/ fronts=app.datapacket.com,www.datapacket.com " +
              "ice=stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478," +
              "stun:stun.mixvoip.com:3478,stun:stun.telnyx.com:3478,stun:stun.hot-chilli.net:3478," +
              "stun:stun.fitauto.ru:3478,stun:stun.m-online.net:3478 utls-imitate=hellorandomizedalpn",
              "snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA " +
              "fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA " +
              "url=https://1098762253.rsc.cdn77.org/ fronts=app.datapacket.com,www.datapacket.com " +
              "ice=stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478," +
              "stun:stun.mixvoip.com:3478,stun:stun.telnyx.com:3478,stun:stun.hot-chilli.net:3478," +
              "stun:stun.fitauto.ru:3478,stun:stun.m-online.net:3478 utls-imitate=hellorandomizedalpn"),

    /** HTTPS to a web server that also hides a bridge. Needs bridges from bridges.torproject.org. */
    WEBTUNNEL("webtunnel", "webtunnel", "WebTunnel",
              new String[] { "lyrebird", "webtunnel-client" }),

    /** Random-looking bytes, probe resistant. Needs bridges from bridges.torproject.org. */
    OBFS4("obfs4", "obfs4", "obfs4",
          new String[] { "lyrebird", "obfs4proxy" }),

    /** HTTPS through a content delivery network. Slow, but works with the built-in bridge. */
    MEEK("meek", "meek_lite", "meek",
         new String[] { "lyrebird", "obfs4proxy" },
         // Tor Project built-in bridge list, 2026-11-29
         "meek_lite 192.0.2.20:80 url=https://1603026938.rsc.cdn77.org front=www.phpmyadmin.net utls=HelloRandomizedALPN"),

    /** No bridges: connect to public Tor relays directly. Only where Tor itself is not blocked. */
    DIRECT("tor", null, "Tor", new String[0]);

    private final String _keyword;
    private final String _torName;
    private final String _displayName;
    private final List<String> _binaries;
    private final List<String> _builtinBridges;

    private TorTransport(String keyword, String torName, String displayName,
                         String[] binaries, String... builtinBridges) {
        _keyword = keyword;
        _torName = torName;
        _displayName = displayName;
        _binaries = Collections.unmodifiableList(Arrays.asList(binaries));
        _builtinBridges = Collections.unmodifiableList(Arrays.asList(builtinBridges));
    }

    /** as written in i2np.ntcp.proxy, such as "snowflake" */
    public String getKeyword() { return _keyword; }

    /** the transport name in torrc and bridge lines, such as "meek_lite"; null for DIRECT */
    public String getTorName() { return _torName; }

    public String getDisplayName() { return _displayName; }

    /** client executables that implement this transport, in order of preference, without extension */
    public List<String> getBinaryNames() { return _binaries; }

    /** may be empty, in which case bridges must be supplied in tor/bridges.txt */
    public List<String> getBuiltinBridges() { return _builtinBridges; }

    public boolean usesBridges() { return _torName != null; }

    /**
     *  @param keyword case-insensitive
     *  @return null if not a keyword
     */
    public static TorTransport forKeyword(String keyword) {
        if (keyword == null)
            return null;
        String lc = keyword.trim().toLowerCase(Locale.US);
        for (TorTransport t : values()) {
            if (t._keyword.equals(lc))
                return t;
        }
        return null;
    }

    /**
     *  @param torName as in a bridge line, such as "meek_lite"
     *  @return null if unknown
     */
    public static TorTransport forTorName(String torName) {
        for (TorTransport t : values()) {
            if (t._torName != null && t._torName.equals(torName))
                return t;
        }
        return null;
    }
}
