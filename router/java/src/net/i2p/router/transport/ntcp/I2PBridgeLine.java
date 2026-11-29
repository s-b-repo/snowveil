package net.i2p.router.transport.ntcp;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import net.i2p.data.Base64;
import net.i2p.data.DataFormatException;
import net.i2p.data.DataHelper;
import net.i2p.data.Hash;
import net.i2p.data.router.RouterAddress;
import net.i2p.data.router.RouterInfo;

/**
 *  An I2P bridge line: how to reach one unlisted bridge router.
 *
 *  A bridge (i2np.ntcp.bridge=true) accepts NTCP2 connections but never
 *  publishes its IP address, so a censor cannot collect it from the netDb.
 *  Its operator hands this line to users privately. A user who lists it in
 *  i2np.ntcp.bridges connects only to bridges.
 *
 *  The line is "i2pbridge:" followed by the I2P Base64 encoding of the
 *  gzipped bridge RouterInfo, signed by the bridge, including the NTCP2
 *  address that the bridge does not publish. The signature binds the address
 *  to the bridge identity. Changing either makes the line invalid, and NTCP2
 *  authenticates the bridge's static key, so a tampered address cannot
 *  impersonate the bridge.
 *
 *  This RouterInfo is used only to make the first connection. It is never
 *  stored in the netDb or sent to anyone. Once connected, the bridge sends its
 *  current, published RouterInfo, which has no address.
 *
 *  Not to be confused with Tor bridge lines for pluggable transports.
 *
 *  @since 0.9.72
 */
public final class I2PBridgeLine {
    public static final String PREFIX = "i2pbridge:";
    /** a signed RouterInfo with one address is well under this */
    private static final int MAX_DECODED = 16 * 1024;

    private final RouterInfo _info;
    private final RouterAddress _address;

    private I2PBridgeLine(RouterInfo info, RouterAddress address) {
        _info = info;
        _address = address;
    }

    /**
     *  @param networkId only lines for this network are accepted
     *  @throws IllegalArgumentException with a reason if the line is not usable
     */
    public static I2PBridgeLine parse(String line, int networkId) throws IllegalArgumentException {
        if (line == null)
            throw new IllegalArgumentException("empty bridge line");
        line = line.trim();
        if (!line.regionMatches(true, 0, PREFIX, 0, PREFIX.length()))
            throw new IllegalArgumentException("bridge line must start with " + PREFIX);
        String b64 = line.substring(PREFIX.length()).trim();
        if (b64.length() == 0 || b64.length() > MAX_DECODED * 2)
            throw new IllegalArgumentException("bridge line has no or too much data");
        byte[] gz = Base64.decode(b64);
        if (gz == null)
            throw new IllegalArgumentException("bridge line is not valid I2P Base64");
        byte[] data;
        try {
            data = DataHelper.decompress(gz);
        } catch (IOException ioe) {
            throw new IllegalArgumentException("bridge line data is corrupt");
        }
        if (data == null || data.length > MAX_DECODED)
            throw new IllegalArgumentException("bridge line data is corrupt");
        RouterInfo ri = new RouterInfo();
        try {
            ri.readBytes(new ByteArrayInputStream(data), true);
        } catch (DataFormatException dfe) {
            throw new IllegalArgumentException("bridge line router info is invalid or its signature does not verify");
        } catch (IOException ioe) {
            throw new IllegalArgumentException("bridge line router info is truncated");
        }
        if (!ri.isValid())
            throw new IllegalArgumentException("bridge line signature does not verify");
        if (ri.getNetworkId() != networkId)
            throw new IllegalArgumentException("bridge line is for another I2P network");
        RouterAddress addr = null;
        for (RouterAddress a : ri.getAddresses()) {
            if (!NTCPTransport.STYLE2.equals(a.getTransportStyle()) && !NTCPTransport.STYLE.equals(a.getTransportStyle()))
                continue;
            byte[] ip = a.getIP();
            if (ip == null || a.getPort() <= 0 || a.getOption("s") == null || a.getOption("i") == null)
                continue;
            addr = a;
            break;
        }
        if (addr == null)
            throw new IllegalArgumentException("bridge line has no reachable NTCP2 address");
        return new I2PBridgeLine(ri, addr);
    }

    /**
     *  Parse every line in a setting, separated by whitespace or commas.
     *  Invalid lines are reported in errors and skipped.
     *
     *  @param errors out parameter, may be null
     *  @return valid lines, possibly empty, never null
     */
    public static List<I2PBridgeLine> parseAll(String setting, int networkId, List<String> errors) {
        List<I2PBridgeLine> rv = new ArrayList<I2PBridgeLine>(4);
        if (setting == null)
            return rv;
        for (String s : setting.split("[\\s,]+")) {
            if (s.length() == 0)
                continue;
            try {
                I2PBridgeLine b = parse(s, networkId);
                boolean dup = false;
                for (I2PBridgeLine o : rv) {
                    if (o.getHash().equals(b.getHash()))
                        dup = true;
                }
                if (!dup)
                    rv.add(b);
            } catch (IllegalArgumentException iae) {
                if (errors != null)
                    errors.add(iae.getMessage());
            }
        }
        return rv;
    }

    /**
     *  Encode a signed RouterInfo containing the bridge's private NTCP2 address.
     */
    public static String encode(RouterInfo signed) throws DataFormatException {
        if (!signed.isValid())
            throw new DataFormatException("bridge router info is not signed");
        return PREFIX + Base64.encode(DataHelper.compress(signed.toByteArray()));
    }

    public Hash getHash() { return _info.getHash(); }

    /** The signed RouterInfo from the line, for the first connection only. Do not store or send it. */
    public RouterInfo getRouterInfo() { return _info; }

    /** The bridge's unpublished NTCP2 address */
    public RouterAddress getAddress() { return _address; }

    /** Never includes the address */
    @Override
    public String toString() {
        return "I2P bridge " + _info.getHash().toBase64().substring(0, 6);
    }
}
