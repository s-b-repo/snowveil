package net.i2p.i2ptunnel.socks;

import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.util.Collections;
import java.util.Map;

import net.i2p.client.streaming.I2PSocketAddress;
import net.i2p.data.Destination;
import net.i2p.i2ptunnel.udp.*;
import net.i2p.util.LHMCache;

/**
 * Implements a UDP port and Socks encapsulation / decapsulation.
 * This is for a single port. If there is demuxing for multiple
 * ports, it happens outside of here.
 *
 * TX:
 *   UDPSource -&gt; SOCKSUDPUnwrapper -&gt; (I2PSink in SOCKSUDPTunnel)
 *
 * RX:
 *   UDPSink &lt;- SOCKSUDPWrapper ( &lt;- MultiSink &lt;- I2PSource in SOCKSUDPTunnel)
 *
 * The Unwrapper passes headers to the Wrapper through a cache.
 * MultiSink routes packets based on toPort.
 *
 * @author zzz
 */
public class SOCKSUDPPort implements Source, Sink {
    private static final int MAX_REPLY_HEADERS = 256;
    private final UDPSink udpsink;
    private final UDPSource udpsource;
    private final SOCKSUDPWrapper wrapper;
    private final SOCKSUDPUnwrapper unwrapper;

    public SOCKSUDPPort(InetAddress host, int port, Map<Integer, SOCKSUDPPort> replyMap) {
        this(null, host, port);
    }

    SOCKSUDPPort(InetAddress local, InetAddress host, int port) {

        // this passes the host and port from UDPUnwrapper to UDPWrapper
        Map<I2PSocketAddress, SOCKSHeader> cache = Collections.synchronizedMap(
                new LHMCache<I2PSocketAddress, SOCKSHeader>(MAX_REPLY_HEADERS));

        // rcv from I2P and send to a port
        this.wrapper = new SOCKSUDPWrapper(cache);
        DatagramSocket sock = null;
        try {
            sock = new DatagramSocket(new InetSocketAddress(local, 0));
            sock.connect(new InetSocketAddress(host, port));
        } catch (SocketException | RuntimeException e) {
            if (sock != null)
                sock.close();
            throw new IllegalArgumentException("failed to open UDP relay", e);
        }
        this.udpsink = new UDPSink(sock, host, port);
        this.wrapper.setSink(this.udpsink);
        
        // rcv from the same port and send to I2P
        this.udpsource = new UDPSource(sock);
        this.unwrapper = new SOCKSUDPUnwrapper(cache);
        this.udpsource.setSink(this.unwrapper);
    }

    /** Socks passes this back to the client on the TCP connection */
    public int getPort() {
        return this.udpsink.getPort();
    }

    public void setSink(Sink sink) {
        this.unwrapper.setSink(sink);
    }

    public void start() {
        // the other Sources don't use start
        this.udpsource.start();
    }

    public void stop() {
        this.udpsource.stop();
    }

    /**
     *  May throw RuntimeException from underlying sink

     *  @param from will be passed along
     *  @param fromPort will be passed along
     *  @param toPort will be passed along
     *  @since 0.9.53 added fromPort and toPort parameters
     *  @throws RuntimeException
     */
    public void send(Destination from, int fromPort, int toPort, byte[] data) {
        this.wrapper.send(from, fromPort, toPort, data);
    }
}
