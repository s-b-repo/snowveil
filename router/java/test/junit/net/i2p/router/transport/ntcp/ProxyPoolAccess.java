package net.i2p.router.transport.ntcp;

import java.util.Random;

import net.i2p.router.transport.tor.ManagedTor;

/** Lets tests in other packages build a ProxyPool without a RouterContext. */
public final class ProxyPoolAccess {
    private ProxyPoolAccess() {}

    public static ProxyPool parse(String spec, int circuits) throws Exception {
        return ProxyPool.parse(spec, circuits, null, new Random(1));
    }

    public static ProxyPool parse(String spec, int circuits, ManagedTor tor) throws Exception {
        return ProxyPool.parse(spec, circuits, tor, new Random(1));
    }
}
