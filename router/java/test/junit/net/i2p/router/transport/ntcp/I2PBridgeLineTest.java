package net.i2p.router.transport.ntcp;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Properties;

import org.junit.BeforeClass;
import org.junit.Test;

import net.i2p.I2PAppContext;
import net.i2p.crypto.EncType;
import net.i2p.crypto.KeyPair;
import net.i2p.crypto.SigType;
import net.i2p.data.Base64;
import net.i2p.data.DataHelper;
import net.i2p.data.KeyCertificate;
import net.i2p.data.PublicKey;
import net.i2p.data.SigningPrivateKey;
import net.i2p.data.SigningPublicKey;
import net.i2p.data.SimpleDataStructure;
import net.i2p.data.router.RouterAddress;
import net.i2p.data.router.RouterIdentity;
import net.i2p.data.router.RouterInfo;
import net.i2p.util.OrderedProperties;

import static org.junit.Assert.*;

/** i2pbridge: lines, which let a client reach a bridge that publishes no address. */
public class I2PBridgeLineTest {
    private static final int NET_ID = 2;
    private static I2PAppContext ctx;
    private static RouterIdentity ident;
    private static SigningPrivateKey signer;

    @BeforeClass
    public static void keys() throws Exception {
        ctx = I2PAppContext.getGlobalContext();
        KeyPair kp = ctx.keyGenerator().generatePKIKeys(EncType.ECIES_X25519);
        SimpleDataStructure[] sk = ctx.keyGenerator().generateSigningKeys(SigType.EdDSA_SHA512_Ed25519);
        SigningPublicKey spk = (SigningPublicKey) sk[0];
        signer = (SigningPrivateKey) sk[1];
        PublicKey pk = kp.getPublic();
        ident = new RouterIdentity();
        ident.setCertificate(new KeyCertificate(spk, pk));
        ident.setPublicKey(pk);
        ident.setSigningPublicKey(spk);
        ident.setPadding(new byte[(SigningPublicKey.KEYSIZE_BYTES - spk.length()) +
                                  (PublicKey.KEYSIZE_BYTES - pk.length())]);
    }

    @Test
    public void roundTripKeepsIdentityAndUnpublishedAddress() throws Exception {
        String line = I2PBridgeLine.encode(bridgeInfo(NET_ID, address("203.0.113.9", 23456)));
        assertTrue(line.startsWith("i2pbridge:"));
        assertTrue("short enough to paste or print as a QR code", line.length() < 1500);
        I2PBridgeLine b = I2PBridgeLine.parse(line, NET_ID);
        assertEquals(ident.calculateHash(), b.getHash());
        assertEquals("203.0.113.9", b.getAddress().getHost());
        assertEquals(23456, b.getAddress().getPort());
        assertNotNull(b.getAddress().getOption("s"));
        assertNotNull(b.getAddress().getOption("i"));
        assertFalse("never prints the address", b.toString().contains("203.0.113.9"));
        // case-insensitive prefix and surrounding whitespace
        assertEquals(b.getHash(), I2PBridgeLine.parse("  I2PBRIDGE:" + line.substring(10) + "\n", NET_ID).getHash());
    }

    @Test
    public void anyChangeToTheSignedDataIsRejected() throws Exception {
        RouterInfo ri = bridgeInfo(NET_ID, address("203.0.113.9", 23456));
        byte[] data = ri.toByteArray();
        // flip one bit in the address part, near the end, before the signature
        int victim = data.length - 64 - 20;
        data[victim] ^= 1;
        String line = I2PBridgeLine.PREFIX + Base64.encode(DataHelper.compress(data));
        try {
            I2PBridgeLine.parse(line, NET_ID);
            fail("tampered line accepted");
        } catch (IllegalArgumentException expected) {}
    }

    @Test
    public void otherNetworksAndUnusableLinesAreRejected() throws Exception {
        String other = I2PBridgeLine.encode(bridgeInfo(99, address("203.0.113.9", 23456)));
        expectInvalid(other, "another I2P network");
        RouterInfo noAddr = new RouterInfo();
        noAddr.setIdentity(ident);
        noAddr.setPublished(ctx.clock().now());
        noAddr.setOptions(options(NET_ID));
        noAddr.sign(signer);
        expectInvalid(I2PBridgeLine.encode(noAddr), "no reachable NTCP2 address");
        for (String bad : new String[] { "", "i2pbridge:", "obfs4 1.2.3.4:443 cert=x", "i2pbridge:!!!!",
                                         "i2pbridge:" + Base64.encode("not gzip".getBytes()),
                                         "i2pbridge:" + Base64.encode(DataHelper.compress(new byte[40])) }) {
            try {
                I2PBridgeLine.parse(bad, NET_ID);
                fail("accepted " + bad);
            } catch (IllegalArgumentException expected) {}
        }
    }

    @Test
    public void unsignedRouterInfoCannotBeEncoded() {
        RouterInfo ri = new RouterInfo();
        ri.setIdentity(ident);
        try {
            I2PBridgeLine.encode(ri);
            fail();
        } catch (Exception expected) {}
    }

    @Test
    public void settingWithSeveralLinesSkipsBadAndDuplicateOnes() throws Exception {
        String good = I2PBridgeLine.encode(bridgeInfo(NET_ID, address("203.0.113.9", 23456)));
        List<String> errors = new ArrayList<String>();
        List<I2PBridgeLine> lines = I2PBridgeLine.parseAll(good + " ,\n i2pbridge:junk  " + good, NET_ID, errors);
        assertEquals(1, lines.size());
        assertEquals(1, errors.size());
        assertTrue(I2PBridgeLine.parseAll(null, NET_ID, null).isEmpty());
        assertTrue(I2PBridgeLine.parseAll("   ", NET_ID, null).isEmpty());
    }

    /**
     *  A client uses as the hop before a bridge only routers that this bridge,
     *  and no other peer, advertised recently.
     */
    @Test
    public void neighborsAreRecordedOnlyForConfiguredBridgesAndExpire() throws Exception {
        String line = I2PBridgeLine.encode(bridgeInfo(NET_ID, address("203.0.113.9", 23456)));
        net.i2p.router.RouterContext rc = org.mockito.Mockito.mock(net.i2p.router.RouterContext.class,
                                                                  org.mockito.Mockito.RETURNS_DEEP_STUBS);
        org.mockito.Mockito.when(rc.getProperty(I2PBridges.PROP_BRIDGES)).thenReturn(line);
        org.mockito.Mockito.when(rc.router().getNetworkID()).thenReturn(NET_ID);
        final long[] now = { 1000000L };
        org.mockito.Mockito.when(rc.clock().now()).thenAnswer(inv -> now[0]);
        net.i2p.data.Hash bridge = ident.calculateHash();
        net.i2p.data.Hash stranger = net.i2p.data.Hash.create(new byte[32]);
        net.i2p.data.Hash n1 = net.i2p.data.Hash.create(filled(3));
        net.i2p.data.Hash n2 = net.i2p.data.Hash.create(filled(4));
        assertTrue(I2PBridges.getBridgeHashes(rc).contains(bridge));
        I2PBridges.noteNeighbor(rc, bridge, n1);
        I2PBridges.noteNeighbor(rc, stranger, n2);   // not a bridge: ignored
        I2PBridges.noteNeighbor(rc, bridge, bridge); // the bridge's own info: ignored
        assertEquals(Arrays.asList(n1), I2PBridges.getNeighbors(rc, bridge, I2PBridges.NEIGHBOR_MAX_AGE));
        assertTrue(I2PBridges.getNeighbors(rc, stranger, I2PBridges.NEIGHBOR_MAX_AGE).isEmpty());
        now[0] += I2PBridges.NEIGHBOR_MAX_AGE + 1;
        assertTrue("stale neighbors may no longer be connected to the bridge",
                   I2PBridges.getNeighbors(rc, bridge, I2PBridges.NEIGHBOR_MAX_AGE).isEmpty());
        I2PBridges.noteNeighbor(rc, bridge, n2);
        assertEquals(Arrays.asList(n2), I2PBridges.getNeighbors(rc, bridge, I2PBridges.NEIGHBOR_MAX_AGE));
    }

    private static byte[] filled(int b) {
        byte[] rv = new byte[32];
        Arrays.fill(rv, (byte) b);
        return rv;
    }

    // ---- helpers ----

    private static void expectInvalid(String line, String reason) {
        try {
            I2PBridgeLine.parse(line, NET_ID);
            fail("accepted line expected to fail: " + reason);
        } catch (IllegalArgumentException iae) {
            assertTrue(iae.getMessage(), iae.getMessage().contains(reason));
        }
    }

    private static RouterInfo bridgeInfo(int netId, RouterAddress addr) throws Exception {
        RouterInfo ri = new RouterInfo();
        ri.setIdentity(ident);
        ri.setPublished(ctx.clock().now());
        ri.setOptions(options(netId));
        ri.setAddresses(Collections.singletonList(addr));
        ri.sign(signer);
        return ri;
    }

    private static Properties options(int netId) {
        Properties p = new OrderedProperties();
        p.setProperty("caps", "LU");
        p.setProperty("netId", Integer.toString(netId));
        p.setProperty("router.version", "0.9.72");
        return p;
    }

    private static RouterAddress address(String host, int port) {
        OrderedProperties p = new OrderedProperties();
        p.setProperty("host", host);
        p.setProperty("port", Integer.toString(port));
        byte[] s = new byte[32];
        s[0] = 9;
        p.setProperty("s", Base64.encode(s));
        byte[] i = new byte[16];
        i[0] = 1;
        p.setProperty("i", Base64.encode(i));
        p.setProperty("v", "2");
        return new RouterAddress("NTCP2", p, 10);
    }
}
