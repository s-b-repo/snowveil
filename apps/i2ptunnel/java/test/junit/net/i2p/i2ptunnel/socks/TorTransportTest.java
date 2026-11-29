package net.i2p.i2ptunnel.socks;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

import org.junit.Test;

import static org.junit.Assert.*;

/** The I2P transport for Tor: bridge-line arguments and volunteer balancing. */
public class TorTransportTest {
    private static final String A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p";
    private static final String B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.b32.i2p";
    private static final String C = "cccccccccccccccccccccccccccccccccccccccccccccccccccc.b32.i2p";

    // ---- arguments, per the Tor pluggable transport specification ----

    @Test
    public void argumentsSplitAcrossUsernameAndPasswordAreJoined() {
        assertEquals("dests=" + A, PTArgs.fromSocks(bytes("dests=" + A), new byte[] { 0 }));
        assertEquals("dests=" + A + "," + B,
                     PTArgs.fromSocks(bytes("dests=" + A + ","), bytes(B)));
    }

    @Test
    public void escapedSeparatorsStayInsideValues() {
        Map<String, String> m = PTArgs.parse("dests=" + A + ";note=a\\;b\\=c\\\\d;x=");
        assertEquals(A, m.get("dests"));
        assertEquals("a;b=c\\d", m.get("note"));
        assertEquals("", m.get("x"));
        assertTrue(PTArgs.parse("").isEmpty());
        assertTrue(PTArgs.parse(null).isEmpty());
    }

    @Test
    public void malformedArgumentsAreRejected() {
        for (String bad : new String[] { "dests", "=x", "dests=a\\", "a=b;c" }) {
            try {
                PTArgs.parse(bad);
                fail("accepted " + bad);
            } catch (IllegalArgumentException expected) {}
        }
    }

    @Test
    public void destinationsFromDestsAndDestWithoutDuplicates() {
        Map<String, String> m = new HashMap<String, String>();
        m.put("dests", A + ", " + B + "," + A);
        m.put("dest", C);
        assertEquals(Arrays.asList(A, B, C), PTArgs.destinations(m));
        assertTrue(PTArgs.destinations(new HashMap<String, String>()).isEmpty());
        StringBuilder many = new StringBuilder();
        for (int i = 0; i < 40; i++)
            many.append("d").append(i).append(".i2p,");
        m.put("dests", many.toString());
        assertEquals(PTArgs.MAX_DESTS, PTArgs.destinations(m).size());
    }

    // ---- balancing ----

    @Test
    public void untriedVolunteersAreTriedAndAllCandidatesReturned() {
        VolunteerBalancer vb = new VolunteerBalancer(new Random(1));
        List<String> order = vb.order(Arrays.asList(A, B, C), 0);
        assertEquals(3, order.size());
        assertTrue(order.containsAll(Arrays.asList(A, B, C)));
    }

    @Test
    public void failingVolunteerBacksOffExponentiallyAndRecovers() {
        VolunteerBalancer vb = new VolunteerBalancer(new Random(2));
        vb.failure(A, 1000);
        assertEquals(1000 + VolunteerBalancer.BASE_BACKOFF, vb.snapshot(A).backoffUntil);
        vb.failure(A, 1000);
        assertEquals(1000 + 2 * VolunteerBalancer.BASE_BACKOFF, vb.snapshot(A).backoffUntil);
        for (int i = 0; i < 30; i++)
            vb.failure(A, 1000);
        assertEquals("capped", 1000 + VolunteerBalancer.MAX_BACKOFF, vb.snapshot(A).backoffUntil);
        for (int i = 0; i < 20; i++)
            assertEquals("backing off: last", A, vb.order(Arrays.asList(A, B), 2000).get(1));
        vb.success(A, 500);
        assertEquals(0, vb.snapshot(A).failures);
        assertEquals(0, vb.snapshot(A).backoffUntil);
    }

    @Test
    public void allBackingOffStillTriesTheOneThatRecoversFirst() {
        VolunteerBalancer vb = new VolunteerBalancer(new Random(3));
        vb.failure(A, 0);
        vb.failure(A, 0);
        vb.failure(B, 0);
        assertEquals(Arrays.asList(B, A), vb.order(Arrays.asList(A, B), 1));
    }

    /**
     *  Power of two choices: across many clients, a slightly faster volunteer
     *  gets more streams, but load is shared instead of all going to the fastest.
     */
    @Test
    public void loadIsSharedNotPiledOnTheFastest() {
        VolunteerBalancer vb = new VolunteerBalancer(new Random(4));
        vb.success(A, 400);
        vb.success(B, 600);
        vb.success(C, 800);
        Map<String, Integer> count = new HashMap<String, Integer>();
        List<String> openStreams = new ArrayList<String>();
        for (int i = 0; i < 300; i++) {
            String first = vb.order(Arrays.asList(A, B, C), 0).get(0);
            vb.started(first);
            openStreams.add(first);
            count.merge(first, 1, Integer::sum);
        }
        assertTrue(count.toString(), count.get(A) > count.get(C));
        for (String v : Arrays.asList(A, B, C))
            assertTrue("every volunteer shares the load: " + count, count.getOrDefault(v, 0) > 300 / 10);
        for (String v : openStreams)
            vb.finished(v);
        assertEquals(0, vb.snapshot(A).open);
    }

    @Test
    public void openStreamsRaiseTheScore() {
        VolunteerBalancer vb = new VolunteerBalancer(new Random(5));
        vb.success(A, 100);
        double idle = vb.score(A);
        vb.started(A);
        vb.started(A);
        assertEquals(3 * idle, vb.score(A), 0.001);
        vb.finished(A);
        vb.finished(A);
        vb.finished(A);
        assertEquals("never negative", 0, vb.snapshot(A).open);
    }

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }
}
