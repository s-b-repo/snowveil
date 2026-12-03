package net.i2p.i2ptunnel.socks;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

import net.i2p.util.LHMCache;

/**
 *  Spreads Tor connections across volunteer exits (I2P destinations that lead
 *  to a private Tor bridge), and steers away from ones that fail.
 *
 *  Order of attempts: "power of two choices". Two usable volunteers are
 *  picked at random and the one with the lower load score goes first. The
 *  score is the measured connect time (moving average) times one plus the
 *  streams currently open through it. Unlike always taking the fastest, this
 *  keeps many clients from piling onto one volunteer. An untried volunteer
 *  scores as fast, so new ones are tried. After a failure a volunteer is
 *  skipped for 30 seconds, doubling up to 30 minutes, until it works again.
 *  If every volunteer is backing off, the one whose backoff ends first is
 *  still tried.
 *
 *  Thread-safe. One instance per tunnel; nothing is persisted.
 *
 *  @since 0.9.72
 */
final class VolunteerBalancer {
    static final long BASE_BACKOFF = 30*1000;
    static final long MAX_BACKOFF = 30*60*1000;
    private static final int MAX_IDLE_VOLUNTEERS = 256;
    private static final double ALPHA = 0.3;
    /** score for a volunteer never measured: optimistic, so it gets tried */
    private static final double UNTRIED_MS = 1;

    static final class State {
        double ewmaMs = -1;
        int failures;
        long backoffUntil;
        int open;
    }

    // Guard both maps with this object's monitor. Only idle state can be evicted.
    private final Map<String, State> _active = new HashMap<String, State>(8);
    private final Map<String, State> _idle = new LHMCache<String, State>(MAX_IDLE_VOLUNTEERS);
    private final Random _random;

    VolunteerBalancer(Random random) {
        _random = random;
    }

    private State findState(String name) {
        State s = _active.get(name);
        return s != null ? s : _idle.get(name);
    }

    private State state(String name) {
        State s = findState(name);
        if (s == null) {
            s = new State();
            _idle.put(name, s);
        }
        return s;
    }

    /** lower is better */
    synchronized double score(String name) {
        State s = findState(name);
        if (s == null)
            return UNTRIED_MS;
        double ms = s.ewmaMs < 0 ? UNTRIED_MS : s.ewmaMs;
        return ms * (1 + s.open);
    }

    /**
     *  @param now current time
     *  @return the candidates in the order to try them, usable ones first
     */
    synchronized List<String> order(List<String> candidates, long now) {
        List<String> usable = new ArrayList<String>(candidates.size());
        List<String> waiting = new ArrayList<String>(candidates.size());
        for (String c : candidates) {
            State s = findState(c);
            if (s == null || s.backoffUntil <= now)
                usable.add(c);
            else
                waiting.add(c);
        }
        List<String> rv = new ArrayList<String>(candidates.size());
        while (!usable.isEmpty()) {
            int a = _random.nextInt(usable.size());
            int pick = a;
            if (usable.size() > 1) {
                int b = _random.nextInt(usable.size() - 1);
                if (b >= a)
                    b++;
                if (score(usable.get(b)) < score(usable.get(a)))
                    pick = b;
            }
            rv.add(usable.remove(pick));
        }
        waiting.sort(new Comparator<String>() {
            public int compare(String x, String y) {
                return Long.compare(findState(x).backoffUntil, findState(y).backoffUntil);
            }
        });
        rv.addAll(waiting);
        return rv;
    }

    /** A stream through this volunteer is being opened */
    synchronized void started(String name) {
        State s = _active.get(name);
        if (s == null) {
            s = _idle.remove(name);
            if (s == null)
                s = new State();
            _active.put(name, s);
        }
        s.open++;
    }

    /** A stream through this volunteer closed or failed to open */
    synchronized void finished(String name) {
        State s = _active.get(name);
        if (s != null && --s.open == 0) {
            _active.remove(name);
            _idle.put(name, s);
        }
    }

    synchronized void success(String name, long connectMs) {
        State s = state(name);
        s.ewmaMs = s.ewmaMs < 0 ? connectMs : ALPHA * connectMs + (1 - ALPHA) * s.ewmaMs;
        s.failures = 0;
        s.backoffUntil = 0;
    }

    synchronized void failure(String name, long now) {
        State s = state(name);
        s.failures++;
        int shift = Math.min(s.failures - 1, 20);
        s.backoffUntil = now + Math.min(MAX_BACKOFF, BASE_BACKOFF << shift);
    }

    /** for tests and status */
    synchronized State snapshot(String name) {
        State s = findState(name);
        State rv = new State();
        if (s != null) {
            rv.ewmaMs = s.ewmaMs;
            rv.failures = s.failures;
            rv.backoffUntil = s.backoffUntil;
            rv.open = s.open;
        }
        return rv;
    }
}
