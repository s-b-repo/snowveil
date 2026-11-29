package net.i2p.i2ptunnel.socks;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.ConcurrentHashMap;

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
    private static final double ALPHA = 0.3;
    /** score for a volunteer never measured: optimistic, so it gets tried */
    private static final double UNTRIED_MS = 1;

    static final class State {
        double ewmaMs = -1;
        int failures;
        long backoffUntil;
        int open;
    }

    private final Map<String, State> _states = new ConcurrentHashMap<String, State>(8);
    private final Random _random;

    VolunteerBalancer(Random random) {
        _random = random;
    }

    private State state(String name) {
        State s = _states.get(name);
        if (s == null) {
            s = new State();
            State old = ((ConcurrentHashMap<String, State>) _states).putIfAbsent(name, s);
            if (old != null)
                s = old;
        }
        return s;
    }

    /** lower is better */
    double score(String name) {
        State s = state(name);
        synchronized (s) {
            double ms = s.ewmaMs < 0 ? UNTRIED_MS : s.ewmaMs;
            return ms * (1 + s.open);
        }
    }

    /**
     *  @param now current time
     *  @return the candidates in the order to try them, usable ones first
     */
    List<String> order(List<String> candidates, long now) {
        List<String> usable = new ArrayList<String>(candidates.size());
        List<String> waiting = new ArrayList<String>(candidates.size());
        for (String c : candidates) {
            State s = state(c);
            synchronized (s) {
                if (s.backoffUntil <= now)
                    usable.add(c);
                else
                    waiting.add(c);
            }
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
                return Long.compare(state(x).backoffUntil, state(y).backoffUntil);
            }
        });
        rv.addAll(waiting);
        return rv;
    }

    /** A stream through this volunteer is being opened */
    void started(String name) {
        State s = state(name);
        synchronized (s) {
            s.open++;
        }
    }

    /** A stream through this volunteer closed or failed to open */
    void finished(String name) {
        State s = state(name);
        synchronized (s) {
            if (s.open > 0)
                s.open--;
        }
    }

    void success(String name, long connectMs) {
        State s = state(name);
        synchronized (s) {
            s.ewmaMs = s.ewmaMs < 0 ? connectMs : ALPHA * connectMs + (1 - ALPHA) * s.ewmaMs;
            s.failures = 0;
            s.backoffUntil = 0;
        }
    }

    void failure(String name, long now) {
        State s = state(name);
        synchronized (s) {
            s.failures++;
            int shift = Math.min(s.failures - 1, 20);
            s.backoffUntil = now + Math.min(MAX_BACKOFF, BASE_BACKOFF << shift);
        }
    }

    /** for tests and status */
    State snapshot(String name) {
        State s = state(name);
        State rv = new State();
        synchronized (s) {
            rv.ewmaMs = s.ewmaMs;
            rv.failures = s.failures;
            rv.backoffUntil = s.backoffUntil;
            rv.open = s.open;
        }
        return rv;
    }
}
