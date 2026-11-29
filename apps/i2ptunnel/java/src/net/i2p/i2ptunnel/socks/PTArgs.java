package net.i2p.i2ptunnel.socks;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 *  Arguments that Tor passes to a pluggable transport over SOCKS.
 *
 *  Per the Tor pluggable transport specification, the arguments of a
 *  bridge line ("k=v" pairs) are joined with ';' and sent in the RFC 1929
 *  username, continuing in the password if longer than 255 bytes. A
 *  password of a single NUL byte means none. '\' escapes the next
 *  character, so values may contain ';', '=' or '\'.
 *
 *  @since 0.9.72
 */
final class PTArgs {
    /** volunteer destinations, comma-separated; "dest" is accepted too */
    static final String KEY_DESTS = "dests";
    static final String KEY_DEST = "dest";
    static final int MAX_DESTS = 16;

    private PTArgs() {}

    /**
     *  @param username the RFC 1929 username, non-null
     *  @param password the RFC 1929 password, non-null
     *  @return the argument string
     */
    static String fromSocks(byte[] username, byte[] password) {
        String u = new String(username, java.nio.charset.StandardCharsets.UTF_8);
        if (password.length == 1 && password[0] == 0)
            return u;
        return u + new String(password, java.nio.charset.StandardCharsets.UTF_8);
    }

    /**
     *  @return key to value, in order; empty for an empty string
     *  @throws IllegalArgumentException if a pair has no '=' or ends in an unpaired '\'
     */
    static Map<String, String> parse(String s) throws IllegalArgumentException {
        Map<String, String> rv = new LinkedHashMap<String, String>(4);
        if (s == null || s.length() == 0)
            return rv;
        StringBuilder key = new StringBuilder(16);
        StringBuilder val = new StringBuilder(64);
        boolean inVal = false;
        boolean esc = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (esc) {
                (inVal ? val : key).append(c);
                esc = false;
            } else if (c == '\\') {
                esc = true;
            } else if (c == '=' && !inVal) {
                inVal = true;
            } else if (c == ';') {
                add(rv, key, val, inVal);
                key.setLength(0);
                val.setLength(0);
                inVal = false;
            } else {
                (inVal ? val : key).append(c);
            }
        }
        if (esc)
            throw new IllegalArgumentException("transport arguments end in an unpaired backslash");
        add(rv, key, val, inVal);
        return rv;
    }

    private static void add(Map<String, String> rv, StringBuilder key, StringBuilder val, boolean inVal) {
        if (key.length() == 0 && val.length() == 0 && !inVal)
            return;
        if (!inVal || key.length() == 0)
            throw new IllegalArgumentException("transport argument is not key=value");
        rv.put(key.toString(), val.toString());
    }

    /**
     *  @return the volunteer destinations from "dests" and "dest", without duplicates,
     *          at most MAX_DESTS, possibly empty
     */
    static List<String> destinations(Map<String, String> args) {
        List<String> rv = new ArrayList<String>(4);
        for (String key : new String[] { KEY_DESTS, KEY_DEST }) {
            String v = args.get(key);
            if (v == null)
                continue;
            for (String d : v.split("[,\\s]+")) {
                d = d.trim();
                if (d.length() > 0 && !rv.contains(d) && rv.size() < MAX_DESTS)
                    rv.add(d);
            }
        }
        return Collections.unmodifiableList(rv);
    }
}
