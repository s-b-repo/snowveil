package net.i2p.router.transport.tor;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import net.i2p.I2PAppContext;
import net.i2p.data.DataHelper;
import net.i2p.util.FileUtil;
import net.i2p.util.I2PAppThread;
import net.i2p.util.Log;
import net.i2p.util.SystemVersion;

/**
 *  A Tor client started and supervised by the router, reaching the Tor
 *  network through pluggable-transport bridges such as Snowflake, or
 *  directly. Its SOCKS port carries NTCP2 connections, reseeding and,
 *  optionally, I2P's clearnet outproxy traffic.
 *
 *  Tor's state is kept in the "tor" directory under the router's
 *  configuration directory, so a restart reuses the cached consensus,
 *  descriptors and guards and connects in seconds rather than minutes.
 *
 *  Fails closed: when bridges were requested and none can be used, Tor is
 *  not started at all, rather than connecting to public relays directly.
 *
 *  @since 0.9.72
 */
public class ManagedTor {

    /** path of the tor executable; default: search PATH and common locations, including Tor Browser */
    public static final String PROP_TOR_PATH = "i2p.tor.path";
    /** prefix for a transport client path, such as i2p.tor.pt.snowflake=/usr/bin/snowflake-client */
    public static final String PROP_PT_PREFIX = "i2p.tor.pt.";
    /** loopback SOCKS port; default: a free port chosen at startup */
    public static final String PROP_SOCKS_PORT = "i2p.tor.socksPort";

    static final String DIR = "tor";
    /** Snowveil's own transport clients, in the installation directory */
    static final String BUNDLED_DIR = "pt";
    static final String BRIDGES_FILE = "bridges.txt";
    static final String CUSTOM_FILE = "torrc-custom";
    private static final String TORRC = "torrc";
    private static final String DEFAULTS = "torrc-defaults";
    private static final String DATA = "data";
    private static final long MIN_RESTART_DELAY = 5*1000;
    private static final long MAX_RESTART_DELAY = 5*60*1000;
    private static final long STABLE_RUN = 10*60*1000;
    private static final long STOP_WAIT = 5*1000;
    private static final int MAX_CUSTOM = 64*1024;
    private static final int MAX_LINE = 1024;

    public enum State { NEW, STARTING, BOOTSTRAPPING, READY, RESTARTING, FAILED, STOPPED }

    private final I2PAppContext _context;
    private final Log _log;
    private final Set<TorTransport> _requested;
    private final File _dir;
    private final boolean _fixedPort;
    private final Object _lock = new Object();

    // all guarded by _lock
    private Process _process;
    private Thread _thread;
    private boolean _stopping;

    private volatile int _socksPort;
    private volatile InetSocketAddress _socksAddress;
    private volatile State _state = State.NEW;
    private volatile int _bootstrap;
    private volatile String _message = "";
    private volatile String _lastWarning;
    private volatile boolean _bindFailed;
    private volatile List<TorTransport> _usable = Collections.emptyList();
    // log rate limiting, Tor thread only
    private long _warnWindowStart;
    private int _warnsInWindow;

    /**
     *  @param transports non-empty; DIRECT is ignored when any bridge transport is present
     */
    public ManagedTor(I2PAppContext ctx, Set<TorTransport> transports) {
        if (transports.isEmpty())
            throw new IllegalArgumentException("no Tor transports");
        _context = ctx;
        _log = ctx.logManager().getLog(ManagedTor.class);
        EnumSet<TorTransport> req = EnumSet.copyOf(transports);
        boolean bridges = false;
        for (TorTransport t : req) {
            if (t.usesBridges())
                bridges = true;
        }
        if (bridges)
            req.remove(TorTransport.DIRECT);
        _requested = Collections.unmodifiableSet(req);
        _dir = new File(ctx.getConfigDir(), DIR);
        int port = ctx.getProperty(PROP_SOCKS_PORT, 0);
        _fixedPort = port > 0 && port <= 65535;
        setSocksPort(_fixedPort ? port : pickPort());
    }

    /** the transports asked for, never empty */
    public Set<TorTransport> getRequestedTransports() { return _requested; }

    /** true if Tor reaches the network through bridges only */
    public boolean usesBridges() { return !_requested.contains(TorTransport.DIRECT); }

    /** Start Tor in the background. Idempotent. */
    public void start() {
        synchronized (_lock) {
            if (_thread != null || _stopping)
                return;
            _state = State.STARTING;
            _message = "starting";
            _thread = new I2PAppThread(new Runner(), "Tor supervisor", true);
            _thread.start();
        }
    }

    /** Stop Tor and do not restart it. Blocks for up to a few seconds. */
    public void stop() {
        Process p;
        synchronized (_lock) {
            if (_stopping)
                return;
            _stopping = true;
            p = _process;
            _lock.notifyAll();
        }
        if (p != null)
            terminate(p);
        synchronized (_lock) {
            _message = "stopped";
            _state = State.STOPPED;
            _lock.notifyAll();
        }
    }

    /**
     *  Change state unless stopping, and wake awaitReady().
     *  @return false if stopping, so the state was not changed
     */
    private boolean setState(State state, String message) {
        synchronized (_lock) {
            if (_stopping)
                return false;
            if (message != null)
                _message = message;
            _state = state;
            _lock.notifyAll();
            return true;
        }
    }

    /** Tor has finished bootstrapping and accepts SOCKS connections */
    public boolean isReady() { return _state == State.READY; }

    /**
     *  Wait until Tor is ready, has failed permanently, or is stopped.
     *  @return isReady()
     */
    public boolean awaitReady(long timeoutMs) throws InterruptedException {
        long end = System.currentTimeMillis() + timeoutMs;
        synchronized (_lock) {
            while (true) {
                State s = _state;
                if (s == State.READY)
                    return true;
                if (s == State.FAILED || s == State.STOPPED || _stopping)
                    return false;
                long left = end - System.currentTimeMillis();
                if (left <= 0)
                    return false;
                _lock.wait(left);
            }
        }
    }

    public State getState() { return _state; }

    /** 0-100 */
    public int getBootstrapPercent() { return _bootstrap; }

    /** Tor's most recent warning or error since it last started, or null */
    public String getLastWarning() { return _lastWarning; }

    /** loopback SOCKS address, valid whether or not Tor is ready */
    public InetSocketAddress getSocksAddress() { return _socksAddress; }

    public int getSocksPort() { return _socksPort; }

    /** such as "Tor with Snowflake, started by I2P" */
    public String getDescription() {
        List<TorTransport> list = _usable.isEmpty() ? new ArrayList<TorTransport>(_requested) : _usable;
        StringBuilder buf = new StringBuilder(64);
        buf.append("Tor");
        if (usesBridges()) {
            buf.append(" with ");
            for (int i = 0; i < list.size(); i++) {
                if (i > 0)
                    buf.append(", ");
                buf.append(list.get(i).getDisplayName());
            }
        }
        buf.append(", started by I2P");
        return buf.toString();
    }

    /** a short status for the console, such as "connecting (45%)" */
    public String getStatus() {
        switch (_state) {
          case READY:
            return "connected";
          case BOOTSTRAPPING:
            return "connecting (" + _bootstrap + "%)";
          default:
            return _message;
        }
    }

    // ---- process supervision, on the supervisor thread ----

    private class Runner implements Runnable {
        public void run() {
            int failures = 0;
            while (true) {
                synchronized (_lock) {
                    if (_stopping)
                        break;
                }
                Plan plan;
                try {
                    plan = prepare();
                } catch (TorConfigException tce) {
                    if (setState(State.FAILED, tce.getMessage()))
                        _log.log(Log.CRIT, "Cannot start Tor: " + tce.getMessage() +
                                           ". No connections will be made through it.");
                    return;
                }
                long started = System.currentTimeMillis();
                boolean wasReady = false;
                String exit;
                try {
                    int code = runOnce(plan);
                    wasReady = _bootstrap >= 100;
                    exit = "Tor exited with status " + code;
                } catch (IOException ioe) {
                    exit = "Tor could not be started: " + ioe.getMessage();
                } catch (InterruptedException ie) {
                    exit = "interrupted";
                }
                synchronized (_lock) {
                    _process = null;
                    if (_stopping)
                        break;
                }
                if (wasReady && System.currentTimeMillis() - started > STABLE_RUN)
                    failures = 0;
                failures++;
                long delay = Math.min(MAX_RESTART_DELAY, MIN_RESTART_DELAY << Math.min(failures - 1, 6));
                if (_bindFailed && !_fixedPort) {
                    setSocksPort(pickPort());
                    _bindFailed = false;
                }
                String why = _lastWarning != null ? exit + " (" + _lastWarning + ')' : exit;
                if (!setState(State.RESTARTING, "restarting in " + (delay / 1000) + " s: " + why))
                    break;
                _log.error(why + "; restarting it in " + (delay / 1000) + " seconds");
                synchronized (_lock) {
                    long end = System.currentTimeMillis() + delay;
                    long left;
                    while (!_stopping && (left = end - System.currentTimeMillis()) > 0) {
                        try {
                            _lock.wait(left);
                        } catch (InterruptedException ie) {
                            break;
                        }
                    }
                }
            }
            synchronized (_lock) {
                _message = "stopped";
                _state = State.STOPPED;
                _lock.notifyAll();
            }
        }
    }

    /**
     *  @return the exit status
     */
    private int runOnce(Plan plan) throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder(plan.tor, "-f", plan.torrc.getAbsolutePath(),
                                               "--defaults-torrc", plan.defaults.getAbsolutePath());
        pb.directory(_dir);
        pb.redirectErrorStream(true);
        Map<String, String> env = pb.environment();
        if (plan.libraryPath != null) {
            String old = env.get("LD_LIBRARY_PATH");
            env.put("LD_LIBRARY_PATH", old != null && old.length() > 0 ? plan.libraryPath + File.pathSeparator + old
                                                                       : plan.libraryPath);
        }
        _bootstrap = 0;
        _lastWarning = null;
        Process p;
        synchronized (_lock) {
            if (!setState(State.BOOTSTRAPPING, "connecting"))
                return 0;
            p = pb.start();
            _process = p;
        }
        if (_log.shouldInfo())
            _log.info("Started " + plan.tor + " with " + plan.torrc + ", SOCKS port " + _socksPort);
        try {
            p.getOutputStream().close();
        } catch (IOException ioe) {}
        BufferedReader in = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8));
        try {
            String line;
            while ((line = in.readLine()) != null) {
                handleLine(line);
            }
        } catch (IOException ioe) {
            // closed when the process ends
        } finally {
            try { in.close(); } catch (IOException ioe) {}
        }
        int rv = p.waitFor();
        setState(State.STARTING, "Tor exited");
        return rv;
    }

    /**
     *  Process one line of Tor's stdout log, such as
     *  "Nov 29 18:51:00.000 [notice] Bootstrapped 45% (requesting_descriptors): Asking for relay descriptors"
     *  Package private for testing.
     */
    void handleLine(String line) {
        if (line.length() > MAX_LINE)
            line = line.substring(0, MAX_LINE);
        int open = line.indexOf('[');
        int close = open >= 0 ? line.indexOf("] ", open) : -1;
        String severity = close > open ? line.substring(open + 1, close) : "";
        String msg = close > open ? line.substring(close + 2) : line;
        if (msg.startsWith("Bootstrapped ")) {
            int pct = 0;
            int i = "Bootstrapped ".length();
            while (i < msg.length() && Character.isDigit(msg.charAt(i)) && pct <= 100) {
                pct = pct * 10 + (msg.charAt(i++) - '0');
            }
            if (pct > 100)
                pct = 100;
            if (pct > _bootstrap)
                _bootstrap = pct;
            if (pct >= 100) {
                if (setState(State.READY, null))
                    _log.logAlways(Log.INFO, getDescription() + ": connected to the Tor network");
            } else if (_log.shouldInfo()) {
                _log.info("Tor: " + msg);
            }
            return;
        }
        // NTCP2 peers are IP addresses by design, so no DNS can leak; Tor warns on every connection
        if (msg.contains("is giving Tor only an IP address")) {
            if (_log.shouldDebug())
                _log.debug("Tor: " + msg);
            return;
        }
        if (severity.equals("warn") || severity.equals("err")) {
            _lastWarning = msg;
            if (msg.contains("Could not bind to") || msg.contains("Address already in use"))
                _bindFailed = true;
            long now = System.currentTimeMillis();
            if (now - _warnWindowStart > 10*60*1000) {
                _warnWindowStart = now;
                _warnsInWindow = 0;
            }
            if (++_warnsInWindow <= 20)
                _log.warn("Tor: " + msg);
            else if (_log.shouldInfo())
                _log.info("Tor: " + msg);
        } else if (_log.shouldInfo()) {
            _log.info("Tor: " + msg);
        }
    }

    private static void terminate(Process p) {
        p.destroy();
        try {
            if (!p.waitFor(STOP_WAIT, TimeUnit.MILLISECONDS))
                p.destroyForcibly();
        } catch (InterruptedException ie) {
            p.destroyForcibly();
        }
    }

    // ---- configuration ----

    /** A configuration problem that restarting will not fix */
    static class TorConfigException extends Exception {
        TorConfigException(String msg) { super(msg); }
    }

    private static class Plan {
        String tor;
        File torrc;
        File defaults;
        String libraryPath;
    }

    /**
     *  Find the executables and bridges and write the torrc.
     */
    private Plan prepare() throws TorConfigException {
        File data = new File(_dir, DATA);
        if (!data.isDirectory() && !data.mkdirs())
            throw new TorConfigException("cannot create " + data);
        // Bridge addresses must stay private, and Tor requires a private data directory
        makePrivate(_dir);
        makePrivate(data);
        Plan plan = new Plan();
        plan.tor = findTor();
        File torDir = new File(plan.tor).getParentFile();
        if (torDir != null && !SystemVersion.isWindows() && !SystemVersion.isMac() && hasBundledLibraries(torDir))
            plan.libraryPath = torDir.getAbsolutePath();

        TorrcBuilder builder = new TorrcBuilder()
            .dataDirectory(data.getAbsolutePath())
            .socksPort(_socksPort)
            .ownerPid(ownPid());
        List<TorTransport> usable = new ArrayList<TorTransport>(_requested.size());
        if (usesBridges()) {
            List<BridgeLine> supplied = readBridges(new File(_dir, BRIDGES_FILE));
            List<String> problems = new ArrayList<String>(4);
            for (TorTransport t : _requested) {
                List<BridgeLine> lines = new ArrayList<BridgeLine>(4);
                for (BridgeLine b : supplied) {
                    if (b.getTransport().equals(t.getTorName()))
                        lines.add(b);
                }
                if (lines.isEmpty()) {
                    for (String s : t.getBuiltinBridges())
                        lines.add(BridgeLine.parse(s));
                }
                if (lines.isEmpty()) {
                    problems.add(t.getDisplayName() + " needs bridges from https://bridges.torproject.org/ in " +
                                 new File(_dir, BRIDGES_FILE));
                    continue;
                }
                String exe = findPlugin(t, torDir);
                if (exe == null) {
                    problems.add("no " + t.getDisplayName() + " client found; install " +
                                 join(t.getBinaryNames(), " or ") + ", or set " + PROP_PT_PREFIX + t.getKeyword());
                    continue;
                }
                try {
                    builder.plugin(exe, t.getTorName());
                } catch (IllegalArgumentException iae) {
                    problems.add(iae.getMessage());
                    continue;
                }
                for (BridgeLine b : lines)
                    builder.bridge(b);
                usable.add(t);
            }
            for (BridgeLine b : supplied) {
                TorTransport t = TorTransport.forTorName(b.getTransport());
                if (t == null || !_requested.contains(t)) {
                    _log.logAlways(Log.WARN, "Ignoring " + b.getTransport() + " bridge in " + BRIDGES_FILE +
                                             ": add \"" + (t != null ? t.getKeyword() : b.getTransport()) +
                                             "\" to the proxy setting to use it");
                }
            }
            for (String p : problems)
                _log.log(usable.isEmpty() ? Log.CRIT : Log.WARN, "Tor: " + p);
            if (usable.isEmpty())
                throw new TorConfigException("none of the requested bridge transports can be used (" +
                                             join(problems, "; ") + ')');
        } else {
            usable.add(TorTransport.DIRECT);
        }
        _usable = Collections.unmodifiableList(usable);
        builder.custom(readCustom(new File(_dir, CUSTOM_FILE)));

        plan.torrc = new File(_dir, TORRC);
        plan.defaults = new File(_dir, DEFAULTS);
        try {
            write(plan.torrc, builder.build());
            // An empty defaults file keeps a system-wide torrc-defaults from changing this configuration
            write(plan.defaults, "# Intentionally empty\n");
        } catch (IOException ioe) {
            throw new TorConfigException("cannot write " + plan.torrc + ": " + ioe.getMessage());
        }
        return plan;
    }

    private String findTor() throws TorConfigException {
        String configured = _context.getProperty(PROP_TOR_PATH);
        if (configured != null && configured.trim().length() > 0) {
            File f = new File(configured.trim());
            if (!f.isFile() || !f.canExecute())
                throw new TorConfigException(PROP_TOR_PATH + "=" + configured + " is not an executable file");
            return f.getAbsolutePath();
        }
        String name = exe("tor");
        for (File dir : searchDirectories(null)) {
            File f = new File(dir, name);
            if (f.isFile() && f.canExecute())
                return f.getAbsolutePath();
        }
        for (File f : torBrowserLocations()) {
            if (f.isFile() && f.canExecute())
                return f.getAbsolutePath();
        }
        throw new TorConfigException("Tor was not found; install the \"tor\" package or Tor Browser, or set " +
                                     PROP_TOR_PATH);
    }

    /**
     *  Search order: the configured path, Snowveil's own clients in the "pt"
     *  folder of the installation (built from snowflake/, see
     *  installer/pt/build-snowflake-client.sh), next to tor (Tor Browser
     *  layout), then PATH and common locations.
     *
     *  @param torDir the directory holding tor; may be null
     *  @return absolute path or null
     */
    private String findPlugin(TorTransport t, File torDir) {
        String configured = _context.getProperty(PROP_PT_PREFIX + t.getKeyword());
        if (configured != null && configured.trim().length() > 0) {
            File f = new File(configured.trim());
            if (f.isFile() && f.canExecute())
                return f.getAbsolutePath();
            _log.log(Log.CRIT, PROP_PT_PREFIX + t.getKeyword() + "=" + configured + " is not an executable file");
            return null;
        }
        List<File> dirs = new ArrayList<File>(20);
        File base = _context.getBaseDir();
        if (base != null)
            dirs.add(new File(base, BUNDLED_DIR));
        dirs.addAll(searchDirectories(torDir));
        for (String name : t.getBinaryNames()) {
            for (File dir : dirs) {
                File f = new File(dir, exe(name));
                if (f.isFile() && f.canExecute())
                    return f.getAbsolutePath();
            }
        }
        return null;
    }

    private static String exe(String name) {
        return SystemVersion.isWindows() ? name + ".exe" : name;
    }

    /**
     *  Directories to search, in order: next to tor (Tor Browser), PATH, then common locations
     */
    private static List<File> searchDirectories(File torDir) {
        List<File> rv = new ArrayList<File>(16);
        if (torDir != null) {
            rv.add(new File(torDir, "PluggableTransports"));
            rv.add(torDir);
        }
        String path = System.getenv("PATH");
        if (path != null) {
            for (String p : DataHelper.split(path, File.pathSeparator)) {
                if (p.length() > 0)
                    rv.add(new File(p));
            }
        }
        if (!SystemVersion.isWindows()) {
            for (String p : new String[] { "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin",
                                           "/opt/homebrew/bin", "/usr/lib/tor" }) {
                rv.add(new File(p));
            }
        }
        return rv;
    }

    /** where Tor Browser installs keep tor, for use when no system Tor is installed */
    private static List<File> torBrowserLocations() {
        List<File> rv = new ArrayList<File>(8);
        String home = System.getProperty("user.home");
        if (home == null)
            return rv;
        if (SystemVersion.isMac()) {
            rv.add(new File("/Applications/Tor Browser.app/Contents/MacOS/Tor/tor"));
            rv.add(new File(home, "Applications/Tor Browser.app/Contents/MacOS/Tor/tor"));
        } else if (SystemVersion.isWindows()) {
            rv.add(new File(home, "Desktop\\Tor Browser\\Browser\\TorBrowser\\Tor\\tor.exe"));
            rv.add(new File(home, "OneDrive\\Desktop\\Tor Browser\\Browser\\TorBrowser\\Tor\\tor.exe"));
        } else {
            rv.add(new File(home, ".local/share/torbrowser/tbb/x86_64/tor-browser/Browser/TorBrowser/Tor/tor"));
            rv.add(new File(home, ".local/share/torbrowser/tbb/aarch64/tor-browser/Browser/TorBrowser/Tor/tor"));
            rv.add(new File(home, "tor-browser/Browser/TorBrowser/Tor/tor"));
            rv.add(new File(home, "Desktop/tor-browser/Browser/TorBrowser/Tor/tor"));
        }
        return rv;
    }

    /** Tor Browser's tor needs its bundled libevent and OpenSSL */
    private static boolean hasBundledLibraries(File dir) {
        String[] names = dir.list();
        if (names == null)
            return false;
        for (String n : names) {
            if (n.startsWith("libevent") && n.contains(".so"))
                return true;
        }
        return false;
    }

    /**
     *  One bridge line per line; blank lines and # comments are ignored.
     *  Invalid lines are skipped with a warning that does not repeat them.
     *  Package private for testing.
     */
    List<BridgeLine> readBridges(File f) {
        List<BridgeLine> rv = new ArrayList<BridgeLine>(8);
        if (!f.isFile())
            return rv;
        String text;
        try {
            text = read(f, MAX_CUSTOM);
        } catch (IOException ioe) {
            _log.error("Cannot read " + f + ": " + ioe.getMessage());
            return rv;
        }
        int lineNo = 0;
        for (String line : DataHelper.split(text, "\r?\n")) {
            lineNo++;
            String s = line.trim();
            if (s.length() == 0 || s.startsWith("#"))
                continue;
            try {
                BridgeLine b = BridgeLine.parse(s);
                if (!rv.contains(b))
                    rv.add(b);
            } catch (IllegalArgumentException iae) {
                _log.logAlways(Log.WARN, "Skipping line " + lineNo + " of " + f + ": " + iae.getMessage());
            }
        }
        return rv;
    }

    private String readCustom(File f) {
        if (!f.isFile())
            return null;
        try {
            return read(f, MAX_CUSTOM);
        } catch (IOException ioe) {
            _log.error("Cannot read " + f + ": " + ioe.getMessage());
            return null;
        }
    }

    private static String read(File f, int max) throws IOException {
        if (f.length() > max)
            throw new IOException("file too large");
        InputStream in = null;
        try {
            in = new FileInputStream(f);
            byte[] buf = new byte[(int) f.length()];
            DataHelper.read(in, buf);
            return new String(buf, StandardCharsets.UTF_8);
        } finally {
            if (in != null) try { in.close(); } catch (IOException ioe) {}
        }
    }

    /** write to a temporary file and rename, so Tor never reads a partial file */
    private static void write(File f, String text) throws IOException {
        File tmp = new File(f.getParentFile(), f.getName() + ".tmp");
        OutputStream out = null;
        try {
            out = new FileOutputStream(tmp);
            out.write(text.getBytes(StandardCharsets.UTF_8));
        } finally {
            if (out != null) try { out.close(); } catch (IOException ioe) {}
        }
        if (!FileUtil.rename(tmp, f)) {
            tmp.delete();
            throw new IOException("cannot replace " + f);
        }
    }

    /** owner only, where the platform allows it */
    private static void makePrivate(File dir) {
        if (SystemVersion.isWindows())
            return;
        dir.setReadable(false, false);
        dir.setReadable(true, true);
        dir.setWritable(false, false);
        dir.setWritable(true, true);
        dir.setExecutable(false, false);
        dir.setExecutable(true, true);
    }

    private void setSocksPort(int port) {
        _socksPort = port;
        try {
            _socksAddress = new InetSocketAddress(InetAddress.getByAddress(new byte[] { 127, 0, 0, 1 }), port);
        } catch (IOException ioe) {
            throw new IllegalStateException(ioe);
        }
    }

    /** a currently free loopback port; Tor binds it a moment later */
    private int pickPort() {
        ServerSocket ss = null;
        try {
            ss = new ServerSocket(0, 1, InetAddress.getByAddress(new byte[] { 127, 0, 0, 1 }));
            return ss.getLocalPort();
        } catch (IOException ioe) {
            return 20000 + _context.random().nextInt(40000);
        } finally {
            if (ss != null) try { ss.close(); } catch (IOException ioe) {}
        }
    }

    /**
     *  This process's id, without depending on java.lang.management,
     *  which Android lacks.
     *
     *  @return -1 if unknown
     */
    static long ownPid() {
        try {
            Class<?> ph = Class.forName("java.lang.ProcessHandle");
            Object current = ph.getMethod("current").invoke(null);
            return ((Long) ph.getMethod("pid").invoke(current)).longValue();
        } catch (Throwable t) {}
        try {
            Class<?> mf = Class.forName("java.lang.management.ManagementFactory");
            Object rt = mf.getMethod("getRuntimeMXBean").invoke(null);
            Class<?> bean = Class.forName("java.lang.management.RuntimeMXBean");
            String name = (String) bean.getMethod("getName").invoke(rt);
            int at = name.indexOf('@');
            if (at > 0)
                return Long.parseLong(name.substring(0, at));
        } catch (Throwable t) {}
        return -1;
    }

    private static String join(List<String> list, String sep) {
        StringBuilder buf = new StringBuilder(64);
        for (int i = 0; i < list.size(); i++) {
            if (i > 0)
                buf.append(sep);
            buf.append(list.get(i));
        }
        return buf.toString();
    }
}
